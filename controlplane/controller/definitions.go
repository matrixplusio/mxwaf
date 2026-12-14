package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

const (
	// DefinitionIndexSuffix names the ConfigMap a Gateway's installation
	// writes in the Gateway's namespace: "<gateway>-openapi-index". Its
	// "namespace" entry is where the proxies run, and the definitions with
	// them (a pod mounts ConfigMaps of its own namespace only); its
	// "configMaps" entry lists, one per line, the definition ConfigMaps the
	// installation mounts. Only those may be named by policies, so that what
	// the proxies are told to read is there. It is read by name: a list by
	// label would let anyone who adds a second one close the Gateway's
	// routes.
	DefinitionIndexSuffix = "-openapi-index"
	// DefinitionForAnnotation, on a definition ConfigMap, names the Gateways
	// ("namespace/name", comma separated) that may use it. The index alone
	// is not enough: the control plane reads with one identity for every
	// Gateway, so whoever writes one Gateway's index could otherwise have it
	// read, and report on, ConfigMaps another Gateway's installation let it
	// read. With provisioning, it is also what has a ConfigMap mounted.
	DefinitionForAnnotation = provision.DefinitionForAnnotation
	// DefinitionDir is where the installation mounts them, one directory
	// per ConfigMap.
	DefinitionDir = provision.DefinitionDir
	// maxDefinition is a ConfigMap's own limit, below the module's 4 MiB.
	maxDefinition = 1 << 20
)

// Reasons shown in route states and views, which tenants read; what names
// the platform's objects goes to the log only. Every way a ConfigMap can
// be out of reach reads the same, so that the text tells nothing of what
// exists beyond what the Gateway may use.
const (
	reasonNotReference = "the reference is not configmap/key"
	reasonNoIndex      = "the Gateway's installation mounts no interface definitions"
	reasonBadIndex     = "the Gateway's definition index is not valid"
	reasonNotAvailable = "the ConfigMap is not one this Gateway may use"
	reasonMutable      = "the ConfigMap is not immutable"
	reasonNoKey        = "the ConfigMap has no such key"
	reasonTooLarge     = "the definition is larger than 1 MiB"
	reasonNotJSON      = "the definition is not JSON"
	reasonNotOpenAPI   = "the definition is not OpenAPI 3.0 or 3.1 with a paths object whose paths start with /"
	reasonUnreadable   = "the control plane could not read the definitions"
	reasonRefused      = "the definition is one the WAF module would not load"
	reasonNotChecked   = "the control plane could not check the definition"
)

// maxCheckedDefinitions bounds the ConfigMaps of one index read in advance.
const maxCheckedDefinitions = 128

const (
	// readTimeout bounds one read of the API server during a reconcile.
	readTimeout = 10 * time.Second
	// lookBudget bounds one look at an index.
	lookBudget = 30 * time.Second
	// problemsEvery is how often the definitions a Gateway's index lists
	// are all looked at: any tenant's write reconciles every Gateway, and
	// these reads are not cached.
	problemsEvery = time.Minute
	// forbiddenHold is how long a denied read of something read before is
	// taken for a mistake in the permissions, keeping the configuration in
	// effect. It ends so that removing the installation, whose Role goes with
	// it, cannot hold back a Gateway for good.
	forbiddenHold = 10 * time.Minute
	// maxRemembered bounds each table of definitionMemory.
	maxRemembered = 4096
)

// definitionMemory is what the reconciles of all Gateways share.
type definitionMemory struct {
	mu sync.Mutex
	// verdicts holds what was found in a ConfigMap's key, by the UID and
	// resourceVersion that fix its content.
	verdicts map[string]definitionVerdict
	// seen: read at least once. since: denied without a read in between.
	seen  map[string]bool
	since map[string]time.Time
	// problems is the last look at each Gateway's index.
	problems map[string]problemsLook
	looking  map[string]bool
}

type definitionVerdict struct {
	resolved dataplane.ResolvedDefinition
	reason   string
	detail   string
}

type problemsLook struct {
	at  time.Time
	out []string
}

// forget drops what was looked at for a Gateway gone.
func (m *definitionMemory) forget(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.problems, key)
}

func newDefinitionMemory() *definitionMemory {
	return &definitionMemory{verdicts: map[string]definitionVerdict{}, seen: map[string]bool{}, since: map[string]time.Time{}, problems: map[string]problemsLook{}, looking: map[string]bool{}}
}

func (m *definitionMemory) readOK(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.seen) >= maxRemembered {
		clear(m.seen)
	}
	m.seen[key] = true
	delete(m.since, key)
}

// hold says whether a denied read is to be taken as passing. Never for
// what was not read before: a tenant naming a definition on a Gateway with no
// installation would otherwise hold back every update of that Gateway.
func (m *definitionMemory) hold(key string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.seen[key] {
		return false
	}
	first, ok := m.since[key]
	if !ok {
		first = now
		m.since[key] = now
	}
	return now.Sub(first) < forbiddenHold
}

// kubeDefinitions resolves the definitions policies name for one Gateway,
// from ConfigMaps the Gateway's installation mounts. It reads with the
// control plane's own permissions, which the installation grants for those
// ConfigMaps only; there is no cache across reconciliations, so a ConfigMap
// is read as it is now.
type kubeDefinitions struct {
	ctx       context.Context
	log       logr.Logger
	reader    client.Reader
	namespace string
	gateway   string

	loaded bool
	// home is where the definitions are, from the index.
	home     string
	index    map[string]bool
	indexErr error
	// fixedErr: the provisioner could not say what the pods mount.
	fixedErr error
	resolved map[string]dataplane.ResolvedDefinition
	failed   map[string]error
	// unsettled is the first error that says nothing about the definitions
	// themselves (the API server unreachable, say).
	unsettled error
	// used: some policy named a definition, so the Gateway is looked at
	// again later, for the installation may mount others by then.
	used bool
	// read holds the ConfigMaps got so far, so that one is read once and
	// everything said of it is of the same content.
	read map[string]*corev1.ConfigMap
	// checker is the module's own check, nil where none is configured.
	checker *preflight.Checker
	memory  *definitionMemory
	// inEffect says whether a definition of this digest is in the snapshot
	// in effect.
	inEffect func(sha256 string) bool
}

// problem logs what happened and returns what may be shown.
func (d *kubeDefinitions) problem(reason, detail string) error {
	d.log.Info("interface definition unavailable", "reason", reason, "detail", detail)
	skip := dataplane.SkipUnavailable
	switch reason {
	case reasonNotJSON, reasonNotOpenAPI, reasonRefused, reasonTooLarge:
		skip = dataplane.SkipRefused
	case reasonNotChecked:
		skip = dataplane.SkipNotChecked
	}
	return &dataplane.DefinitionProblem{Reason: reason, Skip: skip}
}

// passing records an error that is not a verdict on the definitions.
func (d *kubeDefinitions) passing(what string, err error) error {
	if d.unsettled == nil {
		// Fixed text: this ends up in the Gateway's status, and the error
		// names the API server and the ConfigMap. The log has it.
		d.unsettled = errors.New("the control plane could not read the interface definitions; retrying")
	}
	return d.problem(reasonUnreadable, fmt.Sprintf("%s: %v", what, err))
}

// Unsettled implements the snapshot's check: a build with lookups that
// failed for a passing reason is not put into effect.
func (d *kubeDefinitions) Unsettled() error { return d.unsettled }

// fixIndex gives the index instead of reading it: with provisioning, the
// ConfigMaps of home that the Gateway's pods mount.
func (d *kubeDefinitions) fixIndex(home string, names []string) {
	d.loaded, d.home, d.index = true, home, map[string]bool{}
	for _, n := range names {
		d.index[n] = true
	}
}

// fixIndexError: what the pods mount could not be worked out; that says
// nothing of the definitions, and holds back only a build that asks for one.
func (d *kubeDefinitions) fixIndexError(err error) { d.fixedErr = err }

func (d *kubeDefinitions) loadIndex() {
	if d.loaded {
		return
	}
	d.loaded = true
	if d.fixedErr != nil {
		d.indexErr = d.passing("listing the definitions the proxies mount", d.fixedErr)
		return
	}
	name := d.gateway + DefinitionIndexSuffix
	// No such object can exist. Asked for, the API server's refusal would
	// read as a passing failure, retried for ever with every update held.
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		d.indexErr = d.problem(reasonNoIndex, fmt.Sprintf("%s/%s: %s", d.namespace, name, errs[0]))
		return
	}
	var idx corev1.ConfigMap
	key := d.namespace + "/" + name
	if err := d.get(client.ObjectKey{Namespace: d.namespace, Name: name}, &idx); err != nil {
		switch {
		case apierrors.IsForbidden(err) && d.memory.hold(key, time.Now()):
			d.indexErr = d.passing("reading the definition index", err)
		case apierrors.IsNotFound(err), apierrors.IsForbidden(err):
			d.indexErr = d.problem(reasonNoIndex, fmt.Sprintf("reading %s/%s: %v", d.namespace, name, err))
		default:
			d.indexErr = d.passing("reading the definition index", err)
		}
		return
	}
	d.memory.readOK(key)
	d.home = strings.TrimSpace(idx.Data["namespace"])
	if d.home == "" {
		d.home = d.namespace
	}
	if errs := validation.IsDNS1123Label(d.home); len(errs) > 0 {
		d.indexErr = d.problem(reasonBadIndex, fmt.Sprintf("%s/%s names namespace %q: %s", d.namespace, name, d.home, errs[0]))
		return
	}
	d.index = map[string]bool{}
	for _, cm := range strings.Split(idx.Data["configMaps"], "\n") {
		if cm = strings.TrimSpace(cm); cm != "" {
			d.index[cm] = true
		}
	}
}

// Resolve implements dataplane.Definitions. ref is "configmap/key".
func (d *kubeDefinitions) Resolve(ref string) (dataplane.ResolvedDefinition, error) {
	d.used = true
	return d.lookup(ref)
}

func (d *kubeDefinitions) lookup(ref string) (dataplane.ResolvedDefinition, error) {
	if r, ok := d.resolved[ref]; ok {
		return r, nil
	}
	if err, ok := d.failed[ref]; ok {
		return dataplane.ResolvedDefinition{}, err
	}
	r, err := d.resolve(ref)
	if err != nil {
		d.failed[ref] = err
		return r, err
	}
	d.resolved[ref] = r
	return r, nil
}

func (d *kubeDefinitions) resolve(ref string) (dataplane.ResolvedDefinition, error) {
	var none dataplane.ResolvedDefinition
	name, key, ok := strings.Cut(ref, "/")
	if !ok || name == "" || key == "" || strings.Contains(key, "/") || key == "." || key == ".." {
		return none, d.problem(reasonNotReference, ref)
	}
	d.loadIndex()
	if d.indexErr != nil {
		return none, d.indexErr
	}
	if !d.index[name] {
		return none, d.problem(reasonNotAvailable, fmt.Sprintf("%s is not in the index", name))
	}
	cm, err := d.configMap(name)
	if err != nil {
		return none, err
	}
	// Checked before anything else about the ConfigMap is looked at, so
	// that one not meant for this Gateway is reported like a missing one.
	gw := d.namespace + "/" + d.gateway
	if !slices.Contains(strings.Split(strings.ReplaceAll(cm.Annotations[DefinitionForAnnotation], " ", ""), ","), gw) {
		return none, d.problem(reasonNotAvailable, fmt.Sprintf("%s/%s does not name %s in %s", d.home, name, gw, DefinitionForAnnotation))
	}
	// Immutable, so that the file the proxies read is the content digested
	// here: a mutable one changes under them without the configuration
	// changing, or after it.
	if cm.Immutable == nil || !*cm.Immutable {
		return none, d.problem(reasonMutable, d.home+"/"+name)
	}
	// What is in the key cannot change without these changing too. Being a
	// write away for any tenant, parsing and digesting are not done again.
	memo := string(cm.UID) + "/" + cm.ResourceVersion + "/" + key
	d.memory.mu.Lock()
	v, known := d.memory.verdicts[memo]
	d.memory.mu.Unlock()
	if !known || cm.UID == "" {
		var remember bool
		v, remember = d.judge(cm, name, key)
		if remember {
			d.memory.mu.Lock()
			if len(d.memory.verdicts) >= maxRemembered {
				clear(d.memory.verdicts)
			}
			d.memory.verdicts[memo] = v
			d.memory.mu.Unlock()
		}
	}
	// A caller going away says nothing of the definition.
	if v.reason == reasonNotChecked {
		if d.ctx.Err() != nil {
			return none, d.passing("checking a definition", errors.New(v.detail))
		}
		// The tool's trouble says nothing of this content: proxies already
		// run it. Held to it, and not by failing the build, which would stop
		// every other update for as long as the tool is broken.
		if d.inEffect != nil && d.inEffect(v.resolved.SHA256) {
			d.log.Info("interface definition not checked; it is the one in effect, so it stays", "ref", ref, "detail", v.detail)
			return v.resolved, nil
		}
	}
	if v.reason != "" {
		return none, d.problem(v.reason, ref+": "+v.detail)
	}
	return v.resolved, nil
}

// judge says what is in a key, and whether that will stay true.
func (d *kubeDefinitions) judge(cm *corev1.ConfigMap, name, key string) (definitionVerdict, bool) {
	var data []byte
	if v, ok := cm.Data[key]; ok {
		data = []byte(v)
	} else if v, ok := cm.BinaryData[key]; ok {
		data = v
	} else {
		return definitionVerdict{reason: reasonNoKey}, true
	}
	if len(data) > maxDefinition {
		return definitionVerdict{reason: reasonTooLarge}, true
	}
	if !json.Valid(data) {
		return definitionVerdict{reason: reasonNotJSON}, true
	}
	if detail := dataplane.OpenAPIProblem(data); detail != "" {
		return definitionVerdict{reason: reasonNotOpenAPI, detail: detail}, true
	}
	sum := sha256.Sum256(data)
	resolved := dataplane.ResolvedDefinition{Path: path.Join(DefinitionDir, name, key), SHA256: hex.EncodeToString(sum[:])}
	if d.checker != nil {
		switch verdict, detail := d.checker.Check(d.ctx, data); verdict {
		case preflight.Passed:
		case preflight.Refused:
			return definitionVerdict{reason: reasonRefused, detail: detail}, false
		default:
			// The route goes without the context layer: delivered unchecked,
			// this definition could hold back every update of the Gateway.
			// Asked again soon.
			return definitionVerdict{reason: reasonNotChecked, detail: detail, resolved: resolved}, false
		}
	}
	return definitionVerdict{resolved: resolved}, true
}

func (d *kubeDefinitions) configMap(name string) (*corev1.ConfigMap, error) {
	if cm, ok := d.read[name]; ok {
		return cm, nil
	}
	// The index is free text where it is not written by the chart. A name no
	// object can have is not asked for: the refusal would read as passing.
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return nil, d.problem(reasonNotAvailable, fmt.Sprintf("the index lists %q: %s", name, errs[0]))
	}
	key := d.home + "/" + name
	var cm corev1.ConfigMap
	if err := d.get(client.ObjectKey{Namespace: d.home, Name: name}, &cm); err != nil {
		switch {
		case apierrors.IsForbidden(err) && d.memory.hold(key, time.Now()):
			return nil, d.passing("reading a definition", err)
		case apierrors.IsNotFound(err), apierrors.IsForbidden(err):
			return nil, d.problem(reasonNotAvailable, fmt.Sprintf("reading %s: %v", key, err))
		}
		return nil, d.passing("reading a definition", err)
	}
	d.memory.readOK(key)
	d.read[name] = &cm
	return &cm, nil
}

func (d *kubeDefinitions) get(key client.ObjectKey, into client.Object) error {
	ctx, cancel := context.WithTimeout(d.ctx, readTimeout)
	defer cancel()
	return d.reader.Get(ctx, key, into)
}

// indexProblems says what the last look at a Gateway's index found, and starts
// another when that is old. Looks take their own time, up to many reads and
// checks, so the reconcile that wants the answer does not wait for one: its
// result comes with the next, asked for if it differs. This goes to the
// Gateway's status, which is the platform's: a tenant's first reference to a
// bad one should not be how its owner finds out.
func (r *Reconciler) indexProblems(namespace, gateway string) []string {
	m := r.definitionMemory()
	gw := storeKey(namespace, gateway)
	m.mu.Lock()
	defer m.mu.Unlock()
	last := m.problems[gw]
	if time.Since(last.at) >= problemsEvery && !m.looking[gw] {
		if len(m.problems) >= maxRemembered {
			clear(m.problems)
		}
		m.looking[gw] = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), lookBudget)
			defer cancel()
			out := r.definitions(ctx, namespace, gateway).look()
			m.mu.Lock()
			m.problems[gw] = problemsLook{time.Now(), out}
			delete(m.looking, gw)
			m.mu.Unlock()
			if !slices.Equal(out, last.out) && r.recheck != nil {
				r.recheck(storeKey(namespace, gateway))
			}
		}()
	}
	return last.out
}

// look checks every definition the index lists, used or not, and says what is
// wrong with them. Passing failures say nothing about a definition and are
// left out, so that the status does not flap with them. It says how many of
// each kind: which ones are in the log, for the names are of the platform's
// objects and more people read a status than a log.
func (d *kubeDefinitions) look() []string {
	d.loadIndex()
	if d.indexErr != nil {
		var p *dataplane.DefinitionProblem
		if errors.As(d.indexErr, &p) && p.Reason == reasonBadIndex {
			return []string{"interface definitions: " + p.Reason}
		}
		return nil
	}
	var out []string
	counts := map[string]int{}
	say := func(_ string, err error) {
		var p *dataplane.DefinitionProblem
		if errors.As(err, &p) && p.Reason != reasonUnreadable {
			counts[p.Reason]++
		}
	}
	names := slices.Sorted(maps.Keys(d.index))
	if len(names) > maxCheckedDefinitions {
		out = append(out, fmt.Sprintf("interface definitions: only the first %d ConfigMaps of the index were checked", maxCheckedDefinitions))
		names = names[:maxCheckedDefinitions]
	}
	for _, name := range names {
		if d.ctx.Err() != nil {
			out = append(out, "interface definitions: not all of the index could be checked in time")
			break
		}
		cm, err := d.configMap(name)
		if err != nil {
			say(name, err)
			continue
		}
		keys := slices.Collect(maps.Keys(cm.Data))
		keys = slices.AppendSeq(keys, maps.Keys(cm.BinaryData))
		slices.Sort(keys)
		for _, key := range slices.Compact(keys) {
			if _, err := d.lookup(name + "/" + key); err != nil {
				say(name+"/"+key, err)
			}
		}
	}
	for _, reason := range slices.Sorted(maps.Keys(counts)) {
		out = append(out, fmt.Sprintf("interface definitions: %d listed with this problem (names in the log): %s", counts[reason], reason))
	}
	return out
}

func (r *Reconciler) snapshotHolds(key, digest string) bool {
	if r.Store == nil {
		return false
	}
	snap := r.Store.Get(key)
	if snap == nil {
		return false
	}
	for _, route := range snap.Routes {
		if route.WAF != nil && route.WAF.Engine != nil && route.WAF.Engine.Context != nil && route.WAF.Engine.Context.SHA256 == digest {
			return true
		}
	}
	return false
}

func (r *Reconciler) definitionMemory() *definitionMemory {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.defMemory == nil {
		r.defMemory = newDefinitionMemory()
	}
	return r.defMemory
}

func (r *Reconciler) definitions(ctx context.Context, namespace, gateway string) *kubeDefinitions {
	reader := r.Reader
	if reader == nil {
		reader = r.Client
	}
	return &kubeDefinitions{ctx: ctx, log: log.FromContext(ctx).WithValues("gateway", namespace+"/"+gateway), reader: reader, namespace: namespace, gateway: gateway,
		resolved: map[string]dataplane.ResolvedDefinition{}, failed: map[string]error{}, read: map[string]*corev1.ConfigMap{}, checker: r.Preflight, memory: r.definitionMemory(),
		inEffect: func(digest string) bool { return r.snapshotHolds(storeKey(namespace, gateway), digest) }}
}
