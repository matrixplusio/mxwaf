// Package filemode runs the control plane from a configuration file instead
// of a Kubernetes cluster: it reads the file, builds a snapshot for each
// gateway in it, delivers them, and does it again whenever the file changes.
//
// Whoever can write the file controls every route and policy of every
// gateway in it. There is no access control here beyond the file's own
// permissions; protect it accordingly.
package filemode

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// Runner watches one configuration file.
type Runner struct {
	Path  string
	Rules []dataplane.RuleFile
	// Events is where the WAF module writes decision events.
	Events dataplane.Events
	// Check says whether a snapshot would be delivered; every gateway of a
	// file is checked before any is delivered. Publish delivers a gateway's
	// snapshot. Remove is told about a gateway the file no longer has.
	Check   func(*snapshot.Snapshot) error
	Publish func(context.Context, *snapshot.Snapshot) error
	Remove  func(gateway string)
	// Interval between checks of the file; zero means two seconds.
	Interval time.Duration
	// AllowDegraded applies a file even when some routes would not get the
	// policy written for them (degraded, uninspected or unavailable). Off, such a file is
	// refused like any other mistake: in a file the mistake is the
	// operator's own, and the place to fix it.
	AllowDegraded bool
	Log           *slog.Logger
	// Preflight, if set, checks definitions with the module's own code.
	Preflight *preflight.Checker
	// HistoryDir keeps the files Write replaced, the last HistoryKeep of
	// them (50 when zero); empty keeps none and Write refuses to run, since
	// a change made through the API could then not be taken back.
	HistoryDir  string
	HistoryKeep int
	// UploadDir is where the management API keeps the files it was given
	// (certificates, CAs): the only paths a file written through the API
	// may name besides those the file in effect already names.
	UploadDir string
	// Appearance, if set, gives the block page's look, read at every check:
	// a changed look is a change to deliver even when the file is the same.
	Appearance func() appearance.Settings
	// Traffic, if set, gives the traffic statistics' settings, nil when
	// they are off, read at every check like Appearance: turned on or off,
	// the gateways are built again.
	Traffic func() *dataplane.Traffic
	// AccessLogService sends every gateway's access log to this control
	// plane (envoycfg.Operations.AccessLogService). Set at build time, never
	// in the file's model: it is no setting of the file, and the comparison
	// of a write with the file in effect must not see it.
	AccessLogService bool
	// AccessLogHeaders, if set with AccessLogService, gives the request
	// headers the gateways send with their entries, read at every check like
	// Appearance: a changed list is a change to deliver.
	AccessLogHeaders func() []string

	mu      sync.Mutex
	applied [sha256.Size]byte
	have    bool
	// refused is the content last refused, so that a file left broken is
	// reported once rather than at every check.
	refused     [sha256.Size]byte
	haveRefused bool
	// refusedAllow is AllowDegraded at the time of the refusal: the same
	// content may be acceptable under another setting.
	refusedAllow bool
	status       Status
	// definitions and unpinned spare the polls: the files are read again
	// when they change, and a warning is given when it starts to apply.
	definitions fileconfig.DefinitionCache
	unpinned    map[string]bool

	// effect is what the proxies were handed, gateway by gateway, under a
	// lock of its own: readers must not wait for a whole check of the file.
	effectMu sync.Mutex
	effect   map[string]Applied
	problem  string
	// effectFiles are the files gateways may be on: the last one delivered
	// in full, and any whose delivery failed halfway since. Uploads they
	// name are not deleted.
	effectFiles [][]byte
	// trafficOn is whether the gateways delivered last keep traffic
	// statistics.
	trafficOn bool
}

// TrafficInEffect says whether the gateways in effect keep traffic
// statistics: the switch may be on and not yet built, or on with no key.
func (r *Runner) TrafficInEffect() bool {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	return r.trafficOn
}

// Applied is one gateway in effect: as read from the file and as built.
// Both are shared and must not be modified.
type Applied struct {
	Gateway  fileconfig.Gateway
	Snapshot *snapshot.Snapshot
}

// Current returns the gateways handed to the proxies, by name: a gateway
// whose delivery failed shows what it had before, one delivered before
// another's failed shows the new configuration. Handed over means put into
// the xDS cache, not acknowledged by a proxy.
func (r *Runner) Current() []Applied {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	out := make([]Applied, 0, len(r.effect))
	for _, name := range sortedKeys(r.effect) {
		out = append(out, r.effect[name])
	}
	return out
}

func (r *Runner) delivered(a Applied) {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	if r.effect == nil {
		r.effect = map[string]Applied{}
	}
	r.effect[a.Gateway.Model.Name] = a
}

func (r *Runner) removed(name string) {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	delete(r.effect, name)
}

// Status says what is in effect and what went wrong last.
type Status struct {
	// Applied is when the configuration in effect was read; zero if none is.
	Applied time.Time
	// Gateways in effect, sorted.
	Gateways []string
	// LastError is the last refusal or failure, empty after a success. A
	// refused file leaves the previous configuration in effect.
	LastError string
	// Refusals counts files refused, each distinct content once, and failed
	// deliveries, since start.
	Refusals int
}

// Status returns a copy of the current status.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	s.Gateways = slices.Clone(s.Gateways)
	return s
}

// ErrUnchanged is returned by Sync when the file is the one already in
// effect, or the one already refused.
var ErrUnchanged = errors.New("unchanged")

// minInterval keeps a tiny -interval from turning the loop into a busy one
// that rereads a file of up to 16 MiB without pause.
const minInterval = 100 * time.Millisecond

// Sync reads the file and puts it into effect if it changed.
//
// The file is applied as a whole or not at all: every gateway in it is built
// before any is delivered, and if one fails nothing changes. A gateway is
// never left half on the old file and half on the new one.
func (r *Runner) Sync(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.syncLocked(ctx)
}

// syncLocked is Sync with r.mu held.
func (r *Runner) syncLocked(ctx context.Context) error {
	err := r.sync(ctx)
	switch {
	case errors.Is(err, ErrUnchanged):
	case err != nil:
		r.status.LastError = err.Error()
		r.status.Refusals++
	default:
		r.status.LastError = ""
	}
	r.effectMu.Lock()
	r.problem = r.status.LastError
	r.effectMu.Unlock()
	return err
}

// Problem is the last refusal or failure, empty when the file as it is
// now is the one in effect; without waiting for a check under way.
func (r *Runner) Problem() string {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	return r.problem
}

// LookLeftOut names the gateways in effect that run without the block page
// look they were given, their WAF configuration not being valid with it.
func (r *Runner) LookLeftOut() []string {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	var out []string
	for _, name := range sortedKeys(r.effect) {
		if s := r.effect[name].Snapshot; s != nil && s.AppearanceLeftOut {
			out = append(out, name)
		}
	}
	return out
}

// Effect is Current and Problem taken together, so that they agree.
func (r *Runner) Effect() ([]Applied, string) {
	r.effectMu.Lock()
	defer r.effectMu.Unlock()
	out := make([]Applied, 0, len(r.effect))
	for _, name := range sortedKeys(r.effect) {
		out = append(out, r.effect[name])
	}
	return out, r.problem
}

// readFile reads the configuration file as it is now.
func (r *Runner) readFile() ([]byte, error) {
	// A regular file only: opening a FIFO would block, with the lock held.
	info, err := os.Stat(r.Path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", r.Path)
	}
	f, err := os.Open(r.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// One byte past the limit, so that an oversized file is refused by the
	// parser rather than silently cut.
	return io.ReadAll(io.LimitReader(f, fileconfig.MaxSize+1))
}

// loaded is a configuration read with what it names: the certificates and
// definition files, and the digest of all of it.
type loaded struct {
	gateways          []fileconfig.Gateway
	sum               [sha256.Size]byte
	parseErr, loadErr error
	unpinned          map[string]bool
	look              appearance.Settings
	events            dataplane.Events
	headers           []string
}

func (r *Runner) load(ctx context.Context, data []byte, quiet bool) loaded {
	// The certificate files are part of the configuration: a renewed
	// certificate is a change to deliver even when this file is the same.
	gateways, parseErr := fileconfig.Parse(data)
	h := sha256.New()
	h.Write(data)
	var look appearance.Settings
	if r.Appearance != nil {
		look = r.Appearance()
	}
	// After a separator no configuration byte can be confused with.
	h.Write([]byte{0})
	h.Write(appearance.Encode(look))
	events := r.Events
	if r.Traffic != nil {
		events.Traffic = r.Traffic()
	}
	if t := events.Traffic; t != nil {
		// The key is in the digest too: a new one is a change to deliver.
		fmt.Fprintf(h, "|traffic|%d|%d|", t.RoutesMax, t.PartBytes)
		h.Write(t.Key)
	}
	var headers []string
	if r.AccessLogService && r.AccessLogHeaders != nil {
		headers = r.AccessLogHeaders()
		fmt.Fprintf(h, "|access-log|%d|", len(headers))
		for _, name := range headers {
			fmt.Fprintf(h, "%s\x00", name)
		}
	}
	var loadErr error
	unpinned := map[string]bool{}
	for i := range gateways {
		if loadErr == nil {
			if err := fileconfig.LoadSecrets(&gateways[i]); err != nil {
				loadErr = fmt.Errorf("gateway %s: %w", gateways[i].Model.Name, err)
			}
		}
		for _, s := range gateways[i].Model.Secrets {
			h.Write(s.CertPEM)
			h.Write(s.KeyPEM)
		}
		// And a backend's CA, sent inline: a renewed CA file is a change.
		fileconfig.EachBackend(&gateways[i], func(b *envoycfg.Backend) {
			if b.TLS != nil {
				h.Write(b.TLS.CAPEM)
				h.Write([]byte(b.TLS.CAFile))
			}
		})
		// The same for the definition files the policies name.
		for _, path := range fileconfig.ReadDefinitions(ctx, &gateways[i], &r.definitions, r.Preflight) {
			key := gateways[i].Model.Name + "\x00" + path
			if !quiet && !r.unpinned[key] {
				r.log().Warn("interface definition not readable here; its content is not pinned", "gateway", gateways[i].Model.Name, "path", path)
			}
			unpinned[key] = true
		}
		for _, path := range slices.Sorted(maps.Keys(gateways[i].Definitions)) {
			d := gateways[i].Definitions[path]
			fmt.Fprintf(h, "%s\x00%s\x00%s\x00", path, d.SHA256, d.Problem)
		}
	}
	if loadErr != nil {
		// What could not be read is not in the digest; its message stands
		// in, so that the same failure is reported once.
		h.Write([]byte(loadErr.Error()))
	}
	out := loaded{gateways: gateways, parseErr: parseErr, loadErr: loadErr, unpinned: unpinned, look: look, events: events, headers: headers}
	h.Sum(out.sum[:0])
	return out
}

// build makes and checks every gateway's snapshot, delivering none.
func (r *Runner) build(gateways []fileconfig.Gateway, look appearance.Settings, events dataplane.Events, headers []string, quiet bool) (map[string]*snapshot.Snapshot, map[string]fileconfig.Gateway, error) {
	next := make(map[string]*snapshot.Snapshot, len(gateways))
	models := make(map[string]fileconfig.Gateway, len(gateways))
	for _, g := range gateways {
		models[g.Model.Name] = g
		in := snapshot.FromFile(g, r.Rules)
		in.Events = events
		if r.AccessLogService {
			// A copy: the model is shared with what is in effect.
			var o envoycfg.Operations
			if in.Gateway.Operations != nil {
				o = *in.Gateway.Operations
			}
			o.AccessLogService = true
			o.AccessLogHeaders = headers
			in.Gateway.Operations = &o
		}
		// One operator wrote the whole file: there are no tenants to keep apart.
		in.NamespaceWAFQuota = snapshot.MaxGatewayWAFText
		in.Appearance = look
		snap, err := snapshot.Build(in)
		// A look is never worth a gateway that stops taking the file: when
		// its WAF text is what failed, built again without the look, as the
		// Kubernetes edition does.
		if err != nil && !look.IsZero() && strings.Contains(err.Error(), envoycfg.ProblemWAFText) {
			plain := in
			plain.Appearance = appearance.Settings{}
			if snap2, err2 := snapshot.Build(plain); err2 == nil {
				snap2.AppearanceLeftOut = true
				if !quiet {
					r.log().Warn("the block page look is left out: with it the gateway's WAF configuration is not valid", "gateway", g.Model.Name)
				}
				snap, err = snap2, nil
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("gateway %s: %w", g.Model.Name, err)
		}
		if !quiet {
			for _, route := range sortedKeys(snap.Routes) {
				if notes := snap.Routes[route].Notes; len(notes) > 0 {
					r.log().Warn("route", "gateway", g.Model.Name, "route", route, "notes", notes)
				}
			}
		}
		if !r.AllowDegraded {
			for _, route := range sortedKeys(snap.Routes) {
				if s := snap.Routes[route]; s.State != snapshot.Applied {
					return nil, nil, fmt.Errorf("gateway %s: route %s would be %s: %v", g.Model.Name, route, s.State, s.Reasons)
				}
			}
		}
		if r.Check != nil {
			if err := r.Check(snap); err != nil {
				return nil, nil, fmt.Errorf("gateway %s: %w", g.Model.Name, err)
			}
		}
		next[g.Model.Name] = snap
	}
	return next, models, nil
}

// checkData puts a configuration through everything Sync does before it
// delivers: parsing, reading what it names, building and the xDS check.
func (r *Runner) checkData(ctx context.Context, data []byte) error {
	l := r.load(ctx, data, true)
	if l.parseErr != nil {
		return l.parseErr
	}
	if l.loadErr != nil {
		return l.loadErr
	}
	_, _, err := r.build(l.gateways, l.look, l.events, l.headers, true)
	return err
}

func (r *Runner) sync(ctx context.Context) error {
	data, err := r.readFile()
	if err != nil {
		return err
	}
	l := r.load(ctx, data, false)
	r.unpinned = l.unpinned
	sum := l.sum
	if r.have && sum == r.applied {
		// The file in effect, perhaps put back after a refused one: the
		// refusal no longer says anything about the file as it is.
		r.status.LastError = ""
		return ErrUnchanged
	}
	if r.haveRefused && sum == r.refused && r.refusedAllow == r.AllowDegraded {
		return ErrUnchanged
	}
	refuse := func(err error) error {
		r.refused, r.haveRefused, r.refusedAllow = sum, true, r.AllowDegraded
		return err
	}
	if l.parseErr != nil {
		return refuse(l.parseErr)
	}
	if l.loadErr != nil {
		return refuse(l.loadErr)
	}
	next, models, err := r.build(l.gateways, l.look, l.events, l.headers, false)
	if err != nil {
		return refuse(err)
	}

	// Everything has been checked; delivery itself should not fail. If it
	// does, some gateways may already be on the new file. Nothing is then
	// marked as applied, not even the file that was in effect before, so
	// that the next check delivers in full whatever the file says by then,
	// including the old content put back.
	for _, name := range sortedKeys(next) {
		snap := next[name]
		if err := r.Publish(ctx, snap); err != nil {
			r.have = false
			r.effectMu.Lock()
			if len(r.effectFiles) < 8 {
				r.effectFiles = append(r.effectFiles, data)
			}
			r.effectMu.Unlock()
			return fmt.Errorf("delivering gateway %s: %w", name, err)
		}
		r.delivered(Applied{Gateway: models[name], Snapshot: snap})
		for _, route := range sortedKeys(snap.Routes) {
			if s := snap.Routes[route]; s.State != snapshot.Applied {
				r.log().Warn("route not as configured", "gateway", name, "route", route, "state", s.State.String(), "reasons", s.Reasons)
			}
		}
	}
	// By what was delivered, not by the last complete file: a delivery that
	// failed halfway may have handed over gateways this file no longer has.
	inEffect, _ := r.Effect()
	for _, a := range inEffect {
		if name := a.Gateway.Model.Name; next[name] == nil {
			if r.Remove != nil {
				r.Remove(name)
			}
			r.removed(name)
		}
	}
	r.applied, r.have = sum, true
	r.effectMu.Lock()
	r.effectFiles = [][]byte{data}
	r.trafficOn = l.events.Traffic != nil
	r.effectMu.Unlock()
	r.status.Applied = time.Now()
	r.status.Gateways = sortedKeys(next)
	r.log().Info("configuration applied", "gateways", r.status.Gateways)
	return nil
}

// Run checks the file until ctx ends. A refused or failed check is logged
// and the configuration in effect stays; the next change of the file is
// tried again.
func (r *Runner) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	interval = max(interval, minInterval)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := r.Sync(ctx); err != nil && !errors.Is(err, ErrUnchanged) {
			r.log().Error("configuration not applied; the previous one stays in effect", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *Runner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
