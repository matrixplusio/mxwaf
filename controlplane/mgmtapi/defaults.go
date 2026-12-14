package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/defaults"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// The installation's defaults (docs/design/management-api.md, "Defaults"):
// the layer under every WAF policy and the trusted proxies of Gateways
// without their own. Read by the platform's readers; changed by global
// administrator accounts only, after a preview of what changes where, and a
// change that relaxes takes a confirmation and a reason.

// DefaultsStore keeps the installation's defaults.
type DefaultsStore interface {
	// Get gives the settings and the version they were read at.
	Get(ctx context.Context) (defaults.Settings, string, error)
	// History gives the last changes, newest first.
	History(ctx context.Context) ([]defaults.Revision, error)
	// Put stores s over the version given, rev first in the history, and
	// gives the new version.
	Put(ctx context.Context, s defaults.Settings, version string, rev defaults.Revision) (string, error)
	// Where names the ConfigMap, namespace/name.
	Where() string
}

// KubeDefaults keeps the settings in one ConfigMap of the control plane's
// namespace, as KubeAppearance does the page look.
type KubeDefaults struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

// Where implements DefaultsStore.
func (k *KubeDefaults) Where() string { return k.Namespace + "/" + k.Name }

func (k *KubeDefaults) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := k.Reader.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: k.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrSettingsMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get implements DefaultsStore.
func (k *KubeDefaults) Get(ctx context.Context) (defaults.Settings, string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return defaults.Settings{}, "", err
	}
	raw := cm.Data[defaults.Key]
	if raw == "" {
		return defaults.Settings{}, cm.ResourceVersion, nil
	}
	s, err := defaults.Parse([]byte(raw))
	if err != nil {
		return defaults.Settings{}, cm.ResourceVersion, ErrSettingsUnreadable
	}
	return s, cm.ResourceVersion, nil
}

// History implements DefaultsStore.
func (k *KubeDefaults) History(ctx context.Context) ([]defaults.Revision, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return nil, err
	}
	return defaults.ParseHistory([]byte(cm.Data[defaults.HistoryKey])), nil
}

// Put implements DefaultsStore, over the version given only.
func (k *KubeDefaults) Put(ctx context.Context, s defaults.Settings, version string, rev defaults.Revision) (string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return "", err
	}
	if cm.ResourceVersion != version {
		return "", ErrSettingsConflict
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	if b := defaults.Encode(s); b == nil {
		delete(cm.Data, defaults.Key)
	} else {
		cm.Data[defaults.Key] = string(b)
	}
	cm.Data[defaults.HistoryKey] = string(defaults.AddHistory(defaults.ParseHistory([]byte(cm.Data[defaults.HistoryKey])), rev))
	if err := k.Writer.Update(ctx, cm); err != nil {
		switch {
		case apierrors.IsConflict(err):
			return "", ErrSettingsConflict
		case apierrors.IsNotFound(err):
			return "", ErrSettingsMissing
		}
		return "", err
	}
	return cm.ResourceVersion, nil
}

const (
	defaultsResource = "settings/defaults"
	// maxAffectedSample bounds the names a preview lists per field.
	maxAffectedSample = 20
	// maxFlaggedRoutes bounds the routes whose flagged requests a preview
	// counts.
	maxFlaggedRoutes = 5000
	flaggedWindow    = 24 * time.Hour
)

type defaultsLimits struct {
	MinInspectBodyBytes int64 `json:"minInspectBodyBytes"`
	MaxInspectBodyBytes int64 `json:"maxInspectBodyBytes"`
	MaxTrustedProxies   int   `json:"maxTrustedProxies"`
}

type defaultsView struct {
	Settings defaults.Settings `json:"settings"`
	// BuiltIn are the values an unset field leaves.
	BuiltIn  defaults.Settings `json:"builtIn"`
	Warnings []string          `json:"warnings"`
	Limits   defaultsLimits    `json:"limits"`
	// ResourceVersion is what a write names, as last read; empty when the
	// ConfigMap is missing.
	ResourceVersion string `json:"resourceVersion"`
	ConfigMap       string `json:"configMap"`
	// Problem is missing or unreadable when the settings shown are not
	// what is stored.
	Problem string `json:"problem,omitempty"`
	// History is the last changes, newest first, each with the settings
	// before it, to go back to; for global administrator accounts only.
	History []defaults.Revision `json:"history"`
}

func builtInDefaults() defaults.Settings {
	b := policy.WAFSpec{}.WithDefaults()
	return defaults.Settings{Mode: titled(b.Mode.String()), Level: titled(b.Level.String()), InspectBodyBytes: b.InspectBodyBytes}
}

func titled(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func defaultsLimitsOf() defaultsLimits {
	return defaultsLimits{MinInspectBodyBytes: defaults.MinInspectBodyBytes, MaxInspectBodyBytes: defaults.MaxInspectBodyBytes, MaxTrustedProxies: defaults.MaxTrustedProxies}
}

func (s *server) defaultsReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Defaults == nil {
		problem(w, r, http.StatusServiceUnavailable, "the installation keeps no defaults")
		return false
	}
	return true
}

// getDefaults is GET /settings/defaults.
func (s *server) getDefaults(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) || !s.defaultsReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	v := defaultsView{BuiltIn: builtInDefaults(), Limits: defaultsLimitsOf(), ConfigMap: s.cfg.Defaults.Where(), Warnings: []string{}}
	var err error
	v.Settings, v.ResourceVersion, err = s.cfg.Defaults.Get(ctx)
	switch {
	case errors.Is(err, ErrSettingsMissing):
		v.Problem = "missing"
	case errors.Is(err, ErrSettingsUnreadable):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the defaults", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	v.Warnings = append(v.Warnings, v.Settings.Warnings()...)
	v.History = []defaults.Revision{}
	// Who changed what, and when, is the audit log's to tell: global
	// administrator accounts, who also restore from it, see the history.
	if a, ok := accountOf(r); ok && a.GlobalAdmin() && v.Problem != "missing" {
		if h, err := s.cfg.Defaults.History(ctx); err == nil && h != nil {
			v.History = h
		}
	}
	writeJSON(w, http.StatusOK, v)
}

type affected struct {
	// Count is how many routes (or Gateways, for trusted proxies) end up
	// with another value; Sample names the first of them.
	Count  int      `json:"count"`
	Sample []string `json:"sample"`
}

type defaultsPreview struct {
	Changes  []defaults.Change `json:"changes"`
	Warnings []string          `json:"warnings"`
	Relaxes  bool              `json:"relaxes"`
	// Affected is by field changed.
	Affected map[string]*affected `json:"affected"`
	// Flagged counts, when the mode goes to Block, the requests of the last
	// day that those routes flagged and let through: what Block would have
	// stopped. Nil when not counted.
	Flagged *flaggedCount `json:"flagged,omitempty"`
	// Partial says some Gateway's configuration is not built yet, so the
	// counts may be short.
	Partial bool `json:"partial"`
	// Reconnects says listeners are replaced: connections of the Gateways
	// counted under trustedProxies are drained.
	Reconnects bool `json:"reconnects"`
}

type flaggedCount struct {
	Requests int64 `json:"requests"`
	// Complete is false when only the busiest routes were counted, or the
	// event store could not be asked.
	Complete bool `json:"complete"`
}

// preview works out what changes where if after replaced before.
func (s *server) preview(r *http.Request, before, after defaults.Settings) (defaultsPreview, error) {
	p := defaultsPreview{Changes: defaults.Changes(before, after), Warnings: after.Warnings(), Affected: map[string]*affected{}}
	if p.Changes == nil {
		p.Changes = []defaults.Change{}
	}
	if p.Warnings == nil {
		p.Warnings = []string{}
	}
	p.Relaxes = defaults.Relaxing(p.Changes)
	changed := map[string]bool{}
	for _, c := range p.Changes {
		if c.Field != "trustedProxies" && !changed[c.Field] && !changed["mode"] && !changed["level"] && !changed["inspectBodyBytes"] {
			// Not counted below: they belong to no route of a tenant (review L-5).
			p.Warnings = append(p.Warnings, "each Gateway's challenge and waiting-room routes follow these values too, and are not counted here")
		}
		changed[c.Field] = true
		if p.Affected[c.Field] == nil {
			p.Affected[c.Field] = &affected{Sample: []string{}}
		}
	}
	if len(changed) == 0 {
		return p, nil
	}
	if s.cfg.Snapshots == nil {
		p.Partial = true
		return p, nil
	}
	gws, err := s.ours(r)
	if err != nil {
		return p, err
	}
	next := after.WAF().WithDefaults()
	nextProxies := after.Proxies()
	add := func(field, name string) {
		a := p.Affected[field]
		a.Count++
		if len(a.Sample) < maxAffectedSample {
			a.Sample = append(a.Sample, name)
		}
	}
	toBlock := map[string]bool{}
	// counted is by field and route: a route on several Gateways is judged
	// on each, as each may give it another value, and counted once when any
	// changes (review M-2).
	counted := map[string]map[string]bool{}
	slices.SortFunc(gws, func(a, b gatewayv1.Gateway) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	for _, g := range gws {
		snap := s.cfg.Snapshots.Snapshot(g.Namespace, g.Name)
		if snap == nil {
			p.Partial = true
			continue
		}
		if _, own := g.Annotations[v1alpha1.AnnotationTrustedProxies]; changed["trustedProxies"] && !own && !slices.Equal(snap.TrustedProxies, nextProxies) {
			add("trustedProxies", g.Namespace+"/"+g.Name)
			p.Reconnects = true
		}
		for _, rt := range sortedRoutes(snap) {
			key := rt.Owner.String()
			if rt.Spec.Mode == policy.ModeUnset {
				continue
			}
			for _, f := range []string{"mode", "level", "inspectBodyBytes"} {
				if !changed[f] || counted[f][key] || !inherits(rt, f) || !wafChanges(rt.Spec, next, f) {
					continue
				}
				if counted[f] == nil {
					counted[f] = map[string]bool{}
				}
				counted[f][key] = true
				add(f, key)
				if f == "mode" && next.Mode == policy.ModeBlock {
					toBlock[key] = true
				}
			}
		}
	}
	if len(toBlock) > 0 {
		p.Flagged = s.flagged(r.Context(), toBlock)
	}
	return p, nil
}

// inherits says the route's field is set by no policy of its own chain.
func inherits(rt snapshot.Route, field string) bool {
	o, set := rt.Origins[field]
	return !set || o == policy.OriginPlatform
}

// wafChanges says whether a route inheriting field gets another value from
// next, as the merge would give it: the inspection limit stays clamped to
// the route's body limit.
func wafChanges(now, next policy.WAFSpec, field string) bool {
	switch field {
	case "mode":
		return now.Mode != next.Mode
	case "level":
		return now.Level != next.Level
	case "inspectBodyBytes":
		v := next.InspectBodyBytes
		if now.MaxBodyBytes > 0 {
			v = min(v, now.MaxBodyBytes)
		}
		return now.InspectBodyBytes != v
	}
	return false
}

// sortedRoutes are a snapshot's routes of owners it serves, in name order.
func sortedRoutes(snap *snapshot.Snapshot) []snapshot.Route {
	served := map[policy.ObjectRef]bool{}
	for _, a := range snap.Attachments {
		served[a.Route] = true
	}
	names := make([]string, 0, len(snap.Routes))
	for n, rt := range snap.Routes {
		if served[rt.Owner] {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	out := make([]snapshot.Route, len(names))
	for i, n := range names {
		out[i] = snap.Routes[n]
	}
	return out
}

// FlaggedCounter is what the event store answers for the preview.
type FlaggedCounter interface {
	FlaggedByRoute(ctx context.Context, since, until time.Time, limit int) (map[string]int64, bool, error)
}

func (s *server) flagged(ctx context.Context, routes map[string]bool) *flaggedCount {
	fc, ok := s.cfg.Events.(FlaggedCounter)
	if !ok || s.cfg.Events == nil {
		// No event store to ask: not counted, rather than counted as none.
		return nil
	}
	now := time.Now()
	counts, full, err := fc.FlaggedByRoute(ctx, now.Add(-flaggedWindow), now, maxFlaggedRoutes)
	if err != nil {
		s.cfg.Log.Error(err, "counting flagged requests for the defaults preview")
		return &flaggedCount{}
	}
	out := &flaggedCount{Complete: full}
	for k, n := range counts {
		if routes[k] {
			out.Requests += n
		}
	}
	return out
}

type defaultsWrite struct {
	Settings        defaults.Settings `json:"settings"`
	ResourceVersion string            `json:"resourceVersion"`
	// ConfirmRelax and Reason are required when a change relaxes.
	ConfirmRelax bool   `json:"confirmRelax"`
	Reason       string `json:"reason"`
}

// previewDefaults is POST /settings/defaults/preview: what the settings in
// the body would change, against those stored; nothing is written or
// recorded.
func (s *server) previewDefaults(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) || !s.defaultsReady(w, r) {
		return
	}
	var body struct {
		Settings defaults.Settings `json:"settings"`
	}
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if problems := body.Settings.Problems(); len(problems) > 0 {
		invalid(w, r, problems)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	before, _, err := s.cfg.Defaults.Get(ctx)
	unreadable := errors.Is(err, ErrSettingsUnreadable)
	if err != nil && !unreadable && !errors.Is(err, ErrSettingsMissing) {
		s.cfg.Log.Error(err, "reading the defaults", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	p, err := s.preview(r.WithContext(ctx), before, body.Settings)
	if err != nil {
		s.cfg.Log.Error(err, "previewing the defaults", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	if unreadable {
		// Compared with the built-in defaults; the replicas keep what they
		// last read, which may be stricter.
		p.Relaxes = true
		p.Warnings = append(p.Warnings, "the stored defaults are not valid and were compared as unset; saving needs a confirmation and a reason")
	}
	writeJSON(w, http.StatusOK, p)
}

// putDefaults is PUT /settings/defaults: the whole of the settings, over the
// version last read. A change that relaxes is refused unless confirmed with
// a reason; the record says it relaxed.
func (s *server) putDefaults(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, defaultsResource, "", "", http.StatusForbidden)
		return
	}
	if !s.defaultsReady(w, r) || !noQuery(w, r) {
		return
	}
	var body defaultsWrite
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.ResourceVersion == "" || len(body.ResourceVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "resourceVersion, as last read, is required")
		return
	}
	if problems := body.Settings.Problems(); len(problems) > 0 {
		s.auditRefused(r, opReplace, defaultsResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, problems)
		return
	}
	if body.Reason != "" && !readableReason(body.Reason) {
		invalid(w, r, []string{"reason must be at most 500 characters of plain text"})
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	before, rv, err := s.cfg.Defaults.Get(ctx)
	switch {
	case errors.Is(err, ErrSettingsMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil && !errors.Is(err, ErrSettingsUnreadable):
		s.cfg.Log.Error(err, "reading the defaults", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case rv != body.ResourceVersion:
		problem(w, r, http.StatusConflict, "the defaults were changed since they were read; read them again")
		return
	}
	changes := defaults.Changes(before, body.Settings)
	// What replicas hold of unreadable settings is not known here (each keeps
	// what it last read), so any write over them may relax.
	relaxes := defaults.Relaxing(changes) || errors.Is(err, ErrSettingsUnreadable)
	if relaxes && (!body.ConfirmRelax || body.Reason == "") {
		s.auditRefused(r, opReplace, defaultsResource, "", "", http.StatusConflict)
		problem(w, r, http.StatusConflict, "the change relaxes protection: preview it, then send confirmRelax and a reason")
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ns, name, _ := strings.Cut(s.cfg.Defaults.Where(), "/")
	rec := auditRecord{op: opReplace, resource: defaultsResource, namespace: ns, name: name, relaxes: relaxes, note: auditNote{Reason: body.Reason}}
	s.auditIntent(r, rec)
	if errors.Is(err, ErrSettingsUnreadable) {
		// Not {}: what replicas had is not known here (review L-3).
		rec.beforeNote = "the stored settings did not read"
	} else {
		rec.before, _ = json.Marshal(before)
	}
	rec.after, _ = json.Marshal(body.Settings)
	rev := defaults.Revision{Time: time.Now().UTC().Truncate(time.Second), By: userOf(r).Name, Before: defaults.Canonical(before), After: defaults.Canonical(body.Settings), Relaxes: relaxes,
		BeforeUnknown: errors.Is(err, ErrSettingsUnreadable)}
	version, err := s.cfg.Defaults.Put(ctx, body.Settings, body.ResourceVersion, rev)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		s.cfg.Log.Error(err, "writing the defaults", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, ErrSettingsConflict):
		problem(w, r, http.StatusConflict, "the defaults were changed since they were read; read them again")
		return
	case errors.Is(err, ErrSettingsMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the defaults may or may not have been stored; read them again")
		return
	}
	stored, _, _ := s.cfg.Defaults.Get(ctx)
	history, _ := s.cfg.Defaults.History(ctx)
	writeJSON(w, http.StatusOK, defaultsView{Settings: stored, BuiltIn: builtInDefaults(), Limits: defaultsLimitsOf(), ResourceVersion: version,
		ConfigMap: s.cfg.Defaults.Where(), Warnings: append([]string{}, stored.Warnings()...), History: append([]defaults.Revision{}, history...)})
}
