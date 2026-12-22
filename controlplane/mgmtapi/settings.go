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

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// The installation's settings (docs/design/management-api.md, "Settings"):
// global administrators alone read them, and only global administrator
// accounts change them, through a session and its CSRF token.

// AppearanceStore keeps the visitor pages' look.
type AppearanceStore interface {
	// Get gives the settings and the version they were read at.
	Get(ctx context.Context) (appearance.Settings, string, error)
	// Put stores s over the version given, and gives the new one.
	Put(ctx context.Context, s appearance.Settings, version string) (string, error)
	// Where names the ConfigMap, namespace/name.
	Where() string
}

var (
	// ErrSettingsMissing is a ConfigMap that is not there: the chart makes
	// it, and the control plane may not create it.
	ErrSettingsMissing = errors.New("the settings ConfigMap does not exist")
	// ErrSettingsConflict is a write over a version that is no longer the
	// stored one.
	ErrSettingsConflict = errors.New("the settings were changed since they were read")
	// ErrSettingsUnreadable is stored settings that do not pass: they are
	// shown as unset, and may be written over.
	ErrSettingsUnreadable = errors.New("the stored settings are not valid")
)

// KubeAppearance keeps the settings in one ConfigMap of the control plane's
// namespace, read from the API server (Reader, not a cache: a write starts
// from what is stored) and written as the control plane, which may update
// that one ConfigMap and create none.
type KubeAppearance struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

// Where implements AppearanceStore.
func (k *KubeAppearance) Where() string { return k.Namespace + "/" + k.Name }

func (k *KubeAppearance) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := k.Reader.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: k.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrSettingsMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get implements AppearanceStore.
func (k *KubeAppearance) Get(ctx context.Context) (appearance.Settings, string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return appearance.Settings{}, "", err
	}
	raw := cm.Data[appearance.Key]
	if raw == "" {
		return appearance.Settings{}, cm.ResourceVersion, nil
	}
	s, err := appearance.Parse([]byte(raw))
	if err != nil {
		return appearance.Settings{}, cm.ResourceVersion, ErrSettingsUnreadable
	}
	return s, cm.ResourceVersion, nil
}

// Put implements AppearanceStore. The API server holds the update to the
// version given: one made meanwhile is a conflict, never overwritten.
func (k *KubeAppearance) Put(ctx context.Context, s appearance.Settings, version string) (string, error) {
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
	if b := appearance.Encode(s); b == nil {
		delete(cm.Data, appearance.Key)
	} else {
		cm.Data[appearance.Key] = string(b)
	}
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
	maxSettingsBody = 16 << 10
	settingsTimeout = 10 * time.Second
	// appearanceResource is what the audit records name.
	appearanceResource = "settings/appearance"
)

// globalAdminAccount answers 403 unless the caller is a global administrator
// account: changing what every site's visitors see is not a namespace's to
// do, and a token's holder has kubectl for the ConfigMap.
func (s *server) globalAdminAccount(w http.ResponseWriter, r *http.Request) bool {
	a, ok := accountOf(r)
	if !ok || !a.GlobalAdmin() {
		problem(w, r, http.StatusForbidden, "only an administrator account of all namespaces changes the installation's settings")
		return false
	}
	return true
}

type appearanceView struct {
	Settings appearance.Settings `json:"settings"`
	Defaults appearance.Settings `json:"defaults"`
	// ResourceVersion is what a write names, as last read; empty when the
	// ConfigMap is missing.
	ResourceVersion string `json:"resourceVersion"`
	ConfigMap       string `json:"configMap"`
	// Problem says why the settings shown are not what is stored: missing
	// (the ConfigMap is gone) or unreadable (written past the API); or, on
	// a host, left-out: stored, but not on the gateways in LeftOutOn, whose
	// WAF configuration is not valid with it.
	Problem   string   `json:"problem,omitempty"`
	LeftOutOn []string `json:"leftOutOn,omitempty"`
	// ErrorPages are the pages a gateway answers a browser with for 404,
	// 502, 503 and 504 when none of its own is set, built from the
	// settings shown, as plain bodies an error page may be saved as: what
	// the console shows and starts an edit from.
	ErrorPages []errorPageView `json:"errorPages"`
}

// errorPageView has the shape of an error page in a host configuration.
type errorPageView struct {
	Status      uint32 `json:"status"`
	ContentType string `json:"contentType"`
	Body        string `json:"body"`
}

func errorPageDefaults(look appearance.Settings) []errorPageView {
	var out []errorPageView
	for _, status := range envoycfg.ErrorPageStatuses {
		if page, ok := envoycfg.ErrorPageDefault(look, status); ok {
			out = append(out, errorPageView{Status: status, ContentType: "text/html", Body: page})
		}
	}
	return out
}

func appearanceDefaults() appearance.Settings {
	on := true
	pages := appearance.Pages{}
	for _, k := range appearance.AllPages {
		t := appearance.Settings{}.PageText(k)
		pages.Set(k, &t)
	}
	return appearance.Settings{Title: appearance.DefaultTitle, Description: appearance.DefaultDescription, BrandColor: appearance.DefaultBrandColor, PoweredBy: &on, Pages: &pages}
}

// missingSettings is the detail of a ConfigMap that is gone.
const missingSettings = "the settings ConfigMap does not exist: the installation makes it, run helm upgrade"

func (s *server) appearanceReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Appearance == nil {
		problem(w, r, http.StatusServiceUnavailable, "the installation keeps no page settings")
		return false
	}
	return true
}

// getAppearance is GET /settings/appearance.
func (s *server) getAppearance(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) || !s.appearanceReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	v := appearanceView{Defaults: appearanceDefaults(), ConfigMap: s.cfg.Appearance.Where()}
	var err error
	v.Settings, v.ResourceVersion, err = s.cfg.Appearance.Get(ctx)
	switch {
	case errors.Is(err, ErrSettingsMissing):
		v.Problem = "missing"
	case errors.Is(err, ErrSettingsUnreadable):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the page settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	v.ErrorPages = errorPageDefaults(v.Settings)
	if v.Problem == "" && s.cfg.AppearanceLeftOut != nil {
		if v.LeftOutOn = s.cfg.AppearanceLeftOut(); len(v.LeftOutOn) > 0 {
			v.Problem = "left-out"
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// noQuery answers 400 for a request with query parameters, after its
// authorisation: who may not ask learns nothing of what is asked.
func noQuery(w http.ResponseWriter, r *http.Request) bool {
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return false
	}
	return true
}

// putAppearance is PUT /settings/appearance: the whole of the settings, over
// the version last read. Recorded like any write; it relaxes nothing.
func (s *server) putAppearance(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, appearanceResource, "", "", http.StatusForbidden)
		return
	}
	if !s.appearanceReady(w, r) {
		return
	}
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	var body struct {
		appearance.Settings
		ResourceVersion string `json:"resourceVersion"`
	}
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.ResourceVersion == "" || len(body.ResourceVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "resourceVersion, as last read, is required")
		return
	}
	if problems := body.Settings.Problems(); len(problems) > 0 {
		s.auditRefused(r, opReplace, appearanceResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, problems)
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	// The write goes on when the caller goes away, so that the record says
	// what came of it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	ns, name, _ := strings.Cut(s.cfg.Appearance.Where(), "/")
	rec := auditRecord{op: opReplace, resource: appearanceResource, namespace: ns, name: name}
	s.auditIntent(r, rec)
	if before, rv, err := s.cfg.Appearance.Get(ctx); (err == nil || errors.Is(err, ErrSettingsUnreadable)) && rv == body.ResourceVersion {
		rec.before, _ = json.Marshal(before)
	} else {
		rec.beforeNote = "the version named was not the stored one"
	}
	rec.after, _ = json.Marshal(body.Settings)
	version, err := s.cfg.Appearance.Put(ctx, body.Settings, body.ResourceVersion)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, ErrSettingsConflict):
		status, outcome = http.StatusConflict, "refused"
	case errors.Is(err, ErrSettingsMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		// No answer: it may have been stored.
		s.cfg.Log.Error(err, "writing the page settings", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, ErrSettingsConflict):
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
		return
	case errors.Is(err, ErrSettingsMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the settings may or may not have been stored; read them again")
		return
	}
	writeJSON(w, http.StatusOK, appearanceView{Settings: body.Settings, Defaults: appearanceDefaults(), ResourceVersion: version, ConfigMap: s.cfg.Appearance.Where()})
}

// ParameterConfigMaps are the ConfigMaps GatewayClasses may take parameters
// from, each with a reader that sees that name alone.
type ParameterConfigMaps struct {
	Namespace string
	Readers   map[string]client.Reader
}

type errorPagesView struct {
	ConfigMap string `json:"configMap"`
	// Classes are the GatewayClasses naming it.
	Classes []string                  `json:"classes"`
	Pages   []provision.ErrorPageInfo `json:"pages"`
	// Usable is false when the ConfigMap holds something the control plane
	// refuses, and then none of it, the pages included, is in effect.
	Usable bool `json:"usable"`
	// Problem is missing or unreadable, when it could not be read.
	Problem string `json:"problem,omitempty"`
}

// errorPages is GET /settings/error-pages: the error pages the parameter
// ConfigMaps hold, by status and type, never their content.
func (s *server) errorPages(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	items := []errorPagesView{}
	p := s.cfg.Parameters
	if p == nil || len(p.Readers) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	var classes gatewayv1.GatewayClassList
	if err := s.cfg.Reader.List(ctx, &classes); err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	names := make([]string, 0, len(p.Readers))
	for name := range p.Readers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		v := errorPagesView{ConfigMap: p.Namespace + "/" + name, Classes: []string{}, Pages: []provision.ErrorPageInfo{}}
		for _, gc := range classes.Items {
			ref := gc.Spec.ParametersRef
			if ref != nil && ref.Group == "" && ref.Kind == "ConfigMap" && ref.Namespace != nil && string(*ref.Namespace) == p.Namespace && ref.Name == name {
				v.Classes = append(v.Classes, gc.Name)
			}
		}
		slices.Sort(v.Classes)
		var cm corev1.ConfigMap
		switch err := p.Readers[name].Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: name}, &cm); {
		case apierrors.IsNotFound(err):
			v.Problem = "missing"
		case err != nil:
			s.cfg.Log.Error(err, "reading a parameter ConfigMap", "request", requestID(r))
			v.Problem = "unreadable"
		default:
			if pages := provision.ErrorPagesOf(&cm); pages != nil {
				v.Pages = pages
			}
			_, perr := provision.ParseParameters(&cm)
			v.Usable = perr == nil
		}
		items = append(items, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// EventStatus reads how the event store's replicas fare (eventstore.Reader).
type EventStatus interface {
	StoreStatus(ctx context.Context) ([]eventstore.ReplicaStatus, error)
	// ShipStatus reads what the gateways' sidecars reported of their own
	// deliveries, by gateway.
	ShipStatus(ctx context.Context) ([]eventstore.ShipGateway, bool, error)
}

type replicaView struct {
	eventstore.ReplicaStatus
	// Stale: not updated for eventstore.StatusStale, so not running, or not
	// reaching the database.
	Stale bool `json:"stale"`
}

type eventOutputPart struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// ReasonCode names Reason for clients to word in their own language;
	// the text may change, the code does not.
	ReasonCode string `json:"reasonCode,omitempty"`
	// Health, present when available: for the store ok, degraded (some
	// events are being dropped by design: full, near full, size unknown, or
	// a replica not reaching the database) or down (no replica running);
	// for forwarding ok, degraded (a live sidecar dropped events since it
	// started, or one does not report) or unknown (none reported lately).
	Health   string   `json:"health,omitempty"`
	Problems []string `json:"problems,omitempty"`
	// Codes name Problems one for one, in the same order.
	Codes    []string      `json:"codes,omitempty"`
	Replicas []replicaView `json:"replicas,omitempty"`
	// Gateways are the sidecars' reports, by gateway (forwarding only).
	Gateways []shipGatewayView `json:"gateways,omitempty"`
	// Truncated: there were more reports than read.
	Truncated bool `json:"truncated,omitempty"`
}

// add records a problem once, its code beside it.
func (p *eventOutputPart) add(code, text string) {
	if !slices.Contains(p.Codes, code) {
		p.Codes = append(p.Codes, code)
		p.Problems = append(p.Problems, text)
	}
}

type shipInstanceView struct {
	eventstore.ShipInstance
	// Stale: no batch for eventstore.ShipStale. The sidecar sends only
	// when it has events, so idle and not reaching the store look alike.
	Stale bool `json:"stale"`
	// Stopped: a sidecar that does not report has sent since this one last
	// did: a gateway rolled back to a version before reports. Its numbers
	// are what it last said; they are left out of health, and go once a
	// day has passed without a report.
	Stopped bool `json:"stopped"`
}

type shipGatewayView struct {
	// Gateway is the gateway's key, namespace.name, as its certificate
	// proved it to the store.
	Gateway   string             `json:"gateway"`
	Instances []shipInstanceView `json:"instances"`
	// Unreported: within eventstore.ShipStale, batches came from a sidecar
	// of a version before reports, whose counts are not known. Older ones
	// are what a rollout left: UnreportedSeen still says when.
	Unreported     bool       `json:"unreported"`
	UnreportedSeen *time.Time `json:"unreportedSeen,omitempty"`
}

// eventOutput is GET /settings/event-output.
func (s *server) eventOutput(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	store, forwarding := eventOutputPart{}, eventOutputPart{}
	if s.cfg.EventStatus == nil {
		store.Reason, store.ReasonCode = "no event store is configured", "no-event-store"
		forwarding.Reason, forwarding.ReasonCode = "no event store is configured: the sidecars report their deliveries to it", "no-event-store"
	} else {
		forwarding = s.forwardingStatus(r)
		rows, err := s.cfg.EventStatus.StoreStatus(r.Context())
		switch {
		case errors.Is(err, eventstore.ErrNoStatus):
			store.Reason = "the event store has written no status: one from before this version, not started yet, or its read-only role not granted"
			store.ReasonCode = "no-status"
		case err != nil:
			s.cfg.Log.Error(err, "reading the event store's status", "request", requestID(r))
			store.Reason, store.ReasonCode = "the event store's database cannot be read now", "unreadable"
		default:
			store = storeHealth(rows, time.Now())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"store": store, "forwarding": forwarding})
}

// forwardingStatus reads the sidecars' reports. Counters are each sidecar's
// since it started.
func (s *server) forwardingStatus(r *http.Request) eventOutputPart {
	gws, truncated, err := s.cfg.EventStatus.ShipStatus(r.Context())
	switch {
	case errors.Is(err, eventstore.ErrNoStatus):
		return eventOutputPart{Reason: "the event store has written no sidecar reports: one from before this version, not started yet, or its read-only role not granted", ReasonCode: "no-status"}
	case err != nil:
		s.cfg.Log.Error(err, "reading the sidecars' reports", "request", requestID(r))
		return eventOutputPart{Reason: "the event store's database cannot be read now", ReasonCode: "unreadable"}
	}
	return shipHealth(gws, truncated, time.Now())
}

// shipLosses are the counters of events a sidecar lost.
var shipLosses = []string{"invalid", "store_buffer_full", "store_failed", "kafka_buffer_full", "kafka_failed"}

func shipHealth(gws []eventstore.ShipGateway, truncated bool, now time.Time) eventOutputPart {
	out := eventOutputPart{Available: true, Gateways: []shipGatewayView{}, Truncated: truncated}
	add := out.add
	fresh := 0
	for _, g := range gws {
		// Only a sidecar still sending counts as unreported: the batches an
		// old proxy sent before a rollout replaced it would otherwise keep
		// the gateway degraded for a day.
		live := g.UnreportedSeen != nil && now.Sub(*g.UnreportedSeen) <= eventstore.ShipStale
		v := shipGatewayView{Gateway: g.Gateway, Instances: []shipInstanceView{}, Unreported: live, UnreportedSeen: g.UnreportedSeen}
		if v.Unreported {
			add("ship-unreported", "a gateway's sidecar is of a version that does not report its deliveries")
		}
		for _, in := range g.Instances {
			iv := shipInstanceView{ShipInstance: in, Stale: now.Sub(in.Updated) > eventstore.ShipStale,
				Stopped: g.UnreportedSeen != nil && in.Updated.Before(*g.UnreportedSeen)}
			v.Instances = append(v.Instances, iv)
			if iv.Stale || iv.Stopped {
				continue
			}
			fresh++
			for _, k := range shipLosses {
				if in.Counts[k] > 0 {
					add("ship-dropped", "a sidecar has dropped events since it started")
					break
				}
			}
		}
		out.Gateways = append(out.Gateways, v)
	}
	switch {
	case fresh == 0:
		out.Health = "unknown"
		add("ship-silent", "no sidecar has reported in the last 10 minutes: none is sending, or none reaches the store")
	case len(out.Problems) > 0:
		out.Health = "degraded"
	default:
		out.Health = "ok"
	}
	return out
}

// storeHealth sums up the replicas' rows. Counters are each replica's since
// it started: a restart begins them again, so they are shown per replica.
func storeHealth(rows []eventstore.ReplicaStatus, now time.Time) eventOutputPart {
	out := eventOutputPart{Available: true, Replicas: []replicaView{}}
	running := 0
	add := out.add
	for _, row := range rows {
		v := replicaView{ReplicaStatus: row, Stale: now.Sub(row.Updated) > eventstore.StatusStale}
		out.Replicas = append(out.Replicas, v)
		if v.Stale {
			continue
		}
		running++
		c := row.Counts
		switch {
		case c.Full:
			add("store-full", "full: new events are dropped until retention frees room")
		case c.PassesStopped:
			add("store-nearly-full", "nearly full: passed events are dropped, blocked ones kept")
		}
		if c.SizeUnknown {
			add("store-size-unknown", "size unknown: passed events are dropped until it can be measured")
		}
		if !c.Connected {
			add("store-no-database", "a replica does not reach its database")
		}
	}
	switch {
	case running == 0:
		out.Health = "down"
		add("store-down", "no replica of the event store has reported for a minute")
	case len(out.Problems) > 0:
		out.Health = "degraded"
	default:
		out.Health = "ok"
	}
	return out
}

// EventProblem is one problem of /settings/event-output, with the gateway
// it is of when it is one gateway's.
type EventProblem struct {
	Code, Gateway string
}

// EventOutputProblems are the problems /settings/event-output shows now,
// the event store's and, for events a sidecar dropped, each gateway's own
// (review L-7): a second gateway dropping events is a second alert.
func EventOutputProblems(ctx context.Context, es EventStatus) ([]EventProblem, error) {
	rows, err := es.StoreStatus(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []EventProblem
	for _, c := range storeHealth(rows, now).Codes {
		out = append(out, EventProblem{Code: c})
	}
	gws, _, err := es.ShipStatus(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range gws {
		for _, in := range g.Instances {
			stale := now.Sub(in.Updated) > eventstore.ShipStale
			stopped := g.UnreportedSeen != nil && in.Updated.Before(*g.UnreportedSeen)
			if stale || stopped || !slices.ContainsFunc(shipLosses, func(k string) bool { return in.Counts[k] > 0 }) {
				continue
			}
			out = append(out, EventProblem{Code: "ship-dropped", Gateway: g.Gateway})
			break
		}
	}
	return out, nil
}
