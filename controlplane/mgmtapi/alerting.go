package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
)

// Alerting is what /settings/alerting serves from (docs/design/alerting.md).
type Alerting struct {
	Store *alerting.Store
	// Cached reads the same ConfigMap from the control plane's cache, for
	// what is asked often (the certificates' days); never the Secret.
	Cached *alerting.Store
	// Guard checks destinations as they are written; the notifier checks
	// them again as it connects.
	Guard *alerting.Guard
	// Notifier sends test messages and keeps the deliveries' history. Only
	// the leader's sends alerts; any replica sends a test.
	Notifier *alerting.Notifier
	// Sending says whether this replica is the one sending alerts, whose
	// history is the one that counts.
	Sending func() bool
	// Enabled is the installation's switch: off, alerts are not sent, and
	// the settings may still be read and written.
	Enabled bool
	// EventStore: the event store is read, so attacks and lost events can
	// be looked at.
	EventStore bool

	mu       sync.Mutex
	lastTest map[string]time.Time
}

const (
	alertingResource     = "settings/alerting"
	alertingTestResource = "settings/alerting/test"
	// testEvery is how often one channel may be sent a test.
	testEvery = 10 * time.Second
)

func (s *server) alertingReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Alerting == nil || s.cfg.Alerting.Store == nil {
		problem(w, r, http.StatusServiceUnavailable, "the installation has no alerting configured (alerting.enabled in the chart)")
		return false
	}
	return true
}

type alertingView struct {
	alerting.View
	Defaults     alerting.Rules `json:"defaults"`
	ConfigMap    string         `json:"configMap"`
	Secret       string         `json:"secret"`
	Enabled      bool           `json:"enabled"`
	AllowedHosts []string       `json:"allowedHosts"`
	// Types are the channel types this version sends; dingtalk is not yet
	// one.
	Types []string `json:"types"`
	// Unavailable are the categories that cannot be looked at, the event
	// store not being read.
	Unavailable []string `json:"unavailable"`
	// Problem: missing (the ConfigMap or Secret is gone).
	Problem string `json:"problem,omitempty"`
}

func (s *server) alertingInfo() alertingView {
	a := s.cfg.Alerting
	cm, sec := a.Store.Where()
	v := alertingView{Defaults: alerting.Rules{}.WithDefaults(), ConfigMap: cm, Secret: sec, Enabled: a.Enabled, AllowedHosts: []string{},
		Types: []string{alerting.TypeWebhook, alerting.TypeFeishu, alerting.TypeWeCom, alerting.TypeEmail}, Unavailable: []string{}}
	if !a.EventStore {
		v.Unavailable = []string{alerting.CategoryAttack, alerting.CategoryEvents}
	}
	if a.Guard != nil {
		for _, h := range a.Guard.Hosts {
			name := h.Host
			if h.Wildcard {
				name = "*." + name
			}
			v.AllowedHosts = append(v.AllowedHosts, name+":"+strconv.Itoa(int(h.Port)))
		}
	}
	return v
}

// getAlerting is GET /settings/alerting: the settings, and of each secret
// only whether it is set. URLs are shown as scheme and host.
func (s *server) getAlerting(w http.ResponseWriter, r *http.Request) {
	// Read as the audit log is (review L-2): recipients, mail user names
	// and the deliveries are not a read-only account's to see.
	if !s.auditAdmin(w, r) || !noQuery(w, r) || !s.alertingReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	v := s.alertingInfo()
	var err error
	v.View, err = s.cfg.Alerting.Store.Get(ctx)
	switch {
	case errors.Is(err, alerting.ErrMissing):
		v.Problem = "missing"
		v.View = alerting.View{Secrets: map[string]alerting.SecretState{}, URLs: map[string]string{}}
	case err != nil:
		s.cfg.Log.Error(err, "reading the alerting settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// putAlertingBody is a write: the settings in full, the secrets to set or
// clear (an empty value) by key, over the versions last read.
type putAlertingBody struct {
	Settings         alerting.Settings `json:"settings"`
	Secrets          map[string]string `json:"secrets"`
	ConfigMapVersion string            `json:"configMapVersion"`
	SecretVersion    string            `json:"secretVersion"`
}

// alertingAudit is what the audit records of a write: the settings, and of
// the secrets the keys set and cleared, never a value.
type alertingAudit struct {
	Settings       alerting.Settings `json:"settings"`
	SecretsSet     []string          `json:"secretsSet,omitempty"`
	SecretsCleared []string          `json:"secretsCleared,omitempty"`
}

// secretProblems checks the secrets a write names.
func (s *server) secretProblems(st alerting.Settings, secrets map[string]string) []string {
	var out []string
	allowed := alerting.SecretKeys(st)
	if len(secrets) > len(allowed) {
		return []string{"secrets: more keys than the channels have"}
	}
	for k, v := range secrets {
		if !slices.Contains(allowed, k) {
			out = append(out, "secrets: "+quoteKey(k)+" is not a secret of any channel set")
			continue
		}
		if v == "" {
			continue
		}
		if !utf8.ValidString(v) || len(v) > alerting.MaxURL || strings.ContainsAny(v, "\r\n\t\x00") {
			out = append(out, "secrets."+k+": at most 2048 characters, on one line")
			continue
		}
		if strings.HasSuffix(k, "."+alerting.SecretURL) {
			if _, err := s.cfg.Alerting.Guard.CheckURL(v); err != nil {
				out = append(out, "secrets."+k+": "+err.Error())
			}
		} else if len(v) > alerting.MaxSecret {
			out = append(out, "secrets."+k+": at most 512 characters")
		}
	}
	slices.Sort(out)
	return out
}

// putAlerting is PUT /settings/alerting, by global administrator accounts.
func (s *server) putAlerting(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, alertingResource, "", "", http.StatusForbidden)
		return
	}
	if !s.alertingReady(w, r) || !noQuery(w, r) {
		return
	}
	var body putAlertingBody
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.ConfigMapVersion == "" || body.SecretVersion == "" || len(body.ConfigMapVersion) > 64 || len(body.SecretVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "configMapVersion and secretVersion, as last read, are required")
		return
	}
	problems := body.Settings.Problems()
	if len(problems) == 0 {
		problems = s.secretProblems(body.Settings, body.Secrets)
	}
	if len(problems) > 0 {
		s.auditRefused(r, opReplace, alertingResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, problems)
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	cm, _ := s.cfg.Alerting.Store.Where()
	ns, name, _ := strings.Cut(cm, "/")
	rec := auditRecord{op: opReplace, resource: alertingResource, namespace: ns, name: name}
	s.auditIntent(r, rec)
	if before, err := s.cfg.Alerting.Store.Get(ctx); err == nil && before.ConfigMapVersion == body.ConfigMapVersion {
		rec.before, _ = json.Marshal(alertingAudit{Settings: before.Settings})
	} else {
		rec.beforeNote = "the version named was not the stored one"
	}
	after := alertingAudit{Settings: body.Settings}
	for k, v := range body.Secrets {
		if v == "" {
			after.SecretsCleared = append(after.SecretsCleared, k)
		} else {
			after.SecretsSet = append(after.SecretsSet, k)
		}
	}
	slices.Sort(after.SecretsSet)
	slices.Sort(after.SecretsCleared)
	rec.after, _ = json.Marshal(after)
	v, err := s.cfg.Alerting.Store.Put(ctx, alerting.Change{Settings: body.Settings, Secrets: body.Secrets,
		ConfigMapVersion: body.ConfigMapVersion, SecretVersion: body.SecretVersion}, time.Now())
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, alerting.ErrConflict), errors.Is(err, alerting.ErrMissing):
		status, outcome = http.StatusConflict, "refused"
	case errors.Is(err, alerting.ErrPartial):
		status, outcome = http.StatusConflict, "partial"
	case err != nil:
		s.cfg.Log.Error(err, "writing the alerting settings", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, alerting.ErrConflict):
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
	case errors.Is(err, alerting.ErrMissing):
		problem(w, r, http.StatusConflict, "the alerting ConfigMap or Secret does not exist: the installation makes them, run helm upgrade")
	case errors.Is(err, alerting.ErrPartial):
		problem(w, r, http.StatusConflict, "the settings were stored, the secrets were not (they were changed meanwhile); read them again and set the secrets once more")
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the settings may or may not have been stored; read them again")
	default:
		out := s.alertingInfo()
		out.View = v
		writeJSON(w, http.StatusOK, out)
	}
}

// testAlerting is POST /settings/alerting/test: one test message to one
// stored channel, now, by global administrator accounts, at most one per
// channel every testEvery.
func (s *server) testAlerting(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opCreate, alertingTestResource, "", "", http.StatusForbidden)
		return
	}
	if !s.alertingReady(w, r) || !noQuery(w, r) {
		return
	}
	var body struct {
		Channel string `json:"channel"`
	}
	if !readJSON(w, r, 1<<10, &body) {
		return
	}
	a := s.cfg.Alerting
	if a.Notifier == nil {
		problem(w, r, http.StatusServiceUnavailable, "this replica sends no alerts")
		return
	}
	// Off, nothing is sent, tests included (review L-6).
	if !a.Enabled {
		problem(w, r, http.StatusConflict, "alerting is off for the installation (alerting.enabled): nothing is sent, tests included")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	st, sec, err := a.Store.Load(ctx)
	switch {
	case errors.Is(err, alerting.ErrMissing):
		problem(w, r, http.StatusConflict, "the alerting ConfigMap or Secret does not exist: the installation makes them, run helm upgrade")
		return
	case err != nil:
		s.cfg.Log.Error(err, "reading the alerting settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	known := false
	for _, c := range st.Channels {
		known = known || c.ID == body.Channel
	}
	if !known {
		problem(w, r, http.StatusNotFound, "no channel of that id is stored")
		return
	}
	a.mu.Lock()
	if a.lastTest == nil {
		a.lastTest = map[string]time.Time{}
	}
	if t, ok := a.lastTest[body.Channel]; ok && time.Since(t) < testEvery {
		a.mu.Unlock()
		w.Header().Set("Retry-After", "10")
		problem(w, r, http.StatusTooManyRequests, "a test was sent to this channel moments ago")
		return
	}
	a.lastTest[body.Channel] = time.Now()
	a.mu.Unlock()
	cm, _ := a.Store.Where()
	ns, name, _ := strings.Cut(cm, "/")
	rec := auditRecord{op: opCreate, resource: alertingTestResource, namespace: ns, name: name}
	rec.after, _ = json.Marshal(map[string]string{"channel": body.Channel})
	s.auditIntent(r, rec)
	err = a.Notifier.Test(ctx, st, sec, body.Channel)
	// Recorded as done whether it reached the channel or not: the test
	// was made; how it went is in the history.
	s.audit(r, rec, http.StatusOK, "applied")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"sent": false, "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// alertingHistory is GET /settings/alerting/history: the deliveries this
// replica made, the latest first, kept in memory.
func (s *server) alertingHistory(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) || !noQuery(w, r) || !s.alertingReady(w, r) {
		return
	}
	a := s.cfg.Alerting
	items := []alerting.Delivery{}
	if a.Notifier != nil {
		items = a.Notifier.History()
	}
	sending := a.Sending != nil && a.Sending()
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "sending": sending, "enabled": a.Enabled})
}
