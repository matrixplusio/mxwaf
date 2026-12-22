package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

// A host's retentions (docs/design/host.md): kept in a file of the control
// plane's own that the event store and the control plane read at each round
// of deletion, changed here by global administrator accounts. Shortening
// deletes for good what is past the new retention, so it takes a
// confirmation and a reason, as does any change whose effect is not known
// here.

// RetentionStore keeps a host's retention settings.
type RetentionStore interface {
	Get(ctx context.Context) (retention.Settings, string, error)
	Put(ctx context.Context, s retention.Settings, version string) (string, error)
	Where() string
}

// KubeRetention keeps the settings under retention.Key of one object read
// and updated through a client: on a host, alerting.FileObjects.
type KubeRetention struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

// Where implements RetentionStore.
func (k *KubeRetention) Where() string { return k.Namespace + "/" + k.Name }

func (k *KubeRetention) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := k.Reader.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: k.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrSettingsMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get implements RetentionStore.
func (k *KubeRetention) Get(ctx context.Context) (retention.Settings, string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return retention.Settings{}, "", err
	}
	raw := cm.Data[retention.Key]
	if raw == "" {
		return retention.Settings{}, cm.ResourceVersion, nil
	}
	s, err := retention.Parse([]byte(raw))
	if err != nil {
		return retention.Settings{}, cm.ResourceVersion, ErrSettingsUnreadable
	}
	return s, cm.ResourceVersion, nil
}

// Put implements RetentionStore, over the version given only.
func (k *KubeRetention) Put(ctx context.Context, s retention.Settings, version string) (string, error) {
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
	if b := retention.Encode(s); b == nil {
		delete(cm.Data, retention.Key)
	} else {
		cm.Data[retention.Key] = string(b)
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

const retentionResource = "settings/retention"

// hostRetentionView is the host part of GET /settings/retention.
type hostRetentionView struct {
	// Settings are what is stored; an unset field leaves the service's flag.
	Settings        retention.Settings `json:"settings"`
	ResourceVersion string             `json:"resourceVersion"`
	File            string             `json:"file"`
	// Problem is unreadable when the stored settings do not pass; the
	// services then delete nothing by age.
	Problem string                `json:"problem,omitempty"`
	Limits  hostRetentionLimits   `json:"limits"`
	Flags   hostRetentionDefaults `json:"defaults"`
	// AccessLog is what the access log takes and lost, when this control
	// plane keeps one.
	AccessLog *accesslog.Usage `json:"accessLog,omitempty"`
}

type hostRetentionLimits struct {
	MinEventsHours    int64 `json:"minEventsHours"`
	MaxEventsHours    int64 `json:"maxEventsHours"`
	MinAuditHours     int64 `json:"minAuditHours"`
	MaxAuditHours     int64 `json:"maxAuditHours"`
	MinAccessLogHours int64 `json:"minAccessLogHours"`
	MaxAccessLogHours int64 `json:"maxAccessLogHours"`
	MinAccessLogMiB   int64 `json:"minAccessLogMiB"`
	MaxAccessLogMiB   int64 `json:"maxAccessLogMiB"`
}

var hostLimits = hostRetentionLimits{retention.MinEventsHours, retention.MaxEventsHours, retention.MinAuditHours, retention.MaxAuditHours,
	retention.MinAccessLogHours, retention.MaxAccessLogHours, retention.MinAccessLogMiB, retention.MaxAccessLogMiB}

// hostRetentionDefaults are what an unset field leaves, when known here:
// the event store's flag is its own, not known to the control plane.
type hostRetentionDefaults struct {
	AuditHours      int64 `json:"auditHours,omitempty"`
	AccessLogHours  int64 `json:"accessLogHours"`
	AccessLogMaxMiB int64 `json:"accessLogMaxMiB"`
}

var accessLogDefaults = hostRetentionDefaults{AccessLogHours: retention.DefaultAccessLogHours, AccessLogMaxMiB: retention.DefaultAccessLogMiB}

func (s *server) hostRetention(ctx context.Context) *hostRetentionView {
	if s.cfg.Retention == nil {
		return nil
	}
	v := &hostRetentionView{File: s.cfg.Retention.Where(), Limits: hostLimits, Flags: accessLogDefaults}
	if a, ok := s.cfg.AuditLog.(*AuditLog); ok && a != nil {
		v.Flags.AuditHours = int64(a.retention / time.Hour)
	}
	if s.cfg.AccessLog != nil {
		u := s.cfg.AccessLog.Usage()
		v.AccessLog = &u
	}
	var err error
	v.Settings, v.ResourceVersion, err = s.cfg.Retention.Get(ctx)
	switch {
	case errors.Is(err, ErrSettingsUnreadable):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the retention settings")
		v.Problem = "unavailable"
	}
	return v
}

type retentionWrite struct {
	Settings        retention.Settings `json:"settings"`
	ResourceVersion string             `json:"resourceVersion"`
	ConfirmShorten  bool               `json:"confirmShorten"`
	Reason          string             `json:"reason"`
}

// retentionShortening is one retention that may delete records: from and
// to in hours, nil when not known here. For events a longer retention can
// lose records too, the new ones: the store deletes by age only, so one
// that fills stays full, every new event dropped, until its oldest
// partition is past the new retention. Whether it will fill is not
// estimated (the data's real age, a rate given to the store, a change
// made in steps all escape an estimate, review H-1): with a size bound, or
// the store's report missing, every longer retention is confirmed.
type retentionShortening struct {
	Field string `json:"field"`
	From  *int64 `json:"fromHours"`
	To    *int64 `json:"toHours"`
	// FromMiB and ToMiB are accessLogMaxMiB's, lowered; accessLogOff has
	// neither pair.
	FromMiB *int64 `json:"fromMiB,omitempty"`
	ToMiB   *int64 `json:"toMiB,omitempty"`
	// Fills: eventsHours longer than now, on a store that may fill.
	Fills bool `json:"fills,omitempty"`
	// What the store reports, to judge by: its use (nil when not known),
	// its bound, and the share of it past which passes are not written.
	UsedBytes    *int64  `json:"usedBytes,omitempty"`
	MaxBytes     int64   `json:"maxBytes,omitempty"`
	PassesStopAt float64 `json:"passesStopAt,omitempty"`
	// DefaultBytesPerSecond is the event store's write rate under the new
	// retention when it is given none: a short retention raises it (review
	// L-C). A rate given to the store is not known here.
	DefaultBytesPerSecond float64 `json:"defaultBytesPerSecond,omitempty"`
}

func hours(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	h := int64(*d / time.Hour)
	return &h
}

func dur(d time.Duration) *time.Duration { return &d }

// shorter compares to the minute: a flag need not be whole hours, and one
// of 36h30m set to 36h deletes half an hour (review L-2).
func shorter(next, now *time.Duration) bool {
	return now == nil || next == nil || *next/time.Minute < *now/time.Minute
}

// shortenings lists the retentions the write may shorten: one whose new
// value is below the one in effect, or either of which is not known here
// (the event store's flag, a service whose setting does not read).
func (s *server) shortenings(ctx context.Context, before, after retention.Settings, beforeUnknown bool) []retentionShortening {
	var out []retentionShortening
	// Events: in effect is what the event store reports, when it does.
	var store *eventRetention
	if s.cfg.EventStatus != nil {
		if reps, err := s.cfg.EventStatus.StoreStatus(ctx); err == nil {
			store = eventRetentionOf(reps)
		}
	}
	var nowEvents *time.Duration
	if !beforeUnknown {
		if d, ok := before.Events(); ok {
			nowEvents = dur(d)
		} else if store != nil && !store.RetentionUnreadable {
			nowEvents = dur(time.Duration(store.RetentionSeconds) * time.Second)
		}
	}
	var nextEvents *time.Duration
	if d, ok := after.Events(); ok {
		nextEvents = dur(d)
	}
	if before.EventsHours != after.EventsHours || beforeUnknown {
		sh := retentionShortening{Field: "eventsHours", From: hours(nowEvents), To: hours(nextEvents)}
		if store != nil {
			sh.UsedBytes, sh.MaxBytes, sh.PassesStopAt = store.Bytes, store.MaxBytes, store.PassesStopAt
			if store.MaxBytes > 0 && nextEvents != nil && *nextEvents > 0 {
				sh.DefaultBytesPerSecond = eventstore.DefaultRate(store.MaxBytes, *nextEvents)
			}
		}
		listed := shorter(nextEvents, nowEvents)
		if !listed && *nextEvents/time.Minute > *nowEvents/time.Minute {
			// Longer: confirmed unless the store has no size bound to fill.
			sh.Fills = store == nil || store.MaxBytes > 0
			listed = sh.Fills
		}
		if listed {
			out = append(out, sh)
		}
	}
	// Audit: the flag is the control plane's own, known here.
	var flag *time.Duration
	if a, ok := s.cfg.AuditLog.(*AuditLog); ok && a != nil {
		flag = dur(a.retention)
	}
	pick := func(set retention.Settings) *time.Duration {
		if d, ok := set.Audit(); ok {
			return dur(d)
		}
		return flag
	}
	nowAudit, nextAudit := pick(before), pick(after)
	if beforeUnknown {
		nowAudit = nil
	}
	if before.AuditHours != after.AuditHours || beforeUnknown {
		if shorter(nextAudit, nowAudit) {
			out = append(out, retentionShortening{Field: "auditHours", From: hours(nowAudit), To: hours(nextAudit)})
		}
	}
	return append(out, accessLogShortenings(before, after, beforeUnknown)...)
}

// accessLogShortenings: a shorter age or a lower size bound deletes files for
// good, and turning the log off loses what is not written; unset fields are
// the defaults, known here.
func accessLogShortenings(before, after retention.Settings, beforeUnknown bool) []retentionShortening {
	var out []retentionShortening
	now, next := before.AccessLog(), after.AccessLog()
	if before.AccessLogHours != after.AccessLogHours || beforeUnknown {
		var from *time.Duration
		if !beforeUnknown {
			from = dur(now.Age)
		}
		if to := dur(next.Age); shorter(to, from) {
			out = append(out, retentionShortening{Field: "accessLogHours", From: hours(from), To: hours(to)})
		}
	}
	if before.AccessLogMaxMiB != after.AccessLogMaxMiB || beforeUnknown {
		to := next.MaxBytes >> 20
		if beforeUnknown || to < now.MaxBytes>>20 {
			sh := retentionShortening{Field: "accessLogMaxMiB", ToMiB: &to}
			if !beforeUnknown {
				from := now.MaxBytes >> 20
				sh.FromMiB = &from
			}
			out = append(out, sh)
		}
	}
	if !next.On && (now.On || beforeUnknown) {
		out = append(out, retentionShortening{Field: "accessLogOff"})
	}
	return out
}

// putRetention is PUT /settings/retention, on a host.
func (s *server) putRetention(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, retentionResource, "", "", http.StatusForbidden)
		return
	}
	if !noQuery(w, r) {
		return
	}
	var body retentionWrite
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.ResourceVersion == "" || len(body.ResourceVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "resourceVersion, as last read, is required")
		return
	}
	if problems := body.Settings.Problems(); len(problems) > 0 {
		s.auditRefused(r, opReplace, retentionResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, problems)
		return
	}
	if body.Reason != "" && !readableReason(body.Reason) {
		s.auditRefused(r, opReplace, retentionResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, []string{"reason must be at most 500 characters of plain text"})
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	before, rv, err := s.cfg.Retention.Get(ctx)
	unknown := errors.Is(err, ErrSettingsUnreadable)
	switch {
	case err != nil && !unknown:
		s.cfg.Log.Error(err, "reading the retention settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case rv != body.ResourceVersion:
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
		return
	}
	short := s.shortenings(ctx, before, body.Settings, unknown)
	if len(short) > 0 && (!body.ConfirmShorten || body.Reason == "") {
		s.auditRefused(r, opReplace, retentionResource, "", "", http.StatusConflict)
		writeProblem(w, r, http.StatusConflict, problemShortens, "the change may delete records for good, stop the access log, or, a longer events retention, fill the event store so that new events are dropped: confirm with confirmShorten and a reason",
			map[string]any{"shortens": short})
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ns, name, _ := strings.Cut(s.cfg.Retention.Where(), "/")
	rec := auditRecord{op: opReplace, resource: retentionResource, namespace: ns, name: name, relaxes: len(short) > 0, note: auditNote{Reason: body.Reason}}
	s.auditIntent(r, rec)
	if unknown {
		rec.beforeNote = "the stored settings did not read"
	} else {
		rec.before, _ = json.Marshal(before)
	}
	rec.after, _ = json.Marshal(body.Settings)
	version, err := s.cfg.Retention.Put(ctx, body.Settings, body.ResourceVersion)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		s.cfg.Log.Error(err, "writing the retention settings", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
		return
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the settings may or may not have been stored; read them again")
		return
	}
	writeJSON(w, http.StatusOK, hostRetentionView{Settings: body.Settings, ResourceVersion: version, File: s.cfg.Retention.Where(),
		Limits: hostLimits, Flags: accessLogDefaults})
}

// problemShortens is a write refused because it may delete records.
const problemShortens = "urn:mxwaf:problem:shortens"
