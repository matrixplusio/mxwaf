package mgmtapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

// What the installation keeps and for how long, and the certificates in use
// (docs/design/management-api.md, "Retention and certificates"). In a
// cluster read only: retentions are installation parameters (the chart's
// values), changed with helm upgrade; shortened, what is past them is
// deleted for good. On a host they are changed here (hostretention.go).

// retentionView is GET /settings/retention.
type retentionView struct {
	Events *eventRetention `json:"events,omitempty"`
	// EventsProblem says why Events is absent: off (no event store) or
	// unknown (no replica has written its status yet, or it cannot be
	// read).
	EventsProblem string         `json:"eventsProblem,omitempty"`
	Audit         *AuditStanding `json:"audit,omitempty"`
	// Host is a host's stored settings, which global administrator
	// accounts change; absent elsewhere, where retentions are Helm values.
	Host *hostRetentionView `json:"host,omitempty"`
}

type eventRetention struct {
	// From the most recently updated replica of the event store.
	Measured         time.Time `json:"measured,omitzero"`
	RetentionSeconds int64     `json:"retentionSeconds"`
	MaxBytes         int64     `json:"maxBytes"`
	Bytes            *int64    `json:"bytes"`
	PassesStopAt     float64   `json:"passesStopAt,omitempty"`
	// RetentionUnreadable: a host's setting cannot be read, nothing is
	// deleted by age.
	RetentionUnreadable bool `json:"retentionUnreadable,omitempty"`
	Full                bool `json:"full"`
	PassesStopped       bool `json:"passesStopped"`
	// Traffic is absent with statistics off.
	Traffic *summaryRetention `json:"traffic,omitempty"`
}

type summaryRetention struct {
	MinuteRetentionSeconds int64     `json:"minuteRetentionSeconds"`
	HourRetentionSeconds   int64     `json:"hourRetentionSeconds"`
	MaxBytes               int64     `json:"maxBytes"`
	Bytes                  *int64    `json:"bytes"`
	Full                   bool      `json:"full"`
	OldestHour             time.Time `json:"oldestHour,omitzero"`
	// Measured is the summaries' own measurement, apart from the events'.
	Measured time.Time `json:"measured,omitzero"`
}

// retention is GET /settings/retention, for the platform's readers.
func (s *server) retention(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	v := retentionView{}
	switch {
	case s.cfg.EventStatus == nil:
		v.EventsProblem = "off"
	default:
		reps, err := s.cfg.EventStatus.StoreStatus(ctx)
		if err != nil && !errors.Is(err, eventstore.ErrNoStatus) {
			s.cfg.Log.Error(err, "reading the event store's status", "request", requestID(r))
		}
		v.Events = eventRetentionOf(reps)
		if v.Events == nil {
			v.EventsProblem = "unknown"
		}
	}
	// The audit log's own readers: as /audit/daily, not every reader of the
	// platform (review L-1).
	if a, ok := s.cfg.AuditLog.(*AuditLog); ok && a != nil && s.mayReadAudit(r) {
		st := a.Standing(ctx)
		v.Audit = &st
	}
	// The host's settings hold the audit log's retention as well, and are
	// changed by its readers only: shown to them alone (review L-1).
	if s.mayReadAudit(r) {
		v.Host = s.hostRetention(ctx)
	}
	writeJSON(w, http.StatusOK, v)
}

// eventRetentionOf takes the most recently updated replica that says what
// it was started with; nil when none does.
func eventRetentionOf(reps []eventstore.ReplicaStatus) *eventRetention {
	var best *eventstore.ReplicaStatus
	for i := range reps {
		if reps[i].Counts.Limits == nil {
			continue
		}
		if best == nil || reps[i].Updated.After(best.Updated) {
			best = &reps[i]
		}
	}
	if best == nil {
		return nil
	}
	c, l := best.Counts, best.Counts.Limits
	e := &eventRetention{RetentionSeconds: l.RetentionSeconds, RetentionUnreadable: l.RetentionUnreadable, MaxBytes: l.MaxBytes, PassesStopAt: l.PassesStopAt, Full: c.Full, PassesStopped: c.PassesStopped}
	if c.Measured > 0 {
		e.Measured = time.Unix(int64(c.Measured), 0).UTC()
	}
	// Unknown rather than 0 when it was never measured or cannot be now.
	if c.Measured > 0 && !c.SizeUnknown && c.Connected {
		n := int64(c.Bytes)
		e.Bytes = &n
	}
	if l.MinuteRetentionSeconds > 0 {
		t := &summaryRetention{MinuteRetentionSeconds: l.MinuteRetentionSeconds, HourRetentionSeconds: l.HourRetentionSeconds, MaxBytes: l.SummaryMaxBytes, Full: c.SummaryFull}
		// Their own measurement: before one, or while it fails, unknown and
		// not 0 (review M-1).
		if c.SummaryMeasured > 0 && !c.SummaryUnknown && c.Connected {
			n := int64(c.SummaryBytes)
			t.Bytes = &n
			t.Measured = time.Unix(int64(c.SummaryMeasured), 0).UTC()
		}
		if c.SummaryOldestHour > 0 {
			t.OldestHour = time.Unix(int64(c.SummaryOldestHour), 0).UTC()
		}
		e.Traffic = t
	}
	return e
}

// Certificate states, worst first.
const (
	certExpired     = "expired"
	certCritical    = "critical"
	certWarning     = "warning"
	certMissing     = "missing"
	certUnreadable  = "unreadable"
	certOK          = "ok"
	maxCertificates = 2000
)

var certOrder = map[string]int{certExpired: 0, certCritical: 1, certMissing: 2, certUnreadable: 3, certWarning: 4, certOK: 5}

type certificateView struct {
	alerting.Certificate
	State    string `json:"state"`
	DaysLeft *int   `json:"daysLeft,omitempty"`
}

type certificatesView struct {
	Items        []certificateView `json:"items"`
	WarnDays     int               `json:"warnDays"`
	CriticalDays int               `json:"criticalDays"`
	// Truncated says more were in use than listed.
	Truncated bool `json:"truncated,omitempty"`
	// Measured is when the list was read; Stale says a read since failed,
	// and the list is older than it should be (review 2 M-A).
	Measured time.Time `json:"measured,omitzero"`
	Stale    bool      `json:"stale,omitempty"`
}

// certDays are the alerts' days, as set, or their defaults.
func (s *server) certDays(ctx context.Context) (warn, critical int) {
	r := alerting.Rules{}
	// From the cache, the ConfigMap alone: not a read of the API server, and
	// not of the alerting Secret, per Gateway view (review M-2).
	if a := s.cfg.Alerting; a != nil && a.Cached != nil {
		if rules, err := a.Cached.Rules(ctx); err == nil {
			r = rules
		}
	}
	c := r.WithDefaults().Certificate
	return c.WarnDays, c.CriticalDays
}

func certView(c alerting.Certificate, now time.Time, warn, critical int) certificateView {
	v := certificateView{Certificate: c}
	switch {
	case c.Problem == alerting.CertificateMissing:
		v.State = certMissing
	case c.Problem != "":
		v.State = certUnreadable
	default:
		left := c.NotAfter.Sub(now)
		days := int(left.Hours() / 24)
		v.DaysLeft = &days
		switch {
		case left <= 0:
			v.State = certExpired
		case left <= time.Duration(critical)*24*time.Hour:
			v.State = certCritical
		case left <= time.Duration(warn)*24*time.Hour:
			v.State = certWarning
		default:
			v.State = certOK
		}
	}
	return v
}

// certificates is GET /settings/certificates, for the platform's readers:
// every certificate in use, the worst first. Never a key: only the leaf of
// tls.crt is read.
func (s *server) certificates(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	if s.cfg.Certificates == nil {
		problem(w, r, http.StatusServiceUnavailable, "the installation reads no certificates")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	now := time.Now()
	l, err := s.cfg.Certificates.List(ctx, now)
	if err != nil {
		s.cfg.Log.Error(err, "reading the certificates", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	list := l.Items
	warn, critical := s.certDays(ctx)
	v := certificatesView{Items: make([]certificateView, 0, min(len(list), maxCertificates)), WarnDays: warn, CriticalDays: critical, Measured: l.At, Stale: l.Stale}
	for _, c := range list {
		v.Items = append(v.Items, certView(c, now, warn, critical))
	}
	slices.SortFunc(v.Items, func(a, b certificateView) int {
		if d := certOrder[a.State] - certOrder[b.State]; d != 0 {
			return d
		}
		if !a.NotAfter.Equal(b.NotAfter) {
			return a.NotAfter.Compare(b.NotAfter)
		}
		return strings.Compare(a.File+a.Namespace+"/"+a.Name, b.File+b.Namespace+"/"+b.Name)
	})
	if len(v.Items) > maxCertificates {
		v.Items, v.Truncated = v.Items[:maxCertificates], true
	}
	writeJSON(w, http.StatusOK, v)
}

// maxListenerCertificates bounds the expiry entries of one Gateway's view.
const maxListenerCertificates = 256

// listenerCertificates are the expiry of the certificates a listener names
// that the Gateway may use: those the certificate list counts for it, which
// takes ReferenceGrants and the reference's kind into account (review H-1).
// A name the Gateway may not use, of another namespace or not a Secret, is
// not matched against what other Gateways use. Each once; at most left
// entries in all, so that references repeated over listeners cannot grow
// the answer (review H-2).
func listenerCertificates(list []alerting.Certificate, names []string, now time.Time, warn, critical int, left *int) []certificateView {
	var out []certificateView
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] || *left <= 0 {
			continue
		}
		seen[n] = true
		for _, c := range list {
			if c.File == "" && c.Namespace+"/"+c.Name == n {
				v := certView(c, now, warn, critical)
				// The Gateways naming it are others' to know.
				v.Gateways, v.GatewaysTotal = nil, 0
				out = append(out, v)
				*left--
				break
			}
		}
	}
	return out
}
