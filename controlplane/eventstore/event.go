// Package eventstore keeps the WAF module's events (docs/design/events.md) in
// PostgreSQL, so that what was passed or blocked can be looked back on.
//
// Everything in an event comes from a proxy and is untrusted: which gateway
// sent it is taken from the client certificate alone, its fields are
// bounded and cleaned here, and namespace and route are only a claim, which
// the query side checks against what the gateway really serves.
package eventstore

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/eventkind"
)

// Row is one event as stored.
type Row struct {
	Time          time.Time
	Gateway       string
	Namespace     string
	Route         string
	Type          string
	Phase         string
	Outcome       string
	VerdictStatus *int32
	Status        *int32
	Cause         string
	Reason        string
	RequestID     string
	ConfigVersion string
	Client        *string
	Method        string
	Host          string
	Path          string
	Signals       []byte
	LeftOut       int32
	Shortened     bool
	security      bool
	// PassReasons says why the event counts as let through unjudged; see
	// passSignals. Detail is what the signals quoted, kept only on request.
	PassReasons []string
	Detail      []byte
	// Rate is the module's rate rule reports (docs/design/behavior.md,
	// section 13), as JSON; nil when there are none.
	Rate []byte
	// Release is what a release event lifted (behavior.md, section 12), as
	// JSON; nil for any other event.
	Release []byte
	// Region is where the client address is, from the user's mmdb, as JSON;
	// nil without one (docs/design/traffic-stats.md, section 6).
	Region []byte
}

// rowOverhead is what a row takes beyond its fields, in the table and its
// indexes: TestRowSizeFollowsTheDisk holds it to what the database really uses.
const rowOverhead = 384

// size is what the row weighs, in the queue and against the rate: paths and
// hosts are the sender's to choose, so it counts what they really take and not
// an average event.
func (r *Row) size() int64 {
	n := len(r.Signals) + len(r.Detail) + len(r.Rate) + len(r.Release) + len(r.Region) + len(r.Path) + len(r.Host) + len(r.Cause) + len(r.Reason) + len(r.Method) +
		len(r.RequestID) + len(r.ConfigVersion) + len(r.Gateway) + len(r.Namespace) + len(r.Route) + rowOverhead
	if r.Client != nil {
		n += len(*r.Client)
	}
	for _, p := range r.PassReasons {
		n += len(p)
	}
	return int64(n)
}

// blocked says that the event records a request stopped or flagged, or one the
// module refused: what is kept longest when room runs out. It is the sender's
// word, as all of an event is; a gateway taken over can lie about it, and only
// within its own share.
func (r *Row) blocked() bool {
	if r.Type == "uninspected" {
		return r.Status != nil
	}
	return r.Outcome == "blocked" || r.Outcome == "flagged"
}

func (r *Row) kind() string {
	if r.blocked() {
		return kindBlocked
	}
	return kindPassed
}

// passSignals are the signals of a decision that allowed a request without
// being able to judge it whole: such requests count with the uninspected ones.
// TestSignalsAreClassified compares them with the module's source.
var passSignals = map[string]bool{
	"body-truncated": true, "body-not-parsed": true, "body-malformed": true, "body-encoded": true,
	// The body has no type that is parsed, and how it was read is a guess: a
	// backend may read it otherwise.
	"body-read-as-form": true, "body-read-as-json": true,
	"too-many-arguments": true, "response-body-truncated": true, "rule-engine-off": true,
	"context-incomplete": true, "context-unchecked": true, "context-not-run": true,
	"context-unavailable": true, "context-refused": true, "context-not-checked": true,
	"semantic-value-truncated": true, "semantic-decoding-incomplete": true, "semantic-not-run": true, "semantic-nodes-left-out": true,
	"raw-scan-truncated": true, "raw-scan-partial": true,
	// The request's work budget ran out, in time or in the process's body
	// memory: the rest of it went unread (req-budget.md).
	"budget-exhausted": true, "budget-memory": true,
	"behavior-challenge-unavailable": true, "behavior-challenge-skipped": true, "behavior-no-source": true,
	"behavior-table-full": true, "behavior-ban-list-full": true, "behavior-challenge-list-full": true,
	// The same, for a route's own scope (behavior_scope route).
	"behavior-route-ban-list-full": true, "behavior-route-challenge-list-full": true,
	// A rate rule's source not counted for want of room: a request went on
	// that a limit might have held.
	"behavior-rate-table-full": true,
}

// Signal is a signal as the API shows it: where and what kind, never what
// the request held.
type Signal struct {
	ID         string  `json:"id"`
	Layer      string  `json:"layer"`
	Category   string  `json:"category,omitempty"`
	Severity   any     `json:"severity,omitempty"`
	Confidence *string `json:"confidence,omitempty"`
	Location   string  `json:"location,omitempty"`
}

type signalDetail struct {
	ID       string `json:"id"`
	Message  string `json:"message,omitempty"`
	Data     string `json:"data,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// RateReport is what an event tells about one rate rule: its name, window
// and threshold, the count seen, whether it went over, is still over or came
// back under, and how many requests were over it since the last report.
type RateReport struct {
	Rule      string `json:"rule"`
	Window    int64  `json:"window"`
	Threshold int64  `json:"threshold"`
	Count     int64  `json:"count"`
	State     string `json:"state"`
	Limited   int64  `json:"limited"`
}

// rateState is one of the states the module writes, or "unknown": the field
// is shown and filtered on as it is, and the sender is not trusted.
func rateState(s string) string {
	switch s {
	case "over", "still-over", "released":
		return s
	}
	return "unknown"
}

// maxRate is a route's most rate rules, and so the most one event reports.
const maxRate = 16

// bounded keeps a number the module writes as 32 bits unsigned within that:
// the sender is not trusted, and one bad number must not cost the event.
func bounded(n int64) int64 { return min(max(n, 0), 1<<32-1) }

// ReleaseReport is what a release event tells: the network as configured,
// the time bans had to begin before to be lifted, and how many bans and
// challenge demands were lifted across the process's tables.
type ReleaseReport struct {
	Network    string `json:"network"`
	Before     int64  `json:"before"`
	Bans       int64  `json:"bans"`
	Challenges int64  `json:"challenges"`
}

// maxBefore bounds a release's time, which the module writes as 64 bits
// unsigned: far enough for any real one, and within a JSON number's exact
// range.
const maxBefore = 1<<53 - 1

type wireSignal struct {
	Signal
	Message  string `json:"message"`
	Data     string `json:"data"`
	Evidence string `json:"evidence"`
}

type wireEvent struct {
	Version       int          `json:"version"`
	Type          string       `json:"type"`
	Time          string       `json:"time"`
	RequestID     string       `json:"request_id"`
	ConfigVersion string       `json:"config_version"`
	Client        *string      `json:"client"`
	Method        string       `json:"method"`
	Host          string       `json:"host"`
	Path          string       `json:"path"`
	Namespace     string       `json:"namespace"`
	Route         string       `json:"route"`
	Phase         string       `json:"phase"`
	Outcome       string       `json:"outcome"`
	VerdictStatus *int32       `json:"verdict_status"`
	Cause         string       `json:"cause"`
	Signals       []wireSignal `json:"signals"`
	LeftOut       int32        `json:"signals_left_out"`
	Shortened     bool         `json:"shortened"`
	Reason        string       `json:"reason"`
	Status        *int32       `json:"status"`
	Rate          []RateReport `json:"rate"`
	// A release event's own fields.
	Network    *string `json:"network"`
	Before     *int64  `json:"before"`
	Bans       *int64  `json:"bans"`
	Challenges *int64  `json:"challenges"`
}

const (
	// As the module bounds them (docs/design/events.md, section 2).
	maxField   = 1024
	maxShort   = 256
	maxSignals = 64
	// How far an event's time may be from the clock here. It picks the
	// partition, and a proxy chooses it: an event outside has no partition.
	maxAge    = time.Hour
	maxFuture = 5 * time.Minute
	// Valid event format version.
	eventVersion = 1
)

var (
	errNotEvent = errors.New("not an event")
	errTime     = errors.New("time out of range")
	k8sLabel    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	k8sName     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
)

// clean bounds a field and removes NUL, which PostgreSQL's text and jsonb
// refuse: the module writes any request byte as \u00XX, so one NUL in a path
// would otherwise fail the whole batch it arrives in.
func clean(s string, limit int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

// Parse makes a row of one event. gateway is the sender's identity from its
// certificate; keepDetail keeps what signals quote from the request.
func Parse(raw []byte, gateway string, now time.Time, keepDetail bool) (*Row, error) {
	var e wireEvent
	if err := json.Unmarshal(raw, &e); err != nil || e.Version != eventVersion || (e.Type != "decision" && e.Type != "uninspected" && e.Type != "release") {
		return nil, errNotEvent
	}
	when, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return nil, errNotEvent
	}
	if when.Before(now.Add(-maxAge)) || when.After(now.Add(maxFuture)) {
		return nil, errTime
	}
	if e.Type == "release" {
		return parseRelease(e, when, gateway)
	}
	r := &Row{Time: when.UTC(), Gateway: gateway, Type: e.Type,
		RequestID: clean(e.RequestID, maxShort), ConfigVersion: clean(e.ConfigVersion, maxShort),
		Method: clean(e.Method, 32), Host: clean(e.Host, maxField), Path: clean(e.Path, maxField),
		Phase: clean(e.Phase, 16), Outcome: clean(e.Outcome, 16), Cause: clean(e.Cause, maxShort), Reason: clean(e.Reason, maxShort),
		VerdictStatus: e.VerdictStatus, Status: e.Status, LeftOut: e.LeftOut, Shortened: e.Shortened}
	if e.Client != nil {
		c := clean(*e.Client, maxShort)
		r.Client = &c
	}
	// A claim of the wrong form is no claim: it could not name a route.
	if k8sLabel.MatchString(e.Namespace) {
		r.Namespace = e.Namespace
	}
	if k8sName.MatchString(e.Route) {
		r.Route = e.Route
	}
	if len(e.Signals) > maxSignals {
		// Pass-class signals say why an allowed request went unjudged; they are
		// the fail-open's only trace in the pass view. Keep them over the cap,
		// first, before dropping the rest. Only an allowed decision reads pass
		// reasons, so a blocked one keeps its order and drops no attack signal
		// in their favour. The module already orders this way; this holds
		// whatever an event's signals arrive as.
		if e.Outcome == "allowed" {
			sort.SliceStable(e.Signals, func(i, j int) bool {
				return passSignals[e.Signals[i].Signal.ID] && !passSignals[e.Signals[j].Signal.ID]
			})
		}
		r.LeftOut += int32(len(e.Signals) - maxSignals)
		e.Signals = e.Signals[:maxSignals]
	}
	signals := make([]Signal, 0, len(e.Signals))
	var detail []signalDetail
	seen := map[string]bool{}
	for _, s := range e.Signals {
		v := s.Signal
		v.ID, v.Layer, v.Category = clean(v.ID, maxShort), clean(v.Layer, 16), clean(v.Category, maxShort)
		v.Location = clean(v.Location, maxField)
		switch sev := v.Severity.(type) {
		case string:
			v.Severity = clean(sev, 16)
		case float64:
		default:
			v.Severity = nil
		}
		if v.Confidence != nil {
			c := clean(*v.Confidence, 16)
			v.Confidence = &c
		}
		signals = append(signals, v)
		if e.Type == "decision" && e.Outcome == "allowed" && passSignals[v.ID] && !seen[v.ID] {
			seen[v.ID] = true
			r.PassReasons = append(r.PassReasons, v.ID)
		}
		if keepDetail && (s.Message != "" || s.Data != "" || s.Evidence != "") {
			detail = append(detail, signalDetail{ID: v.ID, Message: clean(s.Message, maxField), Data: clean(s.Data, maxField), Evidence: clean(s.Evidence, maxField)})
		}
	}
	ids := make([]string, len(e.Signals))
	for i, s := range e.Signals {
		ids[i] = s.ID
	}
	r.security = eventkind.Fields{Type: e.Type, Outcome: e.Outcome, Reason: e.Reason, Status: e.Status != nil, Signals: ids, LeftOut: r.LeftOut, Shorter: e.Shortened}.Security()
	if e.Type == "uninspected" && r.Reason != "" {
		r.PassReasons = []string{r.Reason}
	}
	if len(e.Rate) > 0 {
		rate := e.Rate[:min(len(e.Rate), maxRate)]
		kept := make([]RateReport, len(rate))
		for i, x := range rate {
			kept[i] = RateReport{Rule: clean(x.Rule, maxShort), Window: bounded(x.Window), Threshold: bounded(x.Threshold),
				Count: bounded(x.Count), State: rateState(x.State), Limited: bounded(x.Limited)}
		}
		if r.Rate, err = json.Marshal(kept); err != nil {
			return nil, errNotEvent
		}
	}
	if r.Signals, err = json.Marshal(signals); err != nil {
		return nil, errNotEvent
	}
	if detail != nil {
		if r.Detail, err = json.Marshal(detail); err != nil {
			return nil, errNotEvent
		}
	}
	return r, nil
}

// parseRelease makes a row of a release event: no request, so none of the
// request's fields, and no namespace or route, the release being the
// gateway's. The network must read as one, as the module writes it, and every
// number be there: without them the event says nothing.
func parseRelease(e wireEvent, when time.Time, gateway string) (*Row, error) {
	if e.Network == nil || e.Before == nil || e.Bans == nil || e.Challenges == nil {
		return nil, errNotEvent
	}
	p, err := netip.ParsePrefix(*e.Network)
	if err != nil || p.Masked() != p || p.Addr().Zone() != "" {
		return nil, errNotEvent
	}
	rel, err := json.Marshal(ReleaseReport{Network: p.String(), Before: min(max(*e.Before, 0), maxBefore),
		Bans: bounded(*e.Bans), Challenges: bounded(*e.Challenges)})
	if err != nil {
		return nil, errNotEvent
	}
	// Kept, as anything out of the ordinary is: a ban lifted is worth seeing.
	return &Row{Time: when.UTC(), Gateway: gateway, Type: "release", Signals: []byte("[]"), Release: rel, security: true}, nil
}
