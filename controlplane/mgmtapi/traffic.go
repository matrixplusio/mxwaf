package mgmtapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// TrafficQuerier reads the traffic statistics (docs/design/traffic-stats.md).
type TrafficQuerier interface {
	TrafficState(ctx context.Context) (eventstore.TrafficState, error)
	TrafficCounters(ctx context.Context, sc traffic.Scope, hourly bool, from, to time.Time) ([]eventstore.TimedCounters, error)
	TrafficRows(ctx context.Context, sc traffic.Scope, hourly bool, from, to time.Time, want eventstore.Want, fn func(eventstore.TrafficRow) error) error
	TrafficPresence(ctx context.Context, gateways []string, all bool, from, to time.Time) ([]traffic.Presence, error)
	TrafficRates(ctx context.Context, gateways []string, all bool, since time.Time) ([]traffic.RateRow, error)
	Attackers(ctx context.Context, sc traffic.Scope, from, to time.Time, limit int) ([]eventstore.Attacker, error)
}

// What a traffic answer may lack, beyond the events' values.
const (
	incompleteHashKey = "hash-key-changed"
	incompleteEvicted = "evicted"
	incompleteMinutes = "minute-retention"
	// Routes past a gateway's bound were folded into its other routes, which
	// a view by namespace or by route cannot see.
	incompleteFolded   = "folded"
	maxTrafficRange    = 31 * 24 * time.Hour
	maxTrafficNS       = 20
	maxTrafficRoutes   = 20
	maxSeriesPoints    = 1500
	maxSeriesMetrics   = 8
	settleMinutes      = 2
	trafficAlignment   = "utc-hour"
	defaultTrafficSpan = time.Hour
)

var trafficCommon = []string{"namespaces", "gateway", "platform", "routes", "from", "to", "tz"}

// trafficReq is a traffic request once its view is authorised and its
// common parameters read.
type trafficReq struct {
	scope      traffic.Scope
	from, to   time.Time
	tz         int
	zone       *time.Location
	now        time.Time
	state      eventstore.TrafficState
	incomplete []string
	values     url.Values
	platform   bool
}

func (q *trafficReq) addIncomplete(v string) {
	if !slices.Contains(q.incomplete, v) {
		q.incomplete = append(q.incomplete, v)
	}
}

func (q *trafficReq) fmt(t time.Time) string { return t.In(q.zone).Format(time.RFC3339) }

func (q *trafficReq) settled() time.Time {
	return q.now.Truncate(time.Minute).Add(-settleMinutes * time.Minute)
}

func floorHour(t time.Time) time.Time { return t.UTC().Truncate(time.Hour) }

func ceilHour(t time.Time) time.Time {
	f := floorHour(t)
	if f.Equal(t) {
		return f
	}
	return f.Add(time.Hour)
}

// sketchRange is the whole hours covering the request.
func (q *trafficReq) sketchRange() (time.Time, time.Time) { return floorHour(q.from), ceilHour(q.to) }

type trafficHandler func(w http.ResponseWriter, r *http.Request, q *trafficReq)

// trafficEndpoint reads and authorises the view, then the rest: the
// contract's order, authentication, authorisation, the request itself.
// timed is false for /rate, which takes no range.
func (s *server) trafficEndpoint(extra []string, timed, attackers bool, h trafficHandler) http.HandlerFunc {
	allowed := append(slices.Clone(trafficCommon), extra...)
	if !timed {
		allowed = slices.DeleteFunc(allowed, func(k string) bool { return k == "from" || k == "to" || k == "tz" })
	}
	return s.eventLimited(func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()
		for k, v := range values {
			if !slices.Contains(allowed, k) {
				problem(w, r, http.StatusBadRequest, "unknown query parameter "+strconv.Quote(clip(k, 64)))
				return
			}
			if len(v) > 1 {
				problem(w, r, http.StatusBadRequest, k+" is given more than once")
				return
			}
		}
		q := &trafficReq{values: values, now: time.Now(), zone: time.UTC}
		if !s.trafficView(w, r, q, attackers) {
			return
		}
		if s.cfg.Traffic == nil || s.cfg.Snapshots == nil {
			problem(w, r, http.StatusServiceUnavailable, "no event store is configured")
			return
		}
		if !s.trafficRoutes(w, r, q) {
			return
		}
		st, err := s.cfg.Traffic.TrafficState(r.Context())
		if err != nil {
			s.cfg.Log.Error(err, "reading the traffic state", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		if !st.Known {
			st.MinuteRetention, st.HourRetention = eventstore.DefaultMinuteRetention, eventstore.DefaultHourRetention
		}
		q.state = st
		if timed && !trafficRange(w, r, q) {
			return
		}
		if !s.trafficScope(w, r, q) {
			return
		}
		h(w, r, q)
	})
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// trafficView reads the one view asked for and authorises it. A failure
// says nothing of whether anything exists.
func (s *server) trafficView(w http.ResponseWriter, r *http.Request, q *trafficReq, attackers bool) bool {
	ns, gw, platform := q.values.Get("namespaces"), q.values.Get("gateway"), q.values.Get("platform")
	n := 0
	for _, v := range []string{ns, gw, platform} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		problem(w, r, http.StatusBadRequest, "give exactly one of namespaces, gateway and platform")
		return false
	}
	switch {
	case platform != "":
		if platform != "true" {
			problem(w, r, http.StatusBadRequest, "platform is true")
			return false
		}
		// Global administrators only: an account for every namespace, or
		// cluster-wide list wafpolicies (a review without a namespace).
		if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list"}) != 0 {
			return false
		}
		// Addresses, every namespace's: also what reading every route takes.
		if attackers && s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "list"}) != 0 {
			return false
		}
		q.platform = true
		q.scope.All = true
	case gw != "":
		gns, name, ok := strings.Cut(gw, "/")
		if !ok || len(gns) > 63 || !dnsLabel.MatchString(gns) || len(name) > 253 || !objectName.MatchString(name) {
			problem(w, r, http.StatusBadRequest, "gateway is namespace/name")
			return false
		}
		if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "gateways", Subresource: "events", Verb: "get", Namespace: gns, Name: name}) != 0 {
			return false
		}
		q.platform = true
		// The Gateway as it is now, and only the rows since it was made: the
		// permission names a namespace and a name, which a later owner of
		// the same names would hold too, and the rows a predecessor left are
		// not theirs. No Gateway, nothing to read, as for its events.
		var object gatewayv1.Gateway
		if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Namespace: gns, Name: name}, &object); err != nil {
			if apierrors.IsNotFound(err) {
				problem(w, r, http.StatusNotFound, "")
			} else {
				s.cfg.Log.Error(err, "reading", "request", requestID(r))
				problem(w, r, http.StatusServiceUnavailable, "")
			}
			return false
		}
		q.scope.GatewaySince = object.CreationTimestamp.Time
		id := controller.SnapshotKey(gns, name)
		if s.cfg.Snapshots != nil {
			if snap := s.cfg.Snapshots.Snapshot(gns, name); snap != nil {
				id = snap.Gateway
			} else {
				q.addIncomplete(incompleteNoSnap)
			}
		}
		q.scope.Gateways = []string{id}
	default:
		names := strings.Split(ns, ",")
		if len(names) > maxTrafficNS {
			problem(w, r, http.StatusBadRequest, "namespaces names 1 to 20 namespaces")
			return false
		}
		seen := map[string]bool{}
		for _, n := range names {
			if len(n) > 63 || !dnsLabel.MatchString(n) || seen[n] {
				problem(w, r, http.StatusBadRequest, "namespaces is a comma-separated list of distinct namespace names")
				return false
			}
			seen[n] = true
		}
		var refused []string
		for _, n := range names {
			ok, err := s.cfg.Authz.Allowed(r.Context(), userOf(r), Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "list", Namespace: n})
			if err != nil {
				s.unanswered(w, r, err)
				return false
			}
			if !ok {
				refused = append(refused, "may not read namespace "+n)
			}
		}
		if len(refused) > 0 {
			problemList(w, r, http.StatusForbidden, refused)
			return false
		}
		slices.Sort(names)
		for _, n := range names {
			q.scope.Pairs = append(q.scope.Pairs, traffic.Pair{Namespace: n})
		}
	}
	return true
}

// problemList is a problem with one entry per problem found, each only
// repeating what the caller gave.
func problemList(w http.ResponseWriter, r *http.Request, status int, problems []string) {
	body := map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "instance": requestID(r), "problems": problems}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// trafficRoutes reads routes, which only narrows the view: a route outside
// it is a mistake, not an empty answer.
func (s *server) trafficRoutes(w http.ResponseWriter, r *http.Request, q *trafficReq) bool {
	v := q.values.Get("routes")
	if v == "" {
		return true
	}
	items := strings.Split(v, ",")
	if len(items) > maxTrafficRoutes {
		problem(w, r, http.StatusBadRequest, "routes names 1 to 20 routes")
		return false
	}
	for _, it := range items {
		ns, name, ok := strings.Cut(it, "/")
		if !ok || len(ns) > 63 || !dnsLabel.MatchString(ns) || len(name) > 253 || !objectName.MatchString(name) {
			problem(w, r, http.StatusBadRequest, "routes is a comma-separated list of namespace/name")
			return false
		}
		if len(q.scope.Pairs) > 0 && !slices.ContainsFunc(q.scope.Pairs, func(p traffic.Pair) bool { return p.Namespace == ns }) {
			problem(w, r, http.StatusBadRequest, "a route of routes is not in the namespaces asked for")
			return false
		}
		if !slices.Contains(q.scope.Routes, [2]string{ns, name}) {
			q.scope.Routes = append(q.scope.Routes, [2]string{ns, name})
		}
	}
	return true
}

// trafficRange reads from, to and tz: whole minutes, from before to, at
// most 31 days apart, not before the hour rows kept.
func trafficRange(w http.ResponseWriter, r *http.Request, q *trafficReq) bool {
	q.to = q.now.UTC().Truncate(time.Minute)
	if v := q.values.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil || !t.Equal(t.Truncate(time.Minute)) {
			problem(w, r, http.StatusBadRequest, "to is an RFC 3339 time on a whole minute")
			return false
		}
		q.to = t.UTC()
	}
	q.from = q.to.Add(-defaultTrafficSpan)
	if v := q.values.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil || !t.Equal(t.Truncate(time.Minute)) {
			problem(w, r, http.StatusBadRequest, "from is an RFC 3339 time on a whole minute")
			return false
		}
		q.from = t.UTC()
	}
	if !q.from.Before(q.to) || q.to.Sub(q.from) > maxTrafficRange {
		problem(w, r, http.StatusBadRequest, "from must be before to and at most 31 days from it")
		return false
	}
	if q.state.HourRetention > 0 && q.from.Before(q.now.Add(-q.state.HourRetention).Truncate(time.Hour)) {
		problem(w, r, http.StatusBadRequest, "from is before the statistics kept")
		return false
	}
	if v := q.values.Get("tz"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < -720 || n > 840 {
			problem(w, r, http.StatusBadRequest, "tz is minutes from UTC, from -720 to 840")
			return false
		}
		q.tz = n
	}
	q.zone = time.FixedZone("", q.tz*60)
	return true
}

// trafficScope turns a namespaces view into its rows: each namespace as
// served by the gateways serving one of its routes now, and from the time
// the namespace of that name was made.
func (s *server) trafficScope(w http.ResponseWriter, r *http.Request, q *trafficReq) bool {
	if len(q.scope.Pairs) == 0 {
		return true
	}
	var pairs []traffic.Pair
	for _, p := range q.scope.Pairs {
		var object corev1.Namespace
		err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Name: p.Namespace}, &object)
		if err != nil && !apierrors.IsNotFound(err) {
			s.cfg.Log.Error(err, "reading", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return false
		}
		if err != nil {
			q.addIncomplete(incompleteNotServed)
			continue
		}
		gws, unknown, err := s.tenantGateways(r, p.Namespace, "")
		if err != nil {
			s.cfg.Log.Error(err, "listing", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return false
		}
		if unknown {
			q.addIncomplete(incompleteNoSnap)
		} else if len(gws) == 0 {
			q.addIncomplete(incompleteNotServed)
		}
		for _, g := range gws {
			pairs = append(pairs, traffic.Pair{Gateway: g, Namespace: p.Namespace, Since: object.CreationTimestamp.Time})
		}
	}
	q.scope.Pairs = pairs
	return true
}

// countPlan splits a range into what the hour rows answer and what the
// minute rows do: minutes within their retention, hours before. approx says
// that the hours reach past the range asked for.
type countPlan struct {
	hourFrom, hourTo, minFrom, minTo time.Time
	approx                           bool
}

func planCounts(from, to, now time.Time, minuteRetention time.Duration) countPlan {
	start := now.Add(-minuteRetention).UTC().Truncate(time.Minute).Add(time.Minute)
	if !from.Before(start) {
		return countPlan{minFrom: from, minTo: to}
	}
	cut := ceilHour(start)
	p := countPlan{hourFrom: floorHour(from), hourTo: cut}
	if !cut.Before(to) {
		p.hourTo = ceilHour(to)
		p.approx = !p.hourTo.Equal(to)
	} else {
		p.minFrom, p.minTo = cut, to
	}
	p.approx = p.approx || !p.hourFrom.Equal(from)
	return p
}

func (s *server) sumCounters(ctx context.Context, q *trafficReq, p countPlan) (traffic.Counters, error) {
	var total traffic.Counters
	for _, seg := range []struct {
		hourly   bool
		from, to time.Time
	}{{true, p.hourFrom, p.hourTo}, {false, p.minFrom, p.minTo}} {
		rows, err := s.cfg.Traffic.TrafficCounters(ctx, q.scope, seg.hourly, seg.from, seg.to)
		if err != nil {
			return total, err
		}
		for i := range rows {
			total.Add(&rows[i].C)
		}
	}
	return total, nil
}

// coverage reads the presence maps of the view's gateways and counts them.
func (s *server) coverage(ctx context.Context, q *trafficReq, b traffic.Buckets) (traffic.Coverage, error) {
	gws := q.scope.GatewaySet()
	rows, err := s.cfg.Traffic.TrafficPresence(ctx, gws, q.scope.All, b.Starts[0], b.End)
	if err != nil {
		return traffic.Coverage{}, err
	}
	// Gateway and platform views hold the other routes' rows; views by
	// namespace or route do not.
	hides := (!q.scope.All && len(q.scope.Gateways) == 0) || len(q.scope.Routes) > 0
	if hides && traffic.FoldedIn(rows, b.Starts[0], b.End) {
		q.addIncomplete(incompleteFolded)
	}
	return traffic.ComputeCoverage(rows, b, q.settled()), nil
}

// markRange adds what the range itself may lack: rows deleted early, and a
// hash key that changed inside it.
func (s *server) markRange(q *trafficReq, from, to time.Time) {
	if !q.state.EvictedBefore.IsZero() && from.Before(q.state.EvictedBefore) {
		q.addIncomplete(incompleteEvicted)
	}
	if s.cfg.TrafficKeySince != nil {
		if since := s.cfg.TrafficKeySince(); !since.IsZero() && from.Before(since) && to.After(since) {
			q.addIncomplete(incompleteHashKey)
		}
	}
}

func (s *server) trafficFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.cfg.Log.Error(err, "reading the traffic statistics", "request", requestID(r))
	problem(w, r, http.StatusServiceUnavailable, "")
}

func (q *trafficReq) incompleteList() []string {
	if q.incomplete == nil {
		return []string{}
	}
	return q.incomplete
}

func (q *trafficReq) coverageBody(c traffic.Coverage, partsMissing int64) map[string]any {
	return map[string]any{"expected": c.TotalExpected, "received": c.TotalReceived, "partsMissing": partsMissing, "settledTo": q.fmt(q.settled())}
}

func statusGroup(c *traffic.Counters, first int) map[string]int64 {
	return map[string]int64{"1xx": c[first], "2xx": c[first+1], "3xx": c[first+2], "4xx": c[first+3], "5xx": c[first+4], "none": c[first+5]}
}

func latencyBody(c *traffic.Counters) map[string]any {
	p50, o1 := traffic.Percentile(c, 0.50)
	p95, o2 := traffic.Percentile(c, 0.95)
	p99, o3 := traffic.Percentile(c, 0.99)
	return map[string]any{"p50Micros": p50, "p95Micros": p95, "p99Micros": p99, "overflow": o1 || o2 || o3, "estimate": true}
}

// mergeHours merges the hour rows of the range, calling each with every row.
func (s *server) mergeHours(ctx context.Context, q *trafficReq, from, to time.Time, want eventstore.Want, each func(eventstore.TrafficRow)) (traffic.Hour, error) {
	var h traffic.Hour
	err := s.cfg.Traffic.TrafficRows(ctx, q.scope, true, from, to, want, func(row eventstore.TrafficRow) error {
		h.Add(&row.Hour, false)
		if each != nil {
			each(row)
		}
		return nil
	})
	return h, err
}

func (s *server) trafficSummary(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	plan := planCounts(q.from, q.to, q.now, q.state.MinuteRetention)
	if plan.approx {
		q.addIncomplete(incompleteMinutes)
	}
	total, err := s.sumCounters(ctx, q, plan)
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	sf, st := q.sketchRange()
	h, err := s.mergeHours(ctx, q, sf, st, eventstore.Want{Sketches: true}, nil)
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	cov, err := s.coverage(ctx, q, traffic.Buckets{Starts: []time.Time{q.from}, End: q.to})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	s.markRange(q, sf, st)
	writeJSON(w, http.StatusOK, map[string]any{
		"from": q.fmt(q.from), "to": q.fmt(q.to), "tz": q.tz, "alignment": trafficAlignment,
		"sketchFrom": q.fmt(sf), "sketchTo": q.fmt(st),
		"requests": total[traffic.CRequests], "pageViews": total[traffic.CPageViews],
		"visitors":   map[string]any{"value": h.Visitors.Estimate(), "estimate": true},
		"addresses":  map[string]any{"value": h.Addresses.Estimate(), "estimate": true},
		"outcomes":   map[string]int64{"blocked": total[traffic.CBlocked], "recorded": total[traffic.CRecorded], "unjudged": total[traffic.CUnjudged]},
		"status":     map[string]any{"waf": statusGroup(&total, traffic.CWAF1xx), "upstream": statusGroup(&total, traffic.CUp1xx)},
		"wafLatency": latencyBody(&total),
		"coverage":   q.coverageBody(cov, total[traffic.CPartsMissing]),
		"incomplete": q.incompleteList(),
	})
}

// seriesMetrics are the metrics of /traffic/series and what each reads.
var seriesMetrics = map[string]func(c *traffic.Counters) int64{
	"requests": func(c *traffic.Counters) int64 { return c[traffic.CRequests] }, "pageViews": func(c *traffic.Counters) int64 { return c[traffic.CPageViews] },
	"blocked": func(c *traffic.Counters) int64 { return c[traffic.CBlocked] }, "recorded": func(c *traffic.Counters) int64 { return c[traffic.CRecorded] },
	"unjudged": func(c *traffic.Counters) int64 { return c[traffic.CUnjudged] },
	"waf.3xx":  func(c *traffic.Counters) int64 { return c[traffic.CWAF3xx] }, "waf.4xx": func(c *traffic.Counters) int64 { return c[traffic.CWAF4xx] },
	"waf.5xx":      func(c *traffic.Counters) int64 { return c[traffic.CWAF5xx] },
	"upstream.2xx": func(c *traffic.Counters) int64 { return c[traffic.CUp2xx] }, "upstream.3xx": func(c *traffic.Counters) int64 { return c[traffic.CUp3xx] },
	"upstream.4xx": func(c *traffic.Counters) int64 { return c[traffic.CUp4xx] }, "upstream.5xx": func(c *traffic.Counters) int64 { return c[traffic.CUp5xx] },
	"upstream.none":    func(c *traffic.Counters) int64 { return c[traffic.CUpNone] },
	"wafP50":           func(c *traffic.Counters) int64 { v, _ := traffic.Percentile(c, 0.5); return v },
	"wafP95":           func(c *traffic.Counters) int64 { v, _ := traffic.Percentile(c, 0.95); return v },
	"wafP99":           func(c *traffic.Counters) int64 { v, _ := traffic.Percentile(c, 0.99); return v },
	"listHits":         func(c *traffic.Counters) int64 { return c.ListHits() },
	"rateLimited":      func(c *traffic.Counters) int64 { return c[traffic.CRateLimited] },
	"rateStarted":      func(c *traffic.Counters) int64 { return c[traffic.CRateStarted] },
	"challengeAsked":   func(c *traffic.Counters) int64 { return c[traffic.CChallengeAsked] },
	"challengePassed":  func(c *traffic.Counters) int64 { return c[traffic.CChallengePassed] },
	"challengeInvalid": func(c *traffic.Counters) int64 { return c[traffic.CChallengeInvalid] },
	"bans":             func(c *traffic.Counters) int64 { return c[traffic.CActionBan] },
	"visitors":         nil, "addresses": nil,
}

var estimateMetrics = map[string]bool{"visitors": true, "addresses": true, "wafP50": true, "wafP95": true, "wafP99": true}

// seriesBuckets lays out the buckets of a step: minutes, UTC hours, or days
// from the time zone's midnights. Hour rows are UTC hours, so hour and day
// buckets are whole rows only in a zone of whole hours; trafficSeries
// refuses the others.
func seriesBuckets(step string, from, to time.Time, zone *time.Location) traffic.Buckets {
	var b traffic.Buckets
	switch step {
	case "minute":
		for t := from; t.Before(to); t = t.Add(time.Minute) {
			b.Starts = append(b.Starts, t)
		}
		b.End = to
	case "hour":
		for t := floorHour(from); t.Before(to); t = t.Add(time.Hour) {
			b.Starts = append(b.Starts, t)
		}
		b.End = ceilHour(to)
	case "day":
		b.Starts = []time.Time{floorHour(from)}
		local := from.In(zone)
		next := time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, zone)
		for ; next.Before(to); next = next.AddDate(0, 0, 1) {
			b.Starts = append(b.Starts, next.UTC())
		}
		b.End = ceilHour(to)
	}
	return b
}

func (s *server) trafficSeries(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	step := q.values.Get("step")
	if step != "minute" && step != "hour" && step != "day" {
		problem(w, r, http.StatusBadRequest, "step is minute, hour or day")
		return
	}
	raw := q.values.Get("metrics")
	if raw == "" || len(raw) > 256 {
		problem(w, r, http.StatusBadRequest, "metrics names 1 to 8 metrics")
		return
	}
	metrics := strings.Split(raw, ",")
	if len(metrics) > maxSeriesMetrics {
		problem(w, r, http.StatusBadRequest, "metrics names 1 to 8 metrics")
		return
	}
	sketches := false
	for i, m := range metrics {
		if _, ok := seriesMetrics[m]; !ok || slices.Contains(metrics[:i], m) {
			problem(w, r, http.StatusBadRequest, "metrics names distinct metrics of the contract's list")
			return
		}
		if m == "visitors" || m == "addresses" {
			if step == "minute" {
				problem(w, r, http.StatusBadRequest, "visitors and addresses take step hour or day")
				return
			}
			sketches = true
		}
	}
	minuteStart := q.now.Add(-q.state.MinuteRetention).UTC().Truncate(time.Minute).Add(time.Minute)
	if step == "minute" && q.from.Before(minuteStart) {
		step = "hour"
		q.addIncomplete(incompleteMinutes)
	}
	if step != "minute" && q.tz%60 != 0 {
		// Its hours and midnights would cut UTC hour rows, which cannot be
		// split.
		problem(w, r, http.StatusBadRequest, "step hour or day (or minutes past the minute retention) needs tz in whole hours")
		return
	}
	b := seriesBuckets(step, q.from, q.to, q.zone)
	if len(b.Starts) > maxSeriesPoints {
		problem(w, r, http.StatusBadRequest, "the series would have more than 1500 points")
		return
	}
	hourly := step != "minute"
	from, to := q.from, q.to
	if hourly {
		from, to = b.Starts[0], b.End
	}
	per := make([]traffic.Counters, len(b.Starts))
	rows, err := s.cfg.Traffic.TrafficCounters(ctx, q.scope, hourly, from, to)
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	missing := make([]int64, len(b.Starts))
	for i := range rows {
		if j := b.Index(rows[i].Time); j >= 0 {
			per[j].Add(&rows[i].C)
		}
	}
	var visitors, addresses []traffic.HLL
	if sketches {
		visitors, addresses = make([]traffic.HLL, len(b.Starts)), make([]traffic.HLL, len(b.Starts))
		err := s.cfg.Traffic.TrafficRows(ctx, q.scope, true, from, to, eventstore.Want{Sketches: true}, func(row eventstore.TrafficRow) error {
			if j := b.Index(row.Time); j >= 0 {
				visitors[j].Merge(row.Hour.Visitors)
				addresses[j].Merge(row.Hour.Addresses)
			}
			return nil
		})
		if err != nil {
			s.trafficFailed(w, r, err)
			return
		}
	}
	cov, err := s.coverage(ctx, q, b)
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	times := make([]string, len(b.Starts))
	for i, t := range b.Starts {
		times[i] = q.fmt(t)
		missing[i] = per[i][traffic.CPartsMissing]
	}
	series := map[string][]int64{}
	estimate := map[string]bool{}
	for _, m := range metrics {
		vals := make([]int64, len(b.Starts))
		for i := range b.Starts {
			switch m {
			case "visitors":
				vals[i] = visitors[i].Estimate()
			case "addresses":
				vals[i] = addresses[i].Estimate()
			default:
				vals[i] = seriesMetrics[m](&per[i])
			}
		}
		series[m] = vals
		if estimateMetrics[m] {
			estimate[m] = true
		}
	}
	s.markRange(q, from, to)
	writeJSON(w, http.StatusOK, map[string]any{
		"from": q.fmt(q.from), "to": q.fmt(q.to), "tz": q.tz, "step": step, "alignment": trafficAlignment,
		"times": times, "series": series, "estimate": estimate,
		"coverage":   map[string]any{"expected": cov.Expected, "received": cov.Received, "partsMissing": missing, "settledTo": q.fmt(q.settled())},
		"incomplete": q.incompleteList(),
	})
}

func boundedInt(w http.ResponseWriter, r *http.Request, values url.Values, name string, lo, hi, def int) (int, bool) {
	v := values.Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		problem(w, r, http.StatusBadRequest, name+" is a whole number from "+strconv.Itoa(lo)+" to "+strconv.Itoa(hi))
		return 0, false
	}
	return n, true
}

var topDimensions = map[string]func(t *traffic.Tops) traffic.Top{
	"os": func(t *traffic.Tops) traffic.Top { return t.OS }, "browser": func(t *traffic.Tops) traffic.Top { return t.Browser },
	"referrer-host": func(t *traffic.Tops) traffic.Top { return t.ReferrerHost }, "referrer-page": func(t *traffic.Tops) traffic.Top { return t.ReferrerPage },
	"host": func(t *traffic.Tops) traffic.Top { return t.Host }, "page": func(t *traffic.Tops) traffic.Top { return t.Page },
	"status": nil,
}

func (s *server) trafficTop(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	dim := q.values.Get("dimension")
	pick, ok := topDimensions[dim]
	if !ok {
		problem(w, r, http.StatusBadRequest, "dimension is os, browser, status, referrer-host, referrer-page, host or page")
		return
	}
	limit, ok := boundedInt(w, r, q.values, "limit", 1, 64, 10)
	if !ok {
		return
	}
	sf, st := q.sketchRange()
	var total traffic.Counters
	h, err := s.mergeHours(ctx, q, sf, st, eventstore.Want{Tops: pick != nil, Extras: pick == nil}, func(row eventstore.TrafficRow) { total.Add(&row.C) })
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	cov, err := s.coverage(ctx, q, traffic.Buckets{Starts: []time.Time{sf}, End: st})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	items := []map[string]any{}
	var shown int64
	if pick == nil {
		t := traffic.Top{}
		for k, n := range h.Extras.Codes {
			t[k] = traffic.TopEntry{Count: n}
		}
		for _, it := range t.Sorted() {
			if len(items) == limit {
				break
			}
			code, group, _ := strings.Cut(it.Key, "/")
			items = append(items, map[string]any{"key": code, "group": group, "count": it.Count})
			shown += it.Count
		}
	} else {
		for _, it := range pick(&h.Tops).Sorted() {
			if len(items) == limit {
				break
			}
			items = append(items, map[string]any{"key": it.Key, "count": it.Count})
			shown += it.Count
		}
	}
	s.markRange(q, sf, st)
	writeJSON(w, http.StatusOK, map[string]any{"dimension": dim, "sketchFrom": q.fmt(sf), "sketchTo": q.fmt(st), "estimate": true,
		"items": items, "other": max(total[traffic.CRequests]-shown, 0), "total": total[traffic.CRequests],
		"coverage": q.coverageBody(cov, total[traffic.CPartsMissing]), "incomplete": q.incompleteList()})
}

// maxPathKeys bounds the paths a merge holds: each row keeps 128.
const maxPathKeys = 1 << 16

func (s *server) trafficPaths(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	sort := q.values.Get("sort")
	if sort == "" {
		sort = "requests"
	}
	if sort != "requests" && sort != "blocked" && sort != "last-seen" {
		problem(w, r, http.StatusBadRequest, "sort is requests, blocked or last-seen")
		return
	}
	limit, ok := boundedInt(w, r, q.values, "limit", 1, 128, 50)
	if !ok {
		return
	}
	sf, st := q.sketchRange()
	type pathKey struct{ ns, route, path string }
	paths := map[pathKey]traffic.TopEntry{}
	var partsMissing int64
	err := s.cfg.Traffic.TrafficRows(ctx, q.scope, true, sf, st, eventstore.Want{Tops: true}, func(row eventstore.TrafficRow) error {
		partsMissing += row.C[traffic.CPartsMissing]
		for k, e := range row.Hour.Tops.Page {
			pk := pathKey{row.Namespace, row.Route, k}
			cur, seen := paths[pk]
			if !seen && len(paths) >= maxPathKeys {
				continue
			}
			paths[pk] = traffic.TopEntry{Count: cur.Count + e.Count, Blocked: cur.Blocked + e.Blocked, Last: max(cur.Last, e.Last)}
		}
		return nil
	})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	cov, err := s.coverage(ctx, q, traffic.Buckets{Starts: []time.Time{sf}, End: st})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	type item struct {
		k pathKey
		e traffic.TopEntry
	}
	list := make([]item, 0, len(paths))
	for k, e := range paths {
		list = append(list, item{k, e})
	}
	slices.SortFunc(list, func(a, b item) int {
		var c int
		switch sort {
		case "blocked":
			c = cmp.Compare(b.e.Blocked, a.e.Blocked)
		case "last-seen":
			c = cmp.Compare(b.e.Last, a.e.Last)
		}
		return cmp.Or(c, cmp.Compare(b.e.Count, a.e.Count), cmp.Compare(a.k.ns, b.k.ns), cmp.Compare(a.k.route, b.k.route), cmp.Compare(a.k.path, b.k.path))
	})
	items := []map[string]any{}
	for _, it := range list[:min(limit, len(list))] {
		items = append(items, map[string]any{"namespace": it.k.ns, "route": it.k.route, "path": it.k.path, "requests": it.e.Count,
			"blocked": it.e.Blocked, "lastSeen": q.fmt(time.Unix(it.e.Last, 0))})
	}
	s.markRange(q, sf, st)
	writeJSON(w, http.StatusOK, map[string]any{"sketchFrom": q.fmt(sf), "sketchTo": q.fmt(st), "estimate": true, "items": items,
		"coverage": q.coverageBody(cov, partsMissing), "incomplete": q.incompleteList()})
}

func (s *server) trafficRegions(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	kind := q.values.Get("kind")
	if kind == "" {
		kind = "all"
	}
	if kind != "all" && kind != "blocked" {
		problem(w, r, http.StatusBadRequest, "kind is all or blocked")
		return
	}
	scope := q.values.Get("scope")
	if scope == "" {
		scope = "world"
	}
	country := ""
	if scope != "world" {
		c, ok := strings.CutPrefix(scope, "country:")
		if !ok || len(c) != 2 || !traffic.ValidRegionCode(c) {
			problem(w, r, http.StatusBadRequest, "scope is world or country: and an ISO 3166-1 code, such as country:CN")
			return
		}
		country = c
	}
	sf, st := q.sketchRange()
	var partsMissing int64
	h, err := s.mergeHours(ctx, q, sf, st, eventstore.Want{Regions: true}, func(row eventstore.TrafficRow) { partsMissing += row.C[traffic.CPartsMissing] })
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	cov, err := s.coverage(ctx, q, traffic.Buckets{Starts: []time.Time{sf}, End: st})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	reg := &h.Regions.All
	if kind == "blocked" {
		reg = &h.Regions.Blocked
	}
	items, unknown, unresolved, internal := traffic.ScopeRegions(reg, country)
	if !q.state.Regions {
		// No mmdb: nothing could be placed, whatever the rows say.
		items = []traffic.RegionItem{}
	}
	s.markRange(q, sf, st)
	writeJSON(w, http.StatusOK, map[string]any{"kind": kind, "scope": scope, "available": q.state.Regions, "sketchFrom": q.fmt(sf), "sketchTo": q.fmt(st),
		"estimate": true, "items": items[:min(len(items), traffic.MaxRegionCodes)], "unknown": unknown, "unresolved": unresolved,
		"internal": internal, "coverage": q.coverageBody(cov, partsMissing), "incomplete": q.incompleteList()})
}

func (s *server) trafficRate(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	last, ok := boundedInt(w, r, q.values, "last", 60, 3600, 300)
	if !ok {
		return
	}
	if last%5 != 0 {
		problem(w, r, http.StatusBadRequest, "last is a multiple of 5")
		return
	}
	n := last / 5
	end := q.now.UTC().Truncate(traffic.RateStep)
	rows, err := s.cfg.Traffic.TrafficRates(r.Context(), q.scope.GatewaySet(), q.scope.All, end.Add(-time.Duration(n)*traffic.RateStep))
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	a := traffic.BuildRate(rows, q.scope, end, n)
	times := make([]string, n)
	for i, t := range a.Times {
		times[i] = t.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{"step": 5, "times": times, "requests": a.Requests, "blocked": a.Blocked,
		"instances": a.Instances, "expectedInstances": a.ExpectedInstances, "incomplete": q.incompleteList()})
}

// maxModuleSignals is the most signals an answer names, by count.
const (
	maxModuleSignals = 32
	maxModuleRates   = 1024
)

func (s *server) trafficModules(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	ctx := r.Context()
	plan := planCounts(q.from, q.to, q.now, q.state.MinuteRetention)
	if plan.approx {
		q.addIncomplete(incompleteMinutes)
	}
	var total traffic.Counters
	signals := traffic.Counts{}
	type rateKey struct{ ns, route, rule string }
	rates := map[rateKey][2]int64{}
	for _, seg := range []struct {
		hourly   bool
		from, to time.Time
	}{{true, plan.hourFrom, plan.hourTo}, {false, plan.minFrom, plan.minTo}} {
		err := s.cfg.Traffic.TrafficRows(ctx, q.scope, seg.hourly, seg.from, seg.to, eventstore.Want{Extras: true}, func(row eventstore.TrafficRow) error {
			total.Add(&row.C)
			for k, n := range row.Hour.Extras.Signals {
				signals.AddBounded(k, n, 4096)
			}
			for rule, v := range row.Hour.Extras.Rate {
				k := rateKey{row.Namespace, row.Route, rule}
				if _, ok := rates[k]; !ok && len(rates) >= 4*maxModuleRates {
					continue
				}
				cur := rates[k]
				rates[k] = [2]int64{cur[0] + v[0], cur[1] + v[1]}
			}
			return nil
		})
		if err != nil {
			s.trafficFailed(w, r, err)
			return
		}
	}
	cov, err := s.coverage(ctx, q, traffic.Buckets{Starts: []time.Time{q.from}, End: q.to})
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	sig := map[string]int64{}
	st := traffic.Top{}
	for k, n := range signals {
		st[k] = traffic.TopEntry{Count: n}
	}
	for _, it := range st.Sorted() {
		if len(sig) == maxModuleSignals {
			break
		}
		sig[it.Key] = it.Count
	}
	type rateItem struct {
		k rateKey
		v [2]int64
	}
	ri := make([]rateItem, 0, len(rates))
	for k, v := range rates {
		ri = append(ri, rateItem{k, v})
	}
	slices.SortFunc(ri, func(a, b rateItem) int {
		return cmp.Or(cmp.Compare(b.v[0], a.v[0]), cmp.Compare(a.k.ns, b.k.ns), cmp.Compare(a.k.route, b.k.route), cmp.Compare(a.k.rule, b.k.rule))
	})
	rateItems := []map[string]any{}
	for _, it := range ri[:min(len(ri), maxModuleRates)] {
		rateItems = append(rateItems, map[string]any{"namespace": it.k.ns, "route": it.k.route, "rule": it.k.rule, "limited": it.v[0], "started": it.v[1]})
	}
	s.markRange(q, q.from, q.to)
	// Counts by entry rest on Envoy behaviour not yet verified
	// (docs/design/traffic-stats.md, section 3): until it is, no entry is
	// named and what entries the module counted are in other.
	writeJSON(w, http.StatusOK, map[string]any{
		"lists": map[string]any{"items": []any{}, "allowMiss": total[traffic.CAllowMiss], "other": total[traffic.CListOther] + total[traffic.CListEntries]},
		"rate":  map[string]any{"items": rateItems},
		"behavior": map[string]any{"signals": sig, "actions": map[string]int64{"record": total[traffic.CActionRecord], "challenge": total[traffic.CActionChallenge],
			"ban": total[traffic.CActionBan]}},
		"challenge":  map[string]int64{"asked": total[traffic.CChallengeAsked], "passed": total[traffic.CChallengePassed], "invalid": total[traffic.CChallengeInvalid]},
		"coverage":   q.coverageBody(cov, total[traffic.CPartsMissing]),
		"incomplete": q.incompleteList(),
	})
}

func (s *server) trafficAttackers(w http.ResponseWriter, r *http.Request, q *trafficReq) {
	limit, ok := boundedInt(w, r, q.values, "limit", 1, 100, 20)
	if !ok {
		return
	}
	if q.state.EventRetention > 0 && q.from.Before(q.now.Add(-q.state.EventRetention).Truncate(time.Hour)) {
		problem(w, r, http.StatusBadRequest, "from is before the events kept")
		return
	}
	list, err := s.cfg.Traffic.Attackers(r.Context(), q.scope, q.from, q.to, limit)
	if err != nil {
		s.trafficFailed(w, r, err)
		return
	}
	items := []map[string]any{}
	for _, a := range list {
		it := map[string]any{"address": a.Address, "events": a.Events, "lastSeen": a.LastSeen.In(q.zone).Format("2006-01-02T15:04:05.000Z07:00")}
		if c := a.Region["country"]; c != "" && traffic.ValidRegionCode(c) && len(c) == 2 {
			region := map[string]string{"country": c}
			if sub := a.Region["subdivision"]; sub != "" && traffic.ValidRegionCode(sub) && len(sub) > 2 {
				region["subdivision"] = sub
			}
			it["region"] = region
		}
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "incomplete": q.incompleteList()})
}

// trafficInfo is what /info says of the statistics: the installation's
// switch, and whether the store has a region database, as it last wrote
// down (read at most every 30 seconds).
type trafficInfo struct {
	mu      sync.Mutex
	at      time.Time
	regions bool
}

func (s *server) trafficRegionsLoaded(ctx context.Context) bool {
	if s.cfg.Traffic == nil {
		return false
	}
	ti := &s.trafficInfo
	ti.mu.Lock()
	defer ti.mu.Unlock()
	if time.Since(ti.at) < 30*time.Second {
		return ti.regions
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := s.cfg.Traffic.TrafficState(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		s.cfg.Log.Error(err, "reading the traffic state")
	}
	ti.at, ti.regions = time.Now(), err == nil && st.Regions
	return ti.regions
}
