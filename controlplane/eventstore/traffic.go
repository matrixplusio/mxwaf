package eventstore

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// The traffic tables (docs/design/traffic-stats.md, section 7). Minute rows
// go in hourly partitions, hour rows and the presence maps in daily ones, so
// that retention and eviction drop tables rather than delete rows. The 5-second
// rates are kept an hour in an unlogged table: the management API reading
// them runs in the control plane, another process.
const trafficSchema = `
CREATE TABLE IF NOT EXISTS traffic_minute (
	minute    timestamptz NOT NULL,
	gateway   text NOT NULL,
	instance  text NOT NULL,
	namespace text NOT NULL DEFAULT '',
	route     text NOT NULL DEFAULT '',
	c         bigint[] NOT NULL,
	extras    jsonb NOT NULL DEFAULT '{}',
	parts     integer NOT NULL DEFAULT 1,
	PRIMARY KEY (minute, gateway, instance, namespace, route)
) PARTITION BY RANGE (minute);
CREATE TABLE IF NOT EXISTS traffic_hour (
	hour      timestamptz NOT NULL,
	gateway   text NOT NULL,
	namespace text NOT NULL DEFAULT '',
	route     text NOT NULL DEFAULT '',
	c         bigint[] NOT NULL,
	extras    jsonb NOT NULL DEFAULT '{}',
	tops      jsonb NOT NULL DEFAULT '{}',
	regions   jsonb NOT NULL DEFAULT '{}',
	addresses bytea,
	visitors  bytea,
	PRIMARY KEY (hour, gateway, namespace, route)
) PARTITION BY RANGE (hour);
CREATE TABLE IF NOT EXISTS traffic_presence (
	hour     timestamptz NOT NULL,
	gateway  text NOT NULL,
	instance text NOT NULL,
	bits     bigint NOT NULL,
	folded   bigint NOT NULL DEFAULT 0,
	PRIMARY KEY (hour, gateway, instance)
) PARTITION BY RANGE (hour);
ALTER TABLE traffic_presence ADD COLUMN IF NOT EXISTS folded bigint NOT NULL DEFAULT 0;
CREATE UNLOGGED TABLE IF NOT EXISTS traffic_rate (
	slot      timestamptz NOT NULL,
	gateway   text NOT NULL,
	namespace text NOT NULL DEFAULT '',
	route     text NOT NULL DEFAULT '',
	requests  bigint NOT NULL,
	blocked   bigint NOT NULL,
	instances bigint NOT NULL,
	PRIMARY KEY (slot, gateway, namespace, route)
);
CREATE TABLE IF NOT EXISTS traffic_state (
	key   text PRIMARY KEY,
	value text NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_minute_gateway ON traffic_minute (gateway, minute);
CREATE INDEX IF NOT EXISTS traffic_hour_gateway ON traffic_hour (gateway, hour);
`

// trafficTables are what the read-only role reads of the statistics: all of
// them, as nothing in them is a request's content or an address.
var trafficTables = []string{"traffic_minute", "traffic_hour", "traffic_presence", "traffic_rate", "traffic_state"}

// OtherRoutes is the route the store folds a gateway's routes past its bound
// into. It is no valid route name, so no summary can claim it.
const OtherRoutes = "-other"

// Defaults and bounds of the traffic settings (section 7).
const (
	DefaultMinuteRetention = 24 * time.Hour
	DefaultHourRetention   = 31 * 24 * time.Hour
	MinMinuteRetention     = time.Hour
	MaxMinuteRetention     = 72 * time.Hour
	MinHourRetention       = 24 * time.Hour
	MaxHourRetention       = 400 * 24 * time.Hour
	// trafficFlushEvery is how long summaries wait to be merged in together.
	trafficFlushEvery = 10 * time.Second
	rateFlushEvery    = 2500 * time.Millisecond
	// rateSettle is how long a slot is held for late instances.
	rateSettle = 10 * time.Second
	// rateKeep is how long rates are kept: the hour the API answers, and a
	// minute for slots written late.
	rateKeep = time.Hour + time.Minute
)

// TrafficOptions configure the statistics.
type TrafficOptions struct {
	MinuteRetention, HourRetention time.Duration
	// MaxBytes is the summaries' room, apart from the events'.
	MaxBytes int64
	// MaxInstances and MaxRoutes bound one gateway's minute; MaxSeries one
	// rate slot's series.
	MaxInstances, MaxRoutes, MaxSeries int
	// PendingBytes bounds the summaries held for merging, the bound on memory.
	PendingBytes int64
	// PendingPerGateway bounds one gateway's part of it, so that one cannot
	// fill it for the others; 0 for a quarter of PendingBytes.
	PendingPerGateway int64
	Resolver          traffic.Resolver
	// EventRetention is written down for the API, which bounds attackers by it.
	EventRetention time.Duration
	FlushEvery     time.Duration
}

// TrafficMetrics count what happens to summaries and rates.
type TrafficMetrics struct {
	Received    prometheus.Counter
	Written     prometheus.Counter
	Dropped     *prometheus.CounterVec
	Folded      prometheus.Counter
	EvictedDays prometheus.Counter
	OldestHour  prometheus.Gauge
	Full        prometheus.Gauge
	Bytes       prometheus.Gauge
	// Measured and SizeUnknown are the summaries' own (review M-1): their
	// size is measured apart from the events', and may fail alone.
	Measured      prometheus.Gauge
	SizeUnknown   prometheus.Gauge
	RateReceived  prometheus.Counter
	RateDropped   *prometheus.CounterVec
	RegionLookups *prometheus.CounterVec
	MMDBFailures  prometheus.Counter
}

var summaryReasons = []string{"invalid", "too-large", "time", "instances", "gateway-rate", "total-rate", "capacity", "size-unknown", "database", "stopping", "duplicate",
	"pending-full", "pending-gateway", "off", "folded-full"}

// NewTrafficMetrics registers the counters with reg.
func NewTrafficMetrics(reg prometheus.Registerer) *TrafficMetrics {
	m := &TrafficMetrics{
		Received: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_summary_received_total", Help: "Traffic summaries received from gateways."}),
		Written:  prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_summary_written_total", Help: "Traffic summaries written to the database."}),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_summary_dropped_total",
			Help: "Traffic summaries lost here, by reason: invalid, too-large, time, instances, gateway-rate, total-rate, capacity, size-unknown, database, stopping, duplicate (one for a minute already stored), pending-full and pending-gateway (no memory left to hold it, all or this gateway's part), off (statistics are off)."}, []string{"reason"}),
		Folded:       prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_summary_folded_total", Help: "Summaries of routes past a gateway's bound for a minute, folded into its other routes."}),
		EvictedDays:  prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_summary_evicted_days_total", Help: "Days of hour rows deleted early because the summaries reached their size limit."}),
		OldestHour:   prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_summary_oldest_hour", Help: "Unix time of the earliest hour row left; 0 when there is none."}),
		Full:         prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_summary_full", Help: "1 while minute rows alone fill the summaries' room and new summaries are dropped."}),
		Bytes:        prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_summary_bytes", Help: "Size of the traffic tables, indexes included, as last measured."}),
		Measured:     prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_summary_last_measured_timestamp_seconds", Help: "When the traffic tables' size was last measured; 0 never."}),
		SizeUnknown:  prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_summary_size_unknown", Help: "1 while the traffic tables' size cannot be measured and summaries are dropped."}),
		RateReceived: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_rate_received_total", Help: "5-second rate messages received from gateways."}),
		RateDropped: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_rate_dropped_total",
			Help: "5-second rate messages lost here, by reason: invalid, time, instances, duplicate, gateway-rate, total-rate, database, off."}, []string{"reason"}),
		RegionLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_region_lookups_total", Help: "Source networks and event addresses looked up, by result: found, not-found, no-mmdb."}, []string{"result"}),
		MMDBFailures:  prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_mmdb_load_failures_total", Help: "Region databases that could not be read; the one before stays."}),
	}
	reg.MustRegister(m.Received, m.Written, m.Dropped, m.Folded, m.EvictedDays, m.OldestHour, m.Full, m.Bytes, m.Measured, m.SizeUnknown, m.RateReceived, m.RateDropped, m.RegionLookups, m.MMDBFailures)
	for _, r := range summaryReasons {
		m.Dropped.WithLabelValues(r)
	}
	for _, r := range []string{"invalid", "time", "instances", "duplicate", "gateway-rate", "total-rate", "database", "off"} {
		m.RateDropped.WithLabelValues(r)
	}
	for _, r := range []string{"found", "not-found", "no-mmdb"} {
		m.RegionLookups.WithLabelValues(r)
	}
	return m
}

// pendingSummary is a summary as it waits to be merged in: what its hour row
// takes, already made, so that the UA strings and networks go no further.
type pendingSummary struct {
	minute                     time.Time
	gateway, instance, ns, rte string
	counters                   traffic.Counters
	extras                     traffic.Extras
	parts                      int32
	// full is every part of the summary, as bits.
	full int32
	hour traffic.Hour
	size int64
}

// summarySize is what a pending summary holds in memory, near enough: its
// tables, sketches and keys.
func summarySize(s *traffic.Summary) int64 {
	return int64(s.Size) + 2*traffic.HLLRegisters + 1024
}

type minuteSeen struct {
	instances map[string]bool
	routes    map[[2]string]bool
	// folded holds the parts seen of each summary folded into the other
	// routes, by instance and its own route: the other routes' row adds up
	// whatever comes, so repeats are told apart here.
	folded map[[3]string]int32
}

// Admission is what admit decided for a summary.
type admission struct {
	// folded: into the gateway's other routes. counts: its counts are new
	// (a later part of a folded summary brings sketches only).
	folded, counts bool
	// complete: this part made a folded summary whole.
	complete bool
	// drop is why it is not taken, or "".
	drop string
}

// trafficState is the store's side of the statistics.
type trafficState struct {
	opts    TrafficOptions
	metrics *TrafficMetrics

	mu       sync.Mutex
	pending  []*pendingSummary
	bytes    int64
	bytesBy  map[string]int64
	rates    traffic.RateBuffer
	seen     map[string]map[time.Time]*minuteSeen
	lastPrun time.Time

	full         atomic.Bool
	sizeUnknown  atomic.Bool
	measureFails atomic.Int32
	evict        chan struct{}
}

func newTrafficState(opts TrafficOptions, m *TrafficMetrics) *trafficState {
	if opts.FlushEvery == 0 {
		opts.FlushEvery = trafficFlushEvery
	}
	if opts.Resolver == nil {
		opts.Resolver = traffic.NoResolver{}
	}
	if opts.PendingPerGateway == 0 {
		opts.PendingPerGateway = opts.PendingBytes / 4
	}
	return &trafficState{opts: opts, metrics: m, bytesBy: map[string]int64{}, seen: map[string]map[time.Time]*minuteSeen{}, evict: make(chan struct{}, 1)}
}

// noRoomReason says why summaries are not taken now, or "".
func (t *trafficState) noRoomReason() string {
	switch {
	case t.full.Load():
		return "capacity"
	case t.sizeUnknown.Load():
		return "size-unknown"
	}
	return ""
}

// reserve takes n bytes of the pending room for gateway, or says why not:
// "pending-full" when all of it is taken, "pending-gateway" when the
// gateway's part is. Only the summary is refused: the events of its batch
// never wait on it.
func (t *trafficState) reserve(gateway string, n int64) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.bytes+n > t.opts.PendingBytes:
		return "pending-full"
	case t.bytesBy[gateway]+n > t.opts.PendingPerGateway:
		return "pending-gateway"
	}
	t.bytes += n
	t.bytesBy[gateway] += n
	return ""
}

// release gives back what reserve took for a summary not offered after all.
func (t *trafficState) release(gateway string, n int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytes -= n
	if t.bytesBy[gateway] -= n; t.bytesBy[gateway] <= 0 {
		delete(t.bytesBy, gateway)
	}
}

// admit applies a gateway's bounds for the summary's minute: too many
// instances drop it, too many routes fold it into the gateway's other routes.
// A folded summary's parts are remembered, as its row cannot tell them
// apart: a part seen before is a duplicate, and only the first part's
// counts are added (every part repeats them).
func (t *trafficState) admit(gateway string, s *traffic.Summary, now time.Time) admission {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Sub(t.lastPrun) > time.Minute {
		t.lastPrun = now
		for gw, minutes := range t.seen {
			for m := range minutes {
				if m.Before(now.Add(-traffic.SummaryMaxAge - time.Minute)) {
					delete(minutes, m)
				}
			}
			if len(minutes) == 0 {
				delete(t.seen, gw)
			}
		}
	}
	minutes := t.seen[gateway]
	if minutes == nil {
		minutes = map[time.Time]*minuteSeen{}
		t.seen[gateway] = minutes
	}
	ms := minutes[s.Time]
	if ms == nil {
		ms = &minuteSeen{instances: map[string]bool{}, routes: map[[2]string]bool{}, folded: map[[3]string]int32{}}
		minutes[s.Time] = ms
	}
	if !ms.instances[s.Instance] && len(ms.instances) >= t.opts.MaxInstances {
		return admission{drop: "instances"}
	}
	ms.instances[s.Instance] = true
	// The gateway's own row: the parser takes no route without a namespace
	// and no namespace without a route, so nothing else passes the bound.
	if s.Namespace == "" {
		return admission{counts: true}
	}
	key := [2]string{s.Namespace, s.Route}
	if ms.routes[key] || len(ms.routes) < t.opts.MaxRoutes {
		ms.routes[key] = true
		return admission{counts: true}
	}
	fk := [3]string{s.Instance, s.Namespace, s.Route}
	seen, known := ms.folded[fk]
	switch {
	case seen&s.PartMask() != 0:
		return admission{drop: "duplicate"}
	case !known && len(ms.folded) >= maxFoldedPerMinute(t.opts):
		// Each needs remembering; past the bound it could not be told from
		// its repeats.
		return admission{drop: "folded-full"}
	}
	ms.folded[fk] = seen | s.PartMask()
	full := int32(1<<s.Parts - 1)
	return admission{folded: true, counts: seen == 0, complete: seen != 0 && seen|s.PartMask() == full}
}

// maxFoldedPerMinute bounds the folded summaries one gateway's minute
// remembers: every instance folding as many routes as it may keep.
func maxFoldedPerMinute(o TrafficOptions) int {
	return o.MaxInstances * o.MaxRoutes
}

// pend makes a summary ready to merge in, with its regions resolved.
func (t *trafficState) pend(gateway string, s *traffic.Summary, a admission) *pendingSummary {
	h, found, notFound := traffic.FromSummary(s, t.opts.Resolver)
	if t.opts.Resolver.Available() {
		t.metrics.RegionLookups.WithLabelValues("found").Add(float64(found))
		t.metrics.RegionLookups.WithLabelValues("not-found").Add(float64(notFound))
	} else {
		t.metrics.RegionLookups.WithLabelValues("no-mmdb").Add(float64(len(s.Networks) + len(s.BlockedNetworks)))
	}
	p := &pendingSummary{minute: s.Time, gateway: gateway, instance: s.Instance, ns: s.Namespace, rte: s.Route,
		counters: s.Counters, extras: s.Extras, hour: h, size: summarySize(s), parts: s.PartMask(), full: 1<<s.Parts - 1}
	if a.folded {
		p.ns, p.rte = "", OtherRoutes
		t.metrics.Folded.Inc()
		if !a.counts {
			// A later part of a folded summary: its sketches only, but it
			// still made a summary arrive.
			p.counters = traffic.Counters{}
			p.extras = traffic.Extras{}
			p.hour.Extras = traffic.Extras{}
			if a.complete {
				// Its first part counted the summary as missing parts.
				p.counters[traffic.CPartsMissing] = -1
			}
		}
	}
	return p
}

// offer queues summaries whose room reserve has taken.
func (t *trafficState) offer(ps []*pendingSummary) {
	if len(ps) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = append(t.pending, ps...)
}

func (t *trafficState) offerRate(gateway string, r *traffic.Rate) (string, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	folded, dropped := t.rates.Add(gateway, r, t.opts.MaxInstances, t.opts.MaxSeries)
	return dropped, folded
}

func (t *trafficState) take() []*pendingSummary {
	t.mu.Lock()
	defer t.mu.Unlock()
	ps := t.pending
	t.pending, t.bytes, t.bytesBy = nil, 0, map[string]int64{}
	return ps
}

func (t *trafficState) giveBack(ps []*pendingSummary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = append(ps, t.pending...)
	for _, p := range ps {
		t.bytes += p.size
		t.bytesBy[p.gateway] += p.size
	}
}

func (t *trafficState) takeRates(before time.Time) []traffic.RateRow {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rates.Drain(before)
}

func (s *Store) migrateTraffic(ctx context.Context, c *pgxpool.Conn) error {
	if _, err := c.Exec(ctx, trafficSchema); err != nil {
		return fmt.Errorf("creating the traffic schema: %w", err)
	}
	t := s.traffic
	for k, v := range map[string]time.Duration{"minute_retention_seconds": t.opts.MinuteRetention, "hour_retention_seconds": t.opts.HourRetention,
		"event_retention_seconds": t.opts.EventRetention} {
		if _, err := c.Exec(ctx, `INSERT INTO traffic_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
			k, fmt.Sprint(int64(v/time.Second))); err != nil {
			return err
		}
	}
	_, err := c.Exec(ctx, `INSERT INTO traffic_state (key, value) VALUES ('regions', $1) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		fmt.Sprint(t.opts.Resolver.Available()))
	return err
}

// SaveRegionsAvailable records that regions are resolved, for a region
// database read after the start. A database once in use stays in use, so the
// record never goes back to false while the store runs.
func (s *Store) SaveRegionsAvailable(ctx context.Context) error {
	if s.traffic == nil || !s.traffic.opts.Resolver.Available() {
		return nil
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO traffic_state (key, value) VALUES ('regions', 'true') ON CONFLICT (key) DO UPDATE SET value = excluded.value`)
	return err
}

func grantTraffic(ctx context.Context, c *pgxpool.Conn, role string) error {
	for _, tbl := range trafficTables {
		if _, err := c.Exec(ctx, "GRANT SELECT ON "+pgx.Identifier{tbl}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	return nil
}

// minuteSQL writes a summary's minute row and says what it was: new
// (inserted), a part not seen yet of a row already there (its sketches still
// count, its counts not: every part repeats them), or nothing for a part seen
// before. Rows of the other routes add up whatever folds into them.
//
// New or not is told by the parts it returns, not by xmax, which a
// partitioned table does not give: a route's row is only updated by parts it
// has none of, so an update always leaves more bits than the part brought.
// Rows of the other routes add up either way and do not ask. $9 is all of
// the summary's parts: the part that makes them all takes back the
// parts-missing its first part counted.
var minuteSQL = `INSERT INTO traffic_minute AS t (minute, gateway, instance, namespace, route, c, extras, parts) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	ON CONFLICT (minute, gateway, instance, namespace, route) DO UPDATE
	SET c = CASE WHEN t.route = '` + OtherRoutes + `'
		THEN ARRAY(SELECT coalesce(a, 0) + coalesce(b, 0) FROM unnest(t.c, excluded.c) WITH ORDINALITY AS u(a, b, i) ORDER BY i)
		WHEN (t.parts | excluded.parts) = $9 AND t.c[` + partsMissingAt + `] > 0
		THEN t.c[:` + partsMissingBefore + `] || ARRAY[t.c[` + partsMissingAt + `] - 1] || t.c[` + partsMissingAfter + `:]
		ELSE t.c END,
	parts = t.parts | excluded.parts
	WHERE t.route = '` + OtherRoutes + `' OR (t.parts & excluded.parts) = 0
	RETURNING parts`

// Where the parts-missing counter is in a row's array, 1-based: the part
// that completes a summary takes back the one its first part counted.
var (
	partsMissingBefore = strconv.Itoa(traffic.CPartsMissing)
	partsMissingAt     = strconv.Itoa(traffic.CPartsMissing + 1)
	partsMissingAfter  = strconv.Itoa(traffic.CPartsMissing + 2)
)

type hourKey struct {
	hour             time.Time
	gateway, ns, rte string
}

type hourDelta struct {
	c traffic.Counters
	h traffic.Hour
}

// presenceBits are an instance's minutes of an hour: those it sent a
// summary for, and those with routes folded.
type presenceBits struct{ bits, folded uint64 }

type presenceKey struct {
	hour              time.Time
	gateway, instance string
}

// flushTraffic writes what is pending in one transaction: minute rows
// first, as they decide which summaries are new; then those summaries
// merged into their hour rows under a row lock; then the presence maps; then
// the rates. A summary for a minute already stored is a duplicate (sent
// twice, or a part the sidecar did not gather) and adds nothing.
func (s *Store) flushTraffic(ctx context.Context, final bool) error {
	t := s.traffic
	ps := t.take()
	settle := s.now().Add(-rateSettle)
	if final {
		settle = s.now().Add(time.Hour)
	}
	rates := t.takeRates(settle)
	if len(ps) == 0 && len(rates) == 0 {
		return nil
	}
	slices.SortFunc(ps, func(a, b *pendingSummary) int {
		return cmp.Or(a.minute.Compare(b.minute), cmp.Compare(a.gateway, b.gateway), cmp.Compare(a.instance, b.instance), cmp.Compare(a.ns, b.ns), cmp.Compare(a.rte, b.rte))
	})
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			break
		}
		wctx, cancel := context.WithTimeout(ctx, copyTimeout)
		var written, dups int
		written, dups, err = s.writeTraffic(wctx, ps, rates)
		cancel()
		if err == nil {
			t.metrics.Written.Add(float64(written))
			t.metrics.Dropped.WithLabelValues("duplicate").Add(float64(dups))
			return nil
		}
	}
	if ctx.Err() != nil && !final {
		t.giveBack(ps)
		return ctx.Err()
	}
	reason := "database"
	if final {
		reason = "stopping"
	}
	t.metrics.Dropped.WithLabelValues(reason).Add(float64(len(ps)))
	t.metrics.RateDropped.WithLabelValues("database").Add(float64(len(rates)))
	s.log.Error("traffic summaries could not be written", "summaries", len(ps), "rates", len(rates), "error", SafeError(err))
	return err
}

func (s *Store) writeTraffic(ctx context.Context, ps []*pendingSummary, rates []traffic.RateRow) (written, dups int, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	deltas := map[hourKey]*hourDelta{}
	presence := map[presenceKey]*presenceBits{}
	if len(ps) > 0 {
		b := &pgx.Batch{}
		for _, p := range ps {
			extras := []byte("{}")
			if p.rte != OtherRoutes {
				if extras, err = json.Marshal(p.extras); err != nil {
					return 0, 0, err
				}
			}
			b.Queue(minuteSQL, p.minute, p.gateway, p.instance, p.ns, p.rte, p.counters.Slice(), extras, p.parts, p.full)
		}
		br := tx.SendBatch(ctx, b)
		for _, p := range ps {
			var mask int32
			switch err := br.QueryRow().Scan(&mask); {
			case errors.Is(err, pgx.ErrNoRows):
				dups++
				continue
			case err != nil:
				br.Close()
				return 0, 0, err
			}
			written++
			hk := hourKey{p.minute.Truncate(time.Hour), p.gateway, p.ns, p.rte}
			d := deltas[hk]
			if d == nil {
				d = &hourDelta{}
				deltas[hk] = d
			}
			h := p.hour
			if inserted := mask == p.parts; inserted || p.rte == OtherRoutes {
				d.c.Add(&p.counters)
			} else {
				// A later part repeats the count tables too: its sketches only.
				h.Extras = traffic.Extras{}
				if mask == p.full {
					d.c[traffic.CPartsMissing]--
				}
			}
			d.h.Add(&h, true)
			pk := presenceKey{hk.hour, p.gateway, p.instance}
			pb := presence[pk]
			if pb == nil {
				pb = &presenceBits{}
				presence[pk] = pb
			}
			pb.bits |= traffic.MinuteBit(p.minute)
			// Routes folded here or in the module: a namespace's view of this
			// minute lacks them.
			if p.rte == OtherRoutes || p.counters[traffic.CFoldedRoutes] > 0 {
				pb.folded |= traffic.MinuteBit(p.minute)
			}
		}
		if err := br.Close(); err != nil {
			return 0, 0, err
		}
	}
	if err := mergeHours(ctx, tx, deltas); err != nil {
		return 0, 0, err
	}
	b := &pgx.Batch{}
	for k, pb := range presence {
		b.Queue(`INSERT INTO traffic_presence AS p (hour, gateway, instance, bits, folded) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (hour, gateway, instance) DO UPDATE SET bits = p.bits | excluded.bits, folded = p.folded | excluded.folded`,
			k.hour, k.gateway, k.instance, int64(pb.bits), int64(pb.folded))
	}
	for _, r := range rates {
		b.Queue(`INSERT INTO traffic_rate AS r (slot, gateway, namespace, route, requests, blocked, instances) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (slot, gateway, namespace, route) DO UPDATE SET requests = r.requests + excluded.requests,
			blocked = r.blocked + excluded.blocked, instances = r.instances + excluded.instances`,
			r.Slot, r.Gateway, r.Namespace, r.Route, r.Requests, r.Blocked, r.Instances)
	}
	if b.Len() > 0 {
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return 0, 0, err
		}
	}
	return written, dups, tx.Commit(ctx)
}

// mergeHours merges the deltas into their hour rows: made empty if missing,
// then locked, read, merged and written back, in key order so that two
// replicas do not lock each other out.
func mergeHours(ctx context.Context, tx pgx.Tx, deltas map[hourKey]*hourDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	keys := make([]hourKey, 0, len(deltas))
	for k := range deltas {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b hourKey) int {
		return cmp.Or(a.hour.Compare(b.hour), cmp.Compare(a.gateway, b.gateway), cmp.Compare(a.ns, b.ns), cmp.Compare(a.rte, b.rte))
	})
	b := &pgx.Batch{}
	for _, k := range keys {
		b.Queue(`INSERT INTO traffic_hour (hour, gateway, namespace, route, c) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
			k.hour, k.gateway, k.ns, k.rte, make([]int64, traffic.NCounters))
	}
	for _, k := range keys {
		b.Queue(`SELECT c, extras, tops, regions, addresses, visitors FROM traffic_hour
			WHERE hour = $1 AND gateway = $2 AND namespace = $3 AND route = $4 FOR UPDATE`, k.hour, k.gateway, k.ns, k.rte)
	}
	br := tx.SendBatch(ctx, b)
	for range keys {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return err
		}
	}
	merged := make([]*hourDelta, len(keys))
	for i, k := range keys {
		var c []int64
		var extras, tops, regions, addresses, visitors []byte
		if err := br.QueryRow().Scan(&c, &extras, &tops, &regions, &addresses, &visitors); err != nil {
			br.Close()
			return err
		}
		cur := &hourDelta{c: traffic.FromSlice(c)}
		if err := decodeHour(&cur.h, extras, tops, regions, addresses, visitors); err != nil {
			br.Close()
			return err
		}
		d := deltas[k]
		cur.c.Add(&d.c)
		cur.h.Add(&d.h, true)
		merged[i] = cur
	}
	if err := br.Close(); err != nil {
		return err
	}
	b = &pgx.Batch{}
	for i, k := range keys {
		m := merged[i]
		extras, err1 := json.Marshal(m.h.Extras)
		tops, err2 := json.Marshal(m.h.Tops)
		regions, err3 := json.Marshal(m.h.Regions)
		if err := errors.Join(err1, err2, err3); err != nil {
			return err
		}
		b.Queue(`UPDATE traffic_hour SET c = $5, extras = $6, tops = $7, regions = $8, addresses = $9, visitors = $10
			WHERE hour = $1 AND gateway = $2 AND namespace = $3 AND route = $4`,
			k.hour, k.gateway, k.ns, k.rte, m.c.Slice(), extras, tops, regions, nilIfEmpty(m.h.Addresses), nilIfEmpty(m.h.Visitors))
	}
	return tx.SendBatch(ctx, b).Close()
}

func nilIfEmpty(h traffic.HLL) any {
	if len(h) == 0 {
		return nil
	}
	return []byte(h)
}

// decodeHour reads an hour row's tables. Rows are the store's own writing;
// a sketch that does not read as one is left out rather than merged.
func decodeHour(h *traffic.Hour, extras, tops, regions, addresses, visitors []byte) error {
	for _, x := range []struct {
		raw []byte
		v   any
	}{{extras, &h.Extras}, {tops, &h.Tops}, {regions, &h.Regions}} {
		if len(x.raw) == 0 {
			continue
		}
		if err := json.Unmarshal(x.raw, x.v); err != nil {
			return err
		}
	}
	if traffic.ValidHLL(addresses) {
		h.Addresses = addresses
	}
	if traffic.ValidHLL(visitors) {
		h.Visitors = visitors
	}
	return nil
}

func (s *Store) trafficMeasureFailed() {
	t := s.traffic
	if t.measureFails.Add(1) == measureFailuresAllowed {
		t.sizeUnknown.Store(true)
		t.metrics.SizeUnknown.Set(1)
		s.log.Error("the size of the traffic tables cannot be measured; summaries are dropped until it can")
	}
}

type trafficPart struct {
	parent string
	day    time.Time
	bytes  int64
}

func (s *Store) trafficParts(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]trafficPart, error) {
	rows, err := q.Query(ctx, `SELECT p.relname, c.relname, pg_total_relation_size(c.oid) FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname IN ('traffic_minute', 'traffic_hour', 'traffic_presence')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []trafficPart
	for rows.Next() {
		var parent, name string
		var size int64
		if err := rows.Scan(&parent, &name, &size); err != nil {
			return nil, err
		}
		at, ok := trafficPartitionTime(parent, name)
		if !ok {
			continue
		}
		out = append(out, trafficPart{parent: parent, day: at, bytes: size})
	}
	return out, rows.Err()
}

// measureTraffic sizes the traffic tables and decides whether summaries
// stop: only when eviction would leave them full. Eviction itself is the
// maintainer's, woken here.
func (s *Store) measureTraffic(ctx context.Context) error {
	t := s.traffic
	parts, err := s.trafficParts(ctx, s.pool)
	if err != nil {
		return err
	}
	var rate int64
	if err := s.pool.QueryRow(ctx, `SELECT pg_total_relation_size('traffic_rate')`).Scan(&rate); err != nil {
		return err
	}
	total, days := sumParts(parts, rate)
	t.measureFails.Store(0)
	t.metrics.Measured.SetToCurrentTime()
	if t.sizeUnknown.Swap(false) {
		t.metrics.SizeUnknown.Set(0)
		s.log.Info("the size of the traffic tables can be measured again")
	}
	t.metrics.Bytes.Set(float64(total))
	drop, full := traffic.PlanEviction(total, t.opts.MaxBytes, days, s.now().UTC().Truncate(24*time.Hour))
	if len(drop) > 0 {
		select {
		case t.evict <- struct{}{}:
		default:
		}
	}
	if t.full.Swap(full) != full {
		t.metrics.Full.Set(boolGauge(full))
		if full {
			s.log.Error("the traffic summaries are full and nothing is left to delete early; new summaries are dropped", "bytes", total, "limit", t.opts.MaxBytes)
		} else {
			s.log.Info("the traffic summaries have room again", "bytes", total)
		}
	}
	return nil
}

// sumParts is the total and, by day, what deleting a day of hour rows (and
// its presence maps) frees.
func sumParts(parts []trafficPart, extra int64) (int64, []traffic.DayPartition) {
	total := extra
	byDay := map[time.Time]int64{}
	for _, p := range parts {
		total += p.bytes
		if p.parent != "traffic_minute" {
			byDay[p.day] += p.bytes
		}
	}
	days := make([]traffic.DayPartition, 0, len(byDay))
	for d, n := range byDay {
		days = append(days, traffic.DayPartition{Day: d, Bytes: n})
	}
	return total, days
}

func trafficPartitionName(parent string, t time.Time) string {
	if parent == "traffic_minute" {
		return parent + "_h" + t.UTC().Format("2006010215")
	}
	return parent + "_d" + t.UTC().Format("20060102")
}

func trafficPartitionTime(parent, name string) (time.Time, bool) {
	rest, ok := strings.CutPrefix(name, parent+"_")
	if !ok || len(rest) < 2 {
		return time.Time{}, false
	}
	layout := "20060102"
	if parent == "traffic_minute" {
		layout = "2006010215"
		if rest[0] != 'h' {
			return time.Time{}, false
		}
	} else if rest[0] != 'd' {
		return time.Time{}, false
	}
	at, err := time.Parse(layout, rest[1:])
	return at, err == nil
}

// maintainTraffic makes the partitions summaries can fall in, drops those
// past retention and, when the room is reached, the oldest days of hour
// rows, writing down how far that reached. Under the store's lock.
func (s *Store) maintainTraffic(ctx context.Context, c *pgxpool.Conn) error {
	t := s.traffic
	now := s.now().UTC()
	hour := now.Truncate(time.Hour)
	for h := -1; h <= 2; h++ {
		from := hour.Add(time.Duration(h) * time.Hour)
		if err := createPartition(ctx, c, "traffic_minute", from, from.Add(time.Hour)); err != nil {
			return err
		}
	}
	day := now.Truncate(24 * time.Hour)
	for d := -1; d <= 1; d++ {
		from := day.Add(time.Duration(d) * 24 * time.Hour)
		for _, parent := range []string{"traffic_hour", "traffic_presence"} {
			if err := createPartition(ctx, c, parent, from, from.Add(24*time.Hour)); err != nil {
				return err
			}
		}
	}
	parts, err := s.trafficParts(ctx, c)
	if err != nil {
		return err
	}
	var dropped []trafficPart
	for _, p := range parts {
		span, keep := 24*time.Hour, t.opts.HourRetention
		if p.parent == "traffic_minute" {
			span, keep = time.Hour, t.opts.MinuteRetention
		}
		if p.day.Add(span).Before(now.Add(-keep)) {
			dropped = append(dropped, p)
		}
	}
	var rate int64
	if err := c.QueryRow(ctx, `SELECT pg_total_relation_size('traffic_rate')`).Scan(&rate); err != nil {
		return err
	}
	total, days := sumParts(parts, rate)
	evict, _ := traffic.PlanEviction(total, t.opts.MaxBytes, days, day)
	var evictedTo time.Time
	for _, d := range evict {
		for _, p := range parts {
			if p.parent != "traffic_minute" && p.day.Equal(d) {
				dropped = append(dropped, p)
			}
		}
		evictedTo = d.Add(24 * time.Hour)
	}
	seen := map[string]bool{}
	for _, p := range dropped {
		name := trafficPartitionName(p.parent, p.day)
		if seen[name] {
			continue
		}
		seen[name] = true
		if _, err := c.Exec(ctx, "DROP TABLE IF EXISTS "+pgx.Identifier{name}.Sanitize()); err != nil {
			return fmt.Errorf("dropping a traffic partition: %w", err)
		}
	}
	if len(evict) > 0 {
		t.metrics.EvictedDays.Add(float64(len(evict)))
		s.log.Error("the traffic summaries reached their size limit; the oldest days of hour rows were deleted early", "days", len(evict), "through", evictedTo)
		if _, err := c.Exec(ctx, `INSERT INTO traffic_state (key, value) VALUES ('evicted_before', $1)
			ON CONFLICT (key) DO UPDATE SET value = GREATEST(traffic_state.value, excluded.value)`, evictedTo.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if _, err := c.Exec(ctx, `DELETE FROM traffic_rate WHERE slot < $1`, now.Add(-rateKeep)); err != nil {
		return err
	}
	var oldest *time.Time
	if err := c.QueryRow(ctx, `SELECT min(hour) FROM traffic_hour`).Scan(&oldest); err != nil {
		return err
	}
	if oldest != nil {
		t.metrics.OldestHour.Set(float64(oldest.Unix()))
	} else {
		t.metrics.OldestHour.Set(0)
	}
	return nil
}

func createPartition(ctx context.Context, c *pgxpool.Conn, parent string, from, to time.Time) error {
	// The name comes from the clock, not from any input; DDL takes no
	// parameters, so the bounds are written as UTC literals.
	stmt := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')",
		pgx.Identifier{trafficPartitionName(parent, from)}.Sanitize(), pgx.Identifier{parent}.Sanitize(), from.Format(time.RFC3339), to.Format(time.RFC3339))
	if _, err := c.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("creating a traffic partition: %w", err)
	}
	return nil
}

// runTraffic flushes summaries and rates until ctx ends.
func (s *Store) runTraffic(ctx context.Context) {
	t := s.traffic
	flush := time.NewTicker(t.opts.FlushEvery)
	defer flush.Stop()
	rates := time.NewTicker(rateFlushEvery)
	defer rates.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			_ = s.flushTraffic(ctx, false)
		case <-rates.C:
			// Rates only: summaries wait for their own tick, to be merged in
			// together.
			if rows := t.takeRates(s.now().Add(-rateSettle)); len(rows) > 0 {
				wctx, cancel := context.WithTimeout(ctx, copyTimeout)
				if _, _, err := s.writeTraffic(wctx, nil, rows); err != nil && ctx.Err() == nil {
					t.metrics.RateDropped.WithLabelValues("database").Add(float64(len(rows)))
					s.log.Error("traffic rates could not be written", "error", SafeError(err))
				}
				cancel()
			}
		case <-t.evict:
			mctx, cancel := context.WithTimeout(ctx, time.Minute)
			if err := s.Maintain(mctx); err != nil && ctx.Err() == nil {
				s.log.Error("maintaining partitions", "error", SafeError(err))
			}
			cancel()
		}
	}
}

// drainTraffic writes what is pending when stopping; what could not be is
// counted as stopping.
func (s *Store) drainTraffic(ctx context.Context) { _ = s.flushTraffic(ctx, true) }
