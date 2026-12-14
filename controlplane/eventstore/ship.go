package eventstore

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
)

// What the gateways' sidecars report of their own deliveries (shipcounts),
// kept by each event store replica in memory and written with its status,
// so that the control plane reads it from the database as it reads the
// status. A report is filed under the gateway the batch's certificate
// proved, never one it names; its instance tells that gateway's pods apart
// and is the sidecar's own word. A report that does not pass is dropped,
// counted, and nothing else: the batch's events are taken as ever.

const shipSchema = `
CREATE TABLE IF NOT EXISTS ship_status (
	gateway  text NOT NULL,
	instance text NOT NULL,
	started  timestamptz,
	updated  timestamptz NOT NULL,
	kafka    boolean NOT NULL DEFAULT false,
	counts   jsonb,
	total    bigint NOT NULL DEFAULT 0,
	PRIMARY KEY (gateway, instance)
);
`

const (
	// maxShipPerGateway bounds one gateway's rows: its replicas, and the
	// pods of a rollout. A gateway taken over cannot make more.
	maxShipPerGateway = 32
	// maxShipRows bounds every gateway's together.
	maxShipRows = 4096
	// ShipStale is how long a sidecar may go without a batch before its row
	// is said to be stale: it sends only when it has events, so an idle one
	// goes stale too.
	ShipStale = 10 * time.Minute
	// shipForget is how long a row is kept without a report.
	shipForget = 24 * time.Hour
	// unreported is the instance of a gateway's row for batches that came
	// with no report: a sidecar from before reports. Never a valid instance.
	unreported = ""
)

type shipKey struct{ gateway, instance string }

type shipRow struct {
	report  shipcounts.Report
	updated time.Time
	dirty   bool
}

// Ships holds the reports. Safe for use by every batch at once.
type Ships struct {
	mu   sync.Mutex
	rows map[shipKey]*shipRow
	// perGateway counts each gateway's rows, the unreported one included.
	perGateway map[string]int
	results    *prometheus.CounterVec
}

// NewShips counts what becomes of the reports with reg.
func NewShips(reg prometheus.Registerer) *Ships {
	s := &Ships{rows: map[shipKey]*shipRow{}, perGateway: map[string]int{},
		results: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_ship_reports_total",
			Help: "Sidecars' delivery reports by what became of them: taken, unreported (a batch without one, from a sidecar before reports), invalid (did not read), regressed (counts lower than the same run's before, or from an earlier run), full (past the rows one gateway or all may hold). Only the report is dropped; the batch's events are taken as ever."}, []string{"result"})}
	reg.MustRegister(s.results)
	for _, r := range []string{"taken", "unreported", "invalid", "regressed", "full"} {
		s.results.WithLabelValues(r)
	}
	return s
}

// room makes a place for a new row of gateway in memory, or says there is
// none. A gateway at its bound makes room among its own stale rows alone,
// so that it never takes another's; with every row taken, the stalest row
// of any gateway gives way (review L-5: rollouts leave rows a day
// otherwise). A live row never does: then the new one is not kept, and
// counted. The scans run only at a bound, under the batches' bound on
// concurrency. What gives way here is not deleted from the table: there the
// bounds keep each gateway's newest rows whichever replica wrote them
// (flushShips), and a row this replica let go may be newer than rows
// another left.
func (s *Ships) room(gateway string, now time.Time) bool {
	if s.perGateway[gateway] >= maxShipPerGateway && !s.evictStale(now, func(k shipKey) bool { return k.gateway == gateway }) {
		return false
	}
	if len(s.rows) >= maxShipRows && !s.evictStale(now, func(shipKey) bool { return true }) {
		return false
	}
	return true
}

// evictStale takes out the stalest row that which allows, if one is stale.
func (s *Ships) evictStale(now time.Time, which func(shipKey) bool) bool {
	var oldest *shipKey
	var at time.Time
	for k, row := range s.rows {
		if which(k) && now.Sub(row.updated) > ShipStale && (oldest == nil || row.updated.Before(at)) {
			k := k
			oldest, at = &k, row.updated
		}
	}
	if oldest == nil {
		return false
	}
	s.remove(*oldest)
	return true
}

func (s *Ships) remove(k shipKey) {
	delete(s.rows, k)
	if s.perGateway[k.gateway]--; s.perGateway[k.gateway] <= 0 {
		delete(s.perGateway, k.gateway)
	}
}

// Observe takes the counts header values of a batch of gateway, as proved by
// its certificate. It never fails the batch.
func (s *Ships) Observe(gateway string, values []string, now time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(values) == 0 {
		k := shipKey{gateway, unreported}
		row, ok := s.rows[k]
		if !ok {
			if !s.room(gateway, now) {
				s.results.WithLabelValues("full").Inc()
				return
			}
			row = &shipRow{}
			s.rows[k] = row
			s.perGateway[gateway]++
		}
		row.updated, row.dirty = now, true
		s.results.WithLabelValues("unreported").Inc()
		return
	}
	if len(values) > 1 {
		s.results.WithLabelValues("invalid").Inc()
		return
	}
	r, err := shipcounts.Parse(values[0], now)
	if err != nil {
		s.results.WithLabelValues("invalid").Inc()
		return
	}
	k := shipKey{gateway, r.Instance}
	row, ok := s.rows[k]
	if ok {
		// A run's counters only grow, and a run is never followed by an
		// earlier one: either is a report not to believe.
		if r.Started.Before(row.report.Started) || r.Started.Equal(row.report.Started) && shipcounts.Regressed(row.report, r) {
			s.results.WithLabelValues("regressed").Inc()
			return
		}
	} else {
		if !s.room(gateway, now) {
			s.results.WithLabelValues("full").Inc()
			return
		}
		row = &shipRow{}
		s.rows[k] = row
		s.perGateway[gateway]++
	}
	row.report, row.updated, row.dirty = r, now, true
	s.results.WithLabelValues("taken").Inc()
}

type shipWrite struct {
	key shipKey
	row shipRow
}

// take hands over the rows changed since the last write, and forgets the
// rows gone quiet (the table drops them by age itself).
func (s *Ships) take(now time.Time) []shipWrite {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []shipWrite
	for k, row := range s.rows {
		if now.Sub(row.updated) > shipForget {
			s.remove(k)
			continue
		}
		if row.dirty {
			out = append(out, shipWrite{k, *row})
			row.dirty = false
		}
	}
	return out
}

// giveBack marks rows written in vain as changed again.
func (s *Ships) giveBack(ws []shipWrite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range ws {
		if row, ok := s.rows[w.key]; ok && !row.updated.After(w.row.updated) {
			row.dirty = true
		}
	}
}

// The row of another replica, or of an earlier write, is replaced only by a
// later report of a later run, or of the same run with no lower sum: each
// replica checks its own reports counter by counter, and this keeps another
// replica from writing a lower sum over a higher one.
const shipUpsert = `INSERT INTO ship_status (gateway, instance, started, updated, kafka, counts, total) VALUES ($1, $2, $3, $4, $5, $6, $7)
	ON CONFLICT (gateway, instance) DO UPDATE SET started = EXCLUDED.started, updated = EXCLUDED.updated, kafka = EXCLUDED.kafka, counts = EXCLUDED.counts, total = EXCLUDED.total
	WHERE ship_status.updated < EXCLUDED.updated AND (EXCLUDED.instance = '' OR ship_status.started < EXCLUDED.started
		OR (ship_status.started = EXCLUDED.started AND ship_status.total <= EXCLUDED.total))`

// flushShips writes the changed rows, and deletes those no replica has
// updated for shipForget.
func (s *Store) flushShips(ctx context.Context) error {
	ships := s.opts.Ships
	if ships == nil {
		return nil
	}
	now := s.now()
	ws := ships.take(now)
	// In one order on every replica, so that two writing the same rows at
	// once wait for each other rather than deadlock (review 2, L-3).
	slices.SortFunc(ws, func(a, b shipWrite) int { return cmpShipKey(a.key, b.key) })
	batch := &pgx.Batch{}
	touched := map[string]bool{}
	for _, w := range ws {
		var started *time.Time
		var counts []byte
		var total int64
		if w.key.instance != unreported {
			started = &w.row.report.Started
			counts, _ = json.Marshal(w.row.report.Counts)
			for _, v := range w.row.report.Counts {
				total += int64(v)
			}
		}
		batch.Queue(shipUpsert, w.key.gateway, w.key.instance, started, w.row.updated, w.row.report.Kafka, counts, total)
		touched[w.key.gateway] = true
	}
	if batch.Len() > 0 {
		if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
			ships.giveBack(ws)
			return err
		}
	}
	// The bounds over the table, which every replica writes: each gateway's
	// newest maxShipPerGateway rows by update time, then all of them the
	// newest maxShipRows, whichever replica wrote them. They alone decide
	// what goes, never a replica's memory. Each a statement of its own that
	// passes over rows another holds: a trim that fails or skips is made by
	// the next flush, and never undoes the writes above.
	var errs []error
	if _, err := s.pool.Exec(ctx, `DELETE FROM ship_status WHERE (gateway, instance) IN (SELECT gateway, instance FROM ship_status
		WHERE updated < $1 FOR UPDATE SKIP LOCKED)`, now.Add(-shipForget)); err != nil {
		errs = append(errs, err)
	}
	if len(touched) > 0 {
		gws := slices.Sorted(maps.Keys(touched))
		if _, err := s.pool.Exec(ctx, shipTrimGateways, gws, maxShipPerGateway); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := s.pool.Exec(ctx, shipTrimAll, maxShipRows); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func cmpShipKey(a, b shipKey) int {
	if c := strings.Compare(a.gateway, b.gateway); c != 0 {
		return c
	}
	return strings.Compare(a.instance, b.instance)
}

// shipTrimGateways deletes the rows of the gateways given past each one's
// newest $2 (ties by instance); shipTrimAll every row past the newest $1.
// No window function, so that the rows taken can be locked and those
// another holds passed over.
const shipTrimGateways = `DELETE FROM ship_status WHERE (gateway, instance) IN (SELECT s.gateway, s.instance FROM ship_status s
	WHERE s.gateway = ANY($1) AND (SELECT count(*) FROM ship_status n WHERE n.gateway = s.gateway
		AND (n.updated > s.updated OR n.updated = s.updated AND n.instance > s.instance)) >= $2
	FOR UPDATE SKIP LOCKED)`

const shipTrimAll = `DELETE FROM ship_status WHERE (gateway, instance) IN (SELECT gateway, instance FROM ship_status
	ORDER BY updated DESC, gateway, instance OFFSET $1 FOR UPDATE SKIP LOCKED)`

func (s *Store) migrateShips(ctx context.Context, c *pgxpool.Conn) error {
	_, err := c.Exec(ctx, shipSchema)
	return err
}

func grantShips(ctx context.Context, c *pgxpool.Conn, role string) error {
	_, err := c.Exec(ctx, "GRANT SELECT ON ship_status TO "+pgx.Identifier{role}.Sanitize())
	return err
}

// ShipInstance is one sidecar's last report.
type ShipInstance struct {
	Instance string            `json:"instance"`
	Started  time.Time         `json:"started"`
	Updated  time.Time         `json:"updated"`
	Kafka    bool              `json:"kafka"`
	Counts   map[string]uint64 `json:"counts"`
}

// ShipGateway is what a gateway's sidecars reported. UnreportedSeen is the
// last batch that came without a report, from a sidecar before reports.
type ShipGateway struct {
	Gateway        string         `json:"gateway"`
	Instances      []ShipInstance `json:"instances"`
	UnreportedSeen *time.Time     `json:"unreportedSeen,omitempty"`
}

// ShipStatus reads the reports, by gateway; truncated says more rows were
// there than read.
func (rd *Reader) ShipStatus(ctx context.Context) ([]ShipGateway, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	// Each gateway's newest rows alone, the newest first: no gateway can
	// push another's out by its name's place in the order (review M-1).
	rows, err := rd.pool.Query(ctx, `SELECT gateway, instance, started, updated, kafka, counts FROM (
		SELECT *, row_number() OVER (PARTITION BY gateway ORDER BY updated DESC) AS n FROM ship_status) x
		WHERE n <= $1 ORDER BY updated DESC LIMIT $2`, maxShipPerGateway, maxShipRows+1)
	if err != nil {
		return nil, false, statusError(err)
	}
	byGateway := map[string]*ShipGateway{}
	n := 0
	truncated := false
	for rows.Next() {
		if n++; n > maxShipRows {
			truncated = true
			break
		}
		var gw, inst string
		var started *time.Time
		var updated time.Time
		var kafka bool
		var counts []byte
		if err := rows.Scan(&gw, &inst, &started, &updated, &kafka, &counts); err != nil {
			rows.Close()
			return nil, false, statusError(err)
		}
		g := byGateway[gw]
		if g == nil {
			g = &ShipGateway{Gateway: gw, Instances: []ShipInstance{}}
			byGateway[gw] = g
		}
		if inst == unreported {
			u := updated
			g.UnreportedSeen = &u
			continue
		}
		in := ShipInstance{Instance: inst, Updated: updated, Kafka: kafka, Counts: map[string]uint64{}}
		if started != nil {
			in.Started = *started
		}
		if counts != nil && json.Unmarshal(counts, &in.Counts) != nil {
			in.Counts = map[string]uint64{}
		}
		g.Instances = append(g.Instances, in)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, statusError(err)
	}
	out := make([]ShipGateway, 0, len(byGateway))
	for _, g := range byGateway {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Gateway < out[j].Gateway })
	for i := range out {
		sort.Slice(out[i].Instances, func(a, b int) bool { return out[i].Instances[a].Instance < out[i].Instances[b].Instance })
	}
	return out, truncated, nil
}
