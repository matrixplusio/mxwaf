package eventstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// What an event is worth keeping for, in the counters and in who goes first
// when room runs out: blocked (it stopped or flagged a request), passed, and
// unknown (it could not be read).
const (
	kindBlocked = "blocked"
	kindPassed  = "passed"
	kindUnknown = "unknown"
)

// Metrics count what happens to the events.
type Metrics struct {
	Received      prometheus.Counter
	Ordinary      prometheus.Counter
	Written       *prometheus.CounterVec
	Dropped       *prometheus.CounterVec
	Refused       *prometheus.CounterVec
	Bytes         prometheus.Gauge
	Full          prometheus.Gauge
	PassesStopped prometheus.Gauge
	Connected     prometheus.Gauge
	SizeUnknown   prometheus.Gauge
	Measured      prometheus.Gauge
	Maintained    prometheus.Gauge
	// Traffic counts the traffic summaries and rates.
	Traffic *TrafficMetrics
}

// NewMetrics registers the counters with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Received: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_received_total", Help: "Events received from gateways."}),
		Ordinary: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventstore_ordinary_total", Help: "Events received and not kept as nothing was found about the request: not a loss. A gateway's sidecar normally does not send them."}),
		Written:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_written_total", Help: "Events written to the database, by kind: blocked or passed."}, []string{"kind"}),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_dropped_total",
			Help: "Events lost here, by kind (blocked, passed, unknown) and reason: invalid (not an event), time (outside the accepted window), too-large (a batch's rows past what one may weigh), capacity (the size limit is reached), size-unknown (the size could not be measured for a while, passed events only), gateway-rate and total-rate (over the bytes a second allowed), database (could not be written), stopping (still queued when the time to stop ran out)."}, []string{"reason", "kind"}),
		Refused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventstore_refused_batches_total",
			Help: "Batches refused or sent back for the sender to retry: queue-full, busy (too many batches being read), identity (the client certificate is not of the gateway the batch claims; its events are not counted as received)."}, []string{"reason"}),
		Bytes:         prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_bytes", Help: "Size of the events in the database, indexes included, as last measured; WAL is not in it."}),
		Full:          prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_full", Help: "1 while the size limit is reached and all new events are dropped."}),
		PassesStopped: prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_passes_stopped", Help: "1 while the room left is kept for blocked events and passed ones are dropped."}),
		SizeUnknown:   prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_size_unknown", Help: "1 while the size has not been measured for a while and passed events are dropped."}),
		Connected:     prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_database_connected", Help: "1 if the database answered the last time it was asked."}),
		Measured:      prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_last_measured_timestamp_seconds", Help: "When the size was last measured: past that, the size limit acts on an old answer."}),
		Maintained:    prometheus.NewGauge(prometheus.GaugeOpts{Name: "mxwaf_eventstore_last_maintained_timestamp_seconds", Help: "When partitions were last maintained: long past that, events have no partition."}),
	}
	reg.MustRegister(m.Received, m.Ordinary, m.Written, m.Dropped, m.Refused, m.Bytes, m.Full, m.PassesStopped, m.SizeUnknown, m.Connected, m.Measured, m.Maintained)
	m.Traffic = NewTrafficMetrics(reg)
	for _, k := range []string{kindBlocked, kindPassed} {
		m.Written.WithLabelValues(k)
		for _, r := range []string{"too-large", "capacity", "gateway-rate", "total-rate", "database", "stopping"} {
			m.Dropped.WithLabelValues(r, k)
		}
	}
	m.Dropped.WithLabelValues("size-unknown", kindPassed)
	for _, r := range []string{"invalid", "time"} {
		m.Dropped.WithLabelValues(r, kindUnknown)
	}
	for _, r := range []string{"queue-full", "busy", "identity"} {
		m.Refused.WithLabelValues(r)
	}
	return m
}

// SafeError keeps what is safe to log of a database error. pgx's connection
// errors name the user, database, address and host, and server messages can
// quote the values of a row: none of that belongs in a log.
func SafeError(err error) error {
	var server *pgconn.PgError
	var connecting *pgconn.ConnectError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &server):
		return fmt.Errorf("the database answered %s", server.Code)
	case errors.As(err, &connecting):
		return errors.New("connecting to the database failed")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the database did not answer in time")
	case errors.Is(err, context.Canceled):
		return context.Canceled
	}
	return errors.New("reaching the database failed")
}

// CheckDSN refuses a connection string that does not verify the server:
// events hold paths and client addresses, and with detail kept credentials.
// Only sslmode=verify-full leaves a TLS config with name checking, and no
// plaintext fallback.
func CheckDSN(dsn string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// pgx's message can quote the connection string, password included.
		return nil, errors.New("the database connection string does not parse")
	}
	// A unix socket reaches only a server on this host, through a
	// directory the file system guards: there is nothing for TLS to
	// protect. Every host must be one, fallbacks included, or a name could
	// send the connection over the network in clear.
	local := strings.HasPrefix(cfg.ConnConfig.Host, "/")
	for _, f := range cfg.ConnConfig.Fallbacks {
		local = local && strings.HasPrefix(f.Host, "/")
	}
	if local {
		return cfg, nil
	}
	t := cfg.ConnConfig.TLSConfig
	if t == nil || t.InsecureSkipVerify || t.ServerName == "" || len(cfg.ConnConfig.Fallbacks) > 0 {
		return nil, errors.New("the database connection string must have sslmode=verify-full, or reach a unix socket on this host")
	}
	return cfg, nil
}

const schema = `
CREATE TABLE IF NOT EXISTS events (
	time           timestamptz NOT NULL,
	id             bigint GENERATED ALWAYS AS IDENTITY,
	received       timestamptz NOT NULL DEFAULT now(),
	gateway        text NOT NULL,
	namespace      text NOT NULL DEFAULT '',
	route          text NOT NULL DEFAULT '',
	type           text NOT NULL,
	phase          text NOT NULL DEFAULT '',
	outcome        text NOT NULL DEFAULT '',
	verdict_status integer,
	status         integer,
	cause          text NOT NULL DEFAULT '',
	reason         text NOT NULL DEFAULT '',
	request_id     text NOT NULL DEFAULT '',
	config_version text NOT NULL DEFAULT '',
	client         text,
	method         text NOT NULL DEFAULT '',
	host           text NOT NULL DEFAULT '',
	path           text NOT NULL DEFAULT '',
	signals        jsonb NOT NULL DEFAULT '[]',
	signals_left_out integer NOT NULL DEFAULT 0,
	shortened      boolean NOT NULL DEFAULT false,
	pass_reasons   text[] NOT NULL DEFAULT '{}',
	detail         jsonb,
	PRIMARY KEY (time, id)
) PARTITION BY RANGE (time);
-- Added after the first release: a table made before has no such column.
ALTER TABLE events ADD COLUMN IF NOT EXISTS rate jsonb;
ALTER TABLE events ADD COLUMN IF NOT EXISTS release jsonb;
ALTER TABLE events ADD COLUMN IF NOT EXISTS region jsonb;
CREATE INDEX IF NOT EXISTS events_namespace ON events (namespace, time DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_gateway ON events (gateway, time DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_passes ON events (gateway, time DESC) WHERE cardinality(pass_reasons) > 0;
`

// copyTimeout bounds one write: a database that stopped answering would
// otherwise hold a writer for as long as the connection lasts.
const copyTimeout = 30 * time.Second

// drainTimeout bounds writing what is queued when stopping. With the listener's
// 10 seconds and unlockTimeout that is 30 at worst, which the chart's grace
// period has to pass.
const drainTimeout = 15 * time.Second

// measureEvery says how soon the size limit is noticed, and with the rate
// limit how far past it writes can go.
const measureEvery = 10 * time.Second

// measureFailuresAllowed is how many measurements in a row may fail before
// passed events stop, about a minute. Not being able to tell the size is not a
// doubt about a request, where letting through is the rule: writing on blind can
// fill the volume, and a full volume stops the database and does not come back.
// Blocked events go on, at the whole rate as ever: their share is what is kept
// for them, not a limit on them.
const measureFailuresAllowed = 6

// unlockTimeout bounds giving the lock back. On timeout pgx closes the
// connection, and the lock ends with its session.
const unlockTimeout = 5 * time.Second

// DefaultRate is the bytes per second that fill maxBytes in retention, so
// that the limit on size is a backstop and not what ends a flood.
func DefaultRate(maxBytes int64, retention time.Duration) float64 {
	return max(1, float64(maxBytes/int64(retention/time.Second)))
}

// MaxRetention is the most -retention takes. A year of hourly partitions is
// already a lot of tables to plan a query over.
const MaxRetention = 8760 * time.Hour

// A lock for schema and partition work, so that replicas take turns.
const advisoryLock = 0x6d78776166

var copyColumns = []string{"time", "gateway", "namespace", "route", "type", "phase", "outcome", "verdict_status", "status",
	"cause", "reason", "request_id", "config_version", "client", "method", "host", "path", "signals", "signals_left_out",
	"shortened", "pass_reasons", "detail", "rate", "release", "region"}

// Options configure a Store.
type Options struct {
	QueueEvents int
	QueueBytes  int64
	BatchSize   int
	FlushEvery  time.Duration
	Writers     int
	Retention   time.Duration
	// RetentionNow, if set, is read at each round of deletion and in the
	// status: a duration replacing Retention, none (false, d zero) to keep
	// Retention, or false with d negative when the setting cannot be read,
	// and then no partition is dropped that round.
	RetentionNow func() (d time.Duration, set bool)
	// OnRetention, if set, hears the retention in effect at each round, on
	// every replica, when it can be read: what depends on it, such as the
	// default write rate, follows a changed setting without a restart.
	OnRetention func(time.Duration)
	MaxBytes    int64
	// PassesStopAt is the part of MaxBytes after which only blocked events are
	// written, so that a flood of passes leaves room for what was stopped. 0
	// for all of it.
	PassesStopAt float64
	MaintainTick time.Duration
	MeasureTick  time.Duration
	DrainTimeout time.Duration
	ReaderRole   string
	// Traffic, when set, keeps the gateways' traffic summaries too.
	Traffic *TrafficOptions
	// Status, when set with Replica, is gathered each time the size is
	// measured and written as this replica's status row (status.go).
	Status  prometheus.Gatherer
	Replica string
	// Ships, when set, holds the sidecars' delivery reports the ingest
	// takes, written with the status.
	Ships *Ships
}

// Store queues rows and writes them in batches.
type Store struct {
	pool    *pgxpool.Pool
	opts    Options
	metrics *Metrics
	log     *slog.Logger

	mu     sync.Mutex
	queue  []*Row
	bytes  int64
	wake   chan struct{}
	closed bool
	now    func() time.Time
	full   atomic.Bool
	// Passed events stop before blocked ones do; see Options.PassesStopAt.
	passesStopped atomic.Bool
	sizeUnknown   atomic.Bool
	measureFails  atomic.Int32
	traffic       *trafficState
	started       time.Time
}

// retention is how long events are kept now, and false when the setting
// cannot be read.
func (s *Store) retention() (time.Duration, bool) {
	if s.opts.RetentionNow == nil {
		return s.opts.Retention, true
	}
	d, set := s.opts.RetentionNow()
	switch {
	case set:
		return d, true
	case d < 0:
		return s.opts.Retention, false
	}
	return s.opts.Retention, true
}

// Open connects and readies the schema. The database's address and
// credentials stay out of every error; see SafeError.
func Open(ctx context.Context, cfg *pgxpool.Config, opts Options, m *Metrics, log *slog.Logger) (*Store, error) {
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("connecting to the database failed")
	}
	opts.Replica = replicaName(opts.Replica)
	s := &Store{pool: pool, opts: opts, metrics: m, log: log, wake: make(chan struct{}, 1), now: time.Now, started: time.Now()}
	if opts.Traffic != nil {
		s.traffic = newTrafficState(*opts.Traffic, m.Traffic)
	}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, SafeError(err)
	}
	return s, nil
}

// Close ends the store's connections.
func (s *Store) Close() { s.pool.Close() }

// Ping says whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Store) withLock(ctx context.Context, wait bool, f func(c *pgxpool.Conn) error) (bool, error) {
	c, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer c.Release()
	if wait {
		if _, err := c.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLock); err != nil {
			return false, err
		}
	} else {
		var got bool
		if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", advisoryLock).Scan(&got); err != nil {
			return false, err
		}
		if !got {
			return false, nil
		}
	}
	// With a context of its own: a cancelled one would leave the lock on a
	// connection going back to the pool, and none at all could hang on a
	// database that stopped answering, and with it the stop that drains the queue.
	defer func() {
		unlock, cancel := context.WithTimeout(context.Background(), unlockTimeout)
		defer cancel()
		c.Exec(unlock, "SELECT pg_advisory_unlock($1)", advisoryLock) //nolint:errcheck
	}()
	return true, f(c)
}

// readerColumns are what the read-only role may read: every column the
// query side selects, and not detail.
const readerColumns = "time, id, gateway, namespace, route, type, phase, outcome, verdict_status, status, cause, reason, request_id, config_version, client, method, host, path, signals, signals_left_out, shortened, pass_reasons, rate, release, region"

func (s *Store) migrate(ctx context.Context) error {
	_, err := s.withLock(ctx, true, func(c *pgxpool.Conn) error {
		if _, err := c.Exec(ctx, schema); err != nil {
			return fmt.Errorf("creating the schema: %w", err)
		}
		if s.traffic != nil {
			if err := s.migrateTraffic(ctx, c); err != nil {
				return err
			}
		}
		if err := s.migrateStatus(ctx, c); err != nil {
			return fmt.Errorf("creating the status table: %w", err)
		}
		if err := s.migrateShips(ctx, c); err != nil {
			return fmt.Errorf("creating the sidecar status table: %w", err)
		}
		if s.opts.ReaderRole == "" {
			return nil
		}
		var exists bool
		if err := c.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", s.opts.ReaderRole).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			s.log.Warn("the read-only role does not exist; grant it SELECT on events yourself", "role", s.opts.ReaderRole)
			return nil
		}
		// Column by column: detail is not for the query side.
		if _, err := c.Exec(ctx, "GRANT SELECT ("+readerColumns+") ON events TO "+pgx.Identifier{s.opts.ReaderRole}.Sanitize()); err != nil {
			return err
		}
		if err := grantStatus(ctx, c, s.opts.ReaderRole); err != nil {
			return err
		}
		if err := grantShips(ctx, c, s.opts.ReaderRole); err != nil {
			return err
		}
		if s.traffic != nil {
			return grantTraffic(ctx, c, s.opts.ReaderRole)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := s.Maintain(ctx); err != nil {
		return err
	}
	if err := s.measure(ctx); err != nil {
		return err
	}
	s.reportStatus(ctx)
	if s.traffic != nil {
		return s.measureTraffic(ctx)
	}
	return nil
}

// Full says that the size limit is reached: new events are not worth asking
// for again, as nothing frees room but retention.
func (s *Store) Full() bool { return s.full.Load() }

// noRoomReason says why an event of this kind is not written, or "" if it is.
func (s *Store) noRoomReason(blocked bool) string {
	switch {
	case s.full.Load(), !blocked && s.passesStopped.Load():
		return "capacity"
	case !blocked && s.sizeUnknown.Load():
		return "size-unknown"
	}
	return ""
}

func (s *Store) measureFailed() {
	if s.measureFails.Add(1) == measureFailuresAllowed {
		s.sizeUnknown.Store(true)
		s.metrics.SizeUnknown.Set(1)
		s.log.Error("the size of the events cannot be measured; passed events are dropped until it can")
	}
}

func (s *Store) measured() {
	s.measureFails.Store(0)
	if s.sizeUnknown.Swap(false) {
		s.metrics.SizeUnknown.Set(0)
		s.log.Info("the size of the events can be measured again")
	}
}

// measure runs on every replica: each decides for itself whether to write.
func (s *Store) measure(ctx context.Context) error {
	var total int64
	err := s.pool.QueryRow(ctx, `SELECT coalesce(sum(pg_total_relation_size(i.inhrelid)), 0)::bigint FROM pg_inherits i
		WHERE i.inhparent = 'events'::regclass`).Scan(&total)
	if err != nil {
		s.metrics.Connected.Set(0)
		return err
	}
	s.metrics.Connected.Set(1)
	s.metrics.Measured.SetToCurrentTime()
	s.measured()
	s.metrics.Bytes.Set(float64(total))
	limit := s.opts.MaxBytes
	full := limit > 0 && total >= limit
	share := s.opts.PassesStopAt
	if share <= 0 || share > 1 {
		share = 1
	}
	stopped := limit > 0 && float64(total) >= float64(limit)*share
	if s.passesStopped.Swap(stopped) != stopped {
		s.metrics.PassesStopped.Set(boolGauge(stopped))
		if stopped {
			s.log.Error("the event store is nearly full; passed events are dropped, what is left is for blocked ones", "bytes", total, "limit", limit)
		}
	}
	if s.full.Swap(full) != full {
		s.metrics.Full.Set(boolGauge(full))
		if full {
			s.log.Error("the event store is full; new events are dropped until retention frees room", "bytes", total, "limit", limit)
		} else {
			s.log.Info("the event store has room again", "bytes", total, "limit", limit)
		}
	}
	return nil
}

func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// hasRoom says whether the queue could take these now, for asking before
// anything is spent on them.
func (s *Store) hasRoom(rows []*Row) bool {
	var n int64
	for _, r := range rows {
		n += r.size()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && len(s.queue)+len(rows) <= s.opts.QueueEvents && s.bytes+n <= s.opts.QueueBytes
}

// Offer takes a whole batch or none: a partly taken one would be sent again
// and written twice. False means the queue is full and the sender should
// come back.
func (s *Store) Offer(rows []*Row) bool {
	var n int64
	for _, r := range rows {
		n += r.size()
	}
	s.mu.Lock()
	if s.closed || len(s.queue)+len(rows) > s.opts.QueueEvents || s.bytes+n > s.opts.QueueBytes {
		s.mu.Unlock()
		return false
	}
	s.queue = append(s.queue, rows...)
	s.bytes += n
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return true
}

// Queued says how many events wait to be written.
func (s *Store) Queued() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// giveBack returns a batch whose write a stop signal cut short, for the last
// round: the queue may then be over its limits, by what it held before.
func (s *Store) giveBack(batch []*Row) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue = append(batch, s.queue...)
	for _, r := range batch {
		s.bytes += r.size()
	}
}

func (s *Store) take() []*Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := min(len(s.queue), s.opts.BatchSize)
	if n == 0 {
		return nil
	}
	batch := append([]*Row(nil), s.queue[:n]...)
	s.queue = s.queue[n:]
	if len(s.queue) == 0 {
		s.queue = nil // gives back the array a burst grew
	}
	for _, r := range batch {
		s.bytes -= r.size()
	}
	return batch
}

// Run writes until ctx ends and then what is queued, within drainTimeout; what
// is left is counted, as nothing else would tell of it.
func (s *Store) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range s.opts.Writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(s.opts.FlushEvery)
			defer t.Stop()
			for {
				for batch := s.take(); batch != nil; batch = s.take() {
					if s.write(ctx, batch) == writeCut {
						s.giveBack(batch)
						return
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-s.wake:
				case <-t.C:
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		every := measureEvery
		if s.opts.MeasureTick > 0 {
			every = s.opts.MeasureTick
		}
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				mctx, cancel := context.WithTimeout(ctx, every)
				if err := s.measure(mctx); err != nil && ctx.Err() == nil {
					s.log.Error("measuring the events", "error", SafeError(err))
					s.measureFailed()
				}
				s.reportStatus(mctx)
				if s.traffic != nil {
					if err := s.measureTraffic(mctx); err != nil && ctx.Err() == nil {
						s.log.Error("measuring the traffic tables", "error", SafeError(err))
						s.trafficMeasureFailed()
					}
				}
				cancel()
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(s.opts.MaintainTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				mctx, cancel := context.WithTimeout(ctx, time.Minute)
				if err := s.Maintain(mctx); err != nil && ctx.Err() == nil {
					s.log.Error("maintaining partitions", "error", SafeError(err))
				}
				cancel()
			}
		}
	}()
	if s.traffic != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runTraffic(ctx)
		}()
	}
	wg.Wait()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	limit := s.opts.DrainTimeout
	if limit == 0 {
		limit = drainTimeout
	}
	last, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if s.traffic != nil {
		s.drainTraffic(last)
	}
	left, leftEvents := map[string]float64{}, 0
	for batch := s.take(); batch != nil; batch = s.take() {
		if last.Err() != nil || s.write(last, batch) == writeCut {
			addKinds(left, batch)
			leftEvents += len(batch)
		}
	}
	for kind, n := range left {
		s.metrics.Dropped.WithLabelValues("stopping", kind).Add(n)
	}
	if leftEvents > 0 {
		s.log.Error("events were still queued when the time to stop ran out", "events", leftEvents)
	}
}

func addKinds(to map[string]float64, batch []*Row) {
	for _, r := range batch {
		to[r.kind()]++
	}
}

type writeResult int

const (
	writeDone writeResult = iota
	// writeLost: past the attempts, and already counted.
	writeLost
	// writeCut: ctx ended it, and it is the caller's to count or give back.
	writeCut
)

func (s *Store) write(ctx context.Context, batch []*Row) writeResult {
	var err error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			return writeCut
		}
		wctx, cancel := context.WithTimeout(ctx, copyTimeout)
		err = s.copyRows(wctx, batch)
		cancel()
		if err == nil {
			kinds := map[string]float64{}
			addKinds(kinds, batch)
			for kind, n := range kinds {
				s.metrics.Written.WithLabelValues(kind).Add(n)
			}
			return writeDone
		}
	}
	if ctx.Err() != nil {
		return writeCut
	}
	kinds := map[string]float64{}
	addKinds(kinds, batch)
	for kind, n := range kinds {
		s.metrics.Dropped.WithLabelValues("database", kind).Add(n)
	}
	s.log.Error("events could not be written", "events", len(batch), "error", SafeError(err))
	return writeLost
}

func (s *Store) copyRows(ctx context.Context, batch []*Row) error {
	_, err := s.pool.CopyFrom(ctx, pgx.Identifier{"events"}, copyColumns, pgx.CopyFromSlice(len(batch), func(i int) ([]any, error) {
		r := batch[i]
		var detail any
		if r.Detail != nil {
			detail = r.Detail
		}
		var rate, release, region any
		if r.Rate != nil {
			rate = r.Rate
		}
		if r.Region != nil {
			region = r.Region
		}
		if r.Release != nil {
			release = r.Release
		}
		reasons := r.PassReasons
		if reasons == nil {
			reasons = []string{}
		}
		return []any{r.Time, r.Gateway, r.Namespace, r.Route, r.Type, r.Phase, r.Outcome, r.VerdictStatus, r.Status, r.Cause, r.Reason,
			r.RequestID, r.ConfigVersion, r.Client, r.Method, r.Host, r.Path, r.Signals, r.LeftOut, r.Shortened, reasons, detail, rate, release, region}, nil
	}))
	return err
}

const partitionPrefix = "events_h"

func partitionName(t time.Time) string { return partitionPrefix + t.UTC().Format("2006010215") }

func partitionTime(name string) (time.Time, bool) {
	t, err := time.Parse("2006010215", strings.TrimPrefix(name, partitionPrefix))
	return t, err == nil && strings.HasPrefix(name, partitionPrefix)
}

// Maintain makes the hourly partitions events can fall in, and drops those
// past retention. Only one replica does it at a time. Size alone never drops a
// partition: a flood of events would otherwise erase the record of what came
// before it. See Store.Full for what the size limit does.
func (s *Store) Maintain(ctx context.Context) error {
	if keep, ok := s.retention(); ok && s.opts.OnRetention != nil {
		s.opts.OnRetention(keep)
	}
	got, err := s.withLock(ctx, false, func(c *pgxpool.Conn) error {
		now := s.now().UTC().Truncate(time.Hour)
		for h := -1; h <= 2; h++ {
			from := now.Add(time.Duration(h) * time.Hour)
			// The name comes from the clock, not from any input; DDL takes
			// no parameters, so the bounds are written as UTC literals too.
			stmt := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')",
				pgx.Identifier{partitionName(from)}.Sanitize(), from.Format(time.RFC3339), from.Add(time.Hour).Format(time.RFC3339))
			if _, err := c.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("creating a partition: %w", err)
			}
		}
		rows, err := c.Query(ctx, `SELECT c.relname, pg_total_relation_size(c.oid) FROM pg_inherits i
			JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
			WHERE p.relname = 'events' ORDER BY c.relname`)
		if err != nil {
			return err
		}
		type part struct {
			name string
			at   time.Time
			size int64
		}
		var parts []part
		for rows.Next() {
			var p part
			if err := rows.Scan(&p.name, &p.size); err != nil {
				rows.Close()
				return err
			}
			var ok bool
			if p.at, ok = partitionTime(p.name); ok {
				parts = append(parts, p)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		keep, ok := s.retention()
		if !ok {
			// A setting that cannot be read deletes nothing: the flag may be
			// shorter than what it was keeping. The size bound still holds.
			parts = nil
		}
		cutoff := s.now().Add(-keep)
		for _, p := range parts {
			if !p.at.Add(time.Hour).Before(cutoff) {
				continue
			}
			if _, err := c.Exec(ctx, "DROP TABLE "+pgx.Identifier{p.name}.Sanitize()); err != nil {
				return fmt.Errorf("dropping a partition: %w", err)
			}
			s.log.Info("dropped an event partition", "partition", p.name, "bytes", p.size)
		}
		if s.traffic != nil {
			if ok {
				// The API bounds queries by it: it follows the setting too.
				if _, err := c.Exec(ctx, `INSERT INTO traffic_state (key, value) VALUES ('event_retention_seconds', $1)
					ON CONFLICT (key) DO UPDATE SET value = excluded.value`, fmt.Sprint(int64(keep/time.Second))); err != nil {
					return err
				}
			}
			return s.maintainTraffic(ctx, c)
		}
		return nil
	})
	// Only when this replica did it: a lock held elsewhere, for long, must not
	// read as maintenance going on.
	if err == nil && got {
		s.metrics.Maintained.SetToCurrentTime()
	}
	return err
}
