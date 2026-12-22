package eventstore

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// Each replica of the event store writes its own counts into the database
// every time it measures, so that the control plane, which reads the
// database with the read-only role and reaches no event store process, can
// say how the events fare: no port is opened for it, and nothing it is sent
// names where to connect.

const statusSchema = `
CREATE TABLE IF NOT EXISTS store_status (
	replica text PRIMARY KEY,
	started timestamptz NOT NULL,
	updated timestamptz NOT NULL,
	counts  jsonb NOT NULL
);
`

// statusForget is how long a replica's row is kept after its last update:
// one gone stops updating, and is taken out by those still running.
const statusForget = 24 * time.Hour

// StatusStale is how long a row may go without an update before it is
// taken as not running: a few rounds of measuring.
const StatusStale = time.Minute

// maxStatusReplicas bounds the rows read.
const maxStatusReplicas = 64

// StoreCounts are one replica's counters since it started, and its gauges as
// last measured.
type StoreCounts struct {
	Received float64 `json:"received"`
	// Ordinary were not kept as nothing was found about the request: not a
	// loss.
	Ordinary float64            `json:"ordinary"`
	Written  map[string]float64 `json:"written"`
	// Dropped is by reason, then by kind.
	Dropped map[string]map[string]float64 `json:"dropped"`
	// RefusedBatches are batches the gateways' sidecars were sent back
	// with, to retry, by reason.
	RefusedBatches map[string]float64 `json:"refusedBatches"`
	Queued         float64            `json:"queued"`
	Bytes          float64            `json:"bytes"`
	Full           bool               `json:"full"`
	PassesStopped  bool               `json:"passesStopped"`
	SizeUnknown    bool               `json:"sizeUnknown"`
	Connected      bool               `json:"databaseConnected"`
	// Measured is when the size was last measured (Unix seconds), 0 never.
	Measured float64 `json:"measured,omitempty"`
	// Summary is the traffic summaries', with statistics on.
	SummaryBytes      float64 `json:"summaryBytes,omitempty"`
	SummaryFull       bool    `json:"summaryFull,omitempty"`
	SummaryOldestHour float64 `json:"summaryOldestHour,omitempty"`
	// SummaryMeasured is when the summaries' size was last measured (Unix
	// seconds, 0 never); SummaryUnknown while it cannot be.
	SummaryMeasured float64 `json:"summaryMeasured,omitempty"`
	SummaryUnknown  bool    `json:"summaryUnknown,omitempty"`
	// Limits are what this replica was started with, for display.
	Limits *StoreLimits `json:"limits,omitempty"`
}

// StoreLimits are a replica's retentions and room, as its flags set them
// (the chart's eventStore values): shown by the management API, changed
// with helm upgrade only.
type StoreLimits struct {
	RetentionSeconds int64 `json:"retentionSeconds"`
	// RetentionUnreadable says the retention setting cannot be read:
	// nothing is deleted by age until it can, RetentionSeconds is the flag's.
	RetentionUnreadable bool    `json:"retentionUnreadable,omitempty"`
	MaxBytes            int64   `json:"maxBytes"`
	PassesStopAt        float64 `json:"passesStopAt,omitempty"`
	// Traffic, with statistics on.
	MinuteRetentionSeconds int64 `json:"minuteRetentionSeconds,omitempty"`
	HourRetentionSeconds   int64 `json:"hourRetentionSeconds,omitempty"`
	SummaryMaxBytes        int64 `json:"summaryMaxBytes,omitempty"`
}

func (s *Store) limits() *StoreLimits {
	keep, ok := s.retention()
	l := &StoreLimits{RetentionSeconds: int64(keep / time.Second), RetentionUnreadable: !ok, MaxBytes: s.opts.MaxBytes, PassesStopAt: s.opts.PassesStopAt}
	if t := s.opts.Traffic; t != nil {
		l.MinuteRetentionSeconds, l.HourRetentionSeconds, l.SummaryMaxBytes = int64(t.MinuteRetention/time.Second), int64(t.HourRetention/time.Second), t.MaxBytes
	}
	return l
}

// ReplicaStatus is one replica's row.
type ReplicaStatus struct {
	Replica string      `json:"replica"`
	Started time.Time   `json:"started"`
	Updated time.Time   `json:"updated"`
	Counts  StoreCounts `json:"counts"`
}

// countsOf reads the store's own metrics out of what reg gathers.
func countsOf(reg prometheus.Gatherer) (StoreCounts, error) {
	c := StoreCounts{Written: map[string]float64{}, Dropped: map[string]map[string]float64{}, RefusedBatches: map[string]float64{}}
	families, err := reg.Gather()
	if err != nil {
		return c, err
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			label := func(name string) string {
				for _, l := range m.GetLabel() {
					if l.GetName() == name {
						return l.GetValue()
					}
				}
				return ""
			}
			counter, gauge := m.GetCounter().GetValue(), m.GetGauge().GetValue()
			switch f.GetName() {
			case "mxwaf_eventstore_received_total":
				c.Received = counter
			case "mxwaf_eventstore_ordinary_total":
				c.Ordinary = counter
			case "mxwaf_eventstore_written_total":
				c.Written[label("kind")] = counter
			case "mxwaf_eventstore_dropped_total":
				reason := label("reason")
				if c.Dropped[reason] == nil {
					c.Dropped[reason] = map[string]float64{}
				}
				c.Dropped[reason][label("kind")] = counter
			case "mxwaf_eventstore_refused_batches_total":
				c.RefusedBatches[label("reason")] = counter
			case "mxwaf_eventstore_queued":
				c.Queued = gauge
			case "mxwaf_eventstore_bytes":
				c.Bytes = gauge
			case "mxwaf_eventstore_full":
				c.Full = gauge == 1
			case "mxwaf_eventstore_passes_stopped":
				c.PassesStopped = gauge == 1
			case "mxwaf_eventstore_size_unknown":
				c.SizeUnknown = gauge == 1
			case "mxwaf_eventstore_database_connected":
				c.Connected = gauge == 1
			case "mxwaf_eventstore_last_measured_timestamp_seconds":
				c.Measured = gauge
			case "mxwaf_eventstore_summary_bytes":
				c.SummaryBytes = gauge
			case "mxwaf_eventstore_summary_full":
				c.SummaryFull = gauge == 1
			case "mxwaf_eventstore_summary_oldest_hour":
				c.SummaryOldestHour = gauge
			case "mxwaf_eventstore_summary_last_measured_timestamp_seconds":
				c.SummaryMeasured = gauge
			case "mxwaf_eventstore_summary_size_unknown":
				c.SummaryUnknown = gauge == 1
			}
		}
	}
	return c, nil
}

// reportStatus writes this replica's row, and takes out the rows of
// replicas long gone. A failure is only logged: the status is for reading,
// and nothing about the events depends on it.
func (s *Store) reportStatus(ctx context.Context) {
	if s.opts.Status == nil || s.opts.Replica == "" {
		if err := s.flushShips(ctx); err != nil {
			s.log.Warn("writing the sidecars' reports", "error", SafeError(err))
		}
		return
	}
	counts, err := countsOf(s.opts.Status)
	if err != nil {
		s.log.Warn("gathering the counts for the status", "error", err)
		return
	}
	counts.Limits = s.limits()
	b, err := json.Marshal(counts)
	if err != nil {
		return
	}
	now := s.now()
	_, err = s.pool.Exec(ctx, `INSERT INTO store_status (replica, started, updated, counts) VALUES ($1, $2, $3, $4)
		ON CONFLICT (replica) DO UPDATE SET started = $2, updated = $3, counts = $4`, s.opts.Replica, s.started, now, b)
	if err == nil {
		_, err = s.pool.Exec(ctx, `DELETE FROM store_status WHERE updated < $1`, now.Add(-statusForget))
	}
	if err != nil {
		s.log.Warn("writing the status", "error", SafeError(err))
	}
	if err := s.flushShips(ctx); err != nil {
		s.log.Warn("writing the sidecars' reports", "error", SafeError(err))
	}
}

func (s *Store) migrateStatus(ctx context.Context, c *pgxpool.Conn) error {
	_, err := c.Exec(ctx, statusSchema)
	return err
}

func grantStatus(ctx context.Context, c *pgxpool.Conn, role string) error {
	_, err := c.Exec(ctx, "GRANT SELECT ON store_status TO "+pgx.Identifier{role}.Sanitize())
	return err
}

// ErrNoStatus is a database with no status to read: an event store from
// before it wrote one, one not started yet, or a read-only role it could
// not grant.
var ErrNoStatus = errors.New("the event store has written no status")

// StoreStatus reads the replicas' rows, the most recently updated, by name.
func (rd *Reader) StoreStatus(ctx context.Context) ([]ReplicaStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	// The most recently updated: a name's place in the order must not push
	// a live replica out past the bound (review 2, L-5).
	rows, err := rd.pool.Query(ctx, `SELECT replica, started, updated, counts FROM store_status ORDER BY updated DESC LIMIT $1`, maxStatusReplicas)
	if err != nil {
		return nil, statusError(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReplicaStatus, error) {
		var st ReplicaStatus
		var counts []byte
		if err := row.Scan(&st.Replica, &st.Started, &st.Updated, &counts); err != nil {
			return st, err
		}
		return st, json.Unmarshal(counts, &st.Counts)
	})
	if err != nil {
		return nil, statusError(err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Replica < out[j].Replica })
	return out, nil
}

// statusError tells a table that is not there, or not readable by this
// role, from a database that fails.
func statusError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42501") {
		return ErrNoStatus
	}
	return SafeError(err)
}

// replicaName is what a replica's row is keyed by: the host name, the pod's
// in a cluster, kept to printable ASCII.
func replicaName(host string) string {
	var b strings.Builder
	for _, c := range []byte(host) {
		if c > ' ' && c < 0x7f {
			b.WriteByte(c)
		}
	}
	if b.Len() > 253 {
		return b.String()[:253]
	}
	return b.String()
}
