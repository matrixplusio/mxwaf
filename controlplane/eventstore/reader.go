package eventstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Kind selects events: all, the decisions, those that blocked or flagged,
// those let through or stopped without a judgement (uninspected events, and
// allowed decisions carrying a pass signal), or bans lifted (releases).
type Kind string

const (
	KindAll         Kind = ""
	KindDecision    Kind = "decision"
	KindBlocked     Kind = "blocked"
	KindUninspected Kind = "uninspected"
	KindRelease     Kind = "release"
)

// Query selects events. Gateways bound what a caller may see and is required;
// Namespace, when set, is the namespace claimed by the event.
type Query struct {
	Gateways  []string
	Namespace string
	// Tenant says the query is a namespace's: Namespace must then be set, as
	// empty means every namespace in the SQL.
	Tenant bool
	Route  string
	Kind   Kind
	Reason string
	// RequestID, when set, is the one request's id exactly: it only narrows
	// what the scope above already allows. Lists only.
	RequestID string
	Since     time.Time
	Until     time.Time
	Limit     int
	// After is the position in the list: from the last event of a page.
	AfterTime time.Time
	AfterID   int64
}

// Event is an event as the API returns it: never what the signals quoted.
type Event struct {
	ID            int64        `json:"-"`
	Time          time.Time    `json:"time"`
	Gateway       string       `json:"gateway,omitempty"`
	Namespace     string       `json:"namespace,omitempty"`
	Route         string       `json:"route,omitempty"`
	Type          string       `json:"type"`
	Phase         string       `json:"phase,omitempty"`
	Outcome       string       `json:"outcome,omitempty"`
	VerdictStatus *int32       `json:"verdict_status,omitempty"`
	Status        *int32       `json:"status,omitempty"`
	Cause         string       `json:"cause,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	RequestID     string       `json:"request_id"`
	ConfigVersion string       `json:"config_version"`
	Client        *string      `json:"client"`
	Method        string       `json:"method"`
	Host          string       `json:"host"`
	Path          string       `json:"path"`
	Signals       []Signal     `json:"signals,omitempty"`
	LeftOut       int32        `json:"signals_left_out,omitempty"`
	Shortened     bool         `json:"shortened,omitempty"`
	PassReasons   []string     `json:"pass_reasons,omitempty"`
	Rate          []RateReport `json:"rate,omitempty"`
	// Release is a release event's: what was lifted.
	Release *ReleaseReport `json:"release,omitempty"`
	// Region is where the client address is (country, subdivision), from
	// the user's mmdb; absent without one.
	Region map[string]string `json:"region,omitempty"`
}

// ReasonCount is one line of the summary: passed went on to the backend,
// refused was answered by the module.
type ReasonCount struct {
	Reason  string `json:"reason"`
	Passed  int64  `json:"passed"`
	Refused int64  `json:"refused"`
}

// Reader answers queries, with a role that may read and nothing else.
type Reader struct{ pool *pgxpool.Pool }

const readerTimeout = 10 * time.Second

// OpenReader connects lazily, so that a database that is down fails queries
// and not the control plane.
func OpenReader(ctx context.Context, cfg *pgxpool.Config) (*Reader, error) {
	cfg.MaxConns = 8
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "10000"
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("connecting to the database failed")
	}
	return &Reader{pool: pool}, nil
}

// Close ends the connections.
func (rd *Reader) Close() { rd.pool.Close() }

var errTenantNoNamespace = errors.New("a tenant's query with no namespace")

func (q Query) check() error {
	if q.Tenant && q.Namespace == "" {
		return errTenantNoNamespace
	}
	return nil
}

const filter = `time >= $1 AND time < $2 AND gateway = ANY($3)
	AND ($4 = '' OR namespace = $4) AND ($5 = '' OR route = $5)
	AND ($6 = '' OR ($6 = 'decision' AND type = 'decision')
		OR ($6 = 'blocked' AND type = 'decision' AND outcome IN ('blocked', 'flagged'))
		OR ($6 = 'uninspected' AND cardinality(pass_reasons) > 0)
		OR ($6 = 'release' AND type = 'release'))
	AND ($7 = '' OR $7 = ANY(pass_reasons))`

const listSQL = `SELECT id, time, gateway, namespace, route, type, phase, outcome, verdict_status, status, cause, reason,
	request_id, config_version, client, method, host, path, signals, signals_left_out, shortened, pass_reasons, rate, release, region
	FROM events WHERE ` + filter + ` AND ($11 = '' OR request_id = $11)
	AND (time, id) < ($8, $9) ORDER BY time DESC, id DESC LIMIT $10`

const summarySQL = `SELECT r, count(*) FILTER (WHERE type = 'decision' OR status IS NULL),
	count(*) FILTER (WHERE type = 'uninspected' AND status IS NOT NULL)
	FROM events, unnest(pass_reasons) AS r WHERE cardinality(pass_reasons) > 0 AND ` + filter + `
	AND ($7 = '' OR r = $7) GROUP BY r ORDER BY r`

// ListEvents returns one page, newest first. No gateway, no events: an empty
// list must never mean every gateway.
func (rd *Reader) ListEvents(ctx context.Context, q Query) ([]Event, error) {
	if err := q.check(); err != nil {
		return nil, err
	}
	if len(q.Gateways) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	afterTime, afterID := q.AfterTime, q.AfterID
	if afterTime.IsZero() {
		afterTime, afterID = q.Until, 0
	}
	rows, err := rd.pool.Query(ctx, listSQL, q.Since, q.Until, q.Gateways, q.Namespace, q.Route, string(q.Kind), q.Reason, afterTime, afterID, q.Limit, q.RequestID)
	if err != nil {
		return nil, SafeError(err)
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Event, error) {
		var e Event
		var signals, rate, release, region []byte
		err := row.Scan(&e.ID, &e.Time, &e.Gateway, &e.Namespace, &e.Route, &e.Type, &e.Phase, &e.Outcome, &e.VerdictStatus, &e.Status, &e.Cause, &e.Reason,
			&e.RequestID, &e.ConfigVersion, &e.Client, &e.Method, &e.Host, &e.Path, &signals, &e.LeftOut, &e.Shortened, &e.PassReasons, &rate, &release, &region)
		if err != nil {
			return e, err
		}
		if region != nil {
			if err := json.Unmarshal(region, &e.Region); err != nil {
				return e, err
			}
		}
		if release != nil {
			e.Release = &ReleaseReport{}
			if err := json.Unmarshal(release, e.Release); err != nil {
				return e, err
			}
		}
		if rate != nil {
			if err := json.Unmarshal(rate, &e.Rate); err != nil {
				return e, err
			}
		}
		return e, json.Unmarshal(signals, &e.Signals)
	})
	return items, SafeError(err)
}

// MaxRequestIDs is the most request ids one RequestDecisions looks up.
const MaxRequestIDs = 1000

// requestDecisionsSQL finds the decisions that blocked or flagged a set of
// requests. No index on request_id (review M-1 of the request-id filter):
// the time range bounds the partitions read, the caller keeps it narrow.
const requestDecisionsSQL = `SELECT time, gateway, route, outcome, verdict_status, request_id, signals
	FROM events WHERE time >= $1 AND time < $2 AND gateway = ANY($3) AND request_id = ANY($4)
	AND type = 'decision' AND outcome IN ('blocked', 'flagged')
	ORDER BY time DESC LIMIT $5`

// RequestDecisions gives the decisions that blocked or flagged the requests
// named, within the range and of the gateways given, at most limit, newest
// first. No gateway or no id, none.
func (rd *Reader) RequestDecisions(ctx context.Context, gateways, ids []string, since, until time.Time, limit int) ([]Event, error) {
	if len(gateways) == 0 || len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > MaxRequestIDs {
		return nil, errors.New("too many request ids")
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, requestDecisionsSQL, since, until, gateways, ids, limit)
	if err != nil {
		return nil, SafeError(err)
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Event, error) {
		e := Event{Type: "decision"}
		var signals []byte
		if err := row.Scan(&e.Time, &e.Gateway, &e.Route, &e.Outcome, &e.VerdictStatus, &e.RequestID, &signals); err != nil {
			return e, err
		}
		return e, json.Unmarshal(signals, &e.Signals)
	})
	return items, SafeError(err)
}

// Unattributed says whether these gateways wrote events in the range that name
// no namespace: a tenant's view does not show them, so an empty list must not
// read as nothing having happened.
func (rd *Reader) Unattributed(ctx context.Context, q Query) (bool, error) {
	if err := q.check(); err != nil {
		return false, err
	}
	if len(q.Gateways) == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	var found bool
	// Releases name no namespace and are no request a tenant missed.
	err := rd.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM events WHERE namespace = '' AND type <> 'release' AND time >= $1 AND time < $2 AND gateway = ANY($3))`,
		q.Since, q.Until, q.Gateways).Scan(&found)
	return found, SafeError(err)
}

// Counts are the events of a query by what they came to: the decisions
// that blocked, those that flagged (detection only), the events carrying a
// reason for a pass or refusal without a judgement, and all of them.
type Counts struct {
	Blocked  int64 `json:"blocked"`
	Flagged  int64 `json:"flagged"`
	Unjudged int64 `json:"unjudged"`
	Total    int64 `json:"total"`
}

const countsSQL = `SELECT count(*) FILTER (WHERE type = 'decision' AND outcome = 'blocked'),
	count(*) FILTER (WHERE type = 'decision' AND outcome = 'flagged'),
	count(*) FILTER (WHERE cardinality(pass_reasons) > 0),
	count(*) FROM events WHERE ` + filter

// Counts counts the events of the query by what they came to, the kind and
// reason left out.
func (rd *Reader) Counts(ctx context.Context, q Query) (Counts, error) {
	var c Counts
	if err := q.check(); err != nil {
		return c, err
	}
	if len(q.Gateways) == 0 {
		return c, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	err := rd.pool.QueryRow(ctx, countsSQL, q.Since, q.Until, q.Gateways, q.Namespace, q.Route, "", "").
		Scan(&c.Blocked, &c.Flagged, &c.Unjudged, &c.Total)
	return c, SafeError(err)
}

// Summary counts the events let through or stopped without a judgement, by
// reason.
func (rd *Reader) Summary(ctx context.Context, q Query) ([]ReasonCount, error) {
	if err := q.check(); err != nil {
		return nil, err
	}
	if len(q.Gateways) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, summarySQL, q.Since, q.Until, q.Gateways, q.Namespace, q.Route, "", q.Reason)
	if err != nil {
		return nil, SafeError(err)
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReasonCount, error) {
		var c ReasonCount
		return c, row.Scan(&c.Reason, &c.Passed, &c.Refused)
	})
	return items, SafeError(err)
}

// blockedByNamespaceSQL counts blocked decisions by namespace in a range,
// the most first.
const blockedByNamespaceSQL = `SELECT namespace, count(*), (sum(count(*)) OVER ())::bigint FROM events
	WHERE time >= $1 AND time < $2 AND type = 'decision' AND outcome = 'blocked'
	GROUP BY namespace ORDER BY count(*) DESC, namespace LIMIT $3`

// BlockedByNamespace counts the blocked requests of [since, until) by
// namespace, at most limit namespaces, the most first, and in all; for the
// alerts on attacks rising.
func (rd *Reader) BlockedByNamespace(ctx context.Context, since, until time.Time, limit int) (map[string]int64, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, blockedByNamespaceSQL, since, until, limit)
	if err != nil {
		return nil, 0, SafeError(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	var total int64
	for rows.Next() {
		var ns string
		var n int64
		if err := rows.Scan(&ns, &n, &total); err != nil {
			return nil, 0, SafeError(err)
		}
		out[ns] = n
	}
	return out, total, SafeError(rows.Err())
}

// flaggedByRouteSQL counts the decisions that flagged without blocking
// (detection only) in a range, by namespace and route, the most first.
const flaggedByRouteSQL = `SELECT namespace, route, count(*) FROM events
	WHERE time >= $1 AND time < $2 AND type = 'decision' AND outcome = 'flagged' AND route <> ''
	GROUP BY namespace, route ORDER BY count(*) DESC, namespace, route LIMIT $3`

// FlaggedByRoute counts the requests of [since, until) that were flagged
// and let through, by "namespace/route", at most limit routes, the most
// first; full is false when there were more. For the defaults' preview: what
// switching those routes to Block would have stopped.
func (rd *Reader) FlaggedByRoute(ctx context.Context, since, until time.Time, limit int) (map[string]int64, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, flaggedByRouteSQL, since, until, limit+1)
	if err != nil {
		return nil, false, SafeError(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	full := true
	for rows.Next() {
		var ns, route string
		var n int64
		if err := rows.Scan(&ns, &route, &n); err != nil {
			return nil, false, SafeError(err)
		}
		if len(out) == limit {
			full = false
			break
		}
		out[ns+"/"+route] = n
	}
	return out, full, SafeError(rows.Err())
}
