package accounts

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// AuditRow is one audit record of the management API as kept: the columns
// it is found by, and the record itself as it was written to standard
// output. It never holds a password, a session, a CSRF token or a bearer
// token: the API writes none into its records.
type AuditRow struct {
	ID    int64     `json:"-"`
	Time  time.Time `json:"time"`
	Event string    `json:"event"`
	// Actor is who acted, as authenticated: a token's user as Kubernetes
	// names it, or an account as mxwaf-account:<name>. Empty when nobody
	// was (a refused sign-in): what such a request names is Target.
	Actor string `json:"actor,omitempty"`
	// Target is the account a record is about: the one signed into, or
	// managed; as typed for a refused sign-in.
	Target    string `json:"target,omitempty"`
	Source    string `json:"source,omitempty"`
	Operation string `json:"operation,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	// Result is success, refused, unknown (the outcome was not known: a
	// write whose answer never came) or intent (a write about to be made,
	// whose outcome follows under the same request id).
	Result string `json:"result"`
	// Class is what the record's row bound counts it in: normal, refused
	// (a caller authenticated but refused) or signin (what anyone can cause
	// signing in: refused sign-ins and their challenges). A class is
	// trimmed within itself alone.
	Class   string          `json:"class"`
	Status  *int32          `json:"status,omitempty"`
	Relaxes bool            `json:"relaxes"`
	Request string          `json:"request,omitempty"`
	Record  json.RawMessage `json:"record"`
}

// AuditQuery selects records: a range, the filters given (empty for any),
// a page and the position after the last one read.
type AuditQuery struct {
	Since, Until                    time.Time
	Actor, Event, Operation, Result string
	// Resource is one resource exactly, such as settings/login-security.
	Resource  string
	Relaxes   *bool
	Limit     int
	AfterTime time.Time
	AfterID   int64
}

// AuditDayCount is how many records of one result fell on one day.
type AuditDayCount struct {
	// Day is the day's index: its start, in seconds since the epoch, over
	// 86400, in the offset asked for.
	Day    int64
	Result string
	Count  int64
}

var auditColumns = []string{"time", "event", "actor", "target", "source", "operation", "resource", "namespace", "name", "result", "class", "status", "relaxes", "request", "record"}

// AppendAudit writes records, all or none.
func (p *PG) AppendAudit(ctx context.Context, rows []AuditRow) error {
	_, err := p.auditWrite.CopyFrom(ctx, pgx.Identifier{"audit_log"}, auditColumns, pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
		r := rows[i]
		return []any{r.Time, r.Event, r.Actor, r.Target, r.Source, r.Operation, r.Resource, r.Namespace, r.Name, r.Result, class(r.Class), r.Status, r.Relaxes, r.Request, string(r.Record)}, nil
	}))
	return err
}

const auditListSQL = `SELECT id, time, event, actor, target, source, operation, resource, namespace, name, result, class, status, relaxes, request, record
	FROM audit_log WHERE time >= $1 AND time < $2
	AND ($3 = '' OR actor = $3) AND ($4 = '' OR event = $4) AND ($5 = '' OR operation = $5) AND ($6 = '' OR result = $6)
	AND ($7::boolean IS NULL OR relaxes = $7) AND ($11 = '' OR resource = $11)
	AND (time, id) < ($8, $9) ORDER BY time DESC, id DESC LIMIT $10`

// ListAudit returns one page, newest first.
func (p *PG) ListAudit(ctx context.Context, q AuditQuery) ([]AuditRow, error) {
	afterTime, afterID := q.AfterTime, q.AfterID
	if afterTime.IsZero() {
		afterTime, afterID = q.Until, 0
	}
	rows, err := p.audit.Query(ctx, auditListSQL, q.Since, q.Until, q.Actor, q.Event, q.Operation, q.Result, q.Relaxes, afterTime, afterID, q.Limit, q.Resource)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditRow, error) {
		var a AuditRow
		var record string
		err := row.Scan(&a.ID, &a.Time, &a.Event, &a.Actor, &a.Target, &a.Source, &a.Operation, &a.Resource, &a.Namespace, &a.Name, &a.Result, &a.Class, &a.Status, &a.Relaxes, &a.Request, &record)
		// Written by this program as JSON; anything else is not passed on
		// as if it were.
		if json.Valid([]byte(record)) {
			a.Record = json.RawMessage(record)
		} else {
			a.Record = json.RawMessage("null")
		}
		return a, err
	})
}

// AuditDaily counts the records of a range by day and result, the days
// starting at midnight offset seconds east of UTC.
func (p *PG) AuditDaily(ctx context.Context, since, until time.Time, offset int) ([]AuditDayCount, error) {
	rows, err := p.audit.Query(ctx, `SELECT floor((extract(epoch FROM time) + $3) / 86400)::bigint AS day, result, count(*)
		FROM audit_log WHERE time >= $1 AND time < $2 GROUP BY day, result ORDER BY day, result`, since, until, offset)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditDayCount, error) {
		var c AuditDayCount
		return c, row.Scan(&c.Day, &c.Result, &c.Count)
	})
}

// auditPurgeBatch bounds one delete, so that a long backlog is taken off in
// steps that do not hold the table.
const auditPurgeBatch = 5000

// PurgeAudit deletes the records older than before, in steps, and says how
// many went.
func (p *PG) PurgeAudit(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for range 100 {
		tag, err := p.auditWrite.Exec(ctx, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE time < $1 ORDER BY time LIMIT $2)`, before, auditPurgeBatch)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < auditPurgeBatch {
			break
		}
	}
	return total, nil
}

// AuditClasses are the classes records are trimmed within.
var AuditClasses = []string{"normal", "refused", "signin", "read"}

func class(c string) string {
	if c == "" {
		return "normal"
	}
	return c
}

// TrimAudit deletes the oldest records of a class past its newest most, in
// steps, and says how many went: a class never trims another's records.
func (p *PG) TrimAudit(ctx context.Context, cls string, most int64) (int64, error) {
	var total int64
	for range 100 {
		tag, err := p.auditWrite.Exec(ctx, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log
			WHERE class = $1 AND id <= (SELECT id FROM audit_log WHERE class = $1 ORDER BY id DESC OFFSET $2 LIMIT 1)
			ORDER BY id LIMIT $3)`, cls, most, auditPurgeBatch)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < auditPurgeBatch {
			break
		}
	}
	return total, nil
}

// AuditClassCount is how many records a class holds, and since when.
type AuditClassCount struct {
	Class  string
	Rows   int64
	Oldest time.Time
}

// AuditCounts counts the records by class, with the oldest of each, for
// the management API's storage view.
func (p *PG) AuditCounts(ctx context.Context) ([]AuditClassCount, error) {
	rows, err := p.audit.Query(ctx, `SELECT class, count(*), min(time) FROM audit_log GROUP BY class ORDER BY class`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditClassCount, error) {
		var c AuditClassCount
		return c, row.Scan(&c.Class, &c.Rows, &c.Oldest)
	})
}
