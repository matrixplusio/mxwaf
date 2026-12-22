package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

// AuditDB keeps a copy of the audit records, for the UI to read back. The
// account database's store (accounts.PG) is one.
type AuditDB interface {
	AppendAudit(ctx context.Context, rows []accounts.AuditRow) error
	ListAudit(ctx context.Context, q accounts.AuditQuery) ([]accounts.AuditRow, error)
	AuditDaily(ctx context.Context, since, until time.Time, offset int) ([]accounts.AuditDayCount, error)
	PurgeAudit(ctx context.Context, before time.Time) (int64, error)
	TrimAudit(ctx context.Context, class string, most int64) (int64, error)
}

// AuditQuerier answers the audit log's queries.
type AuditQuerier interface {
	ListAudit(ctx context.Context, q accounts.AuditQuery) ([]accounts.AuditRow, error)
	AuditDaily(ctx context.Context, since, until time.Time, offset int) ([]accounts.AuditDayCount, error)
}

// ErrAuditNotReached is a query before the database is reached.
var ErrAuditNotReached = errors.New("the audit log's database is not reached yet")

// DefaultAuditRetention is how long records are kept in the database.
const DefaultAuditRetention = 180 * 24 * time.Hour

// The classes of records, each with a rate into the copy and a row bound of
// its own, trimmed within itself alone (review 2, M-1, M-2): what a caller
// with no permission, or nobody signed in, can cause never takes the room
// or the place of what administrators did.
const (
	// classNormal: what callers did with the permission to: writes, their
	// intents, account changes, releases, settings, signing in and out.
	// They are bounded already by the writes' own limits (1 a second per
	// caller, 20 for all) and come from few; a million rows, some 450 MB,
	// is years of an installation's administration.
	classNormal = "normal"
	// classRefused: what an authenticated caller was refused, which any
	// identity the API server accepts (a pod's service account) can cause,
	// a record a second per source at most. 100000 rows, some 45 MB, keep
	// months of the usual and at least five hours of a flood at its rate.
	classRefused = "refused"
	// classSignIn: refused sign-ins and their challenges, which nobody
	// signed in causes. 100000 rows keep at least 14 hours at its rate.
	classSignIn = "signin"
	// classRead: the access log's searches that were not refused. An
	// administrator may make many, and they must never take the place of
	// what was changed or exported: a row bound of their own, and a rate
	// per caller, so that one caller's searches leave room for another's.
	classRead = "read"
)

// readEvents are the reads audited in classRead.
var readEvents = map[string]bool{"access log search": true}

// unthrottledEvents are kept whatever the rate of their class: an export of
// the whole access log is the read most worth a record, and is bounded
// where it is asked for (one at a time, a few a minute per caller).
var unthrottledEvents = map[string]bool{"access log export": true}

// AuditLimits are the classes' row bounds; Read 0 is the default, and its
// class is then not shown (an edition without audited reads).
type AuditLimits struct{ Normal, Refused, SignIn, Read int64 }

// DefaultAuditLimits and MinAuditLimits are the row bounds by default and at
// the least.
var (
	DefaultAuditLimits = AuditLimits{Normal: 1_000_000, Refused: 100_000, SignIn: 100_000, Read: 100_000}
	MinAuditLimits     = AuditLimits{Normal: 10_000, Refused: 1_000, SignIn: 1_000, Read: 1_000}
)

func (l AuditLimits) of(class string) int64 {
	switch class {
	case classRefused:
		return max(l.Refused, MinAuditLimits.Refused)
	case classSignIn:
		return max(l.SignIn, MinAuditLimits.SignIn)
	case classRead:
		if l.Read == 0 {
			return DefaultAuditLimits.Read
		}
		return max(l.Read, MinAuditLimits.Read)
	}
	return max(l.Normal, MinAuditLimits.Normal)
}

const (
	// auditQueue bounds the records waiting for the database: past it they
	// are dropped from the copy, counted, and kept on standard output.
	auditQueue = 4096
	auditBatch = 200
	// auditWriteTimeout bounds one write, auditRetry the wait before the
	// one retry of a batch.
	auditWriteTimeout = 5 * time.Second
	auditRetry        = 500 * time.Millisecond
	auditPurgeEvery   = 10 * time.Minute
	auditDrainTimeout = 3 * time.Second
	// What the copy takes a second of each class, at most. Past them the
	// copy drops, counted; standard output keeps every one.
	auditRate, auditBurst               = 20, 400
	auditRefusedRate, auditRefusedBurst = 5, 100
	auditAnonRate, auditAnonBurst       = 2, 60
	auditReadRate, auditReadBurst       = 5, 100
	// auditSpare is the room in the queue only the normal class may take:
	// a flood of the others leaves it for what was changed or exported.
	auditSpare = auditQueue / 4
)

// anonymousEvents are the records anyone can cause without signing in.
var anonymousEvents = map[string]bool{"sign-in refused": true, "sign-in challenge": true}

// accountEvents are the records whose account is the one that acted: it
// signed in, out, or changed its own password.
var accountEvents = map[string]bool{"sign-in": true, "sign-out": true, "password change": true}

var (
	auditDBWritten = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_audit_db_written_total",
		Help: "Audit records written to the account database's copy."})
	auditDBDropped = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_controlplane_audit_db_dropped_total",
		Help: "Audit records left out of the account database's copy, by why: queue-full (the database is behind or not reached), rate (past what the copy takes a second), database (could not be written), stopping. Standard output still has every one."}, []string{"reason"})
	auditDBPurged = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_audit_db_purged_total",
		Help: "Audit records deleted from the account database's copy past their retention."})
	auditDBTrimmed = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_controlplane_audit_db_trimmed_total",
		Help: "Audit records deleted from the account database's copy, the oldest of their class first, past its row bound, by class: normal (--audit-max-rows), refused (--audit-max-refused-rows), signin (--audit-max-signin-rows), read (a host's access log searches not refused)."}, []string{"class"})
	auditUnauthCount = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_audit_unauthenticated_total",
		Help: "Writes refused without an accepted credential, recorded on standard output alone, never in the database's copy."})
)

func init() {
	metrics.Registry.MustRegister(auditDBWritten, auditDBDropped, auditDBPurged, auditDBTrimmed, auditUnauthCount)
	for _, c := range []string{classNormal, classRefused, classSignIn, classRead} {
		auditDBTrimmed.WithLabelValues(c)
	}
	for _, r := range []string{"queue-full", "rate", "database", "stopping"} {
		auditDBDropped.WithLabelValues(r)
	}
}

// AuditLog is the audit sink with a database copy. Standard output comes
// first and stays the record that is never lost to the database: the copy
// goes through a bounded queue, written in batches by Run, so that a slow or
// missing database never holds up or fails a request; what it cannot take
// is dropped and counted.
type AuditLog struct {
	lines     *JSONLines
	retention time.Duration
	limits    AuditLimits
	log       logr.Logger
	queue     chan accounts.AuditRow
	db        atomic.Pointer[auditBox]
	failLog   *rate.Limiter
	rates     map[string]*rate.Limiter
	// readRates holds classRead's rate per caller.
	readRates *keyedLimiter
	// retentionNow, if set (SetRetentionSource), replaces retention: a
	// duration when set, none to keep it, or false with a negative
	// duration when the setting cannot be read, and then nothing is
	// deleted by age.
	retentionNow atomic.Pointer[func() (time.Duration, bool)]
}

// SetRetentionSource makes the copy's retention follow a setting read at
// each round of deletion (a host's retention file).
func (a *AuditLog) SetRetentionSource(f func() (time.Duration, bool)) { a.retentionNow.Store(&f) }

// keep is the retention now, and false when the setting cannot be read.
func (a *AuditLog) keep() (time.Duration, bool) {
	f := a.retentionNow.Load()
	if f == nil {
		return a.retention, true
	}
	d, set := (*f)()
	switch {
	case set:
		return d, true
	case d < 0:
		return a.retention, false
	}
	return a.retention, true
}

type auditBox struct{ AuditDB }

// NewAuditLog writes to lines, and keeps a copy for retention once SetDB
// gives it a database.
func NewAuditLog(lines *JSONLines, retention time.Duration, limits AuditLimits, log logr.Logger) *AuditLog {
	return &AuditLog{lines: lines, retention: retention, limits: limits, log: log, queue: make(chan accounts.AuditRow, auditQueue),
		failLog: rate.NewLimiter(rate.Every(time.Minute), 3),
		rates: map[string]*rate.Limiter{classNormal: rate.NewLimiter(auditRate, auditBurst),
			classRefused: rate.NewLimiter(auditRefusedRate, auditRefusedBurst), classSignIn: rate.NewLimiter(auditAnonRate, auditAnonBurst)},
		readRates: newKeyedLimiter(auditReadRate, auditReadBurst)}
}

// SetDB is called once the database is reached.
func (a *AuditLog) SetDB(db AuditDB) { a.db.Store(&auditBox{db}) }

func (a *AuditLog) store() AuditDB {
	if b := a.db.Load(); b != nil {
		return b.AuditDB
	}
	return nil
}

// secretKeys are fields no record may carry, by any spelling: the API writes
// none of them, and one that ever did would be taken out here before it
// reached standard output or the database.
var secretKeys = []string{"password", "token", "csrf", "session", "secret", "authorization", "cookie"}

// notSecret are the exact field names that look like a credential but are
// not one: an API token's public id and the account that made it, which a
// record must carry to say which token acted or was made or revoked (review
// L-4). The secret itself never reaches a record under any name.
var notSecret = map[string]bool{"callerToken": true, "callerTokenCreatedBy": true, "apiTokenId": true}

// scrub takes out of a record whatever field is named like a credential.
func scrub(fields map[string]any) {
	var removed []string
	for k := range fields {
		if notSecret[k] {
			continue
		}
		lower := strings.ToLower(k)
		for _, s := range secretKeys {
			if strings.Contains(lower, s) {
				removed = append(removed, k)
				break
			}
		}
	}
	for _, k := range removed {
		delete(fields, k)
	}
	if len(removed) > 0 {
		fields["fieldsRemoved"] = len(removed)
	}
}

// Record implements Auditor.
func (a *AuditLog) Record(fields map[string]any) {
	scrub(fields)
	b, at, ok := a.lines.encode(fields)
	if !ok {
		return
	}
	a.lines.write(b)
	row := auditRowOf(fields, b, at)
	if !a.allow(row) {
		auditDBDropped.WithLabelValues("rate").Inc()
		return
	}
	if row.Class != classNormal && len(a.queue) >= auditQueue-auditSpare {
		auditDBDropped.WithLabelValues("queue-full").Inc()
		return
	}
	select {
	case a.queue <- row:
	default:
		auditDBDropped.WithLabelValues("queue-full").Inc()
	}
}

// allow says whether a record is within its rate.
func (a *AuditLog) allow(row accounts.AuditRow) bool {
	switch {
	case row.Class == classNormal && unthrottledEvents[row.Event]:
		return true
	case row.Class == classRead:
		return a.readRates.allow(row.Actor)
	}
	return a.rates[row.Class].Allow()
}

// RecordOutputOnly writes a record to standard output alone: what a caller
// with no accepted credential set off, which anyone can make as many of as
// sources they have, is never kept in the database.
func (a *AuditLog) RecordOutputOnly(fields map[string]any) {
	scrub(fields)
	if b, _, ok := a.lines.encode(fields); ok {
		a.lines.write(b)
	}
}

// maxAuditColumn bounds what a column takes of a field; the record keeps it
// whole.
const maxAuditColumn = 512

func column(fields map[string]any, key string) string {
	v, _ := fields[key].(string)
	return clipColumn(v)
}

// clipColumn makes a value one PostgreSQL text takes: no NUL, valid UTF-8,
// and cut on a character's boundary. Any of these off fails the whole batch.
func clipColumn(v string) string {
	v = strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", ""), "\uFFFD")
	if len(v) <= maxAuditColumn {
		return v
	}
	cut := maxAuditColumn
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut]
}

// auditResult sorts the outcomes the records spell in their own words into
// what they are filtered and counted by.
func auditResult(event, outcome string) string {
	switch {
	case event == "write intent":
		return "intent"
	case strings.HasSuffix(event, " refused"):
		return "refused"
	}
	switch outcome {
	case "", "applied", "done", "changed", "accepted", "passed", "enabled", "disabled", "started":
		return "success"
	case "refused", "required", "invalid", "replayed", "suspended":
		return "refused"
	}
	return "unknown"
}

func auditRowOf(fields map[string]any, line []byte, at time.Time) accounts.AuditRow {
	r := accounts.AuditRow{Time: at, Event: column(fields, "event"), Actor: column(fields, "caller"), Target: column(fields, "account"),
		Source: column(fields, "source"), Operation: column(fields, "operation"), Resource: column(fields, "resource"),
		Namespace: column(fields, "namespace"), Name: column(fields, "name"), Request: column(fields, "request"), Record: json.RawMessage(line)}
	// The actor is who was authenticated, in one spelling: an account as
	// the API names it. A refused sign-in names an account it did not get
	// into, and has no actor.
	if r.Actor == "" && accountEvents[r.Event] && r.Target != "" {
		r.Actor = clipColumn(accountPrefix + r.Target)
	}
	r.Result = auditResult(r.Event, column(fields, "outcome"))
	switch {
	case anonymousEvents[r.Event]:
		r.Class = classSignIn
	case r.Result == "refused":
		r.Class = classRefused
	case readEvents[r.Event]:
		r.Class = classRead
	default:
		r.Class = classNormal
	}
	// A challenge comes before the name is looked up: whether it is an
	// account's is not known, and what is typed there may be a password.
	// Kept on standard output as before, not in the database's copy.
	if r.Event == "sign-in challenge" {
		r.Target = ""
		copied := maps.Clone(fields)
		delete(copied, "account")
		if b, err := json.Marshal(copied); err == nil {
			r.Record = json.RawMessage(b)
		}
	}
	if s, ok := fields["status"].(int); ok {
		v := int32(s)
		r.Status = &v
	}
	r.Relaxes, _ = fields["relaxes"].(bool)
	return r
}

// Run writes the copy until ctx ends, and what is queued then within a few
// seconds; it deletes what is past retention every hour. It runs on every
// replica: each copies its own records.
func (a *AuditLog) Run(ctx context.Context) error {
	purge := time.NewTicker(auditPurgeEvery)
	defer purge.Stop()
	purged := false
	for {
		db := a.store()
		if db == nil {
			select {
			case <-ctx.Done():
				a.drop(len(a.queue), "stopping")
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		if !purged {
			a.purge(db)
			purged = true
		}
		select {
		case <-ctx.Done():
			a.drain(db)
			return nil
		case <-purge.C:
			a.purge(db)
		case row := <-a.queue:
			a.write(context.Background(), db, a.batch(row))
		}
	}
}

// batch takes row and whatever else is waiting, up to auditBatch.
func (a *AuditLog) batch(row accounts.AuditRow) []accounts.AuditRow {
	out := []accounts.AuditRow{row}
	for len(out) < auditBatch {
		select {
		case r := <-a.queue:
			out = append(out, r)
		default:
			return out
		}
	}
	return out
}

func (a *AuditLog) write(parent context.Context, db AuditDB, rows []accounts.AuditRow) {
	var err error
	for attempt := range 2 {
		if attempt > 0 {
			time.Sleep(auditRetry)
		}
		ctx, cancel := context.WithTimeout(parent, auditWriteTimeout)
		err = db.AppendAudit(ctx, rows)
		cancel()
		if err == nil {
			auditDBWritten.Add(float64(len(rows)))
			return
		}
	}
	a.drop(len(rows), "database")
	if a.failLog.Allow() {
		// The detail may name the database; what failed is enough here.
		a.log.Info("audit records could not be written to the account database; standard output has them", "records", len(rows))
	}
}

func (a *AuditLog) drop(n int, reason string) {
	if n > 0 {
		auditDBDropped.WithLabelValues(reason).Add(float64(n))
	}
}

func (a *AuditLog) drain(db AuditDB) {
	ctx, cancel := context.WithTimeout(context.Background(), auditDrainTimeout)
	defer cancel()
	for {
		select {
		case row := <-a.queue:
			if ctx.Err() != nil {
				a.drop(1+len(a.queue), "stopping")
				return
			}
			a.write(ctx, db, a.batch(row))
		default:
			return
		}
	}
}

// purge deletes what is past retention, then the oldest past the row
// bound, which a flood may reach well before retention.
func (a *AuditLog) purge(db AuditDB) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// A setting that cannot be read deletes nothing by age: the flag may be
	// shorter than what it was keeping. The row bounds still hold.
	if keep, ok := a.keep(); ok {
		n, err := db.PurgeAudit(ctx, time.Now().Add(-keep))
		auditDBPurged.Add(float64(n))
		if err != nil && a.failLog.Allow() {
			a.log.Info("audit records past their retention could not all be deleted; tried again within 10 minutes")
		}
	}
	for _, class := range []string{classRefused, classSignIn, classRead, classNormal} {
		most := a.limits.of(class)
		n, err := db.TrimAudit(ctx, class, most)
		auditDBTrimmed.WithLabelValues(class).Add(float64(n))
		if n > 0 && a.failLog.Allow() {
			a.log.Info("the audit log's copy reached a row bound; the oldest records of the class were deleted (standard output has them)", "class", class, "deleted", n, "bound", most)
		}
		if err != nil && a.failLog.Allow() {
			a.log.Info("the audit log's copy could not be trimmed to its row bound; tried again within 10 minutes", "class", class)
		}
	}
}

// ListAudit implements AuditQuerier.
func (a *AuditLog) ListAudit(ctx context.Context, q accounts.AuditQuery) ([]accounts.AuditRow, error) {
	db := a.store()
	if db == nil {
		return nil, ErrAuditNotReached
	}
	return db.ListAudit(ctx, q)
}

// AuditDaily implements AuditQuerier.
func (a *AuditLog) AuditDaily(ctx context.Context, since, until time.Time, offset int) ([]accounts.AuditDayCount, error) {
	db := a.store()
	if db == nil {
		return nil, ErrAuditNotReached
	}
	return db.AuditDaily(ctx, since, until, offset)
}

// The audit log's queries.

const (
	// maxAuditLimit bounds a page, which is also the default: a record
	// with its specs is up to 15 KiB.
	maxAuditLimit     = 100
	maxAuditRange     = 31 * 24 * time.Hour
	defaultAuditRange = 7 * 24 * time.Hour
	auditDays         = 7
	// auditQueryTimeout bounds one query: the pool has two connections.
	auditQueryTimeout = 5 * time.Second
)

var (
	auditEvent  = regexp.MustCompile(`^[a-z][a-z -]{0,63}$`)
	auditParams = []string{"since", "until", "actor", "event", "operation", "result", "relaxes", "resource"}
	// auditResource is a resource as the records name one: settings/login-security,
	// host/config, wafpolicies.
	auditResource = regexp.MustCompile(`^[a-z][a-z0-9./-]{0,127}$`)
	auditResults  = map[string]bool{"success": true, "refused": true, "unknown": true, "intent": true}
	auditOps      = map[string]bool{string(opCreate): true, string(opReplace): true, string(opDelete): true}
)

// platformAdmin authorises what only global administrators read, as the
// platform's own views: an account for every namespace, or a token that may
// list WAF policies cluster-wide.
func (s *server) platformAdmin(w http.ResponseWriter, r *http.Request) bool {
	return s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list"}) == 0
}

// auditAdmin authorises the audit log: who changed what, from where, with
// the specs before and after, is for administrators, not every reader of
// the platform. An administrator account of every namespace, or a token that
// may update WAF policies cluster-wide; a viewer account is refused even
// when it sees every namespace.
func (s *server) auditAdmin(w http.ResponseWriter, r *http.Request) bool {
	if a, ok := accountOf(r); ok {
		if !a.GlobalAdmin() {
			problem(w, r, http.StatusForbidden, "only an administrator account of all namespaces reads the audit log")
			return false
		}
		return true
	}
	return s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "update"}) == 0
}

// mayReadAudit is auditAdmin answering nothing: whether the caller would be
// let read the audit log.
func (s *server) mayReadAudit(r *http.Request) bool {
	return s.auditAdmin(discard{}, r)
}

// discard is a ResponseWriter that keeps nothing.
type discard struct{}

func (discard) Header() http.Header         { return http.Header{} }
func (discard) Write(b []byte) (int, error) { return len(b), nil }
func (discard) WriteHeader(int)             {}

// auditReady answers 503 without an audit database, saying why.
func (s *server) auditReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.AuditLog == nil {
		problem(w, r, http.StatusServiceUnavailable, "the audit log is kept in the UI's account database, which is not configured: records go to the control plane's standard output only")
		return false
	}
	return true
}

func (s *server) auditError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrAuditNotReached) {
		w.Header().Set("Retry-After", "5")
		problem(w, r, http.StatusServiceUnavailable, "the account database is not reached yet")
		return
	}
	s.cfg.Log.Error(eventstore.SafeError(err), "reading the audit log", "request", requestID(r))
	problem(w, r, http.StatusServiceUnavailable, "")
}

// printable accepts a filter value written into no query but as a bound
// parameter: no controls, and a bounded length.
func printable(v string, most int) bool {
	if len(v) > most {
		return false
	}
	for _, c := range v {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

// auditQuery reads the filters; false means the problem was answered.
func auditQuery(w http.ResponseWriter, r *http.Request, now time.Time) (accounts.AuditQuery, bool) {
	var q accounts.AuditQuery
	values := r.URL.Query()
	for _, k := range auditParams {
		if len(values[k]) > 1 {
			problem(w, r, http.StatusBadRequest, k+" is given more than once")
			return q, false
		}
	}
	q.Until = now
	if v := values.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			problem(w, r, http.StatusBadRequest, "until is an RFC 3339 time")
			return q, false
		}
		q.Until = t
	}
	q.Since = q.Until.Add(-defaultAuditRange)
	if v := values.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			problem(w, r, http.StatusBadRequest, "since is an RFC 3339 time")
			return q, false
		}
		q.Since = t
	}
	if !q.Since.Before(q.Until) || q.Until.Sub(q.Since) > maxAuditRange {
		problem(w, r, http.StatusBadRequest, "since must be before until and at most 31 days from it")
		return q, false
	}
	if q.Actor = values.Get("actor"); !printable(q.Actor, 256) {
		problem(w, r, http.StatusBadRequest, "actor is at most 256 printable characters")
		return q, false
	}
	if q.Event = values.Get("event"); q.Event != "" && !auditEvent.MatchString(q.Event) {
		problem(w, r, http.StatusBadRequest, "event is an event's name, such as write or sign-in")
		return q, false
	}
	if q.Operation = values.Get("operation"); q.Operation != "" && !auditOps[q.Operation] {
		problem(w, r, http.StatusBadRequest, "operation is create, update or delete")
		return q, false
	}
	if q.Resource = values.Get("resource"); q.Resource != "" && !auditResource.MatchString(q.Resource) {
		problem(w, r, http.StatusBadRequest, "resource is a resource's name, such as settings/login-security or host/config")
		return q, false
	}
	if q.Result = values.Get("result"); q.Result != "" && !auditResults[q.Result] {
		problem(w, r, http.StatusBadRequest, "result is success, refused, unknown or intent")
		return q, false
	}
	switch values.Get("relaxes") {
	case "":
	case "true":
		q.Relaxes = new(bool)
		*q.Relaxes = true
	case "false":
		q.Relaxes = new(bool)
	default:
		problem(w, r, http.StatusBadRequest, "relaxes is true or false")
		return q, false
	}
	return q, true
}

func canonicalAuditQuery(r *http.Request) string {
	values := r.URL.Query()
	parts := []string{"audit"}
	for _, k := range auditParams {
		parts = append(parts, values.Get(k))
	}
	return strings.Join(parts, "\x00")
}

// listAudit is GET /audit: one page of records, newest first.
func (s *server) listAudit(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) || !s.auditReady(w, r) {
		return
	}
	now := time.Now()
	q, ok := auditQuery(w, r, now)
	if !ok {
		return
	}
	limit, after, query, ok := s.paging(w, r, canonicalAuditQuery(r), auditParams...)
	if !ok {
		return
	}
	if limit > maxAuditLimit {
		problem(w, r, http.StatusBadRequest, "limit is a number from 1 to 100")
		return
	}
	q.Limit = limit
	if after != "" {
		micros, id, found := strings.Cut(after, ":")
		m, err1 := strconv.ParseInt(micros, 10, 64)
		n, err2 := strconv.ParseInt(id, 10, 64)
		if !found || err1 != nil || err2 != nil {
			problem(w, r, http.StatusBadRequest, "the continue token is not valid here")
			return
		}
		q.AfterTime, q.AfterID = time.UnixMicro(m), n
	}
	ctx, cancel := context.WithTimeout(r.Context(), auditQueryTimeout)
	defer cancel()
	items, err := s.cfg.AuditLog.ListAudit(ctx, q)
	if err != nil {
		s.auditError(w, r, err)
		return
	}
	if items == nil {
		items = []accounts.AuditRow{}
	}
	body := map[string]any{"since": q.Since.UTC().Format(time.RFC3339), "until": q.Until.UTC().Format(time.RFC3339)}
	if len(items) == limit {
		last := items[len(items)-1]
		body["continue"] = s.pages.token(userOf(r), query, strconv.FormatInt(last.Time.UnixMicro(), 10)+":"+strconv.FormatInt(last.ID, 10))
	}
	body["items"] = items
	writeJSON(w, http.StatusOK, body)
}

// auditDaily is GET /audit/daily: the last seven days' records, today
// included, by day and result, the days in the offset asked for.
func (s *server) auditDaily(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) || !s.auditReady(w, r) {
		return
	}
	values := r.URL.Query()
	for k := range values {
		if k != "tz" {
			problem(w, r, http.StatusBadRequest, "unknown query parameter")
			return
		}
	}
	tz := 0
	if v := values["tz"]; len(v) > 0 {
		n, err := strconv.Atoi(v[0])
		if len(v) > 1 || err != nil || n < -720 || n > 840 {
			problem(w, r, http.StatusBadRequest, "tz is minutes from UTC, from -720 to 840")
			return
		}
		tz = n
	}
	zone := time.FixedZone("", tz*60)
	now := time.Now().In(zone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	since, until := today.AddDate(0, 0, -(auditDays-1)), today.AddDate(0, 0, 1)
	ctx, cancel := context.WithTimeout(r.Context(), auditQueryTimeout)
	defer cancel()
	counts, err := s.cfg.AuditLog.AuditDaily(ctx, since, until, tz*60)
	if err != nil {
		s.auditError(w, r, err)
		return
	}
	type day struct {
		Date    string `json:"date"`
		Success int64  `json:"success"`
		Refused int64  `json:"refused"`
		Unknown int64  `json:"unknown"`
		Intent  int64  `json:"intent"`
	}
	days := make([]day, auditDays)
	first := (since.Unix() + int64(tz*60)) / 86400
	for i := range days {
		days[i].Date = since.AddDate(0, 0, i).Format(time.DateOnly)
	}
	for _, c := range counts {
		i := c.Day - first
		if i < 0 || i >= auditDays {
			continue
		}
		switch c.Result {
		case "success":
			days[i].Success += c.Count
		case "refused":
			days[i].Refused += c.Count
		case "intent":
			days[i].Intent += c.Count
		default:
			days[i].Unknown += c.Count
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tz": tz, "since": since.UTC().Format(time.RFC3339), "until": until.UTC().Format(time.RFC3339), "days": days})
}

// AuditCounter is what an audit database answers of its size.
type AuditCounter interface {
	AuditCounts(ctx context.Context) ([]accounts.AuditClassCount, error)
}

// AuditStanding is the audit log copy's retention and bounds, and what it
// holds by class.
type AuditStanding struct {
	RetentionSeconds int64 `json:"retentionSeconds"`
	// RetentionUnreadable says a host's retention setting cannot be read:
	// nothing is deleted by age until it can, RetentionSeconds is the flag's.
	RetentionUnreadable bool              `json:"retentionUnreadable,omitempty"`
	Classes             []auditClassUsage `json:"classes"`
	// Problem is not-reached (the database is not reached yet) or
	// unreadable; the counts are then unknown.
	Problem string `json:"problem,omitempty"`
}

type auditClassUsage struct {
	Class  string    `json:"class"`
	Rows   *int64    `json:"rows"`
	Limit  int64     `json:"limit"`
	Oldest time.Time `json:"oldest,omitzero"`
}

// Standing says how the copy stands. Counts are left nil, not 0, when they
// cannot be read.
func (a *AuditLog) Standing(ctx context.Context) AuditStanding {
	keep, ok := a.keep()
	st := AuditStanding{RetentionSeconds: int64(keep / time.Second), RetentionUnreadable: !ok}
	for _, c := range accounts.AuditClasses {
		if c == classRead && a.limits.Read == 0 {
			continue
		}
		st.Classes = append(st.Classes, auditClassUsage{Class: c, Limit: a.limits.of(c)})
	}
	db := a.store()
	if db == nil {
		st.Problem = "not-reached"
		return st
	}
	counter, ok := db.(AuditCounter)
	if !ok {
		st.Problem = "unreadable"
		return st
	}
	counts, err := counter.AuditCounts(ctx)
	if err != nil {
		a.log.Error(eventstore.SafeError(err), "counting the audit records")
		st.Problem = "unreadable"
		return st
	}
	for _, c := range counts {
		for i := range st.Classes {
			if st.Classes[i].Class == c.Class {
				n := c.Rows
				st.Classes[i].Rows, st.Classes[i].Oldest = &n, c.Oldest
			}
		}
	}
	for i := range st.Classes {
		if st.Classes[i].Rows == nil {
			zero := int64(0)
			st.Classes[i].Rows = &zero
		}
	}
	return st
}
