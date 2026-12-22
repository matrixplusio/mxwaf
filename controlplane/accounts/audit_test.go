package accounts

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPGAudit(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 20, 23, 30, 0, 0, time.UTC)
	ok := int32(200)
	rows := []AuditRow{
		{Time: t0, Event: "write", Actor: "mxwaf-account:alice", Operation: "update", Resource: "settings/login-security", Result: "success", Status: &ok, Relaxes: true, Record: json.RawMessage(`{"a":1}`)},
		{Time: t0.Add(time.Hour), Event: "sign-in", Actor: "bob", Result: "success", Record: json.RawMessage(`{"b":2}`)},
		{Time: t0.Add(2 * time.Hour), Event: "sign-in refused", Result: "refused", Record: json.RawMessage(`{"c":"\u0000"}`)},
	}
	if err := p.AppendAudit(ctx, rows); err != nil {
		t.Fatal(err)
	}
	all, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 10})
	if err != nil || len(all) != 3 || all[0].Event != "sign-in refused" || string(all[2].Record) != `{"a":1}` {
		t.Fatalf("%v %+v", err, all)
	}
	yes := true
	got, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Relaxes: &yes, Actor: "mxwaf-account:alice", Limit: 10})
	if err != nil || len(got) != 1 || got[0].Status == nil || *got[0].Status != 200 {
		t.Fatalf("%v %+v", err, got)
	}
	byResource, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Resource: "settings/login-security", Limit: 10})
	if err != nil || len(byResource) != 1 || byResource[0].Event != "write" {
		t.Fatalf("by resource: %v %+v", err, byResource)
	}
	if none, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Resource: "settings", Limit: 10}); err != nil || len(none) != 0 {
		t.Fatalf("a resource is matched exactly: %v %+v", err, none)
	}
	page, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 1, AfterTime: all[0].Time, AfterID: all[0].ID})
	if err != nil || len(page) != 1 || page[0].ID != all[1].ID {
		t.Fatalf("%v %+v", err, page)
	}
	// 23:30 UTC is the next day at UTC+8.
	days, err := p.AuditDaily(ctx, t0.Add(-time.Hour), t0.Add(3*time.Hour), 8*3600)
	if err != nil || len(days) != 2 {
		t.Fatalf("%v %+v", err, days)
	}
	counts, err := p.AuditCounts(ctx)
	if err != nil || len(counts) == 0 {
		t.Fatalf("%v %+v", err, counts)
	}
	total := int64(0)
	for _, c := range counts {
		total += c.Rows
		if c.Oldest.IsZero() {
			t.Errorf("%+v", c)
		}
	}
	if total != int64(len(rows)) {
		t.Errorf("counted %d of %d", total, len(rows))
	}
	if n, err := p.PurgeAudit(ctx, t0.Add(90*time.Minute)); err != nil || n != 2 {
		t.Fatalf("%v %d", err, n)
	}
	// The row bound keeps the newest.
	if err := p.AppendAudit(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if n, err := p.TrimAudit(ctx, "normal", 2); err != nil || n != 2 {
		t.Fatalf("%v %d", err, n)
	}
	left, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 10})
	if err != nil || len(left) != 2 || left[0].Event != "sign-in refused" {
		t.Fatalf("%v %+v", err, left)
	}
	// A long name cut on a character, not in one: COPY takes it.
	long := AuditRow{Time: t0, Event: "write", Actor: strings.Repeat("拦", 300), Result: "success", Record: json.RawMessage(`{}`)}
	if err := p.AppendAudit(ctx, []AuditRow{long}); err != nil {
		t.Fatal(err)
	}
}

// The table as 736b883 first made it, before target and class: what a
// database from then holds. Opened by this version, it reads and writes.
const firstAuditTable = `CREATE TABLE audit_log (
	id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	time      timestamptz NOT NULL,
	event     text NOT NULL,
	actor     text NOT NULL DEFAULT '',
	source    text NOT NULL DEFAULT '',
	operation text NOT NULL DEFAULT '',
	resource  text NOT NULL DEFAULT '',
	namespace text NOT NULL DEFAULT '',
	name      text NOT NULL DEFAULT '',
	result    text NOT NULL,
	status    integer,
	relaxes   boolean NOT NULL DEFAULT false,
	request   text NOT NULL DEFAULT '',
	record    text NOT NULL
)`

var firstAuditColumns = []string{"id", "time", "event", "actor", "source", "operation", "resource", "namespace", "name", "result", "status", "relaxes", "request", "record"}

// Every column the table has now that it did not have first is added to a
// table from before: CREATE TABLE IF NOT EXISTS leaves one as it is.
func TestAuditColumnsAddedLater(t *testing.T) {
	start := strings.Index(schema, "CREATE TABLE IF NOT EXISTS audit_log (")
	if start < 0 {
		t.Fatal("no audit table")
	}
	body := schema[start:]
	body = body[strings.Index(body, "(")+1 : strings.Index(body, "\n);")]
	for _, l := range strings.Split(body, "\n") {
		col := strings.Fields(strings.TrimSpace(l))
		if len(col) == 0 || slices.Contains(firstAuditColumns, col[0]) {
			continue
		}
		if !strings.Contains(schema, "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS "+col[0]+" ") {
			t.Errorf("column %s is not added to a table from before", col[0])
		}
	}
}

func TestPGAuditUpgradesAnOldTable(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	if _, err := p.pool.Exec(ctx, "DROP TABLE audit_log; "+firstAuditTable); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if _, err := p.pool.Exec(ctx, `INSERT INTO audit_log (time, event, actor, result, record) VALUES ($1, 'sign-in', 'admin', 'success', '{}')`, t0); err != nil {
		t.Fatal(err)
	}
	p.Close()
	cfg, err := pgxpool.ParseConfig(os.Getenv("MXWAF_TEST_UI_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err = Open(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.AppendAudit(ctx, []AuditRow{{Time: t0.Add(time.Minute), Event: "sign-in refused", Target: "bob", Result: "refused", Class: "signin", Record: json.RawMessage(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	rows, err := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), Limit: 10})
	if err != nil || len(rows) != 2 || rows[0].Target != "bob" || rows[0].Class != "signin" || rows[1].Class != "normal" {
		t.Fatalf("%v %+v", err, rows)
	}
	if n, err := p.TrimAudit(ctx, "signin", 0); err != nil || n != 1 {
		t.Fatalf("%v %d", err, n)
	}
	if rows, _ := p.ListAudit(ctx, AuditQuery{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), Limit: 10}); len(rows) != 1 || rows[0].Event != "sign-in" {
		t.Fatalf("another class trimmed: %+v", rows)
	}
}
