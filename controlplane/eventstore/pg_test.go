package eventstore

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Against a real PostgreSQL, when MXWAF_TEST_PG_DSN (owner) and
// MXWAF_TEST_PG_READER_DSN (the reader role) name one; deploy/bench or a
// container serves. It drops the events table first: a scratch database only.
func testStores(t *testing.T) (*Store, *Reader, *Metrics) {
	t.Helper()
	dsn, rdsn := os.Getenv("MXWAF_TEST_PG_DSN"), os.Getenv("MXWAF_TEST_PG_READER_DSN")
	if dsn == "" || rdsn == "" {
		t.Skip("MXWAF_TEST_PG_DSN and MXWAF_TEST_PG_READER_DSN not set")
	}
	cfg, err := CheckDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m := NewMetrics(prometheus.NewRegistry())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts := Options{QueueEvents: 100000, QueueBytes: 1 << 30, BatchSize: 2000, FlushEvery: 20 * time.Millisecond, Writers: 2, Retention: 7 * 24 * time.Hour, MaintainTick: time.Hour, ReaderRole: "mxwaf_reader"}
	s, err := Open(ctx, cfg, opts, m, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, "DROP TABLE IF EXISTS events"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	cfg, _ = CheckDSN(dsn)
	if s, err = Open(ctx, cfg, opts, m, log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rcfg, err := CheckDSN(rdsn)
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(ctx, rcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return s, r, m
}

func event(ns, route, path string, now time.Time) []byte {
	return fmt.Appendf(nil, `{"version":1,"type":"decision","time":%q,"request_id":"r","client":"192.0.2.1","method":"GET","host":"h","path":%q,"namespace":%q,"route":%q,"outcome":"blocked","verdict_status":403,"signals":[{"id":"rule-1","layer":"rules","data":"secret","message":"m","location":"ARGS:q"}]}`,
		now.Format(time.RFC3339Nano), path, ns, route)
}

func runUntilWritten(t *testing.T, s *Store, m *Metrics, rows []*Row) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	if !s.Offer(rows) {
		t.Fatal("queue full")
	}
	deadline := time.Now().Add(30 * time.Second)
	for s.Queued() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestWriteAndQuery(t *testing.T) {
	s, r, m := testStores(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var rows []*Row
	add := func(raw []byte, gw string) {
		row, err := Parse(raw, gw, now, true)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	for i := range 5 {
		add(event("shop", "web", fmt.Sprintf("/p%d", i), now.Add(-time.Duration(i)*time.Second)), "infra.edge")
	}
	add(event("shop", "api", "/api", now), "infra.edge")
	add(event("other", "web", "/other", now), "infra.edge")
	// Another gateway claims the namespace shop.
	add(event("shop", "web", "/forged", now), "evil.gw")
	add(event("", "", "/noroute", now), "infra.edge")
	add(fmt.Appendf(nil, `{"version":1,"type":"uninspected","time":%q,"namespace":"shop","route":"web","reason":"route-off","status":null,"path":"/pass"}`, now.Format(time.RFC3339Nano)), "infra.edge")
	add(fmt.Appendf(nil, `{"version":1,"type":"uninspected","time":%q,"namespace":"shop","route":"web","reason":"body-too-large","status":413,"path":"/big\u0000"}`, now.Format(time.RFC3339Nano)), "infra.edge")
	add([]byte(strings.Replace(decision, "2026-11-01T12:00:00.000Z", now.Format(time.RFC3339Nano), 1)), "infra.edge")
	runUntilWritten(t, s, m, rows)

	base := Query{Gateways: []string{"infra.edge"}, Namespace: "shop", Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 100}
	all, err := r.ListEvents(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.Namespace != "shop" || e.Gateway != "infra.edge" || e.Path == "/forged" || e.Path == "/other" || e.Path == "/noroute" {
			t.Errorf("seen across the boundary: %+v", e)
		}
		for _, sig := range e.Signals {
			if strings.Contains(fmt.Sprint(sig), "secret") {
				t.Errorf("quoted content returned: %+v", sig)
			}
		}
	}
	if len(all) != 9 {
		t.Errorf("%d events", len(all))
	}
	// No gateway serves it: nothing, not everything.
	if none, err := r.ListEvents(ctx, Query{Namespace: "shop", Since: base.Since, Until: base.Until, Limit: 10}); err != nil || len(none) != 0 {
		t.Errorf("%v %v", none, err)
	}
	// Events naming no namespace reach the platform only.
	plat, err := r.ListEvents(ctx, Query{Gateways: []string{"infra.edge"}, Since: base.Since, Until: base.Until, Limit: 100})
	if err != nil || len(plat) != 11 {
		t.Errorf("platform: %d %v", len(plat), err)
	}
	// Paging: no event twice or missed, newest first.
	seen, q := 0, base
	q.Limit = 2
	for {
		page, err := r.ListEvents(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		seen += len(page)
		if len(page) < q.Limit {
			break
		}
		q.AfterTime, q.AfterID = page[len(page)-1].Time, page[len(page)-1].ID
	}
	if seen != 9 {
		t.Errorf("paged %d", seen)
	}
	// A request id narrows within the scope: "r" is also on the forged
	// gateway's, another namespace's and the unattributed events.
	q = base
	q.RequestID = "r"
	if byID, err := r.ListEvents(ctx, q); err != nil || len(byID) != 6 {
		t.Errorf("request id r: %d %v", len(byID), err)
	}
	q.RequestID = "r1"
	if byID, err := r.ListEvents(ctx, q); err != nil || len(byID) != 1 || byID[0].RequestID != "r1" {
		t.Errorf("request id r1: %+v %v", byID, err)
	}
	q.Namespace = "other"
	if byID, err := r.ListEvents(ctx, q); err != nil || len(byID) != 0 {
		t.Errorf("request id r1 in other: %+v %v", byID, err)
	}
	// Blocked leaves out the decisions that let a request through.
	q = base
	q.Kind = KindBlocked
	if blocked, err := r.ListEvents(ctx, q); err != nil || len(blocked) != 6 {
		t.Errorf("blocked %d %v", len(blocked), err)
	}
	// Uninspected counts passes in decisions too.
	q = base
	q.Kind = KindUninspected
	un, err := r.ListEvents(ctx, q)
	if err != nil || len(un) != 3 {
		t.Errorf("uninspected %d %v", len(un), err)
	}
	// Counted the same: what the lists above give, without paging.
	counts, err := r.Counts(ctx, base)
	if err != nil || counts.Blocked+counts.Flagged != 6 || counts.Unjudged != 3 || counts.Total != 9 {
		t.Errorf("counts %+v %v", counts, err)
	}
	sum, err := r.Summary(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]int64{"body-too-large": {0, 1}, "body-truncated": {1, 0}, "route-off": {1, 0}}
	if len(sum) != len(want) {
		t.Errorf("summary %+v", sum)
	}
	for _, c := range sum {
		if w := want[c.Reason]; w[0] != c.Passed || w[1] != c.Refused {
			t.Errorf("%+v", c)
		}
	}
}

// Asked for one reason, the summary has that one, also of events with others.
func TestSummaryOfOneReason(t *testing.T) {
	s, r, _ := testStores(t)
	ctx := context.Background()
	now := time.Now().UTC()
	row, err := Parse(event("shop", "web", "/a", now), "g", now, false)
	if err != nil {
		t.Fatal(err)
	}
	row.PassReasons = []string{"body-truncated", "context-unchecked"}
	if err := s.copyRows(ctx, []*Row{row}); err != nil {
		t.Fatal(err)
	}
	q := Query{Gateways: []string{"g"}, Since: now.Add(-time.Minute), Until: now.Add(time.Minute)}
	all, err := r.Summary(ctx, q)
	if err != nil || len(all) != 2 {
		t.Errorf("%+v %v", all, err)
	}
	q.Reason = "body-truncated"
	one, err := r.Summary(ctx, q)
	if err != nil || len(one) != 1 || one[0].Reason != "body-truncated" {
		t.Errorf("%+v %v", one, err)
	}
}

// Row.size stands for what the database really uses, or the rate derived from
// the size limit would not last the retention it promises.
func TestRowSizeFollowsTheDisk(t *testing.T) {
	s, _, _ := testStores(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for name, path := range map[string]string{"short": "/a", "long": "/" + strings.Repeat("abcdefghij", 90)} {
		if _, err := s.pool.Exec(ctx, "TRUNCATE events"); err != nil {
			t.Fatal(err)
		}
		const n = 20000
		rows := make([]*Row, n)
		var want int64
		for i := range rows {
			row, err := Parse(event("shop", "web", fmt.Sprintf("%s/%d", path, i), now), "infra.edge", now, false)
			if err != nil {
				t.Fatal(err)
			}
			rows[i] = row
			want += row.size()
		}
		if err := s.copyRows(ctx, rows); err != nil {
			t.Fatal(err)
		}
		var got int64
		if err := s.pool.QueryRow(ctx, `SELECT coalesce(sum(pg_total_relation_size(i.inhrelid)), 0)::bigint FROM pg_inherits i WHERE i.inhparent = 'events'::regclass`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		ratio := float64(got) / float64(want)
		t.Logf("%s: %d bytes on disk a row, size() says %d, ratio %.2f", name, got/n, want/n, ratio)
		if ratio > 1.3 || ratio < 0.7 {
			t.Errorf("%s: ratio %.2f", name, ratio)
		}
	}
}

// A database that stops answering cannot hold up the stop: giving the lock back
// is bounded too, and what is queued still gets drained and counted after it.
func TestUnlockIsBounded(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_PG_DSN not set")
	}
	cfg, err := CheckDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	target := net.JoinHostPort(cfg.ConnConfig.Host, strconv.Itoa(int(cfg.ConnConfig.Port)))
	var silent atomic.Bool
	// Closed at the end: the server's side of the session holds the lock until
	// then, and the tests after this one would wait for it.
	conns := make(chan net.Conn, 64)
	defer func() {
		close(conns)
		for c := range conns {
			c.Close()
		}
	}()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			conns <- c
			conns <- up
			pipe := func(to, from net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := from.Read(buf)
					if err != nil {
						return
					}
					// A black hole: taken, and never an answer.
					if silent.Load() {
						continue
					}
					if _, err := to.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	addr := lis.Addr().(*net.TCPAddr)
	cfg.ConnConfig.Host, cfg.ConnConfig.Port = "127.0.0.1", uint16(addr.Port)
	// The certificate names the real host, whatever address is dialled here.
	m := NewMetrics(prometheus.NewRegistry())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := Open(context.Background(), cfg, Options{QueueEvents: 100, QueueBytes: 1 << 20, BatchSize: 10, FlushEvery: time.Second, Writers: 1, Retention: 7 * 24 * time.Hour, MaintainTick: time.Hour}, m, log)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = s.withLock(context.Background(), false, func(*pgxpool.Conn) error {
			silent.Store(true)
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(unlockTimeout + 10*time.Second):
		t.Fatal("giving the lock back hung")
	}
	if took := time.Since(began); took < unlockTimeout-time.Second {
		t.Errorf("took %v: the black hole was not reached", took)
	}
}

// What pgx says about a connection names the user, database and address.
func TestSafeErrorKeepsTheAddressOut(t *testing.T) {
	cfg, err := CheckDSN("postgres://secret_user@db.internal.example:1/secret_db?sslmode=verify-full&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = pgx.ConnectConfig(context.Background(), cfg.ConnConfig)
	if err == nil {
		t.Fatal("connected")
	}
	if !strings.Contains(err.Error(), "secret_user") {
		t.Logf("pgx no longer names the user: %v", err)
	}
	got := SafeError(err).Error()
	for _, leak := range []string{"secret_user", "secret_db", "db.internal.example"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q in %q", leak, got)
		}
	}
}

// Hostile filter values stay values.
func TestQueryValuesAreNotSQL(t *testing.T) {
	s, r, m := testStores(t)
	ctx := context.Background()
	now := time.Now().UTC()
	row, err := Parse(event("shop", "web", "/' OR 1=1; DROP TABLE events;--", now), "infra.edge", now, false)
	if err != nil {
		t.Fatal(err)
	}
	runUntilWritten(t, s, m, []*Row{row})
	base := Query{Gateways: []string{"infra.edge"}, Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 10}
	for _, inj := range []string{"' OR '1'='1", "shop'; DROP TABLE events;--", `x") OR ("1"="1`} {
		for name, q := range map[string]Query{"namespace": {Namespace: inj}, "route": {Route: inj}, "reason": {Reason: inj}, "request id": {RequestID: inj}} {
			q.Gateways, q.Since, q.Until, q.Limit = base.Gateways, base.Since, base.Until, base.Limit
			if got, err := r.ListEvents(ctx, q); err != nil || len(got) != 0 {
				t.Errorf("%s %q: %d %v", name, inj, len(got), err)
			}
		}
		q := base
		q.Gateways = []string{inj}
		if got, err := r.ListEvents(ctx, q); err != nil || len(got) != 0 {
			t.Errorf("gateway %q: %d %v", inj, len(got), err)
		}
	}
	got, err := r.ListEvents(ctx, base)
	if err != nil || len(got) != 1 || got[0].Path != "/' OR 1=1; DROP TABLE events;--" {
		t.Errorf("%+v %v", got, err)
	}
}

// The reader may read and nothing else, and not what signals quoted.
func TestReaderRole(t *testing.T) {
	_, r, _ := testStores(t)
	ctx := context.Background()
	for _, stmt := range []string{
		"SELECT detail FROM events",
		"DELETE FROM events",
		"DROP TABLE events",
		"INSERT INTO events (time, gateway, type) VALUES (now(), 'g', 'decision')",
	} {
		if _, err := r.pool.Exec(ctx, stmt); err == nil {
			t.Errorf("the reader could: %s", stmt)
		}
	}
}

// Past retention, or over the size limit, oldest first; never the hour under
// way or later.
func TestMaintain(t *testing.T) {
	s, _, _ := testStores(t)
	ctx := context.Background()
	exists := func(at time.Time) bool {
		var ok bool
		if err := s.pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", partitionName(at)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	now := time.Now().UTC().Truncate(time.Hour)
	for h := -1; h <= 2; h++ {
		if !exists(now.Add(time.Duration(h) * time.Hour)) {
			t.Errorf("hour %d has no partition", h)
		}
	}
	old := now.Add(-9 * 24 * time.Hour)
	mk := func(at time.Time) {
		_, err := s.pool.Exec(ctx, fmt.Sprintf("CREATE TABLE %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')", partitionName(at), at.Format(time.RFC3339), at.Add(time.Hour).Format(time.RFC3339)))
		if err != nil {
			t.Fatal(err)
		}
	}
	recent := now.Add(-5 * time.Hour)
	mk(old)
	mk(recent)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(old) || !exists(recent) {
		t.Errorf("retention: old %v recent %v", exists(old), exists(recent))
	}
	// The size limit stops new events and erases nothing.
	s.opts.MaxBytes = 1
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if !exists(recent) || !exists(now.Add(-time.Hour)) || !exists(now) {
		t.Error("the size limit dropped a partition")
	}
	if err := s.measure(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.Full() {
		t.Error("over the limit and not full")
	}
	s.opts.MaxBytes = 1 << 40
	if err := s.measure(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Full() || s.passesStopped.Load() {
		t.Error("full under the limit")
	}
	// Passed events stop first.
	var size int64
	if err := s.pool.QueryRow(ctx, `SELECT sum(pg_total_relation_size(i.inhrelid))::bigint FROM pg_inherits i WHERE i.inhparent = 'events'::regclass`).Scan(&size); err != nil {
		t.Fatal(err)
	}
	s.opts.MaxBytes, s.opts.PassesStopAt = size+size/2, 0.5
	if err := s.measure(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Full() || !s.passesStopped.Load() || s.noRoomReason(false) == "" || s.noRoomReason(true) != "" {
		t.Errorf("full %v passes stopped %v", s.Full(), s.passesStopped.Load())
	}
	// A host's retention setting: one that cannot be read drops nothing,
	// one set replaces the flag at the next round.
	s.opts.MaxBytes, s.opts.PassesStopAt = 1<<40, 0
	mk(old)
	var heard []time.Duration
	s.opts.OnRetention = func(d time.Duration) { heard = append(heard, d) }
	s.opts.RetentionNow = func() (time.Duration, bool) { return -1, false }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if !exists(old) || !exists(recent) {
		t.Error("an unreadable setting dropped a partition")
	}
	if len(heard) != 0 {
		t.Errorf("an unreadable setting was passed on: %v", heard)
	}
	s.opts.RetentionNow = func() (time.Duration, bool) { return 2 * time.Hour, true }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(old) || exists(recent) || !exists(now) {
		t.Errorf("set to 2h: old %v recent %v now %v", exists(old), exists(recent), exists(now))
	}
	if len(heard) != 1 || heard[0] != 2*time.Hour {
		t.Errorf("the retention in effect was not passed on: %v", heard)
	}
}

func TestUnattributed(t *testing.T) {
	s, r, _ := testStores(t)
	ctx := context.Background()
	now := time.Now()
	q := Query{Gateways: []string{"infra.edge"}, Since: now.Add(-time.Hour), Until: now.Add(time.Minute)}
	if found, err := r.Unattributed(ctx, q); err != nil || found {
		t.Fatalf("%v %v", found, err)
	}
	row, err := Parse(event("", "", "/a", now), "infra.edge", now, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.copyRows(ctx, []*Row{row}); err != nil {
		t.Fatal(err)
	}
	if found, err := r.Unattributed(ctx, q); err != nil || !found {
		t.Errorf("%v %v", found, err)
	}
	q.Gateways = []string{"other.gw"}
	if found, err := r.Unattributed(ctx, q); err != nil || found {
		t.Errorf("another gateway's: %v %v", found, err)
	}
}

// A write that a dead database cuts short is counted when the time to stop
// is over, and Run ends within it.
func TestStoppingIsBoundedAndCounted(t *testing.T) {
	s, _, m := testStores(t)
	s.pool.Close()
	s.opts.DrainTimeout = 500 * time.Millisecond
	now := time.Now()
	row, err := Parse(event("a", "b", "/a", now), "infra.edge", now, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows := make([]*Row, 50)
	for i := range rows {
		rows[i] = row
	}
	s.Offer(rows)
	began := time.Now()
	s.Run(ctx)
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
	lost := testutil.ToFloat64(m.Dropped.WithLabelValues("database", kindBlocked)) + testutil.ToFloat64(m.Dropped.WithLabelValues("stopping", kindBlocked))
	if lost != 50 {
		t.Errorf("lost %v", lost)
	}
}

// Against a database on a small disk, when MXWAF_TEST_PG_SMALL_DSN names one
// (256 MiB, max_wal_size 64 MB; the queue is small, as what it holds still goes
// in past the limit). A disk that really fills stops PostgreSQL, and
// it cannot recover by itself (docs/design/events.md), so the limit has to stop
// writes short of that, and retention has to get them going again.
func TestSizeLimitStopsShortOfAFullDisk(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_PG_SMALL_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_PG_SMALL_DSN not set")
	}
	cfg, err := CheckDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m := NewMetrics(prometheus.NewRegistry())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const limit = 100 << 20
	opts := Options{QueueEvents: 5000, QueueBytes: 16 << 20, BatchSize: 2000, FlushEvery: 20 * time.Millisecond, Writers: 1,
		Retention: 7 * 24 * time.Hour, MaxBytes: limit, MaintainTick: time.Hour, MeasureTick: 100 * time.Millisecond}
	s, err := Open(ctx, cfg, opts, m, log)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.pool.Exec(ctx, "TRUNCATE events"); err != nil {
		t.Fatal(err)
	}
	if err := s.measure(ctx); err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	row, err := Parse(event("a", "b", "/"+strings.Repeat("x", 900), past.Add(time.Minute)), "gw", past.Add(time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	batch := make([]*Row, 1000)
	for i := range batch {
		batch[i] = row
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.Run(run) }()
	deadline := time.Now().Add(2 * time.Minute)
	for !s.Full() {
		if time.Now().After(deadline) {
			t.Fatal("the limit was not reached")
		}
		if !s.Offer(batch) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	for s.Queued() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if got := testutil.ToFloat64(m.Dropped.WithLabelValues("database", kindBlocked)); got != 0 {
		t.Errorf("writes failed: %v", got)
	}
	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT pg_database_size('mxwaf')").Scan(&total); err != nil {
		t.Fatalf("the database is gone: %v", err)
	}
	t.Logf("limit %d MiB, database %d MiB, events written %v", limit>>20, total>>20, testutil.ToFloat64(m.Written.WithLabelValues(kindBlocked)))
	s.now = func() time.Time { return past.Add(8 * 24 * time.Hour) }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	s.now = time.Now
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.measure(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Full() {
		t.Error("retention freed room and it is still full")
	}
	row.Time = time.Now().UTC()
	if err := s.copyRows(ctx, batch[:1]); err != nil {
		t.Errorf("not writing after retention: %v", err)
	}
}

// The access log's join: blocked or flagged decisions of the ids named, of
// the gateways given and within the range alone.
func TestRequestDecisions(t *testing.T) {
	s, r, _ := testStores(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var rows []*Row
	for _, x := range []struct{ id, gw, outcome string }{{"a1", "edge", "blocked"}, {"a2", "edge", "allowed"}, {"a3", "other", "blocked"}, {"a4", "edge", "flagged"}} {
		raw := fmt.Appendf(nil, `{"version":1,"type":"decision","time":%q,"request_id":%q,"client":"192.0.2.1","method":"GET","host":"h","path":"/","namespace":"","route":"web","outcome":%q,"verdict_status":403,"signals":[{"id":"942100","layer":"rules","category":"sqli","data":"secret"}]}`,
			now.Format(time.RFC3339Nano), x.id, x.outcome)
		row, err := Parse(raw, x.gw, now, false)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := s.copyRows(ctx, rows); err != nil {
		t.Fatal(err)
	}
	got, err := r.RequestDecisions(ctx, []string{"edge"}, []string{"a1", "a2", "a3", "a4", "zz"}, now.Add(-time.Minute), now.Add(time.Minute), 100)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, e := range got {
		ids[e.RequestID] = e.Outcome
		if len(e.Signals) != 1 || e.Signals[0].ID != "942100" || e.Signals[0].Category != "sqli" {
			t.Errorf("signals %+v", e.Signals)
		}
	}
	if len(ids) != 2 || ids["a1"] != "blocked" || ids["a4"] != "flagged" {
		t.Errorf("%v", ids)
	}
	if got, err := r.RequestDecisions(ctx, []string{"edge"}, []string{"a1"}, now.Add(time.Minute), now.Add(2*time.Minute), 100); err != nil || len(got) != 0 {
		t.Errorf("outside the range: %v %v", got, err)
	}
	if got, err := r.RequestDecisions(ctx, nil, []string{"a1"}, now.Add(-time.Minute), now.Add(time.Minute), 100); err != nil || len(got) != 0 {
		t.Errorf("no gateway: %v %v", got, err)
	}
}
