package eventstore

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// trafficStores is testStores with statistics, on emptied traffic tables.
func trafficStores(t *testing.T) (*Store, *Reader, *Ingest) {
	t.Helper()
	dsn, rdsn := os.Getenv("MXWAF_TEST_PG_DSN"), os.Getenv("MXWAF_TEST_PG_READER_DSN")
	if dsn == "" || rdsn == "" {
		t.Skip("MXWAF_TEST_PG_DSN and MXWAF_TEST_PG_READER_DSN not set")
	}
	ctx := context.Background()
	m := NewMetrics(prometheus.NewRegistry())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts := Options{QueueEvents: 100000, QueueBytes: 1 << 30, BatchSize: 2000, FlushEvery: 20 * time.Millisecond, Writers: 1, Retention: 7 * 24 * time.Hour,
		MaintainTick: time.Hour, ReaderRole: "mxwaf_reader",
		Traffic: &TrafficOptions{MinuteRetention: 24 * time.Hour, HourRetention: 31 * 24 * time.Hour, MaxBytes: 1 << 30, MaxInstances: 8, MaxRoutes: 8, MaxSeries: 64,
			PendingBytes: 1 << 20, Resolver: traffic.NoResolver{}, EventRetention: 7 * 24 * time.Hour}}
	open := func() *Store {
		cfg, err := CheckDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(ctx, cfg, opts, m, log)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if _, err := s.pool.Exec(ctx, "DROP TABLE IF EXISTS traffic_minute, traffic_hour, traffic_presence, traffic_rate, traffic_state"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open()
	t.Cleanup(s.Close)
	s.now = func() time.Time { return t0.Add(30 * time.Second) }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	rcfg, err := CheckDSN(rdsn)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := OpenReader(ctx, rcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rd.Close)
	in := &Ingest{Store: s, Metrics: m, Log: log, PerGateway: 1 << 20, SummaryPerGateway: 1 << 20, SummaryTotal: NewBudget(1<<20, 0), Now: func() time.Time { return t0.Add(30 * time.Second) }}
	return s, rd, in
}

func TestTrafficWriteAndQuery(t *testing.T) {
	s, rd, in := trafficStores(t)
	ctx := context.Background()
	body := summaryLine("0123456789abcdef", "shop", "web", 10) + "\n" + summaryLine("0123456789abcdee", "shop", "web", 5) + "\n" +
		summaryLine("0123456789abcdef", "", "", 0) + "\n" + rateLine("0123456789abcdef", 7)
	post(in, "infra.edge", body)
	s.now = func() time.Time { return t0.Add(time.Minute) }
	if err := s.flushTraffic(ctx, false); err != nil {
		t.Fatal(err)
	}
	// The same again is a duplicate and adds nothing.
	post(in, "infra.edge", summaryLine("0123456789abcdef", "shop", "web", 10))
	if err := s.flushTraffic(ctx, false); err != nil {
		t.Fatal(err)
	}
	if testutil.ToFloat64(in.Metrics.Traffic.Written) != 3 || testutil.ToFloat64(in.Metrics.Traffic.Dropped.WithLabelValues("duplicate")) != 1 {
		t.Errorf("written %v", testutil.ToFloat64(in.Metrics.Traffic.Written))
	}
	minute := t0.Truncate(time.Minute)
	scope := traffic.Scope{Pairs: []traffic.Pair{{Gateway: "infra.edge", Namespace: "shop"}}}
	for _, hourly := range []bool{false, true} {
		got, err := rd.TrafficCounters(ctx, scope, hourly, minute.Truncate(time.Hour), minute.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].C[traffic.CRequests] != 15 || got[0].C[traffic.CSummaries] != 2 {
			t.Errorf("hourly %v: %+v", hourly, got)
		}
	}
	var rows int
	err := rd.TrafficRows(ctx, traffic.Scope{Gateways: []string{"infra.edge"}}, true, minute.Truncate(time.Hour), minute.Add(time.Hour), Want{Tops: true, Regions: true},
		func(r TrafficRow) error {
			rows++
			if r.Route == "web" && (r.Hour.Tops.Browser["Firefox"].Count != 15 || r.Hour.Regions.All.Unknown != 15) {
				t.Errorf("%+v", r.Hour)
			}
			return nil
		})
	if err != nil || rows != 2 {
		t.Errorf("%v %d", err, rows)
	}
	// Another namespace's view sees nothing of it.
	if got, _ := rd.TrafficCounters(ctx, traffic.Scope{Pairs: []traffic.Pair{{Gateway: "infra.edge", Namespace: "other"}}}, false, minute, minute.Add(time.Minute)); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	pres, err := rd.TrafficPresence(ctx, []string{"infra.edge"}, false, minute, minute.Add(time.Minute))
	if err != nil || len(pres) != 2 {
		t.Errorf("%v %+v", err, pres)
	}
	st, err := rd.TrafficState(ctx)
	if err != nil || !st.Known || st.MinuteRetention != 24*time.Hour || st.Regions {
		t.Errorf("%v %+v", err, st)
	}
	rates, err := rd.TrafficRates(ctx, nil, true, minute)
	if err != nil || len(rates) != 2 {
		t.Errorf("%v %+v", err, rates)
	}
}

// The module's own messages (controlplane/traffic/testdata, written by its
// tests) go through the store: a summary in four parts counts once and keeps
// every part's sketches.
func TestTrafficTakesTheModulesMessages(t *testing.T) {
	s, rd, in := trafficStores(t)
	ctx := context.Background()
	raw, err := os.ReadFile("../traffic/testdata/module-messages.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	// Moved to t0's minute, inside the window the store takes.
	body := strings.ReplaceAll(string(raw), "2026-10-26T08:15:", t0.Format("2006-01-02T15:04:"))
	if w := post(in, "infra.edge", body); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	s.now = func() time.Time { return t0.Add(time.Minute) }
	if err := s.flushTraffic(ctx, false); err != nil {
		t.Fatal(err)
	}
	if n := testutil.ToFloat64(in.Metrics.Traffic.Written); n != 6 {
		t.Errorf("written %v", n)
	}
	minute := t0.Truncate(time.Minute)
	got := map[string]TrafficRow{}
	err = rd.TrafficRows(ctx, traffic.Scope{Gateways: []string{"infra.edge"}}, true, minute.Truncate(time.Hour), minute.Add(time.Hour),
		Want{Extras: true, Tops: true, Regions: true, Sketches: true}, func(r TrafficRow) error {
			got[r.Namespace+"/"+r.Route] = r
			return nil
		})
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %d", err, len(got))
	}
	api := got["shop/api"]
	if api.C[traffic.CRequests] != 40 || api.C[traffic.CSummaries] != 1 || api.C[traffic.CPartsMissing] != 0 {
		t.Errorf("counts of a summary in parts: %v", api.C)
	}
	if n := api.Hour.Addresses.Estimate(); n < 36 || n > 44 {
		t.Errorf("40 addresses estimated as %d", n)
	}
	if len(api.Hour.Tops.Browser)+len(api.Hour.Tops.OS) == 0 || api.Hour.Regions.All.Unknown != 40 {
		t.Errorf("sketches of the parts: %+v", api.Hour)
	}
	web := got["shop/web"]
	if web.C[traffic.CCodesOther] != 1 || web.C[traffic.CReferrerInternal] != 1 || web.Hour.Extras.Codes["403/waf"] != 1 ||
		web.Hour.Tops.Page["/products/{n}"].Blocked != 1 {
		t.Errorf("%v %+v", web.C, web.Hour)
	}
	rates, err := rd.TrafficRates(ctx, nil, true, minute)
	if err != nil || len(rates) != 2 {
		t.Fatalf("%v %+v", err, rates)
	}
	for _, r := range rates {
		// The gateway's own requests and what the module folded are one row.
		if (r.Route == "" && r.Requests != 6) || (r.Route == "web" && r.Requests != 510) {
			t.Errorf("%+v", r)
		}
	}
	if api.C[traffic.CPartsMissing] != 0 {
		t.Errorf("a whole summary is not missing parts: %v", api.C)
	}
}

// A summary whose parts did not all come says so, by the minute and by the
// hour; a gateway whose module folded routes marks its minutes as folded.
func TestTrafficMissingPartsAndFolding(t *testing.T) {
	s, rd, in := trafficStores(t)
	ctx := context.Background()
	raw, err := os.ReadFile("../traffic/testdata/module-messages.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if !strings.Contains(line, `"part":4,"parts":4`) {
			kept = append(kept, line)
		}
	}
	body := strings.ReplaceAll(strings.Join(kept, "\n"), "2026-10-26T08:15:", t0.Format("2006-01-02T15:04:"))
	body += "\n" + strings.Replace(summaryLine("0123456789abcdee", "", "", 3), `"requests":3,`, `"requests":3,"folded_routes":3,`, 1)
	if w := post(in, "infra.edge", body); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	s.now = func() time.Time { return t0.Add(time.Minute) }
	if err := s.flushTraffic(ctx, false); err != nil {
		t.Fatal(err)
	}
	minute := t0.Truncate(time.Minute)
	ns := traffic.Scope{Pairs: []traffic.Pair{{Gateway: "infra.edge", Namespace: "shop"}}}
	for _, hourly := range []bool{false, true} {
		got, err := rd.TrafficCounters(ctx, ns, hourly, minute.Truncate(time.Hour), minute.Add(time.Hour))
		var missing, requests int64
		for _, g := range got {
			missing += g.C[traffic.CPartsMissing]
			requests += g.C[traffic.CRequests]
		}
		if err != nil || missing != 1 || requests != 44 {
			t.Errorf("hourly %v: %v missing %d requests %d", hourly, err, missing, requests)
		}
	}
	pres, err := rd.TrafficPresence(ctx, []string{"infra.edge"}, false, minute, minute.Add(time.Minute))
	if err != nil || !traffic.FoldedIn(pres, minute, minute.Add(time.Minute)) {
		t.Errorf("folded minute not marked: %v %+v", err, pres)
	}
}

// The events' retention the traffic API bounds queries by follows a changed
// setting at the next round, and stays when the setting cannot be read.
func TestTrafficEventRetentionFollows(t *testing.T) {
	s, rd, _ := trafficStores(t)
	ctx := context.Background()
	read := func() time.Duration {
		t.Helper()
		st, err := rd.TrafficState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.EventRetention
	}
	if got := read(); got != 7*24*time.Hour {
		t.Fatalf("at the start: %v", got)
	}
	s.opts.RetentionNow = func() (time.Duration, bool) { return 720 * time.Hour, true }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != 720*time.Hour {
		t.Errorf("after the setting changed: %v", got)
	}
	s.opts.RetentionNow = func() (time.Duration, bool) { return -1, false }
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != 720*time.Hour {
		t.Errorf("an unreadable setting changed it: %v", got)
	}
}
