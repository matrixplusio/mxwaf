package eventstore

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
)

// postCounts sends a batch as gateway's sidecar would, with these counts
// headers, under the certificate of cn.
func postCounts(in *Ingest, cn, claim, body string, counts ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/events", strings.NewReader(body))
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: cn}}}}}
	r.Header.Add(gatewayid.Header, claim)
	for _, c := range counts {
		r.Header.Add(shipcounts.Header, c)
	}
	w := httptest.NewRecorder()
	in.ServeHTTP(w, r)
	return w
}

func report(instance string, started time.Time, counts string) string {
	return fmt.Sprintf("v=1;instance=%s;started=%d%s", instance, started.Unix(), counts)
}

func shipIngest() (*Ingest, *Store, *Ships) {
	in, st := ingest(1<<30, 1<<20)
	ships := NewShips(prometheus.NewRegistry())
	in.Ships = ships
	return in, st, ships
}

func shipResult(s *Ships, r string) float64 { return testutil.ToFloat64(s.results.WithLabelValues(r)) }

func TestShipReportsAreTheProvenGateways(t *testing.T) {
	in, st, ships := shipIngest()
	started := t0.Add(-time.Hour)
	// A certificate of another gateway than the one claimed: nothing taken,
	// neither the events nor the report.
	if w := postCounts(in, cnOf("shop.edge"), "infra.edge", lines(1), report("p1", started, ";received=1")); w.Code != http.StatusForbidden {
		t.Fatalf("%d", w.Code)
	}
	if len(ships.rows) != 0 || st.Queued() != 0 {
		t.Fatalf("forged: %d rows, %d queued", len(ships.rows), st.Queued())
	}
	// Proven: filed under that gateway, whatever the instance says.
	if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), report("infra.edge", started, ";received=1")); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if _, ok := ships.rows[shipKey{"shop.edge", "infra.edge"}]; !ok || len(ships.rows) != 1 {
		t.Fatalf("%v", ships.rows)
	}
}

// A report that does not pass loses only itself.
func TestBadReportsKeepTheEvents(t *testing.T) {
	in, st, ships := shipIngest()
	started := t0.Add(-time.Hour)
	for i, bad := range [][]string{
		{report("p1", started, ";received=-1")},
		{report("p1", started, ";received=9007199254740993")},
		{report("p1", started, ";store_stolen=1")},
		{report("p1", t0.Add(time.Hour), "")},
		{report("p1", started, ""), report("p2", started, "")},
		{strings.Repeat("x", shipcounts.MaxBytes+1)},
	} {
		before := st.Queued()
		if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(2), bad...); w.Code != http.StatusNoContent || st.Queued() != before+2 {
			t.Errorf("%d: %d, queued %d", i, w.Code, st.Queued()-before)
		}
	}
	if len(ships.rows) != 0 || shipResult(ships, "invalid") != 6 {
		t.Errorf("%d rows, %v invalid", len(ships.rows), shipResult(ships, "invalid"))
	}
}

func TestShipCountsOnlyGrow(t *testing.T) {
	in, _, ships := shipIngest()
	started := t0.Add(-time.Hour)
	send := func(r string) {
		t.Helper()
		if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), r); w.Code != http.StatusNoContent {
			t.Fatalf("%d", w.Code)
		}
	}
	key := shipKey{"shop.edge", "p1"}
	send(report("p1", started, ";received=10;store_failed=2"))
	send(report("p1", started, ";received=9;store_failed=2"))
	send(report("p1", started, ";received=11"))
	if got := ships.rows[key].report.Counts; got["received"] != 10 || shipResult(ships, "regressed") != 2 {
		t.Fatalf("%v, %v regressed", got, shipResult(ships, "regressed"))
	}
	// A run before the one known is not believed; a later one starts again.
	send(report("p1", started.Add(-time.Minute), ";received=50"))
	send(report("p1", started.Add(time.Minute), ";received=1"))
	if got := ships.rows[key].report.Counts; got["received"] != 1 || shipResult(ships, "regressed") != 3 {
		t.Fatalf("%v", got)
	}
}

func TestShipRowsAreBounded(t *testing.T) {
	in, _, ships := shipIngest()
	started := t0.Add(-time.Hour)
	for i := range maxShipPerGateway + 5 {
		postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), report(fmt.Sprintf("p%d", i), started, ""))
	}
	if ships.perGateway["shop.edge"] != maxShipPerGateway || shipResult(ships, "full") != 5 {
		t.Fatalf("%d rows, %v full", ships.perGateway["shop.edge"], shipResult(ships, "full"))
	}
	// Another gateway still has its place.
	postCounts(in, cnOf("blog.edge"), "blog.edge", lines(1), report("p0", started, ""))
	if ships.perGateway["blog.edge"] != 1 {
		t.Fatal("one gateway took another's place")
	}
	// Live rows never give way; stale ones do.
	in.Now = func() time.Time { return t0.Add(ShipStale + time.Minute) }
	postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), report("late", started, ""))
	if _, ok := ships.rows[shipKey{"shop.edge", "late"}]; !ok || ships.perGateway["shop.edge"] != maxShipPerGateway {
		t.Fatalf("stale row did not give way: %d", ships.perGateway["shop.edge"])
	}
	// The total too.
	s := NewShips(prometheus.NewRegistry())
	for i := range maxShipRows + 3 {
		s.Observe(fmt.Sprintf("ns.gw%d", i), nil, t0)
	}
	if len(s.rows) != maxShipRows {
		t.Fatalf("%d rows", len(s.rows))
	}
	// Rows gone quiet are forgotten.
	if out := s.take(t0.Add(shipForget + time.Minute)); len(out) != 0 || len(s.rows) != 0 || len(s.perGateway) != 0 {
		t.Fatalf("%d written, %d kept", len(out), len(s.rows))
	}
}

// A sidecar from before reports: its events taken as ever, and the gateway
// marked as not reporting.
func TestSidecarWithoutReports(t *testing.T) {
	in, st, ships := shipIngest()
	if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(3)); w.Code != http.StatusNoContent || st.Queued() != 3 {
		t.Fatalf("%d %d", w.Code, st.Queued())
	}
	row, ok := ships.rows[shipKey{"shop.edge", unreported}]
	if !ok || !row.dirty || shipResult(ships, "unreported") != 1 {
		t.Fatalf("%v", ships.rows)
	}
	// What is handed over to be written: once, then not until it changes.
	if out := ships.take(t0); len(out) != 1 || out[0].key.instance != unreported {
		t.Fatalf("%+v", out)
	}
	if out := ships.take(t0); len(out) != 0 {
		t.Fatalf("written again: %+v", out)
	}
	// Without a store of reports (an older setup), nothing changes.
	in.Ships = nil
	if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), "v=1"); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
}

// simTable is ship_status as flushShips leaves it: an upsert keeps the later
// report, then each gateway written keeps its newest maxShipPerGateway rows
// by update time (ties by instance, the later name kept, as
// shipTrimGateways), then all of them the newest maxShipRows.
type simTable map[shipKey]time.Time

func (t simTable) flush(ws []shipWrite) {
	touched := map[string]bool{}
	for _, w := range ws {
		if cur, ok := t[w.key]; !ok || cur.Before(w.row.updated) {
			t[w.key] = w.row.updated
		}
		touched[w.key.gateway] = true
	}
	newestFirst := func(keys []shipKey) {
		sort.Slice(keys, func(i, j int) bool {
			a, b := t[keys[i]], t[keys[j]]
			if !a.Equal(b) {
				return a.After(b)
			}
			return keys[i].instance > keys[j].instance
		})
	}
	for g := range touched {
		var keys []shipKey
		for k := range t {
			if k.gateway == g {
				keys = append(keys, k)
			}
		}
		newestFirst(keys)
		for _, k := range keys[min(len(keys), maxShipPerGateway):] {
			delete(t, k)
		}
	}
	var all []shipKey
	for k := range t {
		all = append(all, k)
	}
	newestFirst(all)
	for _, k := range all[min(len(all), maxShipRows):] {
		delete(t, k)
	}
}

func (t simTable) of(gateway string) []string {
	var out []string
	for k := range t {
		if k.gateway == gateway {
			out = append(out, k.instance)
		}
	}
	sort.Strings(out)
	return out
}

// Review M-1: a gateway changing its 32 instance names every ten minutes for
// a day leaves 32 rows in the table, not 4608: the table keeps each
// gateway's newest.
func TestShipBoundHoldsInTheTable(t *testing.T) {
	s := NewShips(prometheus.NewRegistry())
	table := simTable{}
	at := t0
	for round := range 144 {
		for i := range maxShipPerGateway {
			s.Observe("shop.edge", []string{report(fmt.Sprintf("r%d-p%d", round, i), at.Add(-time.Minute), ";received=1")}, at)
		}
		table.flush(s.take(at))
		at = at.Add(ShipStale + time.Minute)
	}
	if got := table.of("shop.edge"); len(got) != maxShipPerGateway || got[0] != "r143-p0" {
		t.Fatalf("%d rows in the table: %v", len(got), got[:min(3, len(got))])
	}
}

// The sequence that kept 17 rows on a real table (02, round 2): forty
// reports ten minutes apart, rows another replica left twenty hours ago,
// then one more. The table keeps the newest 32 of the gateway whichever
// replica wrote them; what memory let go is never deleted ahead of rows
// older than it.
func TestShipTableKeepsTheNewestWhoeverWroteThem(t *testing.T) {
	now := t0
	started := now.Add(-1000 * time.Minute)
	s := NewShips(prometheus.NewRegistry())
	table := simTable{}
	for i := range maxShipPerGateway + 8 {
		at := now.Add(-time.Duration(maxShipPerGateway+8-i) * ShipStale)
		s.Observe("shop.edge", []string{report(fmt.Sprintf("p%02d", i), started, fmt.Sprintf(";received=%d", i))}, at)
	}
	if got := shipResult(s, "invalid"); got != 0 {
		t.Fatalf("%v reports refused: the fixture's start must come before its reports", got)
	}
	table.flush(s.take(now))
	if got := table.of("shop.edge"); len(got) != maxShipPerGateway || got[0] != "p08" {
		t.Fatalf("%v", got)
	}
	for i := range 10 {
		table[shipKey{"shop.edge", fmt.Sprintf("old%d", i)}] = now.Add(-20 * time.Hour)
	}
	s.Observe("shop.edge", []string{report("late", started, "")}, now)
	table.flush(s.take(now))
	got := table.of("shop.edge")
	if len(got) != maxShipPerGateway || slices.Contains(got, "p08") || !slices.Contains(got, "late") || slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "old") }) {
		t.Fatalf("%v", got)
	}
	// Rows another replica left that are newer than what this one let go
	// stay: memory decides nothing in the table.
	table[shipKey{"shop.edge", "other"}] = now.Add(-15 * time.Minute)
	s.Observe("shop.edge", []string{report("later", started, "")}, now.Add(time.Second))
	table.flush(s.take(now.Add(time.Second)))
	if got := table.of("shop.edge"); !slices.Contains(got, "other") || len(got) != maxShipPerGateway {
		t.Fatalf("%v", got)
	}
}

// Review L-5: with every row taken, a new gateway takes the place of the
// stalest row of any gateway; live rows never give way.
func TestShipTotalMakesRoomFromAnyGateway(t *testing.T) {
	s := NewShips(prometheus.NewRegistry())
	for i := range maxShipRows {
		s.Observe(fmt.Sprintf("ns.gw%d", i), nil, t0)
	}
	s.Observe("ns.new", nil, t0.Add(time.Minute))
	if _, ok := s.rows[shipKey{"ns.new", unreported}]; ok {
		t.Fatal("a live row gave way")
	}
	s.Observe("ns.new", nil, t0.Add(ShipStale+time.Minute))
	if _, ok := s.rows[shipKey{"ns.new", unreported}]; !ok || len(s.rows) != maxShipRows {
		t.Fatalf("no room made: %d rows", len(s.rows))
	}
}

// Review L-1: a batch sent back as busy takes no report: the reports are
// read within the batches' bound on concurrency.
func TestShipReportsWithinTheBatchBound(t *testing.T) {
	in, _, ships := shipIngest()
	for range MaxBatchesPerGateway {
		if !in.startReading(cnOf("shop.edge")) {
			t.Fatal("bound")
		}
	}
	if w := postCounts(in, cnOf("shop.edge"), "shop.edge", lines(1), report("p1", t0.Add(-time.Hour), "")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("%d", w.Code)
	}
	if len(ships.rows) != 0 {
		t.Fatal("a report taken past the bound")
	}
}
