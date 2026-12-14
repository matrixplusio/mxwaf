package eventstore

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The sidecars' reports through the real table: written, bounded per
// gateway and in all, read back by the read-only role each gateway's newest
// first, and two replicas flushing the same rows at once neither fail nor
// lose a row to a deadlock (review 2, L-3).
func TestPGShipStatus(t *testing.T) {
	s, r, _ := testStores(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, "DELETE FROM ship_status"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	ships := NewShips(prometheus.NewRegistry())
	s.opts.Ships = ships
	// The run starts before its first report: a report from before its
	// start is refused (shipcounts.Parse).
	started := now.Add(-1000 * time.Minute).Unix()
	for i := range maxShipPerGateway + 8 {
		ships.Observe("shop.edge", []string{fmt.Sprintf("v=1;instance=p%02d;started=%d;received=%d", i, started, i)}, now.Add(-time.Duration(maxShipPerGateway+8-i)*ShipStale))
	}
	if n := testutil.ToFloat64(ships.results.WithLabelValues("taken")); n != maxShipPerGateway+8 {
		t.Fatalf("%v reports taken", n)
	}
	ships.Observe("blog.edge", nil, now)
	if err := s.flushShips(ctx); err != nil {
		t.Fatal(err)
	}
	// Rows of another replica past the gateway's bound are trimmed too.
	for i := range 10 {
		if _, err := s.pool.Exec(ctx, `INSERT INTO ship_status (gateway, instance, updated, total) VALUES ('shop.edge', $1, $2, 0)`, fmt.Sprintf("old%d", i), now.Add(-time.Hour*20)); err != nil {
			t.Fatal(err)
		}
	}
	ships.Observe("shop.edge", []string{fmt.Sprintf("v=1;instance=late;started=%d", started)}, now)
	if err := s.flushShips(ctx); err != nil {
		t.Fatal(err)
	}
	// The newest 32 whichever replica wrote them: late and p09 to p39; not
	// p08, which memory let go, nor the rows from twenty hours ago.
	rowsOf := func() []string {
		t.Helper()
		rows, err := s.pool.Query(ctx, `SELECT instance FROM ship_status WHERE gateway = 'shop.edge' ORDER BY instance`)
		if err != nil {
			t.Fatal(err)
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	got := rowsOf()
	if len(got) != maxShipPerGateway || slices.Contains(got, "p08") || !slices.Contains(got, "late") || slices.Contains(got, "old0") {
		t.Fatalf("%d rows of the gateway: %v", len(got), got)
	}
	gws, truncated, err := r.ShipStatus(ctx)
	if err != nil || truncated || len(gws) != 2 || gws[0].Gateway != "blog.edge" || gws[0].UnreportedSeen == nil || len(gws[1].Instances) != maxShipPerGateway {
		t.Fatalf("%v %v %+v", err, truncated, gws)
	}
	// Two at once, over the same rows: both through.
	other := NewShips(prometheus.NewRegistry())
	for i := range maxShipPerGateway {
		k := fmt.Sprintf("v=1;instance=p%02d;started=%d;received=%d", i, started, 100+i)
		ships.Observe("shop.edge", []string{k}, now.Add(time.Second))
		other.Observe("shop.edge", []string{k}, now.Add(time.Second))
	}
	s2 := &Store{pool: s.pool, opts: Options{Ships: other}, now: s.now, log: s.log}
	errs := make(chan error, 2)
	go func() { errs <- s.flushShips(ctx) }()
	go func() { errs <- s2.flushShips(ctx) }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("concurrent flush: %v", err)
		}
	}
	if got := rowsOf(); len(got) != maxShipPerGateway {
		t.Errorf("after both: %d rows of the gateway", len(got))
	}
}
