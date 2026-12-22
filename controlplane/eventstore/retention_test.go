package eventstore

import (
	"testing"
	"time"
)

func TestRetentionNow(t *testing.T) {
	s := &Store{opts: Options{Retention: 168 * time.Hour}}
	if d, ok := s.retention(); !ok || d != 168*time.Hour {
		t.Errorf("flag: %v %v", d, ok)
	}
	for name, c := range map[string]struct {
		d    time.Duration
		set  bool
		want time.Duration
		ok   bool
	}{"set": {24 * time.Hour, true, 24 * time.Hour, true}, "unset": {0, false, 168 * time.Hour, true}, "unreadable": {-1, false, 168 * time.Hour, false}} {
		s.opts.RetentionNow = func() (time.Duration, bool) { return c.d, c.set }
		d, ok := s.retention()
		if d != c.want || ok != c.ok {
			t.Errorf("%s: %v %v", name, d, ok)
		}
		if l := s.limits(); l.RetentionSeconds != int64(c.want/time.Second) || l.RetentionUnreadable == c.ok {
			t.Errorf("%s: status %+v", name, l)
		}
	}
}

// A default rate follows the retention: changing it reaches the total and
// every gateway's budget, those already seen included.
func TestIngestSetRates(t *testing.T) {
	in := &Ingest{PerGateway: 100, BlockedShare: 0.25, Total: NewBudget(1000, 0.25)}
	seen := in.gateway("gw-a")
	in.SetRates(4000, 200)
	check := func(name string, b *Budget, want float64) {
		t.Helper()
		if got := float64(b.any.Limit()) + float64(b.blocked.Limit()); got != want {
			t.Errorf("%s: %v bytes per second, want %v", name, got, want)
		}
		if float64(b.blocked.Limit()) != want*0.25 {
			t.Errorf("%s: blocked share %v of %v", name, b.blocked.Limit(), want)
		}
		if b.any.Burst() < minBurst {
			t.Errorf("%s: burst %d below one row", name, b.any.Burst())
		}
	}
	check("total", in.Total, 4000)
	check("seen gateway", seen, 200)
	check("new gateway", in.gateway("gw-b"), 200)
}
