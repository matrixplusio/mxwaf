package eventstore

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestCountsOf(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	m.Received.Add(10)
	m.Written.WithLabelValues(kindBlocked).Add(3)
	m.Dropped.WithLabelValues("capacity", kindPassed).Add(4)
	m.Refused.WithLabelValues("queue-full").Inc()
	m.Full.Set(1)
	m.Connected.Set(1)
	c, err := countsOf(reg)
	if err != nil {
		t.Fatal(err)
	}
	if c.Received != 10 || c.Written[kindBlocked] != 3 || c.Dropped["capacity"][kindPassed] != 4 || c.RefusedBatches["queue-full"] != 1 ||
		!c.Full || !c.Connected || c.PassesStopped || c.SizeUnknown {
		t.Fatalf("%+v", c)
	}
	// The summaries' gauges, when statistics are on.
	tm := m.Traffic
	tm.Bytes.Set(2048)
	tm.Full.Set(1)
	m.Measured.Set(1700000000)
	if c, _ = countsOf(reg); c.SummaryBytes != 2048 || !c.SummaryFull || c.Measured != 1700000000 {
		t.Errorf("%+v", c)
	}
	s := &Store{opts: Options{Retention: 168 * time.Hour, MaxBytes: 1 << 30, PassesStopAt: 0.9, Traffic: &TrafficOptions{MinuteRetention: time.Hour, HourRetention: 48 * time.Hour, MaxBytes: 1 << 20}}}
	if l := s.limits(); l.RetentionSeconds != 168*3600 || l.MaxBytes != 1<<30 || l.HourRetentionSeconds != 48*3600 || l.SummaryMaxBytes != 1<<20 {
		t.Errorf("%+v", l)
	}
	// Every reason the store can drop for is there, at 0, before any drop.
	if _, ok := c.Dropped["database"][kindBlocked]; !ok {
		t.Errorf("%+v", c.Dropped)
	}
}

func TestReplicaName(t *testing.T) {
	if got := replicaName("pod-1\n\x00 x"); got != "pod-1x" {
		t.Errorf("%q", got)
	}
}
