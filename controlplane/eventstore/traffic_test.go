package eventstore

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/time/rate"

	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

const zeroGroup = `{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0,"none":0}`

// summaryLine is a summary of t0's minute.
func summaryLine(instance, ns, route string, requests int) string {
	return fmt.Sprintf(`{"version":1,"type":"summary","time":%q,"instance":%q,"namespace":%q,"route":%q,"part":1,"parts":1,`+
		`"counts":{"requests":%d,"waf":%s,"upstream":%s},"latency":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],`+
		`"top":{"user_agent":[["Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",%d]]},"networks":{"all":[["203.0.113.0/24",%d]],"all_other":0}}`,
		t0.Truncate(time.Minute).Format(time.RFC3339), instance, ns, route, requests, zeroGroup, zeroGroup, requests, requests)
}

func rateLine(instance string, requests int) string {
	return fmt.Sprintf(`{"version":1,"type":"rate","time":%q,"instance":%q,"step":5,"routes":[["shop","web",%d,0]],"other":[0,0]}`,
		t0.Truncate(5*time.Second).Format(time.RFC3339), instance, requests)
}

func trafficIngest(opts TrafficOptions) (*Ingest, *Store) {
	in, s := ingest(1000, 100)
	if opts.PendingBytes == 0 {
		opts.PendingBytes = 1 << 20
	}
	if opts.MaxInstances == 0 {
		opts.MaxInstances, opts.MaxRoutes, opts.MaxSeries = 4, 4, 16
	}
	s.traffic = newTrafficState(opts, in.Metrics.Traffic)
	in.SummaryPerGateway = 1 << 20
	in.SummaryTotal = NewBudget(1<<20, 0)
	return in, s
}

// Summaries and rates travel with the events, and neither takes the
// other's place: the events are queued as before.
func TestIngestTakesSummariesWithEvents(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{})
	body := decision + "\n" + summaryLine("0123456789abcdef", "shop", "web", 10) + "\n" + rateLine("0123456789abcdef", 5) + "\n"
	if w := post(in, "infra.edge", body); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() != 1 || len(s.traffic.pending) != 1 {
		t.Fatalf("events %d, summaries %d", s.Queued(), len(s.traffic.pending))
	}
	p := s.traffic.pending[0]
	// The gateway is the certificate's; the UA and the network went no
	// further than the hour row's tables.
	if p.gateway != "infra.edge" || p.counters[traffic.CRequests] != 10 || p.hour.Tops.Browser["Firefox"].Count != 10 || p.hour.Regions.All.Unknown != 10 {
		t.Errorf("%+v", p)
	}
	m := in.Metrics.Traffic
	if testutil.ToFloat64(m.Received) != 1 || testutil.ToFloat64(m.RateReceived) != 1 || testutil.ToFloat64(m.RegionLookups.WithLabelValues("no-mmdb")) != 1 {
		t.Error("counted")
	}
	rows := s.traffic.takeRates(t0.Add(time.Minute))
	if len(rows) != 2 {
		t.Errorf("%+v", rows)
	}
}

func TestIngestCountsSummariesItCannotUse(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{})
	old := strings.Replace(summaryLine("0123456789abcdef", "shop", "web", 1), t0.Truncate(time.Minute).Format(time.RFC3339), t0.Add(-time.Hour).Truncate(time.Minute).Format(time.RFC3339), 1)
	forged := strings.Replace(summaryLine("0123456789abcdef", "shop", "web", 1), `"part":1`, `"gateway":"other","part":1`, 1)
	if w := post(in, "infra.g", old+"\n"+forged+"\n"+`{"type":"summary"}`+"\n"); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	m := in.Metrics.Traffic
	if len(s.traffic.pending) != 0 || testutil.ToFloat64(m.Dropped.WithLabelValues("time")) != 1 || testutil.ToFloat64(m.Dropped.WithLabelValues("invalid")) != 2 {
		t.Error("counted")
	}
	s.traffic.full.Store(true)
	post(in, "infra.g", summaryLine("0123456789abcdef", "shop", "web", 1))
	if testutil.ToFloat64(m.Dropped.WithLabelValues("capacity")) != 1 {
		t.Error("capacity")
	}
	// No traffic state: a store with statistics off drops them as off.
	in2, _ := ingest(1000, 100)
	post(in2, "infra.g", summaryLine("0123456789abcdef", "shop", "web", 1)+"\n"+rateLine("0123456789abcdef", 1))
	if testutil.ToFloat64(in2.Metrics.Traffic.Dropped.WithLabelValues("off")) != 1 || testutil.ToFloat64(in2.Metrics.Traffic.RateDropped.WithLabelValues("off")) != 1 {
		t.Error("without traffic")
	}
}

// One gateway's minute is bounded: instances past the bound are dropped,
// routes folded into its other routes.
func TestIngestBoundsAGatewaysMinute(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{MaxInstances: 2, MaxRoutes: 2, MaxSeries: 16})
	var lines []string
	for i := range 3 {
		lines = append(lines, summaryLine(fmt.Sprintf("%016x", i), "", "", 0))
	}
	for i := range 3 {
		lines = append(lines, summaryLine(fmt.Sprintf("%016x", 0), "shop", fmt.Sprintf("r%d", i), 1))
	}
	post(in, "infra.g", strings.Join(lines, "\n"))
	m := in.Metrics.Traffic
	if testutil.ToFloat64(m.Dropped.WithLabelValues("instances")) != 1 || testutil.ToFloat64(m.Folded) != 1 {
		t.Errorf("instances %v folded %v", testutil.ToFloat64(m.Dropped.WithLabelValues("instances")), testutil.ToFloat64(m.Folded))
	}
	var other int
	for _, p := range s.traffic.pending {
		if p.rte == OtherRoutes && p.ns == "" {
			other++
		}
	}
	if len(s.traffic.pending) != 5 || other != 1 {
		t.Errorf("%d pending, %d folded", len(s.traffic.pending), other)
	}
	// Another gateway has bounds of its own.
	post(in, "infra.h", summaryLine("00000000000000ff", "", "", 0))
	if len(s.traffic.pending) != 6 {
		t.Error("another gateway")
	}
}

// A summary folded into the other routes counts once, however many parts
// it comes in and however often it is sent: that row cannot tell them apart.
func TestIngestFoldedPartsCountOnce(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{MaxInstances: 2, MaxRoutes: 1, MaxSeries: 16})
	kept := summaryLine("0000000000000001", "shop", "kept", 1)
	one := strings.Replace(summaryLine("0000000000000001", "shop", "folded", 7), `"part":1,"parts":1`, `"part":1,"parts":2`, 1)
	two := strings.Replace(one, `"part":1,"parts":2`, `"part":2,"parts":2`, 1)
	post(in, "infra.g", kept+"\n"+one+"\n"+two+"\n"+one+"\n"+two)
	var other []*pendingSummary
	for _, p := range s.traffic.pending {
		if p.rte == OtherRoutes {
			other = append(other, p)
		}
	}
	if len(other) != 2 || other[0].counters[traffic.CRequests] != 7 || other[1].counters[traffic.CRequests] != 0 ||
		other[1].counters[traffic.CSummaries] != 0 || len(other[1].hour.Extras.Codes) != 0 {
		t.Fatalf("%d folded parts pending: %+v", len(other), other)
	}
	if n := testutil.ToFloat64(in.Metrics.Traffic.Dropped.WithLabelValues("duplicate")); n != 2 {
		t.Errorf("duplicates %v", n)
	}
}

func TestIngestSummaryBudgets(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{})
	line := summaryLine("0123456789abcdef", "shop", "web", 1)
	// minBurst is a MiB: past a MiB at once, one gateway is over its share.
	// Charged as it is held in memory, not only its length.
	in.summaries = map[string]*Budget{"infra.g": {any: newTestLimiter(len(line) + 2*traffic.HLLRegisters + 1024 + 10)}}
	post(in, "infra.g", line+"\n"+strings.Replace(line, "0123456789abcdef", "0123456789abcdee", 1))
	if len(s.traffic.pending) != 1 || testutil.ToFloat64(in.Metrics.Traffic.Dropped.WithLabelValues("gateway-rate")) != 1 {
		t.Errorf("%d", len(s.traffic.pending))
	}
	// A full buffer drops the summaries only, counted; the events beside
	// them are taken.
	in2, s2 := trafficIngest(TrafficOptions{PendingBytes: 1})
	if w := post(in2, "infra.g", decision+"\n"+line); w.Code != http.StatusNoContent || s2.Queued() != 1 || len(s2.traffic.pending) != 0 ||
		testutil.ToFloat64(in2.Metrics.Traffic.Dropped.WithLabelValues("pending-full")) != 1 {
		t.Errorf("%d queued %d", w.Code, s2.Queued())
	}
}

// One gateway cannot take the memory summaries wait in from another.
func TestIngestPendingPerGateway(t *testing.T) {
	line := summaryLine("0123456789abcdef", "shop", "web", 1)
	one := int64(len(line)) + 2*traffic.HLLRegisters + 1024
	in, s := trafficIngest(TrafficOptions{PendingBytes: 4 * one, PendingPerGateway: 2 * one})
	var lines []string
	for i := range 5 {
		lines = append(lines, summaryLine(fmt.Sprintf("%016x", i), "shop", "web", 1))
	}
	post(in, "infra.greedy", strings.Join(lines, "\n"))
	m := in.Metrics.Traffic
	if len(s.traffic.pending) != 2 || testutil.ToFloat64(m.Dropped.WithLabelValues("pending-gateway")) != 3 {
		t.Fatalf("%d pending, %v", len(s.traffic.pending), testutil.ToFloat64(m.Dropped.WithLabelValues("pending-gateway")))
	}
	post(in, "infra.other", line+"\n"+strings.Replace(line, "0123456789abcdef", "0123456789abcdee", 1))
	if len(s.traffic.pending) != 4 {
		t.Errorf("the other gateway: %d pending", len(s.traffic.pending))
	}
	// Taken for writing, the room is free again, for each gateway.
	s.traffic.take()
	post(in, "infra.greedy", summaryLine("00000000000000aa", "shop", "web", 1))
	if len(s.traffic.pending) != 1 {
		t.Errorf("after a flush: %d", len(s.traffic.pending))
	}
}

func TestTrafficPartitions(t *testing.T) {
	at := time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC)
	for _, parent := range []string{"traffic_minute", "traffic_hour", "traffic_presence"} {
		name := trafficPartitionName(parent, at)
		got, ok := trafficPartitionTime(parent, name)
		want := at
		if parent != "traffic_minute" {
			want = at.Truncate(24 * time.Hour)
		}
		if !ok || !got.Equal(want) {
			t.Errorf("%s: %s %v", parent, name, got)
		}
	}
	if _, ok := trafficPartitionTime("traffic_hour", "traffic_hour_h2026110308"); ok {
		t.Error("wrong kind")
	}
	total, days := sumParts([]trafficPart{{"traffic_minute", at, 10}, {"traffic_hour", at, 20}, {"traffic_presence", at, 5}}, 1)
	if total != 36 || len(days) != 1 || days[0].Bytes != 25 {
		t.Errorf("%d %+v", total, days)
	}
}

func newTestLimiter(burst int) *rate.Limiter { return rate.NewLimiter(rate.Limit(1), burst) }

// A flush cut short gives its summaries back, to be written by the next.
func TestTrafficFlushWithoutDatabaseCountsTheLoss(t *testing.T) {
	in, s := trafficIngest(TrafficOptions{})
	s.now = func() time.Time { return t0 }
	post(in, "infra.g", summaryLine("0123456789abcdef", "shop", "web", 1))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.flushTraffic(ctx, false); err == nil || len(s.traffic.pending) != 1 {
		t.Errorf("a cancelled flush gives back: %v %d", err, len(s.traffic.pending))
	}
}
