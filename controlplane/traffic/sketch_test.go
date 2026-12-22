package traffic

import (
	"math"
	"math/bits"
	"net/netip"
	"testing"
	"time"
)

// splitmix64 stands in for the module's keyed hash: fixed, so that the
// test gives the same answer every run.
func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// sketchOf builds a sketch as the module would, from 64-bit hashes of n
// distinct values starting at first.
func sketchOf(first, n int) HLL {
	h := make(HLL, HLLRegisters)
	for i := first; i < first+n; i++ {
		x := splitmix64(uint64(i))
		idx := x >> (64 - HLLPrecision)
		rank := byte(bits.LeadingZeros64(x<<HLLPrecision|1<<(HLLPrecision-1)) + 1)
		if rank > h[idx] {
			h[idx] = rank
		}
	}
	return h
}

func near(got, want int64, tolerance float64) bool {
	return math.Abs(float64(got-want)) <= tolerance*float64(want)
}

func TestHLLEstimateAndMerge(t *testing.T) {
	// Plain HyperLogLog, without HLL++'s bias tables: from about 2.5 to 5
	// times the registers (5,000 to 10,000) the raw estimate runs up to about
	// 10% high, which the API's "estimate" covers.
	for n, tolerance := range map[int]float64{100: 0.05, 3000: 0.05, 7000: 0.12, 50000: 0.05, 200000: 0.05} {
		if got := sketchOf(0, n).Estimate(); !near(got, int64(n), tolerance) {
			t.Errorf("%d: %d", n, got)
		}
	}
	// Two replicas seeing overlapping visitors: the merge is the union.
	a, b := sketchOf(0, 30000), sketchOf(20000, 30000)
	var m HLL
	m.Merge(a)
	m.Merge(b)
	if got := m.Estimate(); !near(got, 50000, 0.07) {
		t.Errorf("union %d", got)
	}
	// The same sketch twice changes nothing: merging is idempotent.
	m.Merge(a)
	if got := m.Estimate(); !near(got, 50000, 0.07) {
		t.Errorf("again %d", got)
	}
	if (HLL(nil)).Estimate() != 0 || !ValidHLL(a) || ValidHLL(a[:10]) {
		t.Error("empty or validity")
	}
}

func TestTopKeepsTheLargest(t *testing.T) {
	top := Top{}
	for i, k := range []string{"a", "b", "c", "d"} {
		top.AddOne(k, TopEntry{Count: int64(i + 1), Last: int64(i)})
	}
	top.AddOne("a", TopEntry{Count: 10, Last: 9})
	top.Keep(2)
	if len(top) != 2 || top["a"].Count != 11 || top["a"].Last != 9 || top["d"].Count != 4 {
		t.Errorf("%v", top)
	}
	s := Top{"x": {Count: 1}, "y": {Count: 1}}.Sorted()
	if s[0].Key != "x" {
		t.Error("ties are by key")
	}
}

func TestMergesAreBounded(t *testing.T) {
	var e Extras
	for i := range maxMergedKeys + 10 {
		e.Add(&Extras{Signals: Counts{string(rune('a'+i%26)) + string(rune(i)): 2}})
	}
	if len(e.Signals) != maxMergedKeys || e.Over != 20 {
		t.Errorf("%d %d", len(e.Signals), e.Over)
	}
	var r Region
	for i := range MaxRegionCodes + 3 {
		r.Add(&Region{Codes: Counts{string(rune(i)): 1}})
	}
	if len(r.Codes) != MaxRegionCodes || r.Unknown != 3 {
		t.Errorf("%d %d", len(r.Codes), r.Unknown)
	}
	var tops Tops
	page := Top{}
	for i := range 300 {
		page[string(rune(i+100))] = TopEntry{Count: int64(i)}
	}
	tops.Add(&Tops{Page: page}, 0)
	if len(tops.Page) != HourPageKeep {
		t.Errorf("pages %d", len(tops.Page))
	}
}

func TestPercentiles(t *testing.T) {
	var c Counters
	if v, o := Percentile(&c, 0.5); v != 0 || o {
		t.Error("empty")
	}
	c[CLatency+0] = 50 // ≤ 10 µs
	c[CLatency+3] = 45 // ≤ 100 µs
	c[CLatency+6] = 4  // ≤ 1000 µs
	c[CLatency+15] = 1 // beyond 500000 µs
	for share, want := range map[float64]int64{0.5: 10, 0.95: 100, 0.99: 1000} {
		if v, o := Percentile(&c, share); v != want || o {
			t.Errorf("p%v %d %v", share, v, o)
		}
	}
	if v, o := Percentile(&c, 1); v != 500000 || !o {
		t.Errorf("p100 %d %v", v, o)
	}
}

func TestCountersSaturate(t *testing.T) {
	a := Counters{CRequests: maxSum - 1}
	b := Counters{CRequests: 10}
	a.Add(&b)
	if a[CRequests] != maxSum {
		t.Error(a[CRequests])
	}
	if FromSlice([]int64{1, 2})[CPageViews] != 2 || FromSlice(make([]int64, NCounters+5))[0] != 0 {
		t.Error("slices")
	}
}

type fakeResolver map[string][2]string

func (fakeResolver) Available() bool { return true }

func (f fakeResolver) Lookup(p netip.Prefix) (string, string, bool) {
	v, ok := f[p.String()]
	return v[0], v[1], ok
}

func TestFromSummary(t *testing.T) {
	s, err := ParseSummary(summaryJSON(nil), now)
	if err != nil {
		t.Fatal(err)
	}
	h, found, notFound := FromSummary(s, NoResolver{})
	if h.Tops.OS["Windows"].Count != 900 || h.Tops.Browser["Chrome"].Count != 900 || h.Tops.Page["/products/{n}"].Last != s.Time.Unix() {
		t.Errorf("%+v", h.Tops)
	}
	if found != 0 || notFound != 3 || h.Regions.All.Unknown != 720 || h.Regions.All.Unresolved != 480 || h.Regions.Blocked.Unknown != 14 {
		t.Errorf("%+v", h.Regions)
	}
	r := fakeResolver{"203.0.113.0/24": {"CN", "CN-BJ"}, "2001:db8:1::/48": {"US", "FR-75"}, "198.51.100.0/24": {"zz", ""}}
	h, found, _ = FromSummary(s, r)
	if found != 2 || h.Regions.All.Codes["CN-BJ"] != 700 || h.Regions.All.Codes["US"] != 20 || h.Regions.Blocked.Unknown != 14 {
		t.Errorf("%d %+v", found, h.Regions)
	}
	items, unknown, unresolved, _ := ScopeRegions(&h.Regions.All, "")
	if len(items) != 2 || items[0] != (RegionItem{"CN", 700}) || unknown != 0 || unresolved != 480 {
		t.Errorf("%v %d %d", items, unknown, unresolved)
	}
	items, unknown, _, _ = ScopeRegions(&h.Regions.All, "US")
	if len(items) != 0 || unknown != 20 {
		t.Errorf("country level only: %v %d", items, unknown)
	}
	items, _, _, _ = ScopeRegions(&h.Regions.All, "CN")
	if len(items) != 1 || items[0].Code != "CN-BJ" {
		t.Errorf("%v", items)
	}
}

func TestRegionCode(t *testing.T) {
	for in, want := range map[[2]string]string{{"CN", "CN-BJ"}: "CN-BJ", {"CN", ""}: "CN", {"CN", "US-CA"}: "CN", {"cn", ""}: "", {"CN", "CN-<x>"}: "CN", {"", ""}: ""} {
		if got := RegionCode(in[0], in[1]); got != want {
			t.Errorf("%v: %q", in, got)
		}
	}
}

func TestParseUA(t *testing.T) {
	for ua, want := range map[string][2]string{
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605 Version/17.0 Mobile Safari/604.1": {"iOS", "Safari"},
		"Mozilla/5.0 (Windows NT 10.0; Win64) AppleWebKit/537 Chrome/120.0 Safari/537 Edg/120.0":                  {"Windows", "Edge"},
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537 Chrome/120 Mobile Safari/537 MicroMessenger/8.0":         {"Android", "WeChat"},
		"Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0":                                  {"Linux", "Firefox"},
		"Googlebot/2.1 (+http://www.google.com/bot.html)":                                                         {"Bot", "Bot"},
		"curl/8.4.0": {"Other", "curl"},
		"":           {"Other", "Other"},
	} {
		if os, b := ParseUA(ua); os != want[0] || b != want[1] {
			t.Errorf("%q: %s %s", ua, os, b)
		}
	}
}

func TestCoverage(t *testing.T) {
	h := time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC)
	bitsOf := func(minutes ...int) uint64 {
		var b uint64
		for _, m := range minutes {
			b |= 1 << m
		}
		return b
	}
	rows := []Presence{
		// One instance from minute 0 to 9, missing 4 and 5.
		{Hour: h, Gateway: "g", Instance: "a", Bits: bitsOf(0, 1, 2, 3, 6, 7, 8, 9)},
		// Another that came at minute 5 and is still there.
		{Hour: h, Gateway: "g", Instance: "b", Bits: bitsOf(5, 6, 7, 8, 9, 10, 11, 12)},
		// The same instance name in another gateway is another instance.
		{Hour: h, Gateway: "h", Instance: "a", Bits: bitsOf(0)},
	}
	b := Buckets{Starts: []time.Time{h, h.Add(5 * time.Minute)}, End: h.Add(15 * time.Minute)}
	// Settled to minute 10: 11 and 12 are not expected yet.
	c := ComputeCoverage(rows, b, h.Add(10*time.Minute+30*time.Second))
	// a: 0-9 expected 10, received 8; b: 5-10 expected 6, received 6; h/a: 1.
	if c.TotalExpected != 17 || c.TotalReceived != 15 {
		t.Errorf("%+v", c)
	}
	if c.Expected[0] != 6 || c.Received[0] != 5 || c.Expected[1] != 11 || c.Received[1] != 10 {
		t.Errorf("%+v", c)
	}
	if b.Index(h.Add(-time.Minute)) != -1 || b.Index(h.Add(15*time.Minute)) != -1 || b.Index(h.Add(5*time.Minute)) != 1 {
		t.Error("index")
	}
}

func TestPlanEviction(t *testing.T) {
	today := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return today.AddDate(0, 0, -n) }
	days := []DayPartition{{day(0), 100}, {day(1), 100}, {day(3), 100}, {day(2), 100}}
	if drop, full := PlanEviction(899, 1000, days, today); drop != nil || full {
		t.Errorf("under: %v %v", drop, full)
	}
	// At 1000 of 1000: oldest first until under 900.
	drop, full := PlanEviction(1000, 1000, days, today)
	if len(drop) != 2 || !drop[0].Equal(day(3)) || !drop[1].Equal(day(2)) || full {
		t.Errorf("%v %v", drop, full)
	}
	// Minute rows alone fill it: every past day goes and it is still full;
	// today's hour rows stay.
	drop, full = PlanEviction(5000, 1000, days, today)
	if len(drop) != 3 || !full {
		t.Errorf("%v %v", drop, full)
	}
	if drop, full := PlanEviction(5000, 0, days, today); drop != nil || full {
		t.Error("no limit")
	}
}

func TestScope(t *testing.T) {
	t0 := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	ns := Scope{Pairs: []Pair{{Gateway: "infra.edge", Namespace: "shop", Since: t0}}}
	if !ns.Matches("infra.edge", "shop", "web", t0) || ns.Matches("infra.edge", "shop", "web", t0.Add(-time.Second)) ||
		ns.Matches("team.gw", "shop", "web", t0) || ns.Matches("infra.edge", "other", "x", t0) || ns.Matches("infra.edge", "", "", t0) {
		t.Error("namespaces")
	}
	gw := Scope{Gateways: []string{"infra.edge"}, Routes: [][2]string{{"shop", "web"}}}
	if !gw.Matches("infra.edge", "shop", "web", t0) || gw.Matches("infra.edge", "shop", "api", t0) {
		t.Error("gateway routes")
	}
	if !(Scope{}).Empty() || (Scope{}).Matches("g", "", "", t0) || !(Scope{All: true}).Matches("any", "", "", t0) {
		t.Error("empty or all")
	}
}

func TestRateBuffer(t *testing.T) {
	slot := time.Date(2026, 11, 3, 8, 0, 5, 0, time.UTC)
	var b RateBuffer
	msg := func(inst string, routes ...RateRoute) *Rate {
		return &Rate{Time: slot, Instance: inst, Routes: routes, Other: [2]int64{1, 0}}
	}
	web := RateRoute{Namespace: "shop", Route: "web", Requests: 10, Blocked: 1}
	api := RateRoute{Namespace: "shop", Route: "api", Requests: 5}
	if _, d := b.Add("g", msg("a", web), 2, 3); d != "" {
		t.Fatal(d)
	}
	if _, d := b.Add("g", msg("a", web), 2, 3); d != RateDuplicate {
		t.Errorf("duplicate: %q", d)
	}
	if _, d := b.Add("g", msg("b", web), 2, 3); d != "" {
		t.Fatal(d)
	}
	if _, d := b.Add("g", msg("c", web), 2, 3); d != RateInstances {
		t.Errorf("instances: %q", d)
	}
	// Three series a slot: the gateway's own, web, and one more; api folds.
	if f, _ := b.Add("g", msg("b", api, RateRoute{Namespace: "x", Route: "y", Requests: 2}), 2, 3); f != 1 {
		t.Errorf("folded %d", f)
	}
	rows := b.Drain(slot.Add(time.Second))
	got := map[string]RateRow{}
	for _, r := range rows {
		got[r.Namespace+"/"+r.Route] = r
	}
	if got["shop/web"].Requests != 20 || got["/"].Instances != 2 || got["/"].Requests != 3+2 || got["shop/api"].Requests != 5 {
		t.Errorf("%+v", got)
	}
	if len(b.Drain(slot.Add(time.Hour))) != 0 {
		t.Error("not drained")
	}
	a := BuildRate(rows, Scope{Pairs: []Pair{{Gateway: "g", Namespace: "shop"}}}, slot.Add(5*time.Second), 3)
	if a.Requests[2] != 25 || a.Instances[2] != 2 || a.ExpectedInstances != 2 || a.Requests[0] != 0 {
		t.Errorf("%+v", a)
	}
}

func TestInternalNotUnknown(t *testing.T) {
	var r Region
	nets := []Network{
		{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Count: 300},
		{Prefix: netip.MustParsePrefix("192.168.1.0/24"), Count: 2},
		{Prefix: netip.MustParsePrefix("127.0.0.0/24"), Count: 24},
		{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 3}), 24), Count: 4}, // shared (RFC 6598)
		{Prefix: netip.MustParsePrefix("fd00:1:2::/48"), Count: 5},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Count: 7},
	}
	found, notFound := placeNetworks(NoResolver{}, nets, 9, &r)
	if found != 0 || notFound != 1 || r.Internal != 335 || r.Unknown != 7 || r.Unresolved != 9 {
		t.Fatalf("%d %d %+v", found, notFound, r)
	}
	var sum Region
	sum.Add(&r)
	sum.Add(&r)
	if sum.Internal != 670 {
		t.Errorf("Add: %+v", sum)
	}
	_, unknown, _, internal := ScopeRegions(&sum, "")
	if unknown != 14 || internal != 670 {
		t.Errorf("world: %d %d", unknown, internal)
	}
	if _, _, _, internal := ScopeRegions(&sum, "CN"); internal != 0 {
		t.Errorf("country: %d", internal)
	}
}
