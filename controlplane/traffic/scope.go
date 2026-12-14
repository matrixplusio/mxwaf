package traffic

import (
	"cmp"
	"slices"
	"time"
)

// Pair is one namespace of a namespaces view, as served by one gateway, and
// the earliest time its rows are the namespace's: a namespace's name can
// come back with another owner.
type Pair struct {
	Gateway, Namespace string
	Since              time.Time
}

// Scope is the rows a caller may see (docs/design/traffic-stats.md, section
// 10): every gateway's (All), one gateway's (Gateways), or some namespaces'
// as the gateways serving them now (Pairs); Routes, when set, narrows
// further. A zero Scope sees nothing: no gateway must never read as every
// gateway.
type Scope struct {
	All      bool
	Gateways []string
	// GatewaySince bounds Gateways: rows before it are a predecessor's of
	// the same names.
	GatewaySince time.Time
	Pairs        []Pair
	Routes       [][2]string
}

// Empty says the scope can see no row.
func (s Scope) Empty() bool { return !s.All && len(s.Gateways) == 0 && len(s.Pairs) == 0 }

// GatewaySet is the gateways the scope reads from, for coverage; nil with
// All, meaning every one.
func (s Scope) GatewaySet() []string {
	if s.All {
		return nil
	}
	set := slices.Clone(s.Gateways)
	for _, p := range s.Pairs {
		set = append(set, p.Gateway)
	}
	slices.Sort(set)
	return slices.Compact(set)
}

// Matches says whether a row of gateway, namespace and route at t is in the
// scope. The SQL filters say the same; this is for rows read whole.
func (s Scope) Matches(gw, ns, route string, t time.Time) bool {
	if len(s.Routes) > 0 && !slices.Contains(s.Routes, [2]string{ns, route}) {
		return false
	}
	switch {
	case s.All:
		return true
	case len(s.Gateways) > 0:
		return slices.Contains(s.Gateways, gw) && !t.Before(s.GatewaySince)
	}
	for _, p := range s.Pairs {
		if p.Gateway == gw && p.Namespace == ns && !t.Before(p.Since) {
			return true
		}
	}
	return false
}

// RateRow is one series' 5-second slot: a route of a gateway, or the
// gateway's own row (namespace and route empty), which also counts the
// instances that reported in the slot.
type RateRow struct {
	Slot              time.Time
	Gateway           string
	Namespace, Route  string
	Requests, Blocked int64
	Instances         int64
}

// RateAnswer is the /traffic/rate answer before its times are written.
type RateAnswer struct {
	Times             []time.Time
	Requests, Blocked []int64
	Instances         []int64
	ExpectedInstances int64
}

// BuildRate lays rows out over the n slots ending before end: requests and
// blocks of the series the scope sees, and instances of the gateways it
// reads from (each gateway's own row says how many reported).
func BuildRate(rows []RateRow, s Scope, end time.Time, n int) RateAnswer {
	end = end.Truncate(RateStep)
	start := end.Add(-time.Duration(n) * RateStep)
	a := RateAnswer{Times: make([]time.Time, n), Requests: make([]int64, n), Blocked: make([]int64, n), Instances: make([]int64, n)}
	for i := range n {
		a.Times[i] = start.Add(time.Duration(i) * RateStep)
	}
	gateways := s.GatewaySet()
	for _, r := range rows {
		if r.Slot.Before(start) || !r.Slot.Before(end) {
			continue
		}
		i := int(r.Slot.Sub(start) / RateStep)
		if r.Namespace == "" && r.Route == "" && (s.All || slices.Contains(gateways, r.Gateway)) {
			a.Instances[i] += r.Instances
		}
		if s.Matches(r.Gateway, r.Namespace, r.Route, r.Slot) {
			a.Requests[i] = satAdd(a.Requests[i], r.Requests)
			a.Blocked[i] = satAdd(a.Blocked[i], r.Blocked)
		}
	}
	// The last minute's most: a slot still arriving would read as fewer.
	for i := max(0, n-12); i < n; i++ {
		a.ExpectedInstances = max(a.ExpectedInstances, a.Instances[i])
	}
	return a
}

// RateBuffer gathers rate messages for the few slots still arriving, adding
// a slot's instances together, before they are written.
type RateBuffer struct {
	slots map[time.Time]*rateSlot
}

type seriesKey struct{ gw, ns, route string }

type rateSlot struct {
	series    map[seriesKey]*[2]int64
	instances map[string]map[string]bool
	seen      map[[4]string]bool
	reported  map[seriesKey]int64
}

// Rate drop reasons.
const (
	RateDuplicate = "duplicate"
	RateInstances = "instances"
)

// Add takes one message of gateway; at most maxInstances instances of a
// gateway a slot, and at most maxSeries series a slot, the rest folded into
// the gateway's own row. It returns the routes folded, and a reason when the
// message was dropped.
func (b *RateBuffer) Add(gateway string, r *Rate, maxInstances, maxSeries int) (folded int, dropped string) {
	if b.slots == nil {
		b.slots = map[time.Time]*rateSlot{}
	}
	sl := b.slots[r.Time]
	if sl == nil {
		sl = &rateSlot{series: map[seriesKey]*[2]int64{}, instances: map[string]map[string]bool{}, seen: map[[4]string]bool{}, reported: map[seriesKey]int64{}}
		b.slots[r.Time] = sl
	}
	inst := sl.instances[gateway]
	if inst == nil {
		inst = map[string]bool{}
		sl.instances[gateway] = inst
	}
	if !inst[r.Instance] && len(inst) >= maxInstances {
		return 0, RateInstances
	}
	// A message may come in parts, each standing alone; a route repeated by
	// one instance in one slot is the same count again.
	for _, rt := range r.Routes {
		if sl.seen[[4]string{gateway, r.Instance, rt.Namespace, rt.Route}] {
			return 0, RateDuplicate
		}
	}
	inst[r.Instance] = true
	own := seriesKey{gateway, "", ""}
	add := func(k seriesKey, req, blocked int64) {
		v := sl.series[k]
		if v == nil {
			v = &[2]int64{}
			sl.series[k] = v
		}
		v[0], v[1] = satAdd(v[0], req), satAdd(v[1], blocked)
	}
	add(own, r.Other[0], r.Other[1])
	for _, rt := range r.Routes {
		sl.seen[[4]string{gateway, r.Instance, rt.Namespace, rt.Route}] = true
		k := seriesKey{gateway, rt.Namespace, rt.Route}
		if _, ok := sl.series[k]; !ok && len(sl.series) >= maxSeries {
			folded++
			k = own
		}
		add(k, rt.Requests, rt.Blocked)
		if k != own {
			sl.reported[k]++
		}
	}
	return folded, ""
}

// Drain takes the slots before t, as rows.
func (b *RateBuffer) Drain(t time.Time) []RateRow {
	var out []RateRow
	for at, sl := range b.slots {
		if !at.Before(t) {
			continue
		}
		for k, v := range sl.series {
			row := RateRow{Slot: at, Gateway: k.gw, Namespace: k.ns, Route: k.route, Requests: v[0], Blocked: v[1], Instances: sl.reported[k]}
			if k.ns == "" && k.route == "" {
				row.Instances = int64(len(sl.instances[k.gw]))
			}
			out = append(out, row)
		}
		delete(b.slots, at)
	}
	slices.SortFunc(out, func(a, b RateRow) int {
		if c := a.Slot.Compare(b.Slot); c != 0 {
			return c
		}
		if a.Gateway != b.Gateway {
			return cmp.Compare(a.Gateway, b.Gateway)
		}
		if a.Namespace != b.Namespace {
			return cmp.Compare(a.Namespace, b.Namespace)
		}
		return cmp.Compare(a.Route, b.Route)
	})
	return out
}
