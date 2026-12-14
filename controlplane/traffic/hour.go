package traffic

import (
	"math/bits"
	"slices"
	"time"
)

// FromSummary is what one summary adds to its hour row: its sketches, its
// UA top turned into systems and browsers, its networks placed in regions
// and dropped, and its tables. The raw UA strings and the networks go no
// further than this. found and notFound count the networks looked up.
func FromSummary(s *Summary, r Resolver) (h Hour, found, notFound int) {
	h.Addresses.Merge(s.Addresses)
	h.Visitors.Merge(s.Visitors)
	h.Extras.Add(&s.Extras)
	last := s.Time.Unix()
	stamp := func(t Top) Top {
		if t == nil {
			return nil
		}
		out := make(Top, len(t))
		for k, e := range t {
			e.Last = last
			out[k] = e
		}
		return out
	}
	h.Tops.ReferrerHost = stamp(s.ReferrerHost)
	h.Tops.ReferrerPage = stamp(s.ReferrerPage)
	h.Tops.Host = stamp(s.Host)
	h.Tops.Page = stamp(s.Page)
	if len(s.UA) > 0 {
		h.Tops.OS, h.Tops.Browser = Top{}, Top{}
		for ua, e := range s.UA {
			os, browser := ParseUA(ua)
			h.Tops.OS.AddOne(os, TopEntry{Count: e.Count, Last: last})
			h.Tops.Browser.AddOne(browser, TopEntry{Count: e.Count, Last: last})
		}
	}
	f1, n1 := placeNetworks(r, s.Networks, s.NetworksOther, &h.Regions.All)
	f2, n2 := placeNetworks(r, s.BlockedNetworks, s.BlockedNetworksOther, &h.Regions.Blocked)
	return h, f1 + f2, n1 + n2
}

// Presence is one instance's minutes of one hour: bit i set when a summary
// for minute i arrived.
type Presence struct {
	Hour     time.Time
	Gateway  string
	Instance string
	Bits     uint64
	// Folded are the minutes with routes folded into the gateway's other
	// routes, here or in the module.
	Folded uint64
}

// FoldedIn says whether any row has routes folded in [from, to).
func FoldedIn(rows []Presence, from, to time.Time) bool {
	for _, r := range rows {
		for m := range 60 {
			at := r.Hour.Add(time.Duration(m) * time.Minute)
			if r.Folded&(1<<m) != 0 && !at.Before(from) && at.Before(to) {
				return true
			}
		}
	}
	return false
}

// MinuteBit is the bit a minute sets in its hour's map.
func MinuteBit(t time.Time) uint64 { return 1 << uint(t.UTC().Minute()) }

// Coverage is how much arrived of what was expected, in instance-minutes,
// per bucket and in all.
type Coverage struct {
	Expected, Received []int64
	TotalExpected      int64
	TotalReceived      int64
}

// Buckets splits [starts[0], end) at the starts given, in order.
type Buckets struct {
	Starts []time.Time
	End    time.Time
}

// Index is the bucket t falls in, or -1 outside them all.
func (b Buckets) Index(t time.Time) int {
	if len(b.Starts) == 0 || t.Before(b.Starts[0]) || !t.Before(b.End) {
		return -1
	}
	i, found := slices.BinarySearchFunc(b.Starts, t, func(s, x time.Time) int { return s.Compare(x) })
	if found {
		return i
	}
	return i - 1
}

func (b Buckets) end(i int) time.Time {
	if i+1 < len(b.Starts) {
		return b.Starts[i+1]
	}
	return b.End
}

// ComputeCoverage counts, for every instance of every gateway in rows, each
// minute from its first summary in the range to its last as expected and
// those with one as received. Minutes after settled are not expected yet.
// An instance that stopped before the range or began after it cannot be
// told apart from one that never ran: the method's limit, stated in the
// design.
func ComputeCoverage(rows []Presence, b Buckets, settled time.Time) Coverage {
	cov := Coverage{Expected: make([]int64, len(b.Starts)), Received: make([]int64, len(b.Starts))}
	if len(b.Starts) == 0 {
		return cov
	}
	from, to := b.Starts[0], b.End
	if limit := settled.Truncate(time.Minute).Add(time.Minute); limit.Before(to) {
		to = limit
	}
	type key struct{ gw, inst string }
	minutes := map[key][]time.Time{}
	for _, r := range rows {
		hour := r.Hour.UTC().Truncate(time.Hour)
		for v := r.Bits; v != 0; v &= v - 1 {
			m := hour.Add(time.Duration(bits.TrailingZeros64(v)) * time.Minute)
			if m.Before(from) || !m.Before(to) {
				continue
			}
			k := key{r.Gateway, r.Instance}
			minutes[k] = append(minutes[k], m)
		}
	}
	for _, ms := range minutes {
		slices.SortFunc(ms, func(a, b time.Time) int { return a.Compare(b) })
		ms = slices.CompactFunc(ms, func(a, b time.Time) bool { return a.Equal(b) })
		first, last := ms[0], ms[len(ms)-1].Add(time.Minute)
		for i := range b.Starts {
			lo, hi := maxTime(first, b.Starts[i]), minTime(last, b.end(i))
			if hi.After(lo) {
				cov.Expected[i] += int64(hi.Sub(lo) / time.Minute)
			}
		}
		for _, m := range ms {
			if i := b.Index(m); i >= 0 {
				cov.Received[i]++
			}
		}
	}
	for i := range b.Starts {
		cov.TotalExpected += cov.Expected[i]
		cov.TotalReceived += cov.Received[i]
	}
	return cov
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// DayPartition is one day of the hour rows and its size.
type DayPartition struct {
	Day   time.Time
	Bytes int64
}

// PlanEviction says which days of hour rows to delete when the summaries
// reach max bytes: oldest first, until under 90%, never the current day,
// which is being written. full says that even so they stay at or over max:
// the minute rows alone fill it, and new summaries stop.
func PlanEviction(total, limit int64, days []DayPartition, today time.Time) (drop []time.Time, full bool) {
	if limit <= 0 || total < limit {
		return nil, false
	}
	target := limit / 10 * 9
	sorted := slices.Clone(days)
	slices.SortFunc(sorted, func(a, b DayPartition) int { return a.Day.Compare(b.Day) })
	for _, d := range sorted {
		if total < target {
			break
		}
		if !d.Day.Before(today) {
			continue
		}
		drop = append(drop, d.Day)
		total -= d.Bytes
	}
	return drop, total >= limit
}
