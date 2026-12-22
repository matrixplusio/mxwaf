package traffic

import (
	"cmp"
	"math"
	"slices"
)

// HLL precision: 2^11 one-byte registers, as the module keeps them.
const (
	HLLPrecision = 11
	HLLRegisters = 1 << HLLPrecision
	// A register holds the position of the first set bit in the 53 bits
	// left of a 64-bit hash, so at most 54.
	maxRegister = 64 - HLLPrecision + 1
)

// HLL is a HyperLogLog sketch. A nil one is empty.
type HLL []byte

// Merge takes each register's maximum: under one hash key the exact merge of
// the two sketches. o must be valid (ValidHLL).
func (h *HLL) Merge(o HLL) {
	if len(o) != HLLRegisters {
		return
	}
	if len(*h) != HLLRegisters {
		*h = make(HLL, HLLRegisters)
	}
	for i, v := range o {
		if v > (*h)[i] {
			(*h)[i] = v
		}
	}
}

// ValidHLL says whether b is a sketch as the module writes it.
func ValidHLL(b []byte) bool {
	if len(b) != HLLRegisters {
		return false
	}
	for _, v := range b {
		if v > maxRegister {
			return false
		}
	}
	return true
}

// Estimate is the sketch's cardinality, with the small-range correction; at
// p=11 the standard error is about 2.3%.
func (h HLL) Estimate() int64 {
	if len(h) != HLLRegisters {
		return 0
	}
	m := float64(HLLRegisters)
	var sum float64
	zeros := 0
	for _, v := range h {
		sum += math.Ldexp(1, -int(v))
		if v == 0 {
			zeros++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zeros > 0 {
		e = m * math.Log(m/float64(zeros))
	}
	return int64(math.Round(e))
}

// TopEntry is one key of a top list: its count, for pages also the blocked
// ones, and the latest minute (Unix seconds) it made a minute's top.
type TopEntry struct {
	Count   int64 `json:"c"`
	Blocked int64 `json:"b,omitempty"`
	Last    int64 `json:"l,omitempty"`
}

// Top is a bounded top list by key.
type Top map[string]TopEntry

// Add merges o in, adding counts and keeping the later minute.
func (t Top) Add(o Top) {
	for k, e := range o {
		t.AddOne(k, e)
	}
}

// AddOne merges one entry in.
func (t Top) AddOne(k string, e TopEntry) {
	cur := t[k]
	cur.Count = satAdd(cur.Count, e.Count)
	cur.Blocked = satAdd(cur.Blocked, e.Blocked)
	cur.Last = max(cur.Last, e.Last)
	t[k] = cur
}

// TopItem is an entry with its key.
type TopItem struct {
	Key string
	TopEntry
}

// Sorted gives the entries by count, highest first, ties by key so that the
// answer does not change between calls.
func (t Top) Sorted() []TopItem {
	items := make([]TopItem, 0, len(t))
	for k, e := range t {
		items = append(items, TopItem{k, e})
	}
	slices.SortFunc(items, func(a, b TopItem) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return items
}

// Keep cuts the list to its first n entries. What is cut is gone: the top
// is an estimate, and lower entries may be missing.
func (t Top) Keep(n int) {
	if len(t) <= n {
		return
	}
	for _, it := range t.Sorted()[n:] {
		delete(t, it.Key)
	}
}

// Counts is a bounded map of counts: past its bound new keys are counted in
// Over and not kept, so that a sender cannot grow it without end.
type Counts map[string]int64

// AddBounded adds n under k, unless k is new and the map holds limit keys;
// it says whether it was kept.
func (c Counts) AddBounded(k string, n int64, limit int) bool {
	if _, ok := c[k]; !ok && len(c) >= limit {
		return false
	}
	c[k] = satAdd(c[k], n)
	return true
}

// Extras are the count units of a row that are tables rather than numbers.
type Extras struct {
	// Codes by "code/group" (group waf or upstream); what the module's table
	// could not hold is CCodesOther.
	Codes Counts `json:"codes,omitempty"`
	// Signals by id.
	Signals Counts `json:"signals,omitempty"`
	// Rate by rule name: limited and started.
	Rate map[string][2]int64 `json:"rate,omitempty"`
	// Lists by access list entry id.
	Lists Counts `json:"lists,omitempty"`
	// Over counts what a bound left out.
	Over int64 `json:"over,omitempty"`
}

// The most keys a merged table keeps: rows hold at most 32 of each, and a
// view merges many.
const maxMergedKeys = 4096

// Add merges o in.
func (e *Extras) Add(o *Extras) {
	if o == nil {
		return
	}
	add := func(to *Counts, from Counts) {
		if len(from) == 0 {
			return
		}
		if *to == nil {
			*to = Counts{}
		}
		for k, n := range from {
			if !to.AddBounded(k, n, maxMergedKeys) {
				e.Over = satAdd(e.Over, n)
			}
		}
	}
	add(&e.Codes, o.Codes)
	add(&e.Signals, o.Signals)
	add(&e.Lists, o.Lists)
	for k, v := range o.Rate {
		if e.Rate == nil {
			e.Rate = map[string][2]int64{}
		}
		cur, ok := e.Rate[k]
		if !ok && len(e.Rate) >= maxMergedKeys {
			e.Over = satAdd(e.Over, v[0])
			continue
		}
		e.Rate[k] = [2]int64{satAdd(cur[0], v[0]), satAdd(cur[1], v[1])}
	}
	e.Over = satAdd(e.Over, o.Over)
}

// Region counts are by code (a country, or a country's subdivision); what the
// mmdb could not place is unknown, what was never looked up (outside a
// minute's top networks) unresolved, a private source internal (never
// counted as unknown).
type Region struct {
	Codes      Counts `json:"codes,omitempty"`
	Unknown    int64  `json:"unknown,omitempty"`
	Unresolved int64  `json:"unresolved,omitempty"`
	Internal   int64  `json:"internal,omitempty"`
}

// MaxRegionCodes is the most codes an hour row keeps of each kind.
const MaxRegionCodes = 512

// Add merges o in; codes past the bound count as unknown.
func (r *Region) Add(o *Region) {
	if o == nil {
		return
	}
	for k, n := range o.Codes {
		if r.Codes == nil {
			r.Codes = Counts{}
		}
		if !r.Codes.AddBounded(k, n, MaxRegionCodes) {
			r.Unknown = satAdd(r.Unknown, n)
		}
	}
	r.Unknown = satAdd(r.Unknown, o.Unknown)
	r.Unresolved = satAdd(r.Unresolved, o.Unresolved)
	r.Internal = satAdd(r.Internal, o.Internal)
}

// Regions are the two kinds: all requests and blocked ones.
type Regions struct {
	All     Region `json:"all"`
	Blocked Region `json:"blocked"`
}

// Tops are an hour row's top lists.
type Tops struct {
	OS           Top `json:"os,omitempty"`
	Browser      Top `json:"browser,omitempty"`
	ReferrerHost Top `json:"referrer_host,omitempty"`
	ReferrerPage Top `json:"referrer_page,omitempty"`
	Host         Top `json:"host,omitempty"`
	Page         Top `json:"page,omitempty"`
}

// How much of each top an hour row keeps (docs/design/traffic-stats.md,
// section 7).
const (
	HourTopKeep  = 64
	HourPageKeep = 128
	// A merge across rows keeps more than one row does, so that cutting each
	// row first does not decide the order of the whole.
	mergedTopKeep = 4096
)

// Add merges o in, keeping at most keep entries of each (0: what an hour
// row keeps).
func (t *Tops) Add(o *Tops, keep int) {
	if o == nil {
		return
	}
	mine := []*Top{&t.OS, &t.Browser, &t.ReferrerHost, &t.ReferrerPage, &t.Host, &t.Page}
	theirs := []Top{o.OS, o.Browser, o.ReferrerHost, o.ReferrerPage, o.Host, o.Page}
	limits := []int{HourTopKeep, HourTopKeep, HourTopKeep, HourTopKeep, HourTopKeep, HourPageKeep}
	for i, m := range mine {
		if len(theirs[i]) == 0 {
			continue
		}
		if *m == nil {
			*m = Top{}
		}
		m.Add(theirs[i])
		// A row is cut to what it keeps; a merge of many only once it holds
		// twice its bound, so that it does not sort on every row.
		if keep == 0 {
			m.Keep(limits[i])
		} else if len(*m) > 2*keep {
			m.Keep(keep)
		}
	}
}

// Hour is what an hour row holds beyond its counters, and what a merge of
// many rows gives.
type Hour struct {
	Addresses HLL
	Visitors  HLL
	Tops      Tops
	Regions   Regions
	Extras    Extras
}

// Add merges o into h: registers at their maximum, counts added, tops cut to
// what a row keeps (rowKeep) or to the merge's bound.
func (h *Hour) Add(o *Hour, rowKeep bool) {
	h.Addresses.Merge(o.Addresses)
	h.Visitors.Merge(o.Visitors)
	keep := mergedTopKeep
	if rowKeep {
		keep = 0
	}
	h.Tops.Add(&o.Tops, keep)
	h.Regions.All.Add(&o.Regions.All)
	h.Regions.Blocked.Add(&o.Regions.Blocked)
	h.Extras.Add(&o.Extras)
}
