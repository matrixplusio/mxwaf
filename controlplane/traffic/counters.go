// Package traffic holds what the event store and the management API share of
// traffic statistics (docs/design/traffic-stats.md): the module's summary and
// rate messages as they are parsed, the sketches they carry and how those
// merge, and the arithmetic of coverage and percentiles. Nothing here touches
// the database, so that all of it can be tested alone.
//
// Everything in a summary comes from a proxy and is untrusted: it is bounded
// here, and which gateway sent it is the event store's to know from the
// client certificate, never the message's.
package traffic

// The counters of one row, by position. Positions belong to the stored
// format: rows hold them as one array so that the database sums them without
// knowing what they are. New counters go at the end, before the latency
// buckets move; old rows then read as zero for them.
const (
	CRequests = iota
	CPageViews
	CBlocked
	CRecorded
	CUnjudged
	CWAF1xx
	CWAF2xx
	CWAF3xx
	CWAF4xx
	CWAF5xx
	CWAFNone
	CUp1xx
	CUp2xx
	CUp3xx
	CUp4xx
	CUp5xx
	CUpNone
	CChallengeAsked
	CChallengePassed
	CChallengeInvalid
	CActionRecord
	CActionChallenge
	CActionBan
	CAllowMiss
	CListOther
	CFoldedRoutes
	// CSummaries is how many summaries made the row; CPartsMissing, how many
	// of them lacked some sketch part.
	CSummaries
	CPartsMissing
	// Sums of the rate rules' and the access list entries' counts, so that
	// series need no merge of the tables behind them.
	CRateLimited
	CRateStarted
	CListEntries
	// What the module's bounded tables could not name (status codes and
	// signals past their limits), and same-site referrers, which its
	// referring host top leaves out.
	CCodesOther
	CSignalsOther
	CReferrerInternal
	// CLatency is the first of the LatencyBuckets buckets.
	CLatency
)

// LatencyBuckets is the histogram's size; LatencyBounds its upper bounds in
// microseconds, the last being unbounded. They belong to the message format:
// changing them takes a new version.
const LatencyBuckets = 16

// LatencyBounds are the buckets' upper bounds in microseconds; the last one
// has none and is written as the last finite bound.
var LatencyBounds = [LatencyBuckets - 1]int64{10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 200000, 500000}

// NCounters is the length of a row's counter array.
const NCounters = CLatency + LatencyBuckets

// Counters are one row's counts.
type Counters [NCounters]int64

// Add adds o in, saturating rather than wrapping: the numbers come from
// proxies, and a sum that wrapped would read as small.
func (c *Counters) Add(o *Counters) {
	for i := range c {
		c[i] = satAdd(c[i], o[i])
	}
}

// Slice is the counters as the database stores them.
func (c *Counters) Slice() []int64 { return c[:] }

// FromSlice reads a stored array; a shorter one (a row from before a counter
// was added) leaves the rest at zero, a longer one is cut.
func FromSlice(s []int64) Counters {
	var c Counters
	copy(c[:], s)
	return c
}

// ListHits is every request the access list refused.
func (c *Counters) ListHits() int64 {
	return satAdd(satAdd(c[CAllowMiss], c[CListOther]), c[CListEntries])
}

const maxSum = 1<<62 - 1

func satAdd(a, b int64) int64 {
	if a > maxSum-b {
		return maxSum
	}
	return a + b
}

// Percentile is the upper bound of the bucket in which the running count
// first reaches share of the whole, and whether that was the unbounded last
// bucket (given then as the last finite bound). With no counts it is 0.
func Percentile(c *Counters, share float64) (int64, bool) {
	var total int64
	for i := range LatencyBuckets {
		total = satAdd(total, c[CLatency+i])
	}
	if total == 0 {
		return 0, false
	}
	// The count to reach, rounded up: p99 of 100 is the 99th.
	need := int64(float64(total) * share)
	if float64(need) < float64(total)*share {
		need++
	}
	need = max(need, 1)
	var run int64
	for i := range LatencyBuckets {
		run = satAdd(run, c[CLatency+i])
		if run >= need {
			if i == LatencyBuckets-1 {
				return LatencyBounds[len(LatencyBounds)-1], true
			}
			return LatencyBounds[i], false
		}
	}
	return LatencyBounds[len(LatencyBounds)-1], true
}
