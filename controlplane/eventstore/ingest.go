package eventstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

const (
	// MaxBatchBytes bounds one request's body, and with it what one sender
	// holds in memory here. Senders fill batches up to 4 MiB; see mxwaf-events.
	MaxBatchBytes = 4 << 20
	// MaxBatchRowBytes bounds what one batch's rows weigh once parsed: signals
	// grow up to 6 times when encoded again, so the body alone does not bound
	// them, and they are held before any rate is asked. It is also the least
	// the queue must hold, or a batch could be sent back for ever.
	MaxBatchRowBytes = 8 << 20
	// MaxBatchEvents bounds one request's events.
	MaxBatchEvents = 5000
	// MaxConcurrentBatches bounds the batches held at once; beyond, senders come
	// back, as they do for a full queue. MaxBatchesPerGateway is what one gateway
	// may hold of them: one taken over, sending slowly, must not keep the others
	// out. A Gateway's replicas share a certificate, so they share this too, and
	// a healthy batch is read in moments.
	MaxConcurrentBatches = 8
	MaxBatchesPerGateway = 2
	maxEvent             = 65507
)

// minBurst is at least the largest row: smaller, it could never pass. A row
// comes from at most maxEvent bytes, which re-encoding its signals can grow up
// to 6 times.
const minBurst = 1 << 20

// Budget is a rate of bytes, with a share kept for blocked events: they can use
// the rest as well, passed events only the rest. Otherwise traffic anyone can
// send, which passes, would decide whether attacks stopped are recorded.
type Budget struct {
	blocked, any *rate.Limiter
	share        float64
}

// NewBudget allows bytesPerSecond with a burst of a minute's worth.
func NewBudget(bytesPerSecond, blockedShare float64) *Budget {
	limiter := func(perSecond float64) *rate.Limiter {
		return rate.NewLimiter(rate.Limit(perSecond), max(int(perSecond*60), minBurst))
	}
	b := &Budget{share: blockedShare, any: limiter(bytesPerSecond * (1 - blockedShare))}
	if blockedShare > 0 {
		b.blocked = limiter(bytesPerSecond * blockedShare)
	}
	return b
}

// SetRate changes the bytes per second, keeping the blocked share. Safe while
// the budget is in use.
func (b *Budget) SetRate(bytesPerSecond float64) {
	set := func(l *rate.Limiter, perSecond float64) {
		l.SetLimit(rate.Limit(perSecond))
		l.SetBurst(max(int(perSecond*60), minBurst))
	}
	set(b.any, bytesPerSecond*(1-b.share))
	if b.blocked != nil {
		set(b.blocked, bytesPerSecond*b.share)
	}
}

// take spends the event's size, giving back a Reservation for when a later
// budget refuses it, or nil if there is not enough.
func (b *Budget) take(now time.Time, size int64, blocked bool) *rate.Reservation {
	if blocked && b.blocked != nil {
		if r := reserve(b.blocked, now, size); r != nil {
			return r
		}
	}
	return reserve(b.any, now, size)
}

func reserve(l *rate.Limiter, now time.Time, size int64) *rate.Reservation {
	r := l.ReserveN(now, int(size))
	if r.OK() && r.DelayFrom(now) == 0 {
		return r
	}
	r.CancelAt(now)
	return nil
}

// Ingest is the HTTP side: it takes batches of events, one JSON object per
// line, from gateways over mutual TLS.
type Ingest struct {
	Store      *Store
	Metrics    *Metrics
	Log        *slog.Logger
	KeepDetail bool
	// KeepAll keeps ordinary events as well; see eventkind. The sender's filter
	// is a saving, this one the rule: a gateway taken over could send anything.
	KeepAll bool
	// PerGateway is the bytes per second one gateway may send, so that one
	// taken over cannot crowd out the others' events. BlockedShare is the part
	// of it, and of Total's, kept for blocked events.
	PerGateway   float64
	BlockedShare float64
	// Total bounds all gateways together, so that traffic anyone can send does
	// not decide how long the events are kept. Nil for no bound.
	Total *Budget
	// SummaryPerGateway and SummaryTotal are the summaries' and rates'
	// budgets, apart from the events': neither takes from the other.
	SummaryPerGateway float64
	SummaryTotal      *Budget
	Now               func() time.Time
	// Ships, when set, takes the sidecars' delivery reports, filed under
	// the gateway the certificate proves.
	Ships *Ships

	mu        sync.Mutex
	gateways  map[string]*Budget
	summaries map[string]*Budget
	reading   int
	readingBy map[string]int
}

func (in *Ingest) summaryBudget(name string) *Budget {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.summaries == nil {
		in.summaries = map[string]*Budget{}
	}
	b, ok := in.summaries[name]
	if !ok {
		b = NewBudget(in.SummaryPerGateway, 0)
		in.summaries[name] = b
	}
	return b
}

// summaryMark is how a summary or rate line is told from an event's without
// parsing it twice: the module writes compact JSON, and inside a string
// value the quotes would be escaped. TypeOf then confirms it.
var (
	summaryMark = []byte(`"type":"` + traffic.TypeSummary + `"`)
	rateMark    = []byte(`"type":"` + traffic.TypeRate + `"`)
)

// startReading says whether this gateway may have one more batch held.
func (in *Ingest) startReading(gateway string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.reading >= MaxConcurrentBatches || in.readingBy[gateway] >= MaxBatchesPerGateway {
		return false
	}
	if in.readingBy == nil {
		in.readingBy = map[string]int{}
	}
	in.reading++
	in.readingBy[gateway]++
	return true
}

func (in *Ingest) doneReading(gateway string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.reading--
	if in.readingBy[gateway]--; in.readingBy[gateway] == 0 {
		delete(in.readingBy, gateway)
	}
}

// identity is the gateway the batch claims, taken only when the client
// certificate, whose chain the TLS layer has verified, is that gateway's:
// then the readable name and the common name, which budgets are kept by.
// The certificate names a hash, so the claim is what gives the name.
func identity(r *http.Request) (gateway, commonName string, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", "", false
	}
	// With several common names Go keeps the last; the control plane's own
	// Certificates carry one, so there is no other to choose.
	cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
	claimed := r.Header.Values(gatewayid.Header)
	if len(claimed) != 1 || !gatewayid.Matches(cn, claimed[0]) {
		return "", "", false
	}
	return claimed[0], cn, true
}

// SetRates changes the events' rates, for all gateways together and for
// each, the gateways already seen included. Safe while serving.
func (in *Ingest) SetRates(total, perGateway float64) {
	if in.Total != nil {
		in.Total.SetRate(total)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.PerGateway = perGateway
	for _, b := range in.gateways {
		b.SetRate(perGateway)
	}
}

func (in *Ingest) gateway(name string) *Budget {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.gateways == nil {
		in.gateways = map[string]*Budget{}
	}
	b, ok := in.gateways[name]
	if !ok {
		b = NewBudget(in.PerGateway, in.BlockedShare)
		in.gateways[name] = b
	}
	return b
}

// ServeHTTP answers 204 when the batch was dealt with and 429 when it should be
// sent again later. Events it cannot use or has no room or rate for are counted
// and not sent again: an answer for the whole batch would make a large one
// wait for tokens that small ones keep taking, and a sender's retries would
// hold up the blocked events behind it. Nothing is counted of a batch sent
// back, as it comes again.
func (in *Ingest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/events" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	gateway, cn, ok := identity(r)
	if !ok {
		in.Metrics.Refused.WithLabelValues("identity").Inc()
		http.Error(w, "the client certificate is not of the gateway claimed", http.StatusForbidden)
		return
	}
	if !in.startReading(cn) {
		in.refuse(w, "busy", "too many batches at once")
		return
	}
	defer in.doneReading(cn)
	// Within the batches' bound on concurrency (review L-1): a report is a
	// reading, a later one supersedes it, and it never fails the batch.
	reported := time.Now()
	if in.Now != nil {
		reported = in.Now()
	}
	in.Ships.Observe(gateway, r.Header.Values(shipcounts.Header), reported)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBatchBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "batch too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "reading the batch failed", http.StatusBadRequest)
		return
	}
	now := time.Now()
	if in.Now != nil {
		now = in.Now()
	}
	type drop struct{ reason, kind string }
	dropped := map[drop]float64{}
	rows := make([]*Row, 0, 64)
	var weight int64
	var total, ordinary float64
	tr := in.Store.traffic
	tm := in.Metrics.Traffic
	summaryDrops := map[string]float64{}
	var summaries []*traffic.Summary
	var summaryReceived float64
	// Taken once the batch is: one sent back comes again.
	var rateLines [][]byte
	for rest := body; len(rest) > 0; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte{'\n'})
		if total++; total > MaxBatchEvents {
			http.Error(w, "batch too large", http.StatusRequestEntityTooLarge)
			return
		}
		if bytes.Contains(line, summaryMark) && traffic.TypeOf(line) == traffic.TypeSummary {
			summaryReceived++
			s, err := traffic.ParseSummary(line, now)
			switch {
			case len(line) > traffic.MaxSummaryBytes:
				summaryDrops["too-large"]++
			case errors.Is(err, traffic.ErrTime):
				summaryDrops["time"]++
			case err != nil:
				summaryDrops["invalid"]++
			case tr == nil:
				// Statistics are off: the volume was sized without them.
				summaryDrops["off"]++
			default:
				if reason := tr.noRoomReason(); reason != "" {
					summaryDrops[reason]++
					continue
				}
				summaries = append(summaries, s)
			}
			continue
		}
		if bytes.Contains(line, rateMark) && traffic.TypeOf(line) == traffic.TypeRate {
			rateLines = append(rateLines, line)
			continue
		}
		if len(line) > maxEvent {
			dropped[drop{"invalid", kindUnknown}]++
			continue
		}
		row, err := Parse(line, gateway, now, in.KeepDetail)
		switch {
		case errors.Is(err, errTime):
			dropped[drop{"time", kindUnknown}]++
		case err != nil:
			dropped[drop{"invalid", kindUnknown}]++
		case !in.KeepAll && !row.security:
			ordinary++
		case weight+row.size() > MaxBatchRowBytes:
			dropped[drop{"too-large", row.kind()}]++
		default:
			in.placeEvent(row)
			weight += row.size()
			rows = append(rows, row)
		}
	}
	// Answered as taken: nothing frees room but retention, so sending again
	// would only keep the sender's buffer full.
	room := rows[:0]
	for _, row := range rows {
		if reason := in.Store.noRoomReason(row.blocked()); reason == "" {
			room = append(room, row)
		} else {
			dropped[drop{reason, row.kind()}]++
		}
	}
	// Asked first, as tokens spent on a batch sent back are gone. Two batches
	// can still both pass this; then the second comes again, at that cost.
	// Summaries never send a batch back: when they have no room only they
	// are dropped, so blocked events beside them are not held up.
	if !in.Store.hasRoom(room) {
		in.refuse(w, "queue-full", "queue full")
		return
	}
	share := in.gateway(cn)
	kept := room[:0]
	for _, row := range room {
		blocked := row.blocked()
		mine := share.take(now, row.size(), blocked)
		if mine == nil {
			dropped[drop{"gateway-rate", row.kind()}]++
			continue
		}
		if in.Total != nil && in.Total.take(now, row.size(), blocked) == nil {
			// Not written, so it should not cost this gateway what it has left.
			mine.CancelAt(now)
			dropped[drop{"total-rate", row.kind()}]++
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) > 0 && !in.Store.Offer(kept) {
		in.refuse(w, "queue-full", "queue full")
		return
	}
	if tr != nil {
		tr.offer(in.admitSummaries(gateway, summaries, now, summaryDrops))
	}
	for reason, n := range summaryDrops {
		tm.Dropped.WithLabelValues(reason).Add(n)
	}
	tm.Received.Add(summaryReceived)
	tm.RateReceived.Add(float64(len(rateLines)))
	for _, line := range rateLines {
		in.takeRate(gateway, line, now, tr)
	}
	for d, n := range dropped {
		in.Metrics.Dropped.WithLabelValues(d.reason, d.kind).Add(n)
	}
	in.Metrics.Ordinary.Add(ordinary)
	in.Metrics.Received.Add(total)
	w.WriteHeader(http.StatusNoContent)
}

func (in *Ingest) refuse(w http.ResponseWriter, reason, message string) {
	in.Metrics.Refused.WithLabelValues(reason).Inc()
	w.Header().Set("Retry-After", "1")
	http.Error(w, message, http.StatusTooManyRequests)
}

// admitSummaries applies the gateway's bounds and budgets to summaries the
// store has room for, and makes them ready to merge in.
func (in *Ingest) admitSummaries(gateway string, summaries []*traffic.Summary, now time.Time, drops map[string]float64) []*pendingSummary {
	tr := in.Store.traffic
	if len(summaries) == 0 {
		return nil
	}
	share := in.summaryBudget(gateway)
	out := make([]*pendingSummary, 0, len(summaries))
	for _, s := range summaries {
		// One size for the memory it takes and the quota it costs, so that
		// small summaries cannot fill memory faster than the quota allows.
		size := summarySize(s)
		if reason := tr.reserve(gateway, size); reason != "" {
			drops[reason]++
			continue
		}
		if !in.spendSummary(share, now, size, drops) {
			tr.release(gateway, size)
			continue
		}
		a := tr.admit(gateway, s, now)
		if a.drop != "" {
			tr.release(gateway, size)
			drops[a.drop]++
			continue
		}
		out = append(out, tr.pend(gateway, s, a))
	}
	return out
}

// spendSummary takes size from the gateway's and the total's budgets, or
// counts why it could not.
func (in *Ingest) spendSummary(share *Budget, now time.Time, size int64, drops map[string]float64) bool {
	mine := share.take(now, size, false)
	if mine == nil {
		drops["gateway-rate"]++
		return false
	}
	if in.SummaryTotal != nil && in.SummaryTotal.take(now, size, false) == nil {
		mine.CancelAt(now)
		drops["total-rate"]++
		return false
	}
	return true
}

// takeRate parses one rate message into the store's buffer. Rates are
// small and come every 5 seconds; they are not held back for room, as they
// are kept in memory only until written.
func (in *Ingest) takeRate(gateway string, line []byte, now time.Time, tr *trafficState) {
	tm := in.Metrics.Traffic
	r, err := traffic.ParseRate(line, now)
	switch {
	case errors.Is(err, traffic.ErrTime):
		tm.RateDropped.WithLabelValues("time").Inc()
		return
	case err != nil:
		tm.RateDropped.WithLabelValues("invalid").Inc()
		return
	case tr == nil:
		tm.RateDropped.WithLabelValues("off").Inc()
		return
	}
	drops := map[string]float64{}
	if !in.spendSummary(in.summaryBudget(gateway), now, int64(len(line)), drops) {
		for reason, n := range drops {
			tm.RateDropped.WithLabelValues(reason).Add(n)
		}
		return
	}
	dropped, folded := tr.offerRate(gateway, r)
	if dropped != "" {
		tm.RateDropped.WithLabelValues(dropped).Inc()
	}
	tm.Folded.Add(float64(folded))
}

// placeEvent adds the region of an event's client address, when a region
// database is loaded. The address is the event's already: nothing new is
// kept, and with no database nothing is looked up.
func (in *Ingest) placeEvent(row *Row) {
	tr := in.Store.traffic
	if tr == nil || row.Client == nil {
		return
	}
	res := tr.opts.Resolver
	if !res.Available() {
		return
	}
	a, err := netip.ParseAddr(*row.Client)
	if err != nil {
		return
	}
	a = a.Unmap()
	country, sub, ok := res.Lookup(netip.PrefixFrom(a, a.BitLen()))
	code := ""
	if ok {
		code = traffic.RegionCode(country, sub)
	}
	if code == "" {
		in.Metrics.Traffic.RegionLookups.WithLabelValues("not-found").Inc()
		return
	}
	in.Metrics.Traffic.RegionLookups.WithLabelValues("found").Inc()
	region := map[string]string{"country": code[:2]}
	if len(code) > 2 {
		region["subdivision"] = code
	}
	row.Region, _ = json.Marshal(region)
}
