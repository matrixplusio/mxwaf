package eventstore

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

func ingest(events, queue int) (*Ingest, *Store) {
	m := NewMetrics(prometheus.NewRegistry())
	s := &Store{opts: Options{QueueEvents: queue, QueueBytes: 1 << 30, BatchSize: 10}, wake: make(chan struct{}, 1), metrics: m}
	return &Ingest{Store: s, Metrics: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), PerGateway: float64(events), Now: func() time.Time { return t0 }}, s
}

// cnOf is the common name of the certificate made for a gateway's proxies.
func cnOf(key string) string {
	ns, name, ok := gatewayid.Parse(key)
	if !ok {
		panic("not a gateway key: " + key)
	}
	return gatewayid.CommonName(ns, name)
}

// post sends a batch as gateway would: with its certificate, claiming it.
// "" sends no certificate and no claim.
func post(in *Ingest, gateway, body string) *httptest.ResponseRecorder {
	if gateway == "" {
		return postAs(in, "", nil, body)
	}
	return postAs(in, cnOf(gateway), []string{gateway}, body)
}

// postAs sends a batch with a certificate of any common name ("" for none)
// and any claims.
func postAs(in *Ingest, cn string, claims []string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/events", strings.NewReader(body))
	if cn != "" {
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: cn}}}}}
	}
	for _, c := range claims {
		r.Header.Add(gatewayid.Header, c)
	}
	w := httptest.NewRecorder()
	in.ServeHTTP(w, r)
	return w
}

func lines(n int) string {
	return strings.Repeat(decision+"\n", n)
}

// The gateway recorded is the one claimed, taken only from its certificate;
// what an event says is no claim.
func TestIngestIdentity(t *testing.T) {
	in, s := ingest(1000, 100)
	raw := strings.Replace(decision, `"version":1,`, `"version":1,"gateway":"forged.gw",`, 1)
	if w := post(in, "infra.edge", raw); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if got := s.take(); len(got) != 1 || got[0].Gateway != "infra.edge" {
		t.Errorf("%+v", got)
	}
	long := "tenant-with-a-rather-long-namespace." + strings.Repeat("g", 42)
	if w := post(in, long, lines(1)); w.Code != http.StatusNoContent {
		t.Fatalf("a long name: %d", w.Code)
	}
	if got := s.take(); len(got) != 1 || got[0].Gateway != long {
		t.Errorf("%+v", got)
	}
	refused := func() float64 { return testutil.ToFloat64(in.Metrics.Refused.WithLabelValues("identity")) }
	for _, c := range []struct {
		what, cn string
		claims   []string
	}{
		{"no certificate", "", []string{"infra.edge"}},
		{"no claim", cnOf("infra.edge"), nil},
		{"another gateway's certificate", cnOf("a.gw"), []string{"b.gw"}},
		{"two claims", cnOf("infra.edge"), []string{"infra.edge", "infra.edge"}},
		{"another gateway's old common name", "a.gw", []string{"b.gw"}},
		{"an old common name claiming its hash", "infra.edge", []string{cnOf("infra.edge")}},
		{"the earlier 16-digit common name", "gw-" + gatewayid.Hash("infra", "edge"), []string{"infra.edge"}},
		{"a claim of the certificate's own name", cnOf("infra.edge"), []string{cnOf("infra.edge")}},
		{"a malformed claim", cnOf("infra.edge"), []string{"Infra.edge"}},
		{"a claim with a slash", cnOf("infra.edge"), []string{"infra/edge"}},
		{"a claim too long", cnOf("infra.edge"), []string{"infra." + strings.Repeat("a.", 124) + "edge"}},
	} {
		before := refused()
		if w := postAs(in, c.cn, c.claims, lines(1)); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", c.what, w.Code)
		}
		if refused() != before+1 {
			t.Errorf("%s: not counted", c.what)
		}
	}
	if s.Queued() != 0 || testutil.ToFloat64(in.Metrics.Received) != 2 {
		t.Errorf("%d queued, %v received", s.Queued(), testutil.ToFloat64(in.Metrics.Received))
	}
	// A certificate naming the gateway itself: file mode's, and those issued
	// before the hash.
	for _, gw := range []string{"infra.edge", "edge"} {
		if w := postAs(in, gw, []string{gw}, lines(1)); w.Code != http.StatusNoContent {
			t.Errorf("%s: %d", gw, w.Code)
		}
		if got := s.take(); len(got) != 1 || got[0].Gateway != gw {
			t.Errorf("%s: %+v", gw, got)
		}
	}
}

func TestIngestCountsWhatItCannotUse(t *testing.T) {
	in, s := ingest(1000, 100)
	body := "not json\n" + lines(1) + `{"version":1,"type":"decision","time":"2020-01-01T00:00:00Z"}` + "\n"
	if w := post(in, "infra.g", body); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() != 1 || testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("invalid", kindUnknown)) != 1 || testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("time", kindUnknown)) != 1 {
		t.Errorf("queued %d", s.Queued())
	}
}

func TestIngestAsksSendersToComeBack(t *testing.T) {
	in, s := ingest(1000, 2)
	if w := post(in, "infra.g", lines(3)); w.Code != http.StatusTooManyRequests || s.Queued() != 0 {
		t.Errorf("queue full: %d, %d queued", w.Code, s.Queued())
	}
	if testutil.ToFloat64(in.Metrics.Refused.WithLabelValues("queue-full")) != 1 {
		t.Error("not counted")
	}
}

// One gateway over its share does not take another's, and what it loses is
// counted, not sent again.
func TestIngestRatePerGateway(t *testing.T) {
	in, s := ingest(1, 100000)
	in.PerGateway = 0.001
	if w := post(in, "infra.noisy", lines(5000)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	over := testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("gateway-rate", kindPassed))
	if over == 0 || s.Queued() == 0 || over+float64(s.Queued()) != 5000 {
		t.Errorf("dropped %v queued %d", over, s.Queued())
	}
	before := s.Queued()
	if w := post(in, "infra.quiet", lines(1)); w.Code != http.StatusNoContent || s.Queued() != before+1 {
		t.Errorf("another gateway: %d, %d queued", w.Code, s.Queued())
	}
}

func TestIngestBounds(t *testing.T) {
	in, _ := ingest(100000, 100000)
	if w := post(in, "infra.g", lines(MaxBatchEvents+1)); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too many: %d", w.Code)
	}
	if w := post(in, "infra.g", strings.Repeat("x", MaxBatchBytes+1)); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too big: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/v1/events", nil)
	w := httptest.NewRecorder()
	in.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("GET: %d", w.Code)
	}
}

const blockedLine = `{"version":1,"type":"decision","time":"2026-11-01T12:00:00.000Z","request_id":"r","config_version":"c","client":"192.0.2.1","method":"GET","host":"h","path":"/","outcome":"blocked","verdict_status":403,"signals":[]}`

func TestFullStoreDropsAndCounts(t *testing.T) {
	in, s := ingest(100000, 100)
	s.full.Store(true)
	if w := post(in, "infra.edge", lines(3)+blockedLine+"\n"); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("capacity", kindPassed)) != 3 ||
		testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("capacity", kindBlocked)) != 1 || s.Queued() != 0 {
		t.Errorf("queued %d", s.Queued())
	}
}

// Short of full, the room left is for what was stopped.
func TestBlockedEventsOutlastPassedOnes(t *testing.T) {
	in, s := ingest(100000, 100)
	s.passesStopped.Store(true)
	if w := post(in, "infra.g", lines(3)+blockedLine+"\n"); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	got := s.take()
	if len(got) != 1 || !got[0].blocked() || testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("capacity", kindPassed)) != 3 {
		t.Errorf("%d taken", len(got))
	}
}

// A flood of passes through all gateways together cannot use the blocked
// events' share, whatever the order they come in.
func TestTotalRateKeepsAShareForBlockedEvents(t *testing.T) {
	in, s := ingest(1<<30, 100000)
	in.Total = NewBudget(1000, 0.5)
	if w := post(in, "a.gw", lines(MaxBatchEvents)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("total-rate", kindPassed)) == 0 {
		t.Fatal("the flood stayed within the rate")
	}
	queued := s.Queued()
	if w := post(in, "b.gw", strings.Repeat(blockedLine+"\n", 10)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() != queued+10 {
		t.Errorf("%d of 10 blocked events kept", s.Queued()-queued)
	}
}

// The largest batch goes through as far as the rate allows, and small ones
// taking tokens meanwhile cannot starve it.
func TestALargeBatchIsNotStarved(t *testing.T) {
	in, s := ingest(1<<30, 100000)
	in.Total = NewBudget(1, 0)
	if w := post(in, "small.gw", lines(1)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if w := post(in, "large.gw", lines(MaxBatchEvents)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() < 1000 {
		t.Errorf("%d queued", s.Queued())
	}
}

// Sent back, a batch comes again, so nothing of it counts yet.
func TestABatchSentBackIsNotCounted(t *testing.T) {
	in, _ := ingest(100000, 1)
	body := "not json\n" + lines(2)
	for range 3 {
		if w := post(in, "infra.g", body); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%d", w.Code)
		}
	}
	if got := testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("invalid", kindUnknown)); got != 0 {
		t.Errorf("invalid %v", got)
	}
	if got := testutil.ToFloat64(in.Metrics.Received); got != 0 {
		t.Errorf("received %v", got)
	}
}

// A line too long loses that line alone.
func TestALongLineLosesOnlyItself(t *testing.T) {
	in, s := ingest(100000, 100)
	body := lines(1) + strings.Repeat("x", maxEvent+1) + "\n" + lines(2)
	if w := post(in, "infra.g", body); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() != 3 || testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("invalid", kindUnknown)) != 1 {
		t.Errorf("queued %d", s.Queued())
	}
}

// Longer paths count for more: the sender chooses them.
func TestSizeFollowsTheEvent(t *testing.T) {
	short, err := Parse([]byte(decision), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	long, err := Parse([]byte(strings.Replace(decision, `"path":"/`, `"path":"/`+strings.Repeat("x", 900), 1)), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	if long.size()-short.size() != 900 {
		t.Errorf("%d and %d", long.size(), short.size())
	}
}

func TestDefaultRateFillsTheLimitInRetention(t *testing.T) {
	if r := DefaultRate(16<<30, 168*time.Hour); r != 28405 {
		t.Errorf("%v", r)
	}
	if DefaultRate(1, time.Hour) != 1 {
		t.Error("a limit too small for a byte a second still lets some through")
	}
	if b := NewBudget(1, 0.5); b.any.Burst() < minBurst || b.blocked.Burst() < minBurst {
		t.Error("the largest event could never pass")
	}
}

func TestTooManyBatchesAtOnce(t *testing.T) {
	in, _ := ingest(1000, 100)
	for i := range MaxConcurrentBatches {
		if !in.startReading(string(rune('a' + i))) {
			t.Fatal(i)
		}
	}
	if w := post(in, "z.gw", lines(1)); w.Code != http.StatusTooManyRequests {
		t.Errorf("%d", w.Code)
	}
	for i := range MaxConcurrentBatches {
		in.doneReading(string(rune('a' + i)))
	}
	if w := post(in, "a.gw", lines(1)); w.Code != http.StatusNoContent || in.reading != 0 || len(in.readingBy) != 0 {
		t.Errorf("%d %d %d", w.Code, in.reading, len(in.readingBy))
	}
}

// One gateway holding all it may, sending slowly, leaves the others room.
func TestOneGatewayCannotTakeEveryBatch(t *testing.T) {
	in, _ := ingest(1000, 100)
	for range MaxBatchesPerGateway {
		if !in.startReading(cnOf("slow.gw")) {
			t.Fatal("refused too early")
		}
	}
	if w := post(in, "slow.gw", lines(1)); w.Code != http.StatusTooManyRequests {
		t.Errorf("over its part: %d", w.Code)
	}
	if w := post(in, "other.gw", lines(1)); w.Code != http.StatusNoContent {
		t.Errorf("another gateway: %d", w.Code)
	}
}

// What re-encoding grows counts once parsed: the rows of one batch are bounded,
// and a batch never weighs more than the least queue can take.
func TestRowsOfABatchAreBounded(t *testing.T) {
	in, s := ingest(100000, 100000)
	in.PerGateway = 1 << 30
	in.Store.opts.QueueBytes = MaxBatchRowBytes
	sig := `{"id":"x","layer":"rule","location":"` + strings.Repeat("<", 1024) + `"}`
	big := decision[:strings.Index(decision, `"signals":[`)] + `"signals":[` + strings.TrimSuffix(strings.Repeat(sig+",", 56), ",") + `],"signals_left_out":0}`
	if len(big) >= maxEvent {
		t.Fatalf("event of %d bytes", len(big))
	}
	n := MaxBatchBytes / (len(big) + 1)
	if w := post(in, "infra.g", strings.Repeat(big+"\n", n)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	over := testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("too-large", kindPassed))
	if over == 0 || over+float64(s.Queued()) != float64(n) || s.bytes > MaxBatchRowBytes {
		t.Errorf("%d events: %v too large, %d queued, %d bytes", n, over, s.Queued(), s.bytes)
	}
}

// An event the total refuses is not written, and costs its gateway nothing.
func TestTotalRefusalLeavesTheGatewaysShare(t *testing.T) {
	in, _ := ingest(1000, 100000)
	in.PerGateway = 1 << 20
	in.Total = NewBudget(1, 0)
	before := in.gateway(cnOf("infra.g")).any.TokensAt(t0)
	in.Total.any.AllowN(t0, in.Total.any.Burst())
	if w := post(in, "infra.g", lines(3)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if got := testutil.ToFloat64(in.Metrics.Dropped.WithLabelValues("total-rate", kindPassed)); got != 3 {
		t.Errorf("total-rate %v", got)
	}
	if after := in.gateway(cnOf("infra.g")).any.TokensAt(t0); after != before {
		t.Errorf("tokens %v then %v", before, after)
	}
}

// Writing on blind could fill the volume: passes stop after a while, blocked
// events go on, and one good measurement ends it.
func TestSizeUnknownStopsPassesOnly(t *testing.T) {
	_, s := ingest(1000, 100)
	s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	for range measureFailuresAllowed - 1 {
		s.measureFailed()
	}
	if s.noRoomReason(false) != "" {
		t.Error("stopped too early")
	}
	s.measureFailed()
	if s.noRoomReason(false) != "size-unknown" || s.noRoomReason(true) != "" || testutil.ToFloat64(s.metrics.SizeUnknown) != 1 {
		t.Errorf("%q %q", s.noRoomReason(false), s.noRoomReason(true))
	}
	s.measured()
	if s.noRoomReason(false) != "" || testutil.ToFloat64(s.metrics.SizeUnknown) != 0 {
		t.Error("did not come back")
	}
	for range measureFailuresAllowed - 1 {
		s.measureFailed()
	}
	if s.noRoomReason(false) != "" {
		t.Error("failures before the good measurement still counted")
	}
}

// The store decides again: the sender's filter is not to be trusted, and the
// way back keeps them all.
func TestOrdinaryEventsAreNotKept(t *testing.T) {
	clean := `{"version":1,"type":"decision","time":"2026-11-01T12:00:00.000Z","outcome":"allowed","signals":[]}`
	in, s := ingest(100000, 100)
	if w := post(in, "infra.g", clean+"\n"+lines(1)); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s.Queued() != 1 || testutil.ToFloat64(in.Metrics.Ordinary) != 1 || testutil.ToFloat64(in.Metrics.Received) != 2 {
		t.Errorf("%d queued, %v ordinary", s.Queued(), testutil.ToFloat64(in.Metrics.Ordinary))
	}
	in, s = ingest(100000, 100)
	in.KeepAll = true
	post(in, "infra.g", clean)
	if s.Queued() != 1 || testutil.ToFloat64(in.Metrics.Ordinary) != 0 {
		t.Errorf("KeepAll: %d queued", s.Queued())
	}
}
