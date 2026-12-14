package eventship

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

func sink(url string, events int, retry time.Duration) *StoreSink {
	s := &StoreSink{URL: url, Gateway: "infra.edge", Client: http.DefaultClient, MaxEvents: events, MaxBytes: 1 << 20, Linger: 5 * time.Millisecond,
		RetryFor: retry, BatchBytes: 1 << 20, BatchCount: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.NewStoreMetrics(prometheus.NewRegistry())
	return s
}

func TestStoreSinkRetriesAndDelivers(t *testing.T) {
	var calls, lines, claimed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Values(gatewayid.Header); len(v) == 1 && v[0] == "infra.edge" {
			claimed.Add(1)
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		b, _ := io.ReadAll(r.Body)
		lines.Add(int64(strings.Count(string(b), "\n")))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	s := sink(srv.URL, 100, 10*time.Second)
	for range 10 {
		s.Offer([]byte(`{"a":1}`))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx, time.Second) }()
	deadline := time.Now().Add(10 * time.Second)
	for testutil.ToFloat64(s.Delivered) < 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if lines.Load() != 10 || testutil.ToFloat64(s.Delivered) != 10 || claimed.Load() != calls.Load() {
		t.Errorf("%d lines, %v delivered, %d of %d claiming the gateway", lines.Load(), testutil.ToFloat64(s.Delivered), claimed.Load(), calls.Load())
	}
}

// A store refusing the certificate for the gateway claimed is retried, as a
// renewed certificate may be on its way, and what it never takes is counted.
func TestRefusedIdentityIsCountedAsFailed(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	s := sink(srv.URL, 10, 500*time.Millisecond)
	s.Offer([]byte("{}"))
	s.Offer([]byte("{}"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx, time.Second) }()
	deadline := time.Now().Add(10 * time.Second)
	for testutil.ToFloat64(s.Dropped.WithLabelValues("failed")) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if testutil.ToFloat64(s.Dropped.WithLabelValues("failed")) != 2 || testutil.ToFloat64(s.Delivered) != 0 || calls.Load() < 2 {
		t.Errorf("%v failed, %d calls", testutil.ToFloat64(s.Dropped.WithLabelValues("failed")), calls.Load())
	}
}

// A full buffer drops at once and counts: reading the socket never waits.
func TestStoreSinkDropsWhenFull(t *testing.T) {
	s := sink("http://127.0.0.1:1/", 2, time.Millisecond)
	start := time.Now()
	for range 5 {
		s.Offer([]byte("{}"))
	}
	if time.Since(start) > time.Second || testutil.ToFloat64(s.Dropped.WithLabelValues("buffer-full")) != 3 {
		t.Errorf("dropped %v", testutil.ToFloat64(s.Dropped.WithLabelValues("buffer-full")))
	}
}

func TestStoreSinkGivesUpAndCounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer srv.Close()
	s := sink(srv.URL, 10, 50*time.Millisecond)
	s.Offer([]byte("{}"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx, 300*time.Millisecond)
	if testutil.ToFloat64(s.Dropped.WithLabelValues("failed")) != 1 {
		t.Error("not counted")
	}
}

// A store that is down must not hold a stopping sidecar past its last chance,
// whatever RetryFor says, and everything left is counted.
func TestStoppingWithTheStoreDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	s := sink(srv.URL, 1000, time.Hour)
	s.BatchCount = 10
	for range 95 {
		s.Offer([]byte(`{"a":1}`))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx, 300*time.Millisecond) }()
	time.Sleep(50 * time.Millisecond)
	began := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
	if got := testutil.ToFloat64(s.Dropped.WithLabelValues("failed")); got != 95 {
		t.Errorf("failed %v", got)
	}
}

const (
	cleanEvent = `{"version":1,"type":"decision","outcome":"allowed","signals":[]}`
	foundEvent = `{"version":1,"type":"decision","outcome":"allowed","signals":[{"id":"rule-1"}]}`
)

// Only what is worth keeping goes to the store; ordinary events are counted.
func TestStoreSinkSkipsOrdinaryEvents(t *testing.T) {
	s := sink("http://127.0.0.1:1/", 100, time.Millisecond)
	for _, e := range []string{cleanEvent, foundEvent, `{"version":1,"type":"decision","outcome":"allowed","signals":[{"id":"980170"}]}`, `{"version":1,"type":"uninspected","reason":"response-body-off"}`, `{"version":1,"type":"decision","outcome":"blocked","signals":[]}`, `{"version":1,"type":"uninspected","reason":"x"}`, `not json`} {
		s.Offer([]byte(e))
	}
	if len(s.queue) != 4 || testutil.ToFloat64(s.Skipped) != 3 {
		t.Errorf("%d queued, %v skipped", len(s.queue), testutil.ToFloat64(s.Skipped))
	}
	all := sink("http://127.0.0.1:1/", 100, time.Millisecond)
	all.All = true
	all.Offer([]byte(cleanEvent))
	if len(all.queue) != 1 || testutil.ToFloat64(all.Skipped) != 0 {
		t.Errorf("with All: %d queued", len(all.queue))
	}
}

func BenchmarkOrdinary(b *testing.B) {
	e := []byte(cleanEvent)
	for b.Loop() {
		ordinary(e)
	}
}

// See TestKeptAsTheSidecarSays in eventstore: the store reads the same events.
func TestSkippedAsTheStoreSays(t *testing.T) {
	b, err := os.ReadFile("../eventkind/testdata/events.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string          `json:"name"`
		Event json.RawMessage `json:"event"`
		Keep  bool            `json:"keep"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if ordinary(c.Event) == c.Keep {
			t.Errorf("%s: ordinary %v", c.Name, ordinary(c.Event))
		}
	}
}
