package eventship

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/matrixplusio/mxwaf/controlplane/eventkind"
	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
)

// StoreSink delivers events to the event store. Offer never waits: what does
// not fit is dropped and counted, so that a slow store cannot stop the socket
// from being read. A batch is retried until its time is up; when an answer is
// lost, a retried batch is stored twice.
type StoreSink struct {
	URL string
	// Gateway is the gateway the events are of, as namespace.name: the store
	// takes them only from that gateway's certificate.
	Gateway    string
	Client     *http.Client
	MaxEvents  int
	MaxBytes   int64
	Linger     time.Duration
	RetryFor   time.Duration
	BatchBytes int
	BatchCount int
	Log        *slog.Logger
	// All sends ordinary events as well; see eventkind.
	All bool
	// Counts, when set, reports this sidecar's counters with every batch
	// (shipcounts); the store records them under the gateway it proves.
	Counts *Reporter

	Skipped   prometheus.Counter
	Delivered prometheus.Counter
	Dropped   *prometheus.CounterVec

	mu      sync.Mutex
	queue   [][]byte
	bytes   int64
	wake    chan struct{}
	lastLog time.Time
}

// NewStoreMetrics registers the sink's counters.
func (s *StoreSink) NewStoreMetrics(reg prometheus.Registerer) {
	s.wake = make(chan struct{}, 1)
	s.Delivered = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventship_store_delivered_total", Help: "Events the event store took."})
	s.Dropped = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventship_store_dropped_total",
		Help: "Events not delivered to the event store: buffer-full (it is behind), failed (not taken in time, refused ones included: the store refuses a certificate not of the gateway claimed)."}, []string{"reason"})
	s.Skipped = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventship_store_skipped_total", Help: "Ordinary events not sent to the event store: nothing found about the request, or not inspected as the configuration says."})
	reg.MustRegister(s.Delivered, s.Dropped, s.Skipped)
	s.Dropped.WithLabelValues("buffer-full")
	s.Dropped.WithLabelValues("failed")
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "mxwaf_eventship_store_buffered", Help: "Events waiting for the event store."},
		func() float64 { s.mu.Lock(); defer s.mu.Unlock(); return float64(len(s.queue)) }))
}

// ordinary says the event need not be sent. What cannot be read is sent: the
// store decides, and counts it.
func ordinary(event []byte) bool {
	var e struct {
		Version int    `json:"version"`
		Type    string `json:"type"`
		Outcome string `json:"outcome"`
		Reason  string `json:"reason"`
		Status  *int32 `json:"status"`
		Signals []struct {
			ID string `json:"id"`
		} `json:"signals"`
		LeftOut   int32 `json:"signals_left_out"`
		Shortened bool  `json:"shortened"`
	}
	// A later version may say what it found in a way this one does not read.
	if json.Unmarshal(event, &e) != nil || e.Version != 1 {
		return false
	}
	ids := make([]string, len(e.Signals))
	for i, s := range e.Signals {
		ids[i] = s.ID
	}
	return !eventkind.Fields{Type: e.Type, Outcome: e.Outcome, Reason: e.Reason, Status: e.Status != nil, Signals: ids, LeftOut: e.LeftOut, Shorter: e.Shortened}.Security()
}

// Offer copies the event into the buffer, or drops it, or skips it if ordinary.
func (s *StoreSink) Offer(event []byte) {
	if !s.All && ordinary(event) {
		s.Skipped.Inc()
		return
	}
	s.mu.Lock()
	if len(s.queue) >= s.MaxEvents || s.bytes+int64(len(event)) > s.MaxBytes {
		s.mu.Unlock()
		s.Dropped.WithLabelValues("buffer-full").Inc()
		return
	}
	s.queue = append(s.queue, append([]byte(nil), event...))
	s.bytes += int64(len(event))
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *StoreSink) take() (body []byte, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b bytes.Buffer
	for n < len(s.queue) && n < s.BatchCount && b.Len()+len(s.queue[n])+1 <= s.BatchBytes {
		b.Write(s.queue[n])
		b.WriteByte('\n')
		s.bytes -= int64(len(s.queue[n]))
		n++
	}
	s.queue = s.queue[n:]
	if len(s.queue) == 0 {
		s.queue = nil
	}
	return b.Bytes(), n
}

// Run delivers until ctx ends, then what is buffered for as long as last
// allows, all of it together; what that leaves is counted as failed.
func (s *StoreSink) Run(ctx context.Context, last time.Duration) {
	t := time.NewTicker(s.Linger)
	defer t.Stop()
	var pending []byte
	var pendingN int
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-s.wake:
			// Gives a batch the time to fill.
			select {
			case <-time.After(s.Linger):
			case <-ctx.Done():
			}
		}
		for body, n := s.take(); n > 0; body, n = s.take() {
			if !s.deliver(ctx, body, n, s.RetryFor) {
				pending, pendingN = body, n
				break
			}
		}
	}
	end, cancel := context.WithTimeout(context.Background(), last)
	defer cancel()
	if pendingN > 0 && !s.deliver(end, pending, pendingN, last) {
		s.Dropped.WithLabelValues("failed").Add(float64(pendingN))
	}
	for body, n := s.take(); n > 0; body, n = s.take() {
		if !s.deliver(end, body, n, last) {
			s.Dropped.WithLabelValues("failed").Add(float64(n))
		}
	}
}

// deliver says whether the batch is settled: delivered, or counted as failed
// when retryFor is over. False means ctx ended first and nothing is counted.
func (s *StoreSink) deliver(ctx context.Context, body []byte, n int, retryFor time.Duration) bool {
	deadline := time.Now().Add(retryFor)
	wait := 200 * time.Millisecond
	for ctx.Err() == nil {
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := s.post(reqCtx, body)
		cancel()
		if err == nil {
			s.Delivered.Add(float64(n))
			return true
		}
		if ctx.Err() != nil {
			break
		}
		if time.Now().Add(wait).After(deadline) {
			s.Dropped.WithLabelValues("failed").Add(float64(n))
			s.warn("events were not taken by the event store in time", err)
			return true
		}
		s.warn("the event store did not take a batch; retrying", err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
		wait = min(wait*2, 5*time.Second)
	}
	return false
}

func (s *StoreSink) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set(gatewayid.Header, s.Gateway)
	if v := s.Counts.Header(); v != "" {
		req.Header.Set(shipcounts.Header, v)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (s *StoreSink) warn(msg string, err error) {
	s.mu.Lock()
	due := time.Since(s.lastLog) >= logEvery
	if due {
		s.lastLog = time.Now()
	}
	s.mu.Unlock()
	if due {
		s.Log.Warn(msg, "error", err)
	}
}
