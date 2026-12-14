package eventship

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// fakeProducer answers each record with the next error from errs, nil when
// they run out, as the Kafka client's promise would.
type fakeProducer struct {
	mu     sync.Mutex
	values []string
	errs   []error
	ctxs   []context.Context
}

func (f *fakeProducer) TryProduce(ctx context.Context, r *kgo.Record, promise func(*kgo.Record, error)) {
	f.mu.Lock()
	f.ctxs = append(f.ctxs, ctx)
	var err error
	if len(f.errs) > 0 {
		err, f.errs = f.errs[0], f.errs[1:]
	}
	if err == nil {
		f.values = append(f.values, string(r.Value))
	}
	f.mu.Unlock()
	promise(r, err)
}

// socketPath is short: a unix socket path is limited to about 100 bytes,
// which a test's temporary directory can exceed.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("MXWAF_SHORT_TMP"), "es")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "e.sock")
	// Failed rather than skipped: a skipped test reads as a passed one.
	if len(p) > 100 {
		t.Fatalf("temporary path %s too long for a unix socket; set MXWAF_SHORT_TMP to a short directory", p)
	}
	return p
}

func TestShipping(t *testing.T) {
	path := socketPath(t)
	conn, err := Listen(path, -1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode %v", fi.Mode().Perm())
	}
	p := &fakeProducer{errs: []error{nil, kgo.ErrMaxBuffered, errors.New("broker said no")}}
	reg := prometheus.NewRegistry()
	s := &Shipper{Conn: conn, Producer: p, Metrics: NewMetrics(reg), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	send, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{`{"id":1}`, `{"id":2}`, `{"id":3}`, `not json`, `[1]`, "{\"a\":\"\xff\"}",
		`{"a":` + strings.Repeat(`{"a":`, 40) + `1` + strings.Repeat(`}`, 41), `{"id":4}`, `{"id":` + strings.Repeat("9", MaxDatagram) + `}`} {
		if _, err := send.Write([]byte(d)); err != nil && !strings.Contains(err.Error(), "message too long") {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for testutil.ToFloat64(s.Metrics.Received) < 8 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.values, " "); got != `{"id":1} {"id":4}` {
		t.Errorf("delivered %s", got)
	}
	for reason, want := range map[string]float64{"invalid": 4, "buffer-full": 1, "failed": 1} {
		if got := testutil.ToFloat64(s.Metrics.Dropped.WithLabelValues(reason)); got < want {
			t.Errorf("%s: %v, want %v", reason, got, want)
		}
	}
	// Stopping must not cancel what is buffered: the client would fail it
	// at once instead of flushing it.
	for _, c := range p.ctxs {
		if c.Err() != nil {
			t.Fatal("records were handed over with the context stopping cancels")
		}
	}
	if testutil.ToFloat64(s.Metrics.Delivered) != 2 {
		t.Errorf("delivered count %v", testutil.ToFloat64(s.Metrics.Delivered))
	}
}

// A socket left behind is replaced; any other file is not touched.
func TestRecreatedTopicNeedsLastingErrors(t *testing.T) {
	s := &Shipper{}
	t0 := time.Unix(1000, 0)
	if s.topicLooksRecreated(t0) || s.topicLooksRecreated(t0.Add(9*time.Second)) {
		t.Error("purged too early")
	}
	if !s.topicLooksRecreated(t0.Add(10 * time.Second)) {
		t.Error("not purged after the wait")
	}
	if s.topicLooksRecreated(t0.Add(11*time.Second)) || s.topicLooksRecreated(t0.Add(20*time.Second)) {
		t.Error("the wait did not start over")
	}
	s = &Shipper{}
	s.topicLooksRecreated(t0)
	if s.topicLooksRecreated(t0.Add(recreatedGap + time.Second)) {
		t.Error("a long gap did not start the run over")
	}
}

func TestOtherFailureEndsTheWaitForARecreatedTopic(t *testing.T) {
	calls := make(chan struct{}, 8)
	s := &Shipper{Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TopicRecreated: func() { calls <- struct{}{} }}
	s.done(nil, kerr.UnknownTopicID)
	s.unknownSince = s.unknownSince.Add(-time.Hour)
	s.done(nil, errors.New("another failure"))
	s.done(nil, kerr.UnknownTopicID)
	select {
	case <-calls:
		t.Fatal("purged though something else failed in between")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestOnePurgeAtATime(t *testing.T) {
	calls, release := make(chan struct{}, 8), make(chan struct{})
	s := &Shipper{Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TopicRecreated: func() { calls <- struct{}{}; <-release }}
	fire := func() {
		s.unknownSince, s.unknownLast = time.Now().Add(-time.Minute), time.Now()
		s.done(nil, kerr.UnknownTopicID)
	}
	fire()
	<-calls
	fire()
	select {
	case <-calls:
		t.Fatal("a second purge while one is running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for s.purging.Load() {
		time.Sleep(time.Millisecond)
	}
	fire()
	<-calls
}

func TestPurgeIsCountedAndAlwaysLogged(t *testing.T) {
	var out strings.Builder
	s := &Shipper{Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(&out, nil)),
		TopicRecreated: func() {}, Buffered: func() int64 { return 7 }, BufferedBytes: func() int64 { return 70 }}
	s.failures.due("anything")
	s.unknownSince, s.unknownLast = time.Now().Add(-time.Minute), time.Now()
	s.done(nil, kerr.UnknownTopicID)
	if got := testutil.ToFloat64(s.Metrics.TopicPurges); got != 1 {
		t.Errorf("purges = %v", got)
	}
	if !strings.Contains(out.String(), "records=7") || !strings.Contains(out.String(), "bytes=70") {
		t.Errorf("log: %s", out.String())
	}
}

func TestKafkaLoggerLimitsByKindOfError(t *testing.T) {
	var out strings.Builder
	l := &KafkaLogger{Out: slog.New(slog.NewTextHandler(&out, nil))}
	l.Log(kgo.LogLevelWarn, "m", "err", kerr.UnknownTopicID)
	l.Log(kgo.LogLevelWarn, "m", "err", kerr.SaslAuthenticationFailed)
	l.Log(kgo.LogLevelWarn, "m", "err", kerr.SaslAuthenticationFailed)
	if got := strings.Count(out.String(), "\n"); got != 2 {
		t.Errorf("%d lines: %s", got, out.String())
	}
}

func TestShipperLimitsByKindOfError(t *testing.T) {
	var out strings.Builder
	s := &Shipper{Log: slog.New(slog.NewTextHandler(&out, nil))}
	s.warn("m", kerr.UnknownTopicID)
	s.warn("m", errors.New("other"))
	s.warn("m", errors.New("other again"))
	if got := strings.Count(out.String(), "\n"); got != 2 {
		t.Errorf("%d lines: %s", got, out.String())
	}
}

func TestListenRefusesARelativePath(t *testing.T) {
	if _, err := Listen("e.sock", -1, 0); err == nil {
		t.Error("a relative path was accepted")
	}
}

func TestListenRefusesAnOpenParent(t *testing.T) {
	path := socketPath(t)
	open := filepath.Join(filepath.Dir(path), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(open, "d", "e.sock"), -1, 0); err == nil || !strings.Contains(err.Error(), "not sticky") {
		t.Errorf("open parent: %v", err)
	}
	if err := os.Chmod(open, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	conn, err := Listen(filepath.Join(open, "d", "e.sock"), -1, 0)
	if err != nil {
		t.Fatalf("sticky parent: %v", err)
	}
	conn.Close()
}

func TestDeliveryEndsTheWaitForARecreatedTopic(t *testing.T) {
	calls := make(chan struct{}, 8)
	s := &Shipper{Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TopicRecreated: func() { calls <- struct{}{} }}
	s.done(nil, kerr.UnknownTopicID)
	s.unknownSince = s.unknownSince.Add(-time.Hour)
	s.done(nil, nil)
	s.done(nil, kerr.UnknownTopicID)
	select {
	case <-calls:
		t.Fatal("purged though an event was delivered in between")
	case <-time.After(100 * time.Millisecond):
	}
	if got := testutil.ToFloat64(s.Metrics.Dropped.WithLabelValues("failed")); got != 2 {
		t.Errorf("failed = %v", got)
	}
}

func TestFullBufferIsNotProgress(t *testing.T) {
	s := &Shipper{Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.done(nil, kgo.ErrMaxBuffered)
	if s.settled.Load() != 0 {
		t.Error("an event refused at the buffer counted as settled")
	}
	s.done(nil, errors.New("failed"))
	if s.settled.Load() != 1 {
		t.Error("a failed event did not count as settled")
	}
}

func TestKafkaLoggerKeepsNamedValuesOnly(t *testing.T) {
	var out strings.Builder
	l := &KafkaLogger{Out: slog.New(slog.NewTextHandler(&out, nil))}
	l.Log(kgo.LogLevelWarn, "m", "err", "why", "record", "secret-content")
	l.Log(kgo.LogLevelWarn, "m", "err", "again")
	l.Log(kgo.LogLevelInfo, "n")
	got := out.String()
	if !strings.Contains(got, "why") || strings.Contains(got, "secret-content") || strings.Contains(got, "again") || strings.Contains(got, "client: n") {
		t.Errorf("log: %s", got)
	}
}

func TestStalledOnlyWithoutProgress(t *testing.T) {
	s := &Shipper{StallAfter: 20 * time.Second}
	t0 := time.Unix(1000, 0)
	if s.stalled(t0, 5) || s.stalled(t0.Add(19*time.Second), 5) {
		t.Error("stalled too early")
	}
	if !s.stalled(t0.Add(20*time.Second), 5) {
		t.Error("not stalled after StallAfter")
	}
	s.settled.Add(1)
	if s.stalled(t0.Add(21*time.Second), 5) {
		t.Error("stalled though an event settled")
	}
	if s.stalled(t0.Add(22*time.Second), 5) || s.stalled(t0.Add(41*time.Second), 5) {
		t.Error("the wait did not start over")
	}
	if !s.stalled(t0.Add(42*time.Second), 5) {
		t.Error("not stalled again")
	}
	if s.stalled(t0.Add(50*time.Second), 0) || s.stalled(t0.Add(51*time.Second), 5) {
		t.Error("stalled though nothing was buffered")
	}
}

func TestListenReplacesOnlySockets(t *testing.T) {
	path := socketPath(t)
	c, err := Listen(path, -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, -1, 0); err == nil {
		t.Fatal("a socket in use was taken over")
	}
	c.Close()
	c, err = Listen(path, -1, 0)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	c.Close()
	os.Remove(path)
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, -1, 0); err == nil {
		t.Fatal("a regular file was replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Error("the file was changed")
	}
}

// The socket's directory is made the receiver's alone to write, whatever
// the umask; one that is a link, or someone else's, is refused.
func TestListenMakesItsDirectory(t *testing.T) {
	base := filepath.Dir(socketPath(t))
	// As a memory emptyDir is.
	if err := os.Chmod(base, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o002)
	defer syscall.Umask(old)
	path := filepath.Join(base, "ev", "e.sock")
	c, err := Listen(path, os.Getgid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("directory mode %v %v", fi.Mode(), err)
	}
	// An existing one of its own with a looser mode is tightened.
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	c, err = Listen(path, -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if fi, _ := os.Lstat(filepath.Dir(path)); fi.Mode().Perm() != 0o750 {
		t.Errorf("not tightened: %v", fi.Mode())
	}

	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(base, "link", "e.sock"), -1, 0); err == nil {
		t.Error("a linked directory was used")
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o700 {
		t.Errorf("the link's target was changed: %v", fi.Mode())
	}
	if os.Geteuid() != 0 {
		// Someone else's: the root directory is, for anyone not root.
		if err := socketDir("/", -1); err == nil {
			t.Error("a directory owned by another user was taken over")
		}
	}
}

// What the store's filter skips still goes to Kafka: that output stays whole,
// as it is the way to keep everything.
func TestKafkaGetsWhatTheStoreSkips(t *testing.T) {
	path := socketPath(t)
	conn, err := Listen(path, -1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProducer{}
	store := sink("http://127.0.0.1:1/", 100, time.Millisecond)
	s := &Shipper{Conn: conn, Producer: p, Store: store, Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	send, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{cleanEvent, foundEvent, cleanEvent} {
		if _, err := send.Write([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for testutil.ToFloat64(s.Metrics.Received) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.values, " "); got != cleanEvent+" "+foundEvent+" "+cleanEvent {
		t.Errorf("Kafka got %s", got)
	}
	if len(store.queue) != 1 || testutil.ToFloat64(store.Skipped) != 2 {
		t.Errorf("store: %d queued, %v skipped", len(store.queue), testutil.ToFloat64(store.Skipped))
	}
}
