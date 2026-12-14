// Package eventship carries the WAF module's decision events
// (docs/design/events.md) from a unix datagram socket to Kafka.
//
// The module sends each event as one datagram and never waits: when this
// side is gone or behind, it drops the event and counts it. From here on
// delivery is at least once: Kafka's client retries until a record is
// acknowledged or its delivery timeout passes, and a record it cannot take
// because its buffer is full is dropped and counted, never waited for, so
// that a slow Kafka cannot stop this side from reading the socket.
package eventship

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/sys/unix"
)

// MaxDatagram is the largest event accepted, as the module bounds them.
const MaxDatagram = 65507

// Producer is the part of the Kafka client used here.
type Producer interface {
	TryProduce(ctx context.Context, r *kgo.Record, promise func(*kgo.Record, error))
}

// Metrics count what happened to the events received.
type Metrics struct {
	Received  prometheus.Counter
	Delivered prometheus.Counter
	Dropped   *prometheus.CounterVec
	// TopicPurges counts topics cleared from the client as recreated.
	TopicPurges prometheus.Counter
}

// NewMetrics registers the counters with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Received: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventship_received_total", Help: "Events received from the WAF module."}),
		Delivered: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventship_delivered_total",
			Help: "Events Kafka acknowledged."}),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_eventship_dropped_total",
			Help: "Events not delivered: invalid (not one JSON object), buffer-full (Kafka is behind), failed (Kafka refused or the delivery timed out)."},
			[]string{"reason"}),
		TopicPurges: prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_eventship_topic_purges_total",
			Help: "Times the topic was cleared from the Kafka client as deleted and recreated; what was buffered for it is lost."}),
	}
	reg.MustRegister(m.Received, m.Delivered, m.Dropped, m.TopicPurges)
	for _, r := range []string{"invalid", "buffer-full", "failed"} {
		m.Dropped.WithLabelValues(r)
	}
	return m
}

// Listen binds the datagram socket at path. A socket left by an earlier run
// is removed first; anything else at that path is not, and is an error:
// the path is configuration, and removing a file that happened to be there
// would be a surprise. The socket is made readable and writable by its
// group, which the gateway's container shares; gid -1 keeps the process's.
// Its directory is made, or taken over, first: see socketDir.
func Listen(path string, gid int, readBuffer int) (*net.UnixConn, error) {
	// A relative path would land wherever the process was started.
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s is not an absolute path", path)
	}
	if err := socketDir(filepath.Dir(path), gid); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		// Only a socket nobody listens on is replaced: another instance's
		// would be taken from it silently. Connection refused is the one
		// answer that says so; any other leaves the question open.
		c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
		if err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use by another listener", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%s may be in use: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Bound by path, not through the directory's descriptor: Go has no bindat,
	// and /proc/self/fd paths are Linux-only. socketDir has made the directory
	// writable by this process alone, and the sticky memory emptyDir above it
	// keeps the gateway's user from renaming it.
	// Created 0660 by the umask: no moment exists when others could connect.
	old := syscall.Umask(0o117)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	// Lchown: a link put in the socket's place since the bind must not
	// pass the change on to whatever it points at.
	if gid >= 0 {
		if err := os.Lchown(path, -1, gid); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if readBuffer > 0 {
		// Does not deepen the queue on Linux: measured, a unix datagram queue
		// stops at net.unix.max_dgram_qlen + 1 and the sender's SO_SNDBUF,
		// whatever this says. Other systems may heed it.
		_ = conn.SetReadBuffer(readBuffer)
	}
	return conn, nil
}

// socketDir makes dir this process's alone to write, with group gid able
// to enter it. The WAF module sends only to a socket whose directory its
// group and others cannot write: whoever could replace the socket would
// receive the events, which may quote requests. A pod's shared emptyDir is
// open to all (0777 on disk and not sticky, which is refused below; 1777 in
// memory), so the socket goes in a directory of its own inside it. The mode is
// set explicitly, not left to the umask (002 would make it 0775). An
// existing directory is taken over only when this process owns it and it
// is no link; one someone else owns may hold their files.
func socketDir(dir string, gid int) error {
	err := os.Mkdir(dir, 0o700) // 0700 until group and mode are set
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// Through a descriptor opened without following links, so that a link
	// put in the directory's place passes nothing on to what it points at.
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s is not a directory: %w", dir, err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not this process's: the socket's directory must be writable by the receiver alone", dir)
	}
	// Whoever may write the parent, without its sticky bit stopping them,
	// could move this directory aside and put their own in its place; so
	// could its owner. ".." from the descriptor is the parent of the directory
	// that was opened, not of whatever the path names by now.
	var up unix.Stat_t
	if err := unix.Fstatat(fd, "..", &up, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("the directory above %s: %w", dir, err)
	}
	if int(up.Uid) != os.Geteuid() && up.Uid != 0 {
		return fmt.Errorf("the directory above %s belongs to neither this process nor root", dir)
	}
	if up.Mode&0o022 != 0 && up.Mode&unix.S_ISVTX == 0 {
		return fmt.Errorf("the directory above %s is writable by others and not sticky: use a memory emptyDir, whose root is sticky, or a tighter parent", dir)
	}
	if gid >= 0 {
		if err := syscall.Fchown(fd, -1, gid); err != nil {
			return fmt.Errorf("giving %s to group %d: %w", dir, gid, err)
		}
	}
	return syscall.Fchmod(fd, 0o750)
}

// Shipper reads events from Conn and hands them to Producer.
type Shipper struct {
	Conn     *net.UnixConn
	Producer Producer
	// Store, if set, also gets the events it keeps; Producer may then be nil,
	// and if not it gets all of them whatever Store does with them.
	Store   *StoreSink
	Metrics *Metrics
	Log     *slog.Logger
	// TopicRecreated is called, not on the delivery path, when the topic
	// looks deleted and created again: nothing but UNKNOWN_TOPIC_ID for
	// recreatedAfter. The Kafka client keeps failing such a topic until it
	// is purged, so without this events are lost until a restart. The wait
	// is there because the client fails records with the same error when a
	// broker keeps answering so in passing (kgo sink.go, bumpRepeatedLoadErr)
	// as when it has given the topic up (recBuf.abandon), and a purge fails
	// all that is buffered; events during the wait are lost when it is real.
	TopicRecreated func()
	// Buffered says how many events wait for Kafka. While no broker can be
	// reached the client neither fails nor delivers them, measured well past
	// the delivery timeout, so nothing else would tell. With StallAfter, the
	// wait is logged once it has gone on that long.
	Buffered func() int64
	// BufferedBytes goes with Buffered in the warning about a purge.
	BufferedBytes func() int64
	StallAfter    time.Duration

	// failures keeps them from flooding the log while Kafka is down:
	// the count is in the metrics.
	failures       logLimiter
	lastFullLog    atomic.Int64
	lastInvalidLog atomic.Int64
	// unknownSince and unknownLast bound the run of UNKNOWN_TOPIC_ID; touched
	// by done alone.
	unknownSince, unknownLast time.Time
	// purging keeps one purge at a time: it waits on the client.
	purging atomic.Bool
	// settled counts events that entered the client's buffer and left it,
	// either way. An event refused at a full buffer says nothing of Kafka.
	settled atomic.Int64
	// Used by the watching goroutine alone.
	seenSettled  int64
	stalledSince time.Time
}

const (
	logEvery       = 10 * time.Second
	recreatedAfter = 10 * time.Second
	// A longer gap starts the run over: by then the client has refreshed its
	// metadata (every 5 minutes by default) and a passing answer is over.
	recreatedGap = 5 * time.Minute
)

// Run reads until ctx ends or the socket fails. Nothing on the reading path
// waits for Kafka: an event is checked and handed to the client's buffer,
// or dropped when the buffer is full.
func (s *Shipper) Run(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		s.Conn.Close()
	}()
	if s.Buffered != nil && s.StallAfter > 0 {
		go func() {
			t := time.NewTicker(logEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-t.C:
					if n := s.Buffered(); s.stalled(now, n) {
						s.Log.Warn("events wait for Kafka and none is being delivered; is a broker reachable?", "buffered", n, "since", s.stalledSince)
					}
				}
			}
		}()
	}
	// One byte more than accepted, to tell an event that was cut short.
	buf := make([]byte, MaxDatagram+1)
	for {
		n, _, err := s.Conn.ReadFromUnix(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.Metrics.Received.Inc()
		value := buf[:n]
		// One JSON object per event, as the module writes them: ASCII-safe
		// UTF-8, shallow. Anything else is not the module's, and could
		// break a strict or recursive reader downstream.
		if n > MaxDatagram || len(value) == 0 || value[0] != '{' || !utf8.Valid(value) || tooDeep(value) || !json.Valid(value) {
			s.Metrics.Dropped.WithLabelValues("invalid").Inc()
			// The size only: what was sent is not the module's and is not
			// to be repeated.
			if due(&s.lastInvalidLog) {
				s.Log.Warn("a datagram that is not an event was dropped; something other than the WAF module writes to the socket", "bytes", n)
			}
			continue
		}
		if s.Store != nil {
			s.Store.Offer(value)
		}
		if s.Producer == nil {
			continue
		}
		rec := &kgo.Record{Value: append([]byte(nil), value...)}
		// Not ctx: the client fails at once every buffered record whose
		// context is done, and stopping cancels ctx; the delivery timeout
		// and the final flush bound them instead.
		s.Producer.TryProduce(context.Background(), rec, s.done)
	}
}

// maxDepth bounds nesting; the module's events are a few levels deep.
const maxDepth = 32

// tooDeep reports nesting beyond maxDepth, outside strings, without parsing.
func tooDeep(b []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range b {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > maxDepth {
				return true
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return false
}

// stalled reports events waiting with none settled for StallAfter.
func (s *Shipper) stalled(now time.Time, buffered int64) bool {
	settled := s.settled.Load()
	if buffered == 0 || settled != s.seenSettled {
		s.seenSettled, s.stalledSince = settled, time.Time{}
		return false
	}
	if s.stalledSince.IsZero() {
		s.stalledSince = now
	}
	return now.Sub(s.stalledSince) >= s.StallAfter
}

// done is called once per record, serially, and must not block.
func (s *Shipper) done(_ *kgo.Record, err error) {
	if !errors.Is(err, kgo.ErrMaxBuffered) {
		s.settled.Add(1)
	}
	switch {
	case err == nil:
		s.unknownSince = time.Time{}
		s.Metrics.Delivered.Inc()
	case errors.Is(err, kgo.ErrMaxBuffered):
		// Kafka did not answer this one: the run goes on.
		s.Metrics.Dropped.WithLabelValues("buffer-full").Inc()
		if due(&s.lastFullLog) {
			s.Log.Warn("events are dropped: the buffer for Kafka is full; see mxwaf_eventship_dropped_total", "error", err)
		}
	default:
		s.Metrics.Dropped.WithLabelValues("failed").Inc()
		s.warn("events are not being delivered; see mxwaf_eventship_dropped_total", err)
		if !errors.Is(err, kerr.UnknownTopicID) {
			s.unknownSince = time.Time{}
		} else if s.TopicRecreated != nil && s.topicLooksRecreated(time.Now()) && s.purging.CompareAndSwap(false, true) {
			// Purging waits on the client, which is calling this.
			// Not limited as other warnings are: it loses what is buffered.
			s.Metrics.TopicPurges.Inc()
			attrs := []any{"error", err}
			if s.Buffered != nil && s.BufferedBytes != nil {
				attrs = append(attrs, "records", s.Buffered(), "bytes", s.BufferedBytes())
			}
			s.Log.Warn("clearing the topic from the Kafka client: it looks deleted and recreated; what is buffered is lost", attrs...)
			go func() {
				defer s.purging.Store(false)
				s.TopicRecreated()
			}()
		}
	}
}

// topicLooksRecreated reports a run of UNKNOWN_TOPIC_ID, with nothing else
// and no long gap, that has lasted recreatedAfter, and starts it over.
func (s *Shipper) topicLooksRecreated(now time.Time) bool {
	gap := now.Sub(s.unknownLast)
	s.unknownLast = now
	if s.unknownSince.IsZero() || gap > recreatedGap {
		s.unknownSince = now
		return false
	}
	if now.Sub(s.unknownSince) < recreatedAfter {
		return false
	}
	s.unknownSince = time.Time{}
	return true
}

// due reports whether logEvery has passed since last, and marks it.
func due(last *atomic.Int64) bool {
	now := time.Now().UnixNano()
	l := last.Load()
	return now-l >= int64(logEvery) && last.CompareAndSwap(l, now)
}

// warn logs at most once every logEvery for each kind of error. The error
// says why, never what: records hold request content.
func (s *Shipper) warn(msg string, err error) {
	if s.failures.due(msg + "|" + kindOf(err)) {
		s.Log.Warn(msg, "error", err)
	}
}

// logLimiter allows one line per key every logEvery.
type logLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *logLimiter) due(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if t, ok := l.last[key]; ok && now.Sub(t) < logEvery {
		return false
	}
	// Keys come from a broker's ids and errors: bounded, but not by us.
	if l.last == nil || len(l.last) >= 1024 {
		l.last = map[string]time.Time{}
	}
	l.last[key] = now
	return true
}

// kindOf keeps one sort of failure from hiding another: a Kafka error by its
// name, any other by its type. Never its text, which holds addresses.
func kindOf(err error) string {
	var ke *kerr.Error
	if errors.As(err, &ke) {
		return ke.Message
	}
	return fmt.Sprintf("%T", err)
}

// KafkaLogger gives the Kafka client's warnings to the log, each message at
// most once every logEvery, and of their values only the ones named here.
// As of franz-go v1.22.2 none of its warnings or errors holds a record, but
// a client upgrade should not be able to put request content in the log.
type KafkaLogger struct {
	Out *slog.Logger

	limiter logLimiter
}

// Level implements kgo.Logger.
func (l *KafkaLogger) Level() kgo.LogLevel { return kgo.LogLevelWarn }

// Log implements kgo.Logger.
func (l *KafkaLogger) Log(level kgo.LogLevel, msg string, keyvals ...any) {
	if level > kgo.LogLevelWarn {
		return
	}
	key := msg
	var attrs []any
	for i := 0; i+1 < len(keyvals); i += 2 {
		switch k, _ := keyvals[i].(string); k {
		case "err", "broker", "topic", "addr":
			attrs = append(attrs, k, fmt.Sprint(keyvals[i+1]))
			if err, ok := keyvals[i+1].(error); ok {
				key += "|" + kindOf(err)
			} else if k == "broker" {
				key += "|" + fmt.Sprint(keyvals[i+1])
			}
		}
	}
	if !l.limiter.due(key) {
		return
	}
	l.Out.Warn("kafka client: "+msg, attrs...)
}
