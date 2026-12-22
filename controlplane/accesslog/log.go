package accesslog

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/retention"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// DefaultDir is where a host keeps the access log.
const DefaultDir = "/var/lib/mxwaf/access-log"

const (
	defaultQueue = 10000
	// maxSegment is where a file is split; a quarter of the size bound at
	// most, so that the file being written is never alone over it.
	maxSegment = 64 << 20
	// cleanEvery is how often age and size are enforced and the settings
	// read again; between rounds only a write past the bound starts one.
	cleanEvery = time.Minute
	flushEvery = time.Second
	// roomEvery spaces the rounds a full log starts, so that a log kept full
	// does not list its directory at every line.
	roomEvery  = time.Second
	maxSegNo   = 9999
	bufferSize = 64 << 10
)

// Reasons an entry is not kept, as the metric names them.
const (
	DropOff        = "off"
	DropQueueFull  = "queue-full"
	DropFull       = "full"
	DropWriteError = "write-error"
)

var (
	droppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_access_log_dropped_total",
		Help: "Access log entries not kept, by reason: off (turned off), queue-full (arriving faster than written), full (the size bound reached with nothing old enough left to delete), write-error.",
	}, []string{"reason"})
	writtenTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mxwaf_access_log_written_total",
		Help: "Access log entries written.",
	})
)

func init() { metrics.Registry.MustRegister(droppedTotal, writtenTotal) }

// Config is what a Log is made from.
type Config struct {
	// Dir is a directory of the control plane's own; made 0700 if missing.
	Dir string
	// Settings, read at each round, gives the retention settings, false
	// when they cannot be read: nothing is then deleted, and the settings
	// last read stay. Nil uses the defaults.
	Settings func() (retention.Settings, bool)
	Log      *slog.Logger
	// RegionFile is the region database (geoip.DBFile) clients are placed
	// with, read again at each round; empty places none.
	RegionFile string
	// For tests: the queue's length, a segment's size, the clock, the most
	// an export writes.
	Queue          int
	Segment        int64
	Now            func() time.Time
	ExportMaxBytes int64
	// FreeBytes gives what the directory's file system has free for this
	// service; nil asks the file system (statfs).
	FreeBytes func(dir string) (int64, error)
}

// The size bound in effect is the setting's, or half of what the log could
// take of its file system (its own files and what is free), whichever is
// less: the log never fills the disk the account and event databases share,
// whatever it is set to. Not below minLimit, a segment's worth.
const minLimit = 1 << 20

// Why the bound in effect is what it is.
const (
	LimitedBySetting = "setting"
	LimitedByDisk    = "disk"
)

func statfsFree(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	free := uint64(st.Bavail) * uint64(st.Bsize)
	if free > 1<<62 {
		free = 1 << 62
	}
	return int64(free), nil
}

// Log receives entries, writes them and keeps the directory within bounds.
type Log struct {
	cfg   Config
	queue chan Entry
	on    atomic.Bool
	// view is what entries are made with: the settings, swapped whole.
	view   atomic.Pointer[view]
	region *traffic.MMDB

	written atomic.Uint64
	dropped [4]atomic.Uint64

	mu    sync.Mutex
	usage usage

	searches chan struct{}
	// Search's bounds; tests lower them.
	scanBudget  int64
	scanTimeout time.Duration

	// The writer's own, touched by Run's goroutine alone.
	set      retention.AccessLog
	f        *os.File
	w        *bufio.Writer
	name     string
	hour     time.Time
	seg      int
	size     int64
	pending  int
	total    int64
	measured bool
	lastRoom time.Time
	bySizeAt time.Time
	// limit is the size bound in effect, set at each round (limitOf).
	limit  int64
	warned map[string]time.Time

	exports      chan struct{}
	exportBounds exportBounds
}

// usage is what the last round measured.
type usage struct {
	ok         bool
	bytes      int64
	files      int
	oldest     time.Time
	measuredAt time.Time
	// bySize: the size bound, not the age, is what limits the log.
	bySize bool
	// limit is the size bound in effect, limitedBy why; free what the file
	// system had free, -1 when unknown.
	limit     int64
	limitedBy string
	free      int64
}

// New prepares the directory and returns a Log that writes once Run runs.
func New(cfg Config) (*Log, error) {
	if cfg.Dir == "" || !filepath.IsAbs(cfg.Dir) || filepath.Clean(cfg.Dir) != cfg.Dir {
		return nil, errors.New("the access log directory is an absolute, clean path")
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", cfg.Dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s must belong to this service's user", cfg.Dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(cfg.Dir, 0o700); err != nil {
			return nil, err
		}
	}
	if cfg.Queue <= 0 {
		cfg.Queue = defaultQueue
	}
	if cfg.Segment <= 0 {
		cfg.Segment = maxSegment
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.FreeBytes == nil {
		cfg.FreeBytes = statfsFree
	}
	l := &Log{cfg: cfg, queue: make(chan Entry, cfg.Queue), searches: make(chan struct{}, maxSearches),
		scanBudget: defaultScanBudget, scanTimeout: defaultScanTimeout,
		set: retention.Settings{}.AccessLog(), warned: map[string]time.Time{}, exports: make(chan struct{}, 1)}
	l.on.Store(true)
	l.exportBounds = exportBounds{maxBytes: MaxExportBytes, timeout: exportTimeout}
	if cfg.ExportMaxBytes > 0 {
		l.exportBounds.maxBytes = cfg.ExportMaxBytes
	}
	l.SetSettings(Settings{})
	if cfg.RegionFile != "" {
		l.region = traffic.NewMMDB(cfg.RegionFile)
	}
	if err := l.cleanExports(); err != nil {
		return nil, err
	}
	return l, nil
}

// SetSettings puts settings in effect for the entries received from now on.
func (l *Log) SetSettings(s Settings) {
	v := &view{mode: s.Mode(), redact: newRedactor(s.Redact), headers: slices.Clone(s.Headers)}
	if l.region != nil {
		v.region = l.region
	}
	l.view.Store(v)
}

// reloadRegion reads the region database again when it changed. Failing,
// the one in use stays: a country is a convenience.
func (l *Log) reloadRegion() {
	if l.region == nil {
		return
	}
	if _, err := l.region.Reload(); err != nil {
		l.warn("region", "the region database cannot be read; countries stay as they were", err)
	}
}

// Dir is where the files are.
func (l *Log) Dir() string { return l.cfg.Dir }

// Receive takes a gateway's entries; the gateway is the one its client
// certificate is of. It never waits: what the writer cannot take now is
// dropped and counted.
func (l *Log) Receive(gateway string, entries []*datav3.HTTPAccessLogEntry) {
	if !l.on.Load() {
		l.drop(DropOff, len(entries))
		return
	}
	now := l.cfg.Now()
	v := l.view.Load()
	for i, e := range entries {
		select {
		case l.queue <- entryOf(gateway, e, now, v):
		default:
			l.drop(DropQueueFull, len(entries)-i)
			return
		}
	}
}

func (l *Log) drop(reason string, n int) {
	if n <= 0 {
		return
	}
	droppedTotal.WithLabelValues(reason).Add(float64(n))
	l.dropped[reasonIndex(reason)].Add(uint64(n))
}

func reasonIndex(reason string) int {
	switch reason {
	case DropOff:
		return 0
	case DropQueueFull:
		return 1
	case DropFull:
		return 2
	}
	return 3
}

// Run writes until ctx ends, then writes what is queued and closes.
func (l *Log) Run(ctx context.Context) {
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	clean := time.NewTicker(cleanEvery)
	defer clean.Stop()
	l.reloadRegion()
	l.clean()
	for {
		select {
		case <-ctx.Done():
		drain:
			for {
				select {
				case e := <-l.queue:
					l.write(e)
				default:
					break drain
				}
			}
			l.closeFile()
			return
		case e := <-l.queue:
			l.write(e)
		case <-flush.C:
			l.flush()
		case <-clean.C:
			l.reloadRegion()
			l.clean()
		}
	}
}

// segmentLimit is where the file being written is split.
func (l *Log) segmentLimit() int64 {
	return min(l.cfg.Segment, l.maxBytes()/4)
}

// maxBytes is the size bound in effect: the setting's until a round has
// weighed it against the disk.
func (l *Log) maxBytes() int64 {
	if l.limit > 0 {
		return min(l.limit, l.set.MaxBytes)
	}
	return l.set.MaxBytes
}

// limitOf weighs the setting against the file system the log holds total
// bytes of: free is -1 when unknown, and the setting then holds.
func (l *Log) limitOf(total int64) (limit int64, by string, free int64) {
	free, err := l.cfg.FreeBytes(l.cfg.Dir)
	if err != nil {
		l.warn("statfs", "the access log's file system cannot be measured; its size bound is the setting's", err)
		return l.set.MaxBytes, LimitedBySetting, -1
	}
	if d := max((free+total)/2, minLimit); d < l.set.MaxBytes {
		return d, LimitedByDisk, free
	}
	return l.set.MaxBytes, LimitedBySetting, free
}

func (l *Log) write(e Entry) {
	if !l.set.On {
		l.drop(DropOff, 1)
		return
	}
	b, err := encodeLine(e)
	if err != nil {
		l.drop(DropWriteError, 1)
		return
	}
	n := int64(len(b))
	hour := l.cfg.Now().UTC().Truncate(time.Hour)
	// A line longer than a segment still goes in an empty one.
	if full := l.f != nil && l.size > 0 && l.size+n > l.segmentLimit(); l.f == nil || !hour.Equal(l.hour) || full {
		if err := l.open(hour, full); err != nil {
			l.warn("open", "the access log file cannot be opened; entries are dropped", err)
			l.drop(DropWriteError, 1)
			return
		}
	}
	if l.total+n > l.maxBytes() && !l.makeRoom(n) {
		l.drop(DropFull, 1)
		return
	}
	if _, err := l.w.Write(b); err != nil {
		l.writeFailed(err, 1)
		return
	}
	l.size += n
	l.total += n
	l.pending++
}

// makeRoom runs a round early, at most once a second: true when the line
// then fits. The round deletes the oldest files, so this only fails when
// more than a segment came within the second, or nothing is left to delete.
func (l *Log) makeRoom(n int64) bool {
	now := l.cfg.Now()
	if now.Sub(l.lastRoom) < roomEvery {
		return false
	}
	l.lastRoom = now
	l.clean()
	return l.measured && l.total+n <= l.maxBytes()
}

func (l *Log) flush() {
	if l.w == nil || l.pending == 0 {
		return
	}
	if err := l.w.Flush(); err != nil {
		l.writeFailed(err, 0)
		return
	}
	written := l.pending
	l.pending = 0
	writtenTotal.Add(float64(written))
	l.written.Add(uint64(written))
}

// writeFailed drops what the buffer held and the line given, and closes
// the file: the next line opens it again.
func (l *Log) writeFailed(err error, extra int) {
	l.warn("write", "writing the access log failed; entries are dropped", err)
	l.drop(DropWriteError, l.pending+extra)
	l.pending = 0
	if l.f != nil {
		_ = l.f.Close()
	}
	l.f, l.w = nil, nil
	// What was counted but not written is measured again at the next round.
	l.measured = false
}

func (l *Log) closeFile() {
	l.flush()
	if l.f != nil {
		if err := l.f.Close(); err != nil {
			l.warn("close", "closing the access log file failed", err)
		}
	}
	l.f, l.w = nil, nil
}

// open starts the segment for hour: after the one just filled when next,
// else the same hour's last one if it has room (a restart within the hour,
// or a write failed: the same file is taken again, so that a disk that
// keeps failing does not leave a new file a second), or a new one.
func (l *Log) open(hour time.Time, next bool) error {
	l.closeFile()
	seg := 0
	if hour.Equal(l.hour) && l.name != "" {
		seg = l.seg
		if next {
			seg++
		}
	} else if files, err := l.list(); err == nil {
		for _, f := range files {
			if f.hour.Equal(hour) && f.seg > seg {
				seg = f.seg
			}
		}
	}
	for ; seg <= maxSegNo; seg++ {
		name := fileName(hour, seg)
		f, err := os.OpenFile(filepath.Join(l.cfg.Dir, name), os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			return fmt.Errorf("%s is not a regular file", name)
		}
		// An empty file always has room, so this never runs through the
		// numbers making empty files.
		if info.Size() > 0 && info.Size() >= l.segmentLimit() {
			f.Close()
			continue
		}
		// A line cut short by a crash is ended, so that the next one is
		// read on its own.
		if size := info.Size(); size > 0 {
			last := make([]byte, 1)
			if _, err := f.ReadAt(last, size-1); err == nil && last[0] != '\n' {
				if _, err := f.Write([]byte{'\n'}); err != nil {
					f.Close()
					return err
				}
			}
		}
		info, err = f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		l.f, l.w = f, bufio.NewWriterSize(f, bufferSize)
		l.name, l.hour, l.seg, l.size = name, hour, seg, info.Size()
		return nil
	}
	return errors.New("too many segments in one hour")
}

func (l *Log) warn(key, msg string, err error) {
	now := l.cfg.Now()
	if now.Sub(l.warned[key]) < time.Minute {
		return
	}
	l.warned[key] = now
	l.cfg.Log.Warn(msg, "error", err)
}

// file is one of the log's files.
type file struct {
	name string
	hour time.Time
	seg  int
	size int64
}

var namePattern = regexp.MustCompile(`^access-([0-9]{10})(?:-([0-9]{1,4}))?\.jsonl$`)

func fileName(hour time.Time, seg int) string {
	name := "access-" + hour.UTC().Format("2006010215")
	if seg > 0 {
		name += "-" + strconv.Itoa(seg)
	}
	return name + ".jsonl"
}

func parseName(name string) (time.Time, int, bool) {
	m := namePattern.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, 0, false
	}
	hour, err := time.Parse("2006010215", m[1])
	if err != nil {
		return time.Time{}, 0, false
	}
	seg := 0
	if m[2] != "" {
		seg, _ = strconv.Atoi(m[2])
		// One spelling per segment: "-0" or "-01" would be read twice.
		if seg == 0 || m[2][0] == '0' {
			return time.Time{}, 0, false
		}
	}
	return hour, seg, true
}

// list gives the log's regular files, oldest first; anything else in the
// directory is left alone.
func (l *Log) list() ([]file, error) {
	return listDir(l.cfg.Dir)
}

func listDir(dir string) ([]file, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []file
	for _, e := range entries {
		hour, seg, ok := parseName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, file{name: e.Name(), hour: hour, seg: seg, size: info.Size()})
	}
	slices.SortFunc(out, func(a, b file) int {
		if c := a.hour.Compare(b.hour); c != 0 {
			return c
		}
		return a.seg - b.seg
	})
	return out, nil
}

// clean reads the settings again, deletes what is past the age and then
// the oldest files until a new segment fits within the size bound, and
// measures what is left.
// The file being written is never deleted. Settings that do not read
// delete nothing.
func (l *Log) clean() {
	allowed := true
	if l.cfg.Settings != nil {
		set, ok := l.cfg.Settings()
		if ok {
			l.set = set.AccessLog()
		}
		allowed = ok
	}
	l.on.Store(l.set.On)
	if !l.set.On {
		// Nothing more arrives: what was buffered is written now.
		l.flush()
	}
	now := l.cfg.Now()
	files, err := l.list()
	if err != nil {
		l.warn("list", "the access log directory cannot be read", err)
		l.measured = false
		l.setUsage(usage{measuredAt: now})
		return
	}
	var total int64
	for i := range files {
		if l.f != nil && files[i].name == l.name {
			// With what is still buffered.
			files[i].size = l.size
		}
		total += files[i].size
	}
	limit, limitedBy, free := l.limitOf(total)
	l.limit = limit
	room := l.segmentLimit()
	if allowed {
		keep := files[:0]
		cutoff := now.Add(-l.set.Age)
		for _, f := range files {
			current := l.f != nil && f.name == l.name
			// A file holds what was written within its hour.
			if !current && !f.hour.Add(time.Hour).After(cutoff) && l.remove(f) {
				total -= f.size
				continue
			}
			keep = append(keep, f)
		}
		files = keep
		// By size, the oldest first, until a whole segment fits beside what
		// is kept: a log written to its bound goes on with the newest
		// entries, pushing the oldest out, rather than stopping.
		keep = files[:0]
		for i, f := range files {
			current := l.f != nil && f.name == l.name
			if total+room > limit && !current && l.remove(f) {
				total -= f.size
				// A file younger than the age bound went for size.
				l.bySizeAt = now
				continue
			}
			keep = append(keep, files[i])
		}
		files = keep
	}
	l.total, l.measured = total, true
	u := usage{ok: true, bytes: total, files: len(files), measuredAt: now, limit: limit, limitedBy: limitedBy, free: free}
	if len(files) > 0 {
		u.oldest = files[0].hour
	}
	// Limited by size while files the age would keep were deleted for room
	// since the oldest kept was written: what is kept is then shorter than
	// the age, and stays so while the rate holds.
	// Or, as after a restart, the log is at its bound with the oldest file
	// younger than the age: the next file written pushes one out.
	young := len(files) > 0 && now.Sub(u.oldest) < l.set.Age-time.Hour
	u.bySize = young && (!l.bySizeAt.IsZero() && !l.bySizeAt.Before(u.oldest) || total+2*room > limit)
	l.setUsage(u)
}

func (l *Log) remove(f file) bool {
	err := os.Remove(filepath.Join(l.cfg.Dir, f.name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		l.warn("remove", "an old access log file cannot be deleted", err)
		return false
	}
	return true
}

func (l *Log) setUsage(u usage) {
	l.mu.Lock()
	l.usage = u
	l.mu.Unlock()
}

// Usage is what the access log takes and what it lost, for the API.
type Usage struct {
	Dir string `json:"dir"`
	// On is whether entries are written now.
	On bool `json:"on"`
	// Bytes and Files are null, and Problem "unknown", when the directory
	// could not be measured.
	Bytes      *int64     `json:"bytes"`
	Files      *int       `json:"files"`
	OldestHour *time.Time `json:"oldestHour,omitempty"`
	// KeptHours is how far back the oldest file goes, in whole hours.
	KeptHours *int64 `json:"keptHours,omitempty"`
	// LimitedBySize says the size bound, not the age, is what limits how
	// far back the log goes: files the age would keep were deleted.
	LimitedBySize bool `json:"limitedBySize"`
	// EffectiveMaxBytes is the size bound in effect: the setting's, or
	// half of what the log could take of its file system when that is
	// less (LimitedBy disk). DiskFreeBytes is what the file system had
	// free, absent when it could not be measured.
	EffectiveMaxBytes *int64     `json:"effectiveMaxBytes,omitempty"`
	LimitedBy         string     `json:"limitedBy,omitempty"`
	DiskFreeBytes     *int64     `json:"diskFreeBytes,omitempty"`
	MeasuredAt        *time.Time `json:"measuredAt,omitempty"`
	Problem           string     `json:"problem,omitempty"`
	// Written and Dropped count since the control plane started.
	Written uint64            `json:"written"`
	Dropped map[string]uint64 `json:"dropped"`
}

// Usage gives the last round's measure and the counts since start.
func (l *Log) Usage() Usage {
	l.mu.Lock()
	u := l.usage
	l.mu.Unlock()
	out := Usage{Dir: l.cfg.Dir, On: l.on.Load(), Written: l.written.Load(), Dropped: map[string]uint64{}}
	for i, r := range []string{DropOff, DropQueueFull, DropFull, DropWriteError} {
		out.Dropped[r] = l.dropped[i].Load()
	}
	if !u.measuredAt.IsZero() {
		at := u.measuredAt.UTC()
		out.MeasuredAt = &at
	}
	if !u.ok {
		out.Problem = "unknown"
		return out
	}
	b, n := u.bytes, u.files
	out.Bytes, out.Files = &b, &n
	if !u.oldest.IsZero() {
		o := u.oldest.UTC()
		out.OldestHour = &o
		kept := int64(u.measuredAt.Sub(u.oldest) / time.Hour)
		out.KeptHours = &kept
	}
	out.LimitedBySize = u.bySize
	if u.limit > 0 {
		limit := u.limit
		out.EffectiveMaxBytes, out.LimitedBy = &limit, u.limitedBy
	}
	if u.free >= 0 {
		free := u.free
		out.DiskFreeBytes = &free
	}
	return out
}
