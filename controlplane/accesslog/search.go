package accesslog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// maxSearches run at once, whoever asks: each reads files.
	maxSearches        = 2
	defaultScanBudget  = 256 << 20
	defaultScanTimeout = 5 * time.Second
	// maxLine is the longest line read. Ours are bounded below it, the
	// worst escaping of every field at its longest included (encodeLine,
	// TestWorstLineIsRead): a longer one is not ours and is skipped.
	maxLine = 128 << 10
	// MaxLimit is the most entries one search returns.
	MaxLimit = 1000
	// MaxRange is the longest window searched.
	MaxRange = 7 * 24 * time.Hour
	// lateBy is how long after it started an entry may be written and still
	// be found: a file is read for the hours from the window's start to an
	// hour past its end. A request that lasted longer is in a later file.
	lateBy = time.Hour
)

// gone is eachLine's word for a file deleted since it was listed.
const gone = "gone"

// ErrBusy is returned when as many searches as allowed are under way.
var ErrBusy = errors.New("access log searches are all under way")

// Query is one search; every field set must match. The API checks them.
type Query struct {
	Since, Until time.Time
	// RequestID is exact; Host exact and case-insensitive; PathPrefix a
	// prefix of the path; Method exact.
	RequestID, Host, PathPrefix, Method string
	// Status is exact, or StatusClass (1 to 5) its hundreds.
	Status, StatusClass int
	// Client, when valid, contains the client's address.
	Client netip.Prefix
	Limit  int
}

// Result is a search's newest entries first.
type Result struct {
	Items []Entry
	// Partial is set when the search stopped before reading every file it
	// should have (Reason: budget or timeout); ScannedFrom is then the
	// start of the oldest hour whose files were all read, zero when none.
	Partial      bool
	Reason       string
	ScannedFrom  time.Time
	ScannedBytes int64
	// SkippedLines did not read as entries: never shown.
	SkippedLines int64
}

// Search reads the files of the window, newest first, within a byte
// budget and a time limit.
func (l *Log) Search(ctx context.Context, q Query) (Result, error) {
	select {
	case l.searches <- struct{}{}:
	default:
		return Result{}, ErrBusy
	}
	defer func() { <-l.searches }()
	ctx, cancel := context.WithTimeout(ctx, l.scanTimeout)
	defer cancel()
	return search(ctx, l.cfg.Dir, q, l.scanBudget)
}

type searcher struct {
	filter
	budget int64
	res    Result
}

// filter is a query's test of a line.
type filter struct {
	q        Query
	host     string
	idNeedle []byte
	hostNeed []byte
}

func newFilter(q Query) filter {
	f := filter{q: q, host: strings.ToLower(q.Host)}
	if q.RequestID != "" {
		f.idNeedle = []byte(`"requestId":"` + q.RequestID + `"`)
	}
	if f.host != "" && plainHost(f.host) {
		f.hostNeed = []byte(`"host":"` + f.host + `"`)
	}
	return f
}

// keep reads a line that matches; bad when it is not an entry.
func (f *filter) keep(line []byte) (e Entry, ok, bad bool) {
	if f.idNeedle != nil && !bytes.Contains(line, f.idNeedle) {
		return e, false, false
	}
	if f.hostNeed != nil && !bytes.Contains(line, f.hostNeed) {
		return e, false, false
	}
	if err := json.Unmarshal(line, &e); err != nil {
		return e, false, true
	}
	t, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return e, false, true
	}
	q := f.q
	switch {
	case t.Before(q.Since) || t.After(q.Until),
		q.RequestID != "" && e.RequestID != q.RequestID,
		f.host != "" && e.Host != f.host,
		q.PathPrefix != "" && !strings.HasPrefix(e.Path, q.PathPrefix),
		q.Method != "" && e.Method != q.Method,
		q.Status != 0 && e.Status != q.Status,
		q.StatusClass != 0 && e.Status/100 != q.StatusClass:
		return e, false, false
	}
	if q.Client.IsValid() {
		a, err := netip.ParseAddr(e.Client)
		if err != nil || !q.Client.Contains(a.Unmap()) {
			return e, false, false
		}
	}
	return e, true, false
}

// filesOf gives the files that may hold entries of the window, by hour.
func filesOf(dir string, since, until time.Time) ([]time.Time, map[time.Time][]file, error) {
	files, err := listDir(dir)
	if err != nil {
		return nil, nil, err
	}
	first, last := since.UTC().Truncate(time.Hour), until.UTC().Truncate(time.Hour).Add(lateBy)
	var hours []time.Time
	byHour := map[time.Time][]file{}
	for _, f := range files {
		if f.hour.Before(first) || f.hour.After(last) {
			continue
		}
		if _, ok := byHour[f.hour]; !ok {
			hours = append(hours, f.hour)
		}
		byHour[f.hour] = append(byHour[f.hour], f)
	}
	return hours, byHour, nil
}

func search(ctx context.Context, dir string, q Query, budget int64) (Result, error) {
	if q.Limit <= 0 || q.Limit > MaxLimit {
		q.Limit = MaxLimit
	}
	hours, byHour, err := filesOf(dir, q.Since, q.Until)
	if err != nil {
		return Result{}, err
	}
	slices.SortFunc(hours, func(a, b time.Time) int { return b.Compare(a) })
	s := &searcher{filter: newFilter(q), budget: budget}
	for _, h := range hours {
		// Every entry of these files started before the end of their hour:
		// with enough newer ones found, nothing older can be among the
		// newest.
		if len(s.res.Items) >= q.Limit && s.oldestKept().After(h.Add(time.Hour)) {
			break
		}
		group := byHour[h]
		slices.SortFunc(group, func(a, b file) int { return b.seg - a.seg })
		for _, f := range group {
			if stop := s.read(ctx, filepath.Join(dir, f.name)); stop != "" && stop != gone {
				s.res.Partial, s.res.Reason = true, stop
				s.finish()
				return s.res, nil
			}
		}
		s.res.ScannedFrom = h
		s.finish()
	}
	s.finish()
	return s.res, nil
}

// plainHost: written into a line as it is, without escapes.
func plainHost(h string) bool {
	return strings.Trim(h, "abcdefghijklmnopqrstuvwxyz0123456789.-:[]") == ""
}

func (s *searcher) oldestKept() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s.res.Items[len(s.res.Items)-1].Time)
	return t
}

// finish keeps the newest Limit, newest first.
func (s *searcher) finish() {
	slices.SortStableFunc(s.res.Items, func(a, b Entry) int {
		ta, _ := time.Parse(time.RFC3339Nano, a.Time)
		tb, _ := time.Parse(time.RFC3339Nano, b.Time)
		return tb.Compare(ta)
	})
	if len(s.res.Items) > s.q.Limit {
		s.res.Items = slices.Clip(s.res.Items[:s.q.Limit])
	}
}

// read goes through one file; it returns why it stopped early, or "".
func (s *searcher) read(ctx context.Context, path string) string {
	return eachLine(ctx, path, func(n int) bool {
		s.res.ScannedBytes += int64(n)
		return s.res.ScannedBytes <= s.budget
	}, s.match, func() { s.res.SkippedLines++ })
}

// eachLine reads a file's lines: counted gives each read's bytes and
// stops the reading (budget) when false; line gets each line; skipped is
// told of a line too long to be ours. It returns why it stopped early:
// timeout, budget, gone when the file was deleted since it was listed, or
// "" at the end.
func eachLine(ctx context.Context, path string, counted func(int) bool, line func([]byte), skipped func()) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		// Deleted by age or size since it was listed.
		return gone
	}
	if err != nil {
		return ""
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	r := bufio.NewReaderSize(f, maxLine)
	for n := 0; ; n++ {
		if n%512 == 0 && ctx.Err() != nil {
			return "timeout"
		}
		b, err := r.ReadSlice('\n')
		within := counted(len(b))
		if errors.Is(err, bufio.ErrBufferFull) {
			// Too long to be ours: skipped to its end.
			skipped()
			for errors.Is(err, bufio.ErrBufferFull) {
				if !within {
					return "budget"
				}
				b, err = r.ReadSlice('\n')
				within = counted(len(b))
			}
			if !within {
				return "budget"
			}
			if err != nil {
				return ""
			}
			continue
		}
		if len(b) > 0 && (err == nil || err == io.EOF) {
			// A last line without its end may be being written: read as is.
			line(b)
		}
		if !within {
			return "budget"
		}
		if err != nil {
			return ""
		}
	}
}

func (s *searcher) match(line []byte) {
	e, ok, bad := s.keep(line)
	if bad {
		s.res.SkippedLines++
	}
	if !ok {
		return
	}
	s.res.Items = append(s.res.Items, e)
	// Bounded while reading, not only at the end of a file.
	if len(s.res.Items) >= 4*s.q.Limit {
		s.finish()
	}
}
