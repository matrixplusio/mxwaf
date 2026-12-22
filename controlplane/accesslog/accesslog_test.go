package accesslog

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

func addr(ip string, port uint32) *corev3.Address {
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
		Address: ip, PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port}}}}
}

var t0 = time.Date(2026, 12, 22, 10, 15, 0, 0, time.UTC)

func sampleEntry(start time.Time, path string, status uint32) *datav3.HTTPAccessLogEntry {
	return &datav3.HTTPAccessLogEntry{
		ProtocolVersion: datav3.HTTPAccessLogEntry_HTTP11,
		CommonProperties: &datav3.AccessLogCommon{
			StartTime:                     timestamppb.New(start),
			DownstreamRemoteAddress:       addr("::ffff:203.0.113.9", 5555),
			DownstreamDirectRemoteAddress: addr("10.0.0.2", 6666),
			UpstreamRemoteAddress:         addr("10.1.2.3", 8080),
			UpstreamCluster:               "edge/web",
			RouteName:                     "web",
			Duration:                      durationpb.New(42 * time.Millisecond),
			TimeToFirstUpstreamRxByte:     durationpb.New(30 * time.Millisecond),
			ResponseFlags:                 &datav3.ResponseFlags{NoHealthyUpstream: true, UpstreamRequestTimeout: true},
		},
		Request: &datav3.HTTPRequestProperties{
			RequestMethod:    corev3.RequestMethod_POST,
			Authority:        "Shop.Example.TEST",
			Path:             path,
			UserAgent:        "secret-agent/1.0",
			Referer:          "https://referer.test/?q=private",
			ForwardedFor:     "198.51.100.7",
			RequestId:        "5f0c2a4e-0000-4000-8000-000000000001",
			RequestHeaders:   map[string]string{"authorization": "Bearer hunter2"},
			RequestBodyBytes: 12,
		},
		Response: &datav3.HTTPResponseProperties{
			ResponseCode:      wrapperspb.UInt32(status),
			ResponseBodyBytes: 34,
			ResponseHeaders:   map[string]string{"set-cookie": "session=abc"},
		},
	}
}

// Whatever a proxy sends, each entry is one line of JSON under its
// certificate's gateway, without a credential of the query string.
func TestEntryOfHostileInput(t *testing.T) {
	for i, e := range []*datav3.HTTPAccessLogEntry{
		nil,
		{},
		{Request: &datav3.HTTPRequestProperties{}},
		{CommonProperties: &datav3.AccessLogCommon{StartTime: &timestamppb.Timestamp{Seconds: 1 << 62}}},
		{Request: &datav3.HTTPRequestProperties{RequestMethod: corev3.RequestMethod(999), Authority: "a\"\n}{\"x\":1\r\n\x00\xff",
			Path: "/a\n{\"time\":\"2026-12-22T10:00:00Z\",\"gateway\":\"other\"}\n?token=secret", RequestId: "id\"\n"}},
		{Request: &datav3.HTTPRequestProperties{Path: strings.Repeat("\xff", 1<<20), Authority: strings.Repeat("İ", 200)}},
	} {
		b, err := json.Marshal(entryOf("edge", e, t0, testView(Settings{}, nil)))
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		var back Entry
		if strings.ContainsAny(string(b), "\n\r") || strings.Contains(string(b), "secret") || json.Unmarshal(b, &back) != nil || back.Gateway != "edge" || len(back.Path) > maxPath || len(back.Host) > maxHost {
			t.Errorf("%d: %s", i, b)
		}
	}
}

func TestEntryLengthsAreBounded(t *testing.T) {
	in := sampleEntry(t0, "/"+strings.Repeat("é", 3000), 200)
	in.Request.Authority = strings.Repeat("a", 1000)
	in.Request.RequestId = strings.Repeat("r", 500)
	in.CommonProperties.RouteName = "bad\xff\xfe" + strings.Repeat("x", 1000)
	e := entryOf("edge", in, t0, testView(Settings{}, nil))
	if len(e.Path) > maxPath || len(e.Host) > maxHost || len(e.RequestID) > maxID || len(e.Route) > maxOther {
		t.Errorf("lengths %d %d %d %d", len(e.Path), len(e.Host), len(e.RequestID), len(e.Route))
	}
	b, _ := json.Marshal(e)
	var back Entry
	if err := json.Unmarshal(b, &back); err != nil || !strings.HasPrefix(back.Route, "bad�") {
		t.Errorf("not valid UTF-8 JSON: %v %q", err, back.Route)
	}
	if strings.ContainsRune(e.Path, '�') {
		t.Error("a character was cut in two")
	}
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newLog(t *testing.T, settings func() (retention.Settings, bool)) (*Log, *clock) {
	t.Helper()
	c := &clock{now: t0}
	l, err := New(Config{Dir: filepath.Join(t.TempDir(), "access-log"), Settings: settings, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	l.clean()
	return l, c
}

// pump writes what is queued, as Run does.
func pump(l *Log) {
	for {
		select {
		case e := <-l.queue:
			l.write(e)
		default:
			l.flush()
			return
		}
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	files, err := listDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		out = append(out, f.name)
	}
	return out
}

func TestDirectoryAndFilesArePrivate(t *testing.T) {
	l, _ := newLog(t, nil)
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(t0, "/", 200)})
	pump(l)
	info, err := os.Stat(l.Dir())
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("directory %v %v", info.Mode(), err)
	}
	f, err := os.Stat(filepath.Join(l.Dir(), "access-2026122210.jsonl"))
	if err != nil || f.Mode().Perm() != 0o600 {
		t.Fatalf("file %v", err)
	}
	if _, err := New(Config{Dir: "relative"}); err == nil {
		t.Error("a relative directory was taken")
	}
}

func TestQueueDropsWhenFull(t *testing.T) {
	c := &clock{now: t0}
	l, err := New(Config{Dir: filepath.Join(t.TempDir(), "a"), Queue: 2, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	batch := make([]*datav3.HTTPAccessLogEntry, 5)
	for i := range batch {
		batch[i] = sampleEntry(t0, "/", 200)
	}
	l.Receive("edge", batch)
	if got := l.dropped[reasonIndex(DropQueueFull)].Load(); got != 3 {
		t.Fatalf("dropped %d", got)
	}
	pump(l)
	if u := l.Usage(); u.Written != 2 || u.Dropped[DropQueueFull] != 3 {
		t.Errorf("usage %+v", u)
	}
}

func TestHourlyFilesAndSegments(t *testing.T) {
	l, c := newLog(t, nil)
	l.cfg.Segment = 900
	for i := 0; i < 6; i++ {
		l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
		pump(l)
	}
	c.now = t0.Add(time.Hour)
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
	pump(l)
	got := names(t, l.Dir())
	if len(got) < 3 || got[0] != "access-2026122210.jsonl" || got[1] != "access-2026122210-1.jsonl" || got[len(got)-1] != "access-2026122211.jsonl" {
		t.Fatalf("files %v", got)
	}
	// A restart within the hour appends to its last segment.
	l.closeFile()
	l2, _ := New(Config{Dir: l.Dir(), Now: c.Now})
	l2.clean()
	l2.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
	pump(l2)
	l2.closeFile()
	if again := names(t, l.Dir()); len(again) != len(got) {
		t.Errorf("after a restart %v, before %v", again, got)
	}
}

// A line cut short by a crash does not swallow the next one.
func TestCutLineIsEnded(t *testing.T) {
	l, c := newLog(t, nil)
	path := filepath.Join(l.Dir(), "access-2026122210.jsonl")
	if err := os.WriteFile(path, []byte(`{"time":"2026-12-22T10:00:00Z","gat`), 0o600); err != nil {
		t.Fatal(err)
	}
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/kept", 200)})
	pump(l)
	res, err := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), Limit: 10})
	if err != nil || len(res.Items) != 1 || res.Items[0].Path != "/kept" || res.SkippedLines != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func touch(t *testing.T, dir, name string, size int64) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Sparse: the size counts, the disk is not used.
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
}

func TestRetentionByAgeThenSize(t *testing.T) {
	set := retention.Settings{AccessLogHours: 24, AccessLogMaxMiB: 64}
	ok := true
	l, c := newLog(t, func() (retention.Settings, bool) { return set, ok })
	dir := l.Dir()
	touch(t, dir, "access-2026122009.jsonl", 10)       // past 24 hours
	touch(t, dir, "access-2026122109.jsonl", 10)       // ends 10:00 the day before: past
	touch(t, dir, "access-2026122110.jsonl", 30<<20)   // ends 11:00 the day before: kept by age
	touch(t, dir, "access-2026122111.jsonl", 30<<20)   // kept
	touch(t, dir, "access-2026122209.jsonl", 20<<20)   // kept
	touch(t, dir, "notes.txt", 1)                      // not ours: left alone
	touch(t, dir, "access-2026122209-01.jsonl", 1<<20) // not a spelling of ours
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
	pump(l)

	// Unreadable settings delete nothing.
	ok = false
	l.clean()
	if n := len(names(t, dir)); n != 6 {
		t.Fatalf("deleted while the settings do not read: %v", names(t, dir))
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	ok = true
	l.clean()
	got := names(t, dir)
	// 80 MiB within age, over 64 less a segment (16): the oldest go until a
	// new segment fits.
	want := []string{"access-2026122209.jsonl", "access-2026122210.jsonl"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("kept %v, want %v", got, want)
	}
	u := l.Usage()
	if u.Bytes == nil || *u.Bytes > 48<<20 || *u.Files != 2 || u.OldestHour == nil || !u.OldestHour.Equal(time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)) || u.Problem != "" {
		t.Errorf("usage %+v", u)
	}
}

// The file being written is never deleted, even past the age and the size
// bound; with nothing else to delete, entries are dropped instead.
func TestOpenSegmentIsNeverDeleted(t *testing.T) {
	l, c := newLog(t, nil)
	// Bounds below what the settings allow, to see the edges.
	l.set = retention.AccessLog{On: true, Age: time.Hour, MaxBytes: 1}
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
	l.set.MaxBytes = 1 << 20
	pump(l)
	l.set.MaxBytes = 1
	c.now = t0.Add(2 * time.Hour)
	l.clean()
	if got := names(t, l.Dir()); len(got) != 1 || got[0] != "access-2026122210.jsonl" {
		t.Fatalf("files %v", got)
	}
	// The next line opens a new file; the old one goes, and the line still
	// does not fit.
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
	pump(l)
	if got := l.dropped[reasonIndex(DropFull)].Load(); got != 1 {
		t.Errorf("dropped full %d", got)
	}
	if got := names(t, l.Dir()); len(got) != 1 || got[0] != "access-2026122212.jsonl" {
		t.Errorf("files %v", got)
	}
}

// Review M-1: written to its bound, the log pushes its oldest entries out
// and goes on with the newest, rather than dropping them until the oldest
// hour ages out.
func TestFullLogRotatesOutTheOldest(t *testing.T) {
	set := retention.Settings{AccessLogMaxMiB: retention.MinAccessLogMiB}
	l, c := newLog(t, func() (retention.Settings, bool) { return set, true })
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/evidence", 403)})
	pump(l)
	c.now = c.now.Add(time.Hour)
	long := sampleEntry(c.now, "/"+strings.Repeat("a", 2000), 200)
	batch := make([]*datav3.HTTPAccessLogEntry, 1000)
	for i := range batch {
		batch[i] = long
	}
	for i := 0; i < 40; i++ { // some 90 MiB at a 64 MiB bound
		l.Receive("edge", batch)
		pump(l)
		c.now = c.now.Add(2 * time.Second)
	}
	full := l.dropped[reasonIndex(DropFull)].Load()
	if full > 1000 {
		t.Errorf("the flood was dropped (%d) rather than written", full)
	}
	// A later hour, the minute rounds run: normal requests are all written.
	c.now = t0.Add(3 * time.Hour)
	l.clean()
	later := make([]*datav3.HTTPAccessLogEntry, 100)
	for i := range later {
		later[i] = sampleEntry(c.now, "/login", 200)
	}
	for i := 0; i < 2; i++ {
		l.Receive("edge", later)
		pump(l)
		c.now = c.now.Add(2 * time.Second)
	}
	l.clean()
	u := l.Usage()
	if u.Dropped[DropFull] != full || *u.Bytes > 64<<20 {
		t.Errorf("after the flood: dropped full %d (was %d), %d bytes", u.Dropped[DropFull], full, *u.Bytes)
	}
	if got := names(t, l.Dir()); got[0] == "access-2026122210.jsonl" {
		t.Errorf("the oldest file is kept: %v", got)
	}
	q := Query{Since: t0.Add(-time.Hour), Until: t0.Add(4 * time.Hour), Limit: 1000}
	q.PathPrefix = "/login"
	if res, err := l.Search(context.Background(), q); err != nil || len(res.Items) != 200 {
		t.Errorf("later requests found: %d %v", len(res.Items), err)
	}
	q.PathPrefix = "/evidence"
	if res, _ := l.Search(context.Background(), q); len(res.Items) != 0 {
		t.Error("the oldest entry was not pushed out")
	}
}

// Review L-1: a write that keeps failing (a full disk) takes the same file
// again, rather than leaving a new one at every flush.
func TestFailingWritesReuseTheSegment(t *testing.T) {
	l, _ := newLog(t, nil)
	for i := 0; i < 20; i++ {
		l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(t0, "/", 200)})
		select {
		case e := <-l.queue:
			l.write(e)
		default:
		}
		// The file refuses writes, as on a full disk.
		ro, err := os.Open(filepath.Join(l.Dir(), l.name))
		if err != nil {
			t.Fatal(err)
		}
		l.f.Close()
		l.f = ro
		l.w.Reset(ro)
		l.w.WriteString("{}\n")
		l.flush()
	}
	if got := names(t, l.Dir()); len(got) != 1 {
		t.Errorf("files after 20 failing flushes: %v", got)
	}
	if got := l.dropped[reasonIndex(DropWriteError)].Load(); got != 20 {
		t.Errorf("dropped write-error %d", got)
	}
}

func TestTurnedOffDropsAndCounts(t *testing.T) {
	set := retention.Settings{AccessLogOff: true}
	l, _ := newLog(t, func() (retention.Settings, bool) { return set, true })
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(t0, "/", 200), sampleEntry(t0, "/", 200)})
	pump(l)
	u := l.Usage()
	if u.On || u.Dropped[DropOff] != 2 || u.Written != 0 {
		t.Errorf("usage %+v", u)
	}
	set = retention.Settings{}
	l.clean()
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(t0, "/", 200)})
	pump(l)
	if u := l.Usage(); !u.On || u.Written != 1 {
		t.Errorf("on again %+v", u)
	}
}

func fill(t *testing.T, l *Log, c *clock) {
	t.Helper()
	for i, x := range []struct {
		path   string
		status uint32
		host   string
		client string
	}{
		{"/a", 200, "shop.test", "203.0.113.1"},
		{"/api/orders", 404, "shop.test", "203.0.113.2"},
		{"/api/orders/7", 503, "admin.test", "198.51.100.3"},
		{"/a", 200, "SHOP.test", "2001:db8::5"},
	} {
		c.now = t0.Add(time.Duration(i) * time.Minute)
		e := sampleEntry(c.now, x.path, x.status)
		e.Request.Authority = x.host
		e.Request.RequestId = "id-" + string(rune('a'+i))
		e.CommonProperties.DownstreamRemoteAddress = addr(x.client, 1)
		if i == 2 {
			e.Request.RequestMethod = corev3.RequestMethod_GET
		}
		l.Receive("edge", []*datav3.HTTPAccessLogEntry{e})
		pump(l)
	}
}

func paths(items []Entry) string {
	var out []string
	for _, e := range items {
		out = append(out, e.RequestID)
	}
	return strings.Join(out, ",")
}

func TestSearchFilters(t *testing.T) {
	l, c := newLog(t, nil)
	fill(t, l, c)
	win := Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), Limit: 100}
	for name, x := range map[string]struct {
		q    func(Query) Query
		want string
	}{
		"all, newest first": {func(q Query) Query { return q }, "id-d,id-c,id-b,id-a"},
		"limit":             {func(q Query) Query { q.Limit = 2; return q }, "id-d,id-c"},
		"request id":        {func(q Query) Query { q.RequestID = "id-b"; return q }, "id-b"},
		"host, any case":    {func(q Query) Query { q.Host = "shop.test"; return q }, "id-d,id-b,id-a"},
		"path prefix":       {func(q Query) Query { q.PathPrefix = "/api/"; return q }, "id-c,id-b"},
		"status":            {func(q Query) Query { q.Status = 404; return q }, "id-b"},
		"status class":      {func(q Query) Query { q.StatusClass = 5; return q }, "id-c"},
		"method":            {func(q Query) Query { q.Method = "GET"; return q }, "id-c"},
		"client cidr":       {func(q Query) Query { q.Client = netip.MustParsePrefix("203.0.113.0/24"); return q }, "id-b,id-a"},
		"client v6":         {func(q Query) Query { q.Client = netip.MustParsePrefix("2001:db8::/32"); return q }, "id-d"},
		"time window":       {func(q Query) Query { q.Since, q.Until = t0.Add(time.Minute), t0.Add(2*time.Minute); return q }, "id-c,id-b"},
		"nothing":           {func(q Query) Query { q.RequestID = "none"; return q }, ""},
	} {
		res, err := l.Search(context.Background(), x.q(win))
		if err != nil || res.Partial {
			t.Fatalf("%s: %v %+v", name, err, res)
		}
		if got := paths(res.Items); got != x.want {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
	}
}

func TestSearchOpensOnlyTheWindowsFiles(t *testing.T) {
	l, c := newLog(t, nil)
	fill(t, l, c)
	// An unreadable line in a file outside the window is never read.
	touch(t, l.Dir(), "access-2026122001.jsonl", 0)
	if err := os.WriteFile(filepath.Join(l.Dir(), "access-2026122001.jsonl"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), Limit: 10})
	if err != nil || res.SkippedLines != 0 || len(res.Items) != 4 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSearchIsBounded(t *testing.T) {
	l, c := newLog(t, nil)
	for h := 0; h < 3; h++ {
		c.now = t0.Add(time.Duration(h) * time.Hour)
		for i := 0; i < 50; i++ {
			l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
		}
		pump(l)
	}
	l.scanBudget = 2000
	res, err := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 1000})
	if err != nil || !res.Partial || res.Reason != "budget" || !res.ScannedFrom.IsZero() || len(res.Items) == 0 {
		t.Fatalf("%+v %v", res.Reason, err)
	}
	// A whole newer hour read, then cut short.
	l.scanBudget = 30000
	res, _ = l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 1000})
	if !res.Partial || !res.ScannedFrom.Equal(t0.Truncate(time.Hour).Add(2*time.Hour)) {
		t.Errorf("scanned from %v partial %v", res.ScannedFrom, res.Partial)
	}
	// Timed out.
	l.scanBudget, l.scanTimeout = defaultScanBudget, time.Nanosecond
	time.Sleep(time.Millisecond)
	if res, _ := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 10}); !res.Partial || res.Reason != "timeout" {
		t.Errorf("timeout: %+v", res.Reason)
	}
	// Busy.
	l.scanTimeout = defaultScanTimeout
	for i := 0; i < maxSearches; i++ {
		l.searches <- struct{}{}
	}
	if _, err := l.Search(context.Background(), Query{Since: t0, Until: t0.Add(time.Hour)}); err != ErrBusy {
		t.Errorf("busy: %v", err)
	}
}

// With enough newer entries found, older files are not read.
func TestSearchStopsAtTheNewest(t *testing.T) {
	l, c := newLog(t, nil)
	for h := 0; h < 3; h++ {
		c.now = t0.Add(time.Duration(h) * time.Hour)
		for i := 0; i < 10; i++ {
			l.Receive("edge", []*datav3.HTTPAccessLogEntry{sampleEntry(c.now, "/", 200)})
		}
		pump(l)
	}
	all, _ := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 100})
	few, _ := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour), Limit: 5})
	if len(all.Items) != 30 || len(few.Items) != 5 || few.ScannedBytes >= all.ScannedBytes || few.Partial {
		t.Errorf("all %d/%d bytes, few %d/%d bytes", len(all.Items), all.ScannedBytes, len(few.Items), few.ScannedBytes)
	}
}
