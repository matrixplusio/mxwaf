package accesslog

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/retention"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
	"github.com/matrixplusio/mxwaf/controlplane/traffic/mmdbtest"
)

func testView(s Settings, r traffic.Resolver) *view {
	return &view{mode: s.Mode(), redact: newRedactor(s.Redact), headers: s.Headers, region: r}
}

func testRegion(t *testing.T) *traffic.MMDB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "current.mmdb")
	if err := os.WriteFile(path, mmdbtest.Build("DBIP-Country-Lite", 1766000000, map[string]string{"203.0.113.0/24": "AU"}), 0o600); err != nil {
		t.Fatal(err)
	}
	db := traffic.NewMMDB(path)
	if _, err := db.Reload(); err != nil {
		t.Fatal(err)
	}
	return db
}

// Every field the entry keeps, from where Envoy puts it.
func TestEntryFields(t *testing.T) {
	in := sampleEntry(t0, "/cart/add?token=hunter2&x=1#frag", 503)
	c := in.CommonProperties
	c.DownstreamLocalAddress = addr("10.0.0.1", 8443)
	c.TlsProperties = &datav3.TLSProperties{TlsVersion: datav3.TLSProperties_TLSv1_3, TlsCipherSuite: wrapperspb.UInt32(0x1301),
		TlsSniHostname: "Shop.Example.TEST", Ja3Fingerprint: "e7d705a3286e19ea42f587b344ee6865", TlsSessionId: "session-secret"}
	c.UpstreamRequestAttemptCount = 2
	c.UpstreamTransportFailureReason = "delayed connect error: 111"
	c.ConnectionTerminationDetails = "rbac_access_denied"
	c.TimeToLastRxByte = durationpb.New(1 * time.Millisecond)
	c.TimeToFirstUpstreamTxByte = durationpb.New(2 * time.Millisecond)
	c.TimeToLastUpstreamTxByte = durationpb.New(3 * time.Millisecond)
	c.TimeToLastUpstreamRxByte = durationpb.New(31 * time.Millisecond)
	c.TimeToFirstDownstreamTxByte = durationpb.New(32 * time.Millisecond)
	c.TimeToLastDownstreamTxByte = durationpb.New(40 * time.Millisecond)
	in.Request.Scheme = "HTTPS"
	in.Request.RequestHeadersBytes = 321
	in.Request.RequestHeaders = map[string]string{"authorization": "Bearer hunter2", "x-tenant": "acme", "x-unlisted": "no"}
	in.Response.ResponseHeadersBytes = 123
	in.Response.ResponseCodeDetails = "upstream_reset_before_response_started{connection_failure}"
	e := entryOf("edge", in, t0, testView(Settings{Headers: []string{"authorization", "x-tenant"}}, testRegion(t)))
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"hunter2", "frag", "session=abc", "session-secret", "x-unlisted"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q kept: %s", leak, b)
		}
	}
	ms := func(v int64) *int64 { return &v }
	want := Entry{Time: "2026-12-22T10:15:00Z", RequestID: "5f0c2a4e-0000-4000-8000-000000000001", Gateway: "edge", Client: "203.0.113.9", Peer: "10.0.0.2",
		Method: "POST", Host: "shop.example.test", Path: "/cart/add", Protocol: "HTTP/1.1", Status: 503, ResponseFlags: "UH,UT",
		BytesIn: 12, BytesOut: 34, DurationMs: 42, UpstreamMs: ms(30), Route: "web", UpstreamCluster: "edge/web", UpstreamHost: "10.1.2.3:8080",
		Query: "token=***&x=1", Scheme: "https", UserAgent: "secret-agent/1.0", Referer: "https://referer.test/?q=private",
		ForwardedFor: "198.51.100.7", ListenerPort: 8443, Country: "AU",
		TLSVersion: "TLSv1.3", TLSCipher: "TLS_AES_128_GCM_SHA256", SNI: "shop.example.test", JA3: "e7d705a3286e19ea42f587b344ee6865",
		RequestHeaderBytes: 321, ResponseHeaderBytes: 123, Attempts: 2, UpstreamFailure: "delayed connect error: 111",
		ResponseDetails: "upstream_reset_before_response_started{connection_failure}", TerminationDetails: "rbac_access_denied",
		TimeToLastRxMs: ms(1), TimeToFirstUpstreamTxMs: ms(2), TimeToLastUpstreamTxMs: ms(3), TimeToLastUpstreamRxMs: ms(31),
		TimeToFirstDownstreamTxMs: ms(32), TimeToLastDownstreamTxMs: ms(40),
		Headers: map[string]Header{"authorization": {Length: 14, Redacted: true}, "x-tenant": {Value: "acme", Length: 4}}}
	// The Referer's query string holds no listed name: kept.
	wb, _ := json.Marshal(want)
	if string(b) != string(wb) {
		t.Errorf("got  %s\nwant %s", b, wb)
	}
	// Rewritten: the path the client asked for.
	in = sampleEntry(t0, "/internal/add", 200)
	in.Request.OriginalPath = "/cart/add?session=1"
	if e := entryOf("edge", in, t0, testView(Settings{}, nil)); e.Path != "/cart/add" || e.Query != "session=***" {
		t.Errorf("original path %q %q", e.Path, e.Query)
	}
	// No TLS, no region database: none of them.
	in = sampleEntry(t0, "/", 200)
	if e := entryOf("edge", in, t0, testView(Settings{}, nil)); e.TLSVersion != "" || e.JA3 != "" || e.Country != "" || e.Headers != nil || e.ListenerPort != 0 {
		t.Errorf("%+v", e)
	}
}

func TestCountry(t *testing.T) {
	db := testRegion(t)
	for client, want := range map[string]string{
		"203.0.113.9": "AU", "::ffff:203.0.113.9": "AU", "198.51.100.1": "", "10.1.2.3": Internal, "192.168.0.1": Internal,
		"172.16.0.1": Internal, "127.0.0.1": Internal, "169.254.1.1": Internal, "100.64.0.1": Internal, "::1": Internal,
		"fd00::1": Internal, "fe80::1": Internal, "": "", "nonsense": "",
	} {
		if got := countryOf(client, db); got != want {
			t.Errorf("%q: %q, want %q", client, got, want)
		}
	}
	if got := countryOf("203.0.113.9", nil); got != "" {
		t.Errorf("no database: %q", got)
	}
}

func TestRedaction(t *testing.T) {
	r := newRedactor([]string{"order_ref"})
	for raw, want := range map[string]string{
		"token=abc&x=1":                   "token=***&x=1",
		"TOKEN=abc":                       "TOKEN=***",
		"Access_Token=abc;page=2":         "Access_Token=***",
		"%74oken=abc":                     "%74oken=***",
		"%2574oken=abc":                   "%2574oken=***",
		"user[password]=p&user[name]=bob": "user[password]=***&user[name]=bob",
		"user.pwd=p":                      "user.pwd=***",
		"csrf_token=t&awsSessionToken=s":  "csrf_token=***&awsSessionToken=***",
		"order_ref=42":                    "order_ref=***",
		"%zz=1&a=2":                       "***&a=2",
		"a=%zz&b=ok":                      "a=***&b=ok",
		"code=":                           "code=***",
		"flag&key=v":                      "flag&key=***",
		"monkey=1&keyboard=2":             "monkey=1&keyboard=2",
		"q=hello+world&page=%32":          "q=hello+world&page=%32",
		"sig=a=b":                         "sig=***",
		"":                                "",
	} {
		if got := r.query(raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
	for mode, want := range map[string]string{QueryRedact: "token=***&x=1", QueryFull: "token=abc&x=1", QueryOff: ""} {
		if _, q := r.target("/a?token=abc&x=1#f", mode); q != want {
			t.Errorf("%s: %q", mode, q)
		}
	}
	for mode, want := range map[string]string{
		QueryRedact: "https://idp.test/cb?code=***&lang=en",
		QueryFull:   "https://idp.test/cb?code=xyz&lang=en",
		QueryOff:    "https://idp.test/cb",
	} {
		if got := r.referer("https://idp.test/cb?code=xyz&lang=en#access_token=frag", mode); got != want {
			t.Errorf("referer %s: %q", mode, got)
		}
	}
}

// Whatever the settings list, a credential header keeps its length only.
func TestSensitiveHeadersNeverByValue(t *testing.T) {
	sent := map[string]string{"Authorization": "Basic aGk=", "cookie": "sid=1", "proxy-authorization": "x", "x-myapp-token": "t",
		"x-client-secret": "s", "set-cookie": "a=b", "x-api-key": "k", "x-tenant": strings.Repeat("v", 1000)}
	listed := []string{"authorization", "cookie", "proxy-authorization", "x-myapp-token", "x-client-secret", "set-cookie", "x-api-key", "x-tenant"}
	got := headersOf(sent, listed)
	for name, h := range got {
		if name == "x-tenant" {
			if h.Redacted || len(h.Value) != maxHeaderValue || h.Length != 1000 {
				t.Errorf("x-tenant %+v", h)
			}
			continue
		}
		if !h.Redacted || h.Value != "" || h.Length != len(sent[name]) && h.Length != len(sent["Authorization"]) {
			t.Errorf("%s by value: %+v", name, h)
		}
	}
	if len(got) != len(listed) {
		t.Errorf("%d headers: %v", len(got), got)
	}
	if got := headersOf(sent, nil); got != nil {
		t.Errorf("unlisted kept: %v", got)
	}
}

// Lines written before the new fields read as they did.
func TestOldLinesStillParse(t *testing.T) {
	l, _ := newLog(t, nil)
	old := `{"time":"2026-12-22T10:10:00Z","requestId":"old-1","gateway":"edge","client":"203.0.113.9","method":"GET","host":"shop.test","path":"/a","protocol":"HTTP/1.1","status":200,"bytesIn":0,"bytesOut":5,"durationMs":3,"upstreamMs":2,"route":"web"}` + "\n"
	if err := os.WriteFile(filepath.Join(l.Dir(), "access-2026122210.jsonl"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := l.Search(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour), RequestID: "old-1", Limit: 10})
	if err != nil || len(res.Items) != 1 || res.Items[0].Path != "/a" || res.Items[0].Query != "" || res.SkippedLines != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSettings(t *testing.T) {
	for raw, ok := range map[string]bool{
		``:   true,
		`{}`: true,
		`{"headers":["x-a","x-b"],"query":"full","redact":["ref"]}`: true,
		`{"query":"everything"}`:                                    false,
		`{"headers":["X-A"]}`:                                       false,
		`{"headers":["b","a"]}`:                                     false,
		`{"headers":[":authority"]}`:                                false,
		`{"unknown":1}`:                                             false,
		`{}{}`:                                                      false,
		`{"redact":["a b"]}`:                                        false,
	} {
		if _, err := ParseSettings([]byte(raw)); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
	many := Settings{Headers: make([]string, MaxHeaders+1)}
	for i := range many.Headers {
		many.Headers[i] = "x-" + string(rune('a'+i))
	}
	if len(many.Problems()) == 0 {
		t.Error("17 headers taken")
	}
	if n := (Settings{Headers: []string{" X-A ", "x-a"}}).Normalized(); !slices.Equal(n.Headers, []string{"x-a"}) {
		t.Errorf("normalized %v", n.Headers)
	}
	if Unreadable.Mode() != QueryOff || Unreadable.Headers != nil {
		t.Errorf("unreadable %+v", Unreadable)
	}
}

func TestRelaxations(t *testing.T) {
	base := Settings{Headers: []string{"x-a"}, Redact: []string{"r1", "r2"}}
	fields := func(rs []Relaxation) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.Field)
		}
		return out
	}
	for name, x := range map[string]struct {
		after   Settings
		unknown bool
		want    []string
	}{
		"same":            {base, false, nil},
		"full":            {Settings{Headers: base.Headers, Redact: base.Redact, Query: QueryFull}, false, []string{"query"}},
		"off":             {Settings{Headers: base.Headers, Redact: base.Redact, Query: QueryOff}, false, nil},
		"header dropped":  {Settings{Redact: base.Redact}, false, nil},
		"header added":    {Settings{Headers: []string{"x-a", "x-b"}, Redact: base.Redact}, false, []string{"headers"}},
		"name removed":    {Settings{Headers: base.Headers, Redact: []string{"r1"}}, false, []string{"redact"}},
		"name added":      {Settings{Headers: base.Headers, Redact: []string{"r1", "r2", "r3"}}, false, nil},
		"unknown before":  {Settings{}, true, []string{"query", "redact"}},
		"unknown, header": {Settings{Query: QueryOff, Headers: []string{"x"}}, true, []string{"headers", "redact"}},
	} {
		if got := fields(Relaxations(base, x.after, x.unknown)); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
	// Off to redact shows the query string again.
	if got := fields(Relaxations(Settings{Query: QueryOff}, Settings{}, false)); !slices.Equal(got, []string{"query"}) {
		t.Errorf("off to redact: %v", got)
	}
}

// The settings in effect apply to what arrives after them.
func TestSetSettings(t *testing.T) {
	l, _ := newLog(t, nil)
	in := sampleEntry(t0, "/a?token=x&page=1", 200)
	in.Request.RequestHeaders = map[string]string{"x-tenant": "acme"}
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{in})
	l.SetSettings(Settings{Query: QueryOff, Headers: []string{"x-tenant"}})
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{in})
	first, second := <-l.queue, <-l.queue
	if first.Query != "token=***&page=1" || first.Headers != nil {
		t.Errorf("first %+v", first)
	}
	if second.Query != "" || second.Headers["x-tenant"].Value != "acme" {
		t.Errorf("second %+v", second)
	}
}

func exportEntries(t *testing.T, l *Log, c *clock, n int, path string) {
	t.Helper()
	for i := range n {
		in := sampleEntry(c.now.Add(time.Duration(i)*time.Second), path, 200)
		in.Request.UserAgent = "=HYPERLINK(\"http://x.test\")"
		l.Receive("edge", []*datav3.HTTPAccessLogEntry{in})
	}
	pump(l)
}

func readGzip(t *testing.T, f *ExportFile) []byte {
	t.Helper()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Bytes()...)
		out = append(out, '\n')
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExportNDJSON(t *testing.T) {
	l, c := newLog(t, nil)
	exportEntries(t, l, c, 3, "/a?token=x")
	f, err := l.Export(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour)}, FormatNDJSON)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := f.Stat(); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", info.Mode(), err)
	}
	lines := strings.Split(strings.TrimSpace(string(readGzip(t, f))), "\n")
	if len(lines) != 3 || f.Entries != 3 || f.Bytes == 0 {
		t.Fatalf("%d lines, %d entries, %d bytes", len(lines), f.Entries, f.Bytes)
	}
	var e Entry
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil || e.Query != "token=***" || e.Time != "2026-12-22T10:15:00Z" {
		t.Errorf("%+v %v", e, err)
	}
	name := f.Name()
	f.Close()
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the export file is left: %v", err)
	}
}

func TestExportCSV(t *testing.T) {
	l, c := newLog(t, nil)
	exportEntries(t, l, c, 2, "/-rm")
	f, err := l.Export(context.Background(), Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour)}, FormatCSV)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(readGzip(t, f)))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || !slices.Equal(rows[0], CSVColumns) {
		t.Fatalf("rows %v", rows)
	}
	col := func(name string) int { return slices.Index(CSVColumns, name) }
	if ua := rows[1][col("userAgent")]; ua != `'=HYPERLINK("http://x.test")` {
		t.Errorf("formula kept: %q", ua)
	}
	if p := rows[1][col("path")]; p != "/-rm" {
		t.Errorf("path %q", p)
	}
	for _, v := range []string{"=1", "+1", "-1", "@x", "\tx", "\rx"} {
		if got := spreadsheetSafe(v); got != "'"+v {
			t.Errorf("%q: %q", v, got)
		}
	}
	f.Close()
	// An empty export still has its header row.
	g, err := l.Export(context.Background(), Query{Since: t0.Add(-48 * time.Hour), Until: t0.Add(-47 * time.Hour)}, FormatCSV)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got := strings.TrimSpace(string(readGzip(t, g))); got != strings.Join(CSVColumns, ",") {
		t.Errorf("empty export %q", got)
	}
}

// Past the bound the export is refused and leaves nothing behind; one runs
// at a time.
func TestExportBounds(t *testing.T) {
	l, c := newLog(t, nil)
	exportEntries(t, l, c, 50, "/a")
	l.exportBounds = exportBounds{maxBytes: 2000, timeout: time.Minute}
	q := Query{Since: t0.Add(-time.Hour), Until: t0.Add(time.Hour)}
	if _, err := l.Export(context.Background(), q, FormatNDJSON); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("over the bound: %v", err)
	}
	if left, _ := os.ReadDir(l.exportPath()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	l.exportBounds = exportBounds{maxBytes: 1 << 30, timeout: time.Minute}
	f, err := l.Export(context.Background(), q, FormatNDJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Export(context.Background(), q, FormatCSV); !errors.Is(err, ErrExportBusy) {
		t.Errorf("two at once: %v", err)
	}
	f.Close()
	g, err := l.Export(context.Background(), q, FormatCSV)
	if err != nil {
		t.Fatalf("after the first: %v", err)
	}
	g.Close()
	// Timed out: an error, never a part.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.Export(ctx, q, FormatNDJSON); !errors.Is(err, ErrExportTimeout) {
		t.Errorf("timeout: %v", err)
	}
	if left, _ := os.ReadDir(l.exportPath()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// What an export stopped part way left is removed at start.
	if err := os.WriteFile(filepath.Join(l.exportPath(), "export-1.gz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Dir: l.Dir()}); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(l.exportPath()); len(left) != 0 {
		t.Errorf("not cleaned at start: %v", left)
	}
}

// The status says when the size bound, not the age, is what limits the log.
func TestLimitedBySize(t *testing.T) {
	set := retention.Settings{AccessLogHours: 168, AccessLogMaxMiB: 64}
	l, c := newLog(t, func() (retention.Settings, bool) { return set, true })
	dir := l.Dir()
	touch(t, dir, "access-2026122005.jsonl", 30<<20)
	touch(t, dir, "access-2026122105.jsonl", 30<<20)
	touch(t, dir, "access-2026122205.jsonl", 1<<20)
	l.clean()
	u := l.Usage()
	if !u.LimitedBySize || u.KeptHours == nil || *u.KeptHours != 29 {
		t.Fatalf("usage %+v kept %v", u, u.KeptHours)
	}
	// Plenty of room: the age is what limits.
	set.AccessLogMaxMiB = 4096
	c.now = c.now.Add(cleanEvery)
	l2, _ := New(Config{Dir: dir, Settings: func() (retention.Settings, bool) { return set, true }, Now: c.Now})
	l2.clean()
	if u := l2.Usage(); u.LimitedBySize {
		t.Errorf("by age: %+v", u)
	}
}
