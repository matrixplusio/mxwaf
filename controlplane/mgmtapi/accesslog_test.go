package mgmtapi

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

// fakeAccessLog records the last query and answers what it is given; its
// exports are a real log's, when it has one, or exportErr.
type fakeAccessLog struct {
	last      accesslog.Query
	res       accesslog.Result
	err       error
	log       *accesslog.Log
	exportErr error
	format    string
	usage     *accesslog.Usage
}

func (f *fakeAccessLog) Search(_ context.Context, q accesslog.Query) (accesslog.Result, error) {
	f.last = q
	return f.res, f.err
}

func (f *fakeAccessLog) Export(ctx context.Context, q accesslog.Query, format string) (*accesslog.ExportFile, error) {
	f.last, f.format = q, format
	if f.exportErr != nil || f.log == nil {
		return nil, f.exportErr
	}
	return f.log.Export(ctx, q, format)
}

func (f *fakeAccessLog) Usage() accesslog.Usage {
	if f.usage != nil {
		return *f.usage
	}
	return accesslog.Usage{Dir: "/var/lib/mxwaf/access-log", On: true}
}

func accessLogServer(t *testing.T, f *fakeAccessLog) func(session, query string) (int, string) {
	t.Helper()
	h, _, _ := tokenServer(t)
	if f != nil {
		h, _, _ = hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f })
	}
	return func(session, query string) (int, string) {
		w := hostAsk(h, "GET", "/api/v1/host/access-log"+query, session, "")
		return w.Code, w.Body.String()
	}
}

// Only the administrators who read the audit log read the access log.
func TestHostAccessLogIsForAdministrators(t *testing.T) {
	f := &fakeAccessLog{}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f })
	for name, session := range map[string]string{"viewer": viewerSession, "narrow": narrowSession, "none": ""} {
		if w := hostAsk(h, "GET", "/api/v1/host/access-log", session, ""); w.Code != 403 && w.Code != 401 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if f.last.Limit != 0 {
		t.Error("searched for one refused")
	}
	// The static token file's holder reads what the audit log's readers
	// read: it is the host's administrator.
	if w := bearerAsk(h, "GET", "/api/v1/host/access-log", goodToken, ""); w.Code != 200 {
		t.Errorf("static token: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "GET", "/api/v1/host/access-log", testSession, ""); w.Code != 200 {
		t.Errorf("admin: %d %s", w.Code, w.Body)
	}
	// Tokens of both kinds, too.
	h2, _, _ := tokenServer(t)
	_, read := makeToken(t, h2, "read")
	_, write := makeToken(t, h2, "write")
	for _, tok := range []string{read, write} {
		if w := bearerAsk(h2, "GET", "/api/v1/host/access-log", tok, ""); w.Code != 403 {
			t.Errorf("token: %d %s", w.Code, w.Body)
		}
	}
	// Without an access log: an administrator is told so.
	if w := hostAsk(h2, "GET", "/api/v1/host/access-log", testSession, ""); w.Code != 503 {
		t.Errorf("none kept: %d %s", w.Code, w.Body)
	}
}

func TestHostAccessLogQuery(t *testing.T) {
	f := &fakeAccessLog{}
	do := accessLogServer(t, f)
	before := time.Now()
	if code, body := do(testSession, ""); code != 200 || !strings.Contains(body, `"items":[]`) || !strings.Contains(body, `"partial":false`) {
		t.Fatalf("default: %d %s", code, body)
	}
	if f.last.Until.Before(before) || f.last.Until.Sub(f.last.Since) != time.Hour || f.last.Limit != 100 {
		t.Errorf("default query %+v", f.last)
	}
	v := url.Values{
		"since": {"2026-12-22T09:00:00Z"}, "until": {"2026-12-22T10:00:00+08:00"}, "requestId": {"5f0c2a4e-0000-4000-8000-000000000001"},
		"host": {"Shop.Example.TEST:443"}, "path": {"/api/订单"}, "status": {"5xx"}, "client": {"::ffff:203.0.113.9"}, "method": {"PROPFIND"}, "limit": {"1000"},
	}
	if code, body := do(testSession, "?"+v.Encode()); code != 400 {
		// since is after until: 10:00+08:00 is 02:00Z.
		t.Errorf("since after until: %d %s", code, body)
	}
	v.Set("until", "2026-12-22T18:00:00+08:00")
	if code, body := do(testSession, "?"+v.Encode()); code != 200 {
		t.Fatalf("all: %d %s", code, body)
	}
	want := accesslog.Query{Since: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), RequestID: "5f0c2a4e-0000-4000-8000-000000000001", Host: "shop.example.test:443",
		PathPrefix: "/api/订单", StatusClass: 5, Client: netip.MustParsePrefix("203.0.113.9/32"), Method: "PROPFIND", Limit: 1000}
	got := f.last
	if !got.Until.Equal(time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("until %v", got.Until)
	}
	got.Until = time.Time{}
	if !got.Since.Equal(want.Since) || got.RequestID != want.RequestID || got.Host != want.Host || got.PathPrefix != want.PathPrefix || got.StatusClass != 5 || got.Status != 0 || got.Client != want.Client || got.Method != want.Method || got.Limit != want.Limit {
		t.Errorf("query %+v", got)
	}
	if code, _ := do(testSession, "?status=404&client=2001:db8::1/32"); code != 200 || f.last.Status != 404 || f.last.Client != netip.MustParsePrefix("2001:db8::/32") {
		t.Errorf("status and cidr: %d %+v", code, f.last)
	}
	for name, q := range map[string]string{
		"unknown":         "?q=1",
		"twice":           "?host=a&host=b",
		"bad time":        "?since=yesterday",
		"over 7 days":     "?since=2026-12-01T00:00:00Z&until=2026-12-09T00:00:00Z",
		"request id":      "?requestId=" + url.QueryEscape("a b"),
		"long request id": "?requestId=" + strings.Repeat("a", 65),
		"host":            "?host=" + url.QueryEscape("a/b"),
		"relative path":   "?path=api",
		"path with query": "?path=" + url.QueryEscape("/a?b"),
		"path control":    "?path=" + url.QueryEscape("/a\nb"),
		"path not utf-8":  "?path=%2F%FF",
		"long path":       "?path=/" + strings.Repeat("a", 2048),
		"status":          "?status=600",
		"status word":     "?status=ok",
		"client":          "?client=example.test",
		"zone":            "?client=" + url.QueryEscape("fe80::1%eth0"),
		"4in6 cidr":       "?client=" + url.QueryEscape("::ffff:10.0.0.0/104"),
		"method":          "?method=" + url.QueryEscape("GET POST"),
		"limit 0":         "?limit=0",
		"limit over":      "?limit=1001",
		"limit word":      "?limit=all",
	} {
		if code, body := do(testSession, q); code != 400 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
}

func TestHostAccessLogPartialAndBusy(t *testing.T) {
	from := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	f := &fakeAccessLog{res: accesslog.Result{Items: []accesslog.Entry{{RequestID: "a", Path: "/"}}, Partial: true, Reason: "budget", ScannedFrom: from, ScannedBytes: 10, SkippedLines: 2}}
	do := accessLogServer(t, f)
	code, body := do(testSession, "")
	var v accessLogView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || !v.Partial || v.Reason != "budget" || v.ScannedFrom == nil || !v.ScannedFrom.Equal(from) || v.SkippedLines != 2 || len(v.Items) != 1 {
		t.Errorf("partial: %d %s", code, body)
	}
	f.err = accesslog.ErrBusy
	if code, _ := do(testSession, ""); code != 429 {
		t.Errorf("busy: %d", code)
	}
}

// The access log's retention: shorter, lower or off is confirmed with a
// reason; longer and higher are not.
func TestHostRetentionAccessLog(t *testing.T) {
	_, do, _ := hostRetentionServer(t, nil)
	if code, body := do("GET", "", testSession); code != 200 || !strings.Contains(body, `"accessLogHours":168`) || !strings.Contains(body, `"maxAccessLogMiB":102400`) {
		t.Fatalf("get: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000,"accessLogHours":720,"accessLogMaxMiB":4096},"resourceVersion":"0"}`, testSession); code != 200 {
		t.Fatalf("longer: %d %s", code, body)
	}
	for name, x := range map[string]struct{ body, field string }{
		"shorter": {`{"settings":{"auditHours":8000,"accessLogHours":24,"accessLogMaxMiB":4096},"resourceVersion":"1"}`, `"field":"accessLogHours"`},
		"lower":   {`{"settings":{"auditHours":8000,"accessLogHours":720,"accessLogMaxMiB":64},"resourceVersion":"1"}`, `"field":"accessLogMaxMiB"`},
		"off":     {`{"settings":{"auditHours":8000,"accessLogHours":720,"accessLogMaxMiB":4096,"accessLogOff":true},"resourceVersion":"1"}`, `"field":"accessLogOff"`},
	} {
		if code, body := do("PUT", x.body, testSession); code != 409 || !strings.Contains(body, x.field) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000,"accessLogHours":720,"accessLogMaxMiB":63},"resourceVersion":"1"}`, testSession); code != 422 {
		t.Errorf("below the bound: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000,"accessLogHours":720,"accessLogMaxMiB":4096,"accessLogOff":true},"resourceVersion":"1","confirmShorten":true,"reason":"不再需要"}`, testSession); code != 200 {
		t.Errorf("off confirmed: %d %s", code, body)
	}
}

// Every way to keep less of the access log is confirmed, from a default or
// to one; keeping as much or more is not.
func TestAccessLogShortenings(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after retention.Settings
		want          int
	}{
		{"cap to the default from 8192", retention.Settings{AccessLogMaxMiB: 8192}, retention.Settings{}, 1},
		{"cap to the least", retention.Settings{}, retention.Settings{AccessLogMaxMiB: 64}, 1},
		{"hours to the default from 720", retention.Settings{AccessLogHours: 720}, retention.Settings{}, 1},
		{"the default hours written out", retention.Settings{}, retention.Settings{AccessLogHours: 168}, 0},
		{"off", retention.Settings{}, retention.Settings{AccessLogOff: true}, 1},
		{"off still, cap lowered", retention.Settings{AccessLogOff: true}, retention.Settings{AccessLogOff: true, AccessLogMaxMiB: 64}, 1},
		{"cap raised", retention.Settings{}, retention.Settings{AccessLogMaxMiB: 102400}, 0},
		{"on again", retention.Settings{AccessLogOff: true}, retention.Settings{}, 0},
	} {
		if got := accessLogShortenings(c.before, c.after, false); len(got) != c.want {
			t.Errorf("%s: %+v, want %d", c.name, got, c.want)
		}
	}
	if got := accessLogShortenings(retention.Settings{}, retention.Settings{AccessLogHours: 8760, AccessLogMaxMiB: 102400}, true); len(got) != 2 {
		t.Errorf("not known before: %+v", got)
	}
}
