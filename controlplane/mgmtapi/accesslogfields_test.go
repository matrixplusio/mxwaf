package mgmtapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
)

func accessLogSettingsServer(t *testing.T) (string, func(method, body, session string) (int, string), *[]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access-log.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "access-log", Secret: "access-log"}
	store := &KubeAccessLogSettings{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "access-log"}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.AccessLog = &fakeAccessLog{}
		c.AccessLogSettings = store
	})
	do := func(method, body, session string) (int, string) {
		w := hostAsk(h, method, "/api/v1/settings/access-log", session, body)
		return w.Code, w.Body.String()
	}
	return path, do, audit
}

// Whatever shows more of the requests is confirmed with a reason, and every
// write is audited; a viewer neither reads nor writes the settings.
func TestAccessLogSettings(t *testing.T) {
	path, do, audit := accessLogSettingsServer(t)
	code, body := do("GET", "", testSession)
	var v accessLogSettingsView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || v.ResourceVersion != "0" || v.Defaults.Query != "redact" ||
		!slices.Contains(v.Defaults.Redact, "token") || !slices.Contains(v.Defaults.SensitiveHeaders, "authorization") || v.Limits.MaxHeaders != 16 {
		t.Fatalf("get: %d %s", code, body)
	}
	if code, _ := do("GET", "", viewerSession); code != 403 {
		t.Errorf("viewer get: %d", code)
	}
	if code, _ := do("PUT", `{"settings":{"query":"off"},"resourceVersion":"0"}`, viewerSession); code != 403 {
		t.Errorf("viewer put: %d", code)
	}
	// Stricter: no confirmation.
	if code, body := do("PUT", `{"settings":{"query":"off"},"resourceVersion":"0"}`, testSession); code != 200 {
		t.Fatalf("stricter: %d %s", code, body)
	}
	if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), `\"query\":\"off\"`) {
		t.Fatalf("stored: %s %v", b, err)
	}
	for name, x := range map[string]struct{ body, field string }{
		"full":   {`{"settings":{"query":"full"},"resourceVersion":"1"}`, `"field":"query"`},
		"header": {`{"settings":{"query":"off","headers":["X-Tenant"]},"resourceVersion":"1"}`, `"field":"headers"`},
	} {
		if code, body := do("PUT", x.body, testSession); code != 409 || !strings.Contains(body, x.field) || !strings.Contains(body, "relaxes") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, body := do("PUT", `{"settings":{"query":"full"},"resourceVersion":"1","confirmRelax":true}`, testSession); code != 409 {
		t.Errorf("no reason: %d %s", code, body)
	}
	for name, b := range map[string]string{
		"bad header": `{"settings":{"headers":["a b"]},"resourceVersion":"1"}`,
		"17 headers": `{"settings":{"headers":["h1","h2","h3","h4","h5","h6","h7","h8","h9","h10","h11","h12","h13","h14","h15","h16","h17"]},"resourceVersion":"1"}`,
		"bad mode":   `{"settings":{"query":"some"},"resourceVersion":"1"}`,
	} {
		if code, body := do("PUT", b, testSession); code != 422 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, body := do("PUT", `{"settings":{"query":"redact"},"resourceVersion":"0"}`, testSession); code != 409 {
		t.Errorf("stale: %d %s", code, body)
	}
	*audit = nil
	if code, body := do("PUT", `{"settings":{"query":"full","headers":["X-Tenant","authorization"]},"resourceVersion":"1","confirmRelax":true,"reason":"排查问题"}`, testSession); code != 200 ||
		!strings.Contains(body, `"headers":["authorization","x-tenant"]`) {
		t.Fatalf("relaxed: %d %s", code, body)
	}
	all := strings.Join(*audit, "\n")
	if !strings.Contains(all, `"resource":"settings/access-log"`) || !strings.Contains(all, "排查问题") || !strings.Contains(all, `"relaxes":true`) {
		t.Errorf("audit: %s", all)
	}
	// Settings that do not read: the problem is said, and a write is
	// confirmed whatever it holds.
	if err := os.WriteFile(path, []byte(`{"configMap":{"version":7,"data":{"access-log.json":"{\"query\":\"loud\"}"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := do("GET", "", testSession); code != 200 || !strings.Contains(body, `"problem":"unreadable"`) {
		t.Errorf("unreadable: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"query":"off"},"resourceVersion":"7"}`, testSession); code != 409 || !strings.Contains(body, "relaxes") {
		t.Errorf("over unreadable: %d %s", code, body)
	}
}

// fakeDecisions answers the join, or fails it.
type fakeDecisions struct {
	events         []eventstore.Event
	err            error
	ids, gateways  []string
	since, until   time.Time
	limit, queries int
}

func (f *fakeDecisions) RequestDecisions(_ context.Context, gateways, ids []string, since, until time.Time, limit int) ([]eventstore.Event, error) {
	f.queries++
	f.gateways, f.ids, f.since, f.until, f.limit = gateways, ids, since, until, limit
	return f.events, f.err
}

// A page's entries carry the WAF's decisions of their requests, looked up
// once; without the event store they come back without, and say so.
func TestAccessLogWAFJoin(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	f := &fakeAccessLog{res: accesslog.Result{Items: []accesslog.Entry{
		{Time: at.Format(time.RFC3339Nano), Gateway: "gw", RequestID: "r1", Path: "/a"},
		{Time: at.Add(time.Second).Format(time.RFC3339Nano), Gateway: "gw", RequestID: "r2", Path: "/b"},
		{Time: at.Add(2 * time.Second).Format(time.RFC3339Nano), Gateway: "other", RequestID: "r1", Path: "/c"},
	}}}
	status := int32(403)
	d := &fakeDecisions{events: []eventstore.Event{
		{Time: at.Add(time.Second), Gateway: "gw", RequestID: "r1", Route: "shop", Outcome: "flagged", Signals: []eventstore.Signal{{ID: "942100", Layer: "rules", Category: "sqli"}}},
		{Time: at.Add(time.Second), Gateway: "gw", RequestID: "r1", Route: "shop", Outcome: "blocked", VerdictStatus: &status,
			Signals: []eventstore.Signal{{ID: "942100", Layer: "rules", Category: "sqli"}, {ID: "sqli.union", Layer: "semantic", Category: "sqli"}}},
	}}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f; c.AccessLogDecisions = d })
	w := hostAsk(h, "GET", "/api/v1/host/access-log", testSession, "")
	var v accessLogView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.WAFUnavailable || len(v.Items) != 3 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if d.queries != 1 || !slices.Equal(d.ids, []string{"r1", "r2"}) || !slices.Equal(d.gateways, []string{"gw", "other"}) ||
		!d.since.Equal(at.Add(-joinBefore)) || !d.until.Equal(at.Add(2*time.Second+joinAfter)) || d.limit != 2*2+10 {
		t.Errorf("query %+v", d)
	}
	waf := v.Items[0].WAF
	if waf == nil || waf.Action != "blocked" || waf.Status == nil || *waf.Status != 403 || !slices.Equal(waf.RuleIDs, []string{"942100"}) ||
		!slices.Equal(waf.Categories, []string{"sqli"}) || !slices.Equal(waf.Layers, []string{"rules", "semantic"}) || waf.Route != "shop" {
		t.Errorf("joined %+v", waf)
	}
	// The same id on another gateway is another request.
	if v.Items[1].WAF != nil || v.Items[2].WAF != nil {
		t.Errorf("joined too much: %+v %+v", v.Items[1].WAF, v.Items[2].WAF)
	}
	d.err = errors.New("down")
	w = hostAsk(h, "GET", "/api/v1/host/access-log", testSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"wafUnavailable":true`) || !strings.Contains(w.Body.String(), `"wafReason":"unavailable"`) ||
		strings.Contains(w.Body.String(), `"waf":`) {
		t.Errorf("store down: %d %s", w.Code, w.Body)
	}
	h2, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f })
	if w := hostAsk(h2, "GET", "/api/v1/host/access-log", testSession, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"wafReason":"not-configured"`) {
		t.Errorf("no store: %d %s", w.Code, w.Body)
	}
}

func exportServer(t *testing.T, f *fakeAccessLog) (func(session, query string) (int, string, string, string), *[]string) {
	t.Helper()
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f })
	return func(session, query string) (int, string, string, string) {
		w := hostAsk(h, "GET", "/api/v1/host/access-log/export"+query, session, "")
		return w.Code, w.Header().Get("Content-Type"), w.Header().Get("Content-Disposition"), w.Body.String()
	}, audit
}

func TestAccessLogExport(t *testing.T) {
	l, err := accesslog.New(accesslog.Config{Dir: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAccessLog{log: l}
	do, audit := exportServer(t, f)
	for name, session := range map[string]string{"viewer": viewerSession, "narrow": narrowSession, "none": ""} {
		if code, _, _, _ := do(session, ""); code != 403 && code != 401 {
			t.Errorf("%s: %d", name, code)
		}
	}
	before := time.Now()
	code, ctype, disp, body := do(testSession, "?format=csv&since=2026-12-01T00:00:00Z&until=2026-12-02T00:00:00Z")
	if code != 200 || ctype != "application/gzip" || disp != `attachment; filename="access-log-20261201T000000Z-20261202T000000Z.csv.gz"` || f.format != "csv" {
		t.Fatalf("csv: %d %q %q", code, ctype, disp)
	}
	zr, err := gzip.NewReader(bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 1 || !slices.Equal(rows[0], accesslog.CSVColumns) {
		t.Errorf("csv rows %v %v", rows, err)
	}
	if code, _, disp, _ := do(testSession, ""); code != 200 || !strings.HasSuffix(disp, `.ndjson.gz"`) || f.last.Until.Before(before) || f.last.Until.Sub(f.last.Since) != 7*24*time.Hour || f.last.Limit != 0 {
		t.Errorf("default: %d %q %+v", code, disp, f.last)
	}
	if code, _, _, body := do(testSession, "?since=2026-09-01T00:00:00Z&until=2026-11-30T00:00:00Z"); code != 200 {
		t.Errorf("90 days: %d %s", code, body)
	}
	for name, q := range map[string]string{
		"91 days": "?since=2026-09-01T00:00:00Z&until=2026-12-01T00:00:00Z",
		"format":  "?format=xlsx",
		"limit":   "?limit=10",
		"twice":   "?format=csv&format=csv",
	} {
		if code, _, _, body := do(testSession, q); code != 400 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	// What the store says comes back as such.
	for want, err := range map[int]error{429: accesslog.ErrExportBusy, 413: accesslog.ErrExportTooLarge, 503: accesslog.ErrExportTimeout} {
		f.exportErr = err
		if code, _, _, body := do(testSession, ""); code != want {
			t.Errorf("%v: %d %s", err, code, body)
		}
	}
	all := strings.Join(*audit, "\n")
	for _, s := range []string{`"event":"access log export"`, `"format":"csv"`, `"entries":0`, `"outcome":"refused"`, `"status":413`, `"status":429`, `"since":"2026-12-01T00:00:00Z"`} {
		if !strings.Contains(all, s) {
			t.Errorf("audit lacks %s: %s", s, all)
		}
	}
	// The export's file is gone once sent.
	if left, _ := os.ReadDir(filepath.Join(l.Dir(), "export")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

// Every search is audited, with its filters and what came of it.
func TestAccessLogSearchAudited(t *testing.T) {
	f := &fakeAccessLog{res: accesslog.Result{Items: []accesslog.Entry{{RequestID: "a"}}}}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f })
	hostAsk(h, "GET", "/api/v1/host/access-log?host=shop.test&status=5xx", testSession, "")
	hostAsk(h, "GET", "/api/v1/host/access-log?limit=0", testSession, "")
	hostAsk(h, "GET", "/api/v1/host/access-log", viewerSession, "")
	f.err = accesslog.ErrBusy
	hostAsk(h, "GET", "/api/v1/host/access-log", testSession, "")
	var searches []map[string]any
	for _, line := range *audit {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == "access log search" {
			searches = append(searches, m)
		}
	}
	if len(searches) != 4 {
		t.Fatalf("%d searches audited: %v", len(searches), *audit)
	}
	ok := searches[0]
	filters, _ := ok["filters"].(map[string]any)
	if ok["outcome"] != "done" || ok["count"] != 1.0 || filters["host"] != "shop.test" || filters["status"] != "5xx" || ok["caller"] == "" {
		t.Errorf("done: %v", ok)
	}
	for i, want := range []float64{400, 403, 429} {
		if s := searches[i+1]; s["outcome"] != "refused" || s["status"] != want {
			t.Errorf("refused %d: %v", i, s)
		}
	}
}

// The access log's retention status says how far back it goes and whether
// the size bound is what limits it.
func TestHostRetentionAccessLogKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retention.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "retention", Secret: "retention"}
	kept := int64(30)
	f := &fakeAccessLog{usage: &accesslog.Usage{Dir: "/var/lib/mxwaf/access-log", On: true, KeptHours: &kept, LimitedBySize: true}}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Retention = &KubeRetention{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "retention"}
		c.AccessLog = f
	})
	w := hostAsk(h, "GET", "/api/v1/settings/retention", testSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"keptHours":30`) || !strings.Contains(w.Body.String(), `"limitedBySize":true`) ||
		!strings.Contains(w.Body.String(), `"accessLogMaxMiB":4096`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Review M-5: the access log's searches and exports, which an administrator
// may make many of, are a class of their own: a flood of them never takes
// the rate or the rows of what was changed.
func TestAccessLogReadsHaveTheirOwnClass(t *testing.T) {
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	f := &fakeAccessLog{}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.AccessLog = f; c.Audit = log })
	for range 300 {
		hostAsk(h, "GET", "/api/v1/host/access-log", testSession, "")
	}
	reads := len(log.queue)
	if reads == 0 || reads > auditReadBurst+5 {
		t.Fatalf("%d searches queued", reads)
	}
	for range reads {
		if row := <-log.queue; row.Class != classRead {
			t.Fatalf("a search's record in %q", row.Class)
		}
	}
	for range 300 {
		log.Record(map[string]any{"event": "access log search", "caller": "mxwaf-account:admin", "outcome": "refused", "status": 429})
	}
	reads = len(log.queue)
	for range 100 {
		log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:admin", "relaxes": true, "outcome": "applied"})
	}
	if len(log.queue)-reads != 100 {
		t.Fatalf("searches took the writes' room: %d of 100", len(log.queue)-reads)
	}
	// Their rows are trimmed among themselves.
	db := &fakeAuditDB{rows: []accounts.AuditRow{{Event: "write", Class: "normal", Relaxes: true}}}
	for range MinAuditLimits.Read + 10 {
		db.rows = append(db.rows, accounts.AuditRow{Event: "access log search", Class: "read"})
	}
	small := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, AuditLimits{Read: 1}, logr.Discard())
	small.purge(db)
	count := map[string]int{}
	for _, r := range db.rows {
		count[r.Class]++
	}
	if count["normal"] != 1 || count["read"] != int(MinAuditLimits.Read) {
		t.Fatalf("%v", count)
	}
	if st := small.Standing(context.Background()); !slices.ContainsFunc(st.Classes, func(c auditClassUsage) bool { return c.Class == "read" }) {
		t.Errorf("read not shown: %+v", st.Classes)
	}
	// An edition without audited reads does not show the class.
	k8s := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, AuditLimits{Normal: 1}, logr.Discard())
	if st := k8s.Standing(context.Background()); slices.ContainsFunc(st.Classes, func(c auditClassUsage) bool { return c.Class == "read" }) {
		t.Errorf("read shown: %+v", st.Classes)
	}
}

// Review M-6: an export that would take more than half of the free disk is
// refused.
func TestAccessLogExportNoSpace(t *testing.T) {
	f := &fakeAccessLog{exportErr: accesslog.ErrExportNoSpace}
	do, _ := exportServer(t, f)
	if code, _, _, body := do(testSession, ""); code != 503 || !strings.Contains(body, "free disk space") {
		t.Errorf("no space: %d %s", code, body)
	}
}

// floodServer is a host with an access log and an audit copy, asking as a
// session or a token from an address.
func floodServer(t *testing.T) (*AuditLog, func(method, target, session, token, addr string) int) {
	t.Helper()
	alog := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	alog.SetDB(&fakeAuditDB{})
	l, err := accesslog.New(accesslog.Config{Dir: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.Audit = alog; c.AccessLog = &fakeAccessLog{log: l} })
	return alog, func(method, target, session, token, addr string) int {
		r := httptest.NewRequest(method, "https://localhost"+target, nil)
		r.RemoteAddr = addr
		if session != "" {
			r.AddCookie(&http.Cookie{Name: fileSessionCookie, Value: session})
			r.Header.Set(csrfHeader, accounts.CSRFToken(session))
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
}

func drainAudit(a *AuditLog) map[string]int {
	out := map[string]int{}
	for len(a.queue) > 0 {
		r := <-a.queue
		out[r.Event+"/"+r.Class+"/"+r.Result+"/"+r.Actor]++
	}
	return out
}

// Review H-1: neither one administrator's searches nor accounts refused
// from many addresses take the room of another administrator's search or
// export records.
func TestAccessLogFloodsKeepExports(t *testing.T) {
	const q = "/api/v1/host/access-log?since=2026-12-22T00:00:00Z&until=2026-12-22T00:01:00Z"
	const export = "/api/v1/host/access-log/export?format=ndjson&since=2026-12-22T00:00:00Z&until=2026-12-22T00:01:00Z"
	t.Run("one administrator searching", func(t *testing.T) {
		alog, ask := floodServer(t)
		flood := map[string]int{}
		for range 400 {
			ask("GET", q, "", goodToken, "127.0.0.2:1")
			for k, v := range drainAudit(alog) {
				flood[k] += v
			}
		}
		if s := ask("GET", q, testSession, "", "127.0.0.1:1"); s != 200 {
			t.Fatalf("search %d", s)
		}
		if e := ask("GET", export, testSession, "", "127.0.0.1:1"); e != 200 {
			t.Fatalf("export %d", e)
		}
		got := drainAudit(alog)
		if got["access log search/read/success/"+accountPrefix+"admin"] != 1 || got["access log export/normal/success/"+accountPrefix+"admin"] != 1 {
			t.Errorf("flood %v; after it %v", flood, got)
		}
	})
	t.Run("refused from many addresses", func(t *testing.T) {
		alog, ask := floodServer(t)
		refused := 0
		for i := range 400 {
			if ask("GET", q, viewerSession, "", fmt.Sprintf("10.0.0.%d:1", i%25+1)) == 403 {
				refused++
			}
			for k := range drainAudit(alog) {
				if !strings.Contains(k, "/refused/refused/") {
					t.Fatalf("a refused search in %q", k)
				}
			}
		}
		if refused == 0 {
			t.Fatal("nothing refused")
		}
		if e := ask("GET", export, testSession, "", "127.0.0.1:1"); e != 200 {
			t.Fatalf("export %d", e)
		}
		if got := drainAudit(alog); got["access log export/normal/success/"+accountPrefix+"admin"] != 1 {
			t.Errorf("after the flood: %v", got)
		}
	})
	t.Run("exports per caller", func(t *testing.T) {
		alog, ask := floodServer(t)
		codes := map[int]int{}
		for range exportBurst + 2 {
			codes[ask("GET", export, testSession, "", "127.0.0.1:1")]++
		}
		if codes[200] != exportBurst || codes[429] != 2 {
			t.Errorf("%v", codes)
		}
		got := drainAudit(alog)
		if got["access log export/normal/success/"+accountPrefix+"admin"] != exportBurst {
			t.Errorf("%v", got)
		}
		// Another caller is not held back.
		if e := ask("GET", export, "", goodToken, "127.0.0.2:1"); e != 200 {
			t.Errorf("token export %d", e)
		}
	})
}

// An export's record is kept past its class's rate, and the last quarter of
// the queue is the normal class's alone.
func TestAuditCopyKeepsExportsAndWrites(t *testing.T) {
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	for range 2 * auditBurst {
		log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:a", "outcome": "applied"})
	}
	n := len(log.queue)
	log.Record(map[string]any{"event": "access log export", "caller": "mxwaf-account:b", "outcome": "done", "status": 200})
	if len(log.queue) != n+1 {
		t.Fatal("an export's record dropped for the normal class's rate")
	}
	// A fresh copy: the normal class's rate is spent above.
	log = NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	for i := 0; len(log.queue) < auditQueue-auditSpare; i++ {
		log.Record(map[string]any{"event": "access log search", "caller": fmt.Sprintf("api-token:t%d", i), "outcome": "done", "status": 200})
	}
	full := len(log.queue)
	log.Record(map[string]any{"event": "access log search", "caller": "api-token:late", "outcome": "done", "status": 200})
	log.Record(map[string]any{"event": "write refused", "caller": "mxwaf-account:v", "outcome": "refused"})
	if len(log.queue) != full {
		t.Fatalf("past the spare room a %d-th record of another class was queued", len(log.queue))
	}
	log.Record(map[string]any{"event": "access log export", "caller": "mxwaf-account:b", "outcome": "done", "status": 200})
	log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:a", "outcome": "applied"})
	if len(log.queue) != full+2 {
		t.Fatalf("an export or a write found no room: %d", len(log.queue)-full)
	}
}
