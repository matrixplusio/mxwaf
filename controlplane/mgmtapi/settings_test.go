package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

// fakeAuditDB keeps rows and the queries asked.
type fakeAuditDB struct {
	mu      sync.Mutex
	rows    []accounts.AuditRow
	queries []accounts.AuditQuery
	fail    error
	trims   []string
}

func (f *fakeAuditDB) AppendAudit(_ context.Context, rows []accounts.AuditRow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.rows = append(f.rows, rows...)
	return nil
}

func (f *fakeAuditDB) ListAudit(_ context.Context, q accounts.AuditQuery) ([]accounts.AuditRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
	var out []accounts.AuditRow
	for i, r := range f.rows {
		r.ID = int64(i + 1)
		out = append(out, r)
	}
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func (f *fakeAuditDB) AuditDaily(_ context.Context, since, _ time.Time, offset int) ([]accounts.AuditDayCount, error) {
	first := (since.Unix() + int64(offset)) / 86400
	return []accounts.AuditDayCount{{Day: first, Result: "success", Count: 3}, {Day: first + 6, Result: "refused", Count: 2}, {Day: first + 9, Result: "success", Count: 99}}, nil
}

func (f *fakeAuditDB) PurgeAudit(context.Context, time.Time) (int64, error) { return 0, nil }

func (f *fakeAuditDB) TrimAudit(_ context.Context, class string, most int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trims = append(f.trims, fmt.Sprintf("%s:%d", class, most))
	// The newest most of the class are kept, every other class's all.
	var kept []accounts.AuditRow
	seen := int64(0)
	for i := len(f.rows) - 1; i >= 0; i-- {
		if f.rows[i].Class == class {
			if seen++; seen > most {
				continue
			}
		}
		kept = append([]accounts.AuditRow{f.rows[i]}, kept...)
	}
	n := int64(len(f.rows) - len(kept))
	f.rows = kept
	return n, nil
}

func settingsScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// settingsServer serves with accounts, bearer alice allowed to list WAF
// policies cluster-wide and bob not, and what change sets.
func settingsServer(t *testing.T, audit *[]string, change func(*Config)) http.Handler {
	t.Helper()
	cfg := Config{
		Authn:    fakeAuthn{"alice-token": alice, "bob-token": bob, "carol-token": carol},
		Authz:    fakeAuthz{"alice list wafpolicies  ": true, "carol list wafpolicies  ": true, "carol update wafpolicies  ": true},
		Reader:   fake.NewClientBuilder().WithScheme(settingsScheme(t)).Build(),
		Audit:    recorder{audit},
		Accounts: testAccounts(),
		Log:      logr.Discard(),
	}
	if change != nil {
		change(&cfg)
	}
	return mustHandler(t, cfg)
}

// Who reads the audit log: administrators alone, an account of every
// namespace with the admin role or a token that may update WAF policies
// cluster-wide; a viewer of every namespace is refused.
var auditReaders = []struct {
	name string
	as   asked
	want int
}{
	{"admin account", asked{session: testSession}, 200},
	{"viewer of every namespace", asked{session: viewerSession}, 403},
	{"account of one namespace", asked{session: narrowSession}, 403},
	{"token that may only list", asked{token: "alice-token"}, 403},
	{"token that may update cluster-wide", asked{token: "carol-token"}, 200},
	{"token not allowed", asked{token: "bob-token"}, 403},
	{"no credential", asked{}, 401},
}

// Who reads what only global administrators read: accounts of every
// namespace and tokens that may list WAF policies cluster-wide.
var platformReaders = []struct {
	name string
	as   asked
	want int
}{
	{"admin account", asked{session: testSession}, 200},
	{"viewer of every namespace", asked{session: viewerSession}, 200},
	{"account of one namespace", asked{session: narrowSession}, 403},
	{"token allowed cluster-wide", asked{token: "alice-token"}, 200},
	{"token not allowed", asked{token: "bob-token"}, 403},
	{"no credential", asked{}, 401},
}

func TestAuditLogQueries(t *testing.T) {
	db := &fakeAuditDB{rows: []accounts.AuditRow{{Event: "write", Result: "success", Record: json.RawMessage(`{"x":1}`)}, {Event: "sign-in", Result: "success", Record: json.RawMessage(`{}`)}}}
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	var audit []string
	h := settingsServer(t, &audit, func(c *Config) { c.AuditLog = log })

	// Before the database is reached: 503, said so, not a 500.
	if w := ask(h, "GET", "/api/v1/audit", asked{session: testSession}); w.Code != 503 || !strings.Contains(w.Body.String(), "not reached") {
		t.Errorf("not reached: %d %s", w.Code, w.Body)
	}
	log.SetDB(db)
	for _, c := range auditReaders {
		for _, path := range []string{"/api/v1/audit", "/api/v1/audit/daily"} {
			if w := ask(h, "GET", path, c.as); w.Code != c.want {
				t.Errorf("%s %s: %d", c.name, path, w.Code)
			}
		}
	}
	// Refused before the query: bounds, and nothing unknown.
	db.queries = nil
	now := time.Now().UTC()
	for name, q := range map[string]string{
		"range over 31 days":  "since=" + url.QueryEscape(now.Add(-32*24*time.Hour).Format(time.RFC3339)),
		"since after until":   "since=" + url.QueryEscape(now.Add(time.Hour).Format(time.RFC3339)),
		"since not a time":    "since=yesterday",
		"until not a time":    "until=1",
		"limit over 100":      "limit=101",
		"limit 0":             "limit=0",
		"limit not a number":  "limit=x",
		"relaxes not boolean": "relaxes=maybe",
		"result unknown":      "result=ok",
		"operation unknown":   "operation=patch",
		"event not a name":    "event=" + url.QueryEscape("write'; --"),
		"actor control":       "actor=" + url.QueryEscape("a\x00b"),
		"actor too long":      "actor=" + strings.Repeat("a", 257),
		"twice":               "result=success&result=refused",
		"unknown parameter":   "namespace=shop",
		"forged continue":     "continue=abc.def",
	} {
		if w := ask(h, "GET", "/api/v1/audit?"+q, asked{session: testSession}); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if len(db.queries) != 0 {
		t.Errorf("queried for refused requests: %d", len(db.queries))
	}
	// Refused callers cost no query either.
	if w := ask(h, "GET", "/api/v1/audit?limit=101", asked{session: narrowSession}); w.Code != 403 || len(db.queries) != 0 {
		t.Errorf("unauthorised: %d, %d queries", w.Code, len(db.queries))
	}
	w := ask(h, "GET", "/api/v1/audit?limit=1&relaxes=true&result=success&operation=update&event=write&actor=mxwaf-account:admin", asked{session: testSession})
	if w.Code != 200 || len(db.queries) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	q := db.queries[0]
	if q.Limit != 1 || q.Relaxes == nil || !*q.Relaxes || q.Result != "success" || q.Operation != "update" || q.Event != "write" || q.Actor != "mxwaf-account:admin" || q.Until.Sub(q.Since) != defaultAuditRange {
		t.Errorf("%+v", q)
	}
	var page struct {
		Items    []map[string]any `json:"items"`
		Continue string           `json:"continue"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Continue == "" {
		t.Fatalf("%v %s", err, w.Body)
	}
	if rec, ok := page.Items[0]["record"].(map[string]any); !ok || rec["x"] != float64(1) {
		t.Errorf("record: %v", page.Items[0])
	}
	// The token goes with this query, this caller.
	next := "/api/v1/audit?limit=1&relaxes=true&result=success&operation=update&event=write&actor=mxwaf-account:admin&continue=" + url.QueryEscape(page.Continue)
	if w := ask(h, "GET", next, asked{session: testSession}); w.Code != 200 || db.queries[1].AfterID != 1 {
		t.Errorf("next page: %d %+v", w.Code, db.queries[1])
	}
	if w := ask(h, "GET", "/api/v1/audit?limit=1&continue="+url.QueryEscape(page.Continue), asked{session: testSession}); w.Code != 400 {
		t.Errorf("token of another query: %d", w.Code)
	}
	if w := ask(h, "GET", next, asked{token: "carol-token"}); w.Code != 400 {
		t.Errorf("token of another caller: %d", w.Code)
	}

	// Seven days, today included, zeros filled, out of range left out.
	w = ask(h, "GET", "/api/v1/audit/daily?tz=480", asked{session: testSession})
	var daily struct {
		TZ   int `json:"tz"`
		Days []struct {
			Date             string
			Success, Refused int64
		} `json:"days"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &daily); err != nil || w.Code != 200 || daily.TZ != 480 || len(daily.Days) != 7 {
		t.Fatalf("%v %d %s", err, w.Code, w.Body)
	}
	if daily.Days[0].Success != 3 || daily.Days[6].Refused != 2 || daily.Days[6].Date != time.Now().In(time.FixedZone("", 480*60)).Format(time.DateOnly) {
		t.Errorf("%+v", daily.Days)
	}
	for _, bad := range []string{"tz=841", "tz=-721", "tz=x", "tz=1&tz=2", "days=30"} {
		if w := ask(h, "GET", "/api/v1/audit/daily?"+bad, asked{session: testSession}); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}

// Without the account database there is no audit log to read: 503 and why.
func TestAuditLogNotConfigured(t *testing.T) {
	var audit []string
	h := settingsServer(t, &audit, nil)
	for _, path := range []string{"/api/v1/audit", "/api/v1/audit/daily"} {
		w := ask(h, "GET", path, asked{token: "carol-token"})
		if w.Code != 503 || !strings.Contains(w.Body.String(), "not configured") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		for _, refused := range []asked{{token: "bob-token"}, {token: "alice-token"}, {session: viewerSession}} {
			if w := ask(h, "GET", path, refused); w.Code != 403 {
				t.Errorf("%s: authorised first: %d", path, w.Code)
			}
		}
	}
}

func TestAuditLogCopies(t *testing.T) {
	var out bytes.Buffer
	log := NewAuditLog(NewJSONLines(&out), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	db := &fakeAuditDB{}
	log.SetDB(db)
	log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:admin", "source": "192.0.2.1", "operation": "update", "resource": "wafpolicies",
		"namespace": "shop", "name": "a\x00b", "status": 200, "outcome": "applied", "relaxes": true, "request": "r1"})
	// A field named like a credential never goes anywhere.
	log.Record(map[string]any{"event": "account create", "caller": "x", "account": "bob", "password": "hunter2", "csrfToken": "c", "Session": "s", "bearerToken": "t", "outcome": "done"})
	log.Record(map[string]any{"event": "write intent", "caller": "x"})
	log.Record(map[string]any{"event": "sign-in refused", "account": "bob", "reason": "password"})
	log.Record(map[string]any{"event": "sign-in", "account": "bob"})
	log.Record(map[string]any{"event": "write", "outcome": "unknown"})
	if strings.Count(out.String(), "\n") != 6 {
		t.Fatalf("standard output: %q", out.String())
	}
	for _, secret := range []string{"hunter2", `"csrfToken":`, `"Session":`, `"bearerToken":`, `"password":`} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("%s written out", secret)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = log.Run(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		db.mu.Lock()
		n := len(db.rows)
		db.mu.Unlock()
		if n == 6 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if len(db.rows) != 6 {
		t.Fatalf("%d rows", len(db.rows))
	}
	r := db.rows[0]
	if r.Actor != "mxwaf-account:admin" || r.Name != "ab" || r.Status == nil || *r.Status != 200 || !r.Relaxes || r.Result != "success" || r.Time.IsZero() || !json.Valid(r.Record) {
		t.Errorf("%+v", r)
	}
	if strings.Contains(string(db.rows[1].Record), "hunter2") || db.rows[1].Actor != "x" {
		t.Errorf("%+v", db.rows[1])
	}
	for i, want := range []string{"success", "success", "intent", "refused", "success", "unknown"} {
		if db.rows[i].Result != want {
			t.Errorf("row %d: %s, want %s", i, db.rows[i].Result, want)
		}
	}
	// The actor is who was authenticated; a refused sign-in names a target
	// and no actor (review L-3).
	if db.rows[3].Actor != "" || db.rows[3].Target != "bob" {
		t.Errorf("refused sign-in: %+v", db.rows[3])
	}
	if db.rows[4].Actor != "mxwaf-account:bob" || db.rows[1].Actor != "x" || db.rows[1].Target != "bob" {
		t.Errorf("sign-in %+v, account create %+v", db.rows[4], db.rows[1])
	}
}

// A database that is not there, or behind, never holds up a request: the
// copy is dropped and counted, standard output keeps every record.
func TestAuditLogNeverBlocks(t *testing.T) {
	var out bytes.Buffer
	log := NewAuditLog(NewJSONLines(&out), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	start := time.Now()
	for range auditQueue + 10 {
		log.Record(map[string]any{"event": "write"})
	}
	if time.Since(start) > 2*time.Second {
		t.Error("recording waited for the database")
	}
	// Past the copy's rate, dropped; standard output has every one.
	if len(log.queue) > auditBurst+5 || strings.Count(out.String(), "\n") != auditQueue+10 {
		t.Errorf("queued %d, written out %d", len(log.queue), strings.Count(out.String(), "\n"))
	}
	// A database that fails: dropped after one retry, the next batch tried.
	db := &fakeAuditDB{fail: errors.New("down")}
	log.write(context.Background(), db, []accounts.AuditRow{{Event: "x"}})
	if len(db.rows) != 0 {
		t.Error("written by a failing database")
	}
}

// appearanceServer serves the settings from a ConfigMap in a fake cluster.
func appearanceServer(t *testing.T, audit *[]string, objs ...client.Object) (http.Handler, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	h := settingsServer(t, audit, func(cfg *Config) {
		cfg.Appearance = &KubeAppearance{Reader: c, Writer: c, Namespace: "mxwaf-system", Name: "mxwaf-appearance"}
		cfg.OwnNamespace = "mxwaf-system"
	})
	return h, c
}

func lookMap(raw string) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "mxwaf-appearance"}}
	if raw != "" {
		cm.Data = map[string]string{appearance.Key: raw}
	}
	return cm
}

func readLook(t *testing.T, h http.Handler) appearanceView {
	t.Helper()
	w := ask(h, "GET", "/api/v1/settings/appearance", asked{session: testSession})
	var v appearanceView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return v
}

func putLook(h http.Handler, as asked, body string) *httptest.ResponseRecorder {
	as.body, as.contentType = body, "application/json"
	return ask(h, "PUT", "/api/v1/settings/appearance", as)
}

func TestAppearanceSettings(t *testing.T) {
	var audit []string
	h, c := appearanceServer(t, &audit, lookMap(`{"siteName":"Old"}`))
	for _, rd := range platformReaders {
		if w := ask(h, "GET", "/api/v1/settings/appearance", rd.as); w.Code != rd.want {
			t.Errorf("read, %s: %d", rd.name, w.Code)
		}
	}
	v := readLook(t, h)
	if v.Settings.SiteName != "Old" || v.ResourceVersion == "" || v.Defaults.BrandColor != appearance.DefaultBrandColor || v.ConfigMap != "mxwaf-system/mxwaf-appearance" {
		t.Fatalf("%+v", v)
	}
	body := func(extra string) string {
		return `{"siteName":"Shop","brandColor":"#00a870","poweredBy":false,"resourceVersion":"` + v.ResourceVersion + `"` + extra + `}`
	}
	csrf := accounts.CSRFToken(testSession)
	// Only a global administrator account, with its session's CSRF token.
	for name, c := range map[string]struct {
		as   asked
		want int
	}{
		"no CSRF token":              {asked{session: testSession}, 403},
		"another session's token":    {asked{session: testSession, csrf: accounts.CSRFToken(viewerSession)}, 403},
		"from another site":          {asked{session: testSession, csrf: csrf, origin: "https://evil.example"}, 403},
		"viewer of every namespace":  {asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession)}, 403},
		"admin of one namespace":     {asked{session: narrowSession, csrf: accounts.CSRFToken(narrowSession)}, 403},
		"must change its password":   {asked{session: mustChangeSession, csrf: accounts.CSRFToken(mustChangeSession)}, 403},
		"a token, even cluster-wide": {asked{token: "alice-token"}, 403},
	} {
		if w := putLook(h, c.as, body("")); w.Code != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if got := readLook(t, h); got.Settings.SiteName != "Old" {
		t.Fatalf("written by a refused caller: %+v", got)
	}
	admin := asked{session: testSession, csrf: csrf}
	// The module's own checks, refused whole with what is wrong.
	for name, bad := range map[string]string{
		"title too long":     `"title":"` + strings.Repeat("拦", 81) + `"`,
		"control in title":   `"title":"a\tb"`,
		"line break in name": `"siteName":"a\nb"`,
		"bidi override":      `"description":"a‮b"`,
		"colour name":        `"brandColor":"red"`,
		"colour with CSS":    `"brandColor":"#000000;}"`,
		"leading space":      `"siteName":" x"`,
	} {
		b := `{` + bad + `,"resourceVersion":"` + v.ResourceVersion + `"}`
		if w := putLook(h, admin, b); w.Code != 422 || !strings.Contains(w.Body.String(), "problems") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for name, b := range map[string]string{
		"no version":    `{"siteName":"x"}`,
		"unknown field": body(`,"footerHTML":"<b>"`),
		"not JSON":      `siteName=x`,
	} {
		if w := putLook(h, admin, b); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	audit = nil
	w := putLook(h, admin, body(""))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var cm corev1.ConfigMap
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "mxwaf-system", Name: "mxwaf-appearance"}, &cm); err != nil {
		t.Fatal(err)
	}
	if stored, err := appearance.Parse([]byte(cm.Data[appearance.Key])); err != nil || stored.SiteName != "Shop" || stored.ShowPoweredBy() {
		t.Fatalf("%v %+v", err, stored)
	}
	// Recorded with what was and what is, relaxing nothing.
	var write map[string]any
	for _, l := range audit {
		var f map[string]any
		_ = json.Unmarshal([]byte(l), &f)
		if f["event"] == "write" {
			write = f
		}
	}
	if write == nil || write["resource"] != appearanceResource || write["relaxes"] != false || write["outcome"] != "applied" || write["caller"] != "mxwaf-account:admin" ||
		!strings.Contains(write["before"].(string), "Old") || !strings.Contains(write["after"].(string), "Shop") {
		t.Errorf("audit: %v", audit)
	}
	// Over the version read before: a conflict, nothing overwritten.
	if w := putLook(h, admin, `{"siteName":"Stale","resourceVersion":"`+v.ResourceVersion+`"}`); w.Code != 409 {
		t.Errorf("stale: %d %s", w.Code, w.Body)
	}
	if got := readLook(t, h); got.Settings.SiteName != "Shop" {
		t.Errorf("overwritten: %+v", got)
	}
	// Back to the defaults: nothing stored.
	now := readLook(t, h)
	if w := putLook(h, admin, `{"resourceVersion":"`+now.ResourceVersion+`"}`); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	_ = c.Get(context.Background(), client.ObjectKey{Namespace: "mxwaf-system", Name: "mxwaf-appearance"}, &cm)
	if _, ok := cm.Data[appearance.Key]; ok {
		t.Errorf("%v", cm.Data)
	}
}

// A ConfigMap that is gone is not made again: said, with what to do.
func TestAppearanceMissing(t *testing.T) {
	var audit []string
	h, _ := appearanceServer(t, &audit)
	v := readLook(t, h)
	if v.Problem != "missing" || v.ResourceVersion != "" {
		t.Fatalf("%+v", v)
	}
	w := putLook(h, asked{session: testSession, csrf: accounts.CSRFToken(testSession)}, `{"siteName":"x","resourceVersion":"1"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "helm upgrade") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// Stored past the API and not valid: shown as unset, and writable.
	h, _ = appearanceServer(t, &audit, lookMap(`{"brandColor":"red"}`))
	v = readLook(t, h)
	if v.Problem != "unreadable" || !v.Settings.IsZero() {
		t.Fatalf("%+v", v)
	}
	if w := putLook(h, asked{session: testSession, csrf: accounts.CSRFToken(testSession)}, `{"brandColor":"#000000","resourceVersion":"`+v.ResourceVersion+`"}`); w.Code != 200 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestErrorPages(t *testing.T) {
	ns := gatewayv1.Namespace("mxwaf-system")
	params := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "edge-params"},
		Data:       map[string]string{"parameters.json": `{"replicas":2}`, "errorPage.503.html": "<p>secret internals</p>", "errorPage.404.json": `{"e":1}`},
	}).Build()
	reader := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "edge"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "x", ParametersRef: &gatewayv1.ParametersReference{Kind: "ConfigMap", Name: "edge-params", Namespace: &ns}}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "plain"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "x"}},
	).Build()
	var audit []string
	h := settingsServer(t, &audit, func(c *Config) {
		c.Reader = reader
		c.Parameters = &ParameterConfigMaps{Namespace: "mxwaf-system", Readers: map[string]client.Reader{"edge-params": params, "gone": params}}
	})
	for _, rd := range platformReaders {
		if w := ask(h, "GET", "/api/v1/settings/error-pages", rd.as); w.Code != rd.want {
			t.Errorf("%s: %d", rd.name, w.Code)
		}
	}
	w := ask(h, "GET", "/api/v1/settings/error-pages", asked{session: testSession})
	if strings.Contains(w.Body.String(), "secret internals") {
		t.Fatal("a page's content shown")
	}
	var body struct{ Items []errorPagesView }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Items) != 2 {
		t.Fatalf("%v %s", err, w.Body)
	}
	edge := body.Items[0]
	if edge.ConfigMap != "mxwaf-system/edge-params" || len(edge.Classes) != 1 || edge.Classes[0] != "edge" || !edge.Usable || len(edge.Pages) != 2 ||
		edge.Pages[0].Status != 404 || edge.Pages[0].ContentType != "application/json" || edge.Pages[1].Bytes != len("<p>secret internals</p>") {
		t.Errorf("%+v", edge)
	}
	if body.Items[1].Problem != "missing" {
		t.Errorf("%+v", body.Items[1])
	}
}

type fakeEventStatus struct {
	rows    []eventstore.ReplicaStatus
	err     error
	ships   []eventstore.ShipGateway
	shipErr error
}

func (f fakeEventStatus) StoreStatus(context.Context) ([]eventstore.ReplicaStatus, error) {
	return f.rows, f.err
}

func (f fakeEventStatus) ShipStatus(context.Context) ([]eventstore.ShipGateway, bool, error) {
	return f.ships, false, f.shipErr
}

func TestEventOutput(t *testing.T) {
	read := func(status EventStatus, as asked) (int, map[string]eventOutputPart) {
		t.Helper()
		var audit []string
		h := settingsServer(t, &audit, func(c *Config) { c.EventStatus = status })
		w := ask(h, "GET", "/api/v1/settings/event-output", as)
		var body map[string]eventOutputPart
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	for _, rd := range platformReaders {
		if code, _ := read(nil, rd.as); code != rd.want {
			t.Errorf("%s: %d", rd.name, code)
		}
	}
	admin := asked{session: testSession}
	if _, b := read(nil, admin); b["store"].Available || !strings.Contains(b["store"].Reason, "no event store") || b["forwarding"].Available || b["forwarding"].Reason == "" {
		t.Errorf("none: %+v", b)
	}
	// The sidecars' reports: real numbers, stale ones marked, a gateway
	// whose sidecar is too old to report said so, never a number for it.
	seen := time.Now().Add(-time.Minute)
	ships := []eventstore.ShipGateway{
		{Gateway: "shop.edge", Instances: []eventstore.ShipInstance{
			{Instance: "p1", Updated: time.Now(), Counts: map[string]uint64{"received": 9, "store_delivered": 9}},
			{Instance: "p0", Updated: time.Now().Add(-time.Hour), Counts: map[string]uint64{"store_failed": 4}},
		}},
		{Gateway: "blog.edge", Instances: []eventstore.ShipInstance{}, UnreportedSeen: &seen},
	}
	_, b := read(fakeEventStatus{ships: ships}, admin)
	f := b["forwarding"]
	if !f.Available || len(f.Gateways) != 2 || f.Gateways[0].Instances[0].Counts["received"] != 9 || !f.Gateways[0].Instances[1].Stale ||
		!f.Gateways[1].Unreported || len(f.Gateways[1].Instances) != 0 || f.Health != "degraded" {
		t.Errorf("forwarding: %+v", f)
	}
	// A gateway gone back to a sidecar that does not report: the last
	// numbers of the one that did are there, marked stopped, out of health.
	later := time.Now().Add(time.Second)
	rolledBack := []eventstore.ShipGateway{{Gateway: "shop.edge", UnreportedSeen: &later, Instances: []eventstore.ShipInstance{
		{Instance: "p1", Updated: time.Now(), Counts: map[string]uint64{"store_failed": 3}}}}}
	_, b = read(fakeEventStatus{ships: rolledBack}, admin)
	if f := b["forwarding"]; len(f.Gateways) != 1 || len(f.Gateways[0].Instances) != 1 || !f.Gateways[0].Instances[0].Stopped || f.Health != "unknown" {
		t.Errorf("rolled back: %+v", f)
	}
	if f := b["forwarding"]; len(f.Codes) != len(f.Problems) || !slices.Contains(f.Codes, "ship-silent") {
		t.Errorf("codes beside the problems: %+v", f)
	}
	// What a rollout left: the old proxies' batches came before the
	// reporting sidecars took over, longer ago than ShipStale. Not
	// unreported, not degraded; when it was seen is still said.
	long := time.Now().Add(-eventstore.ShipStale - time.Minute)
	rolledOut := []eventstore.ShipGateway{{Gateway: "shop.edge", UnreportedSeen: &long, Instances: []eventstore.ShipInstance{
		{Instance: "p2", Updated: time.Now(), Counts: map[string]uint64{"received": 5, "store_delivered": 5}}}}}
	_, b = read(fakeEventStatus{ships: rolledOut}, admin)
	if f := b["forwarding"]; f.Gateways[0].Unreported || f.Gateways[0].UnreportedSeen == nil || f.Gateways[0].Instances[0].Stopped || f.Health != "ok" || len(f.Codes) != 0 {
		t.Errorf("rolled out: %+v", f)
	}
	ships[1].UnreportedSeen = nil
	if _, b := read(fakeEventStatus{ships: ships}, admin); b["forwarding"].Health != "ok" {
		t.Errorf("an old loss of a stale sidecar is no problem now: %+v", b["forwarding"])
	}
	if _, b := read(fakeEventStatus{ships: []eventstore.ShipGateway{}}, admin); b["forwarding"].Health != "unknown" {
		t.Errorf("no reports: %+v", b["forwarding"])
	}
	if _, b := read(fakeEventStatus{shipErr: eventstore.ErrNoStatus}, admin); b["forwarding"].Available || !strings.Contains(b["forwarding"].Reason, "no sidecar reports") || b["forwarding"].ReasonCode != "no-status" {
		t.Errorf("no table: %+v", b["forwarding"])
	}
	if _, b := read(fakeEventStatus{err: eventstore.ErrNoStatus}, admin); b["store"].Available || !strings.Contains(b["store"].Reason, "no status") {
		t.Errorf("no status: %+v", b)
	}
	if _, b := read(fakeEventStatus{err: errors.New("down")}, admin); b["store"].Available || b["store"].Reason == "" {
		t.Errorf("unreadable: %+v", b)
	}
	now := time.Now()
	fresh := eventstore.ReplicaStatus{Replica: "a", Updated: now, Counts: eventstore.StoreCounts{Received: 5, Connected: true}}
	if _, b := read(fakeEventStatus{rows: []eventstore.ReplicaStatus{fresh}}, admin); !b["store"].Available || b["store"].Health != "ok" || b["store"].Replicas[0].Counts.Received != 5 {
		t.Errorf("ok: %+v", b)
	}
	full := fresh
	full.Counts.Full = true
	stale := fresh
	stale.Replica, stale.Updated = "b", now.Add(-time.Hour)
	if _, b := read(fakeEventStatus{rows: []eventstore.ReplicaStatus{full, stale}}, admin); b["store"].Health != "degraded" || !b["store"].Replicas[1].Stale {
		t.Errorf("degraded: %+v", b)
	}
	if _, b := read(fakeEventStatus{rows: []eventstore.ReplicaStatus{stale}}, admin); b["store"].Health != "down" {
		t.Errorf("down: %+v", b)
	}
}

// Review H-2: writes refused for want of a credential, from 20000 sources,
// put nothing into the database's copy; they stay on standard output.
func TestUnauthenticatedWritesStayOutOfTheDatabase(t *testing.T) {
	var out bytes.Buffer
	log := NewAuditLog(NewJSONLines(&out), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	log.SetDB(&fakeAuditDB{})
	h := settingsServer(t, nil, func(c *Config) { c.Audit = log; c.Accounts = nil })
	for i := range 20000 {
		r := httptest.NewRequest(http.MethodPost, "https://cp.test/api/v1/settings/appearance", strings.NewReader("{}"))
		r.RemoteAddr = fmt.Sprintf("[2001:db8::%x:%x]:1", i>>16, i&0xffff)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		// Past the table of sources the limit refuses new ones outright.
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusTooManyRequests {
			t.Fatalf("%d", w.Code)
		}
	}
	if len(log.queue) != 0 {
		t.Fatalf("%d unauthenticated records queued for the database", len(log.queue))
	}
	if n := strings.Count(out.String(), `"event":"write refused"`); n == 0 {
		t.Error("not on standard output either")
	}
}

// Refused sign-ins, which anyone can cause, have a rate of their own: a
// flood of them leaves the copy room for what signed-in callers do.
func TestAuditCopyRates(t *testing.T) {
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	for range 1000 {
		log.Record(map[string]any{"event": "sign-in refused", "account": "admin", "reason": "password"})
	}
	anon := len(log.queue)
	if anon > auditAnonBurst+5 {
		t.Fatalf("%d refused sign-ins queued", anon)
	}
	for range 100 {
		log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:admin"})
	}
	if len(log.queue)-anon != 100 {
		t.Fatalf("a flood of refused sign-ins took the room of writes: %d", len(log.queue)-anon)
	}
}

// Review 2 M-1, M-2: each class has its row bound, trimmed within itself:
// a flood of refusals or of refused sign-ins never trims what
// administrators did.
func TestAuditCopyRowBounds(t *testing.T) {
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, AuditLimits{Normal: 1, Refused: 1, SignIn: 1}, logr.Discard())
	db := &fakeAuditDB{}
	db.rows = append(db.rows, accounts.AuditRow{Event: "write", Class: "normal", Relaxes: true})
	for range MinAuditLimits.Refused + 500 {
		db.rows = append(db.rows, accounts.AuditRow{Event: "write refused", Class: "refused"})
	}
	for range MinAuditLimits.SignIn + 500 {
		db.rows = append(db.rows, accounts.AuditRow{Event: "sign-in refused", Class: "signin"})
	}
	log.purge(db)
	// Each bound at least its minimum.
	if strings.Join(db.trims, " ") != fmt.Sprintf("refused:%d signin:%d read:%d normal:%d", MinAuditLimits.Refused, MinAuditLimits.SignIn, DefaultAuditLimits.Read, MinAuditLimits.Normal) {
		t.Fatalf("%v", db.trims)
	}
	count := map[string]int{}
	for _, r := range db.rows {
		count[r.Class]++
	}
	if count["normal"] != 1 || count["refused"] != int(MinAuditLimits.Refused) || count["signin"] != int(MinAuditLimits.SignIn) || !db.rows[0].Relaxes {
		t.Fatalf("%v", count)
	}
}

// Review 2 M-1: refusals an identity with no permission sets off, from many
// sources, have their own rate: an administrator's relaxing write that
// follows still goes in.
func TestRefusalsHaveTheirOwnRate(t *testing.T) {
	log := NewAuditLog(NewJSONLines(&bytes.Buffer{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	var audit []string
	cl := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(lookMap("")).Build()
	h := settingsServer(t, &audit, func(c *Config) {
		c.Audit = log
		c.Appearance = &KubeAppearance{Reader: cl, Writer: cl, Namespace: "mxwaf-system", Name: "mxwaf-appearance"}
	})
	for i := range 400 {
		r := httptest.NewRequest(http.MethodPut, "https://cp.test/api/v1/settings/appearance", strings.NewReader("{}"))
		r.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:1", i)
		r.Header.Set("Authorization", "Bearer bob-token")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	refused := len(log.queue)
	if refused == 0 || refused > auditRefusedBurst+5 {
		t.Fatalf("%d refusals queued", refused)
	}
	for range 100 {
		log.Record(map[string]any{"event": "write", "caller": "mxwaf-account:admin", "relaxes": true, "outcome": "applied"})
	}
	if len(log.queue)-refused != 100 {
		t.Fatalf("refusals took the writes' room: %d of 100", len(log.queue)-refused)
	}
}

// Review 2: a challenge's name is not kept in the database's copy: whether
// it is an account's is not known before it is looked up.
func TestChallengeKeepsNoNameInTheCopy(t *testing.T) {
	var out bytes.Buffer
	log := NewAuditLog(NewJSONLines(&out), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	log.Record(map[string]any{"event": "sign-in challenge", "account": "hunter2", "purpose": "sign-in", "outcome": "required"})
	row := <-log.queue
	if row.Target != "" || strings.Contains(string(row.Record), "hunter2") || row.Class != "signin" || !json.Valid(row.Record) {
		t.Fatalf("%+v", row)
	}
}

// Review L-4: a long name is cut on a character, and never leaves what
// PostgreSQL text refuses.
func TestClipColumn(t *testing.T) {
	for _, v := range []string{strings.Repeat("拦", 300), strings.Repeat("a", 511) + "拦拦", "a\x00b\xffc", strings.Repeat("é", 400)} {
		got := clipColumn(v)
		if !utf8.ValidString(got) || len(got) > maxAuditColumn || strings.Contains(got, "\x00") {
			t.Errorf("%q -> %q", v[:min(len(v), 20)], got[:min(len(got), 20)])
		}
	}
	if got := clipColumn(strings.Repeat("a", 511) + "拦"); got != strings.Repeat("a", 511) {
		t.Errorf("%d", len(got))
	}
}

// Review 2 L-4: a store's error is recorded by name, never as the database
// worded it.
func TestAccountErrorsRecordedByName(t *testing.T) {
	if got := accountErrorText(fmt.Errorf("creating: %w", accounts.ErrExists)); got != accounts.ErrExists.Error() {
		t.Error(got)
	}
	if got := accountErrorText(errors.New(`failed to connect to host=db.internal user=mxwaf_ui database=mxwaf`)); strings.Contains(got, "db.internal") || strings.Contains(got, "mxwaf_ui") {
		t.Error(got)
	}
}

// Review 2 L-6: a caller who may not read the settings is told 403, whatever
// it asks with.
func TestSettingsAuthoriseBeforeTheQuery(t *testing.T) {
	var audit []string
	h, _ := appearanceServer(t, &audit, lookMap(""))
	for _, path := range []string{"/api/v1/settings/appearance", "/api/v1/settings/error-pages", "/api/v1/settings/event-output"} {
		if w := ask(h, "GET", path+"?x=1", asked{session: narrowSession}); w.Code != 403 {
			t.Errorf("%s, not allowed, with a query: %d", path, w.Code)
		}
		if w := ask(h, "GET", path+"?x=1", asked{session: testSession}); w.Code != 400 {
			t.Errorf("%s, allowed, with a query: %d", path, w.Code)
		}
	}
}

// A Gateway serving the default pages says so in a field of its own, read
// from its condition by type and reason, never from a message's words.
func TestGatewayViewPageLookLeftOut(t *testing.T) {
	s := &server{}
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}}
	if s.gatewayView(gw).PageLookLeftOut {
		t.Fatal("without the condition")
	}
	gw.Status.Conditions = []metav1.Condition{{Type: controller.ConditionPageLook, Status: metav1.ConditionFalse, Reason: controller.ReasonPageLookLeftOut, Message: "any words at all"}}
	v := s.gatewayView(gw)
	if !v.PageLookLeftOut || len(v.Conditions) != 1 || v.Conditions[0].Type != controller.ConditionPageLook {
		t.Fatalf("%+v", v)
	}
	b, _ := json.Marshal(v)
	if !strings.Contains(string(b), `"pageLookLeftOut":true`) {
		t.Fatalf("%s", b)
	}
	// Another reason, or a message saying the same words, is not it.
	gw.Status.Conditions = []metav1.Condition{{Type: controller.ConditionPageLook, Status: metav1.ConditionTrue, Reason: "Applied"},
		{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", Message: "the installation's page look is left out"}}
	if s.gatewayView(gw).PageLookLeftOut {
		t.Fatal("judged by words")
	}
}
