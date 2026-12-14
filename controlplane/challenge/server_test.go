package challenge

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

func testService() http.Handler {
	return Handler(Options{
		Keys: func() []Key { return []Key{k1, k2} }, Difficulty: 10, PassTTL: 30 * time.Minute, ChallengeTTL: 2 * time.Minute,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return t0 },
	})
}

func req(h http.Handler, method, target, client, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "shop.example"
	if client != "" {
		r.Header.Set(ClientAddressHeader, client)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func newChallenge(t *testing.T, h http.Handler, client string) string {
	t.Helper()
	w := req(h, "GET", "/.mxwaf/challenge/new", client, "")
	var c struct {
		Challenge  string `json:"challenge"`
		Difficulty int    `json:"difficulty"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &c) != nil || c.Difficulty != 10 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return c.Challenge
}

func TestFlow(t *testing.T) {
	h := testService()
	ch := newChallenge(t, h, "192.0.2.9")
	body := `{"challenge":"` + ch + `","nonce":"` + solve(t, ch, 10) + `"}`
	w := req(h, "POST", "/.mxwaf/challenge/verify", "192.0.2.50", body, "Content-Type", "application/json", "X-Forwarded-Proto", "https", "Sec-Fetch-Site", "same-origin")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	cookie := w.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != "__Host-mxwaf-pass" || !cookie[0].Secure || !cookie[0].HttpOnly || cookie[0].Path != "/" || cookie[0].Domain != "" {
		t.Fatalf("%+v", cookie)
	}
	// The pass is one the module accepts for this host and network.
	if err := VerifyPass(cookie[0].Value, []Key{k1, k2}, Binding{Host: "shop.example", Net: ClientNetwork(netip.MustParseAddr("192.0.2.1"))}, t0, time.Hour, 30*time.Second); err != nil {
		t.Errorf("pass: %v", err)
	}
	// Once only.
	if w := req(h, "POST", "/.mxwaf/challenge/verify", "192.0.2.9", body, "Content-Type", "application/json"); w.Code != 403 {
		t.Errorf("replayed: %d", w.Code)
	}
	// Plain HTTP: a cookie browsers keep there.
	ch = newChallenge(t, h, "192.0.2.9")
	w = req(h, "POST", "/.mxwaf/challenge/verify", "192.0.2.9", `{"challenge":"`+ch+`","nonce":"`+solve(t, ch, 10)+`"}`, "Content-Type", "application/json")
	if c := w.Result().Cookies(); w.Code != 200 || len(c) != 1 || c[0].Name != "mxwaf-pass" || c[0].Secure {
		t.Errorf("http: %d %+v", w.Code, c)
	}
}

func TestRefusals(t *testing.T) {
	h := testService()
	ch := newChallenge(t, h, "192.0.2.9")
	good := `{"challenge":"` + ch + `","nonce":"` + solve(t, ch, 10) + `"}`
	for name, c := range map[string]struct {
		client, body string
		header       []string
		want         int
	}{
		"no client address":  {"", good, []string{"Content-Type", "application/json"}, 400},
		"bad client address": {"not-an-address", good, []string{"Content-Type", "application/json"}, 400},
		"two addresses":      {"192.0.2.9", good, []string{"Content-Type", "application/json", ClientAddressHeader, "198.51.100.1"}, 400},
		"other network":      {"198.51.100.1", good, []string{"Content-Type", "application/json"}, 403},
		"cross-site":         {"192.0.2.9", good, []string{"Content-Type", "application/json", "Sec-Fetch-Site", "cross-site"}, 403},
		"foreign origin":     {"192.0.2.9", good, []string{"Content-Type", "application/json", "Origin", "https://evil.example"}, 403},
		"form post":          {"192.0.2.9", good, []string{"Content-Type", "application/x-www-form-urlencoded"}, 415},
		"unknown field":      {"192.0.2.9", strings.Replace(good, "}", `,"difficulty":0}`, 1), []string{"Content-Type", "application/json"}, 400},
		"oversized":          {"192.0.2.9", `{"challenge":"` + strings.Repeat("a", 2000) + `","nonce":"1"}`, []string{"Content-Type", "application/json"}, 400},
	} {
		if w := req(h, "POST", "/.mxwaf/challenge/verify", c.client, c.body, c.header...); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	if w := req(h, "GET", "/.mxwaf/challenge/verify", "192.0.2.9", ""); w.Code != 405 {
		t.Errorf("GET verify: %d", w.Code)
	}
}

func TestPageAndReturn(t *testing.T) {
	h := testService()
	for r, want := range map[string]string{
		"/cart?x=1":                     `data-return="/cart?x=1"`,
		"//evil.example/":               `data-return="/"`,
		"/\\evil.example":               `data-return="/"`,
		"https://evil.example":          `data-return="/"`,
		"/\"><script>alert(1)</script>": `data-return="/&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`,
		"/a\nb":                         `data-return="/"`,
		"/" + strings.Repeat("a", 3000): `data-return="/"`,
	} {
		w := req(h, "GET", "/.mxwaf/challenge?r="+urlQuery(r), "", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%q: %d %s", r, w.Code, w.Body)
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("csp %q", csp)
		}
	}
	if w := req(h, "GET", "/.mxwaf/challenge/worker.js", "", ""); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("worker %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	// The pages' only styles: same-origin, as the CSP's style-src 'self' allows.
	if w := req(h, "GET", "/.mxwaf/challenge/style.css", "", ""); w.Code != 200 || w.Header().Get("Content-Type") != "text/css; charset=utf-8" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Body.Len() == 0 {
		t.Errorf("style %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := req(h, "GET", "/.mxwaf/challenge", "", ""); !strings.Contains(w.Body.String(), `href="/.mxwaf/challenge/style.css"`) || strings.Contains(w.Body.String(), "style=") || strings.Contains(w.Body.String(), "<style") {
		t.Errorf("page must link the style sheet and carry no inline style")
	}
}

func TestRateLimit(t *testing.T) {
	h := testService()
	codes := map[int]int{}
	for range 30 {
		codes[req(h, "GET", "/.mxwaf/challenge/new", "203.0.113.5", "").Code]++
	}
	// Another network is not held back by the first, nor a neighbour in
	// the same network by one address using up its own share.
	if codes[429] == 0 || req(h, "GET", "/.mxwaf/challenge/new", "198.51.100.5", "").Code != 200 ||
		req(h, "GET", "/.mxwaf/challenge/new", "203.0.113.6", "").Code != 200 {
		t.Errorf("%v", codes)
	}
}

// A full table forgets the limiter used longest ago instead of refusing
// new keys, without scanning.
func TestLimitersFull(t *testing.T) {
	ls := newLimiters(1, 1)
	for i := range maxLimiters {
		if !ls.allow(strconv.Itoa(i)) {
			t.Fatalf("key %d refused", i)
		}
	}
	if ls.allow("1") {
		t.Error("a used key got a fresh burst")
	}
	if !ls.allow("new") || ls.order.Len() != maxLimiters {
		t.Errorf("new key refused or table grew: %d", ls.order.Len())
	}
	if _, kept := ls.byKey["0"]; kept {
		t.Error("the oldest was kept")
	}
}

func urlQuery(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
		}
	}
	return b.String()
}

// A full record forgets its oldest entry rather than refusing every new
// answer: filling it must not lock real clients out.
func TestUsedRecordFull(t *testing.T) {
	s := &service{used: map[string]bool{}}
	exp := t0.Add(2 * time.Minute)
	for i := range maxUsed {
		if !s.useOnce(Solved{ID: strconv.Itoa(i), Expires: exp}, t0) {
			t.Fatalf("entry %d refused", i)
		}
	}
	if s.useOnce(Solved{ID: "5", Expires: exp}, t0) {
		t.Error("used twice")
	}
	if !s.useOnce(Solved{ID: "new", Expires: exp}, t0) || len(s.used) != maxUsed || s.used["0"] {
		t.Errorf("full record: %d entries, oldest kept %v", len(s.used), s.used["0"])
	}
	if !s.useOnce(Solved{ID: "later", Expires: exp.Add(time.Minute)}, exp.Add(time.Second)) || len(s.used) != 1 {
		t.Errorf("expired entries kept: %d", len(s.used))
	}
}

func TestLongHostRefused(t *testing.T) {
	r := httptest.NewRequest("GET", "/.mxwaf/challenge/new", nil)
	r.Host = strings.Repeat("a", 201)
	r.Header.Set(ClientAddressHeader, "198.51.100.7")
	w := httptest.NewRecorder()
	testService().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Errorf("%d", w.Code)
	}
}

func TestQueuePage(t *testing.T) {
	h := Handler(Options{})
	for _, c := range []struct{ query, refresh, position string }{
		{"r=/shop%3Fa%3D1&n=7", "5; url=/shop?a=1", ">7<"},
		{"r=//evil.example&n=x", "5; url=/", ">—<"},
		{"r=/a%22b%3Bc%20d&n=-1", "5; url=/a%22b%3Bc%20d", ">—<"},
		{"r=/%E4%B8%AD", "5; url=/%E4%B8%AD", ">—<"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/.mxwaf/queue?"+c.query, nil))
		if rec.Code != 200 || rec.Header().Get("Refresh") != c.refresh {
			t.Errorf("%s: %d %q", c.query, rec.Code, rec.Header().Get("Refresh"))
		}
		if body := rec.Body.String(); !strings.Contains(body, c.position) || strings.Contains(body, "{{") {
			t.Errorf("%s: position or placeholder: %s", c.query, c.position)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no CSP", c.query)
		}
	}
}

// The installation's look on the challenge and waiting pages: the site name
// escaped as text, the footer line on or off, the colour in the one style
// sheet, and the CSP as strict as without them.
func TestPagesAppearance(t *testing.T) {
	off := false
	settings := appearance.Settings{SiteName: `<img src=x onerror=alert(1)>"'&{{RETURN}}{{POSITION}}`, BrandColor: "#00A870", PoweredBy: &off}
	h := Handler(Options{Appearance: func() appearance.Settings { return settings }})
	get := func(target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
		return rec
	}
	const escaped = `&lt;img src=x onerror=alert(1)&gt;&#34;&#39;&amp;{{RETURN}}{{POSITION}}`
	for _, target := range []string{"/.mxwaf/challenge?r=/back", "/.mxwaf/queue?r=/back&n=3"} {
		rec := get(target)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, `<div class="mx-site">`+escaped+`</div>`) || strings.Contains(body, "<img") {
			t.Errorf("%s: site name not escaped as text:\n%s", target, body)
		}
		// Placeholders in the name are text, not filled in again.
		if strings.Contains(body, `data-return="/back"{{`) || strings.Count(body, "{{") != 2 {
			t.Errorf("%s: placeholders: %d", target, strings.Count(body, "{{"))
		}
		if strings.Contains(body, `class="mx-foot"`) {
			t.Errorf("%s: footer shown when off", target)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" {
			t.Errorf("%s: CSP %q", target, csp)
		}
		if strings.Contains(body, "<style") || strings.Contains(body, "style=") {
			t.Errorf("%s: inline style", target)
		}
	}
	css := get("/.mxwaf/challenge/style.css")
	if !strings.HasSuffix(css.Body.String(), "\n:root { --mx-brand: #00A870; }\n") || css.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("colour: %q", css.Body.String()[max(0, css.Body.Len()-60):])
	}
	// Settings that do not pass give the defaults, never a style sheet or a
	// page carrying what they hold.
	settings = appearance.Settings{BrandColor: "#000000;} body { display: none", SiteName: "a‮b"}
	if body := get("/.mxwaf/challenge/style.css").Body.String(); strings.Contains(body, "#000000") || strings.Contains(body, ":root { --mx-brand: #") {
		t.Error("an unchecked colour reached the style sheet")
	}
	if body := get("/.mxwaf/challenge").Body.String(); strings.Contains(body, "‮") || !strings.Contains(body, `class="mx-foot"`) || !strings.Contains(body, `<div class="mx-site"></div>`) {
		t.Error("unchecked settings reached the page")
	}
	// Without settings: no site line content, the footer, the shipped colour.
	h = Handler(Options{})
	if body := get("/.mxwaf/queue").Body.String(); !strings.Contains(body, `class="mx-foot"`) || !strings.Contains(body, `<div class="mx-site"></div>`) {
		t.Error("defaults")
	}
	if body := get("/.mxwaf/challenge/style.css").Body.String(); strings.Contains(body, ":root { --mx-brand: #") {
		t.Error("a colour added with none set")
	}
}
