package mgmtapi

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

const (
	hashedJS = "assets/index-AbC123_-.js"
	loginJS  = "assets/login-XyZ789_-.js"
	// loginHTML names its script as a build does.
	loginHTML = `<!doctype html>login<script type="module" crossorigin src="/` + loginJS + `"></script>`
)

func writeUI(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func uiServer(t *testing.T) (http.Handler, string) {
	t.Helper()
	dir := writeUI(t, map[string]string{"index.html": "<!doctype html>index", hashedJS: "js", "logo.svg": "<svg/>",
		"login.html": loginHTML, loginJS: "login js", "manifest.webmanifest": "{}", "mxwaf-icon-192.png": "png"})
	ui, err := LoadUI(dir, UIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Config{Authn: fakeAuthn{"good": alice}, Authz: fakeAuthz{}, UI: ui, Accounts: testAccounts(), Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	return h, dir
}

// uiGet asks as a signed-in browser; uiAnon as one without a session.
func uiGet(h http.Handler, method, target string) *httptest.ResponseRecorder {
	return uiAsk(h, method, target, true)
}

func uiAnon(h http.Handler, method, target string) *httptest.ResponseRecorder {
	return uiAsk(h, method, target, false)
}

func uiAsk(h http.Handler, method, target string, signedIn bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://cp.test/", nil)
	if signedIn {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: testSession})
	}
	// As the server parses it, so that nothing cleans the path on the way.
	u, err := url.ParseRequestURI(target)
	if err != nil {
		panic(err)
	}
	r.URL, r.RequestURI, r.TLS = u, target, nil
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestUIPaths(t *testing.T) {
	h, _ := uiServer(t)
	for target, want := range map[string]int{
		"/":                             200,
		"/index.html":                   200,
		"/" + hashedJS:                  200,
		"/logo.svg":                     200,
		"/policies":                     200, // a page of the application
		"/policies/ns/a":                200,
		"/assets/missing":               404, // not HTML in place of a script
		"/assets/gone.js":               404,
		"/missing.js":                   404,
		"/.env":                         404,
		"/.git/config":                  404,
		"/../../etc/passwd":             404,
		"/a/../../etc/hosts":            404,
		"/..%2f..%2fetc%2fpasswd":       404,
		"/%2e%2e/%2e%2e/etc/passwd":     404,
		"/%252e%252e/etc/passwd":        404,
		"/..\\..\\etc\\passwd":          404,
		"/a%5c..%5cb":                   404,
		"/a%00b":                        404,
		"//etc/passwd":                  404,
		"/" + strings.Repeat("a", 2000): 404,
	} {
		if w := uiGet(h, http.MethodGet, target); w.Code != want {
			t.Errorf("%s: %d, want %d", target, w.Code, want)
		} else if want == 404 && strings.Contains(w.Body.String(), "index") {
			t.Errorf("%s: answered with the page", target)
		}
	}
}

func TestUIHeaders(t *testing.T) {
	h, _ := uiServer(t)
	page := uiGet(h, http.MethodGet, "/")
	script := uiGet(h, http.MethodGet, "/"+hashedJS)
	for _, w := range []*httptest.ResponseRecorder{page, script} {
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'",
			"img-src 'self'", "manifest-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("CSP %q lacks %q", csp, want)
			}
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "data:") {
			t.Errorf("CSP %q", csp)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%v", w.Header())
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("CORS opened")
		}
	}
	if got := page.Header().Get("Cache-Control"); got != "private, no-cache" || page.Header().Get("Vary") != "Cookie" {
		t.Errorf("index: %q %q", got, page.Header().Get("Vary"))
	}
	for k, v := range map[string]string{"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"} {
		if page.Header().Get(k) != v {
			t.Errorf("%s: %q", k, page.Header().Get(k))
		}
	}
	if !strings.Contains(page.Header().Get("Permissions-Policy"), "camera=()") {
		t.Errorf("%q", page.Header().Get("Permissions-Policy"))
	}
	if got := script.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Errorf("hashed: %q", got)
	}
	if got := script.Header().Get("Cache-Control"); strings.Contains(got, "public") {
		t.Errorf("a signed-in file in shared caches: %q", got)
	}
	if got := uiAnon(h, http.MethodGet, "/"+loginJS).Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("sign-in script: %q", got)
	}
	if got := uiGet(h, http.MethodGet, "/logo.svg").Header().Get("Cache-Control"); got != "private, no-cache" {
		t.Errorf("no hash in the name: %q", got)
	}
	if !strings.HasPrefix(script.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("%q", script.Header().Get("Content-Type"))
	}
	if got := uiGet(h, http.MethodGet, "/manifest.webmanifest").Header().Get("Content-Type"); got != "application/manifest+json" {
		t.Errorf("manifest: %q", got)
	}
	// The manifest and its icons are for signed-in browsers only (index.html asks
	// with crossorigin="use-credentials"); without a session they are not public.
	for _, p := range []string{"/manifest.webmanifest", "/mxwaf-icon-192.png"} {
		if got := uiAnon(h, http.MethodGet, p).Code; got != http.StatusNotFound {
			t.Errorf("%s without a session: %d", p, got)
		}
	}
	// httptest requests carry no TLS state.
	if page.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over plain HTTP")
	}
	r := httptest.NewRequest(http.MethodGet, "https://cp.test/", nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS over TLS")
	}
}

func TestUIMethods(t *testing.T) {
	h, _ := uiServer(t)
	head := uiGet(h, http.MethodHead, "/")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(len("<!doctype html>index")) {
		t.Errorf("HEAD %d %d %q", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodTrace, "CONNECT"} {
		w := uiGet(h, m, "/")
		if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d %q", m, w.Code, w.Header().Get("Allow"))
		}
	}
}

// The UI adds no way in: the API behind it asks for the token as before, in
// the header only, and a token in the query string counts for nothing.
func TestUILeavesTheAPIAuthenticated(t *testing.T) {
	h, _ := uiServer(t)
	for _, target := range []string{"/api", "/api/", "/api/v1/info", "/api/v1/info?token=good&access_token=good", "/%61pi/v1/info"} {
		if w := uiAnon(h, http.MethodGet, target); w.Code != 401 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Errorf("with the token: %d", w.Code)
	}
	if got := w.Header().Get("Content-Security-Policy"); strings.Contains(got, "script-src") {
		t.Errorf("the API's answers keep their own policy: %q", got)
	}
}

// Without a UI nothing changes: every path still asks for a token first.
func TestNoUIIsTheAPIAlone(t *testing.T) {
	h, err := Handler(Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	if w := uiGet(h, http.MethodGet, "/"); w.Code != 401 {
		t.Errorf("%d", w.Code)
	}
}

// File mode's check of the Host, against DNS rebinding, covers the pages.
func TestUIInFileModeChecksTheHost(t *testing.T) {
	dir := writeUI(t, map[string]string{"index.html": "x", "login.html": "y"})
	ui, err := LoadUI(dir, UIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Config{Authn: &StaticToken{}, File: func() FileState { return FileState{} }, UI: ui, Accounts: testAccounts(), Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://evil.test/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest {
		t.Errorf("rebinding: %d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Errorf("loopback: %d", w.Code)
	}
}

func TestLoadUIRefuses(t *testing.T) {
	if _, err := LoadUI(filepath.Join(t.TempDir(), "none"), UIOptions{}); err == nil {
		t.Error("a missing directory")
	}
	for name, files := range map[string]map[string]string{
		"no index":           {"a.js": "x", "login.html": "y"},
		"no sign-in page":    {"index.html": "x"},
		"empty sign-in":      {"index.html": "x", "login.html": ""},
		"sign-in names none": {"index.html": "x", "login.html": `<script src="/assets/gone.js"></script>`},
		"source map":         {"index.html": "x", "login.html": "y", "a.js.map": "x"},
		"dot file":           {"index.html": "x", "login.html": "y", ".secret.js": "x"},
		"dot directory":      {"index.html": "x", "login.html": "y", ".git/a.js": "x"},
		"unknown type":       {"index.html": "x", "login.html": "y", "a.php": "x"},
		"no extension":       {"index.html": "x", "login.html": "y", "config": "x"},
		"empty index":        {"index.html": "", "login.html": "y"},
	} {
		if _, err := LoadUI(writeUI(t, files), UIOptions{}); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
	outside := writeUI(t, map[string]string{"secret.js": "secret"})
	for name, link := range map[string]string{
		"link out":    filepath.Join(outside, "secret.js"),
		"dir link":    outside,
		"link inside": "index.html",
	} {
		dir := writeUI(t, map[string]string{"index.html": "x", "login.html": "y"})
		if err := os.Symlink(link, filepath.Join(dir, "a.js")); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadUI(dir, UIOptions{}); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
}

// What the table holds is what was read at start: a file swapped for a link
// later is not followed.
func TestUIDoesNotReadTheDiskAfterLoading(t *testing.T) {
	h, dir := uiServer(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "logo.svg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "logo.svg")); err != nil {
		t.Fatal(err)
	}
	if w := uiGet(h, http.MethodGet, "/logo.svg"); w.Body.String() != "<svg/>" {
		t.Errorf("%q", w.Body.String())
	}
}

func TestUIRevalidation(t *testing.T) {
	h, _ := uiServer(t)
	first := uiGet(h, http.MethodGet, "/")
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	for _, match := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: testSession})
		r.Header.Set("If-None-Match", match)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
			t.Errorf("%s: %d", match, w.Code)
		}
		if w.Header().Get("Content-Security-Policy") == "" {
			t.Error("a 304 without the policy")
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("If-None-Match", `"other"`)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Errorf("another version: %d", w.Code)
	}
}

func TestImmutableNames(t *testing.T) {
	for name, want := range map[string]bool{
		"assets/index-BCOAs-cV.js":  true,
		"assets/index-b8OZqSNJ.css": true,
		"assets/a-12345678.png":     true,
		"assets/foo-logotype.png":   false,
		"assets/ab-cdefghij.js":     false,
		"assets/index.html":         false,
		"index-BCOAs-cV.js":         false,
	} {
		if immutableName(name) != want {
			t.Errorf("%s", name)
		}
	}
}

func TestUIRateLimitIsPerSourceAndNotPerPath(t *testing.T) {
	h, _ := uiServer(t)
	get := func(source, target string) int {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.RemoteAddr = source + ":1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	limited := 0
	for i := range uiBurst * 3 {
		// A new path each time: no entry per path to fill up.
		if get("192.0.2.1", "/p"+strconv.Itoa(i)) == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Error("never limited")
	}
	if got := get("192.0.2.2", "/"); got != 200 {
		t.Errorf("another source: %d", got)
	}
	// The API's limits are its own.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Errorf("the API after the pages ran out: %d", w.Code)
	}
}

func TestUnavailableUIAnswers503AndLeavesTheAPI(t *testing.T) {
	h, err := Handler(Config{Authn: fakeAuthn{"good": alice}, Authz: fakeAuthz{}, UI: UnavailableUI(), Accounts: testAccounts(), Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/", "/policies", "/" + hashedJS} {
		if w := uiGet(h, http.MethodGet, target); w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := uiGet(h, http.MethodPost, "/"); w.Code != 405 {
		t.Errorf("POST: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Errorf("API: %d", w.Code)
	}
}

// Failures use up the limit per source; a client that authenticates does not.
func TestSourceLimitCountsOnlyTheUnauthenticated(t *testing.T) {
	h, err := Handler(Config{Authn: fakeAuthn{"good": alice}, Authz: fakeAuthz{}, Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	call := func(source, token string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
		r.RemoteAddr = source + ":1"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for range 30 {
		if got := call("192.0.2.3", "good"); got != 200 {
			t.Fatalf("authenticated: %d", got)
		}
	}
	codes := map[int]int{}
	for range 40 {
		codes[call("192.0.2.4", "")]++
		codes[call("192.0.2.4", "bad")]++
	}
	if codes[429] == 0 || codes[401] == 0 {
		t.Errorf("%v", codes)
	}
}

func TestLoadUIChecksTheOwner(t *testing.T) {
	good := writeUI(t, map[string]string{"index.html": "x", "login.html": "z", "assets/a.js": "y"})
	if _, err := LoadUI(good, UIOptions{CheckOwner: true}); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"file": "index.html", "subdirectory": "assets", "directory": "."} {
		dir := writeUI(t, map[string]string{"index.html": "x", "login.html": "z", "assets/a.js": "y"})
		p := filepath.Join(dir, target)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, info.Mode().Perm()|0o002); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadUI(dir, UIOptions{CheckOwner: true}); err == nil {
			t.Errorf("%s writable by others loaded", name)
		}
		if _, err := LoadUI(dir, UIOptions{}); err != nil {
			t.Errorf("%s: without the check: %v", name, err)
		}
	}
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUI(link, UIOptions{CheckOwner: true}); err == nil {
		t.Error("the directory given as a link loaded")
	}
}

func TestLoadUIDoesNotHangOnAFIFO(t *testing.T) {
	dir := writeUI(t, map[string]string{"index.html": "x", "login.html": "y"})
	if err := syscall.Mkfifo(filepath.Join(dir, "a.js"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUI(dir, UIOptions{}); err == nil {
		t.Error("a FIFO loaded")
	}
}

// Through real net/http, whose parsing the recorder tests skip.
func TestUIOverARealServer(t *testing.T) {
	h, _ := uiServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	raw := func(method, target string) (int, string) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", method, target)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{"GET", "/", 200}, {"HEAD", "/", 200}, {"HEAD", "/nope.js", 404}, {"GET", "/policies/", 200},
		{"GET", "/../../etc/passwd", 404}, {"GET", "/..%2f..%2fetc%2fpasswd", 404}, {"GET", "//etc/passwd", 404},
		{"GET", "/x/../api/v1/info", 404}, {"GET", "/api/v1/info", 401}, {"GET", "/%61pi/v1/info", 401},
		{"GET", "/API/v1/info", 404}, {"GET", "//api/v1/info", 404}, {"GET", "http://x/api/v1/info", 401},
		{"HEAD", "/api/v1/info", 401}, {"POST", "/", 405}, {"OPTIONS", "/", 405}, {"TRACE", "/", 405},
		// net/http answers this one itself, with nothing and no CORS.
		{"OPTIONS", "*", 200},
	} {
		code, body := raw(c.method, c.target)
		if code != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.target, code, c.want)
		}
		if c.method == "HEAD" && body != "" {
			t.Errorf("%s %s: a body", c.method, c.target)
		}
	}
}

// The challenge worker the sign-in script names is served without a
// session; another script it names is not, and a named worker that is
// missing stops the load.
func TestSignInWorkerIsPublic(t *testing.T) {
	const worker = "assets/login-pow.worker-Wk12_ab3.js"
	const other = "assets/chart-Ch12_ab3.js"
	files := map[string]string{"index.html": "<!doctype html>index", hashedJS: "js",
		"login.html": loginHTML, loginJS: "new Worker(new URL(`/" + worker + "`)); import(`/" + other + "`)",
		worker: "worker", other: "chart"}
	ui, err := LoadUI(writeUI(t, files), UIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, UI: ui, Accounts: testAccounts(), Log: logr.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	if w := uiAnon(h, http.MethodGet, "/"+worker); w.Code != 200 || w.Body.String() != "worker" {
		t.Errorf("worker: %d", w.Code)
	}
	if w := uiAnon(h, http.MethodGet, "/"+other); w.Code != 404 {
		t.Errorf("another script: %d", w.Code)
	}
	delete(files, worker)
	if _, err := LoadUI(writeUI(t, files), UIOptions{}); err == nil {
		t.Error("loaded without the worker it names")
	}
}
