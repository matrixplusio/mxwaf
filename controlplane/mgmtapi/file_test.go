package mgmtapi

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

const fileConfig = `{
  "gateways": [{
    "name": "edge",
    "trustedProxies": ["10.0.0.0/8"],
    "waf": {"mode": "Block", "level": "Strict"},
    "listeners": [{
      "name": "http",
      "port": 8080,
      "routes": [
        {"name": "web", "pathPrefix": "/", "backend": {"name": "web", "endpoints": [{"host": "10.0.0.1", "port": 8080}]}},
        {"name": "api", "hostnames": ["shop.example.com"], "pathPrefix": "/api",
         "backend": {"name": "api", "endpoints": [{"host": "10.0.0.2", "port": 9000}]},
         "waf": {"mode": "Observe", "excludedRules": [942100]}},
        {"name": "closed", "pathPrefix": "/closed", "backend": {"name": "web", "endpoints": [{"host": "10.0.0.1", "port": 8080}]},
         "access": {"allow": []}}
      ]
    }]
  }]
}`

const goodToken = "0123456789abcdef0123456789abcdef-file"

func writeToken(t *testing.T, path, token string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(token+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func fileServer(t *testing.T) (*StaticToken, string) {
	t.Helper()
	gws, err := fileconfig.Parse([]byte(fileConfig))
	if err != nil {
		t.Fatal(err)
	}
	var applied []FileGateway
	for _, g := range gws {
		snap, err := snapshot.Build(snapshot.FromFile(g, []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf", SHA256: strings.Repeat("ab", 32)}}))
		if err != nil {
			t.Fatal(err)
		}
		applied = append(applied, FileGateway{Gateway: g, Snapshot: snap})
	}
	fileSources[t.Name()] = func() FileState { return FileState{Gateways: applied, Problem: fileProblems[t.Name()]} }
	path := filepath.Join(t.TempDir(), "token")
	writeToken(t, path, goodToken, 0o600)
	tok, err := NewStaticToken(path, logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	return tok, path
}

var (
	fileSources  = map[string]FileSource{}
	fileProblems = map[string]string{}
)

func fileCall(t *testing.T, tok *StaticToken, method, target, token, host string) *httptest.ResponseRecorder {
	t.Helper()
	h := mustHandler(t, Config{Authn: tok, File: fileSources[t.Name()], Log: logr.Discard()})
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	r.RemoteAddr = "127.0.0.1:40000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestStaticTokenFile(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		token string
		mode  os.FileMode
	}{
		"readable by others": {goodToken, 0o644},
		"short":              {"short", 0o600},
		"white space":        {"0123456789abcdef 0123456789abcdef", 0o600},
		"placeholder":        {strings.Repeat("ab", 20), 0o600},
		"control character":  {"0123456789abcdef\x010123456789abcdef", 0o600},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		writeToken(t, p, c.token, c.mode)
		if _, err := NewStaticToken(p, logr.Discard()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewStaticToken(filepath.Join(dir, "missing"), logr.Discard()); err == nil {
		t.Error("a missing file accepted")
	}
	good := filepath.Join(dir, "good")
	writeToken(t, good, goodToken, 0o600)
	if err := os.Symlink(good, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticToken(filepath.Join(dir, "link"), logr.Discard()); err == nil {
		t.Error("a link accepted")
	}
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	writeToken(t, filepath.Join(open, "token"), goodToken, 0o600)
	if _, err := NewStaticToken(filepath.Join(open, "token"), logr.Discard()); err == nil {
		t.Error("a token in a directory others can write to accepted")
	}
}

// A token rewritten in place with its size and times kept is taken up at
// once, and the old one refused: rotating after a leak must work.
func TestStaticTokenRewrittenInPlace(t *testing.T) {
	tok, path := fileServer(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	next := "Z123456789abcdef0123456789abcdef-file"
	if err := os.WriteFile(path, []byte(next+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if fileCall(t, tok, "GET", "/api/v1/info", goodToken, "localhost").Code != 401 ||
		fileCall(t, tok, "GET", "/api/v1/info", next, "localhost").Code != 200 {
		t.Error("the old token still works")
	}
}

// Requests without the token, from the same loopback address, do not
// crowd out the token's holder.
func TestStaticTokenNotCrowdedOut(t *testing.T) {
	tok, _ := fileServer(t)
	h := mustHandler(t, Config{Authn: tok, File: fileSources[t.Name()], Log: logr.Discard()})
	call := func(token string) int {
		r := httptest.NewRequest("GET", "/api/v1/info", nil)
		r.Host, r.RemoteAddr = "localhost", "127.0.0.1:40000"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	codes := map[int]int{}
	for range 30 {
		codes[call("wrong-token-wrong-token-wrong-token")]++
	}
	if codes[429] == 0 || call(goodToken) != 200 {
		t.Errorf("failures %v; the holder was refused", codes)
	}
}

// Something other than a file in the token's place is refused at once,
// not waited on.
func TestStaticTokenFIFO(t *testing.T) {
	tok, path := fileServer(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	done := make(chan int, 1)
	go func() { done <- fileCall(t, tok, "GET", "/api/v1/info", goodToken, "localhost").Code }()
	select {
	case code := <-done:
		if code != 401 {
			t.Errorf("%d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the request hangs on a FIFO")
	}
}

// A file not put into effect says so on every Gateway.
func TestFileProblemShown(t *testing.T) {
	tok, _ := fileServer(t)
	fileProblems[t.Name()] = "gateway edge: route web would be degraded"
	w := fileCall(t, tok, "GET", "/api/v1/namespaces/file/gateways/edge", goodToken, "localhost")
	var programmed map[string]any
	for _, c := range decode(t, w.Body.Bytes())["conditions"].([]any) {
		if c := c.(map[string]any); c["type"] == "Programmed" {
			programmed = c
		}
	}
	if programmed["status"] != "False" || !strings.Contains(programmed["message"].(string), "would be degraded") {
		t.Errorf("%v", programmed)
	}
}

// The file is read again when it changes; while it is unusable every
// request is refused.
func TestStaticTokenReload(t *testing.T) {
	tok, path := fileServer(t)
	get := func(token string) int {
		return fileCall(t, tok, "GET", "/api/v1/info", token, "localhost").Code
	}
	if get(goodToken) != 200 || get(goodToken+"x") != 401 || get("") != 401 {
		t.Fatal("the token as written")
	}
	next := "fedcba9876543210fedcba9876543210-next"
	// A new name and a rename, as an editor or a secret store would do it.
	tmp := path + ".new"
	writeToken(t, tmp, next, 0o600)
	time.Sleep(10 * time.Millisecond)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if get(next) != 200 || get(goodToken) != 401 {
		t.Error("the replaced token")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if get(next) != 401 {
		t.Error("a file readable by others still lets the token in")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if get(next) != 200 {
		t.Error("not taken up again once fixed")
	}
}

func TestFileModeRefusals(t *testing.T) {
	tok, _ := fileServer(t)
	for host, want := range map[string]int{
		"localhost": 200, "localhost:8443": 200, "127.0.0.1": 200, "127.0.0.1:1": 200, "[::1]:8443": 200, "[::1]": 200,
		"evil.example": 421, "localhost.": 421, "127.0.0.2": 421, "localhost:": 421, "[::1]x": 421, "[::ffff:127.0.0.1]": 421, "": 421,
	} {
		if got := fileCall(t, tok, "GET", "/api/v1/info", goodToken, host).Code; got != want {
			t.Errorf("Host %q: %d, want %d", host, got, want)
		}
	}
	if got := fileCall(t, tok, "POST", "/api/v1/namespaces/file/wafpolicies", "", "localhost").Code; got != 401 {
		t.Errorf("a write without a token: %d", got)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"} {
		if got := fileCall(t, tok, m, "/api/v1/namespaces/file/wafpolicies/api.site", goodToken, "localhost").Code; got != 405 {
			t.Errorf("%s: %d", m, got)
		}
	}
	if got := fileCall(t, tok, "GET", "/api/v1/namespaces/default/wafpolicies", goodToken, "localhost").Code; got != 404 {
		t.Errorf("another namespace: %d", got)
	}
	if _, err := Handler(Config{Authn: fakeAuthn{}, File: fileSources[t.Name()], Log: logr.Discard()}); err == nil {
		t.Error("file mode without a static token")
	}
}

func TestFileModeReads(t *testing.T) {
	tok, _ := fileServer(t)
	get := func(target string) map[string]any {
		t.Helper()
		w := fileCall(t, tok, "GET", "/api/v1"+target, goodToken, "localhost")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body)
		}
		return decode(t, w.Body.Bytes())
	}
	if info := get("/info"); info["mode"] != "file" || info["writable"] != false {
		t.Errorf("info %v", info)
	}
	if got := names(get("/gateways")["items"]); !reflect.DeepEqual(got, []string{"file/edge"}) {
		t.Errorf("gateways %v", got)
	}
	gw := get("/namespaces/file/gateways/edge")
	if gw["configVersion"] == "" || !reflect.DeepEqual(gw["trustedProxies"], []any{"10.0.0.0/8"}) {
		t.Errorf("gateway %v", gw)
	}
	if got := names(get("/namespaces/file/httproutes")["items"]); !reflect.DeepEqual(got, []string{"file/api", "file/closed", "file/web"}) {
		t.Errorf("routes %v", got)
	}
	route := get("/namespaces/file/httproutes/api")
	att := route["attachments"].([]any)[0].(map[string]any)
	rule := att["rules"].([]any)[0].(map[string]any)
	waf := rule["waf"].(map[string]any)
	if att["served"] != true || waf["mode"] != "Observe" || waf["level"] != "Strict" || !reflect.DeepEqual(waf["excludedRules"], []any{942100.0}) {
		t.Errorf("route %v", rule)
	}
	if o := rule["origins"].(map[string]any); o["level"] != "file/edge.system" || o["mode"] != "file/api.site" {
		t.Errorf("origins %v", o)
	}
	closed := get("/namespaces/file/httproutes/closed")["attachments"].([]any)[0].(map[string]any)["rules"].([]any)[0].(map[string]any)
	if acc := closed["access"].(map[string]any); acc["allow"] != "nobody" {
		t.Errorf("an empty allow list: %v", acc)
	}
	if got := names(get("/namespaces/file/wafpolicies")["items"]); !reflect.DeepEqual(got, []string{"file/api.site", "file/edge.system"}) {
		t.Errorf("policies %v", got)
	}
	p := get("/namespaces/file/wafpolicies/api.site")
	spec := p["spec"].(map[string]any)
	if spec["mode"] != "Observe" || spec["level"] != nil || !reflect.DeepEqual(spec["targetRef"], map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api"}) {
		t.Errorf("policy %v", p)
	}
	if c := p["status"].(map[string]any)["conditions"].([]any)[0].(map[string]any); c["status"] != "True" {
		t.Errorf("status %v", c)
	}
	// An empty allow list is kept: left out, it would read as no
	// restriction at all.
	a := get("/namespaces/file/accesspolicies/closed.site")["spec"].(map[string]any)
	if allow, ok := a["allow"].([]any); !ok || len(allow) != 0 {
		t.Errorf("access policy %v", a)
	}
	if w := fileCall(t, tok, "GET", "/api/v1/namespaces/file/wafpolicies/none", goodToken, "localhost"); w.Code != 404 {
		t.Errorf("missing policy: %d", w.Code)
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "localhost:0", "[::]:0", "192.0.2.1:0", "127.0.0.2:0"} {
		if l, err := ListenLoopback(addr); err == nil {
			l.Close()
			t.Errorf("%s accepted", addr)
		}
	}
	l, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// An empty list is a list: the UI reads `items` as one, and null took a page down.
func TestEmptyListsAreNotNull(t *testing.T) {
	tok, _ := fileServer(t)
	fileSources[t.Name()] = func() FileState { return FileState{} }
	for _, target := range []string{
		"/api/v1/gateways",
		"/api/v1/namespaces/file/wafpolicies",
		"/api/v1/namespaces/file/accesspolicies",
		"/api/v1/namespaces/file/httproutes",
	} {
		w := fileCall(t, tok, "GET", target, goodToken, "localhost")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
}

func TestAllowedHosts(t *testing.T) {
	got, err := ParseAllowedHosts(" WAF.Example.internal ,10.0.0.5,[fd00::1], ::2 ")
	if err != nil || !reflect.DeepEqual(got, []string{"waf.example.internal", "10.0.0.5", "fd00::1", "::2"}) {
		t.Fatalf("parsed %q, %v", got, err)
	}
	for _, bad := range []string{"*.example.com", "waf.example.", "waf.example:443", "-a.example", "a_b.example", "0.0.0.0", "::", "fe80::1%eth0", "::ffff:10.0.0.5", "a..b"} {
		if _, err := ParseAllowedHosts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	allowed := got
	for host, want := range map[string]bool{
		"waf.example.internal": true, "WAF.example.internal:8443": true, "10.0.0.5": true, "10.0.0.5:443": true, "[fd00::1]:443": true, "[FD00::1]": true, "[::2]": true,
		"waf.example.internal.": false, "x.waf.example.internal": false, "waf.example.internal:": false, "010.0.0.5": false, "10.0.0.5.": false,
		"[fd00::1%1]": false, "[::ffff:10.0.0.5]": false, "[10.0.0.5]": false, "fd00::1": false, "evil.example": false, "": false,
	} {
		if listedHost(host, allowed) != want {
			t.Errorf("Host %q: listed %v", host, !want)
		}
	}
	if listedHost("waf.example.internal", nil) {
		t.Error("an empty list lets a name in")
	}

	tok, _ := fileServer(t)
	h := mustHandler(t, Config{Authn: tok, File: fileSources[t.Name()], Log: logr.Discard(), AllowedHosts: allowed})
	for host, want := range map[string]int{"waf.example.internal": 200, "localhost": 200, "evil.example": 421} {
		r := httptest.NewRequest("GET", "/api/v1/info", nil)
		r.Host, r.RemoteAddr = host, "127.0.0.1:40000"
		r.Header.Set("Authorization", "Bearer "+goodToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Host %q: %d, want %d", host, w.Code, want)
		}
	}
}
