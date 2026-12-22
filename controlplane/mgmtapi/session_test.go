package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// Session ids are 43 characters, as accounts makes them.
const (
	testSession       = "sessionsessionsessionsessionsessionsession1"
	viewerSession     = "sessionsessionsessionsessionsessionsession2"
	narrowSession     = "sessionsessionsessionsessionsessionsession3"
	mustChangeSession = "sessionsessionsessionsessionsessionsession4"
	testPassword      = "correct horse battery staple"
)

// testStore keeps accounts in memory, with fixed sessions for the tests.
type testStore struct {
	mu       sync.Mutex
	accounts map[string]accounts.Account
	sessions map[string]string
	created  []string
	// stale are the sessions not proven again lately; the rest are, by
	// the password, or by signing in for those in signedIn.
	stale, signedIn map[string]bool
}

func (s *testStore) Proven(_ context.Context, id string) (accounts.Proof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, live := s.sessions[id]; !live || s.stale[id] {
		return accounts.ProofNone, nil
	}
	if s.signedIn[id] {
		return accounts.ProofSignIn, nil
	}
	return accounts.ProofPassword, nil
}

func testAccounts() *testStore {
	return &testStore{
		accounts: map[string]accounts.Account{
			"admin":  {Name: "admin", Role: accounts.Admin, AllNamespaces: true},
			"viewer": {Name: "viewer", Role: accounts.Viewer, AllNamespaces: true},
			"narrow": {Name: "narrow", Role: accounts.Admin, Namespaces: []string{"other"}},
			"new":    {Name: "new", Role: accounts.Admin, AllNamespaces: true, MustChangePassword: true},
		},
		sessions: map[string]string{testSession: "admin", viewerSession: "viewer", narrowSession: "narrow", mustChangeSession: "new"},
	}
}

func (s *testStore) Login(_ context.Context, name, password, _ string) (accounts.Account, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[name]
	if !ok {
		return accounts.Account{}, "", &accounts.Refused{Reason: "unknown"}
	}
	if password != testPassword {
		return accounts.Account{}, "", &accounts.Refused{Reason: "password"}
	}
	id := strings.Repeat("n", 42) + string(rune('a'+len(s.sessions)))
	s.sessions[id] = name
	return a, id, nil
}

func (s *testStore) Session(_ context.Context, id string) (accounts.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.sessions[id]
	if !ok {
		return accounts.Account{}, accounts.ErrNoSession
	}
	return s.accounts[name], nil
}

func (s *testStore) Logout(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *testStore) ChangePassword(_ context.Context, id, current, next, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := s.sessions[id]
	if current != testPassword {
		return "", &accounts.Refused{Reason: "password"}
	}
	if next == current {
		return "", accounts.ErrSamePassword
	}
	if err := accounts.CheckPassword(name, next); err != nil {
		return "", err
	}
	a := s.accounts[name]
	a.MustChangePassword = false
	s.accounts[name] = a
	delete(s.sessions, id)
	newID := strings.Repeat("c", 43)
	s.sessions[newID] = name
	return newID, nil
}

func (s *testStore) List(context.Context) ([]accounts.Account, error) { return nil, nil }

func (s *testStore) Create(_ context.Context, a accounts.Account, _ string) (accounts.Account, error) {
	s.created = append(s.created, a.Name)
	return a, nil
}

func (s *testStore) Update(context.Context, string, accounts.Change) (accounts.Account, error) {
	return accounts.Account{}, accounts.ErrLastAdmin
}

func (s *testStore) ResetPassword(context.Context, string, string) error { return nil }
func (s *testStore) Delete(context.Context, string) error                { return accounts.ErrNotFound }

func sessionServer(t *testing.T, fw *fakeForwarder, audit *[]string) (http.Handler, *testStore) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	store := testAccounts()
	cfg := Config{
		Authn:     fakeAuthn{"alice-token": alice},
		Authz:     fakeAuthz{},
		Reader:    fake.NewClientBuilder().WithScheme(scheme).Build(),
		Forwarder: &fakeForwarder{},
		Audit:     recorder{audit},
		Accounts:  store,
		Log:       logr.Discard(),
	}
	if fw != nil {
		cfg.AccountForwarder = fw
	}
	return mustHandler(t, cfg), store
}

type asked struct {
	session, csrf, origin, token, contentType, body string
	// peer and ua, when set, are the request's remote address and
	// User-Agent.
	peer, ua string
}

func ask(h http.Handler, method, target string, a asked) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://cp.test"+target, strings.NewReader(a.body))
	r.RemoteAddr = "192.0.2.50:1"
	if a.peer != "" {
		r.RemoteAddr = a.peer
	}
	if a.ua != "" {
		r.Header.Set("User-Agent", a.ua)
	}
	if a.session != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: a.session})
	}
	if a.csrf != "" {
		r.Header.Set(csrfHeader, a.csrf)
	}
	if a.origin != "" {
		r.Header.Set("Origin", a.origin)
	}
	if a.token != "" {
		r.Header.Set("Authorization", "Bearer "+a.token)
	}
	if a.contentType != "" {
		r.Header.Set("Content-Type", a.contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSignInPagesWithoutASession(t *testing.T) {
	h, _ := uiServer(t)
	for target, want := range map[string]int{
		"/": 200, "/policies": 200, "/" + loginJS: 200, "/login.html": 200,
		"/index.html": 404, "/" + hashedJS: 404, "/logo.svg": 404,
	} {
		w := uiAnon(h, http.MethodGet, target)
		if w.Code != want {
			t.Errorf("%s: %d, want %d", target, w.Code, want)
		}
		if strings.Contains(w.Body.String(), "index") || strings.Contains(w.Body.String(), "<svg") {
			t.Errorf("%s: the signed-in UI without a session", target)
		}
	}
	if w := uiAnon(h, http.MethodGet, "/"); !strings.Contains(w.Body.String(), "login") {
		t.Errorf("%q", w.Body.String())
	}
	if w := uiGet(h, http.MethodGet, "/"); !strings.Contains(w.Body.String(), "index") {
		t.Errorf("signed in: %q", w.Body.String())
	}
	// A session that must change its password gets the sign-in page, which
	// does that.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: mustChangeSession})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "login") {
		t.Errorf("must change: %q", w.Body.String())
	}
	// A cookie under another name is not a session.
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "mxwaf_session", Value: testSession})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "login") {
		t.Errorf("other cookie name: %q", w.Body.String())
	}
}

func TestSignIn(t *testing.T) {
	var audit []string
	h, _ := sessionServer(t, nil, &audit)
	good := `{"name":"admin","password":"` + testPassword + `"}`
	for name, c := range map[string]struct {
		a    asked
		want int
	}{
		"form":          {asked{contentType: "application/x-www-form-urlencoded", body: "name=admin&password=x"}, 415},
		"other site":    {asked{contentType: "application/json", origin: "https://evil.test", body: good}, 403},
		"plain http":    {asked{contentType: "application/json", origin: "http://cp.test", body: good}, 403},
		"unknown field": {asked{contentType: "application/json", body: `{"name":"admin","password":"x","role":"admin"}`}, 400},
		"wrong":         {asked{contentType: "application/json", body: `{"name":"admin","password":"nope"}`}, 401},
		"no account":    {asked{contentType: "application/json", body: `{"name":"hunter2-typed-here","password":"x"}`}, 401},
	} {
		if w := ask(h, "POST", sessionPath, c.a); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	for _, line := range audit {
		if strings.Contains(line, "hunter2") {
			t.Errorf("a name with no account in the audit: %s", line)
		}
	}
	w := ask(h, "POST", sessionPath, asked{contentType: "application/json", origin: "https://cp.test", body: good})
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	cookie := w.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != sessionCookie || !cookie[0].Secure || !cookie[0].HttpOnly ||
		cookie[0].SameSite != http.SameSiteStrictMode || cookie[0].Path != "/" || cookie[0].Domain != "" {
		t.Fatalf("%+v", cookie)
	}
	var view sessionView
	_ = json.Unmarshal(w.Body.Bytes(), &view)
	if view.Account.Name != "admin" || view.CSRFToken != accounts.CSRFToken(cookie[0].Value) {
		t.Errorf("%s", w.Body)
	}
	if strings.Contains(w.Body.String(), cookie[0].Value) {
		t.Error("the session id in the body")
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"event":"sign-in"`) || strings.Contains(last, cookie[0].Value) {
		t.Errorf("%s", last)
	}
	// The session reads; a GET needs no CSRF token.
	if w := ask(h, "GET", "/api/v1/info", asked{session: cookie[0].Value}); w.Code != 200 {
		t.Errorf("info: %d", w.Code)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: "x" + cookie[0].Value[1:]}); w.Code != 401 {
		t.Errorf("another id: %d", w.Code)
	}
}

func TestSessionWritesNeedCSRFAndTheAccountsRole(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h, _ := sessionServer(t, fw, &audit)
	const target = "/api/v1/namespaces/shop/wafpolicies"
	json := "application/json"
	for name, c := range map[string]struct {
		a    asked
		want int
	}{
		"no token":    {asked{session: testSession, contentType: json, body: goodCreate}, 403},
		"wrong token": {asked{session: testSession, csrf: accounts.CSRFToken(viewerSession), contentType: json, body: goodCreate}, 403},
		"other site":  {asked{session: testSession, csrf: accounts.CSRFToken(testSession), origin: "https://evil.test", contentType: json, body: goodCreate}, 403},
		"viewer":      {asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession), contentType: json, body: goodCreate}, 403},
		"elsewhere":   {asked{session: narrowSession, csrf: accounts.CSRFToken(narrowSession), contentType: json, body: goodCreate}, 403},
		"must change": {asked{session: mustChangeSession, csrf: accounts.CSRFToken(mustChangeSession), contentType: json, body: goodCreate}, 403},
		"bearer wins": {asked{session: testSession, csrf: accounts.CSRFToken(testSession), token: "nobody", contentType: json, body: goodCreate}, 401},
	} {
		if w := ask(h, "POST", target, c.a); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused writes went out: %v", fw.calls)
	}
	w := ask(h, "POST", target, asked{session: testSession, csrf: accounts.CSRFToken(testSession), origin: "https://cp.test", contentType: json, body: goodCreate})
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// No token goes out: the account forwarder writes as the control plane.
	if len(fw.calls) != 1 || !strings.HasPrefix(fw.calls[0], "create  wafpolicies shop") {
		t.Errorf("%v", fw.calls)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"caller":"mxwaf-account:admin"`) {
		t.Errorf("%s", last)
	}
	// Without an account forwarder accounts cannot write at all.
	h2, _ := sessionServer(t, nil, &audit)
	if w := ask(h2, "POST", target, asked{session: testSession, csrf: accounts.CSRFToken(testSession), contentType: json, body: goodCreate}); w.Code != 403 {
		t.Errorf("no forwarder: %d", w.Code)
	}
}

func TestPasswordChangeFirst(t *testing.T) {
	var audit []string
	h, store := sessionServer(t, nil, &audit)
	csrf := accounts.CSRFToken(mustChangeSession)
	if w := ask(h, "GET", "/api/v1/info", asked{session: mustChangeSession}); w.Code != 403 {
		t.Errorf("info before the change: %d", w.Code)
	}
	if w := ask(h, "GET", sessionPath, asked{session: mustChangeSession}); w.Code != 200 || !strings.Contains(w.Body.String(), `"mustChangePassword":true`) {
		t.Errorf("session: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, contentType: "application/json", body: `{"current":"` + testPassword + `","new":"a much longer one"}`}); w.Code != 403 || !strings.Contains(w.Body.String(), problemStalePage) {
		t.Errorf("without the CSRF token: %d", w.Code)
	}
	if w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, csrf: csrf, contentType: "application/json", body: `{"current":"nope","new":"a much longer one"}`}); w.Code != 403 || !strings.Contains(w.Body.String(), problemWrongPassword) {
		t.Errorf("wrong current: %d", w.Code)
	}
	if w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, csrf: csrf, contentType: "application/json", body: `{"current":"` + testPassword + `","new":"short"}`}); w.Code != 400 || !strings.Contains(w.Body.String(), problemWeakPassword) ||
		!strings.Contains(w.Body.String(), `"reason":"length"`) || !strings.Contains(w.Body.String(), `"minLength":12`) {
		t.Errorf("weak: %d %s", w.Code, w.Body)
	}
	// Which rule was broken is said (walk 2026-12-21), and no more is added.
	if w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, csrf: csrf, contentType: "application/json", body: `{"current":"` + testPassword + `","new":"my mxwaf console key"}`}); w.Code != 400 ||
		!strings.Contains(w.Body.String(), `"reason":"product-name"`) || strings.Contains(w.Body.String(), "differ from the current") {
		t.Errorf("named rule: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, csrf: csrf, contentType: "application/json", body: `{"current":"` + testPassword + `","new":"` + testPassword + `"}`}); w.Code != 400 || !strings.Contains(w.Body.String(), problemSamePassword) {
		t.Errorf("the same one: %d %s", w.Code, w.Body)
	}
	w := ask(h, "PUT", passwordPath, asked{session: mustChangeSession, csrf: csrf, contentType: "application/json", body: `{"current":"` + testPassword + `","new":"a much longer one"}`})
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Value == mustChangeSession {
		t.Fatalf("%+v", c)
	}
	if _, err := store.Session(context.Background(), mustChangeSession); err == nil {
		t.Error("the old session lives on")
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: c[0].Value}); w.Code != 200 {
		t.Errorf("after the change: %d", w.Code)
	}
	for _, line := range audit {
		if strings.Contains(line, testPassword) || strings.Contains(line, "a much longer one") {
			t.Errorf("a password in the audit: %s", line)
		}
	}
}

func TestSignOut(t *testing.T) {
	var audit []string
	h, store := sessionServer(t, nil, &audit)
	if w := ask(h, "DELETE", sessionPath, asked{session: viewerSession}); w.Code != 403 {
		t.Errorf("without the CSRF token: %d", w.Code)
	}
	w := ask(h, "DELETE", sessionPath, asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession)})
	if w.Code != 204 {
		t.Fatalf("%d", w.Code)
	}
	if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Errorf("cookie not cleared: %+v", c)
	}
	if _, err := store.Session(context.Background(), viewerSession); err == nil {
		t.Error("the session lives on")
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: viewerSession}); w.Code != 401 {
		t.Errorf("after: %d", w.Code)
	}
	// A bearer caller has no session to end.
	if w := ask(h, "DELETE", sessionPath, asked{token: "alice-token"}); w.Code != 404 {
		t.Errorf("bearer: %d", w.Code)
	}
}

func TestAccountManagement(t *testing.T) {
	var audit []string
	h, store := sessionServer(t, nil, &audit)
	body := `{"name":"carol","role":"viewer","namespaces":["shop"],"password":"` + testPassword + `"}`
	for name, c := range map[string]struct {
		a    asked
		want int
	}{
		"bearer":       {asked{token: "alice-token", contentType: "application/json", body: body}, 403},
		"viewer":       {asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession), contentType: "application/json", body: body}, 403},
		"narrow admin": {asked{session: narrowSession, csrf: accounts.CSRFToken(narrowSession), contentType: "application/json", body: body}, 403},
	} {
		if w := ask(h, "POST", "/api/v1/accounts", c.a); w.Code != c.want {
			t.Errorf("%s: %d, want %d", name, w.Code, c.want)
		}
	}
	if len(store.created) != 0 {
		t.Fatalf("%v", store.created)
	}
	if w := ask(h, "POST", "/api/v1/accounts", asked{session: testSession, csrf: accounts.CSRFToken(testSession), contentType: "application/json", body: body}); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"event":"account create"`) || strings.Contains(last, testPassword) {
		t.Errorf("%s", last)
	}
	if w := ask(h, "PUT", "/api/v1/accounts/admin", asked{session: testSession, csrf: accounts.CSRFToken(testSession), contentType: "application/json", body: `{"disabled":true}`}); w.Code != 409 {
		t.Errorf("last admin: %d", w.Code)
	}
	if w := ask(h, "DELETE", "/api/v1/accounts/admin", asked{session: testSession, csrf: accounts.CSRFToken(testSession)}); w.Code != 409 || !strings.Contains(w.Body.String(), "itself") {
		t.Errorf("itself: %d %s", w.Code, w.Body)
	}
}

func TestAccountAuthorisation(t *testing.T) {
	admin := accounts.Account{Name: "a", Role: accounts.Admin, Namespaces: []string{"shop"}}
	viewer := accounts.Account{Name: "v", Role: accounts.Viewer, AllNamespaces: true}
	waf := v1alpha1.GroupVersion.Group
	for _, c := range []struct {
		acct accounts.Account
		at   Attributes
		want bool
	}{
		{admin, Attributes{Group: waf, Resource: "wafpolicies", Verb: "create", Namespace: "shop"}, true},
		{admin, Attributes{Group: waf, Resource: "wafpolicies", Verb: "create", Namespace: "other"}, false},
		{admin, Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "list"}, false},
		// The add-application wizard creates and edits routes; it never deletes one.
		{admin, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "patch", Namespace: "shop"}, true},
		{admin, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "delete", Namespace: "shop", Name: "r"}, false},
		{viewer, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "create", Namespace: "shop"}, false},
		{admin, Attributes{Group: "", Resource: "secrets", Verb: "get", Namespace: "shop"}, false},
		// Another tenant's routes' events: only for an account of all namespaces.
		{admin, Attributes{Group: gatewayGroup, Resource: "gateways", Subresource: "events", Verb: "get", Namespace: "shop", Name: "g"}, false},
		{viewer, Attributes{Group: gatewayGroup, Resource: "gateways", Subresource: "events", Verb: "get", Namespace: "shop", Name: "g"}, true},
		{admin, Attributes{Group: gatewayGroup, Resource: "gateways", Subresource: "status", Verb: "get", Namespace: "shop", Name: "g"}, false},
		{viewer, Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "list"}, true},
		{viewer, Attributes{Group: waf, Resource: "wafpolicies", Verb: "delete", Namespace: "shop", Name: "a"}, false},
		{viewer, Attributes{Group: waf, Resource: "wafpolicies", Verb: "update", Namespace: "shop", Name: "a"}, false},
		{accounts.Account{Name: "d", Role: accounts.Admin, AllNamespaces: true, Disabled: true}, Attributes{Group: waf, Resource: "wafpolicies", Verb: "get", Namespace: "shop"}, false},
	} {
		if got := accountAllows(c.acct, c.at); got != c.want {
			t.Errorf("%s %+v: %v", c.acct.Name, c.at, got)
		}
	}
}

// Before the account database is reached nobody signs in and no session is
// taken, while bearer callers carry on.
func TestAccountsNotYetAvailable(t *testing.T) {
	deferred := &accounts.Deferred{}
	h := mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice}, Authz: fakeAuthz{}, Accounts: deferred, Log: logr.Discard()})
	if w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: `{"name":"admin","password":"` + testPassword + `"}`}); w.Code != 503 {
		t.Errorf("sign-in: %d", w.Code)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: testSession}); w.Code != 503 {
		t.Errorf("session: %d", w.Code)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{token: "alice-token"}); w.Code != 200 {
		t.Errorf("bearer: %d", w.Code)
	}
	deferred.Set(testAccounts())
	if w := ask(h, "GET", "/api/v1/info", asked{session: testSession}); w.Code != 200 {
		t.Errorf("once set: %d", w.Code)
	}
}

// One IPv6 client holds a /64: counting per address would give it 2^64
// tries.
func TestLoginSource(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7:1":              "192.0.2.7",
		"[2001:db8:1:2:3:4:5:6]:1": "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1]:1": "2001:db8:1:2::/64",
		"[::ffff:192.0.2.7]:1":     "192.0.2.7",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		if got := loginSource(r); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

// The sign-in page asks whether there is a session: without one the answer
// is 200 with no account, not a 401, and says nothing more.
func TestSessionQuestionWithoutASession(t *testing.T) {
	var audit []string
	h, _ := sessionServer(t, nil, &audit)
	for name, a := range map[string]asked{"no cookie": {}, "not a session": {session: strings.Repeat("z", 43)}} {
		w := ask(h, "GET", sessionPath, a)
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"account":null}` || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q %q", name, w.Code, w.Body, w.Header().Get("Cache-Control"))
		}
	}
	if w := ask(h, "GET", sessionPath, asked{session: viewerSession}); w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"viewer"`) {
		t.Errorf("a session: %d %s", w.Code, w.Body)
	}
	// Only this one: the rest still answer 401.
	if w := ask(h, "GET", "/api/v1/info", asked{}); w.Code != 401 {
		t.Errorf("info: %d", w.Code)
	}
	if w := ask(h, "DELETE", sessionPath, asked{}); w.Code != 401 {
		t.Errorf("sign out without a session: %d", w.Code)
	}
	if w := ask(h, "GET", sessionPath, asked{token: "alice-token"}); w.Code != 404 {
		t.Errorf("bearer: %d", w.Code)
	}
}

// X-Forwarded-For counts only from a trusted proxy, and only its last entry:
// what the proxy saw. Anything further left may be the client's own.
func TestClientAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	srv := &server{cfg: Config{TrustedProxies: trusted, Log: logr.Discard()}, refusedLog: newKeyedLimiter(1, 3)}
	none := &server{cfg: Config{Log: logr.Discard()}, refusedLog: newKeyedLimiter(1, 3)}
	for _, c := range []struct {
		peer string
		xff  []string
		want string
	}{
		{"192.0.2.9:1", []string{"203.0.113.5"}, "192.0.2.9"},                          // not from a trusted proxy: ignored
		{"10.1.2.3:1", nil, "10.1.2.3"},                                                // a trusted proxy with no header
		{"10.1.2.3:1", []string{"203.0.113.5"}, "203.0.113.5"},                         // one hop
		{"10.1.2.3:1", []string{"10.0.0.1, 198.51.100.1, 203.0.113.5"}, "203.0.113.5"}, // a client's own entries on the left count for nothing
		{"10.1.2.3:1", []string{"198.51.100.1, 203.0.113.5, 10.9.9.9"}, "10.9.9.9"},    // the last entry only, trusted or not
		{"10.1.2.3:1", []string{"198.51.100.1", "203.0.113.5"}, "203.0.113.5"},         // the last of two header lines
		{"10.1.2.3:1", []string{"203.0.113.5, not-an-address"}, "10.1.2.3"},            // does not parse: the peer
		{"10.1.2.3:1", []string{"203.0.113.5:4711"}, "203.0.113.5"},                    // with a port
		{"10.1.2.3:1", []string{"[2001:db8::7]:443"}, "2001:db8::7"},                   // brackets and a port
		{"10.1.2.3:1", []string{"[2001:db8::7]"}, "2001:db8::7"},                       // brackets
		{"10.1.2.3:1", []string{"[2001:db8::7"}, "10.1.2.3"},
		{"[fd00::1]:1", []string{"2001:db8:1:2::7"}, "2001:db8:1:2::7"},
		{"10.1.2.3:1", []string{"::ffff:203.0.113.5"}, "203.0.113.5"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := srv.clientAddr(r); got != c.want {
			t.Errorf("%s %v: %s, want %s", c.peer, c.xff, got, c.want)
		}
		if got := none.clientAddr(r); got != peerOf(r) {
			t.Errorf("no trusted proxies: %s", got)
		}
	}
	// Through the handler: the sign-in source of an IPv6 client behind the
	// proxy is its /64.
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Accounts: testAccounts(), TrustedProxies: trusted, Log: logr.Discard()})
	codes := map[int]int{}
	for i := range 15 {
		r := httptest.NewRequest("POST", "https://cp.test"+sessionPath, strings.NewReader(`{"name":"admin","password":"x"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "10.1.2.3:1"
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("2001:db8:1:2::%x", i+1))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		codes[w.Code]++
	}
	if codes[429] == 0 || codes[401] != 10 {
		t.Errorf("one /64 behind the proxy: %v", codes)
	}
}

// Creating an account and resetting a password name the broken rule too.
func TestAccountProblemNamesTheRule(t *testing.T) {
	s := &server{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/v1/accounts", nil)
	if !s.accountProblem(w, r, accounts.CheckPasswordMin("bob", "bob-cobalt-lantern", 14)) {
		t.Fatal("not answered")
	}
	if b := w.Body.String(); w.Code != 400 || !strings.Contains(b, problemWeakPassword) || !strings.Contains(b, `"reason":"account-name"`) || !strings.Contains(b, `"minLength":14`) {
		t.Errorf("%d %s", w.Code, b)
	}
}
