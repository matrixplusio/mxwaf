package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
)

// tokenStore is the account test store with API tokens in memory.
type tokenStore struct {
	*testStore
	mu     sync.Mutex
	tokens map[string]accounts.APIToken // by secret
	n      int
}

func (s *tokenStore) CreateToken(_ context.Context, name, access, by string, life time.Duration) (accounts.APIToken, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if access != accounts.TokenRead && access != accounts.TokenWrite || name == "" || life < accounts.MinTokenLife || life > accounts.MaxTokenLife {
		return accounts.APIToken{}, "", accounts.ErrTokenInvalid
	}
	if len(s.tokens) >= accounts.MaxTokens {
		return accounts.APIToken{}, "", accounts.ErrTooManyTokens
	}
	s.n++
	// One reading of the clock: two could differ, and the life checked
	// by the tests would not be the one asked for.
	now := time.Now()
	secret := accounts.TokenPrefix + strings.Repeat("A", 42) + string(rune('a'+s.n))
	t := accounts.APIToken{ID: strings.Repeat("0", 15) + string(rune('0'+s.n)), Name: name, Access: access, CreatedBy: by, Created: now, Expires: now.Add(life)}
	s.tokens[secret] = t
	return t, secret, nil
}

func (s *tokenStore) ListTokens(context.Context) ([]accounts.APIToken, []accounts.APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	live, expired := []accounts.APIToken{}, []accounts.APIToken{}
	for _, t := range s.tokens {
		if t.Expired(time.Now()) {
			expired = append(expired, t)
		} else {
			live = append(live, t)
		}
	}
	return live, expired, nil
}

func (s *tokenStore) RevokeToken(_ context.Context, id string) (accounts.APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.tokens {
		if t.ID == id {
			delete(s.tokens, k)
			return t, nil
		}
	}
	return accounts.APIToken{}, accounts.ErrNoToken
}

func (s *tokenStore) TokenAuth(_ context.Context, secret string) (accounts.APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[secret]
	if !ok || t.Expired(time.Now()) {
		return accounts.APIToken{}, accounts.ErrNoToken
	}
	return t, nil
}

func tokenServer(t *testing.T) (http.Handler, *tokenStore, *[]string) {
	t.Helper()
	store := &tokenStore{testStore: testAccounts(), tokens: map[string]accounts.APIToken{}}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Accounts = store
		c.Authn = NewHostAuthn(c.Authn, store, logr.Discard())
		c.AuditLog = NewAuditLog(NewJSONLines(&strings.Builder{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	})
	return h, store, audit
}

func bearerAsk(h http.Handler, method, target, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://localhost"+target, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func makeToken(t *testing.T, h http.Handler, access string) (accounts.APIToken, string) {
	t.Helper()
	w := hostAsk(h, "POST", "/api/v1/settings/api-tokens", testSession, `{"name":"ci-`+access+`","access":"`+access+`","expiresHours":24}`)
	if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var c tokenCreated
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || !strings.HasPrefix(c.Secret, accounts.TokenPrefix) {
		t.Fatalf("created: %v %+v", err, c)
	}
	return c.Token, c.Secret
}

// Only an administrator account manages tokens: never a viewer, a token,
// or the static token.
func TestHostTokensManaged(t *testing.T) {
	h, store, audit := tokenServer(t)
	if w := hostAsk(h, "GET", "/api/v1/info", viewerSession, ""); !strings.Contains(w.Body.String(), `"apiTokens":true`) {
		t.Fatalf("info: %s", w.Body)
	}
	if w := hostAsk(h, "POST", "/api/v1/settings/api-tokens", viewerSession, `{"name":"x","access":"read"}`); w.Code != 403 {
		t.Errorf("viewer creates: %d", w.Code)
	}
	if w := hostAsk(h, "GET", "/api/v1/settings/api-tokens", viewerSession, ""); w.Code != 403 {
		t.Errorf("viewer lists: %d", w.Code)
	}
	if w := bearerAsk(h, "POST", "/api/v1/settings/api-tokens", goodToken, `{"name":"x","access":"write"}`); w.Code != 403 {
		t.Errorf("static token creates: %d %s", w.Code, w.Body)
	}
	wt, secret := makeToken(t, h, accounts.TokenWrite)
	if wt.CreatedBy != "admin" || wt.Expires.Sub(wt.Created) != 24*time.Hour {
		t.Errorf("made: %+v", wt)
	}
	if w := bearerAsk(h, "POST", "/api/v1/settings/api-tokens", secret, `{"name":"y","access":"write"}`); w.Code != 403 {
		t.Errorf("a token makes tokens: %d %s", w.Code, w.Body)
	}
	if w := bearerAsk(h, "DELETE", "/api/v1/settings/api-tokens/"+wt.ID, secret, ""); w.Code != 403 {
		t.Errorf("a token revokes: %d", w.Code)
	}
	for name, body := range map[string]string{"bad access": `{"name":"x","access":"admin"}`, "too long": `{"name":"x","access":"read","expiresHours":9000}`, "negative": `{"name":"x","access":"read","expiresHours":-1}`} {
		if w := hostAsk(h, "POST", "/api/v1/settings/api-tokens", testSession, body); w.Code != 422 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	w := hostAsk(h, "GET", "/api/v1/settings/api-tokens", testSession, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), secret) || !strings.Contains(w.Body.String(), `"max":50`) {
		t.Errorf("list: %d %s", w.Code, w.Body)
	}
	// Revoked: refused at the next request.
	if w := bearerAsk(h, "GET", "/api/v1/host/config", secret, ""); w.Code != 200 {
		t.Fatalf("before revoking: %d", w.Code)
	}
	if w := hostAsk(h, "DELETE", "/api/v1/settings/api-tokens/"+wt.ID, testSession, ""); w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if w := bearerAsk(h, "GET", "/api/v1/host/config", secret, ""); w.Code != 401 {
		t.Errorf("revoked: %d", w.Code)
	}
	if w := hostAsk(h, "DELETE", "/api/v1/settings/api-tokens/"+wt.ID, testSession, ""); w.Code != 404 {
		t.Errorf("revoked twice: %d", w.Code)
	}
	if len(store.tokens) != 0 {
		t.Errorf("left: %v", store.tokens)
	}
	var created, revoked bool
	for _, line := range *audit {
		if strings.Contains(line, secret) {
			t.Fatalf("the secret in the audit: %s", line)
		}
		// Which token was made and revoked survives the scrub (review L-4).
		id := strings.Contains(line, `"apiTokenId":"`+wt.ID+`"`)
		created = created || id && strings.Contains(line, `"event":"api token create"`) && strings.Contains(line, `"outcome":"applied"`)
		revoked = revoked || id && strings.Contains(line, `"event":"api token revoke"`) && strings.Contains(line, `"outcome":"applied"`)
	}
	if !created || !revoked {
		t.Errorf("audit: %v", *audit)
	}
}

// A read token reads; a write token also changes the configuration file,
// audited under its name, and nothing else.
func TestHostTokensAccess(t *testing.T) {
	h, _, audit := tokenServer(t)
	_, read := makeToken(t, h, accounts.TokenRead)
	wt, write := makeToken(t, h, accounts.TokenWrite)
	w := bearerAsk(h, "GET", "/api/v1/host/config", read, "")
	if w.Code != 200 {
		t.Fatalf("read: %d", w.Code)
	}
	var v struct {
		Digest string `json:"digest"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	body := putBody(hostDoc("Block"), v.Digest, false, "")
	if w := bearerAsk(h, "PUT", "/api/v1/host/config", read, body); w.Code != 403 {
		t.Errorf("read token writes: %d %s", w.Code, w.Body)
	}
	if w := bearerAsk(h, "GET", "/api/v1/audit", read, ""); w.Code != 403 {
		t.Errorf("read token reads the audit log: %d %s", w.Code, w.Body)
	}
	if w := bearerAsk(h, "PUT", "/api/v1/host/config", write, body); w.Code != 200 {
		t.Fatalf("write token writes: %d %s", w.Code, w.Body)
	}
	found := false
	for _, line := range *audit {
		// Which token, and whose (review L-4): names need not be unique.
		if strings.Contains(line, `"caller":"api-token:ci-write"`) && strings.Contains(line, `"resource":"host/config"`) &&
			strings.Contains(line, `"callerToken":"`+wt.ID+`"`) && strings.Contains(line, `"callerTokenCreatedBy":"admin"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("the write is not audited under the token: %v", *audit)
	}
	// Nothing past the configuration file.
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/accounts", `{"name":"evil","role":"admin","allNamespaces":true,"password":"Correct-Horse-9"}`},
		{"PUT", "/api/v1/settings/login-security", `{}`},
		{"PUT", "/api/v1/settings/alerting", `{}`},
		{"PUT", "/api/v1/accounts/admin/password", `{"password":"Correct-Horse-9"}`},
		{"PUT", "/api/v1/host/files/certificate/x.crt", "x"},
	} {
		if w := bearerAsk(h, c.method, c.path, write, c.body); w.Code < 400 || w.Code == 404 && strings.HasPrefix(c.path, "/api/v1/host/") {
			t.Errorf("%s %s with a write token: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	// Not a token: the static file is still tried, a wrong one refused.
	if w := bearerAsk(h, "GET", "/api/v1/host/config", accounts.TokenPrefix+strings.Repeat("B", 43), ""); w.Code != 401 {
		t.Errorf("unknown token: %d", w.Code)
	}
	if w := bearerAsk(h, "GET", "/api/v1/host/config", goodToken, ""); w.Code != 200 {
		t.Errorf("static token: %d", w.Code)
	}
}

// Review M-1: a token of either kind reads what a viewer account reads,
// never what only an administrator reads: the audit log, alerting.
func TestHostTokensReadAsViewer(t *testing.T) {
	h, _, _ := tokenServer(t)
	_, read := makeToken(t, h, accounts.TokenRead)
	_, write := makeToken(t, h, accounts.TokenWrite)
	for _, p := range []string{"/api/v1/audit", "/api/v1/audit/daily", "/api/v1/settings/alerting", "/api/v1/settings/alerting/history", "/api/v1/settings/api-tokens", "/api/v1/accounts", "/api/v1/host/access-log"} {
		if w := hostAsk(h, "GET", p, viewerSession, ""); w.Code != 403 {
			t.Fatalf("viewer %s: %d", p, w.Code)
		}
		for _, tok := range []string{read, write} {
			if w := bearerAsk(h, "GET", p, tok, ""); w.Code != 403 {
				t.Errorf("token %s: %d %s", p, w.Code, w.Body)
			}
		}
	}
}

// Review M-2: the list keeps the tokens in effect and the expired ones apart.
func TestHostTokensListed(t *testing.T) {
	h, store, _ := tokenServer(t)
	live, _ := makeToken(t, h, accounts.TokenRead)
	old, _ := makeToken(t, h, accounts.TokenRead)
	store.mu.Lock()
	for k, x := range store.tokens {
		if x.ID == old.ID {
			x.Expires = time.Now().Add(-time.Hour)
			store.tokens[k] = x
		}
	}
	store.mu.Unlock()
	w := hostAsk(h, "GET", "/api/v1/settings/api-tokens", testSession, "")
	var l tokenList
	if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil || w.Code != 200 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if len(l.Items) != 1 || l.Items[0].ID != live.ID || len(l.Expired) != 1 || l.Expired[0].ID != old.ID || l.MaxExpired != accounts.MaxExpiredListed {
		t.Errorf("list: %+v", l)
	}
}

// unreachableTokens is a token store whose database is not reached.
type unreachableTokens struct {
	*tokenStore
	lookups atomic.Int32
}

func (u *unreachableTokens) TokenAuth(ctx context.Context, _ string) (accounts.APIToken, error) {
	u.lookups.Add(1)
	if err := ctx.Err(); err != nil {
		return accounts.APIToken{}, err
	}
	return accounts.APIToken{}, errors.New("connection refused")
}

// Review L-3: a token that cannot be checked is answered 503, never 401,
// and does not count against its source; the static token still works.
func TestHostTokensUnreachable(t *testing.T) {
	store := &tokenStore{testStore: testAccounts(), tokens: map[string]accounts.APIToken{}}
	down := &unreachableTokens{tokenStore: store}
	var authn *HostAuthn
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Accounts = store
		authn = NewHostAuthn(c.Authn, down, logr.Discard())
		c.Authn = authn
	})
	tok := accounts.TokenPrefix + strings.Repeat("C", 43)
	// A caller gone before the lookup ends says nothing of the database.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := authn.Authenticate(gone, tok); !errors.Is(err, errTokensUnreachable) || authn.down.Load() != 0 {
		t.Fatalf("gone caller: %v, backoff set %v", err, authn.down.Load() != 0)
	}
	down.lookups.Store(0)
	for i := range 30 {
		w := bearerAsk(h, "GET", "/api/v1/host/config", tok, "")
		if w.Code != 503 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("request %d: %d %q %s", i, w.Code, w.Header().Get("Retry-After"), w.Body)
		}
	}
	// Not counted against the source, so held to one lookup a backoff.
	if n := down.lookups.Load(); n > 2 {
		t.Errorf("%d lookups of a database out of reach", n)
	}
	// Not counted: a wrong static token is still told 401, not 429.
	if w := bearerAsk(h, "GET", "/api/v1/host/config", strings.Repeat("x", 40), ""); w.Code != 401 {
		t.Errorf("after: %d", w.Code)
	}
	if w := bearerAsk(h, "GET", "/api/v1/host/config", goodToken, ""); w.Code != 200 {
		t.Errorf("static token: %d", w.Code)
	}
}

// Review L-5: every write a host serves, walked from what is registered so
// that one added later is checked too: a write token gets past the
// authorisation of the configuration file's writes alone, a read token of
// none. Session paths, not in the mux, are listed.
func TestHostTokensWriteOnlyTheFile(t *testing.T) {
	type route struct {
		pattern string
		methods []string
	}
	var routes []route
	routeSeen = func(p string, m []string) { routes = append(routes, route{p, m}) }
	t.Cleanup(func() { routeSeen = nil })
	// Every optional write registered too.
	dir := t.TempDir()
	objects := func(name string) *alerting.FileObjects {
		return &alerting.FileObjects{Path: filepath.Join(dir, name+".json"), Namespace: fileconfig.Namespace, ConfigMap: name, Secret: name}
	}
	store := &tokenStore{testStore: testAccounts(), tokens: map[string]accounts.APIToken{}}
	full, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Accounts = store
		c.Authn = NewHostAuthn(c.Authn, store, logr.Discard())
		c.AuditLog = NewAuditLog(NewJSONLines(&strings.Builder{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
		al := objects("alerting")
		st := &alerting.Store{Reader: al, Writer: al, Namespace: fileconfig.Namespace, ConfigMap: "alerting", Secret: "alerting"}
		c.Alerting = &Alerting{Store: st, Cached: st, Guard: &alerting.Guard{}, Notifier: &alerting.Notifier{Config: st}, Sending: func() bool { return false }}
		ap := objects("appearance")
		c.Appearance = &KubeAppearance{Reader: ap, Writer: ap, Namespace: fileconfig.Namespace, Name: "appearance"}
		re := objects("retention")
		c.Retention = &KubeRetention{Reader: re, Writer: re, Namespace: fileconfig.Namespace, Name: "retention"}
	})
	routeSeen = nil
	_, read := makeToken(t, full, accounts.TokenRead)
	_, write := makeToken(t, full, accounts.TokenWrite)
	fileWrites := map[string]bool{"PUT /host/config": true, "POST /host/config/check": true, "POST /host/config/history/{id}/restore": true}
	fill := strings.NewReplacer("{namespace}", fileconfig.Namespace, "{name}", "x", "{id}", "0000000000000001", "{kind}", "certificate")
	seen := map[string]bool{}
	writes := 0
	for _, rt := range routes {
		for _, m := range rt.methods {
			if m == "GET" || seen[m+" "+rt.pattern] {
				continue
			}
			seen[m+" "+rt.pattern] = true
			writes++
			path := apiPrefix + fill.Replace(rt.pattern)
			if w := bearerAsk(full, m, path, read, "{}"); w.Code != 403 {
				t.Errorf("read token %s %s: %d %s", m, path, w.Code, w.Body)
			}
			w := bearerAsk(full, m, path, write, "{}")
			if fileWrites[m+" "+rt.pattern] {
				if w.Code == 403 || w.Code == 401 {
					t.Errorf("write token refused the file's write %s %s: %d %s", m, path, w.Code, w.Body)
				}
			} else if w.Code != 403 {
				t.Errorf("write token %s %s: %d %s", m, path, w.Code, w.Body)
			}
		}
	}
	for _, rt := range []string{"PUT /host/config", "PUT /settings/alerting", "PUT /settings/appearance", "PUT /settings/retention", "POST /settings/api-tokens", "DELETE /accounts/{name}"} {
		if !seen[rt] {
			t.Errorf("not walked: %s", rt)
		}
	}
	// The session's own writes take its cookie: a bearer never reaches them.
	for _, p := range []string{passwordPath, enrollmentPath, confirmPath, disableTOTPPath, sessionPath, secondStepPath} {
		for _, m := range []string{"POST", "PUT", "DELETE"} {
			for _, tok := range []string{read, write} {
				if w := bearerAsk(full, m, p, tok, "{}"); w.Code < 400 {
					t.Errorf("token %s %s: %d %s", m, p, w.Code, w.Body)
				}
			}
		}
	}
	t.Logf("%d writes walked", writes)
}
