package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/jackc/pgx/v5/pgxpool"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// Through the API against a real account store, when MXWAF_TEST_UI_PG_DSN
// names one (see the accounts package): a scratch database only, its
// account tables are dropped.
func TestSessionsAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	const first = "the first password, as generated"
	if _, err := pg.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	fw := &fakeForwarder{}
	var audit []string
	h := mustHandler(t, Config{
		Authn: fakeAuthn{}, Authz: fakeAuthz{}, Reader: fake.NewClientBuilder().WithScheme(scheme).Build(),
		Forwarder: &fakeForwarder{}, AccountForwarder: fw, Audit: recorder{&audit}, Accounts: pg, Log: logr.Discard(),
	})
	signIn := func(name, password string) (int, sessionView, string) {
		body, _ := json.Marshal(map[string]string{"name": name, "password": password})
		w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: string(body)})
		var v sessionView
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		id := ""
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookie {
				id = c.Value
			}
		}
		return w.Code, v, id
	}
	code, v, id := signIn("admin", first)
	if code != 200 || !v.Account.MustChangePassword {
		t.Fatalf("%d %+v", code, v)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: id}); w.Code != 403 {
		t.Errorf("before the change: %d", w.Code)
	}
	w := ask(h, "PUT", passwordPath, asked{session: id, csrf: v.CSRFToken, contentType: "application/json",
		body: `{"current":"` + first + `","new":"the steward's own passphrase"}`})
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: id}); w.Code != 401 {
		t.Errorf("the session before the change: %d", w.Code)
	}
	_, admin, adminID := signIn("admin", "the steward's own passphrase")
	csrf := accounts.CSRFToken(adminID)
	// Creating accounts asks for the password again first (section 6e),
	// once the sign-in's own proof has lapsed.
	lapseProof(t, cfg, adminID)
	if w := ask(h, "POST", "/api/v1/accounts", asked{session: adminID, csrf: csrf, contentType: "application/json",
		body: `{"name":"early","role":"viewer","allNamespaces":true,"password":"a quiet harbour at noon"}`}); w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
		t.Fatalf("before re-authentication: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "POST", reauthPath, asked{session: adminID, csrf: csrf, contentType: "application/json",
		body: `{"password":"the steward's own passphrase"}`}); w.Code != 204 {
		t.Fatalf("re-authentication: %d %s", w.Code, w.Body)
	}
	for _, a := range []string{
		`{"name":"viewer","role":"viewer","allNamespaces":true,"password":"a quiet harbour at dawn"}`,
		`{"name":"narrow","role":"admin","namespaces":["other"],"password":"cobalt lantern drifting"}`,
	} {
		if w := ask(h, "POST", "/api/v1/accounts", asked{session: adminID, csrf: csrf, contentType: "application/json", body: a}); w.Code != 201 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if admin.CSRFToken != csrf {
		t.Error("csrf")
	}
	// Each new account changes its password, then tries to write in shop.
	sessions := map[string]string{}
	for name, pw := range map[string]string{"viewer": "a quiet harbour at dawn", "narrow": "cobalt lantern drifting"} {
		_, v, id := signIn(name, pw)
		w := ask(h, "PUT", passwordPath, asked{session: id, csrf: v.CSRFToken, contentType: "application/json",
			body: `{"current":"` + pw + `","new":"` + pw + ` changed"}`})
		if w.Code != 200 {
			t.Fatalf("%s: %d", name, w.Code)
		}
		for _, c := range w.Result().Cookies() {
			sessions[name] = c.Value
		}
	}
	const target = "/api/v1/namespaces/shop/wafpolicies"
	for name, sid := range sessions {
		if w := ask(h, "POST", target, asked{session: sid, csrf: accounts.CSRFToken(sid), contentType: "application/json", body: goodCreate}); w.Code != 403 {
			t.Errorf("%s writes in shop: %d", name, w.Code)
		}
		if w := ask(h, "POST", "/api/v1/accounts", asked{session: sid, csrf: accounts.CSRFToken(sid), contentType: "application/json",
			body: `{"name":"x","role":"admin","allNamespaces":true,"password":"long enough password"}`}); w.Code != 403 {
			t.Errorf("%s manages accounts: %d", name, w.Code)
		}
	}
	if w := ask(h, "POST", target, asked{session: adminID, contentType: "application/json", body: goodCreate}); w.Code != 403 {
		t.Errorf("without the CSRF token: %d", w.Code)
	}
	if len(fw.calls) != 0 {
		t.Fatalf("%v", fw.calls)
	}
	if w := ask(h, "POST", target, asked{session: adminID, csrf: csrf, contentType: "application/json", body: goodCreate}); w.Code != 201 {
		t.Errorf("admin: %d %s", w.Code, w.Body)
	}
	// Disabling an account ends its sessions at once.
	if w := ask(h, "PUT", "/api/v1/accounts/viewer", asked{session: adminID, csrf: csrf, contentType: "application/json", body: `{"disabled":true}`}); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: sessions["viewer"]}); w.Code != 401 {
		t.Errorf("disabled: %d", w.Code)
	}
	if w := ask(h, "DELETE", sessionPath, asked{session: adminID, csrf: csrf}); w.Code != 204 {
		t.Errorf("sign out: %d", w.Code)
	}
	if w := ask(h, "GET", "/api/v1/info", asked{session: adminID}); w.Code != http.StatusUnauthorized {
		t.Errorf("after sign-out: %d", w.Code)
	}
}

// Two hundred sign-ins at once, from as many sources: they are turned away
// or answered in bounded time, and bearer callers and live sessions carry on.
func TestSignInFloodLeavesTheRestAlone(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	const first = "the first password, as generated"
	if _, err := pg.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.ResetPassword(ctx, "admin", first); err != nil {
		t.Fatal(err)
	}
	_, id, err := pg.Login(ctx, "admin", first, "198.51.100.200")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ChangePassword(ctx, id, first, "the steward's own passphrase", "198.51.100.200"); err != nil {
		t.Fatal(err)
	}
	_, id, err = pg.Login(ctx, "admin", "the steward's own passphrase", "198.51.100.200")
	if err != nil {
		t.Fatal(err)
	}
	h := mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice}, Authz: fakeAuthz{}, Accounts: pg, Log: logr.Discard()})
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	var slowest time.Duration
	start := make(chan struct{})
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r := httptest.NewRequest("POST", "https://cp.test"+sessionPath, strings.NewReader(`{"name":"admin","password":"wrong"}`))
			r.Header.Set("Content-Type", "application/json")
			r.RemoteAddr = fmt.Sprintf("10.%d.%d.1:1", i/250, i%250)
			w := httptest.NewRecorder()
			began := time.Now()
			h.ServeHTTP(w, r)
			mu.Lock()
			codes[w.Code]++
			slowest = max(slowest, time.Since(began))
			mu.Unlock()
		}()
	}
	close(start)
	others := map[string]int{}
	var otherSlowest time.Duration
	for range 20 {
		for name, a := range map[string]asked{"bearer": {token: "alice-token"}, "session": {session: id}} {
			began := time.Now()
			w := ask(h, "GET", "/api/v1/info", a)
			otherSlowest = max(otherSlowest, time.Since(began))
			if w.Code != 200 {
				others[name+" "+fmt.Sprint(w.Code)]++
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	wg.Wait()
	t.Logf("sign-ins: %v, slowest %v; others' slowest %v", codes, slowest, otherSlowest)
	if len(others) != 0 {
		t.Errorf("bearer and session calls failed: %v", others)
	}
	if otherSlowest > 2*time.Second {
		t.Errorf("bearer and session calls slowed to %v", otherSlowest)
	}
	if slowest > loginTimeout+2*time.Second {
		t.Errorf("a sign-in took %v", slowest)
	}
	// Past the free tries the rest are asked for a challenge before any hash.
	if codes[429] == 0 || codes[401] > challengeAfter || codes[401]+codes[428]+codes[429] != 200 {
		t.Errorf("%v", codes)
	}
}

// Wrong passwords against a real store, then the challenge, solved.
func TestSignInChallengeAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	const first = "the first password, as generated"
	if _, err := pg.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	var audit []string
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Audit: recorder{&audit}, Accounts: pg, Log: logr.Discard()})
	post := func(body map[string]string) (int, map[string]any) {
		b, _ := json.Marshal(body)
		w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: string(b)})
		var v map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v
	}
	for i := range challengeAfter {
		if code, _ := post(map[string]string{"name": "admin", "password": "not it at all"}); code != 401 {
			t.Fatalf("failure %d: %d", i, code)
		}
	}
	// The right password now waits for the challenge.
	code, v := post(map[string]string{"name": "admin", "password": first})
	if code != 428 {
		t.Fatalf("%d %v", code, v)
	}
	ch := v["challenge"].(string)
	nonce := solve(t, ch, int(v["difficulty"].(float64)))
	if code, v := post(map[string]string{"name": "admin", "password": first, "challenge": ch, "nonce": nonce}); code != 200 {
		t.Fatalf("solved: %d %v", code, v)
	}
	// Signed in: the name's count is gone, but the source keeps its
	// failures for a day, so the next sign-in from it is asked again.
	if code, _ := post(map[string]string{"name": "admin", "password": first}); code != 428 {
		t.Errorf("after: %d", code)
	}
	// The spent one does not open a second sign-in.
	for i := range challengeAfter {
		_, _ = post(map[string]string{"name": "admin", "password": "not it at all" + strconv.Itoa(i)})
	}
	if code, _ := post(map[string]string{"name": "admin", "password": first, "challenge": ch, "nonce": nonce}); code != 428 {
		t.Errorf("replayed: %d", code)
	}
}

// countingPG counts the passwords looked at.
type countingPG struct {
	*accounts.PG
	logins atomic.Int32
}

func (c *countingPG) Login(ctx context.Context, name, password, source string) (accounts.Account, string, error) {
	c.logins.Add(1)
	return c.PG.Login(ctx, name, password, source)
}

// Fifty sign-ins at once for one account, each from its own source and
// none with a challenge: no more than the free ones reach the password.
func TestChallengeHoldsUnderConcurrencyAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	if _, err := pg.Bootstrap(ctx, "the first password, as generated", false); err != nil {
		t.Fatal(err)
	}
	store := &countingPG{PG: pg}
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Audit: recorder{&[]string{}}, Accounts: store, Log: logr.Discard()})
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := range 50 {
		wg.Go(func() {
			r := httptest.NewRequest("POST", "https://cp.test"+sessionPath, strings.NewReader(`{"name":"admin","password":"not it at all"}`))
			r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", 100+i)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if n := store.logins.Load(); n > challengeAfter || codes[428] == 0 {
		t.Errorf("%d passwords looked at, codes %v", n, codes)
	}
	t.Logf("codes %v, passwords looked at %d", codes, store.logins.Load())
}

// A name with an account and one without answer alike for the same
// history: the codes do not tell which names exist. And signing into an
// account of one's own does not clear the way to guess another's.
func TestChallengeNamesAndSourcesAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	if _, err := pg.Bootstrap(ctx, "the first password, as generated", false); err != nil {
		t.Fatal(err)
	}
	const own = "cobalt lantern drifting"
	if _, err := pg.Create(ctx, accounts.Account{Name: "mine", Role: accounts.Viewer, AllNamespaces: true}, own); err != nil {
		t.Fatal(err)
	}
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Audit: recorder{&[]string{}}, Accounts: pg, Log: logr.Discard()})
	post := func(from, name, password string) int {
		b, _ := json.Marshal(map[string]string{"name": name, "password": password})
		r := httptest.NewRequest("POST", "https://cp.test"+sessionPath, strings.NewReader(string(b)))
		r.RemoteAddr = from + ":1"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// One wrong password per source, so that only the name's count grows.
	codes := func(name string, base int) []int {
		var got []int
		for i := range challengeAfter + 2 {
			got = append(got, post(fmt.Sprintf("203.0.113.%d", base+i), name, "not it at all"))
		}
		return got
	}
	if a, b := codes("admin", 10), codes("nobody", 40); fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("an account %v, no account %v", a, b)
	}
	// From one source: its free tries go on another account, then on its own.
	const from = "203.0.113.100"
	for range challengeAfter - 1 {
		if code := post(from, "nobody-else", "a guess"); code != 401 {
			t.Fatalf("guess: %d", code)
		}
	}
	if code := post(from, "mine", own); code != 200 {
		t.Fatalf("own account: %d", code)
	}
	// Had the source's count been cleared, three more guesses would go free.
	if code := post(from, "someone-new", "a guess"); code != 401 {
		t.Errorf("the source's last free guess: %d", code)
	}
	if code := post(from, "someone-new", "a guess"); code != 428 {
		t.Errorf("the source after signing into its own account: %d", code)
	}
}
