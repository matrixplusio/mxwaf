package mgmtapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/jackc/pgx/v5/pgxpool"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// codeAt is an RFC 6238 code of secret (base32) for the step of t.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

// lapseProof ends the re-authentication a sign-in gave session id, as five
// minutes passing would.
func lapseProof(t *testing.T, cfg *pgxpool.Config, id string) {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sum := sha256.Sum256([]byte(id))
	if tag, err := pool.Exec(ctx, "UPDATE mxwaf_ui.sessions SET reauth_until = NULL WHERE id = $1", sum[:]); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("lapse: %v %v", tag, err)
	}
}

func cookieOf(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

func locksCounted(t *testing.T) float64 {
	t.Helper()
	return counterValue(t, "mxwaf_controlplane_account_locks_total")
}

func counterValue(t *testing.T, name string) float64 {
	t.Helper()
	fams, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() == name {
			return f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatalf("no %s", name)
	return 0
}

// Section 6e through the API against a real store.
func TestSelfServiceAgainstPostgres(t *testing.T) {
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
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.api_tokens; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	key, err := accounts.NewTOTPKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pg.UseTOTPKey(key)
	const first, adminPW, bobPW = "the first password, as generated", "the steward's own passphrase", "a quiet harbour at dawn"
	if _, err := pg.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	var audit []string
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Audit: recorder{&audit}, Accounts: pg, Log: logr.Discard()})
	// Each part from its own address: the limits per source are not what
	// is tested here.
	signIn := func(name, password, peer, ua string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"name": name, "password": password})
		w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: string(body), peer: peer, ua: ua})
		if w.Code != 200 {
			t.Fatalf("sign in %s: %d %s", name, w.Code, w.Body)
		}
		return cookieOf(w)
	}
	call := func(method, path, sid, peer, body string) *httptest.ResponseRecorder {
		a := asked{session: sid, csrf: accounts.CSRFToken(sid), peer: peer, body: body}
		if body != "" {
			a.contentType = "application/json"
		}
		return ask(h, method, path, a)
	}
	changePW := func(sid, peer, current, next string) string {
		t.Helper()
		w := call("PUT", passwordPath, sid, peer, `{"current":"`+current+`","new":"`+next+`"}`)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return cookieOf(w)
	}
	const p1, p2, p3, p4, p5 = "192.0.2.61:1", "192.0.2.62:1", "192.0.2.63:1", "192.0.2.64:1", "192.0.2.65:1"
	if w := call("DELETE", sessionPath, changePW(signIn("admin", first, p1, ""), p1, first, adminPW), p1, ""); w.Code != 204 {
		t.Fatalf("sign out: %d", w.Code)
	}
	a := signIn("admin", adminPW, p1, "Mozilla/5.0\x01test")

	// The list: last sign-in, no locks.
	w := call("GET", "/api/v1/accounts", a, p1, "")
	var list struct{ Items []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Items) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	item := list.Items[0]
	if ls, _ := item["lastSignIn"].(map[string]any); ls == nil || ls["source"] != "192.0.2.61" || item["lockedUntil"] != nil ||
		item["secondStepSuspendedUntil"] != nil || fmt.Sprint(item["lockedSources"]) != "0" {
		t.Errorf("item: %v", item)
	}

	// Creating an account asks for a fresh proof. The sign-in was one
	// (walk 2026-12-21): it lets the account in, then lapses.
	const bobBody = `{"name":"bob","role":"admin","allNamespaces":true,"password":"` + bobPW + `"}`
	fresh := signIn("admin", adminPW, "192.0.2.69:1", "")
	if w := call("POST", "/api/v1/accounts", fresh, "192.0.2.69:1", strings.Replace(bobBody, "bob", "dave", 1)); w.Code != 201 {
		t.Fatalf("right after signing in: %d %s", w.Code, w.Body)
	}
	if w := call("DELETE", "/api/v1/accounts/dave", fresh, "192.0.2.69:1", ""); w.Code != 204 {
		t.Fatalf("delete dave: %d %s", w.Code, w.Body)
	}
	if w := call("DELETE", sessionPath, fresh, "192.0.2.69:1", ""); w.Code != 204 {
		t.Fatalf("sign out: %d", w.Code)
	}
	// A wrong one is refused and counted, a right one lets it through.
	lapseProof(t, cfg, a)
	if w := call("POST", "/api/v1/accounts", a, p1, bobBody); w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
		t.Fatalf("before: %d %s", w.Code, w.Body)
	}
	if w := call("POST", reauthPath, a, p1, `{"password":"not the one, at all"}`); w.Code != 403 {
		t.Fatalf("wrong: %d %s", w.Code, w.Body)
	}
	if w := call("POST", reauthPath, a, p1, `{"code":"123456"}`); w.Code != 400 {
		t.Errorf("a code without two-step verification: %d", w.Code)
	}
	if w := call("POST", reauthPath, a, p1, `{"password":"`+adminPW+`"}`); w.Code != 204 {
		t.Fatalf("right: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/api/v1/accounts", a, p1, bobBody); w.Code != 201 {
		t.Fatalf("after: %d %s", w.Code, w.Body)
	}
	// Another session of the same account is not proven by it.
	b := signIn("admin", adminPW, p2, "")
	lapseProof(t, cfg, b)
	if w := call("POST", "/api/v1/accounts", b, p2, strings.Replace(bobBody, "bob", "carol", 1)); w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
		t.Errorf("another session: %d", w.Code)
	}

	// Own sessions.
	w = call("GET", ownSessionsPath, a, p1, "")
	var sessions struct{ Items []accounts.SessionInfo }
	if err := json.Unmarshal(w.Body.Bytes(), &sessions); err != nil || w.Code != 200 || len(sessions.Items) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, s := range sessions.Items {
		switch s.ID {
		case accounts.SessionRef(a):
			if !s.Current || s.UserAgent != "Mozilla/5.0?test" || s.Source != "192.0.2.61" {
				t.Errorf("current: %+v", s)
			}
		case accounts.SessionRef(b):
			if s.Current || s.Source != "192.0.2.62" {
				t.Errorf("other: %+v", s)
			}
		default:
			t.Errorf("unknown: %+v", s)
		}
	}
	if strings.Contains(w.Body.String(), a) {
		t.Error("the cookie is listed")
	}
	bob := changePW(signIn("bob", bobPW, p3, ""), p3, bobPW, bobPW+" changed")
	if w := call("DELETE", ownSessionsPath+"/"+accounts.SessionRef(b), bob, p3, ""); w.Code != 404 {
		t.Errorf("another account's: %d", w.Code)
	}
	if w := call("DELETE", ownSessionsPath+"/ffffffffffffffff", bob, p3, ""); w.Code != 404 {
		t.Errorf("none: %d", w.Code)
	}
	if w := call("GET", "/api/v1/info", b, p2, ""); w.Code != 200 {
		t.Fatalf("ended by another account: %d", w.Code)
	}
	if w := call("POST", endOthersPath, a, p1, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"ended":1`) {
		t.Errorf("end others: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/v1/info", b, p2, ""); w.Code != 401 {
		t.Errorf("not ended: %d", w.Code)
	}
	if w := call("POST", "/api/v1/accounts/admin/sessions/end", a, p1, ""); w.Code != 409 {
		t.Errorf("own: %d", w.Code)
	}
	if w := call("POST", "/api/v1/accounts/bob/sessions/end", a, p1, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"ended":1`) {
		t.Errorf("bob's: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/v1/info", bob, p3, ""); w.Code != 401 {
		t.Errorf("bob not signed out: %d", w.Code)
	}

	// The same password again is refused, saying why.
	if w := call("PUT", passwordPath, a, p1, `{"current":"`+adminPW+`","new":"`+adminPW+`"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "current one") {
		t.Errorf("same: %d %s", w.Code, w.Body)
	}

	// Locks, the counter and the unlock. Three failures lock with these
	// rules, before a challenge is asked.
	lim := accounts.DefaultLimits
	lim.MaxFailures = 3
	pg.UseLimits(accounts.FixedLimits(lim))
	before := locksCounted(t)
	for range 3 {
		body, _ := json.Marshal(map[string]string{"name": "bob", "password": "not bob's password"})
		if w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: string(body), peer: p4}); w.Code != 401 {
			t.Fatalf("wrong: %d", w.Code)
		}
	}
	if got := locksCounted(t) - before; got != 1 {
		t.Errorf("locks counted: %v", got)
	}
	w = call("GET", "/api/v1/accounts", a, p1, "")
	if !strings.Contains(w.Body.String(), `"lockedSources":1,`) {
		t.Errorf("locked source: %s", w.Body)
	}
	if w := call("POST", "/api/v1/accounts/bob/unlock", a, p1, ""); w.Code != 204 {
		t.Errorf("unlock: %d %s", w.Code, w.Body)
	}
	pg.UseLimits(accounts.FixedLimits(accounts.DefaultLimits))
	if w := call("GET", "/api/v1/accounts", a, p1, ""); !strings.Contains(w.Body.String(), `"lockedSources":0,`) || strings.Contains(w.Body.String(), `"lockedSources":1`) {
		t.Errorf("after unlock: %s", w.Body)
	}

	// Two-step verification on, then new recovery codes and a new
	// authenticator, each after a fresh proof.
	w = call("POST", enrollmentPath, a, p5, `{"password":"`+adminPW+`"}`)
	var e accounts.Enrollment
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = call("POST", confirmPath, a, p5, `{"code":"`+codeAt(t, e.Secret, time.Now())+`"}`)
	var confirmed struct{ RecoveryCodes []string }
	if err := json.Unmarshal(w.Body.Bytes(), &confirmed); err != nil || w.Code != 200 || len(confirmed.RecoveryCodes) != 10 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	c := cookieOf(w)
	if w := call("GET", sessionPath, c, p5, ""); !strings.Contains(w.Body.String(), `"recoveryCodesLeft":10`) {
		t.Errorf("left: %s", w.Body)
	}
	// The second factor itself is changed only on a proof with it: the
	// password alone does not do (review H-1).
	factorFirst := func(when string) {
		t.Helper()
		for _, p := range []string{recoveryCodesPath, rebindPath} {
			if w := call("POST", p, c, p5, ""); w.Code != 403 || w.Header().Get(reauthHeader) != "second-factor" {
				t.Errorf("%s %s: %d %s", p, when, w.Code, w.Body)
			}
		}
	}
	factorFirst("before")
	if w := call("POST", reauthPath, c, p5, `{"password":"`+adminPW+`"}`); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	factorFirst("after the password")
	// Other operations still take the password.
	if w := call("POST", "/api/v1/accounts/bob/unlock", c, p5, ""); w.Code != 204 {
		t.Errorf("unlock after the password: %d %s", w.Code, w.Body)
	}
	if w := call("POST", reauthPath, c, p5, `{"recoveryCode":"`+confirmed.RecoveryCodes[1]+`"}`); w.Code != 204 {
		t.Fatalf("a recovery code: %d %s", w.Code, w.Body)
	}
	if w := call("GET", sessionPath, c, p5, ""); !strings.Contains(w.Body.String(), `"recoveryCodesLeft":9`) {
		t.Errorf("not used up: %s", w.Body)
	}
	if w := call("POST", reauthPath, c, p5, `{"password":"`+adminPW+`","recoveryCode":"`+confirmed.RecoveryCodes[2]+`"}`); w.Code != 400 {
		t.Errorf("two at once: %d", w.Code)
	}
	changes := accounts.RecoveryProofChangesTotal()
	w = call("POST", recoveryCodesPath, c, p5, "")
	var renewed struct{ RecoveryCodes []string }
	if err := json.Unmarshal(w.Body.Bytes(), &renewed); err != nil || w.Code != 200 || len(renewed.RecoveryCodes) != 10 || renewed.RecoveryCodes[0] == confirmed.RecoveryCodes[0] {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = call("POST", rebindPath, c, p5, "")
	var ne accounts.Enrollment
	if err := json.Unmarshal(w.Body.Bytes(), &ne); err != nil || w.Code != 200 || ne.Secret == e.Secret {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	wrong := "000000"
	if codeAt(t, ne.Secret, time.Now()) == wrong {
		wrong = "000001"
	}
	if w := call("POST", rebindConfirmPath, c, p5, `{"code":"`+wrong+`"}`); w.Code != 400 {
		t.Errorf("wrong: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/v1/info", c, p5, ""); w.Code != 200 {
		t.Fatalf("a wrong code changed the session: %d", w.Code)
	}
	w = call("POST", rebindConfirmPath, c, p5, `{"code":"`+codeAt(t, ne.Secret, time.Now())+`"}`)
	d := cookieOf(w)
	if w.Code != 200 || d == "" || d == c {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/v1/info", c, p5, ""); w.Code != 401 {
		t.Errorf("the session before: %d", w.Code)
	}
	if w := call("GET", sessionPath, d, p5, ""); !strings.Contains(w.Body.String(), `"recoveryCodesLeft":10`) {
		t.Errorf("recovery codes after: %s", w.Body)
	}
	// Both were let in on a recovery code: counted for the alert, and the
	// records say so (review 2 M-A).
	if n := accounts.RecoveryProofChangesTotal() - changes; n != 2 {
		t.Errorf("recovery proof changes counted: %d", n)
	}
	if v := counterValue(t, "mxwaf_controlplane_recovery_proof_changes_total"); v < 2 {
		t.Errorf("metric: %v", v)
	}
	if w := call("DELETE", ownSessionsPath+"/"+accounts.SessionRef(d), d, p5, ""); w.Code != 204 || !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("own: %d %v", w.Code, w.Header())
	}
	if w := call("GET", "/api/v1/info", d, p5, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("after: %d", w.Code)
	}

	// The records name what was done, never a password, code, secret or
	// session id, and lose no field to the scrubber.
	all := strings.Join(audit, "\n")
	for _, event := range []string{`"event":"re-authentication"`, `"event":"re-authentication required"`, `"event":"session end"`, `"event":"sessions end others"`, `"event":"account sessions end"`,
		`"event":"account unlock"`, `"event":"recovery codes renewed"`, `"event":"two-step rebind"`} {
		if !strings.Contains(all, event) {
			t.Errorf("no %s", event)
		}
	}
	for _, secret := range []string{adminPW, bobPW, "not the one, at all", e.Secret, ne.Secret, a, b, c, d, renewed.RecoveryCodes[0], confirmed.RecoveryCodes[0], confirmed.RecoveryCodes[1]} {
		if strings.Contains(all, secret) {
			t.Errorf("a secret recorded: %q", secret)
		}
	}
	for _, l := range audit {
		if strings.Contains(l, "fieldsRemoved") {
			t.Errorf("scrubbed: %s", l)
		}
		if (strings.Contains(l, `"recovery codes renewed"`) || strings.Contains(l, `"two-step rebind"`)) && !strings.Contains(l, `"outcome":"refused"`) &&
			!strings.Contains(l, `"factor":"recovery"`) {
			t.Errorf("the factor not recorded: %s", l)
		}
		if strings.Contains(l, `"account unlock"`) && !strings.Contains(l, `"relaxes":true`) {
			t.Errorf("unlock not marked relaxing: %s", l)
		}
		if strings.Contains(l, `"re-authentication"`) && !strings.Contains(l, `"outcome":"passed"`) && !strings.Contains(l, `"outcome":"refused"`) {
			t.Errorf("re-authentication: %s", l)
		}
		if strings.Contains(l, `"re-authentication required"`) && (!strings.Contains(l, `"outcome":"required"`) || !strings.Contains(l, `"operation":"POST /api/v1/`) ||
			!strings.Contains(l, `"needs":"`)) {
			t.Errorf("re-authentication required: %s", l)
		}
	}
}

// Wrong re-authentications count with sign-in's: after three failures from
// a source the next one, the right password too, waits for a challenge.
func TestReauthChallengedAgainstPostgres(t *testing.T) {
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
	_, err = scratch.Exec(ctx, "DROP TABLE IF EXISTS mxwaf_ui.login_salt; DROP TABLE IF EXISTS mxwaf_ui.login_names; DROP TABLE IF EXISTS mxwaf_ui.login_sources; DROP TABLE IF EXISTS mxwaf_ui.login_challenges_used; DROP TABLE IF EXISTS mxwaf_ui.login_keys; DROP TABLE IF EXISTS mxwaf_ui.login_failures; DROP TABLE IF EXISTS mxwaf_ui.sessions; DROP TABLE IF EXISTS mxwaf_ui.totp_recovery; DROP TABLE IF EXISTS mxwaf_ui.login_second_steps; DROP TABLE IF EXISTS mxwaf_ui.api_tokens; DROP TABLE IF EXISTS mxwaf_ui.accounts")
	scratch.Close()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	const first, pw = "the first password, as generated", "the steward's own passphrase"
	if _, err := pg.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	h := mustHandler(t, Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Audit: recorder{&[]string{}}, Accounts: pg, Log: logr.Discard()})
	body, _ := json.Marshal(map[string]string{"name": "admin", "password": first})
	w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: string(body)})
	sid := cookieOf(w)
	w = ask(h, "PUT", passwordPath, asked{session: sid, csrf: accounts.CSRFToken(sid), contentType: "application/json",
		body: `{"current":"` + first + `","new":"` + pw + `"}`})
	sid = cookieOf(w)
	reauth := func(password string, extra map[string]string) (int, map[string]any) {
		m := map[string]string{"password": password}
		for k, v := range extra {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		w := ask(h, "POST", reauthPath, asked{session: sid, csrf: accounts.CSRFToken(sid), contentType: "application/json", body: string(b)})
		var v map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v
	}
	for i := range challengeAfter {
		if code, _ := reauth("not it at all", nil); code != 403 {
			t.Fatalf("failure %d: %d", i, code)
		}
	}
	code, v := reauth(pw, nil)
	if code != 428 {
		t.Fatalf("%d %v", code, v)
	}
	// Solved, the right password goes through.
	ch := v["challenge"].(string)
	nonce := solve(t, ch, int(v["difficulty"].(float64)))
	if code, v := reauth(pw, map[string]string{"challenge": ch, "nonce": nonce}); code != 204 {
		t.Fatalf("solved: %d %v", code, v)
	}
}
