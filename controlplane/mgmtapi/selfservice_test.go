package mgmtapi

import (
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// gatedOps are the operations section 6e asks a fresh proof for, apart from
// the session's own recovery codes and authenticator (tested against the
// database) and API tokens (TestReauthGateTokens).
var gatedOps = []struct{ method, path, body string }{
	{"POST", "/api/v1/accounts", `{"name":"made","role":"viewer","allNamespaces":true,"password":"a long enough passphrase"}`},
	{"PUT", "/api/v1/accounts/viewer", `{"disabled":true}`},
	{"DELETE", "/api/v1/accounts/viewer", ""},
	{"PUT", "/api/v1/accounts/viewer/password", `{"password":"a long enough passphrase"}`},
	{"DELETE", "/api/v1/accounts/viewer/totp", ""},
	{"POST", "/api/v1/accounts/viewer/unlock", ""},
	{"PUT", "/api/v1/settings/login-security", `{"settings":{}}`},
	{"POST", "/api/v1/settings/login-security/restore", `{"index":0}`},
}

// A session not proven again gets 403 with the header, and nothing is done
// or recorded as done; proven, it goes ahead. Bearer callers are not asked.
func TestReauthGate(t *testing.T) {
	var audit []string
	h, store := sessionServer(t, nil, &audit)
	store.stale = map[string]bool{testSession: true}
	csrf := accounts.CSRFToken(testSession)
	for _, op := range gatedOps {
		w := ask(h, op.method, op.path, asked{session: testSession, csrf: csrf, contentType: "application/json", body: op.body})
		if w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
			t.Errorf("%s %s: %d %q %s", op.method, op.path, w.Code, w.Header().Get(reauthHeader), w.Body)
		}
	}
	if len(store.created) != 0 {
		t.Errorf("created: %v", store.created)
	}
	// Each refusal is recorded, naming the operation (review L-4), and none
	// as done.
	required := 0
	for _, l := range audit {
		if strings.Contains(l, `"outcome":"done"`) {
			t.Errorf("recorded as done: %s", l)
		}
		if strings.Contains(l, `"event":"re-authentication required"`) {
			required++
			if !strings.Contains(l, `"outcome":"required"`) || !strings.Contains(l, `"needs":"required"`) || !strings.Contains(l, `"operation":"`) {
				t.Errorf("refusal record: %s", l)
			}
		}
	}
	if required != len(gatedOps) {
		t.Errorf("refusals recorded: %d of %d", required, len(gatedOps))
	}
	// Ending sessions only tightens: not asked.
	if w := ask(h, "POST", "/api/v1/accounts/viewer/sessions/end", asked{session: testSession, csrf: csrf}); w.Header().Get(reauthHeader) != "" {
		t.Errorf("ending sessions asks: %d", w.Code)
	}
	// Another account's proof is not this one's; nor is a viewer asked
	// before it is refused.
	if w := ask(h, "POST", "/api/v1/accounts", asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession), contentType: "application/json",
		body: gatedOps[0].body}); w.Code != 403 || w.Header().Get(reauthHeader) != "" {
		t.Errorf("viewer: %d %q", w.Code, w.Header().Get(reauthHeader))
	}
	if w := ask(h, "POST", "/api/v1/accounts", asked{token: "alice-token", contentType: "application/json", body: gatedOps[0].body}); w.Header().Get(reauthHeader) != "" {
		t.Errorf("bearer asked: %d", w.Code)
	}
	store.stale = nil
	if w := ask(h, "POST", "/api/v1/accounts", asked{session: testSession, csrf: csrf, contentType: "application/json", body: gatedOps[0].body}); w.Code != 201 {
		t.Errorf("proven: %d %s", w.Code, w.Body)
	}
}

// The refusal names the route, not the path sent; a name that can be no
// account is answered before the proof is asked for, so that a huge path
// makes no record at all (review 2 N-3).
func TestReauthRequiredRecordsRoute(t *testing.T) {
	var audit []string
	h, store := sessionServer(t, nil, &audit)
	store.stale = map[string]bool{testSession: true}
	csrf := accounts.CSRFToken(testSession)
	w := ask(h, "PUT", "/api/v1/accounts/viewer/password", asked{session: testSession, csrf: csrf, contentType: "application/json",
		body: `{"password":"a long enough passphrase"}`})
	if w.Code != 403 || len(audit) != 1 || !strings.Contains(audit[0], `"operation":"PUT /api/v1/accounts/{name}/password"`) {
		t.Fatalf("%d %v", w.Code, audit)
	}
	huge := strings.Repeat("a", 64<<10)
	for _, op := range gatedOps {
		if !strings.HasPrefix(op.path, "/api/v1/accounts/viewer") {
			continue
		}
		audit = audit[:0]
		path := strings.Replace(op.path, "viewer", huge, 1)
		w := ask(h, op.method, path, asked{session: testSession, csrf: csrf, contentType: "application/json", body: op.body})
		if w.Code != 404 || w.Header().Get(reauthHeader) != "" {
			t.Errorf("%s %s...: %d %q", op.method, op.path, w.Code, w.Header().Get(reauthHeader))
		}
		for _, l := range audit {
			if len(l) > 2<<10 {
				t.Errorf("%s %s...: a record of %d bytes", op.method, op.path, len(l))
			}
		}
	}
}

func TestReauthGateTokens(t *testing.T) {
	h, store, _ := tokenServer(t)
	store.stale = map[string]bool{testSession: true}
	w := hostAsk(h, "POST", "/api/v1/settings/api-tokens", testSession, `{"name":"ci","access":"read","expiresHours":24}`)
	if w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(store.tokens) != 0 {
		t.Errorf("made: %v", store.tokens)
	}
	// Revoking only tightens: not asked.
	if w := hostAsk(h, "DELETE", "/api/v1/settings/api-tokens/0000000000000001", testSession, ""); w.Header().Get(reauthHeader) != "" {
		t.Errorf("revoking asks: %d", w.Code)
	}
	// Signing in is a proof for most, not for a lasting credential (review
	// M-1): a new token asks for the password again.
	store.stale, store.signedIn = nil, map[string]bool{testSession: true}
	if w := hostAsk(h, "POST", "/api/v1/settings/api-tokens", testSession, `{"name":"ci","access":"read","expiresHours":24}`); w.Code != 403 || w.Header().Get(reauthHeader) != "required" {
		t.Fatalf("on the sign-in alone: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "POST", "/api/v1/accounts", testSession, `{"name":"bob","role":"viewer","allNamespaces":true,"password":"a quiet harbour at dawn"}`); w.Header().Get(reauthHeader) != "" {
		t.Errorf("an account on the sign-in: %d %s", w.Code, w.Body)
	}
	store.signedIn = nil
	makeToken(t, h, accounts.TokenRead)
}

// The 6e paths answer only a session, never a bearer caller, and an
// account that must first change its password or set up two-step
// verification reaches none of them.
func TestOwnSessionPathsNeedAFreeSession(t *testing.T) {
	h, _ := sessionServer(t, nil, &[]string{})
	for _, p := range []string{reauthPath, ownSessionsPath, endOthersPath, ownSessionsPath + "/0123456789abcdef", recoveryCodesPath, rebindPath, rebindConfirmPath} {
		if w := ask(h, "POST", p, asked{token: "alice-token", contentType: "application/json", body: `{}`}); w.Code != 404 && w.Code != 405 {
			t.Errorf("bearer %s: %d", p, w.Code)
		}
		if w := ask(h, "POST", p, asked{session: mustChangeSession, csrf: accounts.CSRFToken(mustChangeSession), contentType: "application/json", body: `{}`}); w.Code != 403 {
			t.Errorf("must change %s: %d", p, w.Code)
		}
		if w := ask(h, "POST", p, asked{session: testSession, contentType: "application/json", body: `{}`}); w.Code != 403 {
			t.Errorf("without CSRF %s: %d", p, w.Code)
		}
	}
}
