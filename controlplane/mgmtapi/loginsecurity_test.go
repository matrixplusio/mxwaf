package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
)

const enrolSession = "sessionsessionsessionsessionsessionsession7"

// twoStepStore adds two-step verification to testStore: the account
// "totp" has it on, "enrol" must set it up.
type twoStepStore struct {
	*testStore
	available bool
	confirmed bool
}

func (s *twoStepStore) Login(ctx context.Context, name, password, source string) (accounts.Account, string, error) {
	switch {
	case name == "totp" && password == testPassword:
		return accounts.Account{}, "", &accounts.SecondStepRequired{Token: strings.Repeat("t", 43), Expires: time.Now().Add(5 * time.Minute)}
	case name == "held" && password == testPassword:
		return accounts.Account{}, "", &accounts.SecondStepSuspended{Until: time.Now().Add(90 * time.Second)}
	case name == "nokey" && password == testPassword:
		return accounts.Account{}, "", accounts.ErrTOTPUnavailable
	case name == "required" && password == testPassword:
		return accounts.Account{}, "", accounts.ErrTOTPRequiredUnavailable
	}
	return s.testStore.Login(ctx, name, password, source)
}

func (s *twoStepStore) Session(ctx context.Context, id string) (accounts.Account, error) {
	if id == enrolSession && !s.confirmed {
		return accounts.Account{Name: "enrol", Role: accounts.Admin, AllNamespaces: true, MustEnrollTOTP: true}, nil
	}
	return s.testStore.Session(ctx, id)
}

func (s *twoStepStore) TOTPAvailable() bool { return s.available }

func (s *twoStepStore) SecondStep(_ context.Context, token, code, recovery, _ string) (accounts.Account, string, string, error) {
	switch {
	case token != strings.Repeat("t", 43):
		return accounts.Account{}, "", "", &accounts.Refused{Reason: "second-step-token"}
	case code == "123456":
		return accounts.Account{Name: "totp", Role: accounts.Viewer, AllNamespaces: true, TOTPEnabled: true}, strings.Repeat("s", 43), "totp", nil
	case recovery == "aaaa-bbbb-cccc-dddd":
		return accounts.Account{Name: "totp", Role: accounts.Viewer, AllNamespaces: true, TOTPEnabled: true}, strings.Repeat("s", 43), "recovery", nil
	case code == "100000":
		return accounts.Account{}, "", "", &accounts.Refused{Reason: "second-step", Suspended: true, Name: "totp"}
	case code == "200000":
		return accounts.Account{}, "", "", &accounts.SecondStepSuspended{Until: time.Now().Add(10 * time.Minute)}
	}
	return accounts.Account{}, "", "", &accounts.Refused{Reason: "second-step", Locked: true}
}

func (s *twoStepStore) BeginTOTP(_ context.Context, _, password, _ string) (accounts.Enrollment, error) {
	if password != "the password" {
		return accounts.Enrollment{}, &accounts.Refused{Reason: "password"}
	}
	return accounts.Enrollment{Secret: "SECRETSECRET", URI: "otpauth://totp/x", Expires: time.Now().Add(10 * time.Minute)}, nil
}

func (s *twoStepStore) ConfirmTOTP(_ context.Context, _ string, code string) ([]string, string, error) {
	if code != "654321" {
		return nil, "", accounts.ErrWrongCode
	}
	s.confirmed = true
	return []string{"aaaa-bbbb-cccc-dddd"}, strings.Repeat("e", 43), nil
}

func (s *twoStepStore) DisableTOTP(context.Context, string, string, string, string) error {
	return &accounts.Refused{Reason: "second-step"}
}

func (s *twoStepStore) ResetTOTP(context.Context, string) error { return nil }

func loginSecurityServer(t *testing.T, audit *[]string, stored string, available bool) (http.Handler, *loginsec.Holder, client.Client) {
	t.Helper()
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "mxwaf-login-security"}}
	if stored != "" {
		cm.Data = map[string]string{loginsec.Key: stored}
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(cm).Build()
	holder := &loginsec.Holder{Store: &loginsec.Store{Reader: c, Writer: c, Namespace: "mxwaf-system", Name: "mxwaf-login-security"}, Log: logr.Discard()}
	holder.Refresh(context.Background())
	store := &twoStepStore{testStore: testAccounts(), available: available}
	h := mustHandler(t, Config{
		Authn:         fakeAuthn{"alice-token": alice},
		Authz:         fakeAuthz{},
		Reader:        c,
		Audit:         recorder{audit},
		Accounts:      store,
		LoginSecurity: holder,
		TOTPProblem:   "no key in this test",
		Log:           logr.Discard(),
	})
	return h, holder, c
}

func asAdmin(body string) asked {
	return asked{session: testSession, csrf: accounts.CSRFToken(testSession), contentType: "application/json", body: body}
}

func readView(t *testing.T, w *httptest.ResponseRecorder) loginSecurityView {
	t.Helper()
	var v loginSecurityView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return v
}

func TestLoginSecuritySettings(t *testing.T) {
	var audit []string
	h, holder, _ := loginSecurityServer(t, &audit, "", false)
	const path = "/api/v1/settings/login-security"

	// Every account reads; a viewer does not write, nor does a token.
	if w := ask(h, "GET", path, asked{session: viewerSession}); w.Code != 200 {
		t.Fatalf("viewer: %d %s", w.Code, w.Body)
	}
	w := ask(h, "GET", path, asked{session: testSession})
	v := readView(t, w)
	if v.ResourceVersion == "" || v.Effective != loginsec.BuiltIn() || v.TwoStep.Available || v.TwoStep.Reason != "no key in this test" || v.Ranges["maxSessions"].Max != 50 {
		t.Fatalf("%+v", v)
	}
	rv := v.ResourceVersion
	put := func(as asked) *httptest.ResponseRecorder { return ask(h, "PUT", path, as) }
	viewer := asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession), contentType: "application/json",
		body: `{"settings":{"maxSessions":5},"resourceVersion":"` + rv + `"}`}
	if w := put(viewer); w.Code != 403 {
		t.Errorf("viewer PUT: %d", w.Code)
	}
	if w := put(asked{token: "alice-token", contentType: "application/json", body: viewer.body}); w.Code != 403 {
		t.Errorf("token PUT: %d", w.Code)
	}

	// Out of bounds: 400, saying which and what it may be.
	w = put(asAdmin(`{"settings":{"maxSessions":51,"lockSeconds":10},"resourceVersion":"` + rv + `"}`))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "maxSessions must be from 1 to 50") || !strings.Contains(w.Body.String(), "lockSeconds must be from 60 to 86400") {
		t.Errorf("out of bounds: %d %s", w.Code, w.Body)
	}
	if w := put(asAdmin(`{"settings":{"minPasswordLength":8},"resourceVersion":"` + rv + `"}`)); w.Code != 400 {
		t.Errorf("below the floor: %d", w.Code)
	}
	if w := put(asAdmin(`{"settings":{"requireTOTP":true},"resourceVersion":"` + rv + `"}`)); w.Code != 409 || !strings.Contains(w.Body.String(), "cannot be required") {
		t.Errorf("required without a key: %d %s", w.Code, w.Body)
	}

	// Stricter: no reason needed, in effect at once.
	w = put(asAdmin(`{"settings":{"maxSessions":5,"lockSeconds":3600,"absoluteTimeoutSeconds":3600,"sourceSignInsPerMinute":3},"resourceVersion":"` + rv + `"}`))
	if w.Code != 200 {
		t.Fatalf("stricter: %d %s", w.Code, w.Body)
	}
	v = readView(t, w)
	if holder.Limits().MaxSessions != 5 || v.Effective.MaxSessions != 5 || len(v.History) != 1 || v.History[0].By != accountPrefix+"admin" {
		t.Fatalf("%+v %+v", holder.Limits(), v)
	}
	rv = v.ResourceVersion
	if last := audit[len(audit)-1]; !strings.Contains(last, `"resource":"settings/login-security"`) || !strings.Contains(last, `"relaxes":false`) {
		t.Errorf("record: %s", last)
	}

	// Looser: refused without a reason, listing what it loosens.
	loose := `{"settings":{"maxSessions":30,"lockSeconds":3600,"absoluteTimeoutSeconds":3600,"sourceSignInsPerMinute":3},"resourceVersion":"` + rv + `"`
	w = put(asAdmin(loose + `}`))
	var refused struct {
		Relaxations []loginsec.Relaxation `json:"relaxations"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &refused)
	if w.Code != 409 || len(refused.Relaxations) != 1 || refused.Relaxations[0] != (loginsec.Relaxation{Field: "maxSessions", From: "5", To: "30"}) {
		t.Fatalf("looser: %d %s", w.Code, w.Body)
	}
	if w := put(asAdmin(loose + `,"reason":"more browsers per person"}`)); w.Code != 200 {
		t.Fatalf("looser with a reason: %d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) || !strings.Contains(last, "more browsers per person") {
		t.Errorf("record: %s", last)
	}

	// The same version twice: the second is a conflict.
	if w := put(asAdmin(loose + `,"reason":"again"}`)); w.Code != 409 || !strings.Contains(w.Body.String(), "changed since") {
		t.Errorf("stale: %d %s", w.Code, w.Body)
	}

	// Restoring the newest change's before (5 sessions): stricter, no
	// reason; restoring the first one's before (unset) loosens.
	v = readView(t, ask(h, "GET", path, asked{session: testSession}))
	if len(v.History) != 2 {
		t.Fatalf("history %+v", v.History)
	}
	w = ask(h, "POST", path+"/restore", asAdmin(`{"index":0,"resourceVersion":"`+v.ResourceVersion+`"}`))
	if w.Code != 200 || holder.Limits().MaxSessions != 5 {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	v = readView(t, w)
	if v.History[0].Restored == nil {
		t.Error("not marked restored")
	}
	if w := ask(h, "POST", path+"/restore", asAdmin(`{"index":2,"resourceVersion":"`+v.ResourceVersion+`"}`)); w.Code != 409 || !strings.Contains(w.Body.String(), "relaxations") {
		t.Errorf("restore looser: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "POST", path+"/restore", asAdmin(`{"index":9,"resourceVersion":"`+v.ResourceVersion+`"}`)); w.Code != 404 {
		t.Errorf("no such change: %d", w.Code)
	}
	// A viewer sees no history.
	if v := readView(t, ask(h, "GET", path, asked{session: viewerSession})); len(v.History) != 0 {
		t.Error("history for a viewer")
	}
}

// What the settings say holds at the next request: the cookie's lifetime
// and the limit per source.
func TestLoginSecurityInEffect(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, `{"absoluteTimeoutSeconds":3600,"sourceSignInsPerMinute":3}`, false)
	good := asked{contentType: "application/json", body: `{"name":"admin","password":"` + testPassword + `"}`}
	w := ask(h, "POST", sessionPath, good)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge != 3600 {
		t.Errorf("cookie %+v", c)
	}
	var view sessionView
	_ = json.Unmarshal(w.Body.Bytes(), &view)
	if view.MinPasswordLength != 12 || view.TwoStep.Available {
		t.Errorf("%s", w.Body)
	}
	ask(h, "POST", sessionPath, good)
	ask(h, "POST", sessionPath, good)
	w = ask(h, "POST", sessionPath, good)
	if w.Code != 429 || w.Header().Get("Retry-After") != "20" {
		t.Errorf("fourth in a minute: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}

// Unreadable stored settings: shown with the problem, the built-in rules
// in effect, and any write needs a reason.
func TestLoginSecurityUnreadable(t *testing.T) {
	var audit []string
	h, holder, _ := loginSecurityServer(t, &audit, `{"maxSessions":500}`, false)
	if holder.Limits() != accounts.DefaultLimits {
		t.Errorf("%+v", holder.Limits())
	}
	v := readView(t, ask(h, "GET", "/api/v1/settings/login-security", asked{session: testSession}))
	if v.Problem != "unreadable" || v.ProblemDetail == "" {
		t.Errorf("%+v", v)
	}
	w := ask(h, "PUT", "/api/v1/settings/login-security", asAdmin(`{"settings":{"maxSessions":3},"resourceVersion":"`+v.ResourceVersion+`"}`))
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"beforeUnknown":true`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestSecondStepThroughTheAPI(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, "", true)
	w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: `{"name":"totp","password":"` + testPassword + `"}`})
	var second secondStepView
	_ = json.Unmarshal(w.Body.Bytes(), &second)
	if w.Code != 202 || len(w.Result().Cookies()) != 0 || second.SecondStep.Token == "" || len(second.SecondStep.Methods) != 2 {
		t.Fatalf("password: %d %s", w.Code, w.Body)
	}
	step := func(body string) *httptest.ResponseRecorder {
		return ask(h, "POST", secondStepPath, asked{contentType: "application/json", body: body})
	}
	if w := step(`{"token":"` + second.SecondStep.Token + `","code":"123456","recoveryCode":"x"}`); w.Code != 400 {
		t.Errorf("both: %d", w.Code)
	}
	if w := step(`{"token":"` + second.SecondStep.Token + `","code":"000000"}`); w.Code != 401 {
		t.Errorf("wrong code: %d", w.Code)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"reason":"second-step"`) || !strings.Contains(last, `"locked":true`) || strings.Contains(last, "000000") {
		t.Errorf("record: %s", last)
	}
	w = step(`{"token":"` + second.SecondStep.Token + `","recoveryCode":"aaaa-bbbb-cccc-dddd"}`)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("recovery: %d %s", w.Code, w.Body)
	}
	joined := strings.Join(audit, "\n")
	if !strings.Contains(joined, `"event":"recovery code used"`) || strings.Contains(joined, "aaaa-bbbb") || strings.Contains(joined, second.SecondStep.Token) {
		t.Errorf("records: %s", joined)
	}
	if w := ask(h, "POST", secondStepPath, asked{contentType: "application/json", origin: "https://evil.test", body: `{"token":"x","code":"123456"}`}); w.Code != 403 {
		t.Errorf("another site: %d", w.Code)
	}
}

func TestRestrictedSessionOnlyEnrols(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, "", true)
	s := asked{session: enrolSession, csrf: accounts.CSRFToken(enrolSession), contentType: "application/json"}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/info"}, {"GET", "/api/v1/settings/login-security"}, {"GET", "/api/v1/accounts"}, {"PUT", passwordPath}, {"POST", disableTOTPPath},
	} {
		if w := ask(h, c.method, c.path, s); w.Code != 403 || !strings.Contains(w.Body.String(), "set up first") {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	if w := ask(h, "GET", sessionPath, s); w.Code != 200 || !strings.Contains(w.Body.String(), `"mustEnrollTOTP":true`) {
		t.Errorf("session: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "POST", enrollmentPath, asked{session: enrolSession, contentType: "application/json"}); w.Code != 403 {
		t.Errorf("no CSRF token: %d", w.Code)
	}
	if w := ask(h, "POST", enrollmentPath, s); w.Code != 400 {
		t.Errorf("begin without the password: %d %s", w.Code, w.Body)
	}
	begin := func(body string) *httptest.ResponseRecorder {
		return ask(h, "POST", enrollmentPath, asked{session: s.session, csrf: s.csrf, contentType: s.contentType, body: body})
	}
	if w := begin(`{"password":"stolen cookie, no password"}`); w.Code != 403 {
		t.Errorf("begin, wrong password: %d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"event":"two-step enrolment"`) || !strings.Contains(last, `"reason":"password"`) ||
		strings.Contains(last, "stolen cookie") {
		t.Errorf("record: %s", last)
	}
	if w := begin(`{"password":"the password"}`); w.Code != 200 || !strings.Contains(w.Body.String(), "otpauth://") {
		t.Errorf("begin: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "POST", confirmPath, asked{session: s.session, csrf: s.csrf, contentType: s.contentType, body: `{"code":"111111"}`}); w.Code != 400 {
		t.Errorf("wrong code: %d %s", w.Code, w.Body)
	}
	w := ask(h, "POST", confirmPath, asked{session: s.session, csrf: s.csrf, contentType: s.contentType, body: `{"code":"654321"}`})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"recoveryCodes":["aaaa-bbbb-cccc-dddd"]`) || len(w.Result().Cookies()) != 1 {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	for _, line := range audit {
		if strings.Contains(line, "aaaa-bbbb") || strings.Contains(line, "654321") || strings.Contains(line, "SECRETSECRET") {
			t.Errorf("a secret in the record: %s", line)
		}
	}
}

func TestFileModeLetsTheSettingsBeWritten(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := fileReadOnly(inner, true)
	for _, p := range []string{"/api/v1/settings/login-security", "/api/v1/settings/login-security/restore", "/api/v1/accounts/x/totp"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("PUT", p, nil))
		if w.Code != 204 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	fileReadOnly(inner, false).ServeHTTP(w, httptest.NewRequest("PUT", "/api/v1/settings/login-security", nil))
	if w.Code != 405 {
		t.Errorf("not a host: %d", w.Code)
	}
}

// Suspension (review H-1): 429 with Retry-After where the account's second
// step is suspended, and a record and a count when a wrong code suspends it.
func TestSecondStepSuspendedThroughTheAPI(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, "", true)
	w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: `{"name":"held","password":"` + testPassword + `"}`})
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 {
		t.Errorf("password, suspended: %d %v %s", w.Code, w.Header(), w.Body)
	}
	before := testutil.ToFloat64(secondStepSuspensions)
	step := func(code string) *httptest.ResponseRecorder {
		return ask(h, "POST", secondStepPath, asked{contentType: "application/json", body: `{"token":"` + strings.Repeat("t", 43) + `","code":"` + code + `"}`})
	}
	if w := step("100000"); w.Code != 401 {
		t.Errorf("the wrong code that suspends: %d", w.Code)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"event":"two-step sign-in suspended"`) || !strings.Contains(last, `"account":"totp"`) {
		t.Errorf("record: %s", last)
	}
	if got := testutil.ToFloat64(secondStepSuspensions) - before; got != 1 {
		t.Errorf("counted %v", got)
	}
	w = step("200000")
	if ra, _ := strconv.Atoi(w.Header().Get("Retry-After")); w.Code != 429 || ra < 590 || ra > 600 {
		t.Errorf("while suspended: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}

// Unavailable codes (review L-2): who is not signed in learns that an
// administrator is needed, not where the key is or what to run.
func TestTwoStepUnavailableSaysLittle(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, "", false)
	for _, name := range []string{"nokey", "required"} {
		w := ask(h, "POST", sessionPath, asked{contentType: "application/json", body: `{"name":"` + name + `","password":"` + testPassword + `"}`})
		body := w.Body.String()
		if w.Code != 503 || !strings.Contains(body, "ask an administrator") {
			t.Errorf("%s: %d %s", name, w.Code, body)
		}
		for _, leak := range []string{"/etc/mxwaf", "mxwaf-system", "kubectl", "reset-totp", "require-totp-off", "ConfigMap", "sudo"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: %q in %s", name, leak, body)
			}
		}
	}
}

// An administrator's own two-step verification is not reset here (review
// L-1): that takes a code or the password.
func TestResetOwnTwoStepRefused(t *testing.T) {
	var audit []string
	h, _, _ := loginSecurityServer(t, &audit, "", true)
	if w := ask(h, "DELETE", "/api/v1/accounts/admin/totp", asAdmin("")); w.Code != 409 || !strings.Contains(w.Body.String(), "/session/totp/disable") {
		t.Errorf("own: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "DELETE", "/api/v1/accounts/viewer/totp", asAdmin("")); w.Code != 204 {
		t.Errorf("another's: %d %s", w.Code, w.Body)
	}
}

type flakyReader struct {
	client.Reader
	down bool
}

func (f *flakyReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if f.down {
		return errors.New("connection refused")
	}
	return f.Reader.Get(ctx, key, obj, opts...)
}

// Before the sign-in rules were ever read (review H-A), signing in, the
// second step and turning two-step verification on answer 503 with no
// more than "try again"; the rest is served. A reading puts it right.
func TestSignInWaitsForTheRulesOnly(t *testing.T) {
	var audit []string
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "mxwaf-login-security"}}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(cm).Build()
	r := &flakyReader{Reader: c, down: true}
	holder := &loginsec.Holder{Store: &loginsec.Store{Reader: r, Writer: c, Namespace: "mxwaf-system", Name: "mxwaf-login-security"}, Log: logr.Discard()}
	if holder.Refresh(context.Background()) || holder.Ready() {
		t.Fatal("known while unreadable")
	}
	h := mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice}, Authz: fakeAuthz{}, Reader: c, Audit: recorder{&audit},
		Accounts: &twoStepStore{testStore: testAccounts(), available: true}, LoginSecurity: holder, Log: logr.Discard()})
	enrol := asked{session: enrolSession, csrf: accounts.CSRFToken(enrolSession), contentType: "application/json", body: `{"password":"the password"}`}
	refused := []struct {
		path string
		a    asked
	}{
		{sessionPath, asked{contentType: "application/json", body: `{"name":"held","password":"` + testPassword + `"}`}},
		{secondStepPath, asked{contentType: "application/json", body: `{"token":"` + strings.Repeat("t", 43) + `","code":"200000"}`}},
		{enrollmentPath, enrol},
		{confirmPath, asked{session: enrolSession, csrf: accounts.CSRFToken(enrolSession), contentType: "application/json", body: `{"code":"654321"}`}},
	}
	for _, c := range refused {
		w := ask(h, "POST", c.path, c.a)
		if body := w.Body.String(); w.Code != 503 || w.Header().Get("Retry-After") == "" || !strings.Contains(body, "not available yet") ||
			strings.Contains(body, "ConfigMap") || strings.Contains(body, "mxwaf-system") {
			t.Errorf("%s: %d %s", c.path, w.Code, body)
		}
	}
	// Setting a password waits too (review H-1): the shortest stored may
	// be longer than the built-in one.
	admin := func(body string) asked {
		return asked{session: testSession, csrf: accounts.CSRFToken(testSession), contentType: "application/json", body: body}
	}
	passwords := []struct {
		method, path string
		a            asked
	}{
		{"PUT", passwordPath, admin(`{"current":"` + testPassword + `","new":"a much longer one"}`)},
		{"POST", "/api/v1/accounts", admin(`{"name":"newcomer","role":"viewer","allNamespaces":true,"password":"a much longer one"}`)},
		{"PUT", "/api/v1/accounts/viewer/password", admin(`{"password":"a much longer one"}`)},
	}
	for _, c := range passwords {
		w := ask(h, c.method, c.path, c.a)
		if body := w.Body.String(); w.Code != 503 || w.Header().Get("Retry-After") != "10" || !strings.Contains(body, "setting a password is not available yet") ||
			strings.Contains(body, "ConfigMap") || strings.Contains(body, "mxwaf-system") {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, body)
		}
	}
	if n := strings.Join(audit, "\n"); strings.Contains(n, "account create") || strings.Contains(n, "password reset") {
		t.Errorf("refused before anything was done, yet recorded: %s", n)
	}
	for _, c := range []struct{ method, path string }{{"GET", sessionPath}, {"GET", "/api/v1/info"}, {"GET", "/api/v1/settings/login-security"}} {
		if w := ask(h, c.method, c.path, asked{session: testSession}); w.Code != 200 {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	r.down = false
	if !holder.Refresh(context.Background()) || !holder.Ready() {
		t.Fatal("not known once readable")
	}
	if w := ask(h, "POST", sessionPath, refused[0].a); w.Code != 429 {
		t.Errorf("signing in once read: %d %s", w.Code, w.Body)
	}
	if w := ask(h, "POST", enrollmentPath, enrol); w.Code != 200 {
		t.Errorf("enrolling once read: %d %s", w.Code, w.Body)
	}
	for _, c := range passwords {
		if w := ask(h, c.method, c.path, c.a); w.Code == 503 {
			t.Errorf("%s %s once read: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	// Unreadable again later: the last rules read stay, signing in goes on.
	r.down = true
	if holder.Refresh(context.Background()) || !holder.Ready() {
		t.Fatal("a later failed reading")
	}
	if w := ask(h, "POST", sessionPath, refused[0].a); w.Code != 429 {
		t.Errorf("signing in after a failed reading: %d %s", w.Code, w.Body)
	}
}

// The password rules an administrator may choose: asking for kinds of
// character is stricter and goes through; turning the pattern rules off or
// asking for fewer kinds loosens and needs a reason. The session shows the
// rules to the forms, and a refusal for kinds says how many.
func TestLoginSecurityPasswordRules(t *testing.T) {
	var audit []string
	h, holder, _ := loginSecurityServer(t, &audit, "", false)
	const path = "/api/v1/settings/login-security"
	put := func(body string) *httptest.ResponseRecorder { return ask(h, "PUT", path, asAdmin(body)) }
	rv := readView(t, ask(h, "GET", path, asked{session: testSession})).ResourceVersion

	w := put(`{"settings":{"passwordCharClasses":3},"resourceVersion":"` + rv + `"}`)
	if w.Code != 200 || holder.Limits().PasswordCharClasses != 3 {
		t.Fatalf("kinds asked: %d %s", w.Code, w.Body)
	}
	rv = readView(t, w).ResourceVersion
	if s := ask(h, "GET", "/api/v1/session", asked{session: testSession}); !strings.Contains(s.Body.String(), `"passwordCharClasses":3`) || strings.Contains(s.Body.String(), `"allowWeakPasswords"`) {
		t.Errorf("session: %s", s.Body)
	}

	loose := `{"settings":{"allowWeakPasswords":true,"passwordCharClasses":1},"resourceVersion":"` + rv + `"`
	w = put(loose + `}`)
	var refused struct {
		Relaxations []loginsec.Relaxation `json:"relaxations"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &refused)
	if w.Code != 409 || len(refused.Relaxations) != 2 || refused.Relaxations[0].Field != "allowWeakPasswords" || refused.Relaxations[1] != (loginsec.Relaxation{Field: "passwordCharClasses", From: "3", To: "1"}) {
		t.Fatalf("looser: %d %s", w.Code, w.Body)
	}
	if holder.Limits().AllowWeakPasswords {
		t.Fatal("in force without a reason")
	}
	if w := put(loose + `,"reason":"service accounts set by a tool"}`); w.Code != 200 || !holder.Limits().AllowWeakPasswords || holder.Limits().PasswordCharClasses != 1 {
		t.Fatalf("looser with a reason: %d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) || !strings.Contains(last, "allowWeakPasswords") {
		t.Errorf("record: %s", last)
	}
	if w := put(`{"settings":{"passwordCharClasses":5},"resourceVersion":"x"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "passwordCharClasses must be from 0 to 4") {
		t.Errorf("out of bounds: %d %s", w.Code, w.Body)
	}

	s := &server{}
	rec := httptest.NewRecorder()
	if !s.accountProblem(rec, httptest.NewRequest("POST", "/api/v1/accounts", nil), accounts.CheckPasswordRules("bob", "harbour-lantern-cobalt", accounts.PasswordRules{Min: 12, Classes: 3})) {
		t.Fatal("not answered")
	}
	if b := rec.Body.String(); rec.Code != 400 || !strings.Contains(b, `"reason":"char-classes"`) || !strings.Contains(b, `"charClasses":3`) {
		t.Errorf("%d %s", rec.Code, b)
	}
}
