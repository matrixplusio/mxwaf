package mgmtapi

import (
	"strings"
	"testing"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

const signInSpec = `{"targetRef":{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"web"},"oidc":{"issuer":"https://idp.example.com","authorizationEndpoint":"https://idp.example.com/authorize","tokenEndpoint":"https://idp.example.com/token","caCertificateRefs":[{"name":"idp-ca"}],"clientID":"web","clientSecretRef":{"name":"web-oidc"},"scopes":["openid","email"],"jwks":{"configMapRef":{"name":"idp-keys"}}}}`

func authServer(t *testing.T, fw *fakeForwarder, audit *[]string, served bool) Config {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	route := func(name string) v1alpha1.AuthPolicyTargetRef {
		return v1alpha1.AuthPolicyTargetRef{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: name}
	}
	withJWT := &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api", ResourceVersion: "3", UID: "u-api"},
		Spec: v1alpha1.AuthPolicySpec{TargetRef: route("api"), JWT: &v1alpha1.JWTAuth{Providers: []v1alpha1.JWTProvider{{Name: "p", Issuer: "i", Audiences: []string{"a"}}}}}}
	signIn := &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "login", ResourceVersion: "5", UID: "u-login"},
		Spec: v1alpha1.AuthPolicySpec{TargetRef: route("admin"), OIDC: &v1alpha1.OIDCAuth{Issuer: "https://idp.example.com", ClientID: "web", Scopes: []string{"openid"}}}}
	allowed := fakeAuthz{}
	for _, line := range []string{"list shop ", "get shop login", "get shop api", "create shop ", "patch shop login", "patch shop api", "delete shop login", "delete shop api"} {
		v, rest, _ := strings.Cut(line, " ")
		ns, name, _ := strings.Cut(rest, " ")
		allowed[strings.Join([]string{"alice", v, "authpolicies", ns, name}, " ")] = true
	}
	return Config{
		Authn:        fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz:        allowed,
		Reader:       fake.NewClientBuilder().WithScheme(scheme).WithObjects(withJWT, signIn).Build(),
		Forwarder:    fw,
		Audit:        recorder{audit},
		AuthPolicies: served,
		SignIn:       true,
		Log:          logr.Discard(),
	}
}

func TestAuthPolicyWrites(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := mustHandler(t, authServer(t, fw, &audit, true))
	const target = "/api/v1/namespaces/shop/authpolicies"
	body := func(name, spec string) string {
		return `{"metadata":{"namespace":"shop","name":"` + name + `"},"spec":` + spec + `}`
	}
	for name, c := range map[string]struct {
		token, body string
		want        int
	}{
		"no permission": {"bob-token", body("b", signInSpec), 403},
		"unknown field": {"alice-token", body("b", strings.Replace(signInSpec, `"clientID"`, `"clientSecret":"x","clientID"`, 1)), 400},
		// A token check or an authorization service stays with kubectl.
		"jwt":            {"alice-token", body("b", `{"targetRef":{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"web"},"jwt":{"providers":[{"name":"p","issuer":"i","audiences":["a"],"jwks":{"configMapRef":{"name":"k"}}}]}}`), 422},
		"extAuth":        {"alice-token", body("b", strings.Replace(signInSpec, `"oidc":`, `"extAuth":{"protocol":"HTTP","backendRef":{"name":"authz","port":80}},"oidc":`, 1)), 422},
		"no oidc":        {"alice-token", body("b", `{"targetRef":{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"web"}}`), 422},
		"no openid":      {"alice-token", body("b", strings.Replace(signInSpec, `["openid","email"]`, `["email"]`, 1)), 422},
		"plain":          {"alice-token", body("b", strings.Replace(signInSpec, `"https://idp.example.com/token"`, `"http://idp.example.com/token"`, 1)), 422},
		"space":          {"alice-token", body("b", strings.Replace(signInSpec, `/authorize"`, `/auth orize"`, 1)), 422},
		"query":          {"alice-token", body("b", strings.Replace(signInSpec, `/authorize"`, `/authorize?x=1"`, 1)), 422},
		"keys elsewhere": {"alice-token", body("b", strings.Replace(signInSpec, `{"configMapRef":{"name":"idp-keys"}}`, `{"backendRef":{"name":"keys","namespace":"infra","port":80},"path":"/k"}`, 1)), 422},
		"same paths":     {"alice-token", body("b", strings.Replace(signInSpec, `"scopes"`, `"redirectPath":"/cb","signoutPath":"/cb","scopes"`, 1)), 422},
	} {
		if w := send(h, "POST", target, c.token, "application/json", c.body); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused requests reached the API server: %v", fw.calls)
	}
	if w := send(h, "POST", target, "alice-token", "application/json", body("b", signInSpec)); w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if !strings.HasPrefix(fw.calls[0], `create alice-token authpolicies shop {"apiVersion":"mxwaf.matrixplus.io/v1alpha1","kind":"AuthPolicy"`) {
		t.Errorf("%v", fw.calls)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":false`) || !strings.Contains(last, `"resource":"authpolicies"`) {
		t.Errorf("audit %s", last)
	}

	// A policy with a JWT is not replaced: its JWT would be lost.
	if w := send(h, "PUT", target+"/api", "alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"api","resourceVersion":"3"},"spec":`+signInSpec+`}`); w.Code != 409 {
		t.Errorf("replacing a JWT policy: %d %s", w.Code, w.Body)
	}
	// A sign-in keeps its route: moved onto the JWT policy's, the older of
	// the two would take over from the JWT.
	onto := func(route string) string {
		return `{"metadata":{"namespace":"shop","name":"login","resourceVersion":"5"},"spec":` + strings.Replace(signInSpec, `"name":"web"}`, `"name":"`+route+`"}`, 1) + `}`
	}
	if w := send(h, "PUT", target+"/login", "alice-token", "application/json", onto("api")); w.Code != 409 {
		t.Errorf("moved onto a JWT policy's route: %d %s", w.Code, w.Body)
	}
	if w := send(h, "PUT", target+"/login", "alice-token", "application/json", onto("free")); w.Code != 409 {
		t.Errorf("moved onto another route: %d %s", w.Code, w.Body)
	}
	// Nor made on a route another policy holds.
	if w := send(h, "POST", target, "alice-token", "application/json", strings.Replace(body("c", signInSpec), `"name":"web"}`, `"name":"api"}`, 1)); w.Code != 409 {
		t.Errorf("made on the JWT policy's route: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(audit[len(audit)-1], `"write refused"`) {
		t.Errorf("refusal not audited: %s", audit[len(audit)-1])
	}
	// Any change to a sign-in counts as relaxing.
	if w := send(h, "PUT", target+"/login", "alice-token", "application/json", onto("admin")); w.Code != 200 {
		t.Fatalf("replace: %d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) {
		t.Errorf("audit %s", last)
	}
	// The JWT policy is not removed through the API either: its route would
	// lose its authentication.
	before := len(fw.calls)
	if w := send(h, "DELETE", target+"/api?resourceVersion=3&uid=u-api", "alice-token", "", ""); w.Code != 409 {
		t.Errorf("deleting a JWT policy: %d %s", w.Code, w.Body)
	}
	if w := send(h, "DELETE", target+"/login?resourceVersion=4&uid=u-login", "alice-token", "", ""); w.Code != 409 {
		t.Errorf("deleting another version: %d %s", w.Code, w.Body)
	}
	if len(fw.calls) != before {
		t.Errorf("refused deletes reached the API server: %v", fw.calls[before:])
	}
	if w := send(h, "DELETE", target+"/login?resourceVersion=5&uid=u-login", "alice-token", "", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) {
		t.Errorf("audit %s", last)
	}
	for _, a := range audit {
		if strings.Contains(a, "alice-token") {
			t.Errorf("a token in the audit record: %s", a)
		}
	}

	// Read back: both policies, the JWT one too (shown, not editable).
	w := send(h, "GET", target, "alice-token", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"api"`) || !strings.Contains(w.Body.String(), `"name":"login"`) {
		t.Errorf("list: %d %s", w.Code, w.Body)
	}
	if w := send(h, "GET", target, "bob-token", "", ""); w.Code != 403 {
		t.Errorf("list without permission: %d", w.Code)
	}
}

// Without the resource in the cluster the API has no such path, and says so
// in /info.
func TestAuthPoliciesNotServed(t *testing.T) {
	var audit []string
	h := mustHandler(t, authServer(t, &fakeForwarder{}, &audit, false))
	if w := send(h, "GET", "/api/v1/namespaces/shop/authpolicies", "alice-token", "", ""); w.Code != 404 {
		t.Errorf("list: %d", w.Code)
	}
	w := send(h, "GET", "/api/v1/info", "alice-token", "", "")
	if !strings.Contains(w.Body.String(), `"authPolicies":false`) || !strings.Contains(w.Body.String(), `"signIn":false`) {
		t.Errorf("info: %s", w.Body)
	}
	h = mustHandler(t, authServer(t, &fakeForwarder{}, &audit, true))
	w = send(h, "GET", "/api/v1/info", "alice-token", "", "")
	if !strings.Contains(w.Body.String(), `"authPolicies":true`) || !strings.Contains(w.Body.String(), `"signIn":true`) {
		t.Errorf("info: %s", w.Body)
	}
}

func TestAccountsWriteSignInInTheirNamespaces(t *testing.T) {
	admin := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop"}}
	viewer := accounts.Account{Name: "eve", Role: accounts.Viewer, Namespaces: []string{"shop"}}
	at := func(verb, ns string) Attributes {
		return Attributes{Group: v1alpha1.GroupVersion.Group, Resource: "authpolicies", Verb: verb, Namespace: ns}
	}
	for _, v := range []string{"create", "patch", "delete", "list"} {
		if !accountAllows(admin, at(v, "shop")) {
			t.Errorf("an administrator cannot %s sign-in policies in its namespace", v)
		}
		if accountAllows(admin, at(v, "bank")) {
			t.Errorf("%s outside the account's namespaces", v)
		}
	}
	if accountAllows(viewer, at("create", "shop")) || !accountAllows(viewer, at("list", "shop")) {
		t.Error("a viewer's reach on sign-in policies")
	}
	// Never a Secret, whatever the account.
	if accountAllows(admin, Attributes{Resource: "secrets", Verb: "create", Namespace: "shop"}) {
		t.Error("an account may write Secrets")
	}
}
