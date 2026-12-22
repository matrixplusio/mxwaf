package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// tokens maps a token to its user; "broken" makes the check itself fail.
type fakeAuthn map[string]User

func (f fakeAuthn) Authenticate(_ context.Context, token string) (User, error) {
	if token == "broken" {
		return User{}, errors.New("API server unreachable")
	}
	u, ok := f[token]
	if !ok {
		return User{}, ErrUnauthenticated
	}
	return u, nil
}

// allow holds "user verb resource namespace name" lines that are allowed.
type fakeAuthz map[string]bool

func (f fakeAuthz) Allowed(_ context.Context, u User, a Attributes) (bool, error) {
	return f[strings.Join([]string{u.Name, a.Verb, strings.TrimSuffix(a.Resource+"/"+a.Subresource, "/"), a.Namespace, a.Name}, " ")], nil
}

var (
	alice = User{Name: "alice", Groups: []string{"team"}}
	bob   = User{Name: "bob"}
)

func testServer(t *testing.T, inventory []byte) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "foreign"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "other"}},
	}
	for _, n := range []string{"c", "a", "b", "d", "e"} {
		mode := v1alpha1.ModeBlock
		objs = append(objs, &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: n},
			Spec: v1alpha1.WAFPolicySpec{Mode: &mode}, Status: v1alpha1.WAFPolicyStatus{Conditions: []metav1.Condition{
				{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", Message: strings.Repeat("m", 2000), LastTransitionTime: metav1.Now()},
			}}})
	}
	objs = append(objs, &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "x"}})
	return mustHandler(t, Config{
		Authn:     fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz:     fakeAuthz{"alice list wafpolicies shop ": true, "alice get wafpolicies shop a": true, "alice get wafpolicies shop missing": true, "alice get gateways infra edge": true, "alice get gateways infra foreign": true, "bob list wafpolicies shop ": true},
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&v1alpha1.WAFPolicy{}).Build(),
		Inventory: inventory,
		Log:       logr.Discard(),
	})
}

// sources gives each call an address of its own, so that tests other than
// the rate limit's are not limited.
var sources atomic.Int64

func call(h http.Handler, method, target, token string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	n := sources.Add(1)
	r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1234", n>>16&255, n>>8&255, n&255)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuthentication(t *testing.T) {
	h := testServer(t, nil)
	for name, c := range map[string]struct {
		token  string
		header []string
		want   int
	}{
		"no token":      {"", nil, 401},
		"unknown token": {"nope", nil, 401},
		"basic":         {"", []string{"Authorization", "Basic YWxpY2U6eA=="}, 401},
		"two headers":   {"alice-token", []string{"Authorization", "Bearer bob-token"}, 401},
		"oversized":     {strings.Repeat("a", maxToken+1), nil, 401},
		"check failed":  {"broken", nil, 503},
		"cookie only":   {"", []string{"Cookie", "token=alice-token"}, 401},
		"good":          {"alice-token", nil, 200},
	} {
		w := call(h, "GET", "/api/v1/info", c.token, c.header...)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", name, w.Code, c.want)
		}
		if w.Code == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: no WWW-Authenticate", name)
		}
		if w.Code != 200 && (w.Header().Get("Content-Type") != "application/problem+json" || !strings.Contains(w.Body.String(), `"instance":"`)) {
			t.Errorf("%s: not a problem: %s", name, w.Body)
		}
		for _, hdr := range []string{"Cache-Control", "X-Content-Type-Options", "Strict-Transport-Security"} {
			if w.Header().Get(hdr) == "" {
				t.Errorf("%s: no %s", name, hdr)
			}
		}
	}
	// Authentication comes first: an unauthenticated caller does not learn
	// which methods or paths exist.
	if w := call(h, "POST", "/api/v1/info", ""); w.Code != 401 {
		t.Errorf("unauthenticated POST: %d", w.Code)
	}
	if w := call(h, "POST", "/api/v1/info", "alice-token"); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Errorf("POST: %d %q", w.Code, w.Header().Get("Allow"))
	}
	if w := call(h, "GET", "/nowhere", ""); w.Code != 401 {
		t.Errorf("unauthenticated unknown path: %d", w.Code)
	}
	var info map[string]any
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if info["mode"] != "kubernetes" || info["writable"] != false || info["eventStore"] != false || info["accounts"] != false || info["routeActions"] != false || info["behaviorRate"] != false || info["behaviorRelease"] != false || info["authPolicies"] != false || info["signIn"] != false || !reflect.DeepEqual(info["routeKinds"], []any{"HTTPRoute"}) || !reflect.DeepEqual(info["readOnlyPolicies"], []any{}) || info["auditLog"] != false || info["appearance"] != false || info["ipGroups"] != false || info["defaults"] != false || info["hostConfig"] != false || info["retentionWrite"] != false || info["loginSecurity"] != false || info["twoStep"] != false || info["apiTokens"] != false || info["accessLog"] != false || len(info) != 22 {
		t.Errorf("info %v", info)
	}
	policy.AllowRouteBehaviorActions(true)
	defer policy.AllowRouteBehaviorActions(false)
	info = nil
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if info["routeActions"] != true {
		t.Errorf("info with route actions %v", info)
	}
	policy.EnableBehaviorRate(true)
	defer policy.EnableBehaviorRate(false)
	info = nil
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if info["behaviorRate"] != true {
		t.Errorf("info with rate rules %v", info)
	}
}

func TestPolicyReads(t *testing.T) {
	h := testServer(t, nil)
	// Without the permission the answer is 403, whether or not it exists.
	for _, target := range []string{"/api/v1/namespaces/other/wafpolicies", "/api/v1/namespaces/shop/wafpolicies/b", "/api/v1/namespaces/shop/wafpolicies/nonexistent", "/api/v1/namespaces/shop/accesspolicies"} {
		if w := call(h, "GET", target, "alice-token"); w.Code != 403 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/wafpolicies/missing", "alice-token"); w.Code != 404 {
		t.Errorf("missing: %d", w.Code)
	}
	w := call(h, "GET", "/api/v1/namespaces/shop/wafpolicies/a", "alice-token")
	var p policyView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if p.Metadata.Name != "a" || len(p.Status.Conditions) != 1 || len(p.Status.Conditions[0].Message) != 1024 {
		t.Errorf("%+v", p)
	}
	if strings.Contains(w.Body.String(), "managedFields") || strings.Contains(w.Body.String(), "lastTransitionTime") {
		t.Errorf("more than the contract lists: %s", w.Body)
	}
	// Names no object can have: refused like an unauthorised request, which
	// comes before the request's format.
	for _, bad := range []string{"/api/v1/namespaces/Shop/wafpolicies", "/api/v1/namespaces/shop/wafpolicies/a_b", "/api/v1/namespaces/" + strings.Repeat("a", 64) + "/wafpolicies"} {
		if w := call(h, "GET", bad, "alice-token"); w.Code != 403 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}

func TestPaging(t *testing.T) {
	h := testServer(t, nil)
	var names []string
	next := ""
	for range 5 {
		target := "/api/v1/namespaces/shop/wafpolicies?limit=2"
		if next != "" {
			target += "&continue=" + url.QueryEscape(next)
		}
		w := call(h, "GET", target, "alice-token")
		var page struct {
			Items    []policyView `json:"items"`
			Continue string       `json:"continue"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		for _, it := range page.Items {
			names = append(names, it.Metadata.Name)
		}
		if page.Continue == "" {
			break
		}
		if next == "" {
			// A token works only for its caller and its query.
			for name, target := range map[string]string{
				"other limit": "/api/v1/namespaces/shop/wafpolicies?limit=3&continue=" + url.QueryEscape(page.Continue),
				"other kind":  "/api/v1/namespaces/shop/accesspolicies?limit=2&continue=" + url.QueryEscape(page.Continue),
				"tampered":    "/api/v1/namespaces/shop/wafpolicies?limit=2&continue=" + url.QueryEscape(page.Continue[:len(page.Continue)-2]+"AA"),
			} {
				if w := call(h, "GET", target, "alice-token"); w.Code != 400 && !(name == "other kind" && w.Code == 403) {
					t.Errorf("%s: %d", name, w.Code)
				}
			}
			if w := call(h, "GET", "/api/v1/namespaces/shop/wafpolicies?limit=2&continue="+url.QueryEscape(page.Continue), "bob-token"); w.Code != 400 {
				t.Errorf("another caller's token: %d", w.Code)
			}
		}
		next = page.Continue
	}
	if fmt.Sprint(names) != "[a b c d e]" {
		t.Errorf("%v", names)
	}
	for _, q := range []string{"limit=0", "limit=501", "limit=x", "limit=1&limit=2", "watch=true"} {
		if w := call(h, "GET", "/api/v1/namespaces/shop/wafpolicies?"+q, "alice-token"); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

func TestPagerExpiry(t *testing.T) {
	p := newPager()
	tok := p.token(alice, "q", "b")
	if after, ok := p.after(tok, alice, "q"); !ok || after != "b" {
		t.Fatal("fresh token refused")
	}
	p.now = func() time.Time { return time.Now().Add(pageTTL + time.Second) }
	if _, ok := p.after(tok, alice, "q"); ok {
		t.Error("expired token accepted")
	}
	if _, ok := newPager().after(tok, alice, "q"); ok {
		t.Error("another process's token accepted")
	}
}

func TestRules(t *testing.T) {
	inv := []byte(`{"version":1}`)
	h := testServer(t, inv)
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/rules", "alice-token"); w.Code != 200 || w.Body.String() != string(inv) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/foreign/rules", "alice-token"); w.Code != 404 {
		t.Errorf("another class's Gateway: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/rules", "bob-token"); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
	if w := call(testServer(t, nil), "GET", "/api/v1/namespaces/infra/gateways/edge/rules", "alice-token"); w.Code != 409 {
		t.Errorf("no inventory: %d", w.Code)
	}
}

func TestSourceRateLimit(t *testing.T) {
	h := testServer(t, nil)
	codes := map[int]int{}
	for range 100 {
		r := httptest.NewRequest("GET", "/api/v1/info", nil)
		r.Header.Set("Authorization", "Bearer nope")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		codes[w.Code]++
	}
	if codes[429] == 0 || codes[401] == 0 {
		t.Errorf("%v", codes)
	}
}

func TestUserKey(t *testing.T) {
	a := User{Name: "a", Groups: []string{"x", "y"}, Extra: map[string][]string{"k": {"1", "2"}}}
	b := User{Name: "a", Groups: []string{"y", "x"}, Extra: map[string][]string{"k": {"2", "1"}}}
	if a.key() != b.key() {
		t.Error("order changes the key")
	}
	for _, other := range []User{{Name: "a", Groups: []string{"x"}}, {Name: "a", Groups: []string{"x", "y"}}, {Name: "a\x00", Groups: []string{"x", "y"}, Extra: a.Extra}, {Name: "a", UID: "u", Groups: a.Groups, Extra: a.Extra}} {
		if other.key() == a.key() {
			t.Errorf("%+v has a's key", other)
		}
	}
}

func mustHandler(t *testing.T, cfg Config) http.Handler {
	t.Helper()
	h, err := Handler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// recorder keeps audit records as JSON lines; requests at once record at
// once.
type recorder struct{ lines *[]string }

var recorderMu sync.Mutex

// Record scrubs as the real log does, so a test sees what would be kept.
func (r recorder) Record(f map[string]any) {
	scrub(f)
	b, _ := json.Marshal(f)
	recorderMu.Lock()
	defer recorderMu.Unlock()
	*r.lines = append(*r.lines, string(b))
}
