package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

func ptr[T any](v T) *T { return &v }

// opOf is the write a test request stands for.
func opOf(r *http.Request) writeOp {
	if r.Method == http.MethodPut {
		return opReplace
	}
	return opCreate
}

// wizardStored is a route as the API server stores what the wizard wrote:
// group, kind and weight defaulted.
func wizardStored() *gatewayv1.HTTPRoute {
	return &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web", ResourceVersion: "5", UID: "u-r"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
				Group: ptr(gatewayv1.Group(gatewayGroup)), Kind: ptr(gatewayv1.Kind("Gateway")), Name: "edge", SectionName: ptr(gatewayv1.SectionName("https")),
			}}},
			Hostnames: []gatewayv1.Hostname{"web.example.test"},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr("/")}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Group: ptr(gatewayv1.Group("")), Kind: ptr(gatewayv1.Kind("Service")), Name: "web", Port: ptr(gatewayv1.PortNumber(8080))},
					Weight:                 ptr(int32(1)),
				}}},
			}},
		},
	}
}

func routeServer(t *testing.T, fw *fakeForwarder, audit *[]string, objs ...*gatewayv1.HTTPRoute) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(scheme)
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	return mustHandler(t, Config{
		Authn: fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz: fakeAuthz{
			"alice create httproutes shop ":    true,
			"alice patch httproutes shop web":  true,
			"alice patch httproutes shop wide": true,
		},
		Reader:    b.Build(),
		Forwarder: fw,
		Audit:     recorder{audit},
		Log:       logr.Discard(),
	})
}

const goodRoute = `{"metadata":{"namespace":"shop","name":"web"},"spec":{"parentRefs":[{"name":"edge","sectionName":"https"}],"hostnames":["shop.example.test"],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/"}}],"backendRefs":[{"name":"web","port":8080}]}]}}`

func withRouteSpec(spec string) string {
	return `{"metadata":{"namespace":"shop","name":"web"},"spec":` + spec + `}`
}

func TestRouteCreate(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := routeServer(t, fw, &audit)
	const target = "/api/v1/namespaces/shop/httproutes"
	backend := `"backendRefs":[{"name":"web","port":8080}]`
	for name, c := range map[string]struct {
		token, body string
		want        int
	}{
		"no permission":     {"bob-token", goodRoute, 403},
		"filters":           {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"filters":[{"type":"RequestMirror"}],` + backend + `}]}`), 400},
		"other namespace":   {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"backendRefs":[{"name":"web","namespace":"bank","port":80}]}]}`), 400},
		"timeouts":          {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"timeouts":{"request":"1s"},` + backend + `}]}`), 400},
		"header match":      {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"headers":[{"name":"x","value":"y"}]}],` + backend + `}]}`), 400},
		"two gateways":      {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"a"},{"name":"b"}],"rules":[{` + backend + `}]}`), 422},
		"no gateway":        {"alice-token", withRouteSpec(`{"parentRefs":[],"rules":[{` + backend + `}]}`), 422},
		"not a gateway":     {"alice-token", withRouteSpec(`{"parentRefs":[{"kind":"Service","name":"x"}],"rules":[{` + backend + `}]}`), 422},
		"external backend":  {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"backendRefs":[{"group":"multicluster.x-k8s.io","kind":"ServiceImport","name":"web","port":80}]}]}`), 422},
		"no port":           {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"backendRefs":[{"name":"web"}]}]}`), 422},
		"address host":      {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"hostnames":["10.0.0.3"],"rules":[{` + backend + `}]}`), 422},
		"upper-case host":   {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"hostnames":["Shop.example.test"],"rules":[{` + backend + `}]}`), 422},
		"relative path":     {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"value":"api"}}],` + backend + `}]}`), 422},
		"regex path":        {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"RegularExpression","value":"/.*"}}],` + backend + `}]}`), 422},
		"no rules":          {"alice-token", withRouteSpec(`{"parentRefs":[{"name":"edge"}],"rules":[]}`), 422},
		"namespace in body": {"alice-token", `{"metadata":{"namespace":"bank","name":"web"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{` + backend + `}]}}`, 400},
	} {
		if w := send(h, "POST", target, c.token, "application/json", c.body); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused requests reached the API server: %v", fw.calls)
	}
	if w := send(h, "POST", target, "alice-token", "application/json", goodRoute); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(fw.calls) != 1 || !strings.Contains(fw.calls[0], `create alice-token httproutes shop {"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute"`) {
		t.Errorf("%v", fw.calls)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"resource":"httproutes"`) || !strings.Contains(last, `"relaxes":false`) {
		t.Errorf("audit %s", last)
	}
}

func TestRouteReplace(t *testing.T) {
	wide := wizardStored()
	wide.Name = "wide"
	wide.Spec.Hostnames = []gatewayv1.Hostname{"wide.example.test"}
	wide.Spec.Rules[0].BackendRefs[0].Name = "wide"
	wide.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestMirror}}
	fw := &fakeForwarder{}
	var audit []string
	h := routeServer(t, fw, &audit, wizardStored(), wide)
	body := func(name, rv, parent string) string {
		return `{"metadata":{"namespace":"shop","name":"` + name + `","resourceVersion":"` + rv + `"},"spec":{"parentRefs":[{"name":"` + parent + `","sectionName":"https"}],"hostnames":["` + name + `.example.test"],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/"}}],"backendRefs":[{"name":"` + name + `","port":8080}]}]}}`
	}
	// A route with more than the wizard writes is not replaced: the filter
	// would be lost.
	if w := send(h, "PUT", "/api/v1/namespaces/shop/httproutes/wide", "alice-token", "application/json", body("wide", "5", "edge")); w.Code != 409 {
		t.Errorf("wide: %d %s", w.Code, w.Body)
	}
	// A version other than the one cached is not judged.
	if w := send(h, "PUT", "/api/v1/namespaces/shop/httproutes/web", "alice-token", "application/json", body("web", "4", "edge")); w.Code != 409 {
		t.Errorf("stale: %d %s", w.Code, w.Body)
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused requests reached the API server: %v", fw.calls)
	}
	// What the wizard wrote, read back with the API server's defaults, is
	// replaced; moving it to another Gateway is marked.
	if w := send(h, "PUT", "/api/v1/namespaces/shop/httproutes/web", "alice-token", "application/json", body("web", "5", "edge")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":false`) {
		t.Errorf("same gateway: %s", last)
	}
	if w := send(h, "PUT", "/api/v1/namespaces/shop/httproutes/web", "alice-token", "application/json", body("web", "5", "other")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) {
		t.Errorf("moved: %s", last)
	}
	// No route is deleted through the API.
	if w := send(h, "DELETE", "/api/v1/namespaces/shop/httproutes/web?resourceVersion=5&uid=u-r", "alice-token", "", ""); w.Code != 405 {
		t.Errorf("delete: %d", w.Code)
	}
}

func TestAccountsWriteRoutesInTheirNamespaces(t *testing.T) {
	admin := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop"}}
	viewer := accounts.Account{Name: "eve", Role: accounts.Viewer, Namespaces: []string{"shop"}}
	at := func(verb, ns string) Attributes {
		return Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: verb, Namespace: ns}
	}
	if !accountAllows(admin, at("create", "shop")) || !accountAllows(admin, at("patch", "shop")) {
		t.Error("an administrator cannot write routes in its namespace")
	}
	if accountAllows(admin, at("create", "bank")) || accountAllows(viewer, at("create", "shop")) {
		t.Error("a route written outside the account's reach")
	}
}

func TestListenerCertificatesAndRoutesFrom(t *testing.T) {
	all := gatewayv1.NamespacesFromAll
	other := gatewayv1.Namespace("certs")
	passthrough := gatewayv1.TLSModePassthrough
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "edge", Name: "g"}, Spec: gatewayv1.GatewaySpec{Listeners: []gatewayv1.Listener{
		{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "shop"}, {Name: "wild", Namespace: &other}}},
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}}},
		{Name: "tls", Port: 8443, Protocol: gatewayv1.TLSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &passthrough, CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "x"}}}},
	}}}
	v := (&server{}).gatewayView(gw)
	if got := v.Listeners[0]; strings.Join(got.Certificates, ",") != "shop,certs/wild" || got.RoutesFrom != "All" {
		t.Errorf("%+v", got)
	}
	if got := v.Listeners[1]; got.Certificates != nil || got.RoutesFrom != "Same" {
		t.Errorf("%+v", got)
	}
}

// A route that would share traffic with another is refused: the other may be
// held by an AuthPolicy or route policies the new one does not inherit.
func TestRouteGuard(t *testing.T) {
	protected := wizardStored() // shop/web: edge, web.example.test, Service web
	bank := wizardStored()
	bank.Namespace, bank.Name = "bank", "login"
	bank.Spec.ParentRefs[0].Namespace = ptr(gatewayv1.Namespace("shop"))
	bank.Spec.Hostnames = []gatewayv1.Hostname{"bank.example.test"}
	scheme := runtime.NewScheme()
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	rd := fake.NewClientBuilder().WithScheme(scheme).WithObjects(protected, bank).Build()
	spec := func(host, service, gwNS string) []byte {
		ns := ""
		if gwNS != "" {
			ns = `"namespace":"` + gwNS + `",`
		}
		hosts := ""
		if host != "" {
			hosts = `"hostnames":["` + host + `"],`
		}
		return []byte(`{"parentRefs":[{` + ns + `"name":"edge"}],` + hosts + `"rules":[{"matches":[{"path":{"type":"Exact","value":"/admin"}}],"backendRefs":[{"name":"` + service + `","port":8080}]}]}`)
	}
	req := httptest.NewRequest("POST", "/", nil)
	for name, c := range map[string]struct {
		spec   []byte
		ns     string
		status int
		hide   string
	}{
		"sibling on the same host":         {spec("web.example.test", "blog", ""), "shop", 409, ""},
		"under a wildcard":                 {spec("*.example.test", "blog", ""), "shop", 409, ""},
		"no hostnames take every one":      {spec("", "blog", ""), "shop", 409, ""},
		"another host, same Service":       {spec("x.example.test", "web", ""), "shop", 409, ""},
		"another tenant's host, unnamed":   {spec("bank.example.test", "blog", ""), "shop", 409, "login"},
		"from another namespace":           {spec("web.example.test", "blog", "shop"), "other", 409, "web"},
		"apart: other host, other Service": {spec("blog.example.test", "blog", ""), "shop", 0, ""},
	} {
		status, why := guardRoute(req, guardContext{rd: rd, op: opOf(req)}, c.ns, "new", c.spec)
		if status != c.status || c.hide != "" && strings.Contains(why, c.hide) {
			t.Errorf("%s: %d %q", name, status, why)
		}
	}
	// Replacing a route does not count the route itself.
	if status, why := guardRoute(req, guardContext{rd: rd, op: opOf(req)}, "shop", "web", spec("web.example.test", "web", "")); status != 0 {
		t.Errorf("itself: %d %q", status, why)
	}
	// Accounts: no Gateway in a namespace they do not see, no kube-* namespaces.
	acct := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop", "kube-system"}}
	areq := req.WithContext(context.WithValue(req.Context(), userKey, User{Name: "ops", account: &acct}))
	if status, _ := guardRoute(areq, guardContext{rd: rd, op: opOf(areq)}, "shop", "new", spec("blog.example.test", "blog", "infra")); status != 403 {
		t.Errorf("unseen Gateway: %d", status)
	}
	if status, _ := guardRoute(areq, guardContext{rd: rd, op: opOf(areq)}, "kube-system", "new", spec("blog.example.test", "blog", "shop")); status != 403 {
		t.Errorf("kube-system: %d", status)
	}
}

func TestRouteReachMarks(t *testing.T) {
	base := `{"parentRefs":[{"name":"edge","sectionName":"https"}],"hostnames":["a.example.test"],"rules":[{"matches":[{"path":{"value":"/"}}],"backendRefs":[{"name":"web","port":80}]}]}`
	for name, after := range map[string]string{
		"listener":  strings.Replace(base, `,"sectionName":"https"`, ``, 1),
		"hostnames": strings.Replace(base, `a.example.test`, `b.example.test`, 1),
		"path":      strings.Replace(base, `"value":"/"`, `"value":"/x"`, 1),
	} {
		if relaxes, _ := routeWrites.relax([]byte(base), []byte(after)); !relaxes {
			t.Errorf("%s: not marked", name)
		}
	}
	if relaxes, _ := routeWrites.relax([]byte(base), []byte(strings.Replace(base, `"port":80`, `"port":81`, 1))); !relaxes {
		t.Error("a backend change not marked")
	}
	if relaxes, _ := routeWrites.relax([]byte(base), []byte(strings.Replace(base, `"port":80`, `"port":80,"weight":5`, 1))); relaxes {
		t.Error("a weight marked")
	}
}

func TestRouteGuardSecondRound(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{gatewayv1.Install, v1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	shared := gatewayv1.Namespace("infra")
	grpc := &gatewayv1.GRPCRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "bank", Name: "auth"}, Spec: gatewayv1.GRPCRouteSpec{
		CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: &shared, Name: "shared"}}},
		Hostnames:       []gatewayv1.Hostname{"api.example.test"},
	}}
	// A route of portal sends to shop's Service web through a ReferenceGrant.
	shopNS := gatewayv1.Namespace("shop")
	portal := wizardStored()
	portal.Namespace, portal.Name = "portal", "web"
	portal.Spec.Hostnames = []gatewayv1.Hostname{"portal.example.test"}
	portal.Spec.Rules[0].BackendRefs[0].Namespace = &shopNS
	leftover := &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "old"},
		Spec: v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Group: gatewayGroup, Kind: "HTTPRoute", Name: "fresh"}, Mode: ptr(v1alpha1.ModeOff)}}
	own := &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "blog-waf"},
		Spec: v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Group: gatewayGroup, Kind: "HTTPRoute", Name: "blog"}}}
	blog := wizardStored()
	blog.Name = "blog"
	blog.Spec.Hostnames = []gatewayv1.Hostname{"blog.example.test"}
	blog.Spec.Rules[0].BackendRefs[0].Name = "blog"
	rd := fake.NewClientBuilder().WithScheme(scheme).WithObjects(grpc, portal, leftover, own, blog).Build()
	post := httptest.NewRequest("POST", "/", nil)
	put := httptest.NewRequest("PUT", "/", nil)
	spec := func(gw, host, svc string) []byte {
		return []byte(`{"parentRefs":[{` + gw + `}],"hostnames":["` + host + `"],"rules":[{"matches":[{"path":{"type":"Exact","value":"/bank.Auth/Login"}}],"backendRefs":[{"name":"` + svc + `","port":8080}]}]}`)
	}
	for name, c := range map[string]struct {
		req    *http.Request
		route  string
		spec   []byte
		status int
	}{
		"a GRPCRoute's host":                {post, "steal", spec(`"namespace":"infra","name":"shared"`, "api.example.test", "x"), 409},
		"a Service another namespace sends": {post, "side", spec(`"name":"edge"`, "side.example.test", "web"), 409},
		"a name a weak policy targets":      {post, "fresh", spec(`"name":"edge"`, "fresh.example.test", "fresh"), 409},
		"the wizard's own empty policy":     {post, "new", spec(`"name":"edge"`, "new.example.test", "new"), 0},
		"moving a route's backend":          {put, "blog", spec(`"name":"edge"`, "blog.example.test", "other"), 409},
		"keeping it":                        {put, "blog", spec(`"name":"edge"`, "blog.example.test", "blog"), 0},
	} {
		if status, why := guardRoute(c.req, guardContext{rd: rd, op: opOf(c.req)}, "shop", c.route, c.spec); status != c.status {
			t.Errorf("%s: %d %q", name, status, why)
		}
	}
}

func TestGuardRefusalsAudited(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := routeServer(t, fw, &audit, wizardStored())
	body := `{"metadata":{"namespace":"shop","name":"side"},"spec":{"parentRefs":[{"name":"edge"}],"hostnames":["side.example.test"],"rules":[{"backendRefs":[{"name":"web","port":8080}]}]}}`
	if w := send(h, "POST", "/api/v1/namespaces/shop/httproutes", "alice-token", "application/json", body); w.Code != 409 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(audit) == 0 || !strings.Contains(audit[len(audit)-1], `"event":"write refused"`) || !strings.Contains(audit[len(audit)-1], `"status":409`) {
		t.Errorf("audit %v", audit)
	}
}

func TestRouteGuardThirdRound(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{gatewayv1.Install, v1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	// shop/web mirrors to shadow; a GRPCRoute mirrors to gshadow; a TLSRoute
	// passes tls-only through.
	web := wizardStored()
	web.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestMirror,
		RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: gatewayv1.BackendObjectReference{Name: "shadow", Port: ptr(gatewayv1.PortNumber(80))}}}}
	web.Spec.Rules[0].BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestMirror,
		RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: gatewayv1.BackendObjectReference{Name: "canary", Port: ptr(gatewayv1.PortNumber(80))}}}}
	grpc := &gatewayv1.GRPCRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "g"}, Spec: gatewayv1.GRPCRouteSpec{
		Hostnames: []gatewayv1.Hostname{"g.example.test"},
		Rules: []gatewayv1.GRPCRouteRule{{Filters: []gatewayv1.GRPCRouteFilter{{Type: gatewayv1.GRPCRouteFilterRequestMirror,
			RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: gatewayv1.BackendObjectReference{Name: "gshadow", Port: ptr(gatewayv1.PortNumber(80))}}}}}},
	}}
	tls := &gatewayv1.TLSRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "t"}, Spec: gatewayv1.TLSRouteSpec{
		Rules: []gatewayv1.TLSRouteRule{{BackendRefs: []gatewayv1.BackendRef{{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "tls-only", Port: ptr(gatewayv1.PortNumber(443))}}}}}}}
	authp := &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "left"}, Spec: v1alpha1.AuthPolicySpec{TargetRef: v1alpha1.AuthPolicyTargetRef{Kind: "HTTPRoute", Name: "fresh"}}}
	rd := fake.NewClientBuilder().WithScheme(scheme).WithObjects(web, grpc, tls, authp).Build()
	spec := func(host, svc string) []byte {
		return []byte(`{"parentRefs":[{"name":"edge"}],"hostnames":["` + host + `"],"rules":[{"backendRefs":[{"name":"` + svc + `","port":8080}]}]}`)
	}
	post := guardContext{rd: rd, op: opCreate, ownNamespace: "mxwaf-system"}
	req := httptest.NewRequest("POST", "/", nil)
	for name, c := range map[string]struct {
		route, host, svc string
		status           int
	}{
		"a rule's mirror target":     {"a", "a.example.test", "shadow", 409},
		"a backend's mirror target":  {"b", "b.example.test", "canary", 409},
		"a GRPCRoute's mirror":       {"c", "c.example.test", "gshadow", 409},
		"a Service passed through":   {"d", "d.example.test", "tls-only", 409},
		"a name an AuthPolicy holds": {"fresh", "fresh.example.test", "fresh", 409},
		"none of these":              {"e", "e.example.test", "e", 0},
	} {
		if status, why := guardRoute(req, post, "shop", c.route, spec(c.host, c.svc)); status != c.status {
			t.Errorf("%s: %d %q", name, status, why)
		}
	}
	acct := accounts.Account{Name: "ops", Role: accounts.Admin, AllNamespaces: true}
	areq := req.WithContext(context.WithValue(req.Context(), userKey, User{Name: "ops", account: &acct}))
	if status, _ := guardRoute(areq, post, "mxwaf-system", "x", spec("x.example.test", "challenge")); status != 403 {
		t.Errorf("the control plane's namespace: %d", status)
	}
	// The write's kind, not the method, picks the checks.
	if status, _ := guardRoute(req, guardContext{rd: rd, op: opReplace}, "shop", "web", spec("web.example.test", "other")); status != 409 {
		t.Errorf("a replace by any method keeps backends: %d", status)
	}
}

// The Pods are the boundary, not the Service's name: a second Service over
// a protected route's Pods is refused like the protected Service itself.
func TestRouteGuardSamePods(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{gatewayv1.Install, v1alpha1.AddToScheme, corev1.AddToScheme, discoveryv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	svc := func(ns, name string, sel map[string]string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.ServiceSpec{Selector: sel, Ports: []corev1.ServicePort{{Port: 8080}}}}
	}
	slice := func(ns, service string, addrs ...string) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: service + "-1", Labels: map[string]string{discoveryv1.LabelServiceName: service}},
			AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: addrs, Conditions: discoveryv1.EndpointConditions{Ready: ptr(false)}}}}
	}
	// shop/web serves Service web (app=web); bank/login serves bank/legacy,
	// whose endpoints are shop's Pod 10.0.0.9.
	protected := wizardStored()
	bank := wizardStored()
	bank.Namespace, bank.Name = "bank", "login"
	bank.Spec.Hostnames = []gatewayv1.Hostname{"bank.example.test"}
	bank.Spec.Rules[0].BackendRefs[0].Name = "legacy"
	external := svc("shop", "alias", nil)
	external.Spec.Type, external.Spec.ExternalName = corev1.ServiceTypeExternalName, "web.shop.svc.cluster.local"
	rd := fake.NewClientBuilder().WithScheme(scheme).WithObjects(protected, bank,
		svc("shop", "web", map[string]string{"app": "web", "tier": "front"}),
		svc("shop", "web-headless", map[string]string{"app": "web", "tier": "front"}),
		svc("shop", "web-wide", map[string]string{"app": "web"}),
		svc("shop", "web-v2", map[string]string{"app": "web", "tier": "front", "version": "v2"}),
		svc("shop", "front", map[string]string{"tier": "front", "team": "x"}), slice("shop", "front", "10.0.0.5"), slice("shop", "web", "10.0.0.5"),
		svc("shop", "old", map[string]string{"app": "old"}), slice("shop", "old", "10.0.0.9"),
		svc("bank", "legacy", nil), slice("bank", "legacy", "10.0.0.9"),
		svc("shop", "blog", map[string]string{"app": "blog"}), slice("shop", "blog", "10.0.0.7"),
		// app.kubernetes.io/name=web can pick web's Pods (app=web,tier=front)
		// too; the guard cannot tell while either has no endpoint.
		svc("shop", "named", map[string]string{"app.kubernetes.io/name": "web"}),
		svc("shop", "named6", map[string]string{"app.kubernetes.io/name": "web", "v": "6"}), slice("shop", "named6", "fd00::5"),
		svc("shop", "named4", map[string]string{"app.kubernetes.io/name": "web", "v": "4"}), slice("shop", "named4", "10.0.0.8"),
		external,
	).Build()
	spec := func(service string) []byte {
		return []byte(`{"parentRefs":[{"name":"edge"}],"hostnames":["side.example.test"],"rules":[{"backendRefs":[{"name":"` + service + `","port":8080}]}]}`)
	}
	acct := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop"}}
	req := httptest.NewRequest("POST", "/", nil)
	areq := req.WithContext(context.WithValue(req.Context(), userKey, User{Name: "ops", account: &acct}))
	g := guardContext{rd: rd, op: opCreate, ownNamespace: "mxwaf-system", slices: true}
	for name, c := range map[string]struct {
		service string
		status  int
		hide    string
	}{
		"same selector (headless)":            {"web-headless", 409, ""},
		"wider selector":                      {"web-wide", 409, ""},
		"narrower selector, scaled to zero":   {"web-v2", 409, ""},
		"another selector, a shared endpoint": {"front", 409, ""},
		"another namespace's, by endpoint":    {"old", 409, "login"},
		"apart":                               {"blog", 0, ""},
		"meeting selectors, none running":     {"named", 409, ""},
		"meeting selectors, another family":   {"named6", 409, ""},
		"meeting selectors, apart now":        {"named4", 0, ""},
		"no such Service":                     {"ghost", 409, ""},
		"an ExternalName":                     {"alias", 403, ""},
	} {
		status, why := guardRoute(areq, g, "shop", "side", spec(c.service))
		if status != c.status || c.hide != "" && strings.Contains(why, c.hide) {
			t.Errorf("%s: %d %q", name, status, why)
		}
	}
	// Without EndpointSlices in the cache, selectors that can meet refuse;
	// ones that cannot are apart.
	noSlices := guardContext{rd: rd, op: opCreate, ownNamespace: "mxwaf-system"}
	if status, why := guardRoute(areq, noSlices, "shop", "side", spec("front")); status != 409 {
		t.Errorf("selectors alone, meeting: %d %q", status, why)
	}
	if status, why := guardRoute(areq, noSlices, "shop", "side", spec("blog")); status != 0 {
		t.Errorf("selectors alone, apart: %d %q", status, why)
	}
	// A token's caller may name a Service yet to be made.
	if status, why := guardRoute(req, g, "shop", "side", spec("ghost")); status != 0 {
		t.Errorf("token, no such Service: %d %q", status, why)
	}
}

// The route view says whether the editor may change a route by the test a
// replace is held to, and gives what the wizard wrote to start from.
func TestRouteViewEditable(t *testing.T) {
	wide := wizardStored()
	wide.Name = "wide"
	wide.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestMirror}}
	scheme := runtime.NewScheme()
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var audit []string
	h := mustHandler(t, Config{
		Authn:     fakeAuthn{"alice-token": alice},
		Authz:     fakeAuthz{"alice get httproutes shop web": true, "alice get httproutes shop wide": true},
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(wizardStored(), wide).Build(),
		Forwarder: &fakeForwarder{},
		Audit:     recorder{&audit},
		Log:       logr.Discard(),
	})
	edit := func(name string) map[string]any {
		w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/"+name, "alice-token")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		var m map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m["edit"].(map[string]any)
	}
	web := edit("web")
	spec, _ := web["wizardSpec"].(map[string]any)
	if web["editable"] != true || spec == nil || !reflect.DeepEqual(spec["hostnames"], []any{"web.example.test"}) {
		t.Errorf("web: %v", web)
	}
	if w := edit("wide"); w["editable"] != false || w["wizardSpec"] != nil || !strings.Contains(w["reason"].(string), "kubectl") {
		t.Errorf("wide: %v", w)
	}
}
