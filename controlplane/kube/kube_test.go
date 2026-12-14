package kube

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func ptr[T any](v T) *T { return &v }

func svc(ns, name, ip string, ports ...int32) (policy.ObjectRef, Service) {
	return policy.ObjectRef{Namespace: ns, Name: name}, Service{ClusterIP: ip, Ports: ports, Selector: true}
}

// services is the Service table shared by the tests.
var services = func() map[policy.ObjectRef]Service {
	m := map[policy.ObjectRef]Service{}
	add := func(k policy.ObjectRef, v Service) { m[k] = v }
	add(svc("shop", "cart", "10.96.0.10", 8080))
	add(svc("shop", "pay", "10.96.0.11", 8443, 80))
	add(svc("shop", "svc", "10.96.0.12", 80))
	add(svc("blog", "posts", "10.96.0.20", 80))
	add(svc("blog", "svc", "10.96.0.21", 80))
	add(svc("infra", "svc", "10.96.0.30", 80))
	add(svc("ghost", "svc", "10.96.0.31", 80))
	add(svc("web", "site", "10.96.0.40", 80))
	add(svc("evil", "steal", "10.96.0.50", 80))
	add(svc("evil", "svc", "10.96.0.51", 80))
	add(svc("shop", "headless", "None", 80))
	add(svc("shop", "no-ip", "", 80))
	add(svc("shop", "metadata", "169.254.169.254", 80))
	add(svc("shop", "named", "db.internal.example.com", 80))
	m[policy.ObjectRef{Namespace: "shop", Name: "alias"}] = Service{ExternalName: true, Ports: []int32{80}}
	return m
}()

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func gateway(listeners ...gatewayv1.Listener) *gatewayv1.Gateway {
	return &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"},
		Spec:       gatewayv1.GatewaySpec{Listeners: listeners},
	}
}

func listener(name string, port int32, from gatewayv1.FromNamespaces, hostname string) gatewayv1.Listener {
	l := gatewayv1.Listener{
		Name:          gatewayv1.SectionName(name),
		Port:          port,
		Protocol:      gatewayv1.HTTPProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
	}
	if hostname != "" {
		l.Hostname = ptr(gatewayv1.Hostname(hostname))
	}
	return l
}

func backendRef(name string, port int32) []gatewayv1.HTTPBackendRef {
	return []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
		Name: gatewayv1.ObjectName(name), Port: ptr(port),
	}}}}
}

func prefixMatch(p string) gatewayv1.HTTPRouteMatch {
	return gatewayv1.HTTPRouteMatch{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr(p)}}
}

func route(ns, name string, age time.Duration, hostnames []string, rules ...gatewayv1.HTTPRouteRule) *gatewayv1.HTTPRoute {
	r := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
				Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge",
			}}},
			Rules: rules,
		},
	}
	for _, h := range hostnames {
		r.Spec.Hostnames = append(r.Spec.Hostnames, gatewayv1.Hostname(h))
	}
	return r
}

func rule(svc string, port int32, prefixes ...string) gatewayv1.HTTPRouteRule {
	r := gatewayv1.HTTPRouteRule{BackendRefs: backendRef(svc, port)}
	for _, p := range prefixes {
		r.Matches = append(r.Matches, prefixMatch(p))
	}
	return r
}

// virtualHosts generates the Envoy configuration and returns the route names
// of each virtual host of the first listener, in matching order.
func virtualHosts(t *testing.T, res Result) map[string][]string {
	t.Helper()
	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatalf("generated gateway refused: %v", err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := out.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, vh := range hcm.GetRouteConfig().VirtualHosts {
		got[vh.Name] = []string{}
		for _, r := range vh.Routes {
			if strings.HasPrefix(r.Name, "mxwaf-guard-") {
				continue
			}
			got[vh.Name] = append(got[vh.Name], r.Name)
		}
	}
	return got
}

func routeNames(res Result) map[string][]string {
	out := map[string][]string{}
	for _, l := range res.Gateway.Listeners {
		for _, r := range l.Routes {
			out[l.Name] = append(out[l.Name], r.Name+" "+strings.Join(r.Hostnames, ",")+" "+r.PathPrefix)
		}
	}
	return out
}

func messages(res Result) string {
	var b strings.Builder
	for _, d := range res.Diagnostics {
		b.WriteString(d.Object.Kind + " " + d.Object.Namespace + "/" + d.Object.Name + ": " + d.Message + "\n")
	}
	return b.String()
}

// From resources to a configuration Envoy's own schema accepts, with the
// policy of each route resolved and translated.
func TestEndToEnd(t *testing.T) {
	in := Input{
		Services: services,
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{
			route("shop", "cart", 0, []string{"shop.example.com"}, rule("cart", 8080, "/cart/"), rule("pay", 8443, "/pay")),
			route("blog", "posts", time.Hour, nil, rule("posts", 80)),
		},
	}
	res := Convert(in)
	if len(res.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics:\n%s", messages(res))
	}
	want := map[string][]string{"p80": {
		"shop.cart.r0-m0 shop.example.com /cart",
		"shop.cart.r1-m0 shop.example.com /pay",
		"blog.posts.r0-m0  /",
	}}
	if got := routeNames(res); !reflect.DeepEqual(got, want) {
		t.Errorf("routes %v, want %v", got, want)
	}
	if res.Gateway.Name != "infra.edge" {
		t.Errorf("gateway name %q", res.Gateway.Name)
	}
	b := res.Gateway.Listeners[0].Routes[0].Backend
	if b.Name != "shop.cart.8080" || !reflect.DeepEqual(b.Endpoints, []envoycfg.Endpoint{{Host: "10.96.0.10", Port: 8080}}) {
		t.Errorf("backend %+v", b)
	}

	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatalf("generated gateway refused: %v", err)
	}
	if len(out.Listeners) != 1 || len(out.Clusters) != 3 {
		t.Errorf("%d listeners, %d clusters", len(out.Listeners), len(out.Clusters))
	}

	wantAtt := []policy.Attachment{
		{Route: policy.ObjectRef{Namespace: "shop", Name: "cart"}, Gateway: policy.ObjectRef{Namespace: "infra", Name: "edge"}},
		{Route: policy.ObjectRef{Namespace: "blog", Name: "posts"}, Gateway: policy.ObjectRef{Namespace: "infra", Name: "edge"}},
	}
	if !reflect.DeepEqual(res.Attachments, wantAtt) {
		t.Errorf("attachments %v", res.Attachments)
	}
	if res.RouteOwner["shop.cart.r1-m0"] != (policy.ObjectRef{Namespace: "shop", Name: "cart"}) {
		t.Errorf("route owner %v", res.RouteOwner)
	}

	system := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "system"},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: "edge"},
			Mode:      ptr(v1alpha1.ModeBlock),
			Level:     ptr(v1alpha1.LevelStrict),
		},
	}
	site := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "blog", Name: "posts-log-only"},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "posts"},
			Mode:      ptr(v1alpha1.ModeObserve),
		},
	}
	effs, diags := policy.Resolve([]policy.Policy[policy.WAFSpec]{WAFPolicy(system), WAFPolicy(site)}, res.Attachments)
	if len(diags) != 0 {
		t.Fatalf("policy diagnostics: %v", diags)
	}
	cart, err := dataplane.FromPolicy(effs[0].Spec, nil)
	if err != nil || cart.Engine.Mode != dataplane.EngineBlock {
		t.Errorf("cart: %+v, %v", cart, err)
	}
	posts, err := dataplane.FromPolicy(effs[1].Spec, nil)
	if err != nil || posts.Engine.Mode != dataplane.EngineObserve || posts.Engine.Variables[0].Value != "2" {
		t.Errorf("posts: %+v, %v", posts, err)
	}
}

// The Gateway's owner decides which namespaces may publish through it.
func TestListenerAdmission(t *testing.T) {
	selector := gatewayv1.Listener{
		Name: "sel", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{
			From:     ptr(gatewayv1.NamespacesFromSelector),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"expose": "yes"}},
		}},
	}
	noSelector := selector
	noSelector.AllowedRoutes = &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: ptr(gatewayv1.NamespacesFromSelector)}}
	defaults := gatewayv1.Listener{Name: "d", Port: 80, Protocol: gatewayv1.HTTPProtocolType}
	otherKind := listener("k", 80, gatewayv1.NamespacesFromAll, "")
	otherKind.AllowedRoutes.Kinds = []gatewayv1.RouteGroupKind{{Kind: "GRPCRoute"}}

	labels := map[string]map[string]string{"shop": {"expose": "yes"}, "blog": {"expose": "no"}}
	cases := []struct {
		name     string
		listener gatewayv1.Listener
		ns       string
		want     bool
	}{
		{"same namespace by default", defaults, "infra", true},
		{"other namespace by default", defaults, "shop", false},
		{"explicit same", listener("s", 80, gatewayv1.NamespacesFromSame, ""), "shop", false},
		{"all", listener("a", 80, gatewayv1.NamespacesFromAll, ""), "shop", true},
		{"none", listener("n", 80, gatewayv1.NamespacesFromNone, ""), "infra", false},
		{"unknown value", listener("u", 80, gatewayv1.FromNamespaces("Everyone"), ""), "infra", false},
		{"selector matches", selector, "shop", true},
		{"selector does not match", selector, "blog", false},
		{"selector, namespace labels unknown", selector, "ghost", false},
		{"selector missing", noSelector, "shop", false},
		{"kind not admitted", otherKind, "shop", false},
	}
	for _, c := range cases {
		res := Convert(Input{Services: services,
			Gateway:         gateway(c.listener),
			Routes:          []*gatewayv1.HTTPRoute{route(c.ns, "r", 0, nil, rule("svc", 80))},
			NamespaceLabels: labels,
		})
		if got := len(res.Attachments) == 1; got != c.want {
			t.Errorf("%s: attached=%v, want %v\n%s", c.name, got, c.want, messages(res))
		}
		if !c.want && len(res.Diagnostics) == 0 {
			t.Errorf("%s: refused without a diagnostic", c.name)
		}
	}
}

func TestRouteMustReferToThisGateway(t *testing.T) {
	other := route("shop", "r", 0, nil, rule("svc", 80))
	other.Spec.ParentRefs[0].Name = "another"
	wrongNS := route("shop", "r2", 0, nil, rule("svc", 80))
	wrongNS.Spec.ParentRefs[0].Namespace = nil // defaults to the route's namespace
	wrongKind := route("shop", "r3", 0, nil, rule("svc", 80))
	wrongKind.Spec.ParentRefs[0].Kind = ptr(gatewayv1.Kind("Service"))
	wrongSection := route("shop", "r4", 0, nil, rule("svc", 80))
	wrongSection.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("https"))
	wrongPort := route("shop", "r5", 0, nil, rule("svc", 80))
	wrongPort.Spec.ParentRefs[0].Port = ptr(int32(8443))

	res := Convert(Input{Services: services,
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:  []*gatewayv1.HTTPRoute{other, wrongNS, wrongKind, wrongSection, wrongPort, nil},
	})
	if len(res.Attachments) != 0 || len(res.Gateway.Listeners[0].Routes) != 0 {
		t.Errorf("attached: %v", routeNames(res))
	}
	// Routes meant for another Gateway are none of this one's business; the
	// two that name this Gateway but no served listener must be told.
	msgs := messages(res)
	if len(res.Diagnostics) != 4 || !strings.Contains(msgs, "shop/r4: parent reference 0 names no listener") || !strings.Contains(msgs, "shop/r5: parent reference 0 names no listener") {
		t.Errorf("diagnostics:\n%s", msgs)
	}
	for _, name := range []string{"r4", "r5"} {
		if p := res.Parents[policy.ObjectRef{Namespace: "shop", Name: name}]; len(p) != 1 || p[0].Reason != "NoMatchingParent" {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if len(res.Parents) != 2 {
		t.Errorf("parents of routes for other Gateways: %+v", res.Parents)
	}
}

func TestHostnameIntersection(t *testing.T) {
	cases := []struct {
		listener string
		route    []string
		want     []string
		ok       bool
	}{
		{"", nil, []string{"*"}, true},
		{"", []string{"a.example.com"}, []string{"a.example.com"}, true},
		{"a.example.com", nil, []string{"a.example.com"}, true},
		{"a.example.com", []string{"a.example.com", "b.example.com"}, []string{"a.example.com"}, true},
		{"a.example.com", []string{"b.example.com"}, nil, false},
		{"*.example.com", []string{"a.example.com", "example.com", "a.other.com"}, []string{"a.example.com"}, true},
		{"a.example.com", []string{"*.example.com"}, []string{"a.example.com"}, true},
		{"*.example.com", []string{"*.a.example.com"}, []string{"*.a.example.com"}, true},
		{"*.a.example.com", []string{"*.example.com"}, []string{"*.a.example.com"}, true},
		{"*.example.com", []string{"*.example.com"}, []string{"*.example.com"}, true},
		// A suffix match must stop at a label boundary.
		{"*.example.com", []string{"evilexample.com"}, nil, false},
		{"example.com", []string{"*.example.com"}, nil, false},
	}
	for _, c := range cases {
		var lh *gatewayv1.Hostname
		if c.listener != "" {
			lh = ptr(gatewayv1.Hostname(c.listener))
		}
		var rh []gatewayv1.Hostname
		for _, h := range c.route {
			rh = append(rh, gatewayv1.Hostname(h))
		}
		got, ok := intersectHostnames(lh, rh)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("listener %q route %v: %v %v, want %v %v", c.listener, c.route, got, ok, c.want, c.ok)
		}
	}
}

// Two listeners on one port become one, and a route served under both keeps
// both hostnames.
func TestListenersSharingAPortAreMerged(t *testing.T) {
	res := Convert(Input{Services: services,
		Gateway: gateway(
			listener("shop", 80, gatewayv1.NamespacesFromAll, "shop.example.com"),
			listener("blog", 80, gatewayv1.NamespacesFromAll, "blog.example.com"),
			listener("alt", 8080, gatewayv1.NamespacesFromAll, ""),
		),
		Routes: []*gatewayv1.HTTPRoute{route("web", "site", 0, nil, rule("site", 80))},
	})
	want := map[string][]string{
		"p80":   {"web.site.r0-m0 blog.example.com,shop.example.com /"},
		"p8080": {"web.site.r0-m0  /"},
	}
	if got := routeNames(res); !reflect.DeepEqual(got, want) {
		t.Errorf("routes %v, want %v\n%s", got, want, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// A newer route must not be able to take over a host and path that an older
// route already serves, nor take the Gateway down by trying.
func TestOlderRouteKeepsItsHostAndPath(t *testing.T) {
	victim := route("shop", "pay", 0, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	thief := route("evil", "pay", time.Hour, []string{"shop.example.com", "evil.example.com"}, rule("steal", 80, "/pay"))
	for _, order := range [][]*gatewayv1.HTTPRoute{{victim, thief}, {thief, victim}} {
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: order})
		want := map[string][]string{"p80": {
			"shop.pay.r0-m0 shop.example.com /pay",
			"evil.pay.r0-m0 evil.example.com /pay",
		}}
		if got := routeNames(res); !reflect.DeepEqual(got, want) {
			t.Errorf("routes %v, want %v", got, want)
		}
		// Reported, without telling one owner what another owner's route
		// is called.
		if !strings.Contains(messages(res), "evil/pay: rule 0 match 0: host \"shop.example.com\" with the same match on port 80 already belongs to an older route") {
			t.Errorf("conflict not reported:\n%s", messages(res))
		}
		if strings.Contains(messages(res), "shop.pay") {
			t.Errorf("another namespace's route is named:\n%s", messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("generated gateway refused: %v", err)
		}
	}
}

// A route with a rule that cannot be served as written is left out as a
// whole: serving its other rules would hand the unserved rule's requests to
// them. Other routes are unaffected.
func TestRouteWithUnservableRuleIsLeftOutWhole(t *testing.T) {
	good := rule("svc", 80, "/ok")
	mut := func(f func(*gatewayv1.HTTPRouteRule)) gatewayv1.HTTPRouteRule {
		r := rule("svc", 80, "/x")
		f(&r)
		return r
	}
	cases := map[string]gatewayv1.HTTPRouteRule{
		"filter": mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{{}} }),
		"timeouts": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Timeouts = &gatewayv1.HTTPRouteTimeouts{Request: ptr(gatewayv1.Duration("1s")), BackendRequest: ptr(gatewayv1.Duration("2s"))}
		}),
		"retry 4xx": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Retry = &gatewayv1.HTTPRouteRetry{Codes: []gatewayv1.HTTPRouteRetryStatusCode{429}}
		}),
		"session": mut(func(r *gatewayv1.HTTPRouteRule) { r.SessionPersistence = &gatewayv1.SessionPersistence{} }),
		"17 backends": mut(func(r *gatewayv1.HTTPRouteRule) {
			for len(r.BackendRefs) <= envoycfg.MaxBackendsPerRoute {
				r.BackendRefs = append(r.BackendRefs, r.BackendRefs[0])
			}
		}),
		"backend filter": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{{}} }),
		"header match":   mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].Headers = []gatewayv1.HTTPHeaderMatch{{}} }),
		"query match":    mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].QueryParams = []gatewayv1.HTTPQueryParamMatch{{}} }),
		"regex path":     mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].Path.Type = ptr(gatewayv1.PathMatchRegularExpression) }),
		"escaped path":   mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].Path.Value = ptr("/a%2Fb") }),
		"dot segments":   mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].Path.Value = ptr("/a/../b") }),
		"double slash":   mut(func(r *gatewayv1.HTTPRouteRule) { r.Matches[0].Path.Value = ptr("//") }),
	}
	for name, bad := range cases {
		res := Convert(Input{Services: services,
			Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			Routes: []*gatewayv1.HTTPRoute{
				route("shop", "r", 0, nil, bad, good),
				route("blog", "posts", 0, nil, rule("posts", 80)),
			},
		})
		want := map[string][]string{"p80": {"blog.posts.r0-m0  /"}}
		if got := routeNames(res); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: routes %v, want only the other route", name, got)
		}
		if !strings.Contains(messages(res), "shop/r: the route is not served") {
			t.Errorf("%s: left out without saying so:\n%s", name, messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%s: one bad rule broke the gateway: %v", name, err)
		}
	}
}

// A rule whose backends are invalid keeps its path and answers 500, as
// Gateway API asks; left out, its requests would fall to a broader route,
// here another namespace's. The route's other rules are served.
func TestRuleWithInvalidBackendAnswers500(t *testing.T) {
	good := rule("svc", 80, "/ok")
	mut := func(f func(*gatewayv1.HTTPRouteRule)) gatewayv1.HTTPRouteRule {
		r := rule("svc", 80, "/x")
		f(&r)
		return r
	}
	cases := map[string]gatewayv1.HTTPRouteRule{
		"no backend": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs = nil }),
		// With a valid one beside it, only the invalid one's share answers
		// 500 (TestPartiallyInvalidRule), unless the valid one has weight 0.
		"second backend missing, first weight 0": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.BackendRefs[0].Weight = ptr(int32(0))
			r.BackendRefs = append(r.BackendRefs, backendRef("nope", 80)...)
		}),
		"backend group":   mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Group = ptr(gatewayv1.Group("example.com")) }),
		"backend kind":    mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Kind = ptr(gatewayv1.Kind("Bucket")) }),
		"other namespace": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Namespace = ptr(gatewayv1.Namespace("kube-system")) }),
		"no port":         mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Port = nil }),
		"port range":      mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Port = ptr(int32(0)) }),
		"bad service":     mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "Svc_1" }),
		"dotted service":  mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "pay.shop" }),
		"missing service": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "nope" }),
		"external name":   mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "alias" }),
		"headless":        mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "headless" }),
		"no cluster ip":   mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "no-ip" }),
		"ip is a name":    mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "named" }),
		"metadata ip":     mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Name = "metadata" }),
		"undeclared port": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Port = ptr(int32(9999)) }),
	}
	for name, bad := range cases {
		res := Convert(Input{Services: services,
			Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			Routes: []*gatewayv1.HTTPRoute{
				route("shop", "r", 0, nil, bad, good),
				route("blog", "posts", 0, nil, rule("posts", 80)),
			},
		})
		want := map[string][]string{"p80": {"blog.posts.r0-m0  /", "shop.r.r0-m0  /x", "shop.r.r1-m0  /ok"}}
		if got := routeNames(res); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: routes %v, want %v\n%s", name, got, want, messages(res))
		}
		for _, l := range res.Gateway.Listeners {
			for _, r := range l.Routes {
				if r.Name == "shop.r.r0-m0" && (!r.NoBackend || r.Backend.Name != "" || len(r.Split) != 0) {
					t.Errorf("%s: %+v", name, r)
				}
			}
		}
		if !strings.Contains(messages(res), "shop/r: rule 0 answers 500") {
			t.Errorf("%s: not reported:\n%s", name, messages(res))
		}
		reason := "BackendNotFound"
		switch name {
		case "no backend":
			reason = ""
		case "other namespace":
			reason = "RefNotPermitted"
		case "backend group", "backend kind":
			reason = "InvalidKind"
		}
		if got := res.UnresolvedRefs[policy.ObjectRef{Namespace: "shop", Name: "r"}]; got != reason {
			t.Errorf("%s: reason %q, want %q", name, got, reason)
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%s: one bad rule broke the gateway: %v", name, err)
		}
	}
}

func TestUnsupportedListenersAreReported(t *testing.T) {
	https := listener("https", 443, gatewayv1.NamespacesFromAll, "")
	https.Protocol = gatewayv1.HTTPSProtocolType
	tls := listener("tls", 8443, gatewayv1.NamespacesFromAll, "")
	tls.TLS = &gatewayv1.ListenerTLSConfig{}
	res := Convert(Input{Services: services,
		Gateway: gateway(https, tls, listener("bad-port", 0, gatewayv1.NamespacesFromAll, ""), listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:  []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("svc", 80))},
	})
	if len(res.Gateway.Listeners) != 1 || res.Gateway.Listeners[0].Port != 80 {
		t.Errorf("listeners %+v", res.Gateway.Listeners)
	}
	if len(res.Diagnostics) != 3 {
		t.Errorf("diagnostics:\n%s", messages(res))
	}
}

// One owner's pile of broken rules must not use up the report: the
// refusal of another owner's route still has to be in it.
func TestDiagnosticsAreBoundedPerObjectAndEscaped(t *testing.T) {
	var rules []gatewayv1.HTTPRouteRule
	for range 16 {
		rules = append(rules, rule("svc", 80, "/bad\npath"+strings.Repeat("z", 300)))
	}
	noisy := route("shop", "noisy", 0, nil, rules...)
	weird := route("shop", "Bad\nName", 0, nil, rule("nope", 80))
	refused := route("blog", "quiet", time.Hour, nil, rule("svc", 80))
	res := Convert(Input{
		Services: services,
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""), listener("same", 8080, gatewayv1.NamespacesFromSame, "")),
		Routes:   []*gatewayv1.HTTPRoute{noisy, weird, refused},
	})
	perObject := map[Object]int{}
	for _, d := range res.Diagnostics {
		perObject[d.Object]++
		if len(d.Message) > 2048 || strings.Contains(d.Message, "\n") {
			t.Errorf("message unbounded or unescaped: %d bytes", len(d.Message))
		}
		if strings.Contains(d.Object.Name, "\n") || strings.Contains(d.Object.Namespace, "\n") {
			t.Errorf("object name not escaped: %q", d.Object.Name)
		}
	}
	// Five details, the note that more were omitted, and the verdict, which
	// must survive the limit: it is the one line the owner has to see.
	if n := perObject[Object{Kind: "HTTPRoute", Namespace: "shop", Name: "noisy"}]; n != maxDiagnosticsPerObject+2 {
		t.Errorf("%d diagnostics for the noisy route", n)
	}
	if !strings.Contains(messages(res), "shop/noisy: the route is not served") {
		t.Errorf("the verdict was crowded out:\n%s", messages(res))
	}
	if !strings.Contains(messages(res), `blog/quiet: listener "same" does not admit this route`) {
		t.Errorf("another owner's refusal is missing:\n%s", messages(res))
	}
}

// Listeners sharing a port are isolated: a route admitted by a broad
// listener must not publish under a hostname whose own listener refuses it.
func TestListenersOnOnePortAreIsolated(t *testing.T) {
	gw := gateway(
		listener("public", 80, gatewayv1.NamespacesFromAll, ""),
		listener("wild", 80, gatewayv1.NamespacesFromAll, "*.example.com"),
		listener("admin", 80, gatewayv1.NamespacesFromSame, "admin.example.com"),
	)
	exact := route("evil", "exact", time.Hour, []string{"admin.example.com"}, rule("steal", 80, "/login"))
	wildcard := route("evil", "wild", time.Hour, []string{"*.example.com"}, rule("steal", 80, "/w"))
	any := route("evil", "any", time.Hour, nil, rule("steal", 80, "/a"))
	admin := route("infra", "admin", 0, nil, rule("svc", 80))
	// Only on its own listener: otherwise, being older, it would hold the
	// broad hostnames for its namespace and keep the others out, which is
	// hostname ownership, tested on its own.
	admin.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("admin"))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{exact, wildcard, any, admin}})

	if _, served := res.RouteOwner["evil.exact.r0-m0"]; served {
		t.Errorf("a route refused by the admin listener serves its hostname:\n%v", routeNames(res))
	}
	if !strings.Contains(messages(res), `evil/exact: hostname "admin.example.com" on port 80 belongs to the listener for "admin.example.com"`) {
		t.Errorf("not reported:\n%s", messages(res))
	}

	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatalf("generated gateway refused: %v", err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := out.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, vh := range hcm.GetRouteConfig().VirtualHosts {
		got[vh.Name] = []string{}
		for _, r := range vh.Routes {
			if strings.HasPrefix(r.Name, "mxwaf-guard-") {
				continue
			}
			got[vh.Name] = append(got[vh.Name], r.Name)
		}
	}
	want := map[string][]string{
		// Only the route the admin listener admits; neither the wildcard
		// nor the any-host route reaches in.
		"admin.example.com": {"infra.admin.r0-m0"},
		"*.example.com":     {"evil.any.r0-m0", "evil.wild.r0-m0"},
		"*":                 {"evil.any.r0-m0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts %v, want %v", got, want)
	}
}

// A reserved hostname keeps its own virtual host even when nothing serves
// it, so a request for it gets 404 rather than the any-host route.
func TestReservedHostnameWithoutRoutesStillShadows(t *testing.T) {
	gw := gateway(
		listener("public", 80, gatewayv1.NamespacesFromAll, ""),
		listener("admin", 80, gatewayv1.NamespacesFromSame, "admin.example.com"),
	)
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("evil", "any", 0, nil, rule("steal", 80))}})
	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatalf("generated gateway refused: %v", err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := out.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	for _, vh := range hcm.GetRouteConfig().VirtualHosts {
		if vh.Name == "admin.example.com" {
			for _, r := range vh.Routes {
				if !strings.HasPrefix(r.Name, "mxwaf-guard-") {
					t.Errorf("reserved host serves %s", r.Name)
				}
			}
			return
		}
	}
	t.Error("no virtual host for the reserved hostname")
}

// One namespace cannot push the Gateway over the limit at which it would be
// refused as a whole; its newest routes are cut instead.
func TestRouteQuota(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	for i := range 40 {
		var prefixes []string
		for j := range 64 {
			prefixes = append(prefixes, "/p"+strconv.Itoa(i)+"-"+strconv.Itoa(j))
		}
		routes = append(routes, route("evil", "flood"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rule("svc", 80, prefixes...)))
	}
	victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	res := Convert(Input{
		Services: services,
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:   append(routes, victim),
	})
	// A route that does not fit is left out whole: 31 routes of 64 rules
	// fit into 2000, the 32nd would be cut in the middle.
	perRoute := map[policy.ObjectRef]int{}
	for name, owner := range res.RouteOwner {
		if strings.HasPrefix(name, "evil.") {
			perRoute[owner]++
		}
	}
	if len(perRoute) != 31 {
		t.Errorf("%d routes of the flooding namespace served, want 31", len(perRoute))
	}
	for owner, n := range perRoute {
		if n != 64 {
			t.Errorf("%v is served in part: %d of 64 matches", owner, n)
		}
	}
	if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok {
		t.Error("the other namespace's newer route was crowded out")
	}
	if !strings.Contains(messages(res), "route quota is used up") {
		t.Error("the cut is not reported")
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// A route attached through a broad and a wildcard listener keeps serving the
// subdomains under the wildcard after someone else adds a route for one of
// them; a newcomer must not be able to switch an established route off.
func TestWildcardRouteSurvivesAnotherRoutesExactHost(t *testing.T) {
	gw := gateway(
		listener("public", 80, gatewayv1.NamespacesFromAll, ""),
		listener("wild", 80, gatewayv1.NamespacesFromAll, "*.example.com"),
	)
	a := route("web", "site", 0, nil, rule("site", 80))
	b := route("shop", "pay", time.Hour, []string{"b.example.com"}, rule("pay", 80, "/api"))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{a, b}})
	if len(res.Diagnostics) != 0 {
		t.Errorf("a route served through its own listener must not be reported:\n%s", messages(res))
	}
	got := virtualHosts(t, res)
	want := map[string][]string{
		"*":             {"web.site.r0-m0"},
		"*.example.com": {"web.site.r0-m0"},
		"b.example.com": {"shop.pay.r0-m0", "web.site.r0-m0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts %v, want %v", got, want)
	}
}

// A listener that is not served still holds its hostname.
func TestUnservedListenerStillReservesItsHostname(t *testing.T) {
	admin := listener("admin", 80, gatewayv1.NamespacesFromSame, "admin.example.com")
	admin.TLS = &gatewayv1.ListenerTLSConfig{}
	gw := gateway(listener("public", 80, gatewayv1.NamespacesFromAll, ""), admin)
	exact := route("evil", "exact", 0, []string{"admin.example.com"}, rule("steal", 80))
	any := route("evil", "any", 0, nil, rule("steal", 80, "/a"))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{exact, any}})
	got := virtualHosts(t, res)
	want := map[string][]string{"*": {"evil.any.r0-m0"}, "admin.example.com": {}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts %v, want %v\n%s", got, want, messages(res))
	}
}

// Two listeners with the same port and hostname disagree about who is
// admitted; the looser one must not win.
func TestTwinListenersAreNotServed(t *testing.T) {
	gw := gateway(
		listener("strict", 80, gatewayv1.NamespacesFromSame, "a.example.com"),
		listener("loose", 80, gatewayv1.NamespacesFromAll, "a.example.com"),
		listener("public", 80, gatewayv1.NamespacesFromAll, ""),
	)
	r := route("evil", "r", 0, []string{"a.example.com"}, rule("steal", 80))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{r}})
	if len(res.RouteOwner) != 0 {
		t.Errorf("served: %v", routeNames(res))
	}
	if n := strings.Count(messages(res), "neither is served"); n != 2 {
		t.Errorf("%d twin diagnostics:\n%s", n, messages(res))
	}
}

// One namespace cannot use up the Gateway's hostname budget.
func TestHostnameQuotaPerNamespace(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	// 15 hostnames each: 2000 is not a multiple, so a route cut in the
	// middle would show.
	for i := range 200 {
		var hosts []string
		for j := range 15 {
			hosts = append(hosts, "h"+strconv.Itoa(i)+"-"+strconv.Itoa(j)+".example.com")
		}
		routes = append(routes, route("evil", "flood"+strconv.Itoa(i), time.Duration(i)*time.Second, hosts, rule("svc", 80)))
	}
	victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80))
	res := Convert(Input{
		Services: services,
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:   append(routes, victim),
	})
	n := 0
	for _, r := range res.Gateway.Listeners[0].Routes {
		if strings.HasPrefix(r.Name, "evil.") {
			n += len(r.Hostnames)
			if len(r.Hostnames) != 15 {
				t.Errorf("route %s is served under %d of its 15 hostnames", r.Name, len(r.Hostnames))
			}
		}
	}
	if want := maxHostnamesPerNamespace / 15 * 15; n != want {
		t.Errorf("%d hostnames for the flooding namespace, want %d", n, want)
	}
	if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok {
		t.Error("the other namespace's newer route was crowded out")
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// Wildcard routes are repeated in every virtual host they cover, so their
// number times the number of hostnames is bounded; the Gateway must stay
// acceptable to the generator whatever is thrown at it.
func TestWildcardTimesHostnameBudget(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	svcs := map[policy.ObjectRef]Service{}
	for i := range 3 {
		k, v := svc("ns"+strconv.Itoa(i), "svc", "10.96.1."+strconv.Itoa(i+1), 80)
		svcs[k] = v
	}
	for i := range 30 {
		var prefixes []string
		for j := range 60 {
			prefixes = append(prefixes, "/p"+strconv.Itoa(i)+"-"+strconv.Itoa(j))
		}
		// One namespace: the any-host pattern belongs to whichever is first.
		routes = append(routes, route("ns0", "any"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rule("svc", 80, prefixes...)))
	}
	for i := range 300 {
		var hosts []string
		for j := range 16 {
			hosts = append(hosts, "h"+strconv.Itoa(i)+"-"+strconv.Itoa(j)+".example.com")
		}
		routes = append(routes, route("ns"+strconv.Itoa(i%3), "host"+strconv.Itoa(i), time.Hour+time.Duration(i)*time.Second, hosts, rule("svc", 80)))
	}
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: routes})
	broad, domains := 0, map[string]bool{"*": true}
	for _, r := range res.Gateway.Listeners[0].Routes {
		if len(r.Hostnames) == 0 {
			broad++
		}
		for _, h := range r.Hostnames {
			domains[h] = true
		}
	}
	if broad != 1800 || broad*len(domains) > envoycfg.MaxRouteEntries {
		t.Errorf("%d any-host routes x %d hostnames", broad, len(domains))
	}
	if !strings.Contains(messages(res), "the route table of port 80 is full") {
		t.Error("the cut is not reported")
	}
	if problems := res.Gateway.Validate(); len(problems) != 0 {
		t.Errorf("the generator would refuse the gateway: %v", problems)
	}
}

// One namespace full of broken routes must not use up the whole report.
func TestDiagnosticsAreBoundedPerNamespace(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	for i := range 600 {
		routes = append(routes, route("evil", "broken"+strconv.Itoa(i), 0, nil, rule("nope", 80)))
	}
	routes = append(routes, route("shop", "broken", time.Hour, nil, rule("nope", 80)))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: routes})
	n := 0
	for _, d := range res.Diagnostics {
		if d.Object.Namespace == "evil" || d.Object.Kind == "Namespace" && d.Object.Name == "evil" {
			n++
		}
	}
	if n != maxDiagnosticsPerNamespace+1 {
		t.Errorf("%d diagnostics for the noisy namespace", n)
	}
	if !strings.Contains(messages(res), "HTTPRoute shop/broken:") {
		t.Errorf("another namespace's diagnostics were crowded out")
	}
}

func TestInvalidGatewayNameServesNothing(t *testing.T) {
	gw := gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))
	gw.Name = strings.Repeat("a", 250)
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("svc", 80))}})
	if len(res.Gateway.Listeners) != 0 || len(res.Diagnostics) != 1 {
		t.Errorf("listeners %v, diagnostics %v", res.Gateway.Listeners, res.Diagnostics)
	}
}

// A listener left out for another reason still holds its hostname, so its
// twin on the same port must not serve that hostname either.
func TestTwinOfAnUnservedListenerIsNotServed(t *testing.T) {
	strict := listener("strict", 80, gatewayv1.NamespacesFromSame, "admin.example.com")
	strict.TLS = &gatewayv1.ListenerTLSConfig{}
	gw := gateway(strict, listener("loose", 80, gatewayv1.NamespacesFromAll, "admin.example.com"))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("evil", "r", 0, nil, rule("steal", 80))}})
	if len(res.RouteOwner) != 0 {
		t.Errorf("served: %v", routeNames(res))
	}
	if !strings.Contains(messages(res), `listener "loose": another listener has the same port and hostname`) {
		t.Errorf("not reported:\n%s", messages(res))
	}
}

func TestDuplicateListenerNamesAreNotServed(t *testing.T) {
	gw := gateway(
		listener("http", 80, gatewayv1.NamespacesFromAll, "a.example.com"),
		listener("http", 80, gatewayv1.NamespacesFromAll, "b.example.com"),
	)
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("svc", 80))}})
	if len(res.RouteOwner) != 0 || strings.Count(messages(res), "used more than once") != 2 {
		t.Errorf("served %v\n%s", routeNames(res), messages(res))
	}
}

// One route attached through many listeners gets every one of their
// hostnames; the hostnames it is kept out of do not eat into that.
func TestRouteAcrossManyListenersKeepsAllHostnames(t *testing.T) {
	ls := []gatewayv1.Listener{listener("any", 80, gatewayv1.NamespacesFromAll, "")}
	for i := range 40 {
		ls = append(ls, listener("l"+strconv.Itoa(i), 80, gatewayv1.NamespacesFromAll, "h"+strconv.Itoa(i)+".example.com"))
	}
	res := Convert(Input{Services: services, Gateway: gateway(ls...), Routes: []*gatewayv1.HTTPRoute{route("web", "site", 0, nil, rule("site", 80))}})
	if len(res.Diagnostics) != 0 {
		t.Fatalf("diagnostics:\n%s", messages(res))
	}
	for host, routes := range virtualHosts(t, res) {
		if len(routes) != 1 {
			t.Errorf("%s: %v", host, routes)
		}
	}
	if n := len(res.Gateway.Listeners[0].Routes[0].Hostnames); n != 41 {
		t.Errorf("%d hostnames, want 41", n)
	}
}

// Running out of quota must not leave a route served in part: the rules cut
// off would be answered by the route's broader ones.
func TestRouteOverQuotaIsLeftOutWhole(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	var prefixes []string
	for j := range 1999 {
		prefixes = append(prefixes, "/f"+strconv.Itoa(j))
	}
	for i := 0; i < len(prefixes); i += 50 {
		routes = append(routes, route("shop", "fill"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rule("svc", 80, prefixes[i:min(i+50, len(prefixes))]...)))
	}
	late := route("shop", "late", 24*time.Hour, nil, rule("cart", 8080, "/"), rule("pay", 8443, "/pay"))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, late)})
	for name := range res.RouteOwner {
		if strings.HasPrefix(name, "shop.late.") {
			t.Errorf("%s is served although the route does not fit", name)
		}
	}
	if len(res.RouteOwner) != 1999 {
		t.Errorf("%d routes served, want the 1999 that fit", len(res.RouteOwner))
	}
	if !strings.Contains(messages(res), "shop/late: the route is not served: the gateway's or the namespace's route quota is used up") {
		t.Errorf("not reported:\n%s", messages(res))
	}
	// Its own reason, not one of the listeners': nothing in allowedRoutes
	// keeps it out. Not counted as attached either.
	if p := res.Parents[policy.ObjectRef{Namespace: "shop", Name: "late"}]; len(p) != 1 || p[0].Reason != string(RouteReasonQuotaExceeded) {
		t.Errorf("parents %+v", p)
	}
	if n := listenerOf(t, res, "http").AttachedRoutes; n != int32(len(routes)) {
		t.Errorf("attached %d, want %d", n, len(routes))
	}
	for _, a := range res.Attachments {
		if a.Route.Name == "late" {
			t.Error("the route left out is still listed as attached")
		}
	}
	// What the route had taken is free again for a route that fits.
	fits := route("shop", "fits", 48*time.Hour, nil, rule("pay", 8443, "/pay"))
	res = Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, late, fits)})
	if _, ok := res.RouteOwner["shop.fits.r0-m0"]; !ok {
		t.Errorf("a later route that fits is not served:\n%s", messages(res))
	}
	if problems := res.Gateway.Validate(); len(problems) != 0 {
		t.Errorf("the generator would refuse the gateway: %v", problems)
	}
}

// A route that is rolled back must leave no trace: the result has to be the
// one the conversion gives when the route is not there at all. This covers
// every counter and list the rollback has to restore, on several ports and
// with exclusions in play.
func TestRolledBackRouteLeavesNoTrace(t *testing.T) {
	gw := gateway(
		listener("any", 80, gatewayv1.NamespacesFromAll, ""),
		listener("wild", 80, gatewayv1.NamespacesFromAll, "*.example.com"),
		listener("admin", 80, gatewayv1.NamespacesFromSame, "admin.example.com"),
		listener("alt", 8080, gatewayv1.NamespacesFromAll, ""),
	)
	var base []*gatewayv1.HTTPRoute
	for i := range 39 {
		var prefixes []string
		for j := range 50 {
			prefixes = append(prefixes, "/f"+strconv.Itoa(i)+"-"+strconv.Itoa(j))
		}
		fill := route("shop", "fill"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rule("svc", 80, prefixes...))
		fill.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("any"))
		base = append(base, fill)
	}
	base = append(base, route("blog", "posts", time.Minute, []string{"blog.example.com"}, rule("posts", 80)))
	// 1950 of the namespace's 2000 routes are taken. This one needs two per
	// match, one on each port, and is cut part-way through, having already
	// added routes, hostnames, exclusions and claims on both ports.
	var prefixes []string
	for j := range 60 {
		prefixes = append(prefixes, "/late"+strconv.Itoa(j))
	}
	late := route("shop", "late", 24*time.Hour, []string{"*.example.com", "new.example.org"}, rule("pay", 8443, prefixes...))
	after := route("blog", "after", 48*time.Hour, []string{"new.example.org"}, rule("svc", 80, "/late0"))

	with := Convert(Input{Services: services, Gateway: gw, Routes: append(append([]*gatewayv1.HTTPRoute{}, base...), late, after)})
	without := Convert(Input{Services: services, Gateway: gw, Routes: append(append([]*gatewayv1.HTTPRoute{}, base...), after)})
	if !strings.Contains(messages(with), "shop/late: the route is not served") {
		t.Fatalf("the route was expected to be over quota:\n%s", messages(with))
	}
	if !reflect.DeepEqual(with.Gateway, without.Gateway) {
		t.Errorf("the generated gateway differs from the one without the route")
	}
	if !reflect.DeepEqual(with.Attachments, without.Attachments) || !reflect.DeepEqual(with.RouteOwner, without.RouteOwner) {
		t.Errorf("attachments or owners differ from the conversion without the route")
	}
	if problems := with.Gateway.Validate(); len(problems) != 0 {
		t.Errorf("the generator would refuse the gateway: %v", problems)
	}
}

// Names Kubernetes allows must be accepted end to end, including labels with
// runs of hyphens such as internationalised hostnames.
func TestNamesWithHyphenRuns(t *testing.T) {
	gw := gateway(
		listener("http", 80, gatewayv1.NamespacesFromAll, ""),
		listener("idn", 80, gatewayv1.NamespacesFromAll, "xn--caf-dma.example.com"),
	)
	gw.Name = "edge--1"
	svcs := map[policy.ObjectRef]Service{}
	k, v := svc("team--a", "my--svc", "10.96.2.1", 80)
	svcs[k] = v
	r := route("team--a", "r", 0, nil, rule("my--svc", 80))
	r.Spec.ParentRefs[0].Name = "edge--1"
	res := Convert(Input{Services: svcs, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{r}})
	if len(res.Diagnostics) != 0 {
		t.Fatalf("diagnostics:\n%s", messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// Within one namespace the owner is told which of its own routes holds the
// host and path.
func TestConflictWithinANamespaceNamesTheRoute(t *testing.T) {
	a := route("shop", "first", 0, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	b := route("shop", "second", time.Hour, []string{"shop.example.com"}, rule("cart", 8080, "/pay"))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{a, b}})
	if !strings.Contains(messages(res), "shop/second: rule 0 match 0: host \"shop.example.com\" with the same match on port 80 already belongs to route first") {
		t.Errorf("diagnostics:\n%s", messages(res))
	}
}

// Exact hostnames fill the route table as well as wildcards do, and one
// namespace gets only a share of it.
func TestRouteTableSharePerNamespace(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	for i := range 700 {
		var hosts []string
		for j := range 64 {
			hosts = append(hosts, "h"+strconv.Itoa((i*64+j)%1500)+".example.com")
		}
		routes = append(routes, route("evil", "flood"+strconv.Itoa(i), time.Duration(i)*time.Second, hosts, rule("svc", 80, "/p"+strconv.Itoa(i))))
	}
	victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, victim)})
	entries := 0
	for _, r := range res.Gateway.Listeners[0].Routes {
		if strings.HasPrefix(r.Name, "evil.") {
			entries += len(r.Hostnames)
			if len(r.Hostnames) != 64 {
				t.Errorf("%s is served under %d of its 64 hostnames", r.Name, len(r.Hostnames))
			}
		}
	}
	if entries != maxEntriesPerNamespace {
		t.Errorf("%d route table entries for the flooding namespace, want %d", entries, maxEntriesPerNamespace)
	}
	if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok {
		t.Error("the other namespace's newer route was crowded out")
	}
	if !strings.Contains(messages(res), "the namespace's share of the route table is used up") {
		t.Error("the cut is not reported")
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// A route whose namespace and name are both as long as Kubernetes allows is
// served under a shortened generated name, not refused for its length.
func TestLongNamesAreServed(t *testing.T) {
	ns := strings.Repeat("n", 63)
	label := strings.Repeat("r", 61)
	name := label + "." + label + "." + label // 185 bytes
	gw := gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))
	gw.Name = strings.Repeat(strings.Repeat("g", 49)+".", 4) + strings.Repeat("g", 49) // 249 bytes
	svcs := map[policy.ObjectRef]Service{}
	k, v := svc(ns, "svc", "10.96.3.1", 80)
	svcs[k] = v
	a := route(ns, name, 0, nil, rule("svc", 80, "/a"))
	b := route(ns, name+"x", 0, nil, rule("svc", 80, "/b"))
	for _, r := range []*gatewayv1.HTTPRoute{a, b} {
		r.Spec.ParentRefs[0].Name = gatewayv1.ObjectName(gw.Name)
	}
	res := Convert(Input{Services: svcs, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{a, b}})
	if len(res.Diagnostics) != 0 {
		t.Fatalf("diagnostics:\n%s", messages(res))
	}
	if len(res.RouteOwner) != 2 {
		t.Errorf("two long-named routes share a generated name: %v", res.RouteOwner)
	}
	for generated, owner := range res.RouteOwner {
		if len(generated) > 253 || owner.Namespace != ns {
			t.Errorf("generated name of %d bytes for %v", len(generated), owner)
		}
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

func TestOversizedObjectsAreRefused(t *testing.T) {
	var manyRules []gatewayv1.HTTPRouteRule
	for i := range maxRulesPerRoute + 1 {
		manyRules = append(manyRules, rule("svc", 80, "/r"+strconv.Itoa(i)))
	}
	var manyPrefixes []string
	for i := range maxMatchesPerRule + 1 {
		manyPrefixes = append(manyPrefixes, "/m"+strconv.Itoa(i))
	}
	manyParents := route("shop", "parents", 0, nil, rule("svc", 80))
	for range maxParentRefs {
		manyParents.Spec.ParentRefs = append(manyParents.Spec.ParentRefs, manyParents.Spec.ParentRefs[0])
	}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{
		route("shop", "rules", 0, nil, manyRules...),
		route("shop", "matches", 0, nil, rule("svc", 80, manyPrefixes...)),
		manyParents,
	}})
	if len(res.RouteOwner) != 0 || strings.Count(messages(res), "the route is not served: more parent references, rules or matches") != 3 {
		t.Errorf("served %d\n%s", len(res.RouteOwner), messages(res))
	}

	var ls []gatewayv1.Listener
	for i := range maxListeners + 1 {
		ls = append(ls, listener("l"+strconv.Itoa(i), int32(8000+i), gatewayv1.NamespacesFromAll, ""))
	}
	res = Convert(Input{Services: services, Gateway: gateway(ls...)})
	if len(res.Gateway.Listeners) != 0 || len(res.Diagnostics) != 1 {
		t.Errorf("%d listeners, diagnostics:\n%s", len(res.Gateway.Listeners), messages(res))
	}
}

// The Gateway's own messages get through however much the routes report.
func TestGatewayDiagnosticsAreNotCrowdedOut(t *testing.T) {
	var routes []*gatewayv1.HTTPRoute
	svcs := map[policy.ObjectRef]Service{}
	for n := range 60 {
		for i := range 40 {
			routes = append(routes, route("ns"+strconv.Itoa(n), "broken"+strconv.Itoa(i), 0, nil, rule("nope", 80)))
		}
	}
	https := listener("https", 443, gatewayv1.NamespacesFromAll, "")
	https.Protocol = gatewayv1.HTTPSProtocolType
	// Routes first, so that the report is full before the listener's turn
	// would come if messages were charged in order of appearance.
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""), https), Routes: routes})
	if !strings.Contains(messages(res), `Gateway infra/edge: listener "https": an HTTPS listener needs certificateRefs`) {
		t.Error("the Gateway's own diagnostic is missing")
	}
	if len(res.Diagnostics) > maxDiagnostics+10 {
		t.Errorf("%d diagnostics", len(res.Diagnostics))
	}
}

// A duplicate listener name is refused even when one of the pair was already
// left out for another reason.
func TestDuplicateListenerNameWithOneLeftOut(t *testing.T) {
	gw := gateway(
		listener("http", 0, gatewayv1.NamespacesFromAll, ""),
		listener("http", 80, gatewayv1.NamespacesFromAll, ""),
	)
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("svc", 80))}})
	if len(res.RouteOwner) != 0 {
		t.Errorf("served: %v\n%s", routeNames(res), messages(res))
	}
}

func TestNamespaceWithDotsIsRefused(t *testing.T) {
	// "a.b" + "c" and "a" + "b.c" would otherwise produce the same route name.
	r := route("a.b", "c", 0, nil, rule("svc", 80))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{r}})
	if len(res.Attachments) != 0 || len(res.Diagnostics) == 0 {
		t.Errorf("attachments %v, diagnostics %v", res.Attachments, res.Diagnostics)
	}
}

// Without a timestamp a route has no claim to being the older one.
func TestRouteWithoutTimestampDoesNotOutrankDatedOne(t *testing.T) {
	dated := route("shop", "pay", time.Hour, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	undated := route("evil", "pay", 0, []string{"shop.example.com"}, rule("steal", 80, "/pay"))
	undated.CreationTimestamp = metav1.Time{}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{undated, dated}})
	if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok || len(res.RouteOwner) != 1 {
		t.Errorf("owners %v", res.RouteOwner)
	}
}

func TestWAFPolicyConversion(t *testing.T) {
	created := metav1.NewTime(t0)
	p := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "pay", CreationTimestamp: created},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef:        v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "pay"},
			Mode:             ptr(v1alpha1.ModeBlock),
			Level:            ptr(v1alpha1.LevelStrict),
			OnEngineError:    ptr(v1alpha1.FailureDeny),
			MaxBodyBytes:     ptr(int64(1 << 20)),
			InspectBodyBytes: ptr(int64(64 << 10)),
			OverInspectLimit: ptr(v1alpha1.OverLimitInspectPrefix),
			Semantic:         ptr(v1alpha1.SemanticBlock),
			UnparsedBody:     ptr(v1alpha1.UnparsedBlock),
			MalformedBody:    ptr(v1alpha1.ReadFailureBlock),
			RawScan:          ptr(v1alpha1.RawScanOff),
			ExcludedRules:    []int64{942100},
			ExcludedTargets:  []v1alpha1.ExcludedTarget{{Rule: 941100, Target: "ARGS:html"}},
			ExcludedSemantic: []v1alpha1.SemanticExclusion{{Kind: "xss", Target: "ARGS:html"}},
		},
	}
	want := policy.Policy[policy.WAFSpec]{
		Meta: policy.Meta{Namespace: "shop", Name: "pay", Created: t0, Target: policy.Target{Scope: policy.ScopeRoute, Name: "pay"}},
		Spec: policy.WAFSpec{
			Mode: policy.ModeBlock, Level: policy.LevelStrict, OnEngineError: policy.FailureDeny,
			MaxBodyBytes: 1 << 20, InspectBodyBytes: 64 << 10, OverInspectLimit: policy.OverLimitInspectPrefix,
			UnparsedBody: policy.UnparsedBlock, MalformedBody: policy.ReadFailureBlock, RawScan: policy.RawScanOff,
			Semantic: policy.SemanticBlock, ExcludedRules: []int64{942100},
			ExcludedTargets:  []policy.ExcludedTarget{{Rule: 941100, Target: "ARGS:html"}},
			ExcludedSemantic: []policy.SemanticExclusion{{Kind: "xss", Target: "ARGS:html"}},
		},
	}
	if got := WAFPolicy(p); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	empty := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "ns"},
		Spec:       v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}},
	}
	got := WAFPolicy(empty)
	if got.Meta.Target != (policy.Target{Scope: policy.ScopeNamespace}) || len(got.Spec.SetFields()) != 0 {
		t.Errorf("empty namespace policy: %+v", got)
	}
}

// A value that is present but wrong must be rejected by the model, not read
// as "unset" and inherited: that would turn a typo in a strict policy into
// the parent's weaker value without a word.
func TestInvalidValuesStayInvalid(t *testing.T) {
	base := func() *v1alpha1.WAFPolicy {
		return &v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "pay"},
			Spec:       v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "pay"}},
		}
	}
	cases := map[string]func(*v1alpha1.WAFPolicy){
		"semantic":  func(p *v1alpha1.WAFPolicy) { p.Spec.Semantic = ptr(v1alpha1.SemanticMode("block")) },
		"unparsed":  func(p *v1alpha1.WAFPolicy) { p.Spec.UnparsedBody = ptr(v1alpha1.UnparsedAction("block")) },
		"malformed": func(p *v1alpha1.WAFPolicy) { p.Spec.MalformedBody = ptr(v1alpha1.ReadFailure("scan")) },
		"raw scan":  func(p *v1alpha1.WAFPolicy) { p.Spec.RawScan = ptr(v1alpha1.RawScanMode("on")) },
		"on failure": func(p *v1alpha1.WAFPolicy) {
			p.Spec.Context = &v1alpha1.ContextSpec{OnFailure: ptr(v1alpha1.ContextFailure("allow"))}
		},
		"mode":             func(p *v1alpha1.WAFPolicy) { p.Spec.Mode = ptr(v1alpha1.Mode("block")) },
		"empty mode":       func(p *v1alpha1.WAFPolicy) { p.Spec.Mode = ptr(v1alpha1.Mode("")) },
		"level":            func(p *v1alpha1.WAFPolicy) { p.Spec.Level = ptr(v1alpha1.Level("Paranoid")) },
		"failure":          func(p *v1alpha1.WAFPolicy) { p.Spec.OnEngineError = ptr(v1alpha1.FailureMode("deny")) },
		"over limit":       func(p *v1alpha1.WAFPolicy) { p.Spec.OverInspectLimit = ptr(v1alpha1.OverLimitAction("Truncate")) },
		"zero max body":    func(p *v1alpha1.WAFPolicy) { p.Spec.MaxBodyBytes = ptr(int64(0)) },
		"negative inspect": func(p *v1alpha1.WAFPolicy) { p.Spec.InspectBodyBytes = ptr(int64(-5)) },
		"scoring rule":     func(p *v1alpha1.WAFPolicy) { p.Spec.ExcludedRules = []int64{949110} },
		// The API server checks the pattern; a client that skips it must
		// still not get a pattern through.
		"target pattern": func(p *v1alpha1.WAFPolicy) {
			p.Spec.ExcludedTargets = []v1alpha1.ExcludedTarget{{Rule: 942100, Target: "ARGS:/.*/"}}
		},
	}
	att := []policy.Attachment{{Route: policy.ObjectRef{Namespace: "shop", Name: "pay"}, Gateway: policy.ObjectRef{Namespace: "infra", Name: "edge"}}}
	for name, f := range cases {
		p := base()
		f(p)
		effs, diags := policy.Resolve([]policy.Policy[policy.WAFSpec]{WAFPolicy(p)}, att)
		if len(diags) == 0 || diags[0].Severity != policy.Error {
			t.Errorf("%s: accepted", name)
		}
		if effs[0].Source != nil || !reflect.DeepEqual(effs[0].NotApplied, []policy.ObjectRef{{Namespace: "shop", Name: "pay"}}) {
			t.Errorf("%s: source %v, NotApplied %v", name, effs[0].Source, effs[0].NotApplied)
		}
	}
}

// A policy cannot be pointed at another group's kinds, at another namespace,
// or at a namespace by name; and a reference that is wrong but still names a
// kind is reported on the route it was written for.
func TestTargetRefMapping(t *testing.T) {
	att := []policy.Attachment{{Route: policy.ObjectRef{Namespace: "shop", Name: "pay"}, Gateway: policy.ObjectRef{Namespace: "shop", Name: "edge"}}}
	cases := []struct {
		ref     v1alpha1.TargetRef
		valid   bool
		onRoute bool
	}{
		{v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: "Gateway", Name: "edge"}, true, false},
		{v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: "HTTPRoute", Name: "pay"}, true, false},
		{v1alpha1.TargetRef{Kind: "Namespace"}, true, false},
		{v1alpha1.TargetRef{Kind: "Namespace", Name: "kube-system"}, false, true},
		{v1alpha1.TargetRef{Kind: "Namespace", Name: "shop"}, false, true},
		{v1alpha1.TargetRef{Kind: "HTTPRoute", Name: "pay"}, false, true},
		{v1alpha1.TargetRef{Kind: "Gateway", Name: "edge"}, false, true},
		{v1alpha1.TargetRef{Group: "example.com", Kind: "Gateway", Name: "edge"}, false, true},
		{v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: "Namespace"}, false, true},
		{v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: "GRPCRoute", Name: "x"}, false, false},
		{v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: "Gateway"}, false, false},
		{v1alpha1.TargetRef{}, false, false},
	}
	for _, c := range cases {
		p := WAFPolicy(&v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "p"},
			Spec:       v1alpha1.WAFPolicySpec{TargetRef: c.ref, Mode: ptr(v1alpha1.ModeOff)},
		})
		effs, diags := policy.Resolve([]policy.Policy[policy.WAFSpec]{p}, att)
		rejected := false
		for _, d := range diags {
			if d.Severity == policy.Error {
				rejected = true
			}
		}
		if rejected == c.valid {
			t.Errorf("%+v: valid=%v, want %v (%v)", c.ref, !rejected, c.valid, diags)
		}
		if !c.valid && effs[0].Source != nil {
			t.Errorf("%+v: a rejected policy was applied", c.ref)
		}
		if got := len(effs[0].NotApplied) == 1; got != c.onRoute {
			t.Errorf("%+v: reported on the route=%v, want %v", c.ref, got, c.onRoute)
		}
	}
}
