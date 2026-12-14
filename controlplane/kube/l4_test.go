package kube

import (
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func tlsListener(name string, port int32, hostname string) gatewayv1.Listener {
	l := listener(name, port, gatewayv1.NamespacesFromAll, hostname)
	l.Protocol = gatewayv1.TLSProtocolType
	l.TLS = &gatewayv1.ListenerTLSConfig{Mode: ptr(gatewayv1.TLSModePassthrough)}
	return l
}

func tcpListener(name string, port int32) gatewayv1.Listener {
	l := listener(name, port, gatewayv1.NamespacesFromAll, "")
	l.Protocol = gatewayv1.TCPProtocolType
	return l
}

func l4Refs(refs ...gatewayv1.BackendRef) []gatewayv1.BackendRef { return refs }

func l4Ref(name string, port int32, weight *int32) gatewayv1.BackendRef {
	return gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(name), Port: ptr(port)}, Weight: weight}
}

func parentRef() []gatewayv1.ParentReference {
	return []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}
}

func tlsRoute(ns, name string, age time.Duration, hostnames []string, refs ...gatewayv1.BackendRef) *gatewayv1.TLSRoute {
	r := &gatewayv1.TLSRoute{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))}}
	r.Spec.ParentRefs = parentRef()
	for _, h := range hostnames {
		r.Spec.Hostnames = append(r.Spec.Hostnames, gatewayv1.Hostname(h))
	}
	r.Spec.Rules = []gatewayv1.TLSRouteRule{{BackendRefs: refs}}
	return r
}

func tcpRoute(ns, name string, age time.Duration, refs ...gatewayv1.BackendRef) *gatewayv1.TCPRoute {
	r := &gatewayv1.TCPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))}}
	r.Spec.ParentRefs = parentRef()
	r.Spec.Rules = []gatewayv1.TCPRouteRule{{BackendRefs: refs}}
	return r
}

func l4Input(listeners ...gatewayv1.Listener) Input {
	return Input{Gateway: gateway(listeners...), Services: services, TLS: true, TCP: true}
}

func reasonOf(res Result, ref policy.ObjectRef) string {
	if len(res.Parents[ref]) == 0 {
		return "<none>"
	}
	return res.Parents[ref][0].Reason
}

func listenerStatusOf(res Result, name string) ListenerStatus {
	for _, l := range res.Listeners {
		if l.Name == name {
			return l
		}
	}
	return ListenerStatus{}
}

func TestTLSPassthrough(t *testing.T) {
	in := l4Input(tlsListener("tls", 443, ""))
	in.TLSRoutes = []*gatewayv1.TLSRoute{
		tlsRoute("shop", "db", 0, []string{"db.example.com", "*.db.example.com"}, l4Ref("cart", 8080, nil)),
		// Newer, and names a server name the older one has: not served at all.
		tlsRoute("evil", "steal", time.Hour, []string{"evil.example.com", "db.example.com"}, l4Ref("steal", 80, nil)),
	}
	res := Convert(in)
	if len(res.Gateway.Listeners) != 1 {
		t.Fatalf("%+v\n%s", res.Gateway.Listeners, messages(res))
	}
	l := res.Gateway.Listeners[0]
	if l.L4 == nil || !l.L4.SNI || len(l.Routes) != 0 || l.TLS != nil || len(l.L4.Routes) != 1 {
		t.Fatalf("%+v", l)
	}
	r := l.L4.Routes[0]
	if r.Name != "shop.db.tls" || !slices.Equal(r.ServerNames, []string{"db.example.com", "*.db.example.com"}) || len(r.Backends) != 1 || r.Backends[0].Backend.Name != "shop.cart.8080.l4" {
		t.Errorf("%+v", r)
	}
	if got := reasonOf(res, L4RouteRef("TLSRoute", "evil", "steal")); got != string(RouteReasonHostnameConflict) {
		t.Errorf("newer route: %q\n%s", got, messages(res))
	}
	if got := reasonOf(res, L4RouteRef("TLSRoute", "shop", "db")); got != "" {
		t.Errorf("older route: %q", got)
	}
	st := listenerStatusOf(res, "tls")
	if st.AttachedRoutes != 1 || st.Protocol != "tls" || !strings.Contains(st.Note, "WAF") || !slices.Equal(st.SupportedKinds, []string{"TLSRoute"}) {
		t.Errorf("%+v", st)
	}
	out, err := envoycfg.Generate(res.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Listeners[0].FilterChains) != 1 {
		t.Errorf("%d chains", len(out.Listeners[0].FilterChains))
	}
}

func TestTLSRouteHostnames(t *testing.T) {
	in := l4Input(tlsListener("wild", 443, "*.example.com"), tlsListener("admin", 443, "admin.example.com"))
	in.TLSRoutes = []*gatewayv1.TLSRoute{
		tlsRoute("shop", "any", 0, []string{"*.example.com", "admin.example.com"}, l4Ref("cart", 8080, nil)),
		tlsRoute("shop", "none", 0, []string{"other.org"}, l4Ref("cart", 8080, nil)),
	}
	in.Gateway.Spec.Listeners[1].AllowedRoutes.Namespaces.From = ptr(gatewayv1.NamespacesFromSame)
	res := Convert(in)
	if got := reasonOf(res, L4RouteRef("TLSRoute", "shop", "none")); got != string(gatewayv1.RouteReasonNoMatchingListenerHostname) {
		t.Errorf("no hostname in common: %q", got)
	}
	l := res.Gateway.Listeners[0].L4
	// admin.example.com belongs to its own listener, which does not admit
	// the route: it stays reserved, and the route has the wildcard alone.
	if len(l.Routes) != 1 || !slices.Equal(l.Routes[0].ServerNames, []string{"*.example.com"}) || !slices.Equal(l.Reserved, []string{"admin.example.com"}) {
		t.Errorf("%+v", l)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}

func TestTCPRoutes(t *testing.T) {
	in := l4Input(tcpListener("pg", 5432))
	in.TCPRoutes = []*gatewayv1.TCPRoute{
		tcpRoute("shop", "db", 0, l4Ref("cart", 8080, ptr(int32(3))), l4Ref("missing", 1, ptr(int32(1))), l4Ref("pay", 80, ptr(int32(0)))),
		tcpRoute("shop", "late", time.Hour, l4Ref("svc", 80, nil)),
	}
	res := Convert(in)
	if len(res.Gateway.Listeners) != 1 {
		t.Fatalf("%s", messages(res))
	}
	l := res.Gateway.Listeners[0].L4
	if l.SNI || len(l.Routes) != 1 {
		t.Fatalf("%+v", l)
	}
	r := l.Routes[0]
	if r.Name != "shop.db.tcp" || r.InvalidWeight != 1 || len(r.Backends) != 2 || r.Backends[0].Weight != 3 || r.Backends[1].Weight != 0 {
		t.Errorf("%+v", r)
	}
	// Both accepted and attached, as Gateway API counts; only the oldest
	// is served, and the other is told so.
	if reasonOf(res, L4RouteRef("TCPRoute", "shop", "late")) != "" || listenerStatusOf(res, "pg").AttachedRoutes != 2 {
		t.Errorf("%+v", res.Listeners)
	}
	if !strings.Contains(messages(res), "already forwards to an older route") {
		t.Error(messages(res))
	}
	if res.UnresolvedRefs[L4RouteRef("TCPRoute", "shop", "db")] != string(gatewayv1.RouteReasonBackendNotFound) {
		t.Errorf("%v", res.UnresolvedRefs)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}

func TestL4RoutesStayOnTheirListeners(t *testing.T) {
	in := l4Input(listener("http", 80, gatewayv1.NamespacesFromAll, ""), tcpListener("tcp", 9000), tlsListener("tls", 443, ""))
	in.Routes = []*gatewayv1.HTTPRoute{route("shop", "web", 0, nil, rule("svc", 80))}
	tcp := tcpRoute("shop", "tcp-on-http", 0, l4Ref("svc", 80, nil))
	tcp.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("http"))
	tls := tlsRoute("shop", "tls-on-tcp", 0, []string{"a.example.com"}, l4Ref("svc", 80, nil))
	tls.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("tcp"))
	web := route("shop", "web-on-tls", 0, nil, rule("svc", 80))
	web.Spec.ParentRefs[0].SectionName = ptr(gatewayv1.SectionName("tls"))
	in.Routes = append(in.Routes, web)
	in.TCPRoutes = []*gatewayv1.TCPRoute{tcp}
	in.TLSRoutes = []*gatewayv1.TLSRoute{tls}
	res := Convert(in)
	for _, ref := range []policy.ObjectRef{L4RouteRef("TCPRoute", "shop", "tcp-on-http"), L4RouteRef("TLSRoute", "shop", "tls-on-tcp"), {Namespace: "shop", Name: "web-on-tls"}} {
		if got := reasonOf(res, ref); got != string(gatewayv1.RouteReasonNotAllowedByListeners) {
			t.Errorf("%v: %q", ref, got)
		}
	}
	if st := listenerStatusOf(res, "http"); st.AttachedRoutes != 1 {
		t.Errorf("%+v", st)
	}
}

func TestL4Listeners(t *testing.T) {
	terminate := tlsListener("term", 8443, "")
	terminate.TLS.Mode = ptr(gatewayv1.TLSModeTerminate)
	unset := tlsListener("unset", 8444, "")
	unset.TLS.Mode = nil
	certs := tlsListener("certs", 8445, "")
	certs.TLS.CertificateRefs = []gatewayv1.SecretObjectReference{secretRef("", "x")}
	tcpTLS := tcpListener("tcp-tls", 9001)
	tcpTLS.TLS = &gatewayv1.ListenerTLSConfig{}
	mixed := tcpListener("mixed", 443)
	in := l4Input(terminate, unset, certs, tcpTLS, mixed, tlsListener("ok", 443, ""), tcpListener("twin-a", 9002), tcpListener("twin-b", 9002))
	in.Gateway.Spec.Listeners[7].Hostname = ptr(gatewayv1.Hostname("ignored.example.com"))
	res := Convert(in)
	want := map[string]string{
		"term": "UnsupportedValue", "unset": "UnsupportedValue", "certs": "UnsupportedValue", "tcp-tls": "UnsupportedValue",
	}
	for name, reason := range want {
		if st := listenerStatusOf(res, name); st.NotAccepted != reason {
			t.Errorf("%s: %+v", name, st)
		}
	}
	for _, name := range []string{"mixed", "ok"} {
		if st := listenerStatusOf(res, name); st.Conflicted != string(gatewayv1.ListenerReasonProtocolConflict) {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// A TCP listener's hostname is ignored: two on one port contradict.
	for _, name := range []string{"twin-a", "twin-b"} {
		if st := listenerStatusOf(res, name); st.Conflicted != string(gatewayv1.ListenerReasonHostnameConflict) {
			t.Errorf("%s: %+v", name, st)
		}
	}

	// Without the resources, neither protocol is served.
	in = Input{Gateway: gateway(tlsListener("ok", 443, ""), tcpListener("tcp", 9000)), Services: services}
	res = Convert(in)
	for _, name := range []string{"ok", "tcp"} {
		if st := listenerStatusOf(res, name); st.NotAccepted != string(gatewayv1.ListenerReasonUnsupportedProtocol) || !strings.Contains(st.Message, "Route resource") {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestL4SupportedKinds(t *testing.T) {
	l := tlsListener("tls", 443, "")
	l.AllowedRoutes.Kinds = []gatewayv1.RouteGroupKind{{Kind: "TCPRoute"}, {Kind: "TLSRoute"}}
	res := Convert(l4Input(l))
	st := listenerStatusOf(res, "tls")
	if !slices.Equal(st.SupportedKinds, []string{"TLSRoute"}) || st.Unresolved != string(gatewayv1.ListenerReasonInvalidRouteKinds) {
		t.Errorf("%+v", st)
	}
}

func TestL4CrossNamespaceBackend(t *testing.T) {
	in := l4Input(tcpListener("tcp", 9000))
	r := tcpRoute("shop", "db", 0, l4Ref("posts", 80, nil))
	r.Spec.Rules[0].BackendRefs[0].Namespace = ptr(gatewayv1.Namespace("blog"))
	in.TCPRoutes = []*gatewayv1.TCPRoute{r}
	res := Convert(in)
	ref := L4RouteRef("TCPRoute", "shop", "db")
	if res.UnresolvedRefs[ref] != string(gatewayv1.RouteReasonRefNotPermitted) {
		t.Errorf("%v", res.UnresolvedRefs)
	}
	if l := res.Gateway.Listeners[0].L4.Routes[0]; len(l.Backends) != 0 || l.InvalidWeight != 1 {
		t.Errorf("%+v", l)
	}
	in.Grants = []Grant{{Namespace: "blog", FromKind: "TCPRoute", FromNamespace: "shop", ToKind: "Service"}}
	res = Convert(in)
	if _, bad := res.UnresolvedRefs[ref]; bad || res.Gateway.Listeners[0].L4.Routes[0].Backends[0].Backend.Name != "blog.posts.80.l4" {
		t.Errorf("%v %+v", res.UnresolvedRefs, res.Gateway.Listeners[0].L4.Routes)
	}
	// A grant for another kind is not one for this.
	in.Grants[0].FromKind = "HTTPRoute"
	if res = Convert(in); res.UnresolvedRefs[ref] != string(gatewayv1.RouteReasonRefNotPermitted) {
		t.Errorf("%v", res.UnresolvedRefs)
	}
}

// A port a BackendTLSPolicy targets is not forwarded to as is: the policy
// cannot be honoured on a connection that is not read.
func TestL4BackendWithBackendTLSPolicyIsRefused(t *testing.T) {
	in := l4Input(tcpListener("tcp", 9000))
	in.TCPRoutes = []*gatewayv1.TCPRoute{tcpRoute("shop", "db", 0, l4Ref("svc", 80, nil), l4Ref("cart", 8080, nil))}
	in.BackendTLS = map[ServicePort]BackendTLS{{Namespace: "shop", Name: "svc", Port: 80}: {Policy: policy.ObjectRef{Namespace: "shop", Name: "tls"}, TLS: &envoycfg.UpstreamTLS{}}}
	res := Convert(in)
	r := res.Gateway.Listeners[0].L4.Routes[0]
	if len(r.Backends) != 1 || r.Backends[0].Backend.Name != "shop.cart.8080.l4" || r.InvalidWeight != 1 {
		t.Errorf("%+v", r)
	}
	if !strings.Contains(messages(res), "BackendTLSPolicy tls") || res.UnresolvedRefs[L4RouteRef("TCPRoute", "shop", "db")] == "" {
		t.Errorf("%s %v", messages(res), res.UnresolvedRefs)
	}
}

// Listener hostnames that end up reserved are within the hostname quota:
// a route taking the last of it is refused rather than the generator
// refusing the whole Gateway.
func TestReservedNamesCountTowardsTheQuota(t *testing.T) {
	in := l4Input(tlsListener("wild", 443, ""), tlsListener("admin", 443, "admin.example.com"))
	in.TLSRoutes = []*gatewayv1.TLSRoute{tlsRoute("shop", "db", 0, []string{"db.example.com"}, l4Ref("cart", 8080, nil))}
	for _, total := range []int{envoycfg.MaxTotalHostnames - 2, envoycfg.MaxTotalHostnames - 1} {
		var slots []slot
		statusOf := map[string]*ListenerStatus{}
		for _, l := range in.Gateway.Spec.Listeners {
			sl := slot{listener: l, served: true, protocol: l.Protocol}
			if l.Hostname != nil {
				sl.hostname = string(*l.Hostname)
			}
			slots = append(slots, sl)
			statusOf[string(l.Name)] = &ListenerStatus{Name: string(l.Name)}
		}
		res := Result{}
		var msgs []string
		say := func(_ Object, format string, args ...any) { msgs = append(msgs, format) }
		p := &l4Pass{in: in, gw: in.Gateway, slots: slots, statusOf: statusOf, res: &res, diag: say, verdict: say,
			totalHostnames: total, routesIn: map[string]int{}, hostnamesIn: map[string]int{}, endpointsIn: map[string]int{}, clustersIn: map[string]int{},
			clusterUsers: map[string]int{}, charged: map[string][]envoycfg.Endpoint{}, cut: map[string]bool{}}
		out := convertL4(p)
		served := out[443] != nil && len(out[443].Routes) == 1
		if want := total == envoycfg.MaxTotalHostnames-2; served != want {
			t.Errorf("total %d: served %v, %v", total, served, msgs)
		}
		if served && p.totalHostnames > envoycfg.MaxTotalHostnames {
			t.Errorf("over the quota: %d", p.totalHostnames)
		}
	}
}
