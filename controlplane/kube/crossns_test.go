package kube

import (
	"maps"
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func crossRef(ns, name string, port int32) gatewayv1.HTTPBackendRef {
	b := backendRef(name, port)[0]
	b.Namespace = ptr(gatewayv1.Namespace(ns))
	return b
}

func serviceGrant(ns, fromKind, from, name string) Grant {
	return Grant{Namespace: ns, FromKind: fromKind, FromNamespace: from, ToKind: "Service", Name: name}
}

func convertWith(grants []Grant, routes ...*gatewayv1.HTTPRoute) Result {
	return Convert(Input{Services: services, Grants: grants,
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: routes})
}

var shopRoute = policy.ObjectRef{Namespace: "shop", Name: "r"}

// A backend in another namespace is served only with a grant there for the
// route's kind and namespace, to Services, of that name or all of them.
func TestCrossNamespaceBackend(t *testing.T) {
	rr := rule("posts", 80)
	rr.BackendRefs = []gatewayv1.HTTPBackendRef{crossRef("blog", "posts", 80)}
	r := route("shop", "r", 0, nil, rr)
	for name, grants := range map[string][]Grant{
		"named":           {serviceGrant("blog", "HTTPRoute", "shop", "posts")},
		"whole namespace": {serviceGrant("blog", "HTTPRoute", "shop", "")},
	} {
		res := convertWith(grants, r)
		got := res.Gateway.Listeners[0].Routes[0]
		if got.NoBackend || got.Backend.Name != "blog.posts.80" || len(res.UnresolvedRefs) != 0 {
			t.Errorf("%s: %+v %v\n%s", name, got, res.UnresolvedRefs, messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, g := range map[string]Grant{
		"none":              {},
		"other name":        serviceGrant("blog", "HTTPRoute", "shop", "svc"),
		"other from":        serviceGrant("blog", "HTTPRoute", "evil", ""),
		"GRPCRoute only":    serviceGrant("blog", "GRPCRoute", "shop", ""),
		"in route's own ns": serviceGrant("shop", "HTTPRoute", "shop", ""),
		"to Secrets":        {Namespace: "blog", FromKind: "HTTPRoute", FromNamespace: "shop", ToKind: "Secret"},
		"from Gateways":     {Namespace: "blog", FromKind: "Gateway", FromNamespace: "shop", ToKind: "Service"},
	} {
		res := convertWith([]Grant{g}, r)
		got := res.Gateway.Listeners[0].Routes[0]
		if !got.NoBackend || res.UnresolvedRefs[shopRoute] != "RefNotPermitted" ||
			!strings.Contains(messages(res), "no ReferenceGrant there permits it") {
			t.Errorf("%s: %+v %v\n%s", name, got, res.UnresolvedRefs, messages(res))
		}
	}
}

// A mirror in another namespace follows the same rule as a backend: a grant
// there for the route's kind and namespace, checked before the Service is
// looked up; without one it is left out alone.
func TestCrossNamespaceMirror(t *testing.T) {
	m := mirrorFilter("posts", 80)
	m.RequestMirror.BackendRef.Namespace = ptr(gatewayv1.Namespace("blog"))
	rr := rule("svc", 80, "/x")
	rr.Filters = []gatewayv1.HTTPRouteFilter{m}
	for name, c := range map[string]struct {
		grants []Grant
		mirror string
		reason string
	}{
		"granted":           {[]Grant{serviceGrant("blog", "HTTPRoute", "shop", "posts")}, "blog.posts.80", ""},
		"whole namespace":   {[]Grant{serviceGrant("blog", "HTTPRoute", "shop", "")}, "blog.posts.80", ""},
		"none":              {nil, "", "RefNotPermitted"},
		"other name":        {[]Grant{serviceGrant("blog", "HTTPRoute", "shop", "svc")}, "", "RefNotPermitted"},
		"GRPCRoute only":    {[]Grant{serviceGrant("blog", "GRPCRoute", "shop", "")}, "", "RefNotPermitted"},
		"in route's own ns": {[]Grant{serviceGrant("shop", "HTTPRoute", "shop", "")}, "", "RefNotPermitted"},
	} {
		res := convertWith(c.grants, route("shop", "r", 0, nil, rr))
		r := res.Gateway.Listeners[0].Routes[0]
		if r.NoBackend || r.Backend.Name != "shop.svc.80" {
			t.Errorf("%s: the route itself %+v", name, r)
		}
		got := ""
		if len(r.Mirrors) == 1 {
			got = r.Mirrors[0].Backend.Name
		}
		if got != c.mirror || res.UnresolvedRefs[shopRoute] != c.reason {
			t.Errorf("%s: mirror %q reason %q\n%s", name, got, res.UnresolvedRefs[shopRoute], messages(res))
		}
		if c.reason != "" && (!strings.Contains(messages(res), "no ReferenceGrant there permits it") || strings.Contains(messages(res), "does not exist")) {
			t.Errorf("%s: message\n%s", name, messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Without a grant the answer is the same whether or not the Service exists:
// the route's owner learns nothing about the other namespace.
func TestCrossNamespaceRefusalTellsNothing(t *testing.T) {
	msg := func(name string) string {
		rr := rule(name, 80)
		rr.BackendRefs = []gatewayv1.HTTPBackendRef{crossRef("blog", name, 80)}
		m := messages(convertWith(nil, route("shop", "r", 0, nil, rr)))
		return strings.ReplaceAll(m, name, "X")
	}
	if a, b := msg("posts"), msg("nothing-here"); a != b || strings.Contains(a, "does not exist") {
		t.Errorf("%q\n%q", a, b)
	}
}

func TestCrossNamespaceGRPCBackend(t *testing.T) {
	g := grpcRoute("shop", "api", 0, grpcRule("posts", 80, method("blog.Posts", "")))
	g.Spec.Rules[0].BackendRefs[0].Namespace = ptr(gatewayv1.Namespace("blog"))
	for kind, want := range map[string]bool{"GRPCRoute": true, "HTTPRoute": false} {
		res := Convert(Input{Services: services, Grants: []Grant{serviceGrant("blog", kind, "shop", "posts")},
			Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), GRPCRoutes: []*gatewayv1.GRPCRoute{g}})
		r := res.Gateway.Listeners[0].Routes[0]
		if served := !r.NoBackend && r.Backend.Name == "blog.posts.80.h2"; served != want {
			t.Errorf("grant from %s: %+v\n%s", kind, r, messages(res))
		}
	}
}

// Gateway API's HTTPRoutePartiallyInvalidViaInvalidReferenceGrant: a rule
// whose only backend is not permitted answers 500, another rule of the same
// route is served; and within one rule, the invalid backend's share alone
// answers 500.
func TestPartiallyInvalidRule(t *testing.T) {
	v2 := rule("posts", 80, "/v2")
	v2.BackendRefs = []gatewayv1.HTTPBackendRef{crossRef("blog", "svc", 80)}
	v1 := rule("posts", 80)
	v1.BackendRefs = []gatewayv1.HTTPBackendRef{crossRef("blog", "posts", 80)}
	res := convertWith([]Grant{serviceGrant("blog", "HTTPRoute", "shop", "posts")}, route("shop", "r", 0, nil, v2, v1))
	byPath := map[string]envoycfg.Route{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		byPath[r.PathPrefix] = r
	}
	if !byPath["/v2"].NoBackend || byPath["/"].NoBackend || byPath["/"].Backend.Name != "blog.posts.80" ||
		res.UnresolvedRefs[shopRoute] != "RefNotPermitted" {
		t.Errorf("%+v %v\n%s", byPath, res.UnresolvedRefs, messages(res))
	}

	mixed := rule("posts", 80)
	mixed.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("svc", 80, 3), crossRef("blog", "svc", 80)}
	res = convertWith(nil, route("shop", "r", 0, nil, mixed))
	r := res.Gateway.Listeners[0].Routes[0]
	if r.NoBackend || len(r.Split) != 1 || r.Split[0].Backend.Name != "shop.svc.80" || r.Split[0].Weight != 3 || r.InvalidWeight != 1 ||
		res.UnresolvedRefs[shopRoute] != "RefNotPermitted" || !strings.Contains(messages(res), "its share of the requests answers 500") {
		t.Errorf("%+v %v\n%s", r, res.UnresolvedRefs, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generator refused: %v", err)
	}
}

// Service ports say how to speak to them; what is not understood is refused,
// not guessed at.
func TestAppProtocols(t *testing.T) {
	type want struct {
		ok, http2 bool
	}
	for _, c := range []struct {
		appProtocol string
		grpc, wsOff bool
		want        want
	}{
		{"", false, false, want{true, false}},
		{"http", false, false, want{true, false}},
		{"HTTP", false, false, want{true, false}},
		{"kubernetes.io/h2c", false, false, want{true, true}},
		{"kubernetes.io/ws", false, false, want{true, false}},
		{"kubernetes.io/ws", false, true, want{false, false}},
		{"kubernetes.io/wss", false, false, want{false, false}},
		{"https", false, false, want{false, false}},
		{"grpc", false, false, want{false, false}},
		{"http2", false, false, want{false, false}},
		{"example.com/custom", false, false, want{false, false}},
		{"", true, false, want{true, true}},
		{"kubernetes.io/h2c", true, false, want{true, true}},
		{"kubernetes.io/ws", true, false, want{false, false}},
		{"http", true, false, want{false, false}},
		{"grpc", true, false, want{false, false}},
	} {
		svcs := maps.Clone(services)
		k, v := svc("shop", "app", "10.96.0.60", 80)
		if c.appProtocol != "" {
			v.AppProtocols = map[int32]string{80: c.appProtocol}
		}
		svcs[k] = v
		in := Input{Services: svcs, WebSocketOff: c.wsOff, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))}
		ref := policy.ObjectRef{Namespace: "shop", Name: "r"}
		if c.grpc {
			in.GRPCRoutes = []*gatewayv1.GRPCRoute{grpcRoute("shop", "r", 0, grpcRule("app", 80, method("shop.App", "")))}
			ref = GRPCRouteRef("shop", "r")
		} else {
			in.Routes = []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("app", 80))}
		}
		res := Convert(in)
		r := res.Gateway.Listeners[0].Routes[0]
		name := "shop.app.80"
		if c.want.http2 {
			name += ".h2"
		}
		got := want{!r.NoBackend, r.Backend.HTTP2}
		if got != c.want || c.want.ok && r.Backend.Name != name {
			t.Errorf("%q grpc=%v off=%v: %+v\n%s", c.appProtocol, c.grpc, c.wsOff, r, messages(res))
		}
		if !c.want.ok && (res.UnresolvedRefs[ref] != "UnsupportedProtocol" || !strings.Contains(messages(res), "appProtocol")) {
			t.Errorf("%q grpc=%v off=%v: reason %q\n%s", c.appProtocol, c.grpc, c.wsOff, res.UnresolvedRefs[ref], messages(res))
		}
		if res.Gateway.WebSocketOff != c.wsOff {
			t.Errorf("WebSocketOff not passed on")
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%q: generator refused: %v", c.appProtocol, err)
		}
	}
}

// One Service port behind an h2c route and an HTTP/1 one would be two
// clusters; here the port says h2c, so both kinds of route share one.
func TestH2CBackendSharedWithGRPC(t *testing.T) {
	svcs := maps.Clone(services)
	k, v := svc("shop", "app", "10.96.0.60", 80)
	v.AppProtocols = map[int32]string{80: "kubernetes.io/h2c"}
	svcs[k] = v
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:     []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("app", 80, "/web"))},
		GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "g", 0, grpcRule("app", 80, method("shop.App", "")))}})
	names := map[string]bool{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		names[r.Backend.Name] = true
	}
	if len(names) != 1 || !names["shop.app.80.h2"] {
		t.Errorf("%v\n%s", names, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generator refused: %v", err)
	}
}
