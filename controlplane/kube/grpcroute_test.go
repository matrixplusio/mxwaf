package kube

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func grpcRoute(ns, name string, age time.Duration, rules ...gatewayv1.GRPCRouteRule) *gatewayv1.GRPCRoute {
	return &gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
				Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge",
			}}},
			Rules: rules,
		},
	}
}

func grpcRule(svc string, port int32, matches ...gatewayv1.GRPCRouteMatch) gatewayv1.GRPCRouteRule {
	b := backendRef(svc, port)[0]
	return gatewayv1.GRPCRouteRule{Matches: matches, BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: b.BackendRef}}}
}

func method(service, name string) gatewayv1.GRPCRouteMatch {
	m := &gatewayv1.GRPCMethodMatch{}
	if service != "" {
		m.Service = ptr(service)
	}
	if name != "" {
		m.Method = ptr(name)
	}
	return gatewayv1.GRPCRouteMatch{Method: m}
}

func TestGRPCRoute(t *testing.T) {
	g := grpcRoute("shop", "api", 0,
		grpcRule("cart", 8080, method("shop.Cart", "Add"), method("shop.Cart", "")),
	)
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), GRPCRoutes: []*gatewayv1.GRPCRoute{g}})
	routes := res.Gateway.Listeners[0].Routes
	if len(routes) != 2 {
		t.Fatalf("%d routes\n%s", len(routes), messages(res))
	}
	exact, prefix := routes[0], routes[1]
	if exact.Name != "shop.api.g0-m0" || exact.PathExact != "/shop.Cart/Add" || !exact.GRPC ||
		prefix.PathPrefix != "/shop.Cart" || !prefix.GRPC {
		t.Errorf("%+v\n%+v", exact, prefix)
	}
	if !exact.Backend.HTTP2 || exact.Backend.Name != "shop.cart.8080.h2" {
		t.Errorf("backend %+v", exact.Backend)
	}
	if owner := res.RouteOwner[exact.Name]; owner != GRPCRouteRef("shop", "api") {
		t.Errorf("owner %v", owner)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}

// An HTTPRoute and a GRPCRoute of the same name stay apart: their routes,
// owners and backends differ, and the same Service serves both.
func TestGRPCRouteBesideHTTPRoute(t *testing.T) {
	h := route("shop", "api", 0, nil, rule("cart", 8080, "/web"))
	g := grpcRoute("shop", "api", time.Second, grpcRule("cart", 8080, method("shop.Cart", "")))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{h}, GRPCRoutes: []*gatewayv1.GRPCRoute{g}})
	if res.RouteOwner["shop.api.r0-m0"] != (policy.ObjectRef{Namespace: "shop", Name: "api"}) || res.RouteOwner["shop.api.g0-m0"] != GRPCRouteRef("shop", "api") {
		t.Errorf("owners %v\n%s", res.RouteOwner, messages(res))
	}
	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Clusters) != 2 {
		t.Errorf("%d clusters", len(out.Clusters))
	}
}

func TestGRPCRouteRefused(t *testing.T) {
	regex := method("shop.Cart", "Add")
	regex.Method.Type = ptr(gatewayv1.GRPCMethodMatchRegularExpression)
	headerRegex := method("shop.Cart", "")
	headerRegex.Headers = []gatewayv1.GRPCHeaderMatch{{Type: ptr(gatewayv1.GRPCHeaderMatchRegularExpression), Name: "x", Value: ".*"}}
	filtered := grpcRule("cart", 8080, method("shop.Cart", ""))
	filtered.Filters = []gatewayv1.GRPCRouteFilter{{}}
	cases := map[string]gatewayv1.GRPCRouteRule{
		"method only":  grpcRule("cart", 8080, method("", "Add")),
		"regex":        grpcRule("cart", 8080, regex),
		"header regex": grpcRule("cart", 8080, headerRegex),
		"bad service":  grpcRule("cart", 8080, method("shop/Cart", "")),
		"bad method":   grpcRule("cart", 8080, method("shop.Cart", "A/b")),
		"filter":       filtered,
	}
	for name, r := range cases {
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, r)}})
		if len(res.RouteOwner) != 0 || !strings.Contains(messages(res), "GRPCRoute shop/api: the route is not served") {
			t.Errorf("%s: %v\n%s", name, res.RouteOwner, messages(res))
		}
	}
}

// A listener that admits HTTPRoutes only does not take GRPCRoutes.
func TestListenerKinds(t *testing.T) {
	l := listener("http", 80, gatewayv1.NamespacesFromAll, "")
	l.AllowedRoutes.Kinds = []gatewayv1.RouteGroupKind{{Kind: "HTTPRoute"}}
	res := Convert(Input{Services: services, Gateway: gateway(l),
		GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, grpcRule("cart", 8080, method("shop.Cart", "")))}})
	if len(res.RouteOwner) != 0 {
		t.Errorf("served: %v", res.RouteOwner)
	}
	l.AllowedRoutes.Kinds = append(l.AllowedRoutes.Kinds, gatewayv1.RouteGroupKind{Kind: "GRPCRoute"})
	res = Convert(Input{Services: services, Gateway: gateway(l),
		GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, grpcRule("cart", 8080, method("shop.Cart", "")))}})
	if len(res.RouteOwner) != 1 {
		t.Errorf("not served:\n%s", messages(res))
	}
}

// A gRPC rule with an invalid backend answers 500 and keeps its path, as
// an HTTP one does.
func TestGRPCRouteInvalidBackend(t *testing.T) {
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, grpcRule("nope", 80, method("shop.Cart", "")))}})
	r := res.Gateway.Listeners[0].Routes[0]
	if !r.NoBackend || !r.GRPC || res.UnresolvedRefs[GRPCRouteRef("shop", "api")] != "BackendNotFound" {
		t.Errorf("%+v %v\n%s", r, res.UnresolvedRefs, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}
