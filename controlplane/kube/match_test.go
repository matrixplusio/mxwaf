package kube

import (
	"strings"
	"testing"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func TestRicherMatches(t *testing.T) {
	exact := rule("svc", 80)
	exact.Matches = []gatewayv1.HTTPRouteMatch{{
		Path:        &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchExact), Value: ptr("/login")},
		Method:      ptr(gatewayv1.HTTPMethodPost),
		Headers:     []gatewayv1.HTTPHeaderMatch{{Name: "X-Client", Value: "app"}, {Name: "User-Agent", Value: "curl/8"}},
		QueryParams: []gatewayv1.HTTPQueryParamMatch{{Name: "v", Value: "2"}},
	}}
	r := route("shop", "r", 0, []string{"shop.example.com"}, exact)
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{r}})
	routes := res.Gateway.Listeners[0].Routes
	if len(routes) != 1 {
		t.Fatalf("%+v\n%s", routes, messages(res))
	}
	got := routes[0]
	if got.PathExact != "/login" || got.Method != "POST" || len(got.Headers) != 2 || got.Headers[0].Name != "x-client" ||
		got.Headers[1].Name != "user-agent" || len(got.Query) != 1 {
		t.Errorf("exact rule: %+v", got)
	}
	virtualHosts(t, res)
}

// Regular expressions are not supported anywhere in a match: the route is
// not served, and says why.
func TestRegexMatchesAreRefused(t *testing.T) {
	for name, m := range map[string]gatewayv1.HTTPRouteMatch{
		"path":   {Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchRegularExpression), Value: ptr("/u/[0-9]+")}},
		"header": {Headers: []gatewayv1.HTTPHeaderMatch{{Type: ptr(gatewayv1.HeaderMatchRegularExpression), Name: "x", Value: ".*"}}},
		"query":  {QueryParams: []gatewayv1.HTTPQueryParamMatch{{Type: ptr(gatewayv1.QueryParamMatchRegularExpression), Name: "q", Value: ".*"}}},
	} {
		rr := rule("svc", 80)
		rr.Matches = []gatewayv1.HTTPRouteMatch{m}
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rr)}})
		if len(res.RouteOwner) != 0 || !strings.Contains(messages(res), "regular-expression") {
			t.Errorf("%s: %v\n%s", name, res.RouteOwner, messages(res))
		}
	}
}

// The same path with different headers is two routes, both served; the same
// full match is a conflict, which the older route wins.
func TestMatchesThatDifferOnlyInHeaders(t *testing.T) {
	withHeader := func(v string) gatewayv1.HTTPRouteRule {
		r := rule("svc", 80, "/api")
		r.Matches[0].Headers = []gatewayv1.HTTPHeaderMatch{{Name: "x-tenant", Value: v}}
		return r
	}
	a := route("shop", "a", 0, []string{"shop.example.com"}, withHeader("a"))
	b := route("shop", "b", time.Hour, []string{"shop.example.com"}, withHeader("b"))
	c := route("shop", "c", 2*time.Hour, []string{"shop.example.com"}, withHeader("a"))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{c, b, a}})
	names := map[string]bool{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		names[r.Name] = true
	}
	if !names["shop.a.r0-m0"] || !names["shop.b.r0-m0"] || names["shop.c.r0-m0"] {
		t.Errorf("served %v\n%s", names, messages(res))
	}
	if !strings.Contains(messages(res), "shop/c: rule 0 match 0") || !strings.Contains(messages(res), "already belongs to route a") {
		t.Errorf("conflict not reported:\n%s", messages(res))
	}
}

// Equally specific matches on one host rank by the routes' age.
func TestEqualMatchesRankByAge(t *testing.T) {
	q := func(v string) gatewayv1.HTTPRouteRule {
		r := rule("svc", 80, "/api")
		r.Matches[0].QueryParams = []gatewayv1.HTTPQueryParamMatch{{Name: "v", Value: v}}
		return r
	}
	newer := route("shop", "newer", time.Hour, []string{"shop.example.com"}, q("1"))
	older := route("shop", "older", 0, []string{"shop.example.com"}, q("2"))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{newer, older}})
	got := virtualHosts(t, res)["shop.example.com"]
	if len(got) < 2 || !strings.HasPrefix(got[0], "shop.older") || !strings.HasPrefix(got[1], "shop.newer") {
		t.Errorf("order %v", got)
	}
}

// Gateway API semantics across namespaces: a more specific match takes the
// request, whoever owns the route; the Gateway's owner is told where routes
// of several namespaces share a hostname.
func TestSharedHostnamesCompeteAndAreReported(t *testing.T) {
	byMethod := rule("steal", 80, "/api")
	byMethod.Matches[0].Method = ptr(gatewayv1.HTTPMethodGet)
	shop := route("shop", "api", 0, nil, rule("svc", 80, "/api"))
	evil := route("evil", "grab", time.Hour, nil, byMethod)
	blog := route("blog", "posts", time.Hour, []string{"blog.example.com"}, rule("svc", 80, "/"))
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{evil, shop, blog}})
	got := virtualHosts(t, res)["*"]
	if len(got) < 2 || !strings.HasPrefix(got[0], "evil.grab") {
		t.Errorf("order %v", got)
	}
	msgs := messages(res)
	if !strings.Contains(msgs, `Gateway infra/edge: routes of several namespaces share "*" on port 80`) || strings.Contains(msgs, "blog.example.com") {
		t.Errorf("not reported to the Gateway's owner, or over-reported:\n%s", msgs)
	}
}

// Gateway API conformance HTTPRouteHeaderMatching: more header matches win;
// equal counts go to the earlier rule, whatever the header names.
func TestHeaderMatchingPrecedence(t *testing.T) {
	h := func(kv ...string) gatewayv1.HTTPRouteMatch {
		var m gatewayv1.HTTPRouteMatch
		for i := 0; i < len(kv); i += 2 {
			m.Headers = append(m.Headers, gatewayv1.HTTPHeaderMatch{Name: gatewayv1.HTTPHeaderName(kv[i]), Value: kv[i+1]})
		}
		return m
	}
	hr := func(svc string, ms ...gatewayv1.HTTPRouteMatch) gatewayv1.HTTPRouteRule {
		r := rule(svc, 80)
		r.Matches = ms
		return r
	}
	r := route("shop", "header-matching", 0, nil,
		hr("svc", h("version", "one")),
		hr("pay", h("version", "two")),
		hr("svc", h("version", "two", "color", "orange")),
		hr("svc", h("color", "blue"), h("color", "green")),
		hr("pay", h("color", "red"), h("color", "yellow")),
	)
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{r}})
	byName := map[string]envoycfg.Route{}
	for _, rt := range res.Gateway.Listeners[0].Routes {
		byName[rt.Name] = rt
	}
	order := virtualHosts(t, res)["*"]
	// Envoy takes the first route whose headers all match.
	pick := func(req map[string]string) string {
		for _, name := range order {
			ok := true
			for _, m := range byName[name].Headers {
				ok = ok && req[m.Name] == m.Value
			}
			if ok {
				return byName[name].Backend.Name
			}
		}
		return "404"
	}
	v1, v2 := byName["shop.header-matching.r0-m0"].Backend.Name, byName["shop.header-matching.r1-m0"].Backend.Name
	for _, c := range []struct {
		req  map[string]string
		want string
	}{
		{map[string]string{"version": "one"}, v1},
		{map[string]string{"version": "two"}, v2},
		{map[string]string{"version": "two", "color": "orange"}, v1},
		{map[string]string{"color": "blue"}, v1},
		{map[string]string{"color": "green"}, v1},
		{map[string]string{"color": "red"}, v2},
		{map[string]string{"color": "yellow"}, v2},
		{map[string]string{"color": "purple"}, "404"},
		// One header each: rule 1 comes before rule 3.
		{map[string]string{"version": "two", "color": "blue"}, v2},
		{map[string]string{"version": "one", "color": "red"}, v1},
	} {
		if got := pick(c.req); got != c.want {
			t.Errorf("%v: got %s, want %s (order %v)", c.req, got, c.want, order)
		}
	}
}

// Equally specific matches of routes of the same age go to the owner first
// in "namespace/name" order.
func TestEqualAgesRankByOwner(t *testing.T) {
	b := route("shop", "b", 0, []string{"shop.example.com"}, rule("svc", 80, "/api"))
	a := route("shop", "a", 0, []string{"shop.example.com"}, rule("svc", 80, "/api"))
	a.Spec.Rules[0].Matches[0].QueryParams = []gatewayv1.HTTPQueryParamMatch{{Name: "v", Value: "1"}}
	b.Spec.Rules[0].Matches[0].QueryParams = []gatewayv1.HTTPQueryParamMatch{{Name: "a", Value: "1"}}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{b, a}})
	got := virtualHosts(t, res)["shop.example.com"]
	if len(got) < 2 || got[0] != "shop.a.r0-m0" || got[1] != "shop.b.r0-m0" {
		t.Errorf("order %v", got)
	}
}
