package kube

import (
	"reflect"
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func headerFilter(t gatewayv1.HTTPRouteFilterType, h gatewayv1.HTTPHeaderFilter) gatewayv1.HTTPRouteFilter {
	f := gatewayv1.HTTPRouteFilter{Type: t}
	if t == gatewayv1.HTTPRouteFilterResponseHeaderModifier {
		f.ResponseHeaderModifier = &h
	} else {
		f.RequestHeaderModifier = &h
	}
	return f
}

func redirectFilter(d gatewayv1.HTTPRequestRedirectFilter) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterRequestRedirect, RequestRedirect: &d}
}

func rewriteFilter(w gatewayv1.HTTPURLRewriteFilter) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterURLRewrite, URLRewrite: &w}
}

func mirrorFilter(svc string, port int32) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterRequestMirror, RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
		BackendRef: gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(svc), Port: ptr(gatewayv1.PortNumber(port))},
	}}
}

func prefixReplace(p string) *gatewayv1.HTTPPathModifier {
	return &gatewayv1.HTTPPathModifier{Type: gatewayv1.PrefixMatchHTTPPathModifier, ReplacePrefixMatch: ptr(p)}
}

// served converts one route on a plain listener and returns its first
// generated route, failing unless the gateway generates.
func served(t *testing.T, rules ...gatewayv1.HTTPRouteRule) (envoycfg.Route, Result) {
	t.Helper()
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rules...)}})
	if len(res.Gateway.Listeners) == 0 || len(res.Gateway.Listeners[0].Routes) == 0 {
		t.Fatalf("not served:\n%s", messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatalf("generated gateway refused: %v", err)
	}
	return res.Gateway.Listeners[0].Routes[0], res
}

func TestHeaderFiltersAreServed(t *testing.T) {
	r := rule("svc", 80, "/x")
	r.Filters = []gatewayv1.HTTPRouteFilter{
		headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{
			Set: []gatewayv1.HTTPHeader{{Name: "X-Header-Set", Value: "set"}},
			Add: []gatewayv1.HTTPHeader{{Name: "X-Header-Add", Value: "add"}}, Remove: []string{"X-Header-Remove"},
		}),
		headerFilter(gatewayv1.HTTPRouteFilterResponseHeaderModifier, gatewayv1.HTTPHeaderFilter{Remove: []string{"Server"}}),
	}
	got, _ := served(t, r)
	want := envoycfg.HeaderMods{Set: []envoycfg.Header{{Name: "x-header-set", Value: "set"}}, Add: []envoycfg.Header{{Name: "x-header-add", Value: "add"}}, Remove: []string{"x-header-remove"}}
	if !reflect.DeepEqual(got.RequestHeaders, want) || !reflect.DeepEqual(got.ResponseHeaders.Remove, []string{"server"}) {
		t.Errorf("%+v %+v", got.RequestHeaders, got.ResponseHeaders)
	}
}

func TestRedirectRuleHasNoBackends(t *testing.T) {
	r := gatewayv1.HTTPRouteRule{Matches: []gatewayv1.HTTPRouteMatch{prefixMatch("/old")}, Filters: []gatewayv1.HTTPRouteFilter{redirectFilter(gatewayv1.HTTPRequestRedirectFilter{
		Scheme: ptr("https"), Hostname: ptr(gatewayv1.PreciseHostname("example.org")), StatusCode: ptr(301), Path: prefixReplace("/new"),
	})}}
	got, res := served(t, r)
	d := got.Redirect
	if d == nil || d.Scheme != "https" || d.Hostname != "example.org" || d.Status != 301 || d.Path == nil || *d.Path.Prefix != "/new" ||
		got.NoBackend || got.Backend.Name != "" {
		t.Errorf("%+v %+v", got, d)
	}
	if strings.Contains(messages(res), "answers 500") {
		t.Errorf("a redirect reported as without backends:\n%s", messages(res))
	}
	// Gateway API's default status.
	r.Filters[0].RequestRedirect.StatusCode = nil
	if got, _ := served(t, r); got.Redirect.Status != 302 {
		t.Errorf("default status %d", got.Redirect.Status)
	}
}

func TestRewriteAndMirrorsAreServed(t *testing.T) {
	r := rule("svc", 80, "/x")
	half := mirrorFilter("cart", 8080)
	half.RequestMirror.Percent = ptr(int32(50))
	third := mirrorFilter("pay", 80)
	third.RequestMirror.Fraction = &gatewayv1.Fraction{Numerator: 1, Denominator: ptr(int32(3))}
	r.Filters = []gatewayv1.HTTPRouteFilter{
		rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Hostname: ptr(gatewayv1.PreciseHostname("internal.example.com")), Path: prefixReplace("/")}),
		mirrorFilter("svc", 80), half, third,
	}
	got, res := served(t, r)
	if got.Rewrite == nil || got.Rewrite.Hostname != "internal.example.com" || *got.Rewrite.Path.Prefix != "/" {
		t.Errorf("rewrite %+v", got.Rewrite)
	}
	var shares []uint32
	var names []string
	for _, m := range got.Mirrors {
		shares, names = append(shares, m.PerMillion), append(names, m.Backend.Name)
	}
	if !reflect.DeepEqual(shares, []uint32{1_000_000, 500_000, 333_333}) || strings.Join(names, ",") != "shop.svc.80,shop.cart.8080,shop.pay.80" {
		t.Errorf("mirrors %v %v", shares, names)
	}
	if !strings.Contains(messages(res), "mirror fraction 1/3 is applied as 333333 per million") {
		t.Errorf("the rounded fraction is not said:\n%s", messages(res))
	}
	// Mirrors are clusters, charged as backends: each a cluster of its own,
	// the route's own backend mirrored included.
	if names := envoycfg.BackendNames(got); len(names) != 4 {
		t.Errorf("names %v", names)
	}
}

func TestBackendHeaderFilters(t *testing.T) {
	r := rule("svc", 80, "/x")
	r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{
		Set: []gatewayv1.HTTPHeader{{Name: "X-To", Value: "svc"}},
	})}
	got, _ := served(t, r)
	if len(got.Split) != 1 || got.Split[0].Weight != 1 || got.Split[0].RequestHeaders.Set[0].Name != "x-to" {
		t.Errorf("%+v", got)
	}
}

// Every way a rule's filters can be wrong keeps the route out as a whole,
// with the reason in its diagnostics, and the gateway stays valid.
func TestFilterCombinationsAreRefused(t *testing.T) {
	mut := func(f func(*gatewayv1.HTTPRouteRule)) gatewayv1.HTTPRouteRule {
		r := rule("svc", 80, "/x")
		f(&r)
		return r
	}
	reqHeader := func(name string) gatewayv1.HTTPRouteFilter {
		return headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: gatewayv1.HTTPHeaderName(name), Value: "v"}}})
	}
	redirect := redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Hostname: ptr(gatewayv1.PreciseHostname("example.org"))})
	noBackends := func(fs ...gatewayv1.HTTPRouteFilter) gatewayv1.HTTPRouteRule {
		return gatewayv1.HTTPRouteRule{Matches: []gatewayv1.HTTPRouteMatch{prefixMatch("/x")}, Filters: fs}
	}
	twoMatches := func(r gatewayv1.HTTPRouteRule) gatewayv1.HTTPRouteRule {
		r.Matches = append(r.Matches, prefixMatch("/y"))
		return r
	}
	both := mirrorFilter("svc", 80)
	both.RequestMirror.Percent, both.RequestMirror.Fraction = ptr(int32(1)), &gatewayv1.Fraction{Numerator: 1}
	overFraction := mirrorFilter("svc", 80)
	overFraction.RequestMirror.Fraction = &gatewayv1.Fraction{Numerator: 3, Denominator: ptr(int32(2))}
	mixed := reqHeader("x-a")
	mixed.ResponseHeaderModifier = &gatewayv1.HTTPHeaderFilter{}
	cases := map[string]gatewayv1.HTTPRouteRule{
		"empty filter": mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{{}} }),
		"type without field": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterURLRewrite}}
		}),
		"two fields": mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{mixed} }),
		"wrong field": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier, URLRewrite: &gatewayv1.HTTPURLRewriteFilter{}}}
		}),
		"cors credentials with any origin": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterCORS, CORS: &gatewayv1.HTTPCORSFilter{AllowOrigins: []gatewayv1.CORSOrigin{"*"}, AllowCredentials: ptr(true)}}}
		}),
		"external auth": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExternalAuth, ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{}}}
		}),
		"extension": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Name: "x"}}}
		}),
		"header twice": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("x-a"), reqHeader("x-b")}
		}),
		"case conflict": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("X-A")}
			r.Filters[0].RequestHeaderModifier.Remove = []string{"x-a"}
		}),
		"reserved header": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("X-Forwarded-For")}
		}),
		"pass header":        mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("Mxwaf-Pass")} }),
		"host header":        mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("Host")} }),
		"redirect backends":  mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{redirect} }),
		"redirect rewrite":   noBackends(redirect, rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Hostname: ptr(gatewayv1.PreciseHostname("a.example.com"))})),
		"redirect mirror":    noBackends(redirect, mirrorFilter("svc", 80)),
		"redirect twice":     noBackends(redirect, redirect),
		"redirect status":    noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{StatusCode: ptr(304)})),
		"redirect scheme":    noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Scheme: ptr("ftp")})),
		"redirect port":      noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Port: ptr(gatewayv1.PortNumber(0))})),
		"redirect host":      noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Hostname: ptr(gatewayv1.PreciseHostname("bad_host"))})),
		"redirect path type": noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Path: &gatewayv1.HTTPPathModifier{Type: "Other"}})),
		"redirect path both": noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Path: &gatewayv1.HTTPPathModifier{
			Type: gatewayv1.FullPathHTTPPathModifier, ReplaceFullPath: ptr("/a"), ReplacePrefixMatch: ptr("/b")}})),
		"prefix on exact": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchExact), Value: ptr("/x")}}}
			r.Filters = []gatewayv1.HTTPRouteFilter{rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Path: prefixReplace("/y")})}
		}),
		"rewrite twice": mut(func(r *gatewayv1.HTTPRouteRule) {
			w := rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Hostname: ptr(gatewayv1.PreciseHostname("a.example.com"))})
			r.Filters = []gatewayv1.HTTPRouteFilter{w, w}
		}),
		"rewrite path query": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Path: &gatewayv1.HTTPPathModifier{Type: gatewayv1.FullPathHTTPPathModifier, ReplaceFullPath: ptr("/a?x=1")}})}
		}),
		"prefix with two matches": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Matches = []gatewayv1.HTTPRouteMatch{prefixMatch("/x"), prefixMatch("/y")}
			r.Filters = []gatewayv1.HTTPRouteFilter{rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Path: prefixReplace("/z")})}
		}),
		"redirect prefix with two matches": twoMatches(noBackends(redirectFilter(gatewayv1.HTTPRequestRedirectFilter{Path: prefixReplace("/z")}))),
		"body type header":                 mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("Content-Type")} }),
		"forwarded header": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("X-Forwarded-Host")}
		}),
		"percent and fraction": mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{both} }),
		"fraction over one":    mut(func(r *gatewayv1.HTTPRouteRule) { r.Filters = []gatewayv1.HTTPRouteFilter{overFraction} }),
		"five mirrors": mut(func(r *gatewayv1.HTTPRouteRule) {
			for i := 0; i <= envoycfg.MaxMirrorsPerRoute; i++ {
				r.Filters = append(r.Filters, mirrorFilter("svc", 80))
			}
		}),
		"backend redirect": mut(func(r *gatewayv1.HTTPRouteRule) { r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{redirect} }),
		"backend header twice": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{reqHeader("x-a"), reqHeader("x-b")}
		}),
		"route and backend header": mut(func(r *gatewayv1.HTTPRouteRule) {
			r.Filters = []gatewayv1.HTTPRouteFilter{reqHeader("x-a")}
			r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{reqHeader("X-A")}
		}),
		"17 filters": mut(func(r *gatewayv1.HTTPRouteRule) {
			for i := 0; i <= maxFilters; i++ {
				r.Filters = append(r.Filters, mirrorFilter("svc", 80))
			}
		}),
	}
	for name, bad := range cases {
		res := Convert(Input{Services: services,
			Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			Routes: []*gatewayv1.HTTPRoute{
				route("shop", "r", 0, nil, bad, rule("svc", 80, "/ok")),
				route("blog", "posts", 0, nil, rule("posts", 80)),
			},
		})
		want := map[string][]string{"p80": {"blog.posts.r0-m0  /"}}
		if got := routeNames(res); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: routes %v, want only the other route\n%s", name, got, messages(res))
		}
		if !strings.Contains(messages(res), "shop/r: the route is not served") {
			t.Errorf("%s: left out without saying so:\n%s", name, messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("%s: one bad rule broke the gateway: %v", name, err)
		}
	}
}

// The same Service twice is merged into one backend; with backend filters
// it cannot be, and is refused rather than losing one set of changes, in
// either order.
func TestSameServiceTwiceWithBackendFilters(t *testing.T) {
	for first := range 2 {
		r := rule("svc", 80, "/x")
		r.BackendRefs = append(r.BackendRefs, backendRef("svc", 80)...)
		r.BackendRefs[first].Filters = []gatewayv1.HTTPRouteFilter{headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{Remove: []string{"x-a"}})}
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, r)}})
		if len(res.RouteOwner) != 0 || !strings.Contains(messages(res), "the same Service is listed twice with backend filters") {
			t.Errorf("filter on %d: %s", first, messages(res))
		}
	}
	// Another Service listed twice without filters is merged as before.
	ok := rule("svc", 80, "/x")
	ok.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{Remove: []string{"x-a"}})}
	ok.BackendRefs = append(ok.BackendRefs, backendRef("cart", 8080)[0], backendRef("cart", 8080)[0])
	if got, _ := served(t, ok); len(got.Split) != 2 || got.Split[1].Weight != 2 {
		t.Errorf("%+v", got.Split)
	}
	// A reserved header on a backend that does not resolve is still found.
	r := rule("nope", 80, "/x")
	r.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{headerFilter(gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPHeaderFilter{Remove: []string{"x-request-id"}})}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, r)}})
	if len(res.RouteOwner) != 0 || !strings.Contains(messages(res), "x-request-id cannot be changed") {
		t.Errorf("%s", messages(res))
	}
}

// A rule whose backends are all invalid answers 500; its rewrite and mirrors
// have nothing to act on and are said not to apply.
func TestInvalidBackendDropsRewriteVisibly(t *testing.T) {
	r := rule("nope", 80, "/x")
	r.Filters = []gatewayv1.HTTPRouteFilter{rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Hostname: ptr(gatewayv1.PreciseHostname("a.example.com"))})}
	got, res := served(t, r)
	if !got.NoBackend || got.Rewrite != nil || !strings.Contains(messages(res), "its rewrite and mirrors do not apply") {
		t.Errorf("%+v\n%s", got, messages(res))
	}
}

func TestGRPCRouteFilters(t *testing.T) {
	ok := grpcRule("cart", 8080, method("shop.Cart", ""))
	ok.Filters = []gatewayv1.GRPCRouteFilter{
		{Type: gatewayv1.GRPCRouteFilterRequestHeaderModifier, RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "X-A", Value: "1"}}}},
		{Type: gatewayv1.GRPCRouteFilterResponseHeaderModifier, ResponseHeaderModifier: &gatewayv1.HTTPHeaderFilter{Remove: []string{"x-b"}}},
		{Type: gatewayv1.GRPCRouteFilterRequestMirror, RequestMirror: mirrorFilter("cart", 8080).RequestMirror},
	}
	ok.BackendRefs[0].Filters = []gatewayv1.GRPCRouteFilter{{Type: gatewayv1.GRPCRouteFilterRequestHeaderModifier,
		RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "X-C", Value: "1"}}}}}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, ok)}})
	if len(res.Gateway.Listeners) == 0 || len(res.Gateway.Listeners[0].Routes) == 0 {
		t.Fatalf("not served:\n%s", messages(res))
	}
	r := res.Gateway.Listeners[0].Routes[0]
	if !reflect.DeepEqual(r.RequestHeaders, envoycfg.HeaderMods{Set: []envoycfg.Header{{Name: "x-a", Value: "1"}}}) ||
		!reflect.DeepEqual(r.ResponseHeaders, envoycfg.HeaderMods{Remove: []string{"x-b"}}) {
		t.Errorf("headers %+v %+v", r.RequestHeaders, r.ResponseHeaders)
	}
	if len(r.Mirrors) != 1 || r.Mirrors[0].Backend.Name != "shop.cart.8080.h2" || !r.Mirrors[0].Backend.HTTP2 {
		t.Errorf("mirrors %+v", r.Mirrors)
	}
	if len(r.Split) != 1 || !r.Split[0].Backend.HTTP2 ||
		!reflect.DeepEqual(r.Split[0].RequestHeaders, envoycfg.HeaderMods{Set: []envoycfg.Header{{Name: "x-c", Value: "1"}}}) {
		t.Errorf("backends %+v", r.Split)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
	for name, f := range map[string]gatewayv1.GRPCRouteFilter{
		"extension": {Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Name: "x"}},
		"redirect":  {Type: "RequestRedirect"},
		"rewrite":   {Type: "URLRewrite"},
	} {
		bad := grpcRule("cart", 8080, method("shop.Cart", ""))
		bad.Filters = []gatewayv1.GRPCRouteFilter{f}
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			GRPCRoutes: []*gatewayv1.GRPCRoute{grpcRoute("shop", "api", 0, bad)}})
		if len(res.RouteOwner) != 0 || !strings.Contains(messages(res), "is not supported on a GRPCRoute rule") {
			t.Errorf("%s: %v\n%s", name, res.RouteOwner, messages(res))
		}
	}
}

// A mirror whose target does not resolve is left out alone: the route keeps
// serving with its other mirrors, and ResolvedRefs says why, as Gateway API
// asks. A mirror Service going away must not take the route down and hand
// its requests to broader routes.
func TestUnresolvedMirrorIsLeftOutAlone(t *testing.T) {
	otherNS := mirrorFilter("posts", 80)
	otherNS.RequestMirror.BackendRef.Namespace = ptr(gatewayv1.Namespace("blog"))
	noPort := mirrorFilter("svc", 80)
	noPort.RequestMirror.BackendRef.Port = nil
	kind := mirrorFilter("svc", 80)
	kind.RequestMirror.BackendRef.Kind = ptr(gatewayv1.Kind("Bucket"))
	cases := map[string]struct {
		mirror gatewayv1.HTTPRouteFilter
		reason string
	}{
		"missing":   {mirrorFilter("nope", 80), "BackendNotFound"},
		"metadata":  {mirrorFilter("metadata", 80), "BackendNotFound"},
		"no port":   {noPort, "BackendNotFound"},
		"namespace": {otherNS, "RefNotPermitted"},
		"kind":      {kind, "InvalidKind"},
	}
	for name, c := range cases {
		r := rule("svc", 80, "/x")
		r.Filters = []gatewayv1.HTTPRouteFilter{c.mirror, mirrorFilter("cart", 8080)}
		got, res := served(t, r)
		if len(got.Mirrors) != 1 || got.Mirrors[0].Backend.Name != "shop.cart.8080" || got.NoBackend || got.Backend.Name != "shop.svc.80" {
			t.Errorf("%s: %+v", name, got)
		}
		if res.UnresolvedRefs[policy.ObjectRef{Namespace: "shop", Name: "r"}] != c.reason {
			t.Errorf("%s: reason %q, want %q", name, res.UnresolvedRefs[policy.ObjectRef{Namespace: "shop", Name: "r"}], c.reason)
		}
		if !strings.Contains(messages(res), "rule 0: mirror 0: ") || !strings.Contains(messages(res), "it is left out") {
			t.Errorf("%s: not said:\n%s", name, messages(res))
		}
	}
}
