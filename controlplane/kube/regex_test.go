package kube

import (
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// A route whose prefix replacement or wildcard CORS origin would make an
// expression too big for Envoy is left out on its own, with the reason; the
// other routes of the listener, another owner's among them, are served.
func TestOversizedExpressionLeavesOutTheRouteAlone(t *testing.T) {
	long := "/" + strings.Repeat("abcdefghij/", 9) + "x"
	rewrite := rule("cart", 8080, long)
	rewrite.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterURLRewrite, URLRewrite: &gatewayv1.HTTPURLRewriteFilter{
		Path: &gatewayv1.HTTPPathModifier{Type: gatewayv1.PrefixMatchHTTPPathModifier, ReplacePrefixMatch: ptr("/new")}}}}
	cors := rule("cart", 8080, "/c")
	cors.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterCORS, CORS: &gatewayv1.HTTPCORSFilter{
		AllowOrigins: origins("https://*." + strings.Repeat("abcdefghi.", 7) + "example")}}}
	in := Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{
			route("shop", "long", 0, nil, rewrite),
			route("shop", "wide", 0, nil, cors),
			route("blog", "posts", 0, nil, rule("posts", 80, "/blog")),
		}}
	res := Convert(in)
	owners := map[string]bool{}
	for _, l := range res.Gateway.Listeners {
		for _, r := range l.Routes {
			owners[r.Owner] = true
		}
	}
	if owners["shop/long"] || owners["shop/wide"] || !owners["blog/posts"] {
		t.Fatalf("served %v\n%s", owners, messages(res))
	}
	if msg := messages(res); strings.Count(msg, "too long") < 2 {
		t.Errorf("%s", msg)
	}
	for _, ref := range []policy.ObjectRef{{Namespace: "shop", Name: "long"}, {Namespace: "shop", Name: "wide"}} {
		if ps := res.Parents[ref]; len(ps) == 0 || ps[0].Reason == "" {
			t.Errorf("%v: %+v", ref, ps)
		}
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}
}
