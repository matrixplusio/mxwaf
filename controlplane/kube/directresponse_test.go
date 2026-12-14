package kube

import (
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func directFilter(name string) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Kind: "ConfigMap", Name: gatewayv1.ObjectName(name)}}
}

func directRule(fs ...gatewayv1.HTTPRouteFilter) gatewayv1.HTTPRouteRule {
	return gatewayv1.HTTPRouteRule{Matches: []gatewayv1.HTTPRouteMatch{prefixMatch("/maintenance")}, Filters: fs}
}

func directInput(rules []gatewayv1.HTTPRouteRule, cms map[string]map[string]string) Input {
	in := Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rules...)}, ConfigMapsReadable: true, ConfigMaps: map[policy.ObjectRef]map[string]string{}}
	for name, data := range cms {
		in.ConfigMaps[policy.ObjectRef{Namespace: "shop", Name: name}] = data
	}
	return in
}

func TestDirectResponseFromConfigMap(t *testing.T) {
	in := directInput([]gatewayv1.HTTPRouteRule{directRule(directFilter("down"))}, map[string]map[string]string{
		"down": {DirectResponseStatusKey: "503", DirectResponseContentTypeKey: "text/html", DirectResponseBodyKey: "<p>back soon</p>"},
	})
	res := Convert(in)
	if len(res.Gateway.Listeners) == 0 || len(res.Gateway.Listeners[0].Routes) != 1 {
		t.Fatalf("not served:\n%s", messages(res))
	}
	got := res.Gateway.Listeners[0].Routes[0]
	if d := got.DirectResponse; d == nil || d.Status != 503 || d.ContentType != "text/html" || d.Body != "<p>back soon</p>" || got.NoBackend {
		t.Fatalf("route %+v", got)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}
	if refs := DirectResponseConfigMapRefs(in.Routes); len(refs) != 1 || refs[0] != (policy.ObjectRef{Namespace: "shop", Name: "down"}) {
		t.Errorf("refs %v", refs)
	}
}

// A direct response that cannot be had answers 500, as Gateway API asks of a
// custom filter that does not resolve, and keeps the path.
func TestDirectResponseUnresolvedAnswers500(t *testing.T) {
	for name, c := range map[string]struct {
		cms      map[string]map[string]string
		readable bool
		want     string
	}{
		"missing":        {nil, true, "does not exist"},
		"not readable":   {map[string]map[string]string{"down": {DirectResponseStatusKey: "200"}}, false, "does not read ConfigMaps"},
		"bad status":     {map[string]map[string]string{"down": {DirectResponseStatusKey: "302", DirectResponseContentTypeKey: "text/plain"}}, true, "not 200-299"},
		"not a number":   {map[string]map[string]string{"down": {DirectResponseStatusKey: "x", DirectResponseContentTypeKey: "text/plain"}}, true, "three-digit"},
		"leading zero":   {map[string]map[string]string{"down": {DirectResponseStatusKey: "0200", DirectResponseContentTypeKey: "text/plain"}}, true, "three-digit"},
		"dropped":        {map[string]map[string]string{"down": {DirectResponseDroppedKey: "true"}}, true, "cluster-wide bound"},
		"bad type":       {map[string]map[string]string{"down": {DirectResponseStatusKey: "200", DirectResponseContentTypeKey: "image/svg+xml"}}, true, "content type"},
		"oversized body": {map[string]map[string]string{"down": {DirectResponseStatusKey: "200", DirectResponseContentTypeKey: "text/plain", DirectResponseBodyKey: strings.Repeat("a", envoycfg.MaxDirectResponseBody+1)}}, true, "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			in := directInput([]gatewayv1.HTTPRouteRule{directRule(directFilter("down"))}, c.cms)
			in.ConfigMapsReadable = c.readable
			res := Convert(in)
			if len(res.Gateway.Listeners) == 0 || len(res.Gateway.Listeners[0].Routes) != 1 {
				t.Fatalf("path not kept:\n%s", messages(res))
			}
			got := res.Gateway.Listeners[0].Routes[0]
			if !got.NoBackend || got.DirectResponse != nil {
				t.Errorf("route %+v", got)
			}
			if !strings.Contains(messages(res), c.want) || !strings.Contains(messages(res), "answers 500") {
				t.Errorf("message:\n%s", messages(res))
			}
			if _, err := envoycfg.Generate(res.Gateway); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDirectResponseCombinationsAreRefused(t *testing.T) {
	cm := map[string]map[string]string{"down": {DirectResponseStatusKey: "200", DirectResponseContentTypeKey: "text/plain"}}
	withBackend := rule("svc", 80, "/x")
	withBackend.Filters = []gatewayv1.HTTPRouteFilter{directFilter("down")}
	otherKind := directFilter("down")
	otherKind.ExtensionRef.Group = "example.com"
	for name, r := range map[string]gatewayv1.HTTPRouteRule{
		"backends":   withBackend,
		"redirect":   directRule(directFilter("down"), redirectFilter(gatewayv1.HTTPRequestRedirectFilter{})),
		"rewrite":    directRule(directFilter("down"), rewriteFilter(gatewayv1.HTTPURLRewriteFilter{Hostname: ptr(gatewayv1.PreciseHostname("a.example.com"))})),
		"mirror":     directRule(directFilter("down"), mirrorFilter("svc", 80)),
		"twice":      directRule(directFilter("down"), directFilter("down")),
		"other kind": directRule(otherKind),
	} {
		t.Run(name, func(t *testing.T) {
			res := Convert(directInput([]gatewayv1.HTTPRouteRule{r}, cm))
			if len(res.Gateway.Listeners) > 0 && len(res.Gateway.Listeners[0].Routes) > 0 {
				t.Errorf("served: %+v", res.Gateway.Listeners[0].Routes)
			}
			if !strings.Contains(messages(res), "every rule must be servable") {
				t.Errorf("message:\n%s", messages(res))
			}
		})
	}
}

// GRPCRoute does not take it: ExtensionRef stays unsupported there.
func TestDirectResponseNotOnGRPCRoute(t *testing.T) {
	if _, problems := parseRuleFilters(directRule(directFilter("down")), true); len(problems) == 0 {
		t.Error("a GRPCRoute rule took a direct response")
	}
}
