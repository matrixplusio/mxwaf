package kube

import (
	"strconv"
	"strings"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// envoyPick models matching only, as Envoy does with
// ignore_port_in_host_matching: the port plays no part (what reaches the
// backend keeps any port but the listener's; that is not modelled), then the
// virtual host by exact domain, longest suffix wildcard,
// longest prefix wildcard, "*"; then the first route whose path matches.
// Only path and method matching are modelled; guards are skipped.
func envoyPick(rc *routev3.RouteConfiguration, host, path string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	var vh *routev3.VirtualHost
	best, bestLen := -1, -1
	for _, v := range rc.VirtualHosts {
		for _, d := range v.Domains {
			rank, l := -1, len(d)
			switch {
			case d == host:
				rank = 3
			case strings.HasPrefix(d, "*") && d != "*" && strings.HasSuffix(host, d[1:]) && len(host) > len(d)-1:
				rank = 2
			case strings.HasSuffix(d, "*") && d != "*" && strings.HasPrefix(host, d[:len(d)-1]):
				rank = 1
			case d == "*":
				rank = 0
			}
			if rank > best || rank == best && l > bestLen {
				best, bestLen, vh = rank, l, v
			}
		}
	}
	if best < 0 {
		return "404"
	}
	for _, r := range vh.Routes {
		if strings.HasPrefix(r.Name, "mxwaf-guard-") {
			continue
		}
		m := r.Match
		ok := false
		switch {
		case m.GetPrefix() != "":
			ok = strings.HasPrefix(path, m.GetPrefix())
		case m.GetPathSeparatedPrefix() != "":
			p := m.GetPathSeparatedPrefix()
			ok = path == p || strings.HasPrefix(path, p+"/")
		case m.GetPath() != "":
			ok = path == m.GetPath()
		}
		if ok {
			if d := r.GetDirectResponse(); d != nil {
				return strconv.Itoa(int(d.Status))
			}
			return r.GetRoute().GetCluster()
		}
	}
	return "404"
}

// Gateway API conformance HTTPRouteHostnameIntersection, as Envoy would
// route it. The proxy's own behaviour (port stripping included) is modelled,
// not run.
func TestHostnameIntersectionConformance(t *testing.T) {
	gw := gateway(
		listener("listener-1", 80, gatewayv1.NamespacesFromAll, "very.specific.com"),
		listener("listener-2", 80, gatewayv1.NamespacesFromAll, "*.wildcard.io"),
		listener("listener-3", 80, gatewayv1.NamespacesFromAll, "*.anotherwildcard.io"),
	)
	routes := []*gatewayv1.HTTPRoute{
		route("shop", "specific-host-matches-listener-specific-host", 0, []string{"non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"}, rule("svc", 80, "/s1")),
		route("shop", "specific-host-matches-listener-wildcard-host", 0, []string{"non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"}, rule("pay", 80, "/s2")),
		route("shop", "wildcard-host-matches-listener-specific-host", 0, []string{"non.matching.com", "*.specific.com"}, rule("cart", 8080, "/s3")),
		route("shop", "wildcard-host-matches-listener-wildcard-host", 0, []string{"*.anotherwildcard.io"}, rule("svc", 80, "/s4")),
		route("shop", "no-intersecting-hosts", 0, []string{"specific.but.wrong.com", "wildcard.io"}, rule("pay", 80, "/s5")),
	}
	res := Convert(Input{Services: services, Gateway: gw, Routes: routes})
	out, err := generateStatic(res.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := out.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	rc := hcm.GetRouteConfig()
	backend := map[string]string{"v1": "infra.edge/shop.svc.80", "v2": "infra.edge/shop.pay.80", "v3": "infra.edge/shop.cart.8080", "404": "404"}
	for _, c := range []struct{ host, path, want string }{
		{"very.specific.com", "/s1", "v1"},
		{"very.specific.com:1234", "/s1", "v1"},
		{"non.matching.com", "/s1", "404"},
		{"foo.nonmatchingwildcard.io", "/s1", "404"},
		{"foo.wildcard.io", "/s1", "404"},
		{"very.specific.com", "/non-matching-prefix", "404"},
		{"foo.wildcard.io", "/s2", "v2"},
		{"bar.wildcard.io", "/s2", "v2"},
		{"foo.bar.wildcard.io", "/s2", "v2"},
		{"non.matching.com", "/s2", "404"},
		{"wildcard.io", "/s2", "404"},
		{"very.specific.com", "/s2", "404"},
		{"foo.wildcard.io", "/non-matching-prefix", "404"},
		{"very.specific.com", "/s3", "v3"},
		{"non.matching.com", "/s3", "404"},
		{"foo.specific.com", "/s3", "404"},
		{"foo.wildcard.io", "/s3", "404"},
		{"foo.anotherwildcard.io", "/s4", "v1"},
		{"bar.anotherwildcard.io", "/s4", "v1"},
		{"foo.bar.anotherwildcard.io", "/s4", "v1"},
		{"anotherwildcard.io", "/s4", "404"},
		{"foo.wildcard.io", "/s4", "404"},
		{"specific.but.wrong.com", "/s5", "404"},
		{"wildcard.io", "/s5", "404"},
	} {
		if got := envoyPick(rc, c.host, c.path); got != backend[c.want] {
			t.Errorf("%s%s: got %s, want %s", c.host, c.path, got, backend[c.want])
		}
	}
}
