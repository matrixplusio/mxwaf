package envoycfg

import (
	"errors"
	"strings"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
)

// WebSocket is on by default and goes through the ordinary filter chain;
// routes to HTTP/2 backends turn it off for themselves.
func TestWebSocketUpgrades(t *testing.T) {
	g := grpcSample()
	ups := hcmOf(t, g).GetUpgradeConfigs()
	if len(ups) != 1 || ups[0].GetUpgradeType() != "websocket" || len(ups[0].GetFilters()) != 0 || ups[0].GetEnabled() != nil {
		t.Fatalf("upgrade configs %v", ups)
	}
	if got := routeNamed(t, g, 0, "root").GetRoute().GetUpgradeConfigs(); len(got) != 0 {
		t.Errorf("HTTP/1 route: %v", got)
	}
	got := routeNamed(t, g, 1, "api").GetRoute().GetUpgradeConfigs()
	if len(got) != 1 || got[0].GetUpgradeType() != "websocket" || got[0].GetEnabled() == nil || got[0].GetEnabled().GetValue() {
		t.Errorf("HTTP/2 route: %v", got)
	}
	// An HTTP route with an h2c backend likewise.
	h := grpcSample()
	h.Listeners[0].Routes[1].GRPC = false
	if got := routeNamed(t, h, 1, "api").GetRoute().GetUpgradeConfigs(); len(got) != 1 || got[0].GetEnabled().GetValue() {
		t.Errorf("h2c HTTP route: %v", got)
	}

	g.WebSocketOff = true
	if ups := hcmOf(t, g).GetUpgradeConfigs(); len(ups) != 0 {
		t.Errorf("off: %v", ups)
	}
	if got := routeNamed(t, g, 1, "api").GetRoute().GetUpgradeConfigs(); len(got) != 0 {
		t.Errorf("off, HTTP/2 route: %v", got)
	}
}

// The gRPC-Web filter sits between the WAF and the router, off unless a
// gRPC route turns it on.
func TestGRPCWebFilter(t *testing.T) {
	g := grpcSample()
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode observe\n"
	}
	fs := hcmOf(t, g).HttpFilters
	names := make([]string, len(fs))
	for i, f := range fs {
		names[i] = f.Name
	}
	if strings.Join(names, ",") != strings.Join([]string{rbacFilterName, wafFilterName, corsFilterName, grpcWebFilterName, routerFilterName}, ",") || !fs[3].GetDisabled() {
		t.Fatalf("filters %v, gRPC-Web disabled %v", names, fs[3].GetDisabled())
	}
	on := routeNamed(t, g, 1, "api").TypedPerFilterConfig[grpcWebFilterName]
	fc := &routev3.FilterConfig{}
	// Envoy (1.39) refuses the whole route table over a FilterConfig with
	// no config ("Empty route/virtual host per filter configuration"), and
	// a typed GrpcWeb one ("doesn't support ... route specific
	// configurations"); an empty Any is how it is turned on.
	if on == nil || on.UnmarshalTo(fc) != nil || fc.GetDisabled() || fc.GetConfig() == nil || fc.GetConfig().GetTypeUrl() != "" || len(fc.GetConfig().GetValue()) != 0 {
		t.Errorf("gRPC route: %v", on)
	}
	for _, r := range []*routev3.Route{routeNamed(t, g, 0, "root"), routeNamed(t, g, 1, "api~not-grpc")} {
		if _, ok := r.TypedPerFilterConfig[grpcWebFilterName]; ok {
			t.Errorf("%s turns gRPC-Web on", r.Name)
		}
	}
	// Without the WAF the filter is still there, before the router.
	g = grpcSample()
	fs = hcmOf(t, g).HttpFilters
	if len(fs) != 4 || fs[1].Name != corsFilterName || fs[2].Name != grpcWebFilterName || fs[3].Name != routerFilterName {
		t.Errorf("filters without WAF %v", fs)
	}
}

// The invalid backends' share goes to a cluster that does not exist, which
// Envoy answers with 500; the valid backends serve the rest.
func TestInvalidBackendShare(t *testing.T) {
	g := sample()
	r := &g.Listeners[0].Routes[0]
	r.Split = []WeightedBackend{{Backend: r.Backend, Weight: 3}}
	r.Backend = Backend{}
	r.InvalidWeight = 1
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		if strings.Contains(c.Name, "invalid") {
			t.Errorf("cluster %s", c.Name)
		}
	}
	rc := hcmOf(t, g).GetRouteConfig()
	if rc.GetValidateClusters() == nil || rc.GetValidateClusters().GetValue() {
		t.Errorf("validate_clusters %v", rc.GetValidateClusters())
	}
	a := routeNamed(t, g, 0, "root").GetRoute()
	wc := a.GetWeightedClusters().GetClusters()
	if len(wc) != 2 || wc[0].GetName() != "edge/web" || wc[0].GetWeight().GetValue() != 3 ||
		wc[1].GetName() != "edge/.mxwaf-invalid-backend" || wc[1].GetWeight().GetValue() != 1 ||
		a.GetClusterNotFoundResponseCode() != routev3.RouteAction_INTERNAL_SERVER_ERROR {
		t.Errorf("action %v", a)
	}
	// Without an invalid share, Envoy's defaults stay.
	plain := hcmOf(t, sample()).GetRouteConfig()
	if plain.GetValidateClusters() != nil {
		t.Errorf("plain validate_clusters %v", plain.GetValidateClusters())
	}

	bad := sample()
	bad.Listeners[0].Routes[0].InvalidWeight = 1
	if _, err := Generate(bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("share without a split: %v", err)
	}
}
