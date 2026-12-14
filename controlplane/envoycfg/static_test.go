package envoycfg

import (
	"errors"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/proto"
)

// generateStatic is Generate with route tables and endpoints inlined, for
// tests that read the route table through the listener.
func generateStatic(g Gateway) (*Resources, error) {
	res, err := Generate(g)
	if err != nil {
		return nil, err
	}
	return res.Static()
}

func wafSample() Gateway {
	g := sample()
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode observe\n"
	}
	return g
}

func marshal(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func adsWithoutTimeout(t *testing.T, what string, src *corev3.ConfigSource) {
	t.Helper()
	if src.GetAds() == nil || src.GetResourceApiVersion() != corev3.ApiVersion_V3 || src.GetInitialFetchTimeout() == nil || src.GetInitialFetchTimeout().AsDuration() != 0 {
		t.Errorf("%s: config source %v", what, src)
	}
}

// The listener names its route table, which comes over the same stream, and
// the table carries each route's WAF configuration.
func TestRoutesComeOverRDS(t *testing.T) {
	res, err := Generate(wafSample())
	if err != nil {
		t.Fatal(err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := res.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	if hcm.GetRouteConfig() != nil || hcm.GetRds().GetRouteConfigName() != "edge/http" {
		t.Fatalf("route specifier %v", hcm.RouteSpecifier)
	}
	adsWithoutTimeout(t, "rds", hcm.GetRds().GetConfigSource())
	if len(res.Routes) != 1 || res.Routes[0].Name != "edge/http" {
		t.Fatalf("route tables %v", res.Routes)
	}
	perRoute := 0
	for _, vh := range res.Routes[0].VirtualHosts {
		for _, r := range vh.Routes {
			if _, ok := r.TypedPerFilterConfig[wafFilterName]; ok {
				perRoute++
			}
		}
	}
	if perRoute == 0 {
		t.Error("the route table carries no WAF configuration")
	}
}

// A cluster of addresses takes its endpoints over EDS; the endpoints are named
// after it.
func TestEndpointsComeOverEDS(t *testing.T) {
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	eds := map[string]bool{}
	for _, c := range res.Clusters {
		if c.GetType() != clusterv3.Cluster_EDS {
			continue
		}
		eds[c.Name] = true
		// Bounded, unlike routes: see edsFetchTimeout.
		if src := c.GetEdsClusterConfig().GetEdsConfig(); src.GetAds() == nil || src.GetResourceApiVersion() != corev3.ApiVersion_V3 || src.GetInitialFetchTimeout().AsDuration() != 15*time.Second {
			t.Errorf("%s: config source %v", c.Name, src)
		}
		if c.GetEdsClusterConfig().GetServiceName() != c.Name || c.LoadAssignment != nil {
			t.Errorf("%s: %v", c.Name, c)
		}
	}
	if len(eds) != len(res.Endpoints) {
		t.Fatalf("%d EDS clusters, %d endpoint sets", len(eds), len(res.Endpoints))
	}
	for _, cla := range res.Endpoints {
		if !eds[cla.ClusterName] {
			t.Errorf("endpoints of %s, which is no EDS cluster", cla.ClusterName)
		}
	}
}

// What endpoint discovery found may be nothing: the cluster stays, with no
// hosts, and answers 503. Only addresses may be discovered.
func TestDiscoveredBackends(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[0].Backend = Backend{Name: "web", Discovered: true}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, cla := range res.Endpoints {
		if cla.ClusterName == "edge/web" {
			found = true
			if len(cla.Endpoints) != 0 {
				t.Errorf("endpoints %v", cla.Endpoints)
			}
		}
	}
	if !found {
		t.Fatal("no endpoint set for the empty backend")
	}
	static, err := res.Static()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range static.Clusters {
		if err := c.ValidateAll(); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}

	g.Listeners[0].Routes[0].Backend.Discovered = false
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("a configured backend without endpoints: %v", err)
	}
	g.Listeners[0].Routes[0].Backend = Backend{Name: "web", Discovered: true, Endpoints: []Endpoint{{Host: "web.internal", Port: 80}}}
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("a discovered name: %v", err)
	}
	for _, addr := range []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "fd20:ce::254"} {
		g.Listeners[0].Routes[0].Backend = Backend{Name: "web", Discovered: true, Endpoints: []Endpoint{{Host: addr, Port: 80}}}
		if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
			t.Errorf("a discovered metadata address %s: %v", addr, err)
		}
		if DiscoveredEndpointAllowed(addr) {
			t.Errorf("%s allowed", addr)
		}
	}
}

// What a route owner changes day to day, a route's match, policy or backend
// endpoints, leaves the listener's bytes as they were: Envoy then has no
// listener update, and drains nothing. Endpoints changing leave the cluster
// as it was too.
func TestRouteChangesLeaveTheListenerAsItWas(t *testing.T) {
	base, err := Generate(wafSample())
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*Gateway){
		"waf":       func(g *Gateway) { g.Listeners[0].Routes[0].WAFConfig = "version 1\nmode block\n" },
		"path":      func(g *Gateway) { g.Listeners[0].Routes[2].PathPrefix = "/api/other" },
		"endpoints": func(g *Gateway) { g.Listeners[0].Routes[0].Backend = backend("web", "10.0.0.1", "10.0.0.3") },
		"new route": func(g *Gateway) {
			g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{Name: "more", PathPrefix: "/more", Backend: backend("more", "10.0.0.5"), WAFConfig: "version 1\nmode observe\n"})
		},
		"access": func(g *Gateway) { g.Listeners[0].Routes[0].Access = &Access{Deny: prefixes("192.0.2.0/24")} },
	}
	for name, change := range changes {
		g := wafSample()
		change(&g)
		res, err := Generate(g)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if marshal(t, res.Listeners[0]) != marshal(t, base.Listeners[0]) {
			t.Errorf("%s: the listener changed", name)
		}
		if name == "endpoints" {
			if marshal(t, res.Routes[0]) != marshal(t, base.Routes[0]) {
				t.Error("endpoints: the route table changed")
			}
			for i := range res.Clusters {
				if marshal(t, res.Clusters[i]) != marshal(t, base.Clusters[i]) {
					t.Errorf("endpoints: cluster %s changed", res.Clusters[i].Name)
				}
			}
		} else if marshal(t, res.Routes[0]) == marshal(t, base.Routes[0]) {
			t.Errorf("%s: the route table did not change", name)
		}
	}
}

// The static form is the same configuration: the route table inside the
// listener, the endpoints inside the cluster, and nothing left to ask for.
func TestStaticInlinesRoutesAndEndpoints(t *testing.T) {
	g := wafSample()
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	before := marshal(t, res.Listeners[0])
	static, err := res.Static()
	if err != nil {
		t.Fatal(err)
	}
	if marshal(t, res.Listeners[0]) != before {
		t.Error("Static changed what it was given")
	}
	if len(static.Routes) != 0 || len(static.Endpoints) != 0 {
		t.Errorf("left apart: %d route tables, %d endpoint sets", len(static.Routes), len(static.Endpoints))
	}
	for _, l := range static.Listeners {
		if err := l.ValidateAll(); err != nil {
			t.Fatal(err)
		}
		hcm := &hcmv3.HttpConnectionManager{}
		if err := l.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(hcm.GetRouteConfig(), res.Routes[0]) {
			t.Error("the inlined route table differs")
		}
	}
	for _, c := range static.Clusters {
		if err := c.ValidateAll(); err != nil {
			t.Fatal(err)
		}
		if c.GetType() == clusterv3.Cluster_EDS || c.EdsClusterConfig != nil || c.LoadAssignment == nil {
			t.Errorf("%s: %v", c.Name, c)
		}
	}
	missing := *res
	missing.Routes = nil
	if _, err := missing.Static(); err == nil {
		t.Error("a listener naming a missing route table was inlined")
	}
}
