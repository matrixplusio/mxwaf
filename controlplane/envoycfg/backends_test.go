package envoycfg

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func splitSample(weights ...uint32) Gateway {
	g := sample()
	r := &g.Listeners[0].Routes[1] // api
	r.Backend = Backend{}
	for i, w := range weights {
		name := []string{"blue", "green", "red"}[i]
		r.Split = append(r.Split, WeightedBackend{Backend: backend(name, "10.1.0."+string(rune('1'+i))), Weight: w})
	}
	return g
}

func TestWeightedSplit(t *testing.T) {
	res, err := Generate(splitSample(90, 10, 0))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range res.Clusters {
		names = append(names, c.Name)
	}
	// Every backend gets a cluster, the one at weight 0 included, so that
	// turning it up later is a weight change only.
	for _, want := range []string{"edge/blue", "edge/green", "edge/red"} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("no cluster %s in %v", want, names)
		}
	}
	r := routeNamed(t, splitSample(90, 10, 0), 1, "api")
	wc := r.GetRoute().GetWeightedClusters().GetClusters()
	if len(wc) != 2 || wc[0].Name != "edge/blue" || wc[0].Weight.GetValue() != 90 || wc[1].Name != "edge/green" || wc[1].Weight.GetValue() != 10 {
		t.Errorf("weighted clusters %v", wc)
	}
}

// All weights 0: Gateway API asks for 500, not for the route to vanish.
func TestAllWeightsZero(t *testing.T) {
	r := routeNamed(t, splitSample(0, 0), 1, "api")
	if r.GetDirectResponse().GetStatus() != noBackendStatus || r.GetRoute() != nil {
		t.Errorf("route %v", r)
	}
}

// The WAF filter is off on a route that reaches no backend: its response
// rules would otherwise answer the 500 with a block. A route with a backend
// left keeps it.
func TestAllWeightsZeroWAFOff(t *testing.T) {
	for _, weights := range [][]uint32{{0, 0}, {0, 1}} {
		g := splitSample(weights...)
		g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
		for i := range g.Listeners[0].Routes {
			g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode block\n"
		}
		r := routeNamed(t, g, 1, "api")
		off := &routev3.FilterConfig{}
		disabled := r.TypedPerFilterConfig["mxwaf"].UnmarshalTo(off) == nil && off.Disabled
		if want := weights[1] == 0; disabled != want {
			t.Errorf("weights %v: WAF off %v, want %v", weights, disabled, want)
		}
	}
}

// A route whose backends are invalid answers 500 like one whose weights are
// all 0, with no cluster and the WAF filter off.
func TestNoBackend(t *testing.T) {
	g := sample()
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode block\n"
	}
	api := &g.Listeners[0].Routes[1]
	api.Backend, api.NoBackend = Backend{}, true
	r := routeNamed(t, g, 1, "api")
	off := &routev3.FilterConfig{}
	if r.GetDirectResponse().GetStatus() != noBackendStatus || r.TypedPerFilterConfig["mxwaf"].UnmarshalTo(off) != nil || !off.Disabled {
		t.Errorf("route %v", r)
	}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		if c.Name == "edge/api" {
			t.Error("a cluster for a route without backends")
		}
	}
	api.Backend = backend("api", "10.0.0.3")
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("a backend on a route without backends: %v", err)
	}
}

// Distinct backends are bounded across the gateway, not only per route.
func TestClusterTotal(t *testing.T) {
	g := sample()
	l := &g.Listeners[0]
	for i := 0; 3+i*MaxBackendsPerRoute <= MaxTotalClusters; i++ { // 3: the sample's own
		r := Route{Name: "r" + strconv.Itoa(i), PathPrefix: "/r" + strconv.Itoa(i)}
		for j := range MaxBackendsPerRoute {
			r.Split = append(r.Split, WeightedBackend{Backend: backend("b"+strconv.Itoa(i)+"-"+strconv.Itoa(j), "10.3.0.1"), Weight: 1})
		}
		l.Routes = append(l.Routes, r)
	}
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "distinct backends") {
		t.Errorf("%v", err)
	}
}

func TestSplitValidation(t *testing.T) {
	cases := map[string]func(*Route){
		"both":         func(r *Route) { r.Backend = backend("x", "10.0.0.1") },
		"twice":        func(r *Route) { r.Split[1].Backend = r.Split[0].Backend },
		"heavy":        func(r *Route) { r.Split[0].Weight = MaxBackendWeight + 1 },
		"no endpoints": func(r *Route) { r.Split[1].Backend.Endpoints = nil },
		"too many": func(r *Route) {
			for len(r.Split) <= MaxBackendsPerRoute {
				r.Split = append(r.Split, WeightedBackend{Backend: backend("b"+string(rune('a'+len(r.Split))), "10.2.0.1"), Weight: 1})
			}
		},
	}
	for name, mutate := range cases {
		g := splitSample(1, 1)
		mutate(&g.Listeners[0].Routes[1])
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A split left with one backend names its cluster directly, unless the
// entry carries something a plain cluster cannot.
func TestDirectCluster(t *testing.T) {
	cluster := func(g Gateway) (string, int) {
		t.Helper()
		a := routeNamed(t, g, 1, "api").GetRoute()
		return a.GetCluster(), len(a.GetWeightedClusters().GetClusters())
	}
	if c, n := cluster(splitSample(7)); c != "edge/blue" || n != 0 {
		t.Errorf("one backend: cluster %q, %d weighted", c, n)
	}
	// Weight 0 is left out of the split, which leaves one.
	if c, n := cluster(splitSample(0, 3)); c != "edge/green" || n != 0 {
		t.Errorf("one backend left: cluster %q, %d weighted", c, n)
	}
	if c, n := cluster(splitSample(1, 1)); c != "" || n != 2 {
		t.Errorf("two backends: cluster %q, %d weighted", c, n)
	}
	headers := splitSample(7)
	headers.Listeners[0].Routes[1].Split[0].RequestHeaders = HeaderMods{Set: []Header{{"x-a", "1"}}}
	if c, n := cluster(headers); c != "" || n != 1 {
		t.Errorf("headers of its own: cluster %q, %d weighted", c, n)
	}
	// The invalid backends' share must still be answered 500.
	invalid := splitSample(7)
	invalid.Listeners[0].Routes[1].InvalidWeight = 1
	a := routeNamed(t, invalid, 1, "api").GetRoute()
	if a.GetCluster() != "" || len(a.GetWeightedClusters().GetClusters()) != 2 || a.ClusterNotFoundResponseCode != routev3.RouteAction_INTERNAL_SERVER_ERROR {
		t.Errorf("invalid share: %v", a)
	}
	// What a split cannot carry over is left alone, whoever set it.
	for name, a := range map[string]*routev3.RouteAction{
		"total weight": {ClusterSpecifier: &routev3.RouteAction_WeightedClusters{WeightedClusters: &routev3.WeightedCluster{
			Clusters: []*routev3.WeightedCluster_ClusterWeight{{Name: "c", Weight: wrapperspb.UInt32(1)}}, TotalWeight: wrapperspb.UInt32(1),
		}}},
		"host rewrite": {ClusterSpecifier: &routev3.RouteAction_WeightedClusters{WeightedClusters: &routev3.WeightedCluster{
			Clusters: []*routev3.WeightedCluster_ClusterWeight{{Name: "c", Weight: wrapperspb.UInt32(1), HostRewriteSpecifier: &routev3.WeightedCluster_ClusterWeight_HostRewriteLiteral{HostRewriteLiteral: "x"}}},
		}}},
		"filter config": {ClusterSpecifier: &routev3.RouteAction_WeightedClusters{WeightedClusters: &routev3.WeightedCluster{
			Clusters: []*routev3.WeightedCluster_ClusterWeight{{Name: "c", Weight: wrapperspb.UInt32(1), TypedPerFilterConfig: map[string]*anypb.Any{"f": {}}}},
		}}},
	} {
		directCluster(a)
		if a.GetCluster() != "" {
			t.Errorf("%s: made direct", name)
		}
	}
}

// Least request where nothing chose an algorithm; what a policy chose stays.
func TestDefaultLoadBalancer(t *testing.T) {
	for name, c := range map[string]struct {
		policy *BackendPolicy
		want   clusterv3.Cluster_LbPolicy
		config bool
	}{
		"none":            {nil, clusterv3.Cluster_LEAST_REQUEST, false},
		"limits only":     {&BackendPolicy{CircuitBreaker: &CircuitBreaker{MaxRequests: 5}}, clusterv3.Cluster_LEAST_REQUEST, false},
		"round robin":     {&BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBRoundRobin}}, clusterv3.Cluster_ROUND_ROBIN, false},
		"slow start":      {&BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBRoundRobin, SlowStart: time.Second}}, clusterv3.Cluster_ROUND_ROBIN, true},
		"least request":   {&BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBLeastRequest, SlowStart: time.Second}}, clusterv3.Cluster_LEAST_REQUEST, true},
		"random":          {&BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBRandom}}, clusterv3.Cluster_RANDOM, false},
		"consistent hash": {&BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{SourceIP: true}}}, clusterv3.Cluster_RING_HASH, false},
	} {
		b := backend("web", "10.0.0.1")
		b.Policy = c.policy
		cl, _, err := cluster(sample(), b, true)
		if err != nil {
			t.Fatal(err)
		}
		if cl.LbPolicy != c.want || (cl.LbConfig != nil) != c.config {
			t.Errorf("%s: %v, config %v", name, cl.LbPolicy, cl.LbConfig)
		}
	}
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		if c.LbPolicy != clusterv3.Cluster_LEAST_REQUEST {
			t.Errorf("%s: %v", c.Name, c.LbPolicy)
		}
	}
}
