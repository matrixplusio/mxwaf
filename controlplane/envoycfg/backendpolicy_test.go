package envoycfg

import (
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

func discovered(name string, p *BackendPolicy) Backend {
	b := backend(name, "10.0.0.5")
	b.Discovered, b.Policy = true, p
	return b
}

func clusterOf(t *testing.T, res *Resources, name string) *clusterv3.Cluster {
	t.Helper()
	for _, c := range res.Clusters {
		if c.Name == "edge/"+name {
			return c
		}
	}
	t.Fatalf("no cluster %s", name)
	return nil
}

func oneRoute(b Backend) Gateway {
	return l4Gateway(Listener{Name: "p80", Port: 80, Routes: []Route{{Name: "r", PathPrefix: "/", Backend: b}}})
}

func TestBackendPolicyCluster(t *testing.T) {
	p := &BackendPolicy{
		LoadBalancer:     &LoadBalancing{Type: LBLeastRequest, SlowStart: 30 * time.Second},
		CircuitBreaker:   &CircuitBreaker{MaxConnections: 10, MaxRequests: 20},
		OutlierDetection: &OutlierDetection{ConsecutiveGatewayErrors: 3, Interval: 10 * time.Second},
		HealthCheck: &HealthCheck{Path: "/healthz", Host: "api.shop.svc", ExpectedStatuses: []StatusRange{{200, 299}, {404, 404}}, Interval: 5 * time.Second, Timeout: time.Second,
			HealthyThreshold: 2, UnhealthyThreshold: 3},
	}
	res, err := Generate(oneRoute(discovered("shop.api.80", p)))
	if err != nil {
		t.Fatal(err)
	}
	c := clusterOf(t, res, "shop.api.80")
	if c.LbPolicy != clusterv3.Cluster_LEAST_REQUEST || c.GetLeastRequestLbConfig().GetSlowStartConfig().GetSlowStartWindow().AsDuration() != 30*time.Second {
		t.Errorf("lb %v %v", c.LbPolicy, c.LbConfig)
	}
	th := c.GetCircuitBreakers().GetThresholds()
	if len(th) != 1 || th[0].GetMaxConnections().GetValue() != 10 || th[0].GetMaxRequests().GetValue() != 20 || th[0].GetMaxPendingRequests().GetValue() != defaultPendingRequests || th[0].RetryBudget == nil {
		t.Errorf("circuit breakers %v", th)
	}
	od := c.GetOutlierDetection()
	if od.GetConsecutiveGatewayFailure().GetValue() != 3 || od.GetEnforcingConsecutiveGatewayFailure().GetValue() != 100 || od.Consecutive_5Xx != nil {
		t.Errorf("outlier %v", od)
	}
	hc := c.GetHealthChecks()
	if len(hc) != 1 {
		t.Fatalf("health checks %v", hc)
	}
	h := hc[0].GetHttpHealthCheck()
	want := []*typev3.Int64Range{{Start: 200, End: 300}, {Start: 404, End: 405}}
	if h.Path != "/healthz" || h.Host != "api.shop.svc" || len(h.ExpectedStatuses) != 2 || h.ExpectedStatuses[0].End != want[0].End || h.ExpectedStatuses[1].Start != 404 || h.ExpectedStatuses[1].End != 405 ||
		h.CodecClientType != typev3.CodecClientType_HTTP1 || hc[0].GetUnhealthyThreshold().GetValue() != 3 {
		t.Errorf("health check %v", hc[0])
	}

	// An explicit retry cap replaces the budget, which Envoy would let win.
	p.CircuitBreaker.MaxRetries = 5
	res, _ = Generate(oneRoute(discovered("shop.api.80", p)))
	if th := clusterOf(t, res, "shop.api.80").GetCircuitBreakers().GetThresholds(); th[0].RetryBudget != nil || th[0].GetMaxRetries().GetValue() != 5 {
		t.Errorf("max retries %v", th)
	}

	// Not discovered: the endpoint is a cluster IP, which is not checked.
	b := discovered("shop.api.80", p)
	b.Discovered = false
	res, _ = Generate(oneRoute(b))
	if hc := clusterOf(t, res, "shop.api.80").GetHealthChecks(); len(hc) != 0 {
		t.Errorf("cluster IP checked: %v", hc)
	}

	// HTTP/2 over TLS: the check speaks HTTP/2, over the cluster's TLS.
	b = discovered("shop.api.443.tls.h2", p)
	b.HTTP2, b.TLS = true, &UpstreamTLS{ServerName: "api.example.com", CAPEM: caPEM(t)}
	res, err = Generate(oneRoute(b))
	if err != nil {
		t.Fatal(err)
	}
	c = clusterOf(t, res, "shop.api.443.tls.h2")
	if c.TransportSocket == nil || c.GetHealthChecks()[0].GetHttpHealthCheck().CodecClientType != typev3.CodecClientType_HTTP2 || c.LbPolicy != clusterv3.Cluster_LEAST_REQUEST {
		t.Errorf("tls h2 cluster %v", c)
	}

	for _, tc := range []struct {
		lb   LoadBalancing
		want clusterv3.Cluster_LbPolicy
	}{
		{LoadBalancing{Type: LBRoundRobin, SlowStart: time.Second}, clusterv3.Cluster_ROUND_ROBIN},
		{LoadBalancing{Type: LBRandom}, clusterv3.Cluster_RANDOM},
		{LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{SourceIP: true}}, clusterv3.Cluster_RING_HASH},
	} {
		lb := tc.lb
		res, err := Generate(oneRoute(discovered("shop.api.80", &BackendPolicy{LoadBalancer: &lb})))
		if err != nil {
			t.Fatal(err)
		}
		if c := clusterOf(t, res, "shop.api.80"); c.LbPolicy != tc.want || (lb.Type == LBRoundRobin) != (c.GetRoundRobinLbConfig().GetSlowStartConfig() != nil) {
			t.Errorf("%s: %v %v", lb.Type, c.LbPolicy, c.LbConfig)
		}
	}
}

func routeActionOf(t *testing.T, g Gateway, name string) *routev3.RouteAction {
	t.Helper()
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == name {
					return r.GetRoute()
				}
			}
		}
	}
	t.Fatalf("no route %s", name)
	return nil
}

// The hash key goes on the route, when the route's backends agree on it.
func TestHashPolicyOnRoutes(t *testing.T) {
	hash := func(k HashKey) *BackendPolicy {
		return &BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBConsistentHash, Hash: &k}}
	}
	cookie := HashKey{Cookie: &HashCookie{Name: "s", TTL: time.Hour, Path: "/"}}
	r := routeActionOf(t, oneRoute(discovered("a", hash(cookie))), "r")
	if c := r.GetHashPolicy(); len(c) != 1 || c[0].GetCookie().GetName() != "s" || c[0].GetCookie().GetTtl().AsDuration() != time.Hour || c[0].GetCookie().GetPath() != "/" {
		t.Errorf("cookie %v", c)
	}
	r = routeActionOf(t, oneRoute(discovered("a", hash(HashKey{Header: "x-user"}))), "r")
	if h := r.GetHashPolicy(); len(h) != 1 || h[0].GetHeader().GetHeaderName() != "x-user" {
		t.Errorf("header %v", h)
	}
	if h := routeActionOf(t, oneRoute(discovered("a", nil)), "r").GetHashPolicy(); h != nil {
		t.Errorf("hash without a policy: %v", h)
	}

	split := func(a, b *BackendPolicy) Gateway {
		return l4Gateway(Listener{Name: "p80", Port: 80, Routes: []Route{{Name: "r", PathPrefix: "/", Split: []WeightedBackend{
			{Backend: discovered("a", a), Weight: 1}, {Backend: discovered("b", b), Weight: 1},
		}}}})
	}
	// One hashing backend, or two on the same key: hashed.
	if h := routeActionOf(t, split(hash(HashKey{SourceIP: true}), nil), "r").GetHashPolicy(); len(h) != 1 || !h[0].GetConnectionProperties().GetSourceIp() {
		t.Errorf("one hashing backend: %v", h)
	}
	if h := routeActionOf(t, split(hash(cookie), hash(cookie)), "r").GetHashPolicy(); len(h) != 1 {
		t.Errorf("same key: %v", h)
	}
	// Different keys: none, and RouteHash says why.
	g := split(hash(cookie), hash(HashKey{Header: "x-user"}))
	if h := routeActionOf(t, g, "r").GetHashPolicy(); h != nil {
		t.Errorf("different keys hashed: %v", h)
	}
	if _, conflict := RouteHash(g.Listeners[0].Routes[0].Split); !conflict {
		t.Error("no conflict reported")
	}
	// Mirrors do not count.
	g = oneRoute(discovered("a", hash(cookie)))
	g.Listeners[0].Routes[0].Mirrors = []Mirror{{Backend: discovered("m", hash(HashKey{Header: "x"})), PerMillion: 1}}
	if h := routeActionOf(t, g, "r").GetHashPolicy(); len(h) != 1 || h[0].GetCookie() == nil {
		t.Errorf("mirror changed the hash: %v", h)
	}
}

// Forwarded connections: source-address hashing on the TCP proxy, and
// nothing that needs HTTP.
func TestBackendPolicyOnForwardedConnections(t *testing.T) {
	src := &BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{SourceIP: true}}, CircuitBreaker: &CircuitBreaker{MaxConnections: 5},
		OutlierDetection: &OutlierDetection{Consecutive5xx: 3}}
	tcp := func(p *BackendPolicy) Gateway {
		return l4Gateway(Listener{Name: "p5432", Port: 5432, L4: &L4Listener{Routes: []L4Route{{Name: "shop.db.tcp", Backends: []WeightedBackend{{Backend: discovered("shop.db.5432.l4", p), Weight: 1}}}}}})
	}
	res, err := Generate(tcp(src))
	if err != nil {
		t.Fatal(err)
	}
	if tp := tcpProxyOf(t, res.Listeners[0].FilterChains[0]); len(tp.HashPolicy) != 1 || tp.HashPolicy[0].GetSourceIp() == nil {
		t.Errorf("tcp hash %v", tp.HashPolicy)
	}
	c := clusterOf(t, res, "shop.db.5432.l4")
	if c.LbPolicy != clusterv3.Cluster_RING_HASH || c.GetCircuitBreakers().GetThresholds()[0].GetMaxConnections().GetValue() != 5 || c.GetOutlierDetection().GetConsecutive_5Xx().GetValue() != 3 {
		t.Errorf("cluster %v", c)
	}
	// The reject cluster never takes a policy.
	for _, c := range res.Clusters {
		if strings.HasSuffix(c.Name, ".mxwaf-reject") && (c.LbPolicy != 0 || c.OutlierDetection != nil || c.HealthChecks != nil) {
			t.Errorf("reject cluster %v", c)
		}
	}
	for name, p := range map[string]*BackendPolicy{
		"health check": {HealthCheck: &HealthCheck{Path: "/", ExpectedStatuses: []StatusRange{{200, 200}}, Interval: time.Second, Timeout: time.Second, HealthyThreshold: 1, UnhealthyThreshold: 1}},
		"header hash":  {LoadBalancer: &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Header: "x"}}},
	} {
		if _, err := Generate(tcp(p)); err == nil || !strings.Contains(err.Error(), "forwarded connections") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The generator checks a policy again; each of these is refused.
func TestBackendPolicyValidation(t *testing.T) {
	ok := func() *BackendPolicy {
		return &BackendPolicy{HealthCheck: &HealthCheck{Path: "/", Host: "web.shop.svc", ExpectedStatuses: []StatusRange{{200, 200}}, Interval: time.Second, Timeout: time.Second, HealthyThreshold: 1, UnhealthyThreshold: 1}}
	}
	if _, err := Generate(oneRoute(discovered("a", ok()))); err != nil {
		t.Fatalf("base: %v", err)
	}
	for name, mutate := range map[string]func(*BackendPolicy){
		"path url":          func(p *BackendPolicy) { p.HealthCheck.Path = "http://other.example/" },
		"no host":           func(p *BackendPolicy) { p.HealthCheck.Host = "" },
		"cluster name host": func(p *BackendPolicy) { p.HealthCheck.Host = "edge/shop.web.80" },
		"host with user":    func(p *BackendPolicy) { p.HealthCheck.Host = "a@b.example" },
		"host with space":   func(p *BackendPolicy) { p.HealthCheck.Host = "a b" },
		"path authority":    func(p *BackendPolicy) { p.HealthCheck.Path = "//other.example/" },
		"path backslash":    func(p *BackendPolicy) { p.HealthCheck.Path = `/\x` },
		"path newline":      func(p *BackendPolicy) { p.HealthCheck.Path = "/\r\nHost: x" },
		"status range":      func(p *BackendPolicy) { p.HealthCheck.ExpectedStatuses = []StatusRange{{200, 600}} },
		"no status":         func(p *BackendPolicy) { p.HealthCheck.ExpectedStatuses = nil },
		"timeout":           func(p *BackendPolicy) { p.HealthCheck.Timeout = 2 * time.Second },
		"interval":          func(p *BackendPolicy) { p.HealthCheck.Interval = time.Millisecond },
		"threshold":         func(p *BackendPolicy) { p.HealthCheck.HealthyThreshold = 11 },
		"lb":                func(p *BackendPolicy) { p.LoadBalancer = &LoadBalancing{Type: "Maglev"} },
		"hash without key":  func(p *BackendPolicy) { p.LoadBalancer = &LoadBalancing{Type: LBConsistentHash} },
		"two keys": func(p *BackendPolicy) {
			p.LoadBalancer = &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Header: "x", SourceIP: true}}
		},
		"pseudo header": func(p *BackendPolicy) {
			p.LoadBalancer = &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Header: ":authority"}}
		},
		"cookie path": func(p *BackendPolicy) {
			p.LoadBalancer = &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Cookie: &HashCookie{Name: "s", TTL: time.Hour, Path: "/;Domain=x"}}}
		},
		"cookie ttl": func(p *BackendPolicy) {
			p.LoadBalancer = &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Cookie: &HashCookie{Name: "s"}}}
		},
		"slow start random": func(p *BackendPolicy) { p.LoadBalancer = &LoadBalancing{Type: LBRandom, SlowStart: time.Second} },
		"circuit":           func(p *BackendPolicy) { p.CircuitBreaker = &CircuitBreaker{MaxRequests: MaxCircuit + 1} },
		"outlier":           func(p *BackendPolicy) { p.OutlierDetection = &OutlierDetection{MaxEjectionPercent: 101} },
	} {
		p := ok()
		mutate(p)
		if _, err := Generate(oneRoute(discovered("a", p))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One backend defined with two policies is refused, like different
	// endpoints.
	g := l4Gateway(Listener{Name: "p80", Port: 80, Routes: []Route{
		{Name: "r", PathPrefix: "/", Backend: discovered("a", ok())},
		{Name: "s", PathPrefix: "/s", Backend: discovered("a", nil)},
	}})
	if _, err := Generate(g); err == nil {
		t.Error("one backend with two policies accepted")
	}
}

// The proxy's hash cookie is Secure and SameSite=Lax on HTTPS listeners,
// and plain on HTTP ones.
func TestHashCookieAttributes(t *testing.T) {
	k := HashKey{Cookie: &HashCookie{Name: "s", TTL: time.Hour}}
	bs := []WeightedBackend{{Backend: discovered("a", &BackendPolicy{LoadBalancer: &LoadBalancing{Type: LBConsistentHash, Hash: &k}}), Weight: 1}}
	if a := hashPolicy(bs, false)[0].GetCookie().GetAttributes(); len(a) != 0 {
		t.Errorf("HTTP: %v", a)
	}
	a := hashPolicy(bs, true)[0].GetCookie().GetAttributes()
	if len(a) != 2 || a[0].Name != "Secure" || a[0].Value != "" || a[1].Name != "SameSite" || a[1].Value != "Lax" {
		t.Errorf("HTTPS: %v", a)
	}
	// Through the generator: the listener's TLS decides.
	g := tlsSample(t)
	g.Listeners[0].Routes[0].Backend = discovered("web", bs[0].Backend.Policy)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == "root" {
					found = true
					if len(r.GetRoute().GetHashPolicy()[0].GetCookie().GetAttributes()) != 2 {
						t.Errorf("route %v", r.GetRoute().GetHashPolicy())
					}
				}
			}
		}
	}
	if !found {
		t.Fatal("no root route")
	}
}
