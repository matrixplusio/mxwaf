package envoycfg

import (
	"errors"
	previoushostsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/retry/host/previous_hosts/v3"
	"slices"
	"testing"
	"time"
)

// Without a policy a request is retried once, and only when it cannot have
// reached the backend; no timeout is set beyond Envoy's own.
func TestDefaultRetryIsSafeToReplay(t *testing.T) {
	r := routeNamed(t, sample(), 1, "api").GetRoute()
	p := r.GetRetryPolicy()
	if p.GetRetryOn() != "connect-failure,refused-stream,reset-before-request" || p.GetNumRetries().GetValue() != 1 ||
		p.GetPerTryTimeout() != nil || len(p.GetRetriableStatusCodes()) != 0 || r.GetTimeout() != nil {
		t.Errorf("route %v", r)
	}
}

func TestExplicitRetryAndTimeouts(t *testing.T) {
	g := sample()
	api := &g.Listeners[0].Routes[1]
	api.RequestTimeout, api.BackendRequestTimeout = 30*time.Second, 5*time.Second
	api.Retry = &Retry{Attempts: 3, Codes: []uint32{504, 503}, Backoff: 100 * time.Millisecond}
	r := routeNamed(t, g, 1, "api").GetRoute()
	p := r.GetRetryPolicy()
	if r.GetTimeout().AsDuration() != 30*time.Second || p.GetPerTryTimeout().AsDuration() != 5*time.Second ||
		p.GetRetryOn() != "connect-failure,refused-stream,reset,retriable-status-codes" || p.GetNumRetries().GetValue() != 3 ||
		!slices.Equal(p.GetRetriableStatusCodes(), []uint32{503, 504}) || p.GetRetryBackOff().GetBaseInterval().AsDuration() != 100*time.Millisecond {
		t.Errorf("route %v", r)
	}
	// Without codes, statuses are not retried.
	api.Retry.Codes = nil
	if on := routeNamed(t, g, 1, "api").GetRoute().GetRetryPolicy().GetRetryOn(); on != "connect-failure,refused-stream,reset" {
		t.Errorf("retry on %q", on)
	}
}

// Every backend's retries are held to a share of its active requests.
func TestRetryBudgetOnEveryCluster(t *testing.T) {
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		th := c.GetCircuitBreakers().GetThresholds()
		if len(th) != 1 || th[0].GetRetryBudget().GetBudgetPercent().GetValue() != 20 || th[0].GetRetryBudget().GetMinRetryConcurrency().GetValue() != 3 {
			t.Errorf("%s: %v", c.Name, c.GetCircuitBreakers())
		}
		// Envoy's default of 1024 would cap WebSocket connections: without
		// the proxies' own cap in the model, connections stay unbounded,
		// and waiting requests are capped (backendLimits).
		if len(th) == 1 && (th[0].GetMaxConnections().GetValue() != unboundedThreshold ||
			th[0].GetMaxPendingRequests().GetValue() != defaultPendingRequests || th[0].GetMaxRequests().GetValue() != unboundedThreshold) {
			t.Errorf("%s: thresholds %v", c.Name, th[0])
		}
	}
}

func TestRetryValidation(t *testing.T) {
	cases := map[string]func(*Route){
		"long request":     func(r *Route) { r.RequestTimeout = MaxRequestTimeout + 1 },
		"negative":         func(r *Route) { r.BackendRequestTimeout = -1 },
		"backend > total":  func(r *Route) { r.RequestTimeout, r.BackendRequestTimeout = time.Second, 2*time.Second },
		"no attempts":      func(r *Route) { r.Retry = &Retry{} },
		"many attempts":    func(r *Route) { r.Retry = &Retry{Attempts: MaxRetryAttempts + 1} },
		"long backoff":     func(r *Route) { r.Retry = &Retry{Attempts: 1, Backoff: MaxRetryBackoff + 1} },
		"4xx code":         func(r *Route) { r.Retry = &Retry{Attempts: 1, Codes: []uint32{429}} },
		"code twice":       func(r *Route) { r.Retry = &Retry{Attempts: 1, Codes: []uint32{503, 503}} },
		"code out of http": func(r *Route) { r.Retry = &Retry{Attempts: 1, Codes: []uint32{600}} },
	}
	for name, mutate := range cases {
		g := sample()
		mutate(&g.Listeners[0].Routes[1])
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A backend timeout alone is fine: the whole keeps Envoy's default.
	g := sample()
	g.Listeners[0].Routes[1].BackendRequestTimeout = time.Minute
	if _, err := Generate(g); err != nil {
		t.Error(err)
	}
}

// Every retry the proxy makes, default or asked for, on HTTP and gRPC routes
// and splits alike, goes to an endpoint the request has not tried yet where
// there is one (least request would otherwise pick the failed one again).
func TestRetriesAvoidPreviousHosts(t *testing.T) {
	g := splitSample(1, 1)
	g.Listeners[0].Routes[0].Retry = &Retry{Attempts: 2}
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{Name: "rpc", Hostnames: []string{"rpc.example.com"}, PathPrefix: "/", GRPC: true,
		Backend: Backend{Name: "rpc", HTTP2: true, Endpoints: []Endpoint{{Host: "10.0.0.8", Port: 9090}}}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				a := r.GetRoute()
				if a == nil || r.Name == ".mxwaf-challenge" {
					continue
				}
				seen++
				p := a.GetRetryPolicy()
				hp := p.GetRetryHostPredicate()
				if len(hp) != 1 || hp[0].Name != previousHostsName || p.GetHostSelectionRetryMaxAttempts() != 10 {
					t.Fatalf("%s/%s: retry %v", vh.Name, r.Name, p)
				}
				pred := &previoushostsv3.PreviousHostsPredicate{}
				if err := hp[0].GetTypedConfig().UnmarshalTo(pred); err != nil {
					t.Fatalf("%s/%s: predicate %v", vh.Name, r.Name, err)
				}
			}
		}
	}
	if seen < 4 {
		t.Errorf("only %d forwarding routes looked at", seen)
	}
}
