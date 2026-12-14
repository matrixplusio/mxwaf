package kube

import (
	"maps"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func policyObject(ns, name string, age time.Duration, spec v1alpha1.BackendPolicySpec) v1alpha1.BackendPolicy {
	return v1alpha1.BackendPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))},
		Spec:       spec,
	}
}

func serviceTarget(name string, section ...string) v1alpha1.BackendPolicyTargetRef {
	t := v1alpha1.BackendPolicyTargetRef{Kind: "Service", Name: name}
	if len(section) > 0 {
		t.SectionName = &section[0]
	}
	return t
}

// namedServices adds a Service with named ports to the shared table.
func namedServices() map[policy.ObjectRef]Service {
	m := maps.Clone(services)
	m[policy.ObjectRef{Namespace: "shop", Name: "multi"}] = Service{ClusterIP: "10.96.0.60", Ports: []int32{80, 9090}, Selector: true,
		PortNames: map[int32]string{80: "http", 9090: "metrics"}}
	return m
}

func targetReasons(bp BackendPolicies, ns, name string) []string {
	var out []string
	for _, s := range bp.Status[policy.ObjectRef{Namespace: ns, Name: name}] {
		out = append(out, s.Reason)
	}
	return out
}

func TestBackendPolicySettings(t *testing.T) {
	d := func(s string) *v1alpha1.Duration { v := v1alpha1.Duration(s); return &v }
	spec := v1alpha1.BackendPolicySpec{
		TargetRefs:       []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")},
		LoadBalancer:     &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash, ConsistentHash: &v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "sticky", TTL: "1h", Path: "/"}}},
		CircuitBreaker:   &v1alpha1.CircuitBreaker{MaxConnections: ptr(int32(100)), MaxRetries: ptr(int32(3))},
		OutlierDetection: &v1alpha1.OutlierDetection{ConsecutiveGatewayErrors: ptr(int32(5)), Interval: d("10s"), BaseEjectionTime: d("30s"), MaxEjectionPercent: ptr(int32(50))},
		HealthCheck:      &v1alpha1.HealthCheck{HTTP: v1alpha1.HTTPHealthCheck{Path: "/healthz"}, Interval: "5s", Timeout: "500ms", UnhealthyThreshold: ptr(int32(4))},
		SendTimeout:      d("45s"),
	}
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{policyObject("shop", "p", 0, spec)}, services)
	got, ok := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080})
	want := BackendSettings{Policy: policy.ObjectRef{Namespace: "shop", Name: "p"}, BackendPolicy: envoycfg.BackendPolicy{
		LoadBalancer:     &LoadBalancing{Type: LBConsistentHash, Hash: &HashKey{Cookie: &HashCookie{Name: "sticky", TTL: time.Hour, Path: "/"}}},
		CircuitBreaker:   &CircuitBreaker{MaxConnections: 100, MaxRetries: 3},
		OutlierDetection: &OutlierDetection{ConsecutiveGatewayErrors: 5, Interval: 10 * time.Second, BaseEjectionTime: 30 * time.Second, MaxEjectionPercent: 50},
		HealthCheck: &HealthCheck{Path: "/healthz", ExpectedStatuses: []StatusRange{{Start: 200, End: 200}}, Interval: 5 * time.Second, Timeout: 500 * time.Millisecond,
			HealthyThreshold: 2, UnhealthyThreshold: 4},
		SendTimeout: 45 * time.Second,
	}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if r := targetReasons(bp, "shop", "p"); !reflect.DeepEqual(r, []string{BackendPolicyAccepted}) {
		t.Errorf("status %v", bp.Status)
	}
	h := spec
	h.LoadBalancer = &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash, ConsistentHash: &v1alpha1.ConsistentHash{Header: &v1alpha1.HashHeader{Name: "X-User"}}}
	bp = ResolveBackendPolicies([]v1alpha1.BackendPolicy{policyObject("shop", "p", 0, h)}, services)
	if got, _ := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080}); got.LoadBalancer == nil || got.LoadBalancer.Hash.Header != "x-user" {
		t.Errorf("header hash %+v", got.LoadBalancer)
	}
}

// The oldest policy on a port wins whichever order they come in, and
// swapping their ages swaps the winner.
func TestBackendPolicyConflict(t *testing.T) {
	spec := func(n int32) v1alpha1.BackendPolicySpec {
		return v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")}, CircuitBreaker: &v1alpha1.CircuitBreaker{MaxRequests: ptr(n)}}
	}
	port := ServicePort{Namespace: "shop", Name: "cart", Port: 8080}
	for _, tc := range []struct {
		ageA, ageB time.Duration
		winner     string
	}{{0, time.Hour, "a"}, {time.Hour, 0, "b"}, {0, 0, "a"}} {
		for _, order := range [][]v1alpha1.BackendPolicy{
			{policyObject("shop", "a", tc.ageA, spec(1)), policyObject("shop", "b", tc.ageB, spec(2))},
			{policyObject("shop", "b", tc.ageB, spec(2)), policyObject("shop", "a", tc.ageA, spec(1))},
		} {
			bp := ResolveBackendPolicies(order, services)
			got, _ := bp.For(port)
			loser := map[string]string{"a": "b", "b": "a"}[tc.winner]
			if got.Policy.Name != tc.winner {
				t.Errorf("%+v: %s took the port", tc, got.Policy.Name)
			}
			if r := targetReasons(bp, "shop", tc.winner); !reflect.DeepEqual(r, []string{BackendPolicyAccepted}) {
				t.Errorf("%+v: winner %v", tc, r)
			}
			st := bp.Status[policy.ObjectRef{Namespace: "shop", Name: loser}]
			if len(st) != 1 || st[0].Reason != BackendPolicyConflicted || !strings.Contains(st[0].Message, tc.winner) {
				t.Errorf("%+v: loser %+v", tc, st)
			}
		}
	}
}

// A whole-Service target loses only the ports an older policy holds, and
// keeps the rest; a port target is matched by the port's name.
func TestBackendPolicyPartialConflict(t *testing.T) {
	svcs := namedServices()
	old := policyObject("shop", "old", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("multi", "metrics")}})
	broad := policyObject("shop", "broad", time.Hour, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("multi")}})
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{broad, old}, svcs)
	if s, _ := bp.For(ServicePort{Namespace: "shop", Name: "multi", Port: 9090}); s.Policy.Name != "old" {
		t.Errorf("9090: %+v", s)
	}
	if s, _ := bp.For(ServicePort{Namespace: "shop", Name: "multi", Port: 80}); s.Policy.Name != "broad" {
		t.Errorf("80: %+v", s)
	}
	st := bp.Status[policy.ObjectRef{Namespace: "shop", Name: "broad"}]
	if len(st) != 1 || st[0].Reason != BackendPolicyAccepted || !strings.Contains(st[0].Message, "9090") {
		t.Errorf("broad: %+v", st)
	}
}

// An invalid older policy takes no part, so the valid one applies.
func TestInvalidBackendPolicyDoesNotHoldPorts(t *testing.T) {
	bad := policyObject("shop", "bad", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")},
		CircuitBreaker: &v1alpha1.CircuitBreaker{MaxRequests: ptr(int32(0))}})
	good := policyObject("shop", "good", time.Hour, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")}})
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{bad, good}, services)
	if s, _ := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080}); s.Policy.Name != "good" {
		t.Errorf("port: %+v", s)
	}
	if r := targetReasons(bp, "shop", "bad"); !reflect.DeepEqual(r, []string{BackendPolicyInvalid}) {
		t.Errorf("bad: %v", r)
	}
}

// A policy reaches only its own namespace's Services: a Service of the same
// name elsewhere is not found, and nothing is set on it.
func TestBackendPolicyTargetNotFound(t *testing.T) {
	svcs := namedServices()
	p := policyObject("evil", "p", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{
		serviceTarget("cart"), serviceTarget("steal", "http"), serviceTarget("steal"),
	}})
	q := policyObject("shop", "q", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("multi", "grpc")}})
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{p, q}, svcs)
	if r := targetReasons(bp, "evil", "p"); !reflect.DeepEqual(r, []string{BackendPolicyTargetNotFound, BackendPolicyTargetNotFound, BackendPolicyAccepted}) {
		t.Errorf("evil: %v", bp.Status)
	}
	if r := targetReasons(bp, "shop", "q"); !reflect.DeepEqual(r, []string{BackendPolicyTargetNotFound}) {
		t.Errorf("shop: %v", r)
	}
	if _, ok := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080}); ok {
		t.Error("a policy of another namespace applies to shop/cart")
	}
}

// Every bound is checked again without the API server: each of these makes
// the policy invalid, and none of them is applied.
func TestBackendPolicyValidation(t *testing.T) {
	base := func() v1alpha1.BackendPolicySpec {
		return v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")}}
	}
	hc := func(path, interval, timeout string) *v1alpha1.HealthCheck {
		return &v1alpha1.HealthCheck{HTTP: v1alpha1.HTTPHealthCheck{Path: path}, Interval: v1alpha1.Duration(interval), Timeout: v1alpha1.Duration(timeout)}
	}
	hash := func(h v1alpha1.ConsistentHash) *v1alpha1.LoadBalancer {
		return &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash, ConsistentHash: &h}
	}
	d := func(s string) *v1alpha1.Duration { v := v1alpha1.Duration(s); return &v }
	targets17 := make([]v1alpha1.BackendPolicyTargetRef, 17)
	for i := range targets17 {
		targets17[i] = serviceTarget("cart", "p"+string(rune('a'+i)))
	}
	cases := map[string]func(*v1alpha1.BackendPolicySpec){
		"group":               func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs[0].Group = "apps" },
		"kind":                func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs[0].Kind = "Deployment" },
		"name with namespace": func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs[0].Name = "shop/cart" },
		"bad section":         func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs[0].SectionName = ptr("Http") },
		"listed twice":        func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs = append(s.TargetRefs, serviceTarget("cart")) },
		"17 targets":          func(s *v1alpha1.BackendPolicySpec) { s.TargetRefs = targets17 },
		"lb type":             func(s *v1alpha1.BackendPolicySpec) { s.LoadBalancer = &v1alpha1.LoadBalancer{Type: "Maglev"} },
		"hash without key":    func(s *v1alpha1.BackendPolicySpec) { s.LoadBalancer = hash(v1alpha1.ConsistentHash{}) },
		"two keys": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{SourceIP: &v1alpha1.HashSourceIP{}, Header: &v1alpha1.HashHeader{Name: "a"}})
		},
		"hash with round robin": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerRoundRobin, ConsistentHash: &v1alpha1.ConsistentHash{SourceIP: &v1alpha1.HashSourceIP{}}}
		},
		"consistent hash without settings": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash}
		},
		"pseudo header": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{Header: &v1alpha1.HashHeader{Name: ":authority"}})
		},
		"cookie path attribute": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "s", TTL: "1h", Path: "/;Domain=example.com"}})
		},
		"cookie name": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "a=b", TTL: "1h"}})
		},
		"cookie ttl": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "s", TTL: "25h"}})
		},
		"cookie ttl syntax": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "s", TTL: "1.5h"}})
		},
		"slow start with random": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerRandom, SlowStart: &v1alpha1.SlowStart{Window: "30s"}}
		},
		"slow start with hash": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = hash(v1alpha1.ConsistentHash{SourceIP: &v1alpha1.HashSourceIP{}})
			s.LoadBalancer.SlowStart = &v1alpha1.SlowStart{Window: "30s"}
		},
		"slow start window": func(s *v1alpha1.BackendPolicySpec) {
			s.LoadBalancer = &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerRoundRobin, SlowStart: &v1alpha1.SlowStart{Window: "11m"}}
		},
		"circuit zero": func(s *v1alpha1.BackendPolicySpec) {
			s.CircuitBreaker = &v1alpha1.CircuitBreaker{MaxConnections: ptr(int32(0))}
		},
		"circuit over": func(s *v1alpha1.BackendPolicySpec) {
			s.CircuitBreaker = &v1alpha1.CircuitBreaker{MaxPendingRequests: ptr(int32(100001))}
		},
		"outlier 5xx": func(s *v1alpha1.BackendPolicySpec) {
			s.OutlierDetection = &v1alpha1.OutlierDetection{Consecutive5xx: ptr(int32(1001))}
		},
		"outlier pct": func(s *v1alpha1.BackendPolicySpec) {
			s.OutlierDetection = &v1alpha1.OutlierDetection{MaxEjectionPercent: ptr(int32(101))}
		},
		"outlier every": func(s *v1alpha1.BackendPolicySpec) {
			s.OutlierDetection = &v1alpha1.OutlierDetection{Interval: d("6m")}
		},
		"outlier eject": func(s *v1alpha1.BackendPolicySpec) {
			s.OutlierDetection = &v1alpha1.OutlierDetection{BaseEjectionTime: d("2h")}
		},
		"send timeout short": func(s *v1alpha1.BackendPolicySpec) { s.SendTimeout = d("9s") },
		"send timeout long":  func(s *v1alpha1.BackendPolicySpec) { s.SendTimeout = d("6m") },
		"send timeout bad":   func(s *v1alpha1.BackendPolicySpec) { s.SendTimeout = d("soon") },
		"hc url":             func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("http://other.example/", "5s", "1s") },
		"hc authority":       func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("//other.example/", "5s", "1s") },
		"hc backslash":       func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc(`/\other.example`, "5s", "1s") },
		"hc space":           func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/a b", "5s", "1s") },
		"hc newline":         func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/a\r\nHost: x", "5s", "1s") },
		"hc empty":           func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("", "5s", "1s") },
		"hc long":            func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/"+strings.Repeat("a", 1024), "5s", "1s") },
		"hc fast":            func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/", "999ms", "100ms") },
		"hc slow":            func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/", "6m", "1s") },
		"hc timeout":         func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/", "5s", "6s") },
		"hc timeout 0":       func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/", "5s", "0s") },
		"hc no interval":     func(s *v1alpha1.BackendPolicySpec) { s.HealthCheck = hc("/", "", "1s") },
		"hc threshold": func(s *v1alpha1.BackendPolicySpec) {
			s.HealthCheck = hc("/", "5s", "1s")
			s.HealthCheck.HealthyThreshold = ptr(int32(11))
		},
		"hc statuses empty": func(s *v1alpha1.BackendPolicySpec) {
			s.HealthCheck = hc("/", "5s", "1s")
			s.HealthCheck.HTTP.ExpectedStatuses = []v1alpha1.StatusRange{}
		},
		"hc status 600": func(s *v1alpha1.BackendPolicySpec) {
			s.HealthCheck = hc("/", "5s", "1s")
			s.HealthCheck.HTTP.ExpectedStatuses = []v1alpha1.StatusRange{{Start: 200, End: 600}}
		},
		"hc status reversed": func(s *v1alpha1.BackendPolicySpec) {
			s.HealthCheck = hc("/", "5s", "1s")
			s.HealthCheck.HTTP.ExpectedStatuses = []v1alpha1.StatusRange{{Start: 300, End: 200}}
		},
	}
	for name, mutate := range cases {
		spec := base()
		mutate(&spec)
		bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{policyObject("shop", "p", 0, spec)}, services)
		st := bp.Status[policy.ObjectRef{Namespace: "shop", Name: "p"}]
		if len(st) == 0 || len(st) > maxBackendTargets {
			t.Errorf("%s: %d target statuses", name, len(st))
			continue
		}
		if st[0].Reason != BackendPolicyInvalid || st[0].Message == "" {
			t.Errorf("%s: %+v", name, st[0])
		}
		if s, ok := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080}); ok {
			t.Errorf("%s: applied anyway: %+v", name, s)
		}
	}
	// And the same spec without the fault is taken: the cases fail for
	// their fault, not for the base.
	if r := targetReasons(ResolveBackendPolicies([]v1alpha1.BackendPolicy{policyObject("shop", "p", 0, base())}, services), "shop", "p"); !reflect.DeepEqual(r, []string{BackendPolicyAccepted}) {
		t.Errorf("base: %v", r)
	}
}

// The policy lands on every backend of its Service port, adjusted to how the
// backend is reached, and says what is left out.
func TestBackendPolicyOnBackends(t *testing.T) {
	cookie := v1alpha1.BackendPolicySpec{
		TargetRefs:     []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")},
		LoadBalancer:   &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash, ConsistentHash: &v1alpha1.ConsistentHash{Cookie: &v1alpha1.HashCookie{Name: "s", TTL: "1h"}}},
		CircuitBreaker: &v1alpha1.CircuitBreaker{MaxRequests: ptr(int32(7))},
		HealthCheck:    &v1alpha1.HealthCheck{HTTP: v1alpha1.HTTPHealthCheck{Path: "/healthz"}, Interval: "5s", Timeout: "1s"},
		SendTimeout:    ptr(v1alpha1.Duration("1m")),
	}
	source := v1alpha1.BackendPolicySpec{
		TargetRefs:   []v1alpha1.BackendPolicyTargetRef{serviceTarget("svc")},
		LoadBalancer: &v1alpha1.LoadBalancer{Type: v1alpha1.LoadBalancerConsistentHash, ConsistentHash: &v1alpha1.ConsistentHash{SourceIP: &v1alpha1.HashSourceIP{}}},
	}
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{policyObject("shop", "sticky", 0, cookie), policyObject("shop", "src", 0, source)}, services)
	split := rule("cart", 8080, "/split")
	split.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("cart", 8080, 1), weighted("svc", 80, 1)}
	routes := []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 8080, "/"), split, rule("pay", 80, "/pay"))}

	for _, discovered := range []bool{false, true} {
		in := Input{Services: services, BackendPolicies: bp, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: routes}
		if discovered {
			in.Endpoints = map[policy.ObjectRef]ServiceEndpoints{}
		}
		res := Convert(in)
		byName := map[string]envoycfg.Route{}
		for _, r := range res.Gateway.Listeners[0].Routes {
			byName[r.Name] = r
		}
		cart := byName["shop.r.r0-m0"].Backend
		if p := cart.Policy; p == nil || p.CircuitBreaker == nil || p.CircuitBreaker.MaxRequests != 7 || (p.HealthCheck != nil) != discovered || p.SendTimeout != time.Minute {
			t.Errorf("discovered %v: cart %+v", discovered, cart.Policy)
		}
		if note := strings.Contains(messages(res), "reached by cluster IP"); note == discovered {
			t.Errorf("discovered %v: cluster IP note %v\n%s", discovered, note, messages(res))
		}
		if p := byName["shop.r.r2-m0"].Backend.Policy; p != nil {
			t.Errorf("a Service without a policy got one: %+v", p)
		}
		if !strings.Contains(messages(res), "hash on different keys") {
			t.Errorf("no note on the split:\n%s", messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("discovered %v: %v", discovered, err)
		}
	}

	// Forwarded connections: no HTTP health check, no header or cookie
	// hashing; limits and source-address hashing stay.
	var msgs string
	for _, svc := range []string{"cart", "svc"} {
		in := l4Input(tcpListener("pg", 5432))
		in.BackendPolicies = bp
		in.Endpoints = map[policy.ObjectRef]ServiceEndpoints{}
		port := map[string]int32{"cart": 8080, "svc": 80}[svc]
		in.TCPRoutes = []*gatewayv1.TCPRoute{tcpRoute("shop", "db", 0, l4Ref(svc, port, nil))}
		res := Convert(in)
		msgs += messages(res)
		var got []*envoycfg.BackendPolicy
		for _, l := range res.Gateway.Listeners {
			for _, r := range l.L4.Routes {
				for _, wb := range r.Backends {
					got = append(got, wb.Backend.Policy)
				}
			}
		}
		if len(got) != 1 || got[0] == nil || got[0].HealthCheck != nil || got[0].SendTimeout != 0 {
			t.Fatalf("%s: %+v\n%s", svc, got, messages(res))
		}
		switch p := got[0]; {
		case svc == "cart" && (p.LoadBalancer != nil || p.CircuitBreaker == nil):
			t.Errorf("cart: %+v", p)
		case svc == "svc" && (p.LoadBalancer == nil || !p.LoadBalancer.Hash.SourceIP):
			t.Errorf("svc: %+v", p)
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Error(err)
		}
	}
	for _, want := range []string{"does not apply to forwarded connections", "no headers or cookies to hash on", "the send timeout does not apply to forwarded connections"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("missing %q:\n%s", want, msgs)
		}
	}
}

// The health check's Host comes from the control plane, never from the
// policy: the Service's cluster name, or the name a TLS backend is verified
// for, and is a valid authority either way.
func TestHealthCheckHost(t *testing.T) {
	authority := regexp.MustCompile(`^(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)
	hc := &v1alpha1.HealthCheck{HTTP: v1alpha1.HTTPHealthCheck{Path: "/healthz"}, Interval: "5s", Timeout: "1s"}
	svcs := maps.Clone(services)
	maps.Copy(svcs, tlsServices())
	bp := ResolveBackendPolicies([]v1alpha1.BackendPolicy{
		policyObject("shop", "cart", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("cart")}, HealthCheck: hc}),
		policyObject("shop", "api", 0, v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{serviceTarget("api")}, HealthCheck: hc}),
	}, svcs)
	btls, _ := ResolveBackendTLS([]*gatewayv1.BackendTLSPolicy{btlsPolicy("tls", 0, "api", "https", "ca")}, svcs, caCerts(t), true, nil)
	g := &gatewayv1.GRPCRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "g", CreationTimestamp: metav1.NewTime(t0)}}
	g.Spec.ParentRefs = parentRef()
	g.Spec.Rules = []gatewayv1.GRPCRouteRule{{BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: l4Ref("cart", 8080, nil)}}}}
	in := Input{Services: svcs, BackendPolicies: bp, BackendTLS: btls, GRPC: true, Endpoints: map[policy.ObjectRef]ServiceEndpoints{},
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:  []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 8080, "/c"), rule("api", 443, "/tls"), rule("api", 80, "/plain"))}, GRPCRoutes: []*gatewayv1.GRPCRoute{g}}
	res := Convert(in)
	want := map[string]string{"shop.cart.8080": "cart.shop.svc", "shop.api.443.tls": "api.example.com", "shop.api.80": "api.shop.svc", "shop.cart.8080.h2": "cart.shop.svc"}
	got := map[string]string{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		if p := r.Backend.Policy; p != nil && p.HealthCheck != nil {
			got[r.Backend.Name] = p.HealthCheck.Host
			if !authority.MatchString(p.HealthCheck.Host) {
				t.Errorf("%s: host %q", r.Backend.Name, p.HealthCheck.Host)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hosts %v\n%s", got, messages(res))
	}
	// The policy's own value is shared and left untouched.
	if s, _ := bp.For(ServicePort{Namespace: "shop", Name: "cart", Port: 8080}); s.HealthCheck.Host != "" {
		t.Errorf("shared policy changed: %q", s.HealthCheck.Host)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}
