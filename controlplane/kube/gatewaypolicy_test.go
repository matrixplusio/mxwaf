package kube

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func gwPolicy(ns, name, target string, age time.Duration, spec func(*v1alpha1.GatewayPolicySpec)) v1alpha1.GatewayPolicy {
	p := v1alpha1.GatewayPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(time.Unix(1_700_000_000, 0).Add(-age))},
		Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{
			Group: v1alpha1.GatewayGroup, Kind: v1alpha1.GatewayKind, Name: target,
		}},
	}
	if spec != nil {
		spec(&p.Spec)
	}
	return p
}

func durSpec(s string) *v1alpha1.Duration { d := v1alpha1.Duration(s); return &d }
func i32(v int32) *int32                  { return &v }

var shopEdge = policy.ObjectRef{Namespace: "shop", Name: "edge"}

func TestGatewayPolicyAppliesToItsGateway(t *testing.T) {
	ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
		gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) {
			s.StreamIdleTimeout = durSpec("20m")
			s.HTTP2 = &v1alpha1.HTTP2Settings{MaxConcurrentStreams: i32(50)}
		}),
	}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
	if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyAccepted {
		t.Fatalf("status %+v", st)
	}
	s, ok := ps.For(shopEdge)
	if !ok || s.StreamIdleTimeout == nil || *s.StreamIdleTimeout != 20*time.Minute || s.MaxConcurrentStreams == nil || *s.MaxConcurrentStreams != 50 {
		t.Fatalf("settings %+v ok=%v", s, ok)
	}
	if s.IdleConnectionTimeout != nil || s.ConnectionWindowBytes != nil {
		t.Errorf("unset fields came out set: %+v", s)
	}
}

// A value out of range, or one that is not a duration, makes the whole policy
// invalid, and nothing of it reaches the Gateway: the bad value would fail
// the Gateway's whole configuration.
func TestInvalidGatewayPolicyIsNotCarried(t *testing.T) {
	for name, spec := range map[string]func(*v1alpha1.GatewayPolicySpec){
		"window above default": func(s *v1alpha1.GatewayPolicySpec) {
			s.StreamIdleTimeout = durSpec("20m")
			s.HTTP2 = &v1alpha1.HTTP2Settings{ConnectionWindowBytes: i32(2 << 20)}
		},
		"streams above default": func(s *v1alpha1.GatewayPolicySpec) { s.HTTP2 = &v1alpha1.HTTP2Settings{MaxConcurrentStreams: i32(101)} },
		"idle above ceiling":    func(s *v1alpha1.GatewayPolicySpec) { s.IdleConnectionTimeout = durSpec("11m") },
		"headers timeout high":  func(s *v1alpha1.GatewayPolicySpec) { s.RequestHeadersTimeout = durSpec("31s") },
		"not a duration":        func(s *v1alpha1.GatewayPolicySpec) { s.ConnectTimeout = durSpec("soon") },
		"negative count":        func(s *v1alpha1.GatewayPolicySpec) { s.MaxRequestHeaders = i32(-1) },
	} {
		ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{gwPolicy("shop", "tune", "edge", 0, spec)}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
		if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyInvalid || st.Message == "" {
			t.Errorf("%s: status %+v", name, st)
		}
		if s, ok := ps.For(shopEdge); ok {
			t.Errorf("%s: invalid policy carried: %+v", name, s)
		}
	}
}

func TestGatewayPolicyTargetIsChecked(t *testing.T) {
	for name, edit := range map[string]func(*v1alpha1.GatewayPolicy){
		"wrong group": func(p *v1alpha1.GatewayPolicy) { p.Spec.TargetRef.Group = "" },
		"wrong kind":  func(p *v1alpha1.GatewayPolicy) { p.Spec.TargetRef.Kind = "Service" },
		"bad name":    func(p *v1alpha1.GatewayPolicy) { p.Spec.TargetRef.Name = "../edge" },
	} {
		p := gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) { s.StreamIdleTimeout = durSpec("20m") })
		edit(&p)
		ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{p}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
		if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyInvalid {
			t.Errorf("%s: status %+v", name, st)
		}
		if _, ok := ps.For(shopEdge); ok {
			t.Errorf("%s: applied", name)
		}
	}
}

// A policy reaches a Gateway of its own namespace only: one in another
// namespace naming "edge" does not touch shop/edge.
func TestGatewayPolicyStaysInItsNamespace(t *testing.T) {
	ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
		gwPolicy("other", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) { s.StreamIdleTimeout = durSpec("20m") }),
	}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
	if _, ok := ps.For(shopEdge); ok {
		t.Fatal("a policy of another namespace applied")
	}
	if st := ps.Status[policy.ObjectRef{Namespace: "other", Name: "tune"}]; st.Reason != GatewayPolicyTargetNotFound {
		t.Errorf("status %+v", st)
	}
}

// The oldest valid policy wins; a newer one is Conflicted. An invalid older
// policy takes no part, so it cannot block a valid newer one.
func TestOldestValidGatewayPolicyWins(t *testing.T) {
	old := gwPolicy("shop", "old", "edge", 2*time.Hour, func(s *v1alpha1.GatewayPolicySpec) { s.StreamIdleTimeout = durSpec("10m") })
	newer := gwPolicy("shop", "newer", "edge", time.Hour, func(s *v1alpha1.GatewayPolicySpec) { s.StreamIdleTimeout = durSpec("30m") })
	ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{newer, old}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
	if s, _ := ps.For(shopEdge); s.StreamIdleTimeout == nil || *s.StreamIdleTimeout != 10*time.Minute {
		t.Errorf("settings %+v, want the older policy's", s)
	}
	if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "newer"}]; st.Reason != GatewayPolicyConflicted || !strings.Contains(st.Message, "old") {
		t.Errorf("newer status %+v", st)
	}

	broken := gwPolicy("shop", "broken", "edge", 3*time.Hour, func(s *v1alpha1.GatewayPolicySpec) { s.StreamIdleTimeout = durSpec("9h") })
	ps = ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{broken, newer}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
	if s, ok := ps.For(shopEdge); !ok || *s.StreamIdleTimeout != 30*time.Minute {
		t.Errorf("an invalid older policy blocked the valid one: %+v ok=%v", s, ok)
	}
}

// A policy's connection cap is handed on for the proxies to take the lower of;
// above the installation's it is accepted and says it has no effect, and out
// of bounds the policy is invalid.
func TestGatewayPolicyMaxConnections(t *testing.T) {
	cap64 := func(v int64) *int64 { return &v }
	ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
		gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) { s.MaxConnections = cap64(100) }),
	}, map[policy.ObjectRef]bool{shopEdge: true}, 1638)
	if got := ps.MaxConnections(shopEdge); got != 100 {
		t.Errorf("cap %d", got)
	}
	if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyAccepted || st.Message != "" {
		t.Errorf("status %+v", st)
	}

	ps = ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
		gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) { s.MaxConnections = cap64(5000) }),
	}, map[policy.ObjectRef]bool{shopEdge: true}, 1638)
	if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyAccepted || !strings.Contains(st.Message, "can only lower") {
		t.Errorf("above the installation's: %+v", st)
	}

	for _, v := range []int64{0, -1, 10_000_001} {
		ps = ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
			gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) { s.MaxConnections = cap64(v) }),
		}, map[policy.ObjectRef]bool{shopEdge: true}, 1638)
		if st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]; st.Reason != GatewayPolicyInvalid {
			t.Errorf("%d: %+v", v, st)
		}
		if got := ps.MaxConnections(shopEdge); got != 0 {
			t.Errorf("%d: carried as %d", v, got)
		}
	}
}

// The layers lay over one another: a later layer wins where it sets a value,
// and only the listener parameters are carried.
func TestListenerLayersOverlay(t *testing.T) {
	d := func(v time.Duration) *time.Duration { return &v }
	install := policy.GatewaySettings{IdleConnectionTimeout: d(2 * time.Minute), StreamIdleTimeout: d(10 * time.Minute)}
	class := policy.GatewaySettings{StreamIdleTimeout: d(20 * time.Minute), NormalizePath: policy.Off}
	gw := policy.GatewaySettings{RequestHeadersTimeout: d(5 * time.Second)}
	got := policy.GatewaySettings{}.WithListener(install).WithListener(class).WithListener(gw)
	if *got.IdleConnectionTimeout != 2*time.Minute || *got.StreamIdleTimeout != 20*time.Minute || *got.RequestHeadersTimeout != 5*time.Second {
		t.Errorf("overlay %+v", got)
	}
	if got.NormalizePath != policy.ToggleUnset {
		t.Errorf("a layer relaxed path normalisation: %v", got.NormalizePath)
	}
}

func TestConvertCarriesSettings(t *testing.T) {
	d := 20 * time.Minute
	in := Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))}
	in.Settings = policy.GatewaySettings{StreamIdleTimeout: &d}
	res := Convert(in)
	if res.Gateway.Settings.StreamIdleTimeout == nil || *res.Gateway.Settings.StreamIdleTimeout != d {
		t.Errorf("settings not carried: %+v", res.Gateway.Settings)
	}
}

func TestGatewayPolicyLocation(t *testing.T) {
	ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{
		gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) {
			s.Location = &v1alpha1.SiteLocation{Name: "香港", Country: "HK", Lat: "22.3193", Lon: "114.1694"}
		}),
	}, map[policy.ObjectRef]bool{shopEdge: true}, 0)
	if l := ps.Location(shopEdge); l == nil || l.Name != "香港" || l.Lat != 22.3193 || l.Lon != 114.1694 {
		t.Fatalf("%+v", l)
	}
	for name, loc := range map[string]v1alpha1.SiteLocation{
		"lat out":  {Name: "x", Lat: "95", Lon: "0"},
		"not num":  {Name: "x", Lat: "north", Lon: "0"},
		"bad name": {Name: "a\nb", Lat: "0", Lon: "0"},
	} {
		// A bad location is said and not shown; the limits beside it stay
		// in force.
		ps := ResolveGatewayPolicies([]v1alpha1.GatewayPolicy{gwPolicy("shop", "tune", "edge", 0, func(s *v1alpha1.GatewayPolicySpec) {
			n := int64(100)
			s.Location, s.MaxConnections = &loc, &n
		})},
			map[policy.ObjectRef]bool{shopEdge: true}, 0)
		st := ps.Status[policy.ObjectRef{Namespace: "shop", Name: "tune"}]
		if st.Reason != GatewayPolicyAccepted || !strings.Contains(st.Message, "location is not shown") || ps.Location(shopEdge) != nil || ps.MaxConnections(shopEdge) != 100 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}
