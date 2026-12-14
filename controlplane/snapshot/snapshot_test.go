package snapshot

import (
	"errors"
	"fmt"
	"google.golang.org/protobuf/encoding/protojson"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	dynmodv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func ref(name string) policy.ObjectRef { return policy.ObjectRef{Namespace: "default", Name: name} }

func pol(name string, scope policy.Scope, target string, spec policy.WAFSpec) policy.Policy[policy.WAFSpec] {
	return policy.Policy[policy.WAFSpec]{
		Meta: policy.Meta{Namespace: "default", Name: name, Target: policy.Target{Scope: scope, Name: target}},
		Spec: spec,
	}
}

var testRules = []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf", SHA256: strings.Repeat("ab", 32)}}

func input(policies ...policy.Policy[policy.WAFSpec]) Input {
	backend := func(name, ip string) envoycfg.Backend {
		return envoycfg.Backend{Name: name, Endpoints: []envoycfg.Endpoint{{Host: ip, Port: 8080}}}
	}
	return Input{
		Gateway: envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "http", Port: 8080, Routes: []envoycfg.Route{
			{Name: "web", PathPrefix: "/", Backend: backend("web", "10.0.0.1")},
			{Name: "pay", PathPrefix: "/pay", Backend: backend("pay", "10.0.0.2")},
		}}}},
		Attachments: []policy.Attachment{{Route: ref("web"), Gateway: ref("edge")}, {Route: ref("pay"), Gateway: ref("edge")}},
		RouteOwner:  map[string]policy.ObjectRef{"web": ref("web"), "pay": ref("pay")},
		Policies:    policies,
		Rules:       testRules,
	}
}

var (
	system    = pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock})
	payStrict = pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Level: policy.LevelStrict, OnEngineError: policy.FailureDeny})
	payBroken = pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Level: policy.LevelStrict, MaxBodyBytes: -1})
)

func TestBuild(t *testing.T) {
	snap, err := Build(input(system, payStrict))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Gateway != "edge" || len(snap.Version) != 64 || len(snap.Resources.Listeners) != 1 || len(snap.Resources.Clusters) != 2 {
		t.Errorf("snapshot %+v", snap)
	}
	web, pay := snap.Routes["web"], snap.Routes["pay"]
	if web.State != Applied || web.WAF.Engine.Mode != dataplane.EngineBlock || web.WAF.DenyOnEngineError {
		t.Errorf("web: %+v %+v", web, web.WAF)
	}
	if pay.State != Applied || !pay.WAF.DenyOnEngineError || pay.WAF.Engine.Variables[0].Value != "2" {
		t.Errorf("pay: %+v %+v", pay, pay.WAF)
	}
	if pay.Origins["level"] != "default/pay" || pay.Origins["mode"] != "default/system" {
		t.Errorf("origins %v", pay.Origins)
	}
}

// The management API attributes exclusions from what the build used; a
// policy that applies to no route is not kept.
func TestContributingPolicies(t *testing.T) {
	unused := pol("unused", policy.ScopeRoute, "nowhere", policy.WAFSpec{ExcludedRules: []int64{1}})
	snap, err := Build(input(system, payStrict, unused))
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Routes["pay"].Contributors; !reflect.DeepEqual(got, []policy.ObjectRef{ref("pay"), ref("system")}) {
		t.Errorf("contributors, most specific first: %v", got)
	}
	if len(snap.WAFPolicies) != 2 || snap.WAFPolicies[ref("pay")].Level != policy.LevelStrict {
		t.Errorf("%+v", snap.WAFPolicies)
	}
	if _, ok := snap.WAFPolicies[ref("unused")]; ok {
		t.Error("a policy on no route is kept")
	}
	if snap.Routes["pay"].Spec.Level != policy.LevelStrict {
		t.Errorf("effective spec %+v", snap.Routes["pay"].Spec)
	}
}

// Equal content gives an equal version; any change to what the data plane
// receives gives a different one.
func TestVersion(t *testing.T) {
	a, _ := Build(input(system, payStrict))
	b, _ := Build(input(payStrict, system))
	if a.Version != b.Version {
		t.Error("the version depends on the order of the policies")
	}
	changedPolicy, _ := Build(input(system))
	if changedPolicy.Version == a.Version {
		t.Error("a policy change did not change the version")
	}
	in := input(system, payStrict)
	in.Gateway.Listeners[0].Routes[0].Backend.Endpoints[0].Host = "10.0.0.9"
	changedBackend, _ := Build(in)
	if changedBackend.Version == a.Version {
		t.Error("a backend change did not change the version")
	}
}

// Every field of the WAF configuration must feed the version, or a change to
// it would never be delivered. Each field is changed in turn; a field added
// to the struct without a case here fails the count check.
func TestVersionCoversEveryField(t *testing.T) {
	base := func() *Snapshot {
		s, err := Build(input(system, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{ExcludedRules: []int64{942100}, ExcludedTargets: []policy.ExcludedTarget{{Rule: 941100, Target: "ARGS:q"}}, ExcludedSemantic: []policy.SemanticExclusion{{Kind: "sqli", Target: "ARGS:q"}}})))
		if err != nil {
			t.Fatal(err)
		}
		// Detach from anything shared before mutating.
		r := s.Routes["pay"]
		w := *r.WAF
		e := *w.Engine
		e.Variables = append([]dataplane.Variable(nil), e.Variables...)
		e.ExcludedRules = append([]dataplane.RuleRange(nil), e.ExcludedRules...)
		e.ExcludedTargets = append([]dataplane.TargetExclusion(nil), e.ExcludedTargets...)
		e.SemanticExclusions = append([]dataplane.SemanticExclusion(nil), e.SemanticExclusions...)
		w.Engine = &e
		r.WAF = &w
		s.Routes["pay"] = r
		return s
	}
	want, _, _ := version(base())
	mutations := map[string]func(*dataplane.RouteWAF){
		"DenyOnEngineError": func(w *dataplane.RouteWAF) { w.DenyOnEngineError = !w.DenyOnEngineError },
		"MaxBodyBytes":      func(w *dataplane.RouteWAF) { w.MaxBodyBytes++ },
		"InspectBodyBytes":  func(w *dataplane.RouteWAF) { w.InspectBodyBytes++ },
		"WaitingRoom": func(w *dataplane.RouteWAF) {
			w.WaitingRoom = &dataplane.WaitingRoom{ActiveUsers: 10, Share: 10, IdleSeconds: 300}
		},
		"Engine":                    func(w *dataplane.RouteWAF) { w.Engine = nil },
		"Engine.Mode":               func(w *dataplane.RouteWAF) { w.Engine.Mode = dataplane.EngineObserve },
		"Engine.TruncatedBody":      func(w *dataplane.RouteWAF) { w.Engine.TruncatedBody = dataplane.TruncatedBlock },
		"Engine.Variables":          func(w *dataplane.RouteWAF) { w.Engine.Variables[0].Value = "9" },
		"Engine.ExcludedRules":      func(w *dataplane.RouteWAF) { w.Engine.ExcludedRules[0].Last++ },
		"Engine.ExcludedTargets":    func(w *dataplane.RouteWAF) { w.Engine.ExcludedTargets[0].Target = "ARGS:r" },
		"Engine.SemanticExclusions": func(w *dataplane.RouteWAF) { w.Engine.SemanticExclusions[0].Kind = "xss" },
		"Engine.Semantic":           func(w *dataplane.RouteWAF) { w.Engine.Semantic = dataplane.SemanticBlock },
		"Engine.GRPCHeadersOnly": func(w *dataplane.RouteWAF) {
			w.Engine.GRPCHeadersOnly = !w.Engine.GRPCHeadersOnly
		},
		"RouteNamespace":               func(w *dataplane.RouteWAF) { w.RouteNamespace = "other" },
		"RouteName":                    func(w *dataplane.RouteWAF) { w.RouteName = "other" },
		"NoPolicy":                     func(w *dataplane.RouteWAF) { w.NoPolicy = true },
		"Engine.ContextSkipped":        func(w *dataplane.RouteWAF) { w.Engine.ContextSkipped = dataplane.SkipRefused },
		"Engine.BlockUnparsed":         func(w *dataplane.RouteWAF) { w.Engine.BlockUnparsed = true },
		"Engine.BlockMalformed":        func(w *dataplane.RouteWAF) { w.Engine.BlockMalformed = true },
		"Engine.BlockAmbiguousType":    func(w *dataplane.RouteWAF) { w.Engine.BlockAmbiguousType = true },
		"Engine.BlockTooManyArguments": func(w *dataplane.RouteWAF) { w.Engine.BlockTooManyArguments = true },
		"Engine.BlockEncoded":          func(w *dataplane.RouteWAF) { w.Engine.BlockEncoded = true },
		"Engine.RawScanOff":            func(w *dataplane.RouteWAF) { w.Engine.RawScanOff = true },
		"Engine.Context": func(w *dataplane.RouteWAF) {
			w.Engine.Context = &dataplane.ContextCheck{Path: "/etc/mxwaf/openapi/a/b.json", Unknown: "record"}
		},
		"Engine.Behavior": func(w *dataplane.RouteWAF) {
			w.Engine.Behavior = &dataplane.BehaviorSettings{Score: &dataplane.BehaviorThreshold{Limit: 1, Act: "record"}}
		},
	}
	// The parts of the list elements, which the count below does not see.
	for name, mutate := range map[string]func(*dataplane.RouteWAF){
		"Variable.Name":   func(w *dataplane.RouteWAF) { w.Engine.Variables[0].Name = "other" },
		"RuleRange.First": func(w *dataplane.RouteWAF) { w.Engine.ExcludedRules[0].First-- },
		"target rules":    func(w *dataplane.RouteWAF) { w.Engine.ExcludedTargets[0].Rules.Last++ },
		"semantic target": func(w *dataplane.RouteWAF) { w.Engine.SemanticExclusions[0].Target = "ARGS:r" },
		"target added": func(w *dataplane.RouteWAF) {
			w.Engine.ExcludedTargets = append(w.Engine.ExcludedTargets, dataplane.TargetExclusion{})
		},
		"variable added": func(w *dataplane.RouteWAF) { w.Engine.Variables = append(w.Engine.Variables, dataplane.Variable{}) },
		"behavior ban": func(w *dataplane.RouteWAF) {
			w.Engine.Behavior = &dataplane.BehaviorSettings{Score: &dataplane.BehaviorThreshold{Limit: 1, Act: "ban", BanSeconds: 60}}
		},
		"behavior login": func(w *dataplane.RouteWAF) {
			w.Engine.Behavior = &dataplane.BehaviorSettings{Login: &dataplane.BehaviorLogin{Method: "POST", Path: "/l", Statuses: []int{401}, BehaviorThreshold: dataplane.BehaviorThreshold{Limit: 1, Act: "record"}}}
		},
		"behavior exempt": func(w *dataplane.RouteWAF) {
			w.Engine.Behavior = &dataplane.BehaviorSettings{Score: &dataplane.BehaviorThreshold{Limit: 1, Act: "record"}, Exempt: []string{"198.51.100.0/24"}}
		},
	} {
		s := base()
		mutate(s.Routes["pay"].WAF)
		if got, _, _ := version(s); got == want {
			t.Errorf("changing %s does not change the version", name)
		}
	}
	for name, mutate := range mutations {
		s := base()
		mutate(s.Routes["pay"].WAF)
		if got, _, _ := version(s); got == want {
			t.Errorf("changing %s does not change the version", name)
		}
	}
	fields := reflect.TypeOf(dataplane.RouteWAF{}).NumField() + reflect.TypeOf(dataplane.EnginePolicy{}).NumField()
	if fields != len(mutations) {
		t.Errorf("the WAF configuration has %d fields, %d are covered: add the new one to writeWAF and to this test", fields, len(mutations))
	}
}

// The result depends on the cluster state alone: a replica that saw a good
// policy before and one that never did build the same snapshot from the same
// state. Anything else would let replicas serve different configurations.
func TestSameStateSameSnapshotWhateverCameBefore(t *testing.T) {
	st1, st2 := NewStore(), NewStore()
	if _, _, err := st1.Update(input(system, payStrict)); err != nil {
		t.Fatal(err)
	}
	a, _, err := st1.Update(input(system, payBroken))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := st2.Update(input(system, payBroken))
	if err != nil {
		t.Fatal(err)
	}
	if a.Version != b.Version || a.Routes["pay"].State != b.Routes["pay"].State {
		t.Errorf("replicas differ: %s %v / %s %v", a.Version, a.Routes["pay"].State, b.Version, b.Routes["pay"].State)
	}
	pay := a.Routes["pay"]
	if pay.State != Degraded || len(pay.Reasons) != 1 || pay.Reasons[0] != "policy default/pay was not applied" {
		t.Errorf("pay: %+v", pay)
	}
	// And it follows the configuration again once the policy is fixed.
	fixed, _, _ := st1.Update(input(system, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Level: policy.LevelRelaxed})))
	if p := fixed.Routes["pay"]; p.State != Applied || p.WAF.Engine.Variables[1].Value != "10" || len(p.Reasons) != 0 {
		t.Errorf("after the fix: %+v %+v", p, p.WAF)
	}
}

// A rejected policy leaves the route with what the remaining layers give, and
// says so.
func TestRejectedPolicyDegrades(t *testing.T) {
	snap, err := Build(input(system, payBroken))
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Degraded || pay.WAF.Engine.Mode != dataplane.EngineBlock || pay.WAF.Engine.Variables[0].Value != "1" {
		t.Errorf("pay: %+v %+v", pay, pay.WAF)
	}
}

func exclusions(from, n int64) []int64 {
	var out []int64
	for i := range n {
		out = append(out, from+i*20) // steps of 20 stay clear of the xxx011-018 gates
	}
	return out
}

// When no usable policy exists at all the route is served uninspected and says
// so; it does not fall through to "/".
func TestUnusablePolicyTakesInspectionOff(t *testing.T) {
	// Each policy is valid; together their exclusions exceed the limit.
	sys := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{ExcludedRules: exclusions(920000, 40)})
	sys.Spec.ExcludedRules = append(sys.Spec.ExcludedRules, exclusions(930000, 40)...)
	many := policy.WAFSpec{}
	for base := int64(910000); base <= 944000 && len(many.ExcludedRules) < 1000; base += 1000 {
		for _, id := range exclusions(base+100, 30) {
			many.ExcludedRules = append(many.ExcludedRules, id)
		}
	}
	snap, err := Build(input(sys, pol("pay", policy.ScopeRoute, "pay", many)))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.PolicyDiagnostics) != 0 {
		t.Fatalf("each policy should be valid on its own: %v", snap.PolicyDiagnostics)
	}
	pay := snap.Routes["pay"]
	if pay.State != Uninspected || pay.WAF == nil || pay.WAF.Engine != nil || len(pay.Reasons) == 0 {
		t.Fatalf("pay: %+v", pay)
	}
	if snap.Routes["web"].State != Applied {
		t.Errorf("web: %+v", snap.Routes["web"])
	}

}

func TestBuildDoesNotModifyItsInput(t *testing.T) {
	sys := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{ExcludedRules: exclusions(920000, 40)})
	many := policy.WAFSpec{}
	for base := int64(910000); base <= 944000 && len(many.ExcludedRules) < 1000; base += 1000 {
		many.ExcludedRules = append(many.ExcludedRules, exclusions(base+100, 30)...)
	}
	build := func() Input { return input(sys, pol("pay", policy.ScopeRoute, "pay", many)) }
	in, want := build(), build()
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Routes["pay"].State != Uninspected {
		t.Fatalf("the test needs a route that is marked uninspected: %v", snap.Routes["pay"].State)
	}
	if !reflect.DeepEqual(in, want) {
		t.Error("Build modified its input")
	}
}

func TestAttachmentsMustBeConsistent(t *testing.T) {
	twice := input(system)
	twice.Attachments = append(twice.Attachments, policy.Attachment{Route: ref("web"), Gateway: ref("edge")})
	foreign := input(system)
	foreign.Attachments[1].Gateway = ref("other")
	for name, in := range map[string]Input{"owner attached twice": twice, "two gateways": foreign} {
		if snap, err := Build(in); !errors.Is(err, ErrInconsistent) || snap != nil {
			t.Errorf("%s: %v, %v", name, snap, err)
		}
	}
}

// Updates from several goroutines; run with -race (the gate does).
func TestStoreIsSafeForConcurrentUse(t *testing.T) {
	st := NewStore()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				in := input(system)
				if (i+j)%2 == 0 {
					in = input(system, payBroken)
				}
				if _, _, err := st.Update(in); err != nil {
					t.Error(err)
				}
				_ = st.Get("edge")
			}
		}()
	}
	wg.Wait()
	if st.Get("edge") == nil {
		t.Error("nothing stored")
	}
}

func TestInconsistentInputIsRefused(t *testing.T) {
	noOwner := input(system)
	delete(noOwner.RouteOwner, "pay")
	notAttached := input(system)
	notAttached.Attachments = notAttached.Attachments[:1]
	for name, in := range map[string]Input{"no owner": noOwner, "owner not attached": notAttached} {
		if snap, err := Build(in); !errors.Is(err, ErrInconsistent) || snap != nil {
			t.Errorf("%s: %v, %v", name, snap, err)
		}
	}
}

// A gateway the generator refuses changes nothing: the snapshot in effect
// stays in effect.
func TestStoreKeepsTheLastGoodSnapshot(t *testing.T) {
	st := NewStore()
	if st.Get("edge") != nil {
		t.Fatal("a new store is not empty")
	}
	first, changed, err := st.Update(input(system))
	if err != nil || !changed || first == nil {
		t.Fatalf("%v %v %v", first, changed, err)
	}

	bad := input(system)
	bad.Gateway.Listeners[0].Port = 0
	got, changed, err := st.Update(bad)
	if !errors.Is(err, envoycfg.ErrInvalid) || changed || got != first || st.Get("edge") != first {
		t.Errorf("after a refused update: %v %v %v", got, changed, err)
	}

	same, changed, err := st.Update(input(system))
	if err != nil || changed || same.Version != first.Version {
		t.Errorf("an identical update: changed=%v err=%v", changed, err)
	}

	// The route's state is recorded even when the content, and so the
	// version, did not change.
	degraded, _, err := st.Update(input(system, payBroken))
	if err != nil || degraded.Routes["pay"].State != Degraded || st.Get("edge").Routes["pay"].State != Degraded {
		t.Errorf("degraded update: err=%v state=%v", err, degraded.Routes["pay"].State)
	}

	next, changed, err := st.Update(input(system, payStrict))
	if err != nil || !changed || next.Version == first.Version {
		t.Errorf("a real change: changed=%v err=%v", changed, err)
	}

	st.Delete("edge")
	if st.Get("edge") != nil {
		t.Error("the gateway was not forgotten")
	}
}

// Without rule files there would be no WAF filter at all.
func TestRuleFilesAreRequired(t *testing.T) {
	in := input(system)
	in.Rules = nil
	if snap, err := Build(in); !errors.Is(err, dataplane.ErrBadRuleFile) || snap != nil {
		t.Errorf("%v %v", snap, err)
	}
}

// Every routed request passes the WAF filter, and every route carries its
// own configuration for it; an unavailable route answers before either.
func TestWAFFilterAndPerRouteConfiguration(t *testing.T) {
	snap, err := Build(input(system, payStrict))
	if err != nil {
		t.Fatal(err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := staticOf(t, snap).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	// The access filter comes first; it is tested with the access policies,
	// and CORS and gRPC-Web, between the WAF and the router, in envoycfg.
	if len(hcm.HttpFilters) != 5 || hcm.HttpFilters[1].Name != "mxwaf" || hcm.HttpFilters[4].Name != "envoy.filters.http.router" {
		t.Fatalf("filters %v", hcm.HttpFilters)
	}
	waf := &dynmodv3.DynamicModuleFilter{}
	if err := hcm.HttpFilters[1].GetTypedConfig().UnmarshalTo(waf); err != nil {
		t.Fatal(err)
	}
	global := &wrapperspb.StringValue{}
	_ = waf.FilterConfig.UnmarshalTo(global)
	if waf.DynamicModuleConfig.GetName() != "mxwaf" || waf.FilterName != "mxwaf" || !strings.HasPrefix(global.Value, "version 1\nrules /etc/mxwaf/rules.conf\n") {
		t.Errorf("filter %v %q", waf, global.Value)
	}
	for _, r := range hcm.GetRouteConfig().VirtualHosts[0].Routes {
		if strings.HasPrefix(r.Name, "mxwaf-guard-") {
			continue
		}
		// Wrapped, so that it turns on the filter, which is off by default.
		on := &routev3.FilterConfig{}
		if err := r.TypedPerFilterConfig["mxwaf"].UnmarshalTo(on); err != nil || on.Disabled {
			t.Fatalf("%s: %v %v", r.Name, on, err)
		}
		per := &dynmodv3.DynamicModuleFilterPerRoute{}
		if err := on.Config.UnmarshalTo(per); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		text := &wrapperspb.StringValue{}
		_ = per.FilterConfig.UnmarshalTo(text)
		want, _ := dataplane.RouteText(snap.Routes[r.Name].WAF)
		if per.FilterName != "mxwaf" || text.Value != want {
			t.Errorf("%s: %v %q", r.Name, per, text.Value)
		}
	}
}

// A route with no usable WAF configuration forwards under "mode off", which the
// module counts as no-route-policy and not as a route switched off.
func TestUninspectedRouteForwardsAndSaysWhy(t *testing.T) {
	route := func(s *Snapshot) *routev3.Route {
		t.Helper()
		hcm := &hcmv3.HttpConnectionManager{}
		_ = staticOf(t, s).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm)
		for _, r := range hcm.GetRouteConfig().VirtualHosts[0].Routes {
			if r.Name == "pay" {
				return r
			}
		}
		t.Fatal("route pay not found")
		return nil
	}
	targets := func(prefix string) []policy.ExcludedTarget {
		var out []policy.ExcludedTarget
		for i := range 120 {
			out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
		}
		return out
	}
	ns := pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{ExcludedTargets: targets("a")})
	snap, err := Build(input(ns, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{ExcludedTargets: targets("b")})))
	if err != nil || snap.Routes["pay"].State != Uninspected {
		t.Fatalf("%v %v", snap, err)
	}
	r := route(snap)
	if r.GetDirectResponse() != nil || r.GetRoute() == nil {
		t.Errorf("does not forward: %v", r)
	}
	if text := r.TypedPerFilterConfig["mxwaf"].String(); !strings.Contains(text, "mode off") || !strings.Contains(text, "off_reason no_policy") || !strings.Contains(text, "route_namespace default") || !strings.Contains(text, "route_name pay") {
		t.Errorf("configuration: %s", text)
	}
	// A limit asked for holds.
	snap, err = Build(input(ns, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{MaxBodyBytes: 4096, ExcludedTargets: targets("b")})))
	if err != nil || snap.Routes["pay"].State != Uninspected {
		t.Fatalf("%v %v", snap, err)
	}
	text := route(snap).TypedPerFilterConfig["mxwaf"].String()
	if !strings.Contains(text, "mode off") || !strings.Contains(text, "max_body_bytes 4096") {
		t.Errorf("with a limit: %s", text)
	}
}

type noDefinitions struct{}

func (noDefinitions) Resolve(string) (dataplane.ResolvedDefinition, error) {
	return dataplane.ResolvedDefinition{}, &dataplane.DefinitionProblem{Reason: "gone", Skip: dataplane.SkipRefused}
}

// Without a usable definition the route passes and says why, unless its owner
// set it to refuse.
func TestContextOnFailure(t *testing.T) {
	spec := policy.WAFSpec{Mode: policy.ModeBlock, Context: policy.ContextBlock, Definition: &policy.Definition{Ref: "a/b"}}
	in := input(pol("pay", policy.ScopeRoute, "pay", spec))
	in.Definitions = noDefinitions{}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Applied || pay.ContextSkipped != "gone" || pay.WAF.Engine.ContextSkipped != dataplane.SkipRefused {
		t.Errorf("skip: %+v", pay)
	}
	spec.ContextOnFailure = policy.ContextFailureReject
	in = input(pol("pay", policy.ScopeRoute, "pay", spec))
	in.Definitions = noDefinitions{}
	if snap, err = Build(in); err != nil {
		t.Fatal(err)
	}
	pay = snap.Routes["pay"]
	if pay.State != Unavailable || pay.WAF != nil || pay.ContextSkipped != "" {
		t.Errorf("reject: %+v", pay)
	}
}

// A broken access policy is not "cannot judge": serving the route would let in
// addresses its owner meant to keep out. It still closes.
func TestBrokenAccessPolicyStillCloses(t *testing.T) {
	in := input(system)
	in.Access = []policy.Policy[policy.AccessSpec]{
		{Meta: policy.Meta{Namespace: "default", Name: "base", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}}, Spec: policy.AccessSpec{Allow: []string{"10.0.0.0/8"}}},
		{Meta: policy.Meta{Namespace: "default", Name: "pay", Target: policy.Target{Scope: policy.ScopeRoute, Name: "pay"}}, Spec: policy.AccessSpec{Allow: []string{"0.0.0.0/0"}}},
	}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Unavailable || pay.WAF != nil {
		t.Fatalf("%+v", pay)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := staticOf(t, snap).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range hcm.GetRouteConfig().VirtualHosts[0].Routes {
		if r.Name == "pay" {
			found = true
			if r.GetDirectResponse().GetStatus() != 503 {
				t.Errorf("not a 503: %v", r)
			}
		}
	}
	if !found {
		t.Error("route pay not found")
	}
}

// Targets merged from two layers can outgrow what the module takes for one
// route. That route goes uninspected; the gateway's other routes are built.
func TestOversizedRouteAffectsThatRouteOnly(t *testing.T) {
	targets := func(prefix string) []policy.ExcludedTarget {
		var out []policy.ExcludedTarget
		for i := range 120 {
			out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
		}
		return out
	}
	snap, err := Build(input(
		pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{ExcludedTargets: targets("a")}),
		pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{ExcludedTargets: targets("b")}),
	))
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Uninspected || pay.WAF == nil || pay.WAF.Engine != nil || !strings.Contains(strings.Join(pay.Reasons, ";"), "longer than") {
		t.Errorf("pay: %v %v", pay.State, pay.Reasons)
	}
	if snap.Routes["web"].State != Applied {
		t.Errorf("web: %v %v", snap.Routes["web"].State, snap.Routes["web"].Reasons)
	}
}

func budgetOf(rs ...budgetRoute) budgetInput { return budgetInput{routes: rs} }

func tenantRoutes(ns string, n, size int) []budgetRoute {
	var out []budgetRoute
	for i := range n {
		out = append(out, budgetRoute{name: fmt.Sprintf("%s%04d", ns, i), namespace: ns, billed: size, text: size})
	}
	return out
}

// The reviewer's case: a smaller tenant pushing a larger one's total over the
// line. A larger namespace within its quota is left alone.
func TestSmallerTenantCannotEvictALargerOne(t *testing.T) {
	const size = 64 << 10
	// The reviewer's case, at the default quota: each pays down to its own
	// quota, the same as alone, and the total never comes into it.
	legit, attacker := tenantRoutes("legit", 320, size), tenantRoutes("attacker", 200, size)
	got := planBudget(budgetOf(append(legit, attacker...)...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	count := map[string]int{}
	for _, e := range got {
		if e.overTotal {
			t.Errorf("%+v", e)
		}
		count[e.namespace]++
	}
	if count["legit"] != 320-64 || count["attacker"] != 200-64 {
		t.Errorf("%v", count)
	}
	// Within its quota, larger than anything the other holds of its own quota:
	// not touched, however far over the other is.
	within := tenantRoutes("legit", 64, size)
	got = planBudget(budgetOf(append(within, tenantRoutes("attacker", 2000, size)...)...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	if len(got) == 0 {
		t.Fatal("nothing gave way")
	}
	for _, e := range got {
		if e.namespace == "legit" {
			t.Errorf("legit within its quota gave way: %+v", e)
		}
	}
	// Quotas that exceed the total: here the one holding the most pays, and it
	// says this is not its quota.
	got = planBudget(budgetOf(append(legit, attacker...)...), MaxGatewayWAFText, 24<<20)
	if len(got) == 0 || got[0].namespace != "legit" || !got[0].overTotal {
		t.Errorf("%+v", got)
	}
}

// Whoever really holds the space pays first: routes billed little because the
// Gateway's exclusions come with them, or held on two ports.
func TestTotalGoesByWhatIsReallyHeld(t *testing.T) {
	var rs []budgetRoute
	for i := range 2000 {
		rs = append(rs, budgetRoute{name: fmt.Sprintf("a%04d", i), namespace: "attacker", billed: 500, text: 20 << 10})
	}
	for i := range 60 {
		rs = append(rs, budgetRoute{name: fmt.Sprintf("v%04d", i), namespace: "victim", billed: 60 << 10, text: 60 << 10})
	}
	got := planBudget(budgetOf(rs...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	if len(got) == 0 {
		t.Fatal("nothing gave way")
	}
	for _, e := range got {
		if e.namespace != "attacker" || !e.overTotal {
			t.Errorf("%+v", e)
		}
	}
	// Billed once and held twice.
	rs = nil
	for _, ns := range []string{"a", "b", "c", "d", "e"} {
		n := 56
		if ns == "a" {
			n = 60
		}
		for i := range n {
			rs = append(rs, budgetRoute{name: fmt.Sprintf("%s%02d", ns, i), namespace: ns, billed: 64 << 10, text: 128 << 10})
		}
	}
	got = planBudget(budgetOf(rs...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	if len(got) == 0 || got[0].namespace != "a" {
		t.Errorf("%+v", got)
	}
}

// The reviewer's case through Build: long exclusions at the Gateway, a tenant
// with many routes that writes none, and another within its quota.
func TestGatewayExclusionsDoNotCostTheOtherTenant(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	in := Input{Gateway: envoycfg.Gateway{Name: "edge"}, Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}}
	var routes []envoycfg.Route
	add := func(name string, o policy.ObjectRef) {
		routes = append(routes, envoycfg.Route{Name: name, PathPrefix: "/" + name, Backend: backend})
		in.RouteOwner[name] = o
	}
	attacker, victim := policy.ObjectRef{Namespace: "attacker", Name: "a"}, policy.ObjectRef{Namespace: "victim", Name: "v"}
	in.Attachments = []policy.Attachment{{Route: attacker, Gateway: ref("edge")}, {Route: victim, Gateway: ref("edge")}}
	for i := range 2000 {
		add(fmt.Sprintf("a%04d", i), attacker)
	}
	for i := range 60 {
		add(fmt.Sprintf("v%04d", i), victim)
	}
	in.Policies = []policy.Policy[policy.WAFSpec]{
		{Meta: policy.Meta{Namespace: "default", Name: "sys", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}}, Spec: policy.WAFSpec{ExcludedTargets: manyTargets("g", 70)}},
		{Meta: policy.Meta{Namespace: "victim", Name: "own", Target: policy.Target{Scope: policy.ScopeNamespace}}, Spec: policy.WAFSpec{ExcludedTargets: manyTargets("w", 40)}},
	}
	in.Gateway.Listeners = []envoycfg.Listener{{Name: "http", Port: 8080, Routes: routes}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	evicted := map[string]int{}
	for _, ns := range snap.TotalEvicted {
		evicted[ns]++
	}
	if evicted["attacker"] == 0 || evicted["victim"] != 0 {
		t.Errorf("gave way to the total: %v, to a quota: %d", evicted, len(snap.QuotaEvicted))
	}
	if v := snap.Routes["v0000"]; v.State != Applied {
		t.Errorf("%v %v", v.State, v.Reasons)
	}
}

// Whether a namespace gives way does not depend on any other namespace.
func TestQuotaLooksAtTheNamespaceAlone(t *testing.T) {
	const size = 64 << 10
	alone := planBudget(budgetOf(tenantRoutes("a", 100, size)...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	with := planBudget(budgetOf(append(tenantRoutes("a", 100, size), tenantRoutes("b", 40, size)...)...), MaxGatewayWAFText, DefaultNamespaceWAFQuota)
	if !slices.Equal(alone, with) || len(alone) != 36 {
		t.Errorf("alone %d, with another %d", len(alone), len(with))
	}
}

// Replicas pick the same routes whatever order they saw them in, ties included.
func TestBudgetIsDeterministic(t *testing.T) {
	rs := append(tenantRoutes("a", 500, 64<<10), tenantRoutes("b", 500, 64<<10)...)
	want := planBudget(budgetOf(rs...), MaxGatewayWAFText, 30<<20)
	if len(want) == 0 {
		t.Fatal("nothing gave way")
	}
	for seed := range 5 {
		shuffled := slices.Clone(rs)
		rand.New(rand.NewSource(int64(seed))).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got := planBudget(budgetOf(shuffled...), MaxGatewayWAFText, 30<<20); !slices.Equal(got, want) {
			t.Fatalf("seed %d differs", seed)
		}
	}
}

// What remains of a route that gives way counts against the total, and rounds
// go on until the total holds: three namespaces within quota over the total.
func TestTotalGoesRoundsAndCountsWhatRemains(t *testing.T) {
	var rs []budgetRoute
	for _, ns := range []string{"a", "b", "c"} {
		rs = append(rs, tenantRoutes(ns, 200, 64<<10)...)
	}
	for i := range rs {
		rs[i].left = 100
	}
	got := planBudget(budgetOf(rs...), MaxGatewayWAFText, 13<<20)
	seen := map[string]bool{}
	held := 0
	for _, r := range rs {
		held += r.text
	}
	for _, e := range got {
		seen[e.namespace] = true
		if !e.overTotal {
			t.Errorf("%+v", e)
		}
		held -= 64<<10 - 100
	}
	if len(seen) != 3 || held > MaxGatewayWAFText {
		t.Errorf("namespaces %v, held %d", seen, held)
	}
}

// Billing: a route once however many listeners, without what the Gateway adds.
func TestBillingLeavesOutListenersAndTheGateway(t *testing.T) {
	var long []policy.ExcludedTarget
	for i := range 100 {
		long = append(long, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:a%0200d", i)})
	}
	in := input(pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{ExcludedTargets: long}))
	in.Gateway.Listeners = append(in.Gateway.Listeners, envoycfg.Listener{Name: "two", Port: 8081, Routes: slices.Clone(in.Gateway.Listeners[0].Routes)})
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var gw envoycfg.Gateway
	full := 0
	text, _ := dataplane.RouteText(snap.Routes["pay"].WAF)
	full = len(text)
	gw.Listeners = []envoycfg.Listener{{Routes: []envoycfg.Route{{Name: "pay", WAFConfig: text}}}, {Routes: []envoycfg.Route{{Name: "pay", WAFConfig: text}}}}
	got := budgetRoutes(gw, snap.Routes, in).routes
	if len(got) != 1 || got[0].text != 2*full || got[0].billed >= full/4 {
		t.Errorf("%+v, a text of %d", got, full)
	}
}

func manyTargets(prefix string, n int) []policy.ExcludedTarget {
	var out []policy.ExcludedTarget
	for i := range n {
		out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
	}
	return out
}

// Giving way to a quota, Build's way: over it, routes go uninspected, or 503
// where set to refuse; the other namespace is untouched.
func TestQuotaInBuild(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	in := Input{Gateway: envoycfg.Gateway{Name: "edge"}, Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}, NamespaceWAFQuota: 1 << 20}
	var routes []envoycfg.Route
	add := func(name string, owner policy.ObjectRef) {
		routes = append(routes, envoycfg.Route{Name: name, PathPrefix: "/" + name, Backend: backend})
		in.RouteOwner[name] = owner
	}
	greedy, refuse := policy.ObjectRef{Namespace: "greedy", Name: "many"}, policy.ObjectRef{Namespace: "greedy", Name: "refuse"}
	other := policy.ObjectRef{Namespace: "other", Name: "v"}
	in.Attachments = []policy.Attachment{{Route: greedy, Gateway: ref("edge")}, {Route: refuse, Gateway: ref("edge")}, {Route: other, Gateway: ref("edge")}}
	for i := range 60 {
		add(fmt.Sprintf("many%03d", i), greedy)
	}
	add("refuse", refuse)
	add("v", other)
	nsPolicy := func(ns string, s policy.WAFSpec) policy.Policy[policy.WAFSpec] {
		return policy.Policy[policy.WAFSpec]{Meta: policy.Meta{Namespace: ns, Name: "base", Target: policy.Target{Scope: policy.ScopeNamespace}}, Spec: s}
	}
	in.Policies = []policy.Policy[policy.WAFSpec]{
		nsPolicy("greedy", policy.WAFSpec{Mode: policy.ModeBlock, ExcludedTargets: manyTargets("a", 110)}),
		{Meta: policy.Meta{Namespace: "greedy", Name: "refuse", Target: policy.Target{Scope: policy.ScopeRoute, Name: "refuse"}}, Spec: policy.WAFSpec{ContextOnFailure: policy.ContextFailureReject, ExcludedTargets: manyTargets("z", 8)}},
		// The longest route on the gateway, and its namespace within quota.
		{Meta: policy.Meta{Namespace: "other", Name: "v", Target: policy.Target{Scope: policy.ScopeRoute, Name: "v"}}, Spec: policy.WAFSpec{Mode: policy.ModeBlock, ExcludedTargets: manyTargets("b", 125)}},
	}
	in.Gateway.Listeners = []envoycfg.Listener{{Name: "http", Port: 8080, Routes: routes}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if v := snap.Routes["v"]; v.State != Applied || v.WAF.Engine == nil {
		t.Errorf("the other tenant's route: %v %v", v.State, v.Reasons)
	}
	r := snap.Routes["refuse"]
	if r.State != Unavailable || !r.Rejected || !strings.Contains(strings.Join(r.Reasons, ";"), `namespace "greedy"`) {
		t.Errorf("set to refuse: %v %v", r.State, r.Reasons)
	}
	uninspected := 0
	for _, x := range snap.Routes {
		if x.State == Uninspected {
			uninspected++
		}
	}
	if uninspected == 0 || len(snap.QuotaEvicted) != uninspected+1 || len(snap.TotalEvicted) != 0 {
		t.Errorf("uninspected %d, recorded %d and %d", uninspected, len(snap.QuotaEvicted), len(snap.TotalEvicted))
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := staticOf(t, snap).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	for _, x := range hcm.GetRouteConfig().VirtualHosts[0].Routes {
		if x.Name == "refuse" && x.GetDirectResponse().GetStatus() != 503 {
			t.Errorf("not a 503: %v", x)
		}
	}
}

// A route set to Off is not a candidate: it is as asked for, and stays route-off.
func TestOffRoutesDoNotGiveWay(t *testing.T) {
	got := budgetRoutes(envoycfg.Gateway{Listeners: []envoycfg.Listener{{Routes: []envoycfg.Route{{Name: "off", WAFConfig: "x"}}}}},
		map[string]Route{"off": {WAF: &dataplane.RouteWAF{}, Spec: policy.WAFSpec{ContextOnFailure: policy.ContextFailureReject}}}, Input{})
	if len(got.routes) != 0 || got.held != 1 {
		t.Errorf("%+v", got)
	}
}

// Too long for the module, set to refuse.
func TestOversizedRouteSetToRefuseCloses(t *testing.T) {
	route := Route{WAF: &dataplane.RouteWAF{Engine: &dataplane.EnginePolicy{}}, Spec: policy.WAFSpec{ContextOnFailure: policy.ContextFailureReject}}
	giveUp(&route)
	if route.State != Unavailable || !route.Rejected || route.WAF != nil {
		t.Errorf("%+v", route)
	}
	route = Route{WAF: &dataplane.RouteWAF{Engine: &dataplane.EnginePolicy{}, MaxBodyBytes: 9}}
	giveUp(&route)
	if route.State != Uninspected || route.WAF.Engine != nil || route.WAF.MaxBodyBytes != 9 {
		t.Errorf("%+v", route)
	}
}

// A route set to refuse answers 503 wherever it would otherwise go unchecked.
func TestRejectClosesInsteadOfGoingUnchecked(t *testing.T) {
	targets := func(prefix string) []policy.ExcludedTarget {
		var out []policy.ExcludedTarget
		for i := range 120 {
			out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
		}
		return out
	}
	reject := policy.WAFSpec{ContextOnFailure: policy.ContextFailureReject, ExcludedTargets: targets("b")}
	statusOf := func(s *Snapshot, name string) uint32 {
		t.Helper()
		hcm := &hcmv3.HttpConnectionManager{}
		if err := staticOf(t, s).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		for _, r := range hcm.GetRouteConfig().VirtualHosts[0].Routes {
			if r.Name == name {
				return r.GetDirectResponse().GetStatus()
			}
		}
		t.Fatalf("route %s not found", name)
		return 0
	}
	// Invalid merge: the two layers' targets are too long together.
	snap, err := Build(input(pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{ExcludedTargets: targets("a")}), pol("pay", policy.ScopeRoute, "pay", reject)))
	if err != nil {
		t.Fatal(err)
	}
	if pay := snap.Routes["pay"]; pay.State != Unavailable || pay.WAF != nil {
		t.Errorf("invalid merge: %v %v", pay.State, pay.Reasons)
	}
	if web := snap.Routes["web"]; web.State != Applied {
		t.Errorf("web: %v", web.State)
	}
	// Refused definition and Reject: nothing left says the layer is skipped.
	in := input(pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock, Context: policy.ContextBlock, Definition: &policy.Definition{Ref: "a/b"}, ContextOnFailure: policy.ContextFailureReject}))
	in.Definitions = noDefinitions{}
	if snap, err = Build(in); err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Unavailable || pay.ContextSkipped != "" || len(pay.Notes) != 0 || !pay.Rejected || statusOf(snap, "pay") != 503 {
		t.Errorf("%+v", pay)
	}
	for _, r := range pay.Relaxations {
		if r.Field == "context" {
			t.Errorf("relaxation kept on a closed route: %+v", r)
		}
	}
	// Skip with no definition at all, and with no resolver.
	for name, build := range map[string]func() Input{
		"no definition": func() Input {
			in := input(pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock, Context: policy.ContextBlock}))
			in.Definitions = noDefinitions{}
			return in
		},
		"no resolver": func() Input {
			return input(pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock, Context: policy.ContextBlock, Definition: &policy.Definition{Ref: "a/b"}}))
		},
	} {
		snap, err := Build(build())
		if err != nil {
			t.Fatal(err)
		}
		if pay := snap.Routes["pay"]; pay.State != Applied || pay.WAF.Engine.ContextSkipped != dataplane.SkipUnavailable {
			t.Errorf("%s: %+v", name, pay)
		}
	}
}

// A route closed over its access policy does not go on counting as skipping the
// context layer, nor carry what said so.
func TestClosedByAccessForgetsTheSkip(t *testing.T) {
	in := input(system, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Context: policy.ContextBlock, Definition: &policy.Definition{Ref: "a/b"}}))
	in.Definitions = noDefinitions{}
	in.Access = []policy.Policy[policy.AccessSpec]{
		{Meta: policy.Meta{Namespace: "default", Name: "base", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}}, Spec: policy.AccessSpec{Allow: []string{"10.0.0.0/8"}}},
		{Meta: policy.Meta{Namespace: "default", Name: "pay", Target: policy.Target{Scope: policy.ScopeRoute, Name: "pay"}}, Spec: policy.AccessSpec{Allow: []string{"0.0.0.0/0"}}},
	}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Unavailable || pay.ContextSkipped != "" || len(pay.Notes) != 0 {
		t.Errorf("%+v", pay)
	}
	for _, r := range pay.Relaxations {
		if r.Field == "context" {
			t.Errorf("%+v", r)
		}
	}
}

// Event settings reach the module's global configuration and so change the
// version; bad ones fail the build, as bad rule files do.
func TestEvents(t *testing.T) {
	plain, err := Build(input(system))
	if err != nil {
		t.Fatal(err)
	}
	in := input(system)
	in.Events = dataplane.Events{Log: "stdout"}
	with, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if with.Version == plain.Version {
		t.Error("the version does not cover the event settings")
	}
	in.Events = dataplane.Events{Log: "relative"}
	if _, err := Build(in); err == nil {
		t.Error("a bad event log was accepted")
	}
}

// The challenge routes take the Gateway's system policy only, come ahead
// of the Gateway's own routes, and carry the client address the gateway
// determined.
func TestChallengeRoutes(t *testing.T) {
	// The routes are off but for pay's behaviour layer, which is what lets
	// the gateway challenge at all.
	in := challengeKeys(input(system, pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{Mode: policy.ModeOff}),
		pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeObserve, Behavior: &policy.Behavior{
			Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 30, Act: policy.ActRecord},
		}})))
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ChallengeProblem != "" {
		t.Fatal(snap.ChallengeProblem)
	}
	out, err := protojson.Marshal(snap.Resources.Routes[0])
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	challenge := strings.Index(s, `"pathSeparatedPrefix":"/.mxwaf/challenge"`)
	own := strings.Index(s, `"name":"pay"`)
	if challenge < 0 || own < 0 || challenge > own {
		t.Fatalf("challenge route at %d, the gateway's own at %d", challenge, own)
	}
	for _, want := range []string{`"key":"x-mxwaf-client-address"`, `"value":"%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"`, `"appendAction":"OVERWRITE_IF_EXISTS_OR_ADD"`, `"cluster":"edge/.mxwaf-challenge"`, `"proxy-authorization"`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s", want)
		}
	}
	// The system policy's block, not the namespace policy's off.
	for _, r := range snap.Resources.Routes[0].VirtualHosts[0].Routes {
		if r.Name != ".mxwaf-challenge" {
			continue
		}
		on, per, text := &routev3.FilterConfig{}, &dynmodv3.DynamicModuleFilterPerRoute{}, &wrapperspb.StringValue{}
		if r.TypedPerFilterConfig["mxwaf"].UnmarshalTo(on) != nil || on.Config.UnmarshalTo(per) != nil || per.FilterConfig.UnmarshalTo(text) != nil ||
			!strings.Contains(text.Value, "\nmode block\n") {
			t.Errorf("challenge route WAF: %q", text.Value)
		}
	}
	var found bool
	for _, c := range snap.Resources.Clusters {
		found = found || c.Name == "edge/.mxwaf-challenge"
	}
	if !found {
		t.Error("no challenge cluster")
	}

	// A rejected system policy degrades the routes to the defaults, as
	// it does the Gateway's own, and says so.
	in = input(pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{MaxBodyBytes: -1}))
	in.Challenge = &ChallengeService{Host: "challenge.mxwaf.svc", Port: 8080}
	if snap, err = Build(in); err != nil || !strings.HasPrefix(snap.ChallengeProblem, "degraded") {
		t.Errorf("%v %q", err, snap.ChallengeProblem)
	}
}

// Over mutual TLS the challenge cluster presents the gateway's xDS client
// certificate and trusts the CA without any name of its own, matched to the
// service's name alone: the control plane's must not pass there.
func TestChallengeTLS(t *testing.T) {
	in := challengeIssued(input())
	in.Challenge = &ChallengeService{Host: "challenge.mxwaf.svc", Port: 8080, TLS: &envoycfg.ChallengeTLS{
		ServerName: "challenge.mxwaf.svc", CertSDSPath: "/b/cert.json", CertSecret: "cert", TrustSDSPath: "/b/trust.json", TrustSecret: "trust"}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var c *clusterv3.Cluster
	for _, x := range snap.Resources.Clusters {
		if x.Name == "edge/.mxwaf-challenge" {
			c = x
		}
	}
	if c == nil || c.TransportSocket == nil {
		t.Fatal("no TLS on the challenge cluster")
	}
	var up tlsv3.UpstreamTlsContext
	if err := c.TransportSocket.GetTypedConfig().UnmarshalTo(&up); err != nil {
		t.Fatal(err)
	}
	ctx := up.CommonTlsContext
	combined := ctx.GetCombinedValidationContext()
	san := combined.GetDefaultValidationContext().GetMatchTypedSubjectAltNames()
	if up.Sni != "challenge.mxwaf.svc" || len(san) != 1 || san[0].GetMatcher().GetSafeRegex().GetRegex() != `^challenge\.mxwaf\.svc$` ||
		combined.GetValidationContextSdsSecretConfig().GetName() != "trust" ||
		combined.GetValidationContextSdsSecretConfig().GetSdsConfig().GetPathConfigSource().GetPath() != "/b/trust.json" {
		t.Errorf("validation %v", &up)
	}
	if sds := ctx.GetTlsCertificateSdsSecretConfigs(); len(sds) != 1 || sds[0].GetName() != "cert" ||
		sds[0].GetSdsConfig().GetPathConfigSource().GetPath() != "/b/cert.json" || ctx.TlsParams.TlsMinimumProtocolVersion != tlsv3.TlsParameters_TLSv1_3 {
		t.Errorf("client certificate %v", ctx)
	}
}

type stubDefinitions struct {
	once             *sync.Once
	entered, release chan struct{}
}

func (s stubDefinitions) Resolve(string) (dataplane.ResolvedDefinition, error) {
	if s.entered != nil {
		s.once.Do(func() { close(s.entered) })
		<-s.release
	}
	return dataplane.ResolvedDefinition{Path: "/d.json", SHA256: strings.Repeat("ab", 32)}, nil
}

func contextOn() policy.Policy[policy.WAFSpec] {
	return pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Context: policy.ContextBlock, Definition: &policy.Definition{Ref: "a/b"}})
}

// A gRPC route has no context layer, whatever its policy says, and everything
// that shows the route says so; it is as configured otherwise.
func TestGRPCRouteHasNoContextLayerAndSaysSo(t *testing.T) {
	in := input(contextOn())
	in.Definitions = stubDefinitions{}
	in.Gateway.Listeners[0].Routes[1].GRPC = true
	in.Gateway.Listeners[0].Routes[1].Backend.HTTP2 = true
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay, web := snap.Routes["pay"], snap.Routes["web"]
	if pay.State != Applied || pay.WAF.Engine.Context != nil || len(pay.Notes) != 1 || pay.Spec.Context != policy.ContextOff || pay.Spec.Definition != nil {
		t.Errorf("gRPC route: %+v", pay)
	}
	if !slices.ContainsFunc(pay.Relaxations, func(x policy.Relaxation) bool { return x.Field == "context" && x.To == policy.ContextOff.String() }) {
		t.Errorf("no relaxation: %+v", pay.Relaxations)
	}
	if web.WAF.Engine.Context == nil || len(web.Notes) != 0 || web.Spec.Context != policy.ContextBlock {
		t.Errorf("HTTP route: %+v", web)
	}
}

// A build can wait on the API server: those reading what is in effect do not.
func TestReadersDoNotWaitForABuild(t *testing.T) {
	s := NewStore()
	in := input(contextOn())
	gate := stubDefinitions{once: &sync.Once{}, entered: make(chan struct{}), release: make(chan struct{})}
	in.Definitions = gate
	done := make(chan error, 1)
	go func() {
		_, _, err := s.Update(in)
		done <- err
	}()
	<-gate.entered
	read := make(chan struct{})
	go func() {
		s.Get("edge")
		s.All()
		close(read)
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Error("a reader waited for the build")
	}
	close(gate.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type failingDefinitions struct{}

func (failingDefinitions) Resolve(string) (dataplane.ResolvedDefinition, error) {
	return dataplane.ResolvedDefinition{}, &dataplane.DefinitionProblem{Reason: "none"}
}

// A definition out of reach costs a route the context layer and nothing else,
// and says so where weakenings are said. A gRPC route never used it.
func TestDefinitionOutOfReachSkipsTheContextLayer(t *testing.T) {
	in := input(contextOn())
	in.Definitions = failingDefinitions{}
	in.Gateway.Listeners[0].Routes[1].GRPC = true
	in.Gateway.Listeners[0].Routes[1].Backend.HTTP2 = true
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	web, pay := snap.Routes["web"], snap.Routes["pay"]
	if web.State != Applied || web.WAF == nil || web.WAF.Engine == nil || web.WAF.Engine.Context != nil {
		t.Errorf("HTTP route: %+v", web)
	}
	if web.ContextSkipped != "none" || web.Spec.Context != policy.ContextOff || len(web.Notes) != 1 || len(web.Relaxations) == 0 {
		t.Errorf("not reported: %+v", web)
	}
	if pay.State == Unavailable || pay.ContextSkipped != "" {
		t.Errorf("gRPC route: %+v", pay)
	}
}

// moduleTexts are every WAF text the routes of a snapshot turn the module on
// with, inline route tables and discovered ones alike.
func moduleTexts(t *testing.T, s *Snapshot) map[string]string {
	t.Helper()
	out := map[string]string{}
	var tables []*routev3.RouteConfiguration
	hcm := &hcmv3.HttpConnectionManager{}
	if err := staticOf(t, s).Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err == nil && hcm.GetRouteConfig() != nil {
		tables = append(tables, hcm.GetRouteConfig())
	}
	tables = append(tables, s.Resources.Routes...)
	for _, rc := range tables {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				a, ok := r.TypedPerFilterConfig["mxwaf"]
				if !ok {
					continue
				}
				on, per, text := &routev3.FilterConfig{}, &dynmodv3.DynamicModuleFilterPerRoute{}, &wrapperspb.StringValue{}
				if a.UnmarshalTo(on) != nil || on.Disabled || on.Config.UnmarshalTo(per) != nil || per.FilterConfig.UnmarshalTo(text) != nil {
					continue
				}
				out[r.Name] = text.Value
			}
		}
	}
	return out
}

// The reviewer's H-2: a text just under the limit, then one bulkhead line per
// backend of a sixteen-way split. No text may reach the module over the
// limit (it would refuse the whole route table, other owners' routes with
// it); the route whose lines take it over gives up its own inspection only.
func TestBulkheadLinesCountTowardTheLimit(t *testing.T) {
	split := make([]envoycfg.WeightedBackend, 16)
	for i := range split {
		split[i] = envoycfg.WeightedBackend{Weight: 1, Backend: envoycfg.Backend{Name: fmt.Sprintf("pay-%02d-%s", i, strings.Repeat("x", 48)), Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.3", Port: 8080}}}}
	}
	targets := func(prefix string, n int) []policy.ExcludedTarget {
		var out []policy.ExcludedTarget
		for i := range n {
			out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
		}
		return out
	}
	semantic := func(n int) []policy.SemanticExclusion {
		var out []policy.SemanticExclusion
		for i := range n {
			out = append(out, policy.SemanticExclusion{Kind: "sqli", Target: fmt.Sprintf("ARGS:s%0240d", i)})
		}
		return out
	}
	// Each kind of exclusion is capped well under the limit: two of them
	// together reach it.
	ns := pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{ExcludedTargets: targets("a", 110)})
	build := func(n int, connections uint32) *Snapshot {
		t.Helper()
		in := input(ns, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{ExcludedSemantic: semantic(n)}))
		in.Gateway.BackendConnections = connections
		in.Gateway.Listeners[0].Routes[1].Backend, in.Gateway.Listeners[0].Routes[1].Split = envoycfg.Backend{}, split
		snap, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	crossed := 0
	for n := 115; n <= 135; n++ {
		with := build(n, 204)
		for name, text := range moduleTexts(t, with) {
			if len(text) > envoycfg.MaxWAFText {
				t.Fatalf("n=%d: %s goes to the module with %d bytes", n, name, len(text))
			}
		}
		if with.Routes["web"].State != Applied {
			t.Errorf("n=%d: web %v %v", n, with.Routes["web"].State, with.Routes["web"].Reasons)
		}
		// Fits alone, not with its lines: the case the lines used to break.
		if build(n, 0).Routes["pay"].State == Applied && with.Routes["pay"].State != Applied {
			crossed++
			if pay := with.Routes["pay"]; pay.State != Uninspected || !strings.Contains(strings.Join(pay.Reasons, ";"), "bulkhead line") {
				t.Errorf("n=%d: pay %v %v", n, pay.State, pay.Reasons)
			}
			if !strings.Contains(moduleTexts(t, with)["pay"], "\nbulkhead ") {
				t.Errorf("n=%d: the route given up no longer counts its bodies", n)
			}
		}
	}
	if crossed == 0 {
		t.Fatal("no size fitted alone and not with its lines: the test does not reach the case")
	}
}

func TestWaitingRoomIsSplitBetweenProxies(t *testing.T) {
	for replicas, want := range map[int32]int64{0: 100, 1: 100, 3: 34, 200: 1} {
		in := input(pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 100}}))
		in.Replicas = replicas
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Routes) == 0 {
			t.Fatal("no routes")
		}
		for name, r := range s.Routes {
			if r.WAF == nil || r.WAF.WaitingRoom == nil || r.WAF.WaitingRoom.Share != want || r.WAF.WaitingRoom.IdleSeconds != 300 {
				t.Errorf("%d replicas, %s: %+v", replicas, name, r.WAF)
			}
		}
	}
}

// The reviewer's round 3 M-3: a waiting room on a gateway without keys lets
// everyone through; the route's status says so, and stops saying it once the
// gateway has keys.
func TestWaitingRoomWithoutKeysSaysSo(t *testing.T) {
	note := "no keys to sign its tickets"
	for _, keys := range []string{"", "/etc/mxwaf/challenge/keys.json"} {
		in := input(pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 100}}))
		in.ChallengeKeyFile = keys
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		for name, r := range s.Routes {
			if said := strings.Contains(strings.Join(r.Notes, ";"), note); said != (keys == "") {
				t.Errorf("keys %q, %s: %v", keys, name, r.Notes)
			}
		}
	}
}

// A waiting room on proxies a visitor may be spread between says so; one
// without a waiting room does not.
func TestWaitingRoomOnSpreadProxiesSaysSo(t *testing.T) {
	for _, c := range []struct {
		room, spread bool
	}{{true, true}, {true, false}, {false, true}} {
		spec := policy.WAFSpec{Mode: policy.ModeBlock}
		if c.room {
			spec.WaitingRoom = &policy.WaitingRoom{ActiveUsers: 100}
		}
		in := input(pol("system", policy.ScopeGateway, "edge", spec))
		in.ProxiesSpread = c.spread
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		for name, r := range s.Routes {
			if said := slices.Contains(r.Notes, spreadNote); said != (c.room && c.spread) {
				t.Errorf("%+v, %s: %v", c, name, r.Notes)
			}
		}
	}
}

// Round 5 M-1, round 6 M-1: a Gateway's waiting rooms are bounded by what a
// proxy keeps, one namespace cannot take them all, rooms held are kept first,
// then the oldest routes; the reasons give no numbers.
func TestAllocateRooms(t *testing.T) {
	claims := map[string]roomClaim{}
	claim := func(ns, name string, order int, held bool) {
		claims[ns+"/"+name] = roomClaim{key: ns + "/" + name, namespace: ns, order: order, held: held}
	}
	// One namespace asks for more than its share, the oldest first.
	for i := range MaxWaitingRoomsPerNamespace + 1 {
		claim("shop", fmt.Sprintf("r%03d", i), 1000+i, false)
	}
	// Enough other namespaces to fill the gateway, and one more route.
	n := MaxWaitingRoomsPerNamespace
	for ns := 0; n < MaxWaitingRooms; ns++ {
		for i := 0; i < MaxWaitingRoomsPerNamespace && n < MaxWaitingRooms; i++ {
			claim(fmt.Sprintf("t%d", ns), fmt.Sprintf("r%d", i), 2000+n, false)
			n++
		}
	}
	claim("late", "r0", 9000, false)
	// A young route that already has its room keeps it, ahead of the old.
	claim("held", "r0", 9999, true)
	got := allocateRooms(claims)
	granted := 0
	for key, why := range got {
		if why == "" {
			granted++
		} else if strings.ContainsAny(why, "0123456789") {
			t.Errorf("%s: a number in %q", key, why)
		}
	}
	if granted != MaxWaitingRooms {
		t.Errorf("granted %d", granted)
	}
	if got["held/r0"] != "" {
		t.Errorf("a held room was taken: %q", got["held/r0"])
	}
	last := fmt.Sprintf("shop/r%03d", MaxWaitingRoomsPerNamespace)
	if got["shop/r000"] != "" || got[last] != namespaceRoomsTakenNote {
		t.Errorf("namespace share: %q %q", got["shop/r000"], got[last])
	}
	if got["late/r0"] != roomsTakenNote {
		t.Errorf("past the gateway's: %q", got["late/r0"])
	}
}

// Round 6 M-1: rooms go by age, not by listener: a new route on a lower port
// does not take the room of an older one on a higher port; a room held is
// kept ahead of an older route asking later.
func TestWaitingRoomsByAgeNotPort(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	in := Input{Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}}
	var low, high []envoycfg.Route
	add := func(to *[]envoycfg.Route, name string, order int) {
		*to = append(*to, envoycfg.Route{Name: name, PathPrefix: "/" + name, Order: order, Backend: backend})
		in.RouteOwner[name] = ref(name)
		in.Attachments = append(in.Attachments, policy.Attachment{Route: ref(name), Gateway: ref("edge")})
	}
	for i := range MaxWaitingRoomsPerNamespace {
		add(&high, fmt.Sprintf("old%02d", i), 1000+i)
	}
	add(&low, "new", 5000)
	in.Gateway = envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "p80", Port: 80, Routes: low}, {Name: "p443", Port: 443, Routes: high}}}
	in.Policies = []policy.Policy[policy.WAFSpec]{pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 10}})}
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Routes["new"]; r.WAF == nil || r.WAF.WaitingRoom != nil || !slices.Contains(r.Notes, namespaceRoomsTakenNote) {
		t.Errorf("the new route on port 80: %+v %v", r.WAF, r.Notes)
	}
	for i := range MaxWaitingRoomsPerNamespace {
		if r := s.Routes[fmt.Sprintf("old%02d", i)]; r.WAF == nil || r.WAF.WaitingRoom == nil {
			t.Fatalf("old%02d on port 443 lost its room: %v", i, r.Notes)
		}
	}
	in.HeldRooms = HeldRooms(s)
	in.HeldRooms[RoomHash("default/new")] = true
	delete(in.HeldRooms, RoomHash("default/old63"))
	if s, err = Build(in); err != nil {
		t.Fatal(err)
	}
	if s.Routes["new"].WAF.WaitingRoom == nil || s.Routes["old63"].WAF.WaitingRoom != nil {
		t.Errorf("held first: new %v, old63 %v", s.Routes["new"].Notes, s.Routes["old63"].Notes)
	}
	// Round 7 M-1: replicas given the same holds (the stored ones) build the
	// same snapshot, down to its version.
	again, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if again.Versions != s.Versions {
		t.Errorf("versions differ: %+v %+v", again.Versions, s.Versions)
	}
}

// Round 7 M-2: a route closed after it is decided (here, its access policy
// is not valid) asks for no room, however old: every other route gets one.
func TestClosedRouteTakesNoRoom(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	in := Input{Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}}
	var routes []envoycfg.Route
	add := func(name string, order int) {
		routes = append(routes, envoycfg.Route{Name: name, PathPrefix: "/" + name, Order: order, Backend: backend})
		in.RouteOwner[name] = ref(name)
		in.Attachments = append(in.Attachments, policy.Attachment{Route: ref(name), Gateway: ref("edge")})
	}
	add("broken", 1)
	for i := range MaxWaitingRoomsPerNamespace {
		add(fmt.Sprintf("r%02d", i), 1000+i)
	}
	in.Gateway = envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "p80", Port: 80, Routes: routes}}}
	in.Policies = []policy.Policy[policy.WAFSpec]{pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 10}})}
	in.Access = []policy.Policy[policy.AccessSpec]{
		{Meta: policy.Meta{Namespace: "default", Name: "broken", Target: policy.Target{Scope: policy.ScopeRoute, Name: "broken"}}, Spec: policy.AccessSpec{Allow: []string{"not an address"}}},
	}
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Routes["broken"]; r.State != Unavailable {
		t.Fatalf("the broken route: %v %v", r.State, r.Reasons)
	}
	for i := range MaxWaitingRoomsPerNamespace {
		name := fmt.Sprintf("r%02d", i)
		if r := s.Routes[name]; r.WAF == nil || r.WAF.WaitingRoom == nil {
			t.Fatalf("%s has no room: %v", name, r.Notes)
		}
	}
	if HeldRooms(s)[RoomHash("default/broken")] {
		t.Error("a closed route counted as holding a room")
	}
}

// Round 14 L-2: a room refused shortens its route's text, and the budget is
// planned again on that text: what the refused room would have held makes no
// other route give way.
func TestRefusedRoomDoesNotCountTowardsTheBudget(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	in := Input{Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}, NamespaceWAFQuota: 1 << 30}
	var routes []envoycfg.Route
	// One more than a namespace's share: the youngest is refused.
	for i := range MaxWaitingRoomsPerNamespace + 1 {
		name := fmt.Sprintf("r%02d", i)
		routes = append(routes, envoycfg.Route{Name: name, PathPrefix: "/" + name, Order: 1000 + i, Backend: backend})
		in.RouteOwner[name] = ref(name)
		in.Attachments = append(in.Attachments, policy.Attachment{Route: ref(name), Gateway: ref("edge")})
	}
	in.Gateway = envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "p80", Port: 80, Routes: routes}}}
	in.Policies = []policy.Policy[policy.WAFSpec]{pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 10}})}
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	last := fmt.Sprintf("r%02d", MaxWaitingRoomsPerNamespace)
	refused := s.Routes[last]
	if refused.WAF == nil || refused.WAF.WaitingRoom != nil {
		t.Fatalf("not refused: %v", refused.Notes)
	}
	held := 0
	for _, r := range s.Routes {
		text, err := dataplane.RouteText(r.WAF)
		if err != nil {
			t.Fatal(err)
		}
		held += len(text)
	}
	with := *refused.WAF
	with.WaitingRoom = s.Routes["r00"].WAF.WaitingRoom
	long, err := dataplane.RouteText(&with)
	if err != nil {
		t.Fatal(err)
	}
	short, _ := dataplane.RouteText(refused.WAF)
	room := len(long) - len(short)
	if room <= 1 {
		t.Fatalf("a room is %d bytes", room)
	}
	// Within the quota as served; over it only with the refused room's bytes.
	in.NamespaceWAFQuota = held + room/2
	if s, err = Build(in); err != nil {
		t.Fatal(err)
	}
	if len(s.QuotaEvicted) != 0 || len(s.TotalEvicted) != 0 {
		t.Errorf("evicted for a room that was refused: %v %v", s.QuotaEvicted, s.TotalEvicted)
	}
	for name, r := range s.Routes {
		if r.State != Applied {
			t.Errorf("%s: %v %v", name, r.State, r.Reasons)
		}
	}
	if r := s.Routes[last]; r.WAF == nil || r.WAF.WaitingRoom != nil || !slices.Contains(r.Notes, namespaceRoomsTakenNote) {
		t.Errorf("%s: %v", last, r.Notes)
	}
	// Over the quota as served: a route gives way still, and takes no room.
	in.NamespaceWAFQuota = held - 1
	if s, err = Build(in); err != nil {
		t.Fatal(err)
	}
	if len(s.QuotaEvicted) == 0 {
		t.Fatal("nothing evicted over the quota")
	}
	for name, r := range s.Routes {
		if r.State == Uninspected && (r.WAF.WaitingRoom != nil || slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, roomSetNote) })) {
			t.Errorf("%s evicted with a room: %v", name, r.Notes)
		}
	}
}

// Review L-2: "gave way to the budget" is said only of a route that did;
// one left out of the rooms for the first plan and kept by the second is
// told it fits only without its room.
func TestRoomBudgetNotesSayWhatHappened(t *testing.T) {
	backend := envoycfg.Backend{Name: "b", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}
	build := func(quota int) *Snapshot {
		t.Helper()
		in := Input{Rules: testRules, RouteOwner: map[string]policy.ObjectRef{}, NamespaceWAFQuota: quota}
		var routes []envoycfg.Route
		for i, name := range []string{"a", "a-much-longer-route-name"} {
			routes = append(routes, envoycfg.Route{Name: name, PathPrefix: "/" + name, Order: i, Backend: backend})
			in.RouteOwner[name] = ref(name)
			in.Attachments = append(in.Attachments, policy.Attachment{Route: ref(name), Gateway: ref("edge")})
		}
		in.Gateway = envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "p80", Port: 80, Routes: routes}}}
		in.Policies = []policy.Policy[policy.WAFSpec]{pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, WaitingRoom: &policy.WaitingRoom{ActiveUsers: 10}})}
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := build(1 << 30)
	all := 0
	for _, r := range s.Routes {
		if r.WAF.WaitingRoom == nil {
			t.Fatalf("no room with room to spare: %v", r.Notes)
		}
		text, _ := dataplane.RouteText(r.WAF)
		all += len(text)
	}
	// Over by a byte with both rooms: the longer route gives way in the
	// first plan, and fits once its room is left out.
	s = build(all - 1)
	long := s.Routes["a-much-longer-route-name"]
	if len(s.QuotaEvicted) != 0 || long.State != Applied || long.WAF.WaitingRoom != nil || !slices.Contains(long.Notes, roomsRefitNote) || slices.Contains(long.Notes, roomsBudgetNote) {
		t.Errorf("kept without its room: %v %v %v", s.QuotaEvicted, long.State, long.Notes)
	}
	if r := s.Routes["a"]; r.WAF.WaitingRoom == nil || slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, "the waiting room is not applied") }) {
		t.Errorf("the other route: %v", r.Notes)
	}
	// Far over: whatever gives way says so, and nothing else does.
	s = build(1)
	for name, r := range s.Routes {
		evicted := r.State == Uninspected
		if evicted != slices.Contains(r.Notes, roomsBudgetNote) || slices.Contains(r.Notes, roomsRefitNote) {
			t.Errorf("%s: %v %v", name, r.State, r.Notes)
		}
	}
}
