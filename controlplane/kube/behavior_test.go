package kube

import (
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func TestWAFPolicyBehavior(t *testing.T) {
	ban := int64(600)
	zero := int64(0)
	p := &v1alpha1.WAFPolicy{Spec: v1alpha1.WAFPolicySpec{
		TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
		Behavior: &v1alpha1.BehaviorSpec{
			Mode:   v1alpha1.BehaviorOn,
			Score:  &v1alpha1.BehaviorThreshold{Threshold: 50, Action: v1alpha1.BehaviorBan, BanSeconds: &ban},
			Scan:   &v1alpha1.BehaviorThreshold{Threshold: 20, Action: v1alpha1.BehaviorChallenge},
			Login:  &v1alpha1.BehaviorLogin{Threshold: 10, Action: v1alpha1.BehaviorRecord, Method: "POST", Path: "/login", FailureStatuses: []int32{401}},
			Exempt: []string{"198.51.100.0/24"},
		},
	}}
	got := WAFPolicy(p)
	b := got.Spec.Behavior
	if b == nil || b.Mode != policy.BehaviorOn || b.Score.Limit != 50 || b.Score.Act != policy.ActBan || b.Score.BanSeconds != 600 ||
		b.Scan.Act != policy.ActChallenge || b.Login.Path != "/login" || b.Login.Statuses[0] != 401 || b.Exempt[0] != "198.51.100.0/24" {
		t.Fatalf("%+v", b)
	}
	if problems := got.Spec.Validate(); len(problems) > 0 {
		t.Fatal(problems)
	}
	// What the schema should have refused is carried over as invalid, for
	// the policy model to reject.
	p.Spec.Behavior.Mode = "on"
	p.Spec.Behavior.Scan.Action = "Allow"
	p.Spec.Behavior.Score.BanSeconds = &zero
	got = WAFPolicy(p)
	if len(got.Spec.Validate()) < 3 {
		t.Fatalf("accepted: %+v", got.Spec.Behavior)
	}
}

func TestRoutePolicyMayNotBan(t *testing.T) {
	ban := int64(600)
	spec := func(kind string) *v1alpha1.WAFPolicy {
		ref := v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: kind, Name: "x"}
		if kind == v1alpha1.KindNamespace {
			ref = v1alpha1.TargetRef{Kind: kind}
		}
		return &v1alpha1.WAFPolicy{Spec: v1alpha1.WAFPolicySpec{TargetRef: ref, Behavior: &v1alpha1.BehaviorSpec{
			Mode: v1alpha1.BehaviorOn, Score: &v1alpha1.BehaviorThreshold{Threshold: 50, Action: v1alpha1.BehaviorBan, BanSeconds: &ban},
		}}}
	}
	if p := WAFPolicy(spec(v1alpha1.KindGateway)); len(p.Problems) != 0 {
		t.Errorf("gateway: %v", p.Problems)
	}
	for _, kind := range []string{v1alpha1.KindHTTPRoute, v1alpha1.KindNamespace} {
		if p := WAFPolicy(spec(kind)); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "only a Gateway policy") {
			t.Errorf("%s: %v", kind, p.Problems)
		}
	}
}

func TestRateConversion(t *testing.T) {
	ban := int64(600)
	p := WAFPolicy(&v1alpha1.WAFPolicy{Spec: v1alpha1.WAFPolicySpec{Behavior: &v1alpha1.BehaviorSpec{Mode: v1alpha1.BehaviorOn, Rate: []v1alpha1.BehaviorRate{
		{Name: "api", Path: "/api/", Threshold: 300, WindowSeconds: 10, Action: v1alpha1.RateLimit},
		{Name: "login", Per: v1alpha1.RatePerNetwork, PathMatch: v1alpha1.PathExact, Path: "/login", Methods: []string{"POST"}, Threshold: 30, WindowSeconds: 60, Action: v1alpha1.RateBan, BanSeconds: &ban},
	}}}})
	r := p.Spec.Behavior.Rate
	if len(r) != 2 || r[0].Per != policy.PerAddress || r[0].Exact || r[0].Act != policy.ActLimit ||
		r[1].Per != policy.PerNetwork || !r[1].Exact || r[1].Act != policy.ActBan || r[1].BanSeconds != 600 {
		t.Fatalf("%+v", r)
	}
	bad := WAFPolicy(&v1alpha1.WAFPolicy{Spec: v1alpha1.WAFPolicySpec{Behavior: &v1alpha1.BehaviorSpec{Mode: v1alpha1.BehaviorOn, Rate: []v1alpha1.BehaviorRate{
		{Name: "a", Per: "Route", Path: "/", Threshold: 1, WindowSeconds: 1, Action: v1alpha1.RateRecord},
	}}}})
	if len(bad.Spec.Validate()) == 0 {
		t.Fatal("an unknown per is accepted")
	}
}
