package mgmtapi

import (
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func TestBehaviorRelaxMarks(t *testing.T) {
	strict := &policy.Behavior{Mode: policy.BehaviorOn,
		Score:       &policy.Threshold{Limit: 50, Act: policy.ActBan, BanSeconds: 600},
		Scan:        &policy.Threshold{Limit: 20, Act: policy.ActBan, BanSeconds: 600},
		Enumeration: &policy.Threshold{Limit: 100, Act: policy.ActBan, BanSeconds: 600},
		Login:       &policy.Login{Threshold: policy.Threshold{Limit: 10, Act: policy.ActBan, BanSeconds: 600}, Method: "POST", Path: "/login", Statuses: []int{401}},
	}
	// Even every signal banning replaces whatever rate rules were above.
	if !wafMayRelaxInherited(policy.WAFSpec{Behavior: strict}) {
		t.Error("a set that may drop rate rules above is not marked")
	}
	off := &policy.Behavior{Mode: policy.BehaviorOff}
	if !wafMayRelaxInherited(policy.WAFSpec{Behavior: off}) {
		t.Error("off may relax what it replaces")
	}
	if !wafRelaxes(policy.WAFSpec{Behavior: strict}, policy.WAFSpec{}) {
		t.Error("removing the settings may relax")
	}
	if !wafRelaxes(policy.WAFSpec{Behavior: strict}, policy.WAFSpec{Behavior: off}) {
		t.Error("switching off relaxes")
	}
	raised := *strict
	raised.Score = &policy.Threshold{Limit: 500, Act: policy.ActBan, BanSeconds: 600}
	if !wafRelaxes(policy.WAFSpec{Behavior: strict}, policy.WAFSpec{Behavior: &raised}) {
		t.Error("a raised threshold relaxes")
	}
	if wafRelaxes(policy.WAFSpec{Behavior: &raised}, policy.WAFSpec{Behavior: strict}) {
		t.Error("a lowered threshold does not relax")
	}
}

func TestRateOnlyViewShowsOff(t *testing.T) {
	defer policy.EnableBehaviorRate(false)
	rt := snapshot.Route{Spec: policy.WAFSpec{Behavior: &policy.Behavior{Mode: policy.BehaviorOn,
		Rate: []policy.Rate{{Name: "a", Path: "/", Threshold: policy.Threshold{Limit: 1, Act: policy.ActLimit}, Window: 1}}}}}
	if v := (&masker{}).effectiveBehavior(rt); v["mode"] != "Off" || v["notInEffect"] == nil {
		t.Fatalf("held back: %v", v)
	}
}
