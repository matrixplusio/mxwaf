package dataplane

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func vars(paranoia, threshold string) []Variable {
	return []Variable{
		{Name: "blocking_paranoia_level", Value: paranoia},
		{Name: "inbound_anomaly_score_threshold", Value: threshold},
	}
}

// A route nobody configured must still reach the engine, in observe mode.
func TestFactoryDefaults(t *testing.T) {
	got, err := FromPolicy(policy.WAFSpec{}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &RouteWAF{
		Engine: &EnginePolicy{
			Mode:          EngineObserve,
			TruncatedBody: TruncatedInspectPrefix,
			Variables:     vars("1", "5"),
			Semantic:      SemanticRecord,
		},
		InspectBodyBytes: 1 << 20,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v engine %+v, want %+v engine %+v", got, got.Engine, want, want.Engine)
	}
}

func TestLevels(t *testing.T) {
	cases := []struct {
		level policy.Level
		want  []Variable
	}{
		{policy.LevelRelaxed, vars("1", "10")},
		{policy.LevelBalanced, vars("1", "5")},
		{policy.LevelStrict, vars("2", "5")},
	}
	for _, c := range cases {
		got, err := FromPolicy(policy.WAFSpec{Level: c.level}.WithDefaults(), nil)
		if err != nil {
			t.Fatalf("%v: %v", c.level, err)
		}
		if !reflect.DeepEqual(got.Engine.Variables, c.want) {
			t.Errorf("%v: %v, want %v", c.level, got.Engine.Variables, c.want)
		}
	}
}

func TestEveryFieldIsCarried(t *testing.T) {
	got, err := FromPolicy(policy.WAFSpec{
		Mode:             policy.ModeObserve,
		Level:            policy.LevelStrict,
		OnEngineError:    policy.FailureDeny,
		MaxBodyBytes:     1 << 20,
		InspectBodyBytes: 64 << 10,
		OverInspectLimit: policy.OverLimitInspectPrefix,
		Semantic:         policy.SemanticBlock,
		ExcludedRules:    []int64{942100},
	}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &RouteWAF{
		Engine: &EnginePolicy{
			Mode:          EngineObserve,
			TruncatedBody: TruncatedInspectPrefix,
			Variables:     vars("2", "5"),
			ExcludedRules: []RuleRange{{First: 942100, Last: 942100}},
			Semantic:      SemanticBlock,
		},
		DenyOnEngineError: true,
		MaxBodyBytes:      1 << 20,
		InspectBodyBytes:  64 << 10,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v engine %+v", got, got.Engine)
	}
}

// "Off" must be unmistakable: no engine policy at all, not an engine policy
// in some permissive mode.
func TestOffMeansNoEnginePolicy(t *testing.T) {
	got, err := FromPolicy(policy.WAFSpec{Mode: policy.ModeOff, OnEngineError: policy.FailureDeny}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &RouteWAF{DenyOnEngineError: true, InspectBodyBytes: 1 << 20}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v (no engine policy, limits kept)", got, want)
	}
}

// Nothing is guessed: a spec that was not resolved, or carries a value the
// translation does not know, yields an error and no configuration.
func TestUnresolvedOrUnknownIsRefused(t *testing.T) {
	full := policy.WAFSpec{}.WithDefaults()
	mutate := func(f func(*policy.WAFSpec)) policy.WAFSpec {
		s := full
		f(&s)
		return s
	}
	cases := map[string]policy.WAFSpec{
		"zero value":         {},
		"mode unset":         mutate(func(s *policy.WAFSpec) { s.Mode = policy.ModeUnset }),
		"mode unknown":       mutate(func(s *policy.WAFSpec) { s.Mode = 9 }),
		"level unset":        mutate(func(s *policy.WAFSpec) { s.Level = policy.LevelUnset }),
		"level unknown":      mutate(func(s *policy.WAFSpec) { s.Level = 9 }),
		"failure unknown":    mutate(func(s *policy.WAFSpec) { s.OnEngineError = 9 }),
		"over-limit unknown": mutate(func(s *policy.WAFSpec) { s.OverInspectLimit = 9 }),
		"failure unset":      mutate(func(s *policy.WAFSpec) { s.OnEngineError = policy.FailureUnset }),
		"over-limit unset":   mutate(func(s *policy.WAFSpec) { s.OverInspectLimit = policy.OverLimitUnset }),
		"unparsed unset":     mutate(func(s *policy.WAFSpec) { s.UnparsedBody = policy.UnparsedUnset }),
		"malformed unset":    mutate(func(s *policy.WAFSpec) { s.MalformedBody = policy.ReadFailureUnset }),
		"raw scan unset":     mutate(func(s *policy.WAFSpec) { s.RawScan = policy.RawScanUnset }),
		"inspect unset":      mutate(func(s *policy.WAFSpec) { s.InspectBodyBytes = 0 }),
		"inspect above max":  mutate(func(s *policy.WAFSpec) { s.MaxBodyBytes = 10; s.InspectBodyBytes = 20 }),
		"negative limit":     mutate(func(s *policy.WAFSpec) { s.MaxBodyBytes = -1 }),
		"scoring rule":       mutate(func(s *policy.WAFSpec) { s.ExcludedRules = []int64{949110} }),
		"off but unresolved": {Mode: policy.ModeOff},
		"off, broken level":  mutate(func(s *policy.WAFSpec) { s.Mode = policy.ModeOff; s.Level = 9 }),
	}
	for name, spec := range cases {
		got, err := FromPolicy(spec, nil)
		if !errors.Is(err, ErrNotResolved) {
			t.Errorf("%s: err = %v, want ErrNotResolved", name, err)
		}
		if got != nil {
			t.Errorf("%s: a configuration was returned alongside the error: %+v", name, got)
		}
	}
}

// Policies that are each within the exclusion limit can add up to more than
// it. The route must say so, and translation must refuse the result.
func TestAccumulatedExclusionsOverTheLimit(t *testing.T) {
	var a, b []int64
	for i := int64(0); i < 600; i++ {
		// 600 distinct excludable ids each, disjoint from one another and
		// clear of the xxx011-018 gates.
		a = append(a, 920100+i)
		b = append(b, 930100+i)
	}
	route := policy.ObjectRef{Namespace: "shop", Name: "pay"}
	gw := policy.ObjectRef{Namespace: "infra", Name: "edge"}
	effs, diags := policy.Resolve([]policy.Policy[policy.WAFSpec]{
		{Meta: policy.Meta{Namespace: "infra", Name: "base", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}}, Spec: policy.WAFSpec{ExcludedRules: a[:250]}},
		{Meta: policy.Meta{Namespace: "shop", Name: "ns", Target: policy.Target{Scope: policy.ScopeNamespace}}, Spec: policy.WAFSpec{ExcludedRules: b[:250]}},
		{Meta: policy.Meta{Namespace: "shop", Name: "pay", Target: policy.Target{Scope: policy.ScopeRoute, Name: "pay"}}, Spec: policy.WAFSpec{ExcludedRules: append(a[:0:0], a[250:]...)}},
	}, []policy.Attachment{{Route: route, Gateway: gw}})
	if len(diags) != 0 {
		t.Fatalf("each policy is valid on its own, got %v", diags)
	}
	// 250 + 250 + 350 = 850 distinct ids: within the limit.
	if len(effs[0].Invalid) != 0 {
		t.Fatalf("850 exclusions rejected: %v", effs[0].Invalid)
	}
	if _, err := FromPolicy(effs[0].Spec, nil); err != nil {
		t.Fatalf("850 exclusions: %v", err)
	}

	effs, _ = policy.Resolve([]policy.Policy[policy.WAFSpec]{
		{Meta: policy.Meta{Namespace: "infra", Name: "base", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}}, Spec: policy.WAFSpec{ExcludedRules: a}},
		{Meta: policy.Meta{Namespace: "shop", Name: "pay", Target: policy.Target{Scope: policy.ScopeRoute, Name: "pay"}}, Spec: policy.WAFSpec{ExcludedRules: b}},
	}, []policy.Attachment{{Route: route, Gateway: gw}})
	if len(effs[0].Invalid) == 0 {
		t.Error("1200 accumulated exclusions not flagged on the route")
	}
	if got, err := FromPolicy(effs[0].Spec, nil); !errors.Is(err, ErrNotResolved) || got != nil {
		t.Errorf("1200 accumulated exclusions translated: %+v, %v", got, err)
	}
}

func TestRangesMergeOnlyConsecutiveIDs(t *testing.T) {
	in := []int64{942102, 942100, 942101, 942100, 942104, 920100}
	got := ranges(in)
	want := []RuleRange{{920100, 920100}, {942100, 942102}, {942104, 942104}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ranges %v, want %v", got, want)
	}
	if !reflect.DeepEqual(in, []int64{942102, 942100, 942101, 942100, 942104, 920100}) {
		t.Errorf("input modified: %v", in)
	}
	if ranges(nil) != nil {
		t.Error("no ids must give no ranges")
	}
}

// Every level the model accepts must have a meaning here; otherwise adding a
// level would make its routes fail translation.
func TestEveryLevelIsMapped(t *testing.T) {
	for l := policy.LevelRelaxed; l <= policy.LevelStrict; l++ {
		if _, ok := levels[l]; !ok {
			t.Errorf("level %v has no mapping", l)
		}
	}
	if len(levels) != 3 {
		t.Errorf("%d levels mapped, want 3", len(levels))
	}
}

// A gRPC route accepts only gRPC's types and lets the unparsed message
// through with a signal; the policy's other choices stand, and the input
// is left alone.
func TestForGRPC(t *testing.T) {
	w, err := FromPolicy(policy.WAFSpec{Mode: policy.ModeBlock}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	g := ForGRPC(w)
	text, err := RouteText(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mode block\n", "grpc_body headers_only\n", "variable allowed_request_content_type |application/grpc| |application/grpc+proto| |application/grpc-web| |application/grpc-web+proto| |application/grpc-web-text| |application/grpc-web-text+proto|\n", "variable blocking_paranoia_level"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if w.Engine.GRPCHeadersOnly || len(w.Engine.Variables) != 2 {
		t.Errorf("input changed: %+v", w.Engine)
	}
	off, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeOff}.WithDefaults(), nil)
	if text, err := RouteText(ForGRPC(off)); err != nil || strings.Contains(text, "grpc_body") {
		t.Errorf("off: %q %v", text, err)
	}
}

// An interface definition describes HTTP paths; gRPC methods are not in it.
func TestForGRPCDropsTheContextLayer(t *testing.T) {
	w := &RouteWAF{Engine: &EnginePolicy{Context: &ContextCheck{Block: true}}}
	if got := ForGRPC(w); got.Engine.Context != nil {
		t.Error("kept on a gRPC route")
	}
	if w.Engine.Context == nil {
		t.Error("the HTTP route's configuration was changed")
	}
}
