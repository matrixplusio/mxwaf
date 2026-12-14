package policy

import (
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	gwA    = ObjectRef{Namespace: "infra", Name: "edge"}
	gwB    = ObjectRef{Namespace: "infra", Name: "internal"}
	shop   = ObjectRef{Namespace: "shop", Name: "cart"}
	pay    = ObjectRef{Namespace: "shop", Name: "pay"}
	other  = ObjectRef{Namespace: "blog", Name: "posts"}
	t0     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	routes = []Attachment{
		{Route: shop, Gateway: gwA},
		{Route: pay, Gateway: gwA},
		{Route: other, Gateway: gwA},
	}
)

func waf(ns, name string, scope Scope, target string, spec WAFSpec) Policy[WAFSpec] {
	return Policy[WAFSpec]{
		Meta: Meta{Namespace: ns, Name: name, Created: t0, Target: Target{Scope: scope, Name: target}},
		Spec: spec,
	}
}

func find(t *testing.T, effs []Effective[WAFSpec], route ObjectRef, gw ObjectRef) Effective[WAFSpec] {
	t.Helper()
	for _, e := range effs {
		if e.Attachment.Route == route && e.Attachment.Gateway == gw {
			return e
		}
	}
	t.Fatalf("no effective policy for %v on %v", route, gw)
	return Effective[WAFSpec]{}
}

func codes(diags []Diagnostic) []string {
	var out []string
	for _, d := range diags {
		out = append(out, d.Object.String()+":"+d.Code)
	}
	return out
}

// A route nobody touched is inspected and recorded, never left uninspected.
func TestUnconfiguredRouteIsObserved(t *testing.T) {
	effs, diags := Resolve[WAFSpec](nil, routes)
	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	e := find(t, effs, shop, gwA)
	want := WAFSpec{
		Mode:                 ModeObserve,
		Level:                LevelBalanced,
		OnEngineError:        FailureAllow,
		InspectBodyBytes:     1 << 20,
		OverInspectLimit:     OverLimitInspectPrefix,
		Semantic:             SemanticRecord,
		UnparsedBody:         UnparsedRecord,
		MalformedBody:        ReadFailureScan,
		AmbiguousContentType: ReadFailureScan,
		TooManyArguments:     ReadFailureScan,
		EncodedBody:          ReadFailureScan,
		RawScan:              RawScanSemantic,
		Context:              ContextOff,
		UnknownParameters:    UnknownRecord,
		ContextOnFailure:     ContextFailureSkip,
	}
	if !reflect.DeepEqual(e.Spec, want) {
		t.Errorf("defaults = %+v, want %+v", e.Spec, want)
	}
	if e.Source != nil || len(e.Relaxations) != 0 || len(e.Origins) != 0 {
		t.Errorf("defaults must have no source, origins or relaxations: %+v", e)
	}
}

func TestSystemSettingCoversEveryRoute(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock, Level: LevelStrict}),
	}, routes)
	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	for _, e := range effs {
		if e.Spec.Level != LevelStrict || e.Spec.Mode != ModeBlock || len(e.Relaxations) != 0 {
			t.Errorf("%v: %+v", e.Attachment.Route, e.Spec)
		}
	}
}

func TestMostSpecificLayerWinsPerField(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeOff, OnEngineError: FailureDeny}),
		waf("shop", "ns", ScopeNamespace, "", WAFSpec{Mode: ModeBlock}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Level: LevelRelaxed}),
	}, routes)
	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	p := find(t, effs, pay, gwA)
	if p.Spec.Mode != ModeBlock || p.Spec.Level != LevelRelaxed || p.Spec.OnEngineError != FailureDeny {
		t.Errorf("pay: %+v", p.Spec)
	}
	if p.Source.Name != "pay" || len(p.Shadowed) != 2 || p.Shadowed[0].Name != "ns" || p.Shadowed[1].Name != "base" {
		t.Errorf("pay: source %v shadowed %v", p.Source, p.Shadowed)
	}
	wantOrigins := map[string]string{"mode": "shop/ns", "level": "shop/pay", "onEngineError": "infra/base"}
	if !reflect.DeepEqual(p.Origins, wantOrigins) {
		t.Errorf("pay: origins %v, want %v", p.Origins, wantOrigins)
	}
	wantRelax := []Relaxation{
		{Field: "level", From: "balanced", To: "relaxed", Against: "shop/ns"},
		{Field: "level", From: "balanced", To: "relaxed", Against: "infra/base"},
		{Field: "level", From: "balanced", To: "relaxed", Against: AgainstDefaults},
	}
	if !reflect.DeepEqual(p.Relaxations, wantRelax) {
		t.Errorf("pay: relaxations %v, want %v", p.Relaxations, wantRelax)
	}

	cart := find(t, effs, shop, gwA)
	if cart.Source.Name != "ns" || cart.Spec.Mode != ModeBlock || len(cart.Relaxations) != 0 {
		t.Errorf("cart: %+v", cart)
	}

	b := find(t, effs, other, gwA)
	wantRelax = []Relaxation{{Field: "mode", From: "observe", To: "off", Against: AgainstDefaults}}
	if b.Source.Name != "base" || !reflect.DeepEqual(b.Relaxations, wantRelax) {
		t.Errorf("blog: source %v relaxations %v", b.Source.Name, b.Relaxations)
	}
}

// A site that only excludes one rule keeps everything else from the system
// setting, including the rules the system already excludes.
func TestSparseSitePolicyKeepsSystemSetting(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{
			Mode: ModeBlock, Level: LevelStrict, OnEngineError: FailureDeny, MaxBodyBytes: 64 << 20, ExcludedRules: []int64{920100},
		}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{ExcludedRules: []int64{942100, 920100}}),
	}, routes)
	p := find(t, effs, pay, gwA)
	want := WAFSpec{
		Mode:                 ModeBlock,
		Level:                LevelStrict,
		OnEngineError:        FailureDeny,
		MaxBodyBytes:         64 << 20,
		InspectBodyBytes:     1 << 20,
		OverInspectLimit:     OverLimitInspectPrefix,
		Semantic:             SemanticRecord,
		UnparsedBody:         UnparsedRecord,
		MalformedBody:        ReadFailureScan,
		AmbiguousContentType: ReadFailureScan,
		TooManyArguments:     ReadFailureScan,
		EncodedBody:          ReadFailureScan,
		RawScan:              RawScanSemantic,
		ExcludedRules:        []int64{920100, 942100},
		Context:              ContextOff,
		UnknownParameters:    UnknownRecord,
		ContextOnFailure:     ContextFailureSkip,
	}
	if !reflect.DeepEqual(p.Spec, want) {
		t.Errorf("spec %+v, want %+v", p.Spec, want)
	}
	var vsSystem []Relaxation
	for _, r := range p.Relaxations {
		if r.Against == "infra/base" {
			vsSystem = append(vsSystem, r)
		}
	}
	wantRelax := []Relaxation{{Field: "excludedRules", From: "evaluated", To: "excluded 942100", Against: "infra/base"}}
	if !reflect.DeepEqual(vsSystem, wantRelax) {
		t.Errorf("relaxations against the system setting %v, want %v", vsSystem, wantRelax)
	}
}

func TestEveryRelaxationIsReported(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{
			Level: LevelStrict, OnEngineError: FailureDeny, ExcludedRules: []int64{920100}, MaxBodyBytes: 10 << 20,
			OverInspectLimit: OverLimitReject, UnparsedBody: UnparsedBlock, MalformedBody: ReadFailureBlock, AmbiguousContentType: ReadFailureBlock,
			TooManyArguments: ReadFailureBlock, EncodedBody: ReadFailureBlock,
		}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{
			UnparsedBody: UnparsedRecord, MalformedBody: ReadFailureScan, AmbiguousContentType: ReadFailureScan, TooManyArguments: ReadFailureScan,
			EncodedBody: ReadFailureScan, RawScan: RawScanOff,
			Mode:             ModeOff,
			Level:            LevelRelaxed,
			OnEngineError:    FailureAllow,
			MaxBodyBytes:     20 << 20,
			InspectBodyBytes: 1 << 10,
			OverInspectLimit: OverLimitInspectPrefix,
			ExcludedRules:    []int64{920200, 920100},
		}),
	}, routes)
	var fields []string
	for _, r := range find(t, effs, pay, gwA).Relaxations {
		if r.Against == "infra/base" {
			fields = append(fields, r.Field)
		}
	}
	want := []string{"mode", "level", "onEngineError", "maxBodyBytes", "inspectBodyBytes", "overInspectLimit", "unparsedBody", "malformedBody", "ambiguousContentType", "tooManyArguments", "encodedBody", "rawScan", "excludedRules"}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("relaxed fields %v, want %v", fields, want)
	}
}

// An intermediate layer that is already loose must not hide how far the
// result is from the system setting.
func TestRelaxationsCompareEveryLayer(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock, Level: LevelStrict}),
		waf("shop", "ns", ScopeNamespace, "", WAFSpec{Mode: ModeOff}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Mode: ModeOff}),
	}, routes)
	want := []Relaxation{
		{Field: "mode", From: "block", To: "off", Against: "infra/base"},
		{Field: "mode", From: "observe", To: "off", Against: AgainstDefaults},
	}
	if got := find(t, effs, pay, gwA).Relaxations; !reflect.DeepEqual(got, want) {
		t.Errorf("relaxations %v, want %v", got, want)
	}
}

// The three choices the interface offers per site.
func TestSiteChoice(t *testing.T) {
	cases := []struct {
		name string
		spec *WAFSpec
		want SiteChoice
	}{
		{"no policy", nil, SiteFollowSystem},
		{"log only", &WAFSpec{Mode: ModeObserve}, SiteLogOnly},
		{"observe plus level", &WAFSpec{Mode: ModeObserve, Level: LevelStrict}, SiteCustom},
		{"off", &WAFSpec{Mode: ModeOff}, SiteCustom},
		{"empty policy", &WAFSpec{}, SiteCustom},
		{"exclusion only", &WAFSpec{ExcludedRules: []int64{1}}, SiteCustom},
	}
	for _, c := range cases {
		if got := SiteChoiceOf(c.spec); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// "Log only" still inspects, keeps the rest of the system setting, and is
// recorded as a relaxation.
func TestLogOnlySiteStillFollowsSystemSetting(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock, Level: LevelStrict}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Mode: ModeObserve}),
	}, routes)
	p := find(t, effs, pay, gwA)
	if p.Spec.Mode != ModeObserve || p.Spec.Level != LevelStrict {
		t.Errorf("spec %+v", p.Spec)
	}
	want := []Relaxation{{Field: "mode", From: "block", To: "observe", Against: "infra/base"}}
	if !reflect.DeepEqual(p.Relaxations, want) {
		t.Errorf("relaxations %v, want %v", p.Relaxations, want)
	}
}

// Limits set on different layers must not combine into "inspect more than
// is accepted".
func TestLimitsFromDifferentLayersStayConsistent(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{MaxBodyBytes: 1024}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{InspectBodyBytes: 64 << 10}),
	}, routes)
	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if s := find(t, effs, pay, gwA).Spec; s.MaxBodyBytes != 1024 || s.InspectBodyBytes != 1024 {
		t.Errorf("spec %+v", s)
	}
}

func TestSmallerMaxBodyIsNotAnInspectionRelaxation(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{MaxBodyBytes: 1024}),
	}, routes)
	if got := find(t, effs, pay, gwA).Relaxations; len(got) != 0 {
		t.Errorf("relaxations %v, want none", got)
	}
}

func TestGatewayPolicyRelaxingDefaultsIsReported(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeOff}),
	}, routes)
	want := []Relaxation{{Field: "mode", From: "observe", To: "off", Against: AgainstDefaults}}
	if got := find(t, effs, shop, gwA).Relaxations; !reflect.DeepEqual(got, want) {
		t.Errorf("relaxations %v, want %v", got, want)
	}
}

func TestConflictOldestWinsThenName(t *testing.T) {
	older := waf("shop", "zzz", ScopeRoute, "pay", WAFSpec{Mode: ModeBlock})
	newer := waf("shop", "aaa", ScopeRoute, "pay", WAFSpec{Mode: ModeOff})
	newer.Meta.Created = t0.Add(time.Hour)
	effs, diags := Resolve([]Policy[WAFSpec]{newer, older}, routes)
	if e := find(t, effs, pay, gwA); e.Source.Name != "zzz" {
		t.Errorf("winner %v, want the older policy", e.Source.Name)
	}
	if got := codes(diags); !reflect.DeepEqual(got, []string{"shop/aaa:conflict"}) || diags[0].Severity != Error {
		t.Errorf("diagnostics %v", diags)
	}

	newer.Meta.Created = t0
	effs, diags = Resolve([]Policy[WAFSpec]{older, newer}, routes)
	if e := find(t, effs, pay, gwA); e.Source.Name != "aaa" {
		t.Errorf("winner %v, want the name that sorts first", e.Source.Name)
	}
	if got := codes(diags); !reflect.DeepEqual(got, []string{"shop/zzz:conflict"}) {
		t.Errorf("diagnostics %v", got)
	}
	if e := find(t, effs, pay, gwA); !reflect.DeepEqual(e.NotApplied, []ObjectRef{{Namespace: "shop", Name: "zzz"}}) {
		t.Errorf("the loser is not visible on the route: %v", e.NotApplied)
	}
}

// A missing timestamp is not evidence of being the oldest.
func TestPolicyWithoutTimestampDoesNotOutrankDatedOne(t *testing.T) {
	dated := waf("shop", "zzz", ScopeRoute, "pay", WAFSpec{Mode: ModeBlock})
	undated := waf("shop", "aaa", ScopeRoute, "pay", WAFSpec{Mode: ModeOff})
	undated.Meta.Created = time.Time{}
	effs, _ := Resolve([]Policy[WAFSpec]{undated, dated}, routes)
	if e := find(t, effs, pay, gwA); e.Source.Name != "zzz" {
		t.Errorf("winner %v, want the dated policy", e.Source.Name)
	}
}

func TestInvalidPolicyIsRejectedAndReported(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Mode: ModeOff, MaxBodyBytes: -1}),
	}, routes)
	if e := find(t, effs, pay, gwA); e.Source.Name != "base" {
		t.Errorf("invalid policy was applied: source %v", e.Source.Name)
	}
	if len(diags) != 1 || diags[0].Severity != Error || diags[0].Code != CodeInvalid {
		t.Errorf("diagnostics %v", diags)
	}
}

// A policy rejected only for its own name still targets a real route, and
// that route must show it.
func TestPolicyWithInvalidNameIsVisibleOnItsRoute(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("shop", "Pay_Strict", ScopeRoute, "pay", WAFSpec{Level: LevelStrict}),
	}, routes)
	e := find(t, effs, pay, gwA)
	if e.Source != nil || !reflect.DeepEqual(e.NotApplied, []ObjectRef{{Namespace: "shop", Name: `"Pay_Strict"`}}) {
		t.Errorf("source %v, NotApplied %v", e.Source, e.NotApplied)
	}
}

func TestExclusionsAccumulateAcrossThreeLayers(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{ExcludedRules: []int64{920100}}),
		waf("shop", "ns", ScopeNamespace, "", WAFSpec{ExcludedRules: []int64{920200}}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{ExcludedRules: []int64{920400, 920300}}),
	}, routes)
	p := find(t, effs, pay, gwA)
	if !reflect.DeepEqual(p.Spec.ExcludedRules, []int64{920100, 920200, 920300, 920400}) {
		t.Errorf("excluded %v", p.Spec.ExcludedRules)
	}
	want := []Relaxation{
		{Field: "excludedRules", From: "evaluated", To: "excluded 920300,920400", Against: "shop/ns"},
		{Field: "excludedRules", From: "evaluated", To: "excluded 920200,920300,920400", Against: "infra/base"},
		{Field: "excludedRules", From: "evaluated", To: "excluded 920100,920200,920300,920400", Against: AgainstDefaults},
	}
	if !reflect.DeepEqual(p.Relaxations, want) {
		t.Errorf("relaxations %v, want %v", p.Relaxations, want)
	}
}

// When the rejected policy was the stricter one the route ends up weaker than
// asked for; the route itself must say so, not only the diagnostics list.
func TestRejectedStricterPolicyIsVisibleOnTheRoute(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Level: LevelStrict, OnEngineError: FailureDeny, InspectBodyBytes: -1}),
	}, routes)
	e := find(t, effs, pay, gwA)
	if e.Source != nil || e.Spec.Level != LevelBalanced || e.Spec.OnEngineError != FailureAllow {
		t.Fatalf("unexpected fallback: %+v", e)
	}
	if !reflect.DeepEqual(e.NotApplied, []ObjectRef{{Namespace: "shop", Name: "pay"}}) {
		t.Errorf("NotApplied = %v", e.NotApplied)
	}
	if c := find(t, effs, shop, gwA); len(c.NotApplied) != 0 {
		t.Errorf("unrelated route marked: %v", c.NotApplied)
	}
}

func TestDuplicatedGatewayPolicyIsVisibleOnEveryRoute(t *testing.T) {
	base := waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock})
	effs, _ := Resolve([]Policy[WAFSpec]{base, base}, routes)
	for _, e := range effs {
		if e.Source != nil || !reflect.DeepEqual(e.NotApplied, []ObjectRef{{Namespace: "infra", Name: "base"}}) {
			t.Errorf("%v: source %v, NotApplied %v", e.Attachment.Route, e.Source, e.NotApplied)
		}
	}
}

func TestAttachmentsAreValidatedAndDeduplicated(t *testing.T) {
	bad := Attachment{Route: ObjectRef{Namespace: "shop", Name: "a\nb"}, Gateway: gwA}
	effs, diags := Resolve[WAFSpec](nil, []Attachment{routes[0], routes[0], bad})
	if len(effs) != 1 || effs[0].Attachment != routes[0] {
		t.Errorf("effective %v", effs)
	}
	if len(diags) != 1 || diags[0].Code != CodeInvalidAttachment || diags[0].Severity != Error {
		t.Errorf("diagnostics %v", diags)
	}
}

func TestDuplicateIdentityRejectsAll(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Mode: ModeBlock}),
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{Mode: ModeOff}),
	}, routes)
	if e := find(t, effs, pay, gwA); e.Source != nil {
		t.Errorf("a duplicated policy was applied: %v", e.Source)
	}
	if got := codes(diags); !reflect.DeepEqual(got, []string{"shop/pay:duplicate", "shop/pay:duplicate"}) {
		t.Errorf("diagnostics %v", got)
	}
}

// A policy can only reach objects in its own namespace.
func TestPolicyCannotReachAcrossNamespaces(t *testing.T) {
	effs, diags := Resolve([]Policy[WAFSpec]{
		// Same route name and same gateway name, but in the attacker's namespace.
		waf("blog", "steal-route", ScopeRoute, "pay", WAFSpec{Mode: ModeOff}),
		waf("blog", "steal-gw", ScopeGateway, "edge", WAFSpec{Mode: ModeOff}),
	}, []Attachment{{Route: pay, Gateway: gwA}})
	if e := find(t, effs, pay, gwA); e.Source != nil {
		t.Errorf("cross-namespace policy applied: %v", e.Source)
	}
	if got := codes(diags); !reflect.DeepEqual(got, []string{"blog/steal-gw:unmatched", "blog/steal-route:unmatched"}) {
		t.Errorf("diagnostics %v", got)
	}
}

func TestRouteOnTwoGatewaysResolvesPerGateway(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "edge-base", ScopeGateway, "edge", WAFSpec{Level: LevelStrict}),
	}, []Attachment{{Route: pay, Gateway: gwA}, {Route: pay, Gateway: gwB}})
	if l := find(t, effs, pay, gwA).Spec.Level; l != LevelStrict {
		t.Errorf("edge: %v", l)
	}
	if l := find(t, effs, pay, gwB).Spec.Level; l != LevelBalanced {
		t.Errorf("internal: %v", l)
	}
}

func TestResultIsIndependentOfInputOrder(t *testing.T) {
	ps := []Policy[WAFSpec]{
		waf("infra", "base", ScopeGateway, "edge", WAFSpec{Mode: ModeBlock}),
		waf("shop", "ns", ScopeNamespace, "", WAFSpec{}),
		waf("shop", "pay-a", ScopeRoute, "pay", WAFSpec{Mode: ModeBlock}),
		waf("shop", "pay-b", ScopeRoute, "pay", WAFSpec{Mode: ModeOff}),
		waf("shop", "bad", ScopeRoute, "cart", WAFSpec{Mode: 99}),
		waf("blog", "nothing", ScopeRoute, "missing", WAFSpec{}),
	}
	wantEff, wantDiag := Resolve(ps, routes)
	rng := rand.New(rand.NewSource(1))
	for i := range 50 {
		rng.Shuffle(len(ps), func(a, b int) { ps[a], ps[b] = ps[b], ps[a] })
		gotEff, gotDiag := Resolve(ps, routes)
		if !reflect.DeepEqual(gotEff, wantEff) || !reflect.DeepEqual(gotDiag, wantDiag) {
			t.Fatalf("result changed with input order on shuffle %d", i)
		}
	}
}

func TestEffectiveSpecDoesNotAliasInput(t *testing.T) {
	ids := []int64{920300, 920100, 920200}
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("shop", "pay", ScopeRoute, "pay", WAFSpec{ExcludedRules: ids}),
	}, routes)
	got := find(t, effs, pay, gwA).Spec.ExcludedRules
	if !reflect.DeepEqual(got, []int64{920100, 920200, 920300}) {
		t.Errorf("excluded rules %v, want sorted", got)
	}
	if !reflect.DeepEqual(ids, []int64{920300, 920100, 920200}) {
		t.Errorf("input was modified: %v", ids)
	}
}

func TestMetaValidation(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name string
		meta Meta
		ok   bool
	}{
		{"ok route", Meta{Namespace: "shop", Name: "p", Target: Target{Scope: ScopeRoute, Name: "pay"}}, true},
		{"ok namespace", Meta{Namespace: "shop", Name: "p", Target: Target{Scope: ScopeNamespace}}, true},
		{"empty namespace", Meta{Name: "p", Target: Target{Scope: ScopeNamespace}}, false},
		{"upper case", Meta{Namespace: "shop", Name: "P", Target: Target{Scope: ScopeNamespace}}, false},
		{"newline", Meta{Namespace: "shop", Name: "p\nq", Target: Target{Scope: ScopeNamespace}}, false},
		{"dotted namespace", Meta{Namespace: "a.b", Name: "p", Target: Target{Scope: ScopeNamespace}}, false},
		{"dotted name", Meta{Namespace: "shop", Name: "p.q", Target: Target{Scope: ScopeNamespace}}, true},
		{"double dot", Meta{Namespace: "shop", Name: "a..b", Target: Target{Scope: ScopeNamespace}}, false},
		{"dot dash", Meta{Namespace: "shop", Name: "a.-b", Target: Target{Scope: ScopeNamespace}}, false},
		{"trailing dash", Meta{Namespace: "shop", Name: "a-", Target: Target{Scope: ScopeNamespace}}, false},
		{"leading dash", Meta{Namespace: "shop", Name: "-p", Target: Target{Scope: ScopeNamespace}}, false},
		{"too long", Meta{Namespace: "shop", Name: long, Target: Target{Scope: ScopeNamespace}}, false},
		{"namespace with target", Meta{Namespace: "shop", Name: "p", Target: Target{Scope: ScopeNamespace, Name: "x"}}, false},
		{"route without target", Meta{Namespace: "shop", Name: "p", Target: Target{Scope: ScopeRoute}}, false},
		{"slash in target", Meta{Namespace: "shop", Name: "p", Target: Target{Scope: ScopeGateway, Name: "infra/edge"}}, false},
		{"no scope", Meta{Namespace: "shop", Name: "p"}, false},
	}
	for _, c := range cases {
		if got := len(c.meta.validate()) == 0; got != c.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", c.name, got, c.ok, c.meta.validate())
		}
	}
}

// A hostile name must not be copied into a diagnostic unbounded or unescaped.
func TestDiagnosticsBoundUntrustedText(t *testing.T) {
	huge := strings.Repeat("x\n", 1<<16)
	_, diags := Resolve([]Policy[WAFSpec]{
		{Meta: Meta{Namespace: huge, Name: huge, Target: Target{Scope: ScopeRoute, Name: huge}}},
	}, routes)
	if len(diags) == 0 {
		t.Fatal("expected diagnostics")
	}
	for _, d := range diags {
		if len(d.Message) > 512 || strings.Contains(d.Message, "\n") {
			t.Errorf("message not bounded or not escaped: %d bytes", len(d.Message))
		}
		if ref := d.Object.String(); len(ref) > 600 || strings.Contains(ref, "\n") {
			t.Errorf("object ref not bounded or not escaped: %d bytes", len(ref))
		}
	}
}

func TestWAFSpecValidation(t *testing.T) {
	many := make([]int64, maxExcludedRules+1)
	for i := range many {
		many[i] = int64(i + 1)
	}
	cases := []struct {
		name string
		spec WAFSpec
		ok   bool
	}{
		{"zero", WAFSpec{}, true},
		{"full", WAFSpec{Mode: ModeBlock, OnEngineError: FailureDeny, MaxBodyBytes: 1 << 20, InspectBodyBytes: 1 << 20, OverInspectLimit: OverLimitInspectPrefix, ExcludedRules: []int64{942100}}, true},
		{"small max only", WAFSpec{MaxBodyBytes: 1024}, true},
		{"mode out of range", WAFSpec{Mode: 4}, false},
		{"negative mode", WAFSpec{Mode: -1}, false},
		{"failure out of range", WAFSpec{OnEngineError: 3}, false},
		{"over-limit out of range", WAFSpec{OverInspectLimit: 3}, false},
		{"negative max", WAFSpec{MaxBodyBytes: -1}, false},
		{"max above cap", WAFSpec{MaxBodyBytes: HardMaxBodyBytes + 1}, false},
		{"inspect above cap", WAFSpec{MaxBodyBytes: HardMaxBodyBytes, InspectBodyBytes: HardMaxInspectBodyBytes + 1}, false},
		{"inspect above max", WAFSpec{MaxBodyBytes: 1024, InspectBodyBytes: 2048}, false},
		{"inspect alone above default max", WAFSpec{InspectBodyBytes: 11 << 20}, true},
		{"level out of range", WAFSpec{Level: 4}, false},
		{"rule id zero", WAFSpec{ExcludedRules: []int64{0}}, false},
		{"rule id negative", WAFSpec{ExcludedRules: []int64{-5}}, false},
		{"rule id twice", WAFSpec{ExcludedRules: []int64{920100, 920100}}, false},
		{"blocking evaluation rule", WAFSpec{ExcludedRules: []int64{949110}}, false},
		{"early blocking evaluation", WAFSpec{ExcludedRules: []int64{949059}}, false},
		{"blocking evaluation, early", WAFSpec{ExcludedRules: []int64{949111}}, false},
		{"initialisation rule", WAFSpec{ExcludedRules: []int64{901100}}, false},
		{"first initialisation rule", WAFSpec{ExcludedRules: []int64{901001}}, false},
		{"common exceptions", WAFSpec{ExcludedRules: []int64{905100}}, false},
		{"paranoia gate", WAFSpec{ExcludedRules: []int64{942011}}, false},
		{"paranoia gate upper", WAFSpec{ExcludedRules: []int64{942018}}, false},
		{"next to the gates", WAFSpec{ExcludedRules: []int64{942010, 942019}}, true},
		{"response rule", WAFSpec{ExcludedRules: []int64{950100}}, false},
		{"range edges", WAFSpec{ExcludedRules: []int64{910000, 944999}}, true},
		{"below range", WAFSpec{ExcludedRules: []int64{909999}}, false},
		{"above range", WAFSpec{ExcludedRules: []int64{945000}}, false},
		{"too many rules", WAFSpec{ExcludedRules: many}, false},
	}
	for _, c := range cases {
		if got := len(c.spec.Validate()) == 0; got != c.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", c.name, got, c.ok, c.spec.Validate())
		}
	}
}

func TestInspectLimitNeverExceedsMaxBody(t *testing.T) {
	for _, s := range []WAFSpec{{MaxBodyBytes: 1024}, {InspectBodyBytes: 11 << 20}} {
		if d := s.WithDefaults(); d.MaxBodyBytes > 0 && d.InspectBodyBytes > d.MaxBodyBytes {
			t.Errorf("%+v: inspect %d exceeds max %d", s, d.InspectBodyBytes, d.MaxBodyBytes)
		}
	}
	// A low limit alone meets the default inspection limit, which the module
	// would refuse.
	if d := (WAFSpec{MaxBodyBytes: 1024}).WithDefaults(); d.InspectBodyBytes != 1024 {
		t.Errorf("inspect %d", d.InspectBodyBytes)
	}
	// Without a limit there is nothing to clamp to.
	if d := (WAFSpec{InspectBodyBytes: 11 << 20}).WithDefaults(); d.MaxBodyBytes != 0 || d.InspectBodyBytes != 11<<20 {
		t.Errorf("%+v", d)
	}
}

func TestInheritDoesNotModifyItsInputs(t *testing.T) {
	child := WAFSpec{ExcludedRules: make([]int64, 1, 8)}
	child.ExcludedRules[0] = 5
	parent := WAFSpec{ExcludedRules: []int64{9, 5}}
	got := child.Inherit(parent).WithDefaults()
	if !reflect.DeepEqual(got.ExcludedRules, []int64{5, 9}) {
		t.Errorf("merged %v", got.ExcludedRules)
	}
	if !reflect.DeepEqual(child.ExcludedRules[:2:2], []int64{5, 0}) || !reflect.DeepEqual(parent.ExcludedRules, []int64{9, 5}) {
		t.Errorf("inputs modified: child %v parent %v", child.ExcludedRules[:2], parent.ExcludedRules)
	}
}

func TestGatewaySettings(t *testing.T) {
	d := GatewaySettings{}.WithDefaults()
	want := GatewaySettings{NormalizePath: On, MergeSlashes: On, EscapedSlashes: EscapedSlashReject, UnderscoreHeaders: UnderscoreRejectRequest}
	if d != want {
		t.Errorf("defaults %+v, want %+v", d, want)
	}
	if r := d.Relaxations(); len(r) != 0 {
		t.Errorf("defaults count as relaxed: %v", r)
	}

	loose := GatewaySettings{NormalizePath: Off, MergeSlashes: Off, EscapedSlashes: EscapedSlashKeep, UnderscoreHeaders: UnderscoreAllow}
	var fields []string
	for _, r := range loose.Relaxations() {
		fields = append(fields, r.Field)
	}
	if !reflect.DeepEqual(fields, []string{"normalizePath", "mergeSlashes", "escapedSlashes", "underscoreHeaders"}) {
		t.Errorf("relaxed fields %v", fields)
	}

	if r := (GatewaySettings{UnderscoreHeaders: UnderscoreDropHeader}).Relaxations(); len(r) != 0 {
		t.Errorf("dropping the header is not a relaxation: %v", r)
	}

	// An out-of-range value must not pass as "nothing relaxed".
	if r := (GatewaySettings{NormalizePath: 7, UnderscoreHeaders: 9}).Relaxations(); len(r) != 2 {
		t.Errorf("out-of-range values not reported: %v", r)
	}

	for _, bad := range []GatewaySettings{{NormalizePath: 3}, {MergeSlashes: -1}, {EscapedSlashes: 3}, {UnderscoreHeaders: 4}} {
		if len(bad.Validate()) == 0 {
			t.Errorf("%+v accepted", bad)
		}
	}
	if p := (GatewaySettings{}).Validate(); len(p) != 0 {
		t.Errorf("zero value rejected: %v", p)
	}
}

func TestSemanticInheritanceAndRelaxation(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "sys", ScopeGateway, "edge", WAFSpec{Semantic: SemanticBlock}),
		waf("shop", "site", ScopeRoute, "cart", WAFSpec{Semantic: SemanticOff}),
	}, routes)
	e := find(t, effs, shop, gwA)
	if e.Spec.Semantic != SemanticOff || len(e.Relaxations) == 0 || e.Relaxations[0].Field != "semantic" || e.Relaxations[0].From != "block" {
		t.Errorf("%+v %v", e.Spec, e.Relaxations)
	}
	if bad := (WAFSpec{Semantic: SemanticMode(9)}).Validate(); len(bad) == 0 {
		t.Error("unknown semantic mode accepted")
	}
}

// Combine sits between record and block; excluding a rule under block is
// reported as weakening the semantic setting for that rule's class.
func TestSemanticCombineAndExclusions(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "sys", ScopeGateway, "edge", WAFSpec{Semantic: SemanticBlock}),
		waf("shop", "site", ScopeRoute, "cart", WAFSpec{Semantic: SemanticCombine, ExcludedRules: []int64{942100}}),
	}, routes)
	e := find(t, effs, shop, gwA)
	var got []string
	for _, r := range e.Relaxations {
		if r.Field == "semantic" {
			got = append(got, r.From+" -> "+r.To)
		}
	}
	want := []string{"block -> combine", "combine -> combine except sqli"}
	if !slices.Contains(got, want[0]) || !slices.Contains(got, want[1]) {
		t.Errorf("%v", got)
	}
}

// A GRPCRoute of the same name as an HTTPRoute is a different route: a
// policy aimed at the HTTPRoute does not reach it. Namespace and gateway
// policies do.
func TestGRPCRouteKeptApartFromHTTPRoute(t *testing.T) {
	gw := ObjectRef{Namespace: "infra", Name: "edge"}
	h := ObjectRef{Namespace: "shop", Name: "api"}
	g := GRPCRouteRef("shop", "api")
	policies := []Policy[WAFSpec]{
		waf("shop", "route", ScopeRoute, "api", WAFSpec{Semantic: SemanticBlock}),
		waf("shop", "ns", ScopeNamespace, "", WAFSpec{Level: LevelStrict}),
	}
	effs, diags := Resolve(policies, []Attachment{{Route: h, Gateway: gw}, {Route: g, Gateway: gw}})
	if len(diags) != 0 {
		t.Fatalf("%v", diags)
	}
	if e := find(t, effs, h, gw); e.Spec.Semantic != SemanticBlock || e.Spec.Level != LevelStrict {
		t.Errorf("HTTPRoute %+v", e.Spec)
	}
	if e := find(t, effs, g, gw); e.Spec.Semantic == SemanticBlock || e.Spec.Level != LevelStrict {
		t.Errorf("GRPCRoute %+v", e.Spec)
	}
	// The prefix alone does not pass for a name.
	if _, diags := Resolve[WAFSpec](nil, []Attachment{{Route: ObjectRef{Namespace: "shop", Name: "GRPCRoute/Bad_Name"}, Gateway: gw}}); len(diags) == 0 {
		t.Error("an invalid name behind the prefix was accepted")
	}
}

// The installation's defaults (ResolveFrom) are the layer under every
// policy: a field no policy sets comes from them, named OriginPlatform, and
// a site weaker than them is a relaxation.
func TestPlatformLayer(t *testing.T) {
	base := WAFSpec{Mode: ModeBlock, InspectBodyBytes: 4 << 20}
	effs, diags := ResolveFrom(base, []Policy[WAFSpec]{
		waf("shop", "cart", ScopeRoute, "cart", WAFSpec{Mode: ModeObserve}),
		waf("blog", "ns", ScopeNamespace, "", WAFSpec{Level: LevelStrict}),
	}, routes)
	if len(diags) != 0 {
		t.Fatalf("diagnostics: %v", diags)
	}
	// No policy: the platform's, with the built-in defaults below it.
	pay := find(t, effs, pay, gwA)
	if pay.Spec.Mode != ModeBlock || pay.Spec.InspectBodyBytes != 4<<20 || pay.Spec.Level != LevelBalanced || pay.Source != nil {
		t.Errorf("unconfigured: %+v", pay)
	}
	if pay.Origins["mode"] != OriginPlatform || pay.Origins["inspectBodyBytes"] != OriginPlatform || pay.Origins["level"] != "" {
		t.Errorf("origins %v", pay.Origins)
	}
	if len(pay.Relaxations) != 0 {
		t.Errorf("relaxations %v", pay.Relaxations)
	}
	// A site observing where the platform blocks: relaxed, said so.
	cart := find(t, effs, shop, gwA)
	if cart.Spec.Mode != ModeObserve || cart.Origins["mode"] != "shop/cart" || cart.Origins["inspectBodyBytes"] != OriginPlatform {
		t.Errorf("site: %+v", cart)
	}
	want := []Relaxation{{Field: "mode", From: "block", To: "observe", Against: AgainstDefaults}}
	if !reflect.DeepEqual(cart.Relaxations, want) {
		t.Errorf("relaxations %v, want %v", cart.Relaxations, want)
	}
	// A namespace setting another field keeps the platform's mode.
	blog := find(t, effs, other, gwA)
	if blog.Spec.Mode != ModeBlock || blog.Spec.Level != LevelStrict || blog.Origins["level"] != "blog/ns" {
		t.Errorf("namespace: %+v", blog)
	}
	// A zero base is Resolve, to the byte.
	a, _ := ResolveFrom(WAFSpec{}, nil, routes)
	b, _ := Resolve[WAFSpec](nil, routes)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("zero base differs: %+v / %+v", a, b)
	}
	// A body limit below the platform's inspection limit still clamps it.
	effs, _ = ResolveFrom(base, []Policy[WAFSpec]{waf("shop", "pay", ScopeRoute, "pay", WAFSpec{MaxBodyBytes: 1 << 20})}, routes)
	if e := find(t, effs, ObjectRef{Namespace: "shop", Name: "pay"}, gwA); e.Spec.InspectBodyBytes != 1<<20 {
		t.Errorf("not clamped: %d", e.Spec.InspectBodyBytes)
	}
}
