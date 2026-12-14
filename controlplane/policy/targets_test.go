package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestExcludedTargetValidation(t *testing.T) {
	for _, target := range []string{
		"ARGS:q", "ARGS_NAMES:user[name]", "REQUEST_COOKIES:__Host-session", "REQUEST_COOKIES_NAMES:a.b",
		"REQUEST_HEADERS:Referer", "ARGS:" + strings.Repeat("a", maxTarget-len("ARGS:")),
	} {
		if bad := (WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 942100, Target: target}}}).Validate(); len(bad) != 0 {
			t.Errorf("%s refused: %v", target, bad)
		}
	}
	for name, target := range map[string]string{
		"no collection":       "q",
		"whole collection":    "ARGS",
		"empty name":          "ARGS:",
		"regular expression":  "ARGS:/^body_/",
		"response variable":   "RESPONSE_HEADERS:x",
		"other collection":    "FILES:upload",
		"lower-case name":     "args:q",
		"blank":               "ARGS:a b",
		"line break":          "ARGS:a\nexclude_rules 1-999999",
		"target list":         "ARGS:a|ARGS:b",
		"too long":            "REQUEST_COOKIES_NAMES:" + strings.Repeat("a", maxTarget-len("REQUEST_COOKIES_NAMES:")+1),
		"non-ASCII":           "ARGS:é",
		"collection negation": "!ARGS:q",
		"whole JSON body":     "ARGS:json",
		"JSON body name":      "ARGS_NAMES:JSON",
	} {
		if bad := (WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 942100, Target: target}}}).Validate(); len(bad) == 0 {
			t.Errorf("%s accepted: %q", name, target)
		}
	}
	// The rule must be one that may be excluded on its own: removing a value
	// from the scoring rule would change what blocks.
	if bad := (WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 949110, Target: "ARGS:q"}}}).Validate(); len(bad) == 0 {
		t.Error("a target of the blocking rule was accepted")
	}
	// Names are one target whatever their case, as the engine matches them.
	for _, pair := range [][2]string{{"REQUEST_HEADERS:Referer", "REQUEST_HEADERS:referer"}, {"ARGS:q", "ARGS:Q"}, {"REQUEST_COOKIES:Sid", "REQUEST_COOKIES:sID"}} {
		dup := WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 942100, Target: pair[0]}, {Rule: 942100, Target: pair[1]}}}
		if bad := dup.Validate(); len(bad) == 0 {
			t.Errorf("%v listed twice was accepted", pair)
		}
	}
	// Each one fits, together they would crowd the route's configuration.
	var long []ExcludedTarget
	for i := range maxTargetBytes/maxTarget + 1 {
		long = append(long, ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%0*d", maxTarget-len("ARGS:"), i)})
	}
	if bad := (WAFSpec{ExcludedTargets: long}).Validate(); len(bad) != 1 || !strings.Contains(bad[0], "bytes together") {
		t.Errorf("%v", bad)
	}
	many := make([]ExcludedTarget, maxExcludedTargets+1)
	for i := range many {
		many[i] = ExcludedTarget{Rule: 942100, Target: "ARGS:a" + strings.Repeat("b", i%200) + string(rune('a'+i/200))}
	}
	if bad := (WAFSpec{ExcludedTargets: many}).Validate(); len(bad) != 1 || !strings.Contains(bad[0], "more than") {
		t.Errorf("%v", bad)
	}
}

func TestExcludedTargetsAccumulateAndNormalise(t *testing.T) {
	parent := WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 942100, Target: "ARGS:q"}}}
	child := WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 941100, Target: "REQUEST_HEADERS:Referer"}, {Rule: 942100, Target: "ARGS:Q"}}}
	parentCopy := slices.Clone(parent.ExcludedTargets)
	got := child.Inherit(parent).WithDefaults().ExcludedTargets
	want := []ExcludedTarget{{Rule: 941100, Target: "REQUEST_HEADERS:referer"}, {Rule: 942100, Target: "ARGS:q"}}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if !slices.Equal(parent.ExcludedTargets, parentCopy) || child.ExcludedTargets[0].Target != "REQUEST_HEADERS:Referer" {
		t.Error("an input was modified")
	}
	if (WAFSpec{ExcludedTargets: []ExcludedTarget{}}).WithDefaults().ExcludedTargets != nil {
		t.Error("an empty list is not folded into nil")
	}
	if !slices.Contains(child.SetFields(), "excludedTargets") {
		t.Error("not reported as set")
	}
}

// A target added below the system setting is reported, as is what it does
// to the semantic setting under combine and block. One already excluded
// further up is not reported again.
func TestExcludedTargetRelaxations(t *testing.T) {
	effs, _ := Resolve([]Policy[WAFSpec]{
		waf("infra", "sys", ScopeGateway, "edge", WAFSpec{Semantic: SemanticBlock, ExcludedTargets: []ExcludedTarget{{Rule: 941100, Target: "ARGS:html"}}}),
		waf("shop", "site", ScopeRoute, "cart", WAFSpec{ExcludedTargets: []ExcludedTarget{{Rule: 942100, Target: "ARGS:q"}, {Rule: 932100, Target: "REQUEST_HEADERS:x-cmd"}}}),
	}, routes)
	e := find(t, effs, shop, gwA)
	var got []string
	for _, r := range e.Relaxations {
		got = append(got, r.Against+" "+r.Field+": "+r.From+" -> "+r.To)
	}
	want := []string{
		// Excluding a target leaves the semantic layer alone: no semantic
		// relaxation, under block either.
		"infra/sys excludedTargets: evaluated -> excluded 932100 REQUEST_HEADERS:x-cmd,942100 ARGS:q",
		// Against the defaults, everything the effective policy excludes.
		"defaults excludedTargets: evaluated -> excluded 932100 REQUEST_HEADERS:x-cmd,941100 ARGS:html,942100 ARGS:q",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLongTargetRelaxationIsShortened(t *testing.T) {
	var targets []ExcludedTarget
	for i := range 25 {
		targets = append(targets, ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:p%02d", i)})
	}
	r := WAFSpec{ExcludedTargets: targets}.WithDefaults().RelaxedFrom(WAFSpec{}.WithDefaults())
	var got string
	for _, x := range r {
		if x.Field == "excludedTargets" {
			got = x.To
		}
	}
	if !strings.HasPrefix(got, "excluded 942100 ARGS:p00,") || !strings.HasSuffix(got, "942100 ARGS:p09 and 15 more") {
		t.Errorf("%q", got)
	}
}

func TestSemanticExclusions(t *testing.T) {
	for _, e := range []SemanticExclusion{{"sqli", "ARGS:q"}, {"xss", "ARGS_NAMES:Comment"}, {"template-injection", "REQUEST_COOKIES:pref"}} {
		if bad := (WAFSpec{ExcludedSemantic: []SemanticExclusion{e}}).Validate(); len(bad) != 0 {
			t.Errorf("%v refused: %v", e, bad)
		}
	}
	for name, e := range map[string]SemanticExclusion{
		"unknown kind":       {"SQLI", "ARGS:q"},
		"empty kind":         {"", "ARGS:q"},
		"header":             {"sqli", "REQUEST_HEADERS:referer"},
		"cookie names":       {"sqli", "REQUEST_COOKIES_NAMES:a"},
		"regular expression": {"sqli", "ARGS:/x/"},
		"whole JSON body":    {"sqli", "ARGS:json"},
		"line break in name": {"sqli", "ARGS:a\nmode off"},
		"whole collection":   {"sqli", "ARGS"},
	} {
		if bad := (WAFSpec{ExcludedSemantic: []SemanticExclusion{e}}).Validate(); len(bad) == 0 {
			t.Errorf("%s accepted: %v", name, e)
		}
	}
	dup := WAFSpec{ExcludedSemantic: []SemanticExclusion{{"sqli", "ARGS:Q"}, {"sqli", "ARGS:q"}}}
	if bad := dup.Validate(); len(bad) == 0 {
		t.Error("the same value listed twice in another case was accepted")
	}
	// Merged across layers, normalised, and reported as a relaxation
	// whatever the semantic setting.
	got := WAFSpec{ExcludedSemantic: []SemanticExclusion{{"xss", "ARGS:B"}}}.Inherit(WAFSpec{ExcludedSemantic: []SemanticExclusion{{"sqli", "ARGS:a"}}}).WithDefaults()
	if fmt.Sprint(got.ExcludedSemantic) != "[{sqli ARGS:a} {xss ARGS:b}]" || !slices.Contains(got.SetFields(), "excludedSemantic") {
		t.Errorf("%v %v", got.ExcludedSemantic, got.SetFields())
	}
	r := got.RelaxedFrom(WAFSpec{ExcludedSemantic: []SemanticExclusion{{"sqli", "ARGS:a"}}}.WithDefaults())
	if len(r) != 1 || r[0].Field != "excludedSemantic" || r[0].To != "not blocking xss ARGS:b" {
		t.Errorf("%+v", r)
	}
}

func TestSemanticExclusionOfTheRawBody(t *testing.T) {
	ok := WAFSpec{ExcludedSemantic: []SemanticExclusion{{Kind: "sqli", Target: "RAW_BODY:all"}}}
	if p := ok.Validate(); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for _, bad := range []string{"RAW_BODY:a", "RAW_BODY:", "RAW_BODY:ALL"} {
		s := WAFSpec{ExcludedSemantic: []SemanticExclusion{{Kind: "sqli", Target: bad}}}
		if len(s.Validate()) == 0 {
			t.Errorf("%s accepted", bad)
		}
	}
	twice := WAFSpec{ExcludedSemantic: []SemanticExclusion{{Kind: "sqli", Target: "RAW_BODY:all"}, {Kind: "sqli", Target: "RAW_BODY:all"}}}
	if len(twice.Validate()) == 0 {
		t.Error("listed twice accepted")
	}
}
