package policy

import (
	"slices"
	"strings"
	"testing"
)

func rateRule(name string) Rate {
	return Rate{Name: name, Path: "/api/", Threshold: Threshold{Limit: 300, Act: ActLimit}, Window: 10}
}

func TestRateValid(t *testing.T) {
	b := &Behavior{Mode: BehaviorOn, Rate: []Rate{rateRule("api-burst"), {Name: "login", Per: PerNetwork, Exact: true, Path: "/login", Methods: []string{"POST"}, Threshold: Threshold{Limit: 30, Act: ActBan, BanSeconds: 600}, Window: 60}}}
	// Rate rules alone switch the layer on.
	if p := (WAFSpec{Behavior: b}).Validate(); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestRateRefusesWhatTheModuleRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Rate){
		"empty name":          func(r *Rate) { r.Name = "" },
		"upper-case name":     func(r *Rate) { r.Name = "Api" },
		"long name":           func(r *Rate) { r.Name = strings.Repeat("a", 64) },
		"space in name":       func(r *Rate) { r.Name = "a b" },
		"relative path":       func(r *Rate) { r.Path = "api" },
		"path with query":     func(r *Rate) { r.Path = "/api?x" },
		"path with newline":   func(r *Rate) { r.Path = "/a\nbehavior off" },
		"encoded path":        func(r *Rate) { r.Path = "/%61pi/" },
		"path parameter":      func(r *Rate) { r.Path = "/login;x" },
		"backslash":           func(r *Rate) { r.Path = "/a\\b" },
		"dot segment":         func(r *Rate) { r.Path = "/a/../b" },
		"repeated slash":      func(r *Rate) { r.Path = "/a//b" },
		"non-ASCII path":      func(r *Rate) { r.Path = "/商品/" },
		"lower-case method":   func(r *Rate) { r.Methods = []string{"get"} },
		"method with comma":   func(r *Rate) { r.Methods = []string{"GET,POST"} },
		"zero threshold":      func(r *Rate) { r.Limit = 0 },
		"over a million":      func(r *Rate) { r.Limit = MaxRateLimit + 1 },
		"zero window":         func(r *Rate) { r.Window = 0 },
		"window over an hour": func(r *Rate) { r.Window = MaxRateWindow + 1 },
		"ban without seconds": func(r *Rate) { r.Act = ActBan },
		"seconds with limit":  func(r *Rate) { r.BanSeconds = 60 },
		"unknown action":      func(r *Rate) { r.Act = -1 },
		"unknown per":         func(r *Rate) { r.Per = -1 },
	} {
		r := rateRule("a")
		edit(&r)
		if p := (WAFSpec{Behavior: &Behavior{Mode: BehaviorOn, Rate: []Rate{r}}}).Validate(); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	twice := &Behavior{Mode: BehaviorOn, Rate: []Rate{rateRule("a"), rateRule("a")}}
	if p := (WAFSpec{Behavior: twice}).Validate(); len(p) == 0 {
		t.Error("a name twice: accepted")
	}
	many := &Behavior{Mode: BehaviorOn}
	for i := range MaxRateRules + 1 {
		many.Rate = append(many.Rate, rateRule(strings.Repeat("a", i+1)))
	}
	if p := (WAFSpec{Behavior: many}).Validate(); len(p) == 0 {
		t.Error("17 rules: accepted")
	}
	// Limit is not a threshold's action.
	if p := (WAFSpec{Behavior: &Behavior{Mode: BehaviorOn, Score: scoring(5, ActLimit, 0)}}).Validate(); len(p) == 0 {
		t.Error("score with Limit: accepted")
	}
}

func TestRateScope(t *testing.T) {
	defer AllowRouteBehaviorActions(false)
	AllowRouteBehaviorActions(false)
	for act, wantRefused := range map[BehaviorAct]bool{ActRecord: false, ActLimit: false, ActChallenge: true, ActBan: true} {
		r := rateRule("a")
		r.Act = act
		if act == ActBan {
			r.BanSeconds = 60
		}
		s := WAFSpec{Behavior: &Behavior{Mode: BehaviorOn, Rate: []Rate{r}}}
		if got := len(BehaviorScopeProblems(ScopeRoute, s)) > 0; got != wantRefused {
			t.Errorf("%s on a route: refused %v", act, got)
		}
		if p := BehaviorScopeProblems(ScopeGateway, s); len(p) > 0 {
			t.Errorf("%s on a Gateway: %v", act, p)
		}
	}
}

func TestRateRelaxed(t *testing.T) {
	base := &Behavior{Mode: BehaviorOn, Rate: []Rate{{Name: "a", Per: PerNetwork, Path: "/api/", Methods: []string{"GET", "POST"}, Threshold: Threshold{Limit: 100, Act: ActBan, BanSeconds: 600}, Window: 60}}}
	same := func() *Behavior { return base.clone() }
	for name, c := range map[string]struct {
		edit    func(*Rate)
		relaxed bool
	}{
		"unchanged":          {func(*Rate) {}, false},
		"lower threshold":    {func(r *Rate) { r.Limit = 50 }, false},
		"longer window":      {func(r *Rate) { r.Window = 120 }, false},
		"wider path":         {func(r *Rate) { r.Path = "/" }, false},
		"all methods":        {func(r *Rate) { r.Methods = nil }, false},
		"higher threshold":   {func(r *Rate) { r.Limit = 101 }, true},
		"shorter window":     {func(r *Rate) { r.Window = 59 }, true},
		"narrower path":      {func(r *Rate) { r.Path = "/api/v1/" }, true},
		"exact path":         {func(r *Rate) { r.Exact = true }, true},
		"fewer methods":      {func(r *Rate) { r.Methods = []string{"GET"} }, true},
		"other method":       {func(r *Rate) { r.Methods = []string{"GET", "PUT"} }, true},
		"weaker action":      {func(r *Rate) { r.Act, r.BanSeconds = ActLimit, 0 }, true},
		"shorter ban":        {func(r *Rate) { r.BanSeconds = 60 }, true},
		"network to address": {func(r *Rate) { r.Per = PerAddress }, true},
	} {
		s := same()
		c.edit(&s.Rate[0])
		got := behaviorRelaxed(s.clone(), base.clone())
		relaxed := slices.ContainsFunc(got, func(r Relaxation) bool { return r.Field == "behavior.rate.a" })
		if relaxed != c.relaxed {
			t.Errorf("%s: relaxed %v (%v)", name, relaxed, got)
		}
	}
	s := same()
	s.Rate = nil
	s.Score = scoring(1, ActBan, 60)
	if got := behaviorRelaxed(s.clone(), base.clone()); !slices.ContainsFunc(got, func(r Relaxation) bool { return r.Field == "behavior.rate.a" && r.To == "none" }) {
		t.Errorf("removed: %v", got)
	}
}

func TestRateOnlyInEffect(t *testing.T) {
	defer EnableBehaviorRate(false)
	only := &Behavior{Mode: BehaviorOn, Rate: []Rate{rateRule("a")}}
	mixed := &Behavior{Mode: BehaviorOn, Score: scoring(5, ActRecord, 0), Rate: []Rate{rateRule("a")}}
	if !only.RateOnly() || only.InEffect() || mixed.RateOnly() || !mixed.InEffect() {
		t.Fatal("held back")
	}
	EnableBehaviorRate(true)
	if !only.InEffect() {
		t.Fatal("sent")
	}
}
