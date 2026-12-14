package policy

import (
	"strings"
	"testing"
)

func scoring(limit int64, act BehaviorAct, ban int64) *Threshold {
	return &Threshold{Limit: limit, Act: act, BanSeconds: ban}
}

func validBehavior() *Behavior {
	return &Behavior{
		Mode:   BehaviorOn,
		Score:  scoring(50, ActBan, 600),
		Scan:   scoring(20, ActChallenge, 0),
		Login:  &Login{Threshold: Threshold{Limit: 10, Act: ActBan, BanSeconds: 600}, Method: "POST", Path: "/login", Statuses: []int{403, 401}},
		Exempt: []string{"198.51.100.0/24", "2001:db8::/32"},
	}
}

func TestBehaviorValid(t *testing.T) {
	if p := (WAFSpec{Behavior: validBehavior()}).Validate(); len(p) > 0 {
		t.Fatal(p)
	}
	// Off keeps its thresholds without asking for one.
	if p := (WAFSpec{Behavior: &Behavior{Mode: BehaviorOff}}).Validate(); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestBehaviorRefusesWhatTheModuleRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Behavior){
		"no mode":             func(b *Behavior) { b.Mode = BehaviorModeUnset },
		"on without any":      func(b *Behavior) { b.Score, b.Scan, b.Login = nil, nil, nil },
		"zero":                func(b *Behavior) { b.Score.Limit = 0 },
		"above u32":           func(b *Behavior) { b.Score.Limit = MaxBehaviorLimit + 1 },
		"scan above 32":       func(b *Behavior) { b.Scan.Limit = 33 },
		"ban without seconds": func(b *Behavior) { b.Score.BanSeconds = 0 },
		"ban over a day":      func(b *Behavior) { b.Score.BanSeconds = MaxBanSeconds + 1 },
		"seconds with record": func(b *Behavior) { b.Scan = scoring(5, ActRecord, 60) },
		"unknown action":      func(b *Behavior) { b.Scan.Act = -1 },
		"lower-case method":   func(b *Behavior) { b.Login.Method = "post" },
		"path with query":     func(b *Behavior) { b.Login.Path = "/login?x=1" },
		"path with space":     func(b *Behavior) { b.Login.Path = "/log in" },
		"relative path":       func(b *Behavior) { b.Login.Path = "login" },
		"2xx failure":         func(b *Behavior) { b.Login.Statuses = []int{200} },
		"no statuses":         func(b *Behavior) { b.Login.Statuses = nil },
		"bits below length":   func(b *Behavior) { b.Exempt = []string{"198.51.100.1/24"} },
		"mapped IPv4":         func(b *Behavior) { b.Exempt = []string{"::ffff:198.51.100.0/120"} },
		"NAT64":               func(b *Behavior) { b.Exempt = []string{"64:ff9b::c633:6400/120"} },
		"no length":           func(b *Behavior) { b.Exempt = []string{"198.51.100.0"} },
		"twice":               func(b *Behavior) { b.Exempt = []string{"198.51.100.0/24", "198.51.100.0/24"} },
		"all of IPv4":         func(b *Behavior) { b.Exempt = []string{"0.0.0.0/0"} },
		"wider than /8":       func(b *Behavior) { b.Exempt = []string{"10.0.0.0/7"} },
		"wider than /32":      func(b *Behavior) { b.Exempt = []string{"2000::/3"} },
	} {
		b := validBehavior()
		edit(b)
		if p := (WAFSpec{Behavior: b}).Validate(); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBehaviorTakenWhole(t *testing.T) {
	parent := WAFSpec{Behavior: validBehavior()}
	child := WAFSpec{Behavior: &Behavior{Mode: BehaviorOn, Enumeration: scoring(100, ActRecord, 0)}}
	got := child.Inherit(parent).WithDefaults().Behavior
	if got.Score != nil || got.Login != nil || got.Enumeration == nil {
		t.Fatalf("mixed layers: %+v", got)
	}
	if got := (WAFSpec{}).Inherit(parent).WithDefaults().Behavior; got.Score == nil || got.Score.Limit != 50 {
		t.Fatalf("not inherited: %+v", got)
	}
	// Sorted, so that equal settings compare equal, and not aliased.
	if got := parent.WithDefaults().Behavior; got.Login.Statuses[0] != 401 || got == parent.Behavior || got.Score == parent.Behavior.Score {
		t.Fatalf("not normalised: %+v", got)
	}
}

func TestBehaviorRelaxations(t *testing.T) {
	base := WAFSpec{Behavior: validBehavior()}.WithDefaults()
	for name, c := range map[string]struct {
		edit  func(*Behavior)
		field string
	}{
		"off":            {func(b *Behavior) { b.Mode = BehaviorOff }, "behavior"},
		"raised":         {func(b *Behavior) { b.Score.Limit = 51 }, "behavior.score"},
		"weaker action":  {func(b *Behavior) { b.Score = scoring(50, ActChallenge, 0) }, "behavior.score"},
		"shorter ban":    {func(b *Behavior) { b.Score.BanSeconds = 60 }, "behavior.score"},
		"dropped":        {func(b *Behavior) { b.Scan = nil }, "behavior.scan"},
		"other path":     {func(b *Behavior) { b.Login.Path = "/signin" }, "behavior.login"},
		"fewer statuses": {func(b *Behavior) { b.Login.Statuses = []int{401} }, "behavior.login"},
		"login dropped":  {func(b *Behavior) { b.Login = nil }, "behavior.login"},
		"exempt added":   {func(b *Behavior) { b.Exempt = append(b.Exempt, "203.0.113.0/24") }, "behavior.exempt"},
	} {
		s := WAFSpec{Behavior: validBehavior()}
		c.edit(s.Behavior)
		found := false
		for _, r := range s.WithDefaults().RelaxedFrom(base) {
			found = found || r.Field == c.field
		}
		if !found {
			t.Errorf("%s: no %s relaxation", name, c.field)
		}
	}
	for name, edit := range map[string]func(*Behavior){
		"lowered":         func(b *Behavior) { b.Score.Limit = 10 },
		"stronger action": func(b *Behavior) { b.Scan = scoring(20, ActBan, 60) },
		"longer ban":      func(b *Behavior) { b.Score.BanSeconds = 3600 },
		"more statuses":   func(b *Behavior) { b.Login.Statuses = append(b.Login.Statuses, 429) },
		"exempt removed":  func(b *Behavior) { b.Exempt = nil },
		"added threshold": func(b *Behavior) { b.Enumeration = scoring(100, ActRecord, 0) },
	} {
		s := WAFSpec{Behavior: validBehavior()}
		edit(s.Behavior)
		for _, r := range s.WithDefaults().RelaxedFrom(base) {
			if strings.HasPrefix(r.Field, "behavior") {
				t.Errorf("%s: reported as relaxing: %+v", name, r)
			}
		}
	}
	// Switched on where it was off asks for more.
	if r := base.RelaxedFrom(WAFSpec{}.WithDefaults()); len(r) > 0 {
		t.Errorf("on from off: %+v", r)
	}
}

func TestAsksForChallenge(t *testing.T) {
	b := validBehavior()
	if !b.AsksForChallenge() {
		t.Fatal("scan challenges")
	}
	b.Mode = BehaviorOff
	if b.AsksForChallenge() {
		t.Fatal("off asks for nothing")
	}
}

func TestBehaviorScope(t *testing.T) {
	banning := WAFSpec{Behavior: validBehavior()}
	recording := WAFSpec{Behavior: &Behavior{Mode: BehaviorOn, Score: scoring(50, ActRecord, 0)}}
	off := WAFSpec{Behavior: &Behavior{Mode: BehaviorOff, Score: scoring(50, ActBan, 60)}}
	defer AllowRouteBehaviorActions(false)
	for _, allow := range []bool{false, true} {
		AllowRouteBehaviorActions(allow)
		for _, scope := range []Scope{ScopeGateway, ScopeNamespace, ScopeRoute} {
			refused := len(BehaviorScopeProblems(scope, banning)) > 0
			if want := scope != ScopeGateway && !allow; refused != want {
				t.Errorf("allow=%v scope=%v: refused=%v", allow, scope, refused)
			}
			if len(BehaviorScopeProblems(scope, recording)) > 0 || len(BehaviorScopeProblems(scope, off)) > 0 {
				t.Errorf("allow=%v scope=%v: recording or off refused", allow, scope)
			}
		}
	}
}
