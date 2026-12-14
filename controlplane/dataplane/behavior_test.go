package dataplane

import (
	"errors"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func behaviorRoute(t *testing.T, b *policy.Behavior, mode policy.Mode) string {
	t.Helper()
	w, err := FromPolicy(policy.WAFSpec{Mode: mode, Behavior: b}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.RouteNamespace, w.RouteName = "shop", "web"
	got, err := RouteText(w)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRouteTextBehavior(t *testing.T) {
	b := &policy.Behavior{
		Mode:        policy.BehaviorOn,
		Score:       &policy.Threshold{Limit: 50, Act: policy.ActBan, BanSeconds: 600},
		Scan:        &policy.Threshold{Limit: 20, Act: policy.ActChallenge},
		Enumeration: &policy.Threshold{Limit: 100, Act: policy.ActRecord},
		Login:       &policy.Login{Threshold: policy.Threshold{Limit: 10, Act: policy.ActBan, BanSeconds: 900}, Method: "POST", Path: "/api/login", Statuses: []int{403, 401}},
		Exempt:      []string{"2001:db8::/32", "198.51.100.0/24"},
	}
	got := behaviorRoute(t, b, policy.ModeBlock)
	want := "behavior on\n" +
		"behavior_score 50 ban 600\n" +
		"behavior_scan 20 challenge\n" +
		"behavior_enumeration 100 record\n" +
		"behavior_login POST /api/login 401,403 10 ban 900\n" +
		"behavior_exempt 198.51.100.0/24\n" +
		"behavior_exempt 2001:db8::/32\n" +
		"inspect_body_bytes "
	if !strings.Contains(got, want) {
		t.Fatalf("got\n%s", got)
	}
	// Off, and on a route that is not inspected, the module is given none of
	// the keys: it refuses them without "behavior on", and a module from
	// before the layer refuses them at all.
	b.Mode = policy.BehaviorOff
	if got := behaviorRoute(t, b, policy.ModeBlock); strings.Contains(got, "behavior") {
		t.Fatalf("off:\n%s", got)
	}
	b.Mode = policy.BehaviorOn
	if got := behaviorRoute(t, b, policy.ModeOff); strings.Contains(got, "behavior") {
		t.Fatalf("mode off:\n%s", got)
	}
}

func TestBehaviorLinesRefuseWhatBreaksTheLine(t *testing.T) {
	for name, b := range map[string]*BehaviorSettings{
		"newline in path": {Login: &BehaviorLogin{Method: "POST", Path: "/a\nmode off", Statuses: []int{401}, BehaviorThreshold: BehaviorThreshold{Limit: 1, Act: "record"}}},
		"space in exempt": {Score: &BehaviorThreshold{Limit: 1, Act: "record"}, Exempt: []string{"10.0.0.0/8 x"}},
		"unknown action":  {Score: &BehaviorThreshold{Limit: 1, Act: "allow"}},
		"long ban":        {Score: &BehaviorThreshold{Limit: 1, Act: "ban", BanSeconds: 86401}},
		"zero":            {Score: &BehaviorThreshold{Limit: 0, Act: "record"}},
	} {
		if _, err := behaviorLines(b); !errors.Is(err, ErrBadValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestGlobalTextChallengeKeyFile(t *testing.T) {
	rules := []RuleFile{{Path: "/etc/mxwaf/crs/rules"}}
	got, err := GlobalTextWith(rules, Events{}, "/etc/mxwaf/challenge/keys")
	if err != nil || got != "version 1\nchallenge_key_file /etc/mxwaf/challenge/keys\nrules /etc/mxwaf/crs/rules\n" {
		t.Fatalf("%q %v", got, err)
	}
	if got, _ := GlobalTextWith(rules, Events{}, ""); strings.Contains(got, "challenge") {
		t.Fatalf("named without a file: %q", got)
	}
	for _, bad := range []string{"keys", "/etc/a b", "/etc/../keys", "/etc/a\nmode off"} {
		if _, err := GlobalTextWith(rules, Events{}, bad); !errors.Is(err, ErrBadValue) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestRouteTextRate(t *testing.T) {
	defer policy.EnableBehaviorRate(false)
	b := &policy.Behavior{Mode: policy.BehaviorOn, Rate: []policy.Rate{
		{Name: "login-slow", Per: policy.PerNetwork, Exact: true, Path: "/login", Methods: []string{"POST"}, Threshold: policy.Threshold{Limit: 30, Act: policy.ActBan, BanSeconds: 600}, Window: 60},
		{Name: "api-burst", Path: "/api/", Threshold: policy.Threshold{Limit: 300, Act: policy.ActLimit}, Window: 10},
	}}
	// Held back by default: rate rules alone leave the layer off for the
	// module, which before them would refuse the whole configuration.
	if got := behaviorRoute(t, b, policy.ModeBlock); strings.Contains(got, "behavior") {
		t.Fatalf("held back:\n%s", got)
	}
	b.Score = &policy.Threshold{Limit: 5, Act: policy.ActRecord}
	if got := behaviorRoute(t, b, policy.ModeBlock); !strings.Contains(got, "behavior_score 5 record\n") || strings.Contains(got, "behavior_rate") {
		t.Fatalf("held back with a threshold:\n%s", got)
	}
	policy.EnableBehaviorRate(true)
	got := behaviorRoute(t, b, policy.ModeBlock)
	want := "behavior_rate api-burst address prefix /api/ * 300 10 limit\n" +
		"behavior_rate login-slow network exact /login POST 30 60 ban 600\n"
	if !strings.Contains(got, want) {
		t.Fatalf("got\n%s", got)
	}
	// Every route given rate rules carries both of its names, which the
	// module needs to keep the counts of two routes apart.
	if !strings.Contains(got, "route_namespace shop\nroute_name web\n") {
		t.Fatalf("names missing:\n%s", got)
	}
	w, err := FromPolicy(policy.WAFSpec{Mode: policy.ModeBlock, Behavior: b}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][2]string{{"", ""}, {"shop", ""}, {"", "web"}, {"Shop", "web"}} {
		w.RouteNamespace, w.RouteName = names[0], names[1]
		if _, err := RouteText(w); !errors.Is(err, ErrBadValue) {
			t.Errorf("%q: %v", names, err)
		}
	}
}

func TestRateTextRefusesWhatBreaksTheLine(t *testing.T) {
	ok := BehaviorRate{Name: "a", Per: "address", Match: "prefix", Path: "/", Methods: "*", Window: 10, BehaviorThreshold: BehaviorThreshold{Limit: 1, Act: "limit"}}
	for name, edit := range map[string]func(*BehaviorRate){
		"newline in path":  func(r *BehaviorRate) { r.Path = "/a\nbehavior off" },
		"space in path":    func(r *BehaviorRate) { r.Path = "/a b" },
		"query in path":    func(r *BehaviorRate) { r.Path = "/a?b" },
		"encoded path":     func(r *BehaviorRate) { r.Path = "/%61" },
		"dot segment":      func(r *BehaviorRate) { r.Path = "/a/./b" },
		"space in name":    func(r *BehaviorRate) { r.Name = "a b" },
		"unknown per":      func(r *BehaviorRate) { r.Per = "route" },
		"space in methods": func(r *BehaviorRate) { r.Methods = "GET POST" },
		"empty method":     func(r *BehaviorRate) { r.Methods = "GET," },
		"window too long":  func(r *BehaviorRate) { r.Window = 3601 },
		"limit with ban":   func(r *BehaviorRate) { r.BanSeconds = 60 },
		"unknown action":   func(r *BehaviorRate) { r.Act = "allow" },
	} {
		r := ok
		edit(&r)
		if _, err := rateText(r); !errors.Is(err, ErrBadValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := rateText(ok); err != nil {
		t.Fatal(err)
	}
	dup := ok
	dup.Methods = "GET,GET"
	if _, err := rateText(dup); !errors.Is(err, ErrBadValue) {
		t.Errorf("a method twice: %v", err)
	}
	limit := BehaviorThreshold{Limit: 1, Act: "record"}
	if _, err := behaviorLines(&BehaviorSettings{Score: &limit, Rate: []BehaviorRate{ok, ok}}); !errors.Is(err, ErrBadValue) {
		t.Errorf("a name twice: %v", err)
	}
	many := &BehaviorSettings{Score: &limit}
	for i := range 17 {
		r := ok
		r.Name = strings.Repeat("a", i+1)
		many.Rate = append(many.Rate, r)
	}
	if _, err := behaviorLines(many); !errors.Is(err, ErrBadValue) {
		t.Errorf("17 rules: %v", err)
	}
}
