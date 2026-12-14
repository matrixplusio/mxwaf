package snapshot

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func TestChallengeWithoutKeysIsNoted(t *testing.T) {
	challenging := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 30, Act: policy.ActChallenge},
	}})
	snap, err := Build(input(challenging))
	if err != nil {
		t.Fatal(err)
	}
	if web := snap.Routes["web"]; web.State != Applied || len(web.Notes) != 1 || !strings.Contains(web.Notes[0], "only records") {
		t.Fatalf("without keys: %+v", web.Notes)
	}
	in := input(challenging)
	in.ChallengeKeyFile = "/etc/mxwaf/challenge/keys"
	snap, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if web := snap.Routes["web"]; len(web.Notes) != 0 {
		t.Fatalf("with keys: %+v", web.Notes)
	}
	// Recording only asks for nothing.
	recording := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 30, Act: policy.ActRecord},
	}})
	if snap, err = Build(input(recording)); err != nil || len(snap.Routes["web"].Notes) != 0 {
		t.Fatalf("recording: %v %+v", err, snap.Routes["web"].Notes)
	}
}

func TestRateRulesHeldBackAreNoted(t *testing.T) {
	defer policy.EnableBehaviorRate(false)
	limiting := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Rate: []policy.Rate{{Name: "api", Path: "/", Threshold: policy.Threshold{Limit: 100, Act: policy.ActLimit}, Window: 10}},
	}})
	snap, err := Build(input(limiting))
	if err != nil {
		t.Fatal(err)
	}
	// Held back, rate rules alone leave the route without the layer, and
	// the route says so rather than only that the rules wait.
	if web := snap.Routes["web"]; web.State != Applied || len(web.Notes) != 1 || !strings.Contains(web.Notes[0], "not in effect") {
		t.Fatalf("held back: %s %+v", web.State, web.Notes)
	}
	mixed := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 30, Act: policy.ActRecord},
		Rate: []policy.Rate{{Name: "api", Path: "/", Threshold: policy.Threshold{Limit: 100, Act: policy.ActLimit}, Window: 10}},
	}})
	if snap, err = Build(input(mixed)); err != nil || len(snap.Routes["web"].Notes) != 1 || !strings.Contains(snap.Routes["web"].Notes[0], "rate rules are not applied") {
		t.Fatalf("mixed: %v %+v", err, snap.Routes["web"].Notes)
	}
	policy.EnableBehaviorRate(true)
	if snap, err = Build(input(limiting)); err != nil || len(snap.Routes["web"].Notes) != 0 {
		t.Fatalf("sent: %v %+v", err, snap.Routes["web"].Notes)
	}
}

// Gateway rate rules must not take the challenge routes with them: those routes
// have no route identity, and are never limited or challenged themselves.
func TestGatewayRateRulesKeepTheChallengeRoutes(t *testing.T) {
	defer policy.EnableBehaviorRate(false)
	policy.EnableBehaviorRate(true)
	limiting := pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Rate: []policy.Rate{{Name: "api", Path: "/", Threshold: policy.Threshold{Limit: 100, Act: policy.ActLimit}, Window: 10}},
	}})
	// With keys: the rate rules turn the behaviour layer on, and where it is
	// on a route can demand a pass.
	in := challengeKeys(input(limiting))
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ChallengeProblem != "" {
		t.Fatalf("challenge routes dropped: %q", snap.ChallengeProblem)
	}
	out, err := protojson.Marshal(snap.Resources.Routes[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"pathSeparatedPrefix":"/.mxwaf/challenge"`) {
		t.Fatal("no challenge route")
	}
	if web := snap.Routes["web"]; web.State != Applied {
		t.Fatalf("web: %s %v", web.State, web.Reasons)
	}
}
