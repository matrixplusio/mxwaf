package eventkind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurity(t *testing.T) {
	report := []string{"980170"}
	for name, tc := range map[string]struct {
		f    Fields
		want bool
	}{
		"clean":             {Fields{Type: "decision", Outcome: "allowed"}, false},
		"only the report":   {Fields{Type: "decision", Outcome: "allowed", Signals: report}, false},
		"read by a guess":   {Fields{Type: "decision", Outcome: "allowed", Signals: []string{"body-read-as-json", "980170"}}, true},
		"blocked":           {Fields{Type: "decision", Outcome: "blocked"}, true},
		"flagged":           {Fields{Type: "decision", Outcome: "flagged", Signals: report}, true},
		"recorded":          {Fields{Type: "decision", Outcome: "allowed", Signals: []string{"980170", "920350"}}, true},
		"unjudged":          {Fields{Type: "decision", Outcome: "allowed", Signals: []string{"body-truncated"}}, true},
		"not a report":      {Fields{Type: "decision", Outcome: "allowed", Signals: []string{"9801"}}, true},
		"signals cut":       {Fields{Type: "decision", Outcome: "allowed", LeftOut: 1}, true},
		"event cut":         {Fields{Type: "decision", Outcome: "allowed", Shorter: true}, true},
		"configured":        {Fields{Type: "uninspected", Reason: "response-body-off"}, false},
		"could not judge":   {Fields{Type: "uninspected", Reason: "engine-error"}, true},
		"new reason":        {Fields{Type: "uninspected", Reason: "new"}, true},
		"no reason":         {Fields{Type: "uninspected"}, true},
		"configured, stops": {Fields{Type: "uninspected", Reason: "route-off", Status: true}, true},
		"tunnel opened":     {Fields{Type: "uninspected", Reason: "tunnel"}, true},
		"unknown type":      {Fields{Type: "new"}, true},
		"no type":           {Fields{}, true},
		"unknown result":    {Fields{Type: "decision", Outcome: "new"}, true},
	} {
		if got := tc.f.Security(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A renamed reason would quietly start filling the store.
func TestOrdinaryReasonsAreTheModules(t *testing.T) {
	files, err := filepath.Glob("../../crates/envoy-module/src/*.rs")
	if err != nil || len(files) == 0 {
		t.Fatalf("%v", err)
	}
	engine, err := filepath.Glob("../../crates/engine/src/*.rs")
	if err != nil || len(engine) == 0 {
		t.Fatalf("%v", err)
	}
	files = append(files, engine...)
	var source strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(b)
	}
	for reason := range OrdinaryReasons {
		if !strings.Contains(source.String(), `"`+reason+`"`) {
			t.Errorf("%s is no longer in the module", reason)
		}
	}
}
