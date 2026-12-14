package policy

import (
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/inventory"
)

func useInventory(t *testing.T, s string) {
	t.Helper()
	inv, err := inventory.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	UseInventory(inv)
	t.Cleanup(func() { UseInventory(nil) })
}

const testInventory = `{"version":1,"sources":[{"path":"/r","sha256":"aa"}],"rules":[
{"id":920539,"phase":2,"tags":[],"severity":null,"blocks":false,"control":false,"steers":true,"removed":false,"releases":[],"agrees":[]},
{"id":934100,"phase":2,"tags":["attack-rce"],"severity":2,"blocks":false,"control":false,"steers":false,"removed":false,"releases":["command-injection"],"agrees":[]},
{"id":951100,"phase":4,"tags":[],"severity":2,"blocks":false,"control":false,"steers":false,"removed":false,"releases":[],"agrees":[]}],
"not_running":[]}`

// With an inventory, exclusions are judged by it: rules the id ranges let
// through can be refused, and rules they refuse can be allowed.
func TestExclusionsByInventory(t *testing.T) {
	spec := func(ids ...int64) WAFSpec { return WAFSpec{ExcludedRules: ids}.WithDefaults() }
	if p := spec(920539).Validate(); len(p) != 0 {
		t.Fatalf("by ranges: %v", p)
	}
	useInventory(t, testInventory)
	if p := spec(920539).Validate(); len(p) != 1 || !strings.Contains(p[0], "changes how the request is processed") {
		t.Errorf("steering rule: %v", p)
	}
	if p := spec(951100).Validate(); len(p) != 0 {
		t.Errorf("response rule: %v", p)
	}
	if p := spec(942100).Validate(); len(p) != 1 || !strings.Contains(p[0], "no such rule") {
		t.Errorf("unknown rule: %v", p)
	}
}

// What excluding a rule releases in the semantic layer comes from the
// inventory, which knows the attack-rce rules of the 934 range.
func TestReleasesByInventory(t *testing.T) {
	useInventory(t, testInventory)
	base := WAFSpec{Semantic: SemanticBlock}.WithDefaults()
	s := WAFSpec{Semantic: SemanticBlock, ExcludedRules: []int64{934100}}.WithDefaults()
	found := false
	for _, r := range s.RelaxedFrom(base) {
		if r.Field == "semantic" && strings.Contains(r.To, "command-injection") {
			found = true
		}
	}
	if !found {
		t.Errorf("%v", s.RelaxedFrom(base))
	}
}
