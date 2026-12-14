package dataplane

import (
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/inventory"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// The built-in inventory is that of the default rule files: it is used for
// them and for nothing else.
func TestBuiltInInventory(t *testing.T) {
	t.Cleanup(func() { policy.UseInventory(nil) })
	inv, err := inventory.Default()
	if err != nil {
		t.Fatal(err)
	}
	sources := make([]inventory.Source, len(DefaultRules))
	for i, r := range DefaultRules {
		sources[i] = inventory.Source{Path: r.Path, SHA256: r.SHA256}
	}
	if !inv.Describes(sources) {
		t.Fatalf("the built-in inventory is not that of DefaultRules: %v", inv.Sources)
	}
	if err := LoadInventory("", DefaultRules); err != nil || !policy.UsingInventory() {
		t.Errorf("default rules: %v %v", err, policy.UsingInventory())
	}
	other := []RuleFile{{Path: "/etc/mxwaf/crs/crs-setup.conf", SHA256: DefaultRules[0].SHA256}, {Path: "/etc/mxwaf/crs/rules", SHA256: DefaultRules[1].SHA256}}
	if err := LoadInventory("", other); err != nil || policy.UsingInventory() {
		t.Errorf("other rules: %v %v", err, policy.UsingInventory())
	}
}
