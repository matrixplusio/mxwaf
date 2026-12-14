package dataplane

import (
	"github.com/matrixplusio/mxwaf/controlplane/inventory"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// LoadInventory makes the inventory at path the authority on rule
// exclusions for these rule files. An inventory of other rule files is an
// error. With an empty path, the built-in inventory is used when it
// describes the rules, which it does for DefaultRules; otherwise exclusions
// are judged by rule id ranges.
func LoadInventory(path string, rules []RuleFile) error {
	sources := make([]inventory.Source, len(rules))
	for i, r := range rules {
		sources[i] = inventory.Source{Path: r.Path, SHA256: r.SHA256}
	}
	if path == "" {
		inv, err := inventory.Default()
		if err != nil {
			return err
		}
		if !inv.Describes(sources) {
			inv = nil
		}
		policy.UseInventory(inv)
		return nil
	}
	inv, err := inventory.Load(path, sources)
	if err != nil {
		return err
	}
	policy.UseInventory(inv)
	return nil
}
