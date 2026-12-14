// Package inventory reads the rule inventory the engine's tool writes
// (docs/design/rule-inventory.md): which rules a rule set has and what
// excluding each one does. It is the engine's own account, so the control
// plane judges exclusions by what the module does rather than by guesses
// about rule id ranges.
package inventory

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// ErrInvalid is returned for an inventory that cannot be used.
var ErrInvalid = errors.New("invalid rule inventory")

// MaxSize bounds what is read: the inventory of the Core Rule Set is about
// 150 KB.
const MaxSize = 8 << 20

// Source is one rule file or directory the inventory was made from.
type Source struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Rule is what the inventory says about one rule that runs.
type Rule struct {
	ID       int64    `json:"id"`
	Phase    int      `json:"phase"`
	Tags     []string `json:"tags"`
	Severity *int     `json:"severity"`
	Blocks   bool     `json:"blocks"`
	Control  bool     `json:"control"`
	Steers   bool     `json:"steers"`
	Removed  bool     `json:"removed"`
	Releases []string `json:"releases"`
	Agrees   []string `json:"agrees"`
}

// NotRunning is a rule that was loaded but cannot run.
type NotRunning struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason"`
}

// Inventory is a parsed, checked inventory.
type Inventory struct {
	Version    int          `json:"version"`
	Sources    []Source     `json:"sources"`
	Rules      []Rule       `json:"rules"`
	NotRunning []NotRunning `json:"not_running"`

	byID       map[int64]int
	notRunning map[int64]bool
	// raw is the inventory as read, served unchanged by the management API.
	raw []byte
}

// JSON is the inventory as it was read.
func (inv *Inventory) JSON() []byte { return bytes.Clone(inv.raw) }

// Parse reads an inventory. Anything it does not know is an error: a
// format it misreads could call a rule harmless to exclude.
func Parse(r io.Reader) (*Inventory, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrInvalid, MaxSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var inv Inventory
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: data after the inventory", ErrInvalid)
	}
	if inv.Version != 1 {
		return nil, fmt.Errorf("%w: version %d is not supported", ErrInvalid, inv.Version)
	}
	if len(inv.Sources) == 0 {
		return nil, fmt.Errorf("%w: no sources", ErrInvalid)
	}
	inv.byID = make(map[int64]int, len(inv.Rules))
	inv.notRunning = make(map[int64]bool, len(inv.NotRunning))
	for i, rule := range inv.Rules {
		if rule.ID <= 0 {
			return nil, fmt.Errorf("%w: rule id %d", ErrInvalid, rule.ID)
		}
		if _, dup := inv.byID[rule.ID]; dup {
			return nil, fmt.Errorf("%w: rule %d is listed twice", ErrInvalid, rule.ID)
		}
		inv.byID[rule.ID] = i
	}
	for _, n := range inv.NotRunning {
		if _, dup := inv.byID[n.ID]; dup || inv.notRunning[n.ID] {
			return nil, fmt.Errorf("%w: rule %d is listed twice", ErrInvalid, n.ID)
		}
		inv.notRunning[n.ID] = true
	}
	inv.raw = data
	return &inv, nil
}

// Describes reports whether the inventory was made from exactly these rule
// files: the same paths, order, number and digests. Anything less does not
// describe the gateway: one more file in between can remove rules or change
// the default action while each digest still matches.
func (inv *Inventory) Describes(rules []Source) bool {
	return slices.Equal(inv.Sources, rules)
}

// Excludable says whether a rule may be excluded one by one, and if not,
// why. Only rules that run and do nothing but detect may be: excluding one
// that blocks, keeps the rule set's own state or changes how the request is
// processed would turn more off than that rule, while the policy still
// reads "block".
func (inv *Inventory) Excludable(id int64) (bool, string) {
	i, ok := inv.byID[id]
	switch {
	case !ok && inv.notRunning[id]:
		return false, "the rule is loaded but cannot run, so excluding it changes nothing"
	case !ok:
		return false, "the rule set has no such rule"
	}
	r := inv.Rules[i]
	switch {
	case r.Removed:
		return false, "the rule set itself removes the rule"
	case r.Blocks:
		return false, "the rule can end the request itself"
	case r.Control:
		return false, "the rule keeps the rule set's own state; excluding it changes other rules"
	case r.Steers:
		return false, "the rule changes how the request is processed"
	}
	return true, ""
}

// Releases lists the semantic findings that stop blocking under "block" or
// "combine" once the rule is excluded (see semantic.md section 4).
func (inv *Inventory) Releases(id int64) []string {
	if i, ok := inv.byID[id]; ok {
		return slices.Clone(inv.Rules[i].Releases)
	}
	return nil
}

// Load reads the inventory at path and checks that it describes exactly
// these rule files. An inventory given for other rules is an error, not
// something to fall back from: it would be the operator's mistake, and
// using it would judge exclusions against rules the gateways do not load.
func Load(path string, rules []Source) (*Inventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	inv, err := Parse(f)
	if err != nil {
		return nil, err
	}
	if !inv.Describes(rules) {
		return nil, fmt.Errorf("%w: %s was made from other rule files than the ones loaded (its sources and the rules must match in path, order and digest)", ErrInvalid, path)
	}
	return inv, nil
}

// defaultInventory is the inventory of dataplane.DefaultRules, generated by
// "make inventory" at the repository root and checked by "make test".
//
//go:embed default.json
var defaultInventory []byte

// Default is the inventory built into the control plane, for the gateway
// image's default rule files.
func Default() (*Inventory, error) {
	return Parse(bytes.NewReader(defaultInventory))
}
