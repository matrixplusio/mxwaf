package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `{"version":1,
"sources":[{"path":"/r/setup.conf","sha256":"aa"},{"path":"/r/rules","sha256":"bb"}],
"rules":[
{"id":901001,"phase":1,"tags":[],"severity":null,"blocks":true,"control":true,"steers":false,"removed":false,"releases":[],"agrees":[]},
{"id":920539,"phase":2,"tags":[],"severity":null,"blocks":false,"control":false,"steers":true,"removed":false,"releases":[],"agrees":[]},
{"id":921180,"phase":2,"tags":[],"severity":2,"blocks":false,"control":true,"steers":false,"removed":false,"releases":[],"agrees":[]},
{"id":942100,"phase":2,"tags":["attack-sqli"],"severity":2,"blocks":false,"control":false,"steers":false,"removed":false,"releases":["sqli"],"agrees":["sqli"]},
{"id":942101,"phase":2,"tags":[],"severity":2,"blocks":false,"control":false,"steers":false,"removed":true,"releases":[],"agrees":[]},
{"id":951100,"phase":4,"tags":[],"severity":2,"blocks":false,"control":false,"steers":false,"removed":false,"releases":[],"agrees":[]}],
"not_running":[{"id":901320,"reason":"sha1 is not implemented"}]}`

func parse(t *testing.T, s string) *Inventory {
	t.Helper()
	inv, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func TestExcludable(t *testing.T) {
	inv := parse(t, sample)
	for id, want := range map[int64]bool{
		942100: true, 951100: true,
		901001: false, 920539: false, 921180: false, 942101: false, 901320: false, 999999: false,
	} {
		ok, why := inv.Excludable(id)
		if ok != want || ok == (why != "") {
			t.Errorf("%d: %v %q", id, ok, why)
		}
	}
	if got := inv.Releases(942100); len(got) != 1 || got[0] != "sqli" {
		t.Errorf("releases %v", got)
	}
}

// A format it does not know is refused, not read leniently.
func TestParseRefuses(t *testing.T) {
	cases := map[string]string{
		"unknown field":   strings.Replace(sample, `"removed":false`, `"removed":false,"new":1`, 1),
		"version 2":       strings.Replace(sample, `"version":1`, `"version":2`, 1),
		"no sources":      strings.Replace(sample, `[{"path":"/r/setup.conf","sha256":"aa"},{"path":"/r/rules","sha256":"bb"}]`, `[]`, 1),
		"twice":           strings.Replace(sample, `{"id":942101`, `{"id":942100`, 1),
		"running and not": strings.Replace(sample, `"id":901320`, `"id":942100`, 1),
		"trailing":        sample + `{}`,
		"not json":        `{`,
	}
	for name, s := range cases {
		if _, err := Parse(strings.NewReader(s)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An inventory describes only exactly the rule files it was made from.
func TestDescribes(t *testing.T) {
	inv := parse(t, sample)
	exact := []Source{{"/r/setup.conf", "aa"}, {"/r/rules", "bb"}}
	if !inv.Describes(exact) {
		t.Error("exact")
	}
	for name, rules := range map[string][]Source{
		"one more":  append(append([]Source{}, exact...), Source{"/r/extra.conf", "cc"}),
		"order":     {exact[1], exact[0]},
		"digest":    {{"/r/setup.conf", "aa"}, {"/r/rules", "bc"}},
		"no digest": {{"/r/setup.conf", ""}, {"/r/rules", ""}},
	} {
		if inv.Describes(rules) {
			t.Errorf("%s accepted", name)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, exact); err != nil {
		t.Error(err)
	}
	if _, err := Load(path, exact[:1]); !errors.Is(err, ErrInvalid) {
		t.Errorf("other rules: %v", err)
	}
}

// The built-in inventory is a real one: a stale or hand-edited file that
// still has the right header is caught by "make test" at the root, and by
// the facts pinned here.
func TestDefault(t *testing.T) {
	inv, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Rules) < 600 || len(inv.Sources) != 4 {
		t.Fatalf("%d rules, %d sources", len(inv.Rules), len(inv.Sources))
	}
	for id, want := range map[int64]bool{
		942100:  true,  // libinjection SQL injection
		951100:  true,  // a response detection rule
		949110:  false, // turns the score into a block
		901001:  false, // checks that the set-up file was loaded
		920539:  false, // steers processing
		921180:  false, // keeps the rule set's state
		901350:  false, // reads unparsed bodies as forms
		4200000: false, // mxwaf-setup.conf: the methods 911100 accepts
	} {
		if ok, why := inv.Excludable(id); ok != want {
			t.Errorf("%d: %v %s", id, ok, why)
		}
	}
	if r := inv.Releases(942100); len(r) != 1 || r[0] != "sqli" {
		t.Errorf("942100 releases %v", r)
	}
}
