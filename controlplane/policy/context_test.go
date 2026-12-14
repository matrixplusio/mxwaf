package policy

import (
	"testing"
)

// The definition comes whole from one layer, with its base; the modes
// inherit field by field.
func TestContextInheritance(t *testing.T) {
	sys := WAFSpec{Context: ContextBlock, Definition: &Definition{Ref: "apis/shop.json", Base: "/api"}, UnknownParameters: UnknownBlock}
	site := WAFSpec{Context: ContextRecord}
	got := site.Inherit(sys).WithDefaults()
	if got.Context != ContextRecord || got.Definition == nil || *got.Definition != (Definition{Ref: "apis/shop.json", Base: "/api"}) || got.UnknownParameters != UnknownBlock {
		t.Errorf("%+v", got)
	}
	own := WAFSpec{Definition: &Definition{Ref: "apis/other.json"}}
	if got := own.Inherit(sys).WithDefaults(); got.Definition.Base != "" {
		t.Errorf("the base came from another layer's definition: %+v", got.Definition)
	}
	if d := (WAFSpec{}).WithDefaults(); d.Context != ContextOff || d.UnknownParameters != UnknownRecord || d.Definition != nil {
		t.Errorf("defaults %+v", d)
	}
}

func TestContextRelaxations(t *testing.T) {
	base := WAFSpec{Context: ContextBlock, Definition: &Definition{Ref: "apis/shop.json"}, UnknownParameters: UnknownBlock}.WithDefaults()
	for name, c := range map[string]struct {
		spec  WAFSpec
		field string
	}{
		"mode lowered":     {WAFSpec{Context: ContextRecord, Definition: base.Definition, UnknownParameters: UnknownBlock}, "context"},
		"unknown lowered":  {WAFSpec{Context: ContextBlock, Definition: base.Definition, UnknownParameters: UnknownAllow}, "unknownParameters"},
		"other definition": {WAFSpec{Context: ContextBlock, Definition: &Definition{Ref: "apis/lax.json"}, UnknownParameters: UnknownBlock}, "definition"},
	} {
		var fields []string
		for _, r := range c.spec.WithDefaults().RelaxedFrom(base) {
			fields = append(fields, r.Field)
		}
		if len(fields) != 1 || fields[0] != c.field {
			t.Errorf("%s: %v", name, fields)
		}
	}
	if r := base.RelaxedFrom(base); len(r) != 0 {
		t.Errorf("the same setting relaxed: %v", r)
	}
}

func TestContextValidation(t *testing.T) {
	for name, d := range map[string]*Definition{
		"empty ref":      {Ref: ""},
		"space in ref":   {Ref: "a b"},
		"newline in ref": {Ref: "a\nmode off"},
		"relative base":  {Ref: "a", Base: "api"},
		"base ends in /": {Ref: "a", Base: "/api/"},
		"space in base":  {Ref: "a", Base: "/a b"},
	} {
		if len((WAFSpec{Definition: d}).Validate()) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	if p := (WAFSpec{Context: ContextBlock, Definition: &Definition{Ref: "apis/shop.json", Base: "/api"}}).Validate(); len(p) != 0 {
		t.Errorf("a good definition refused: %v", p)
	}
}
