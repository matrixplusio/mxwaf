package dataplane

import (
	"errors"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

type fakeDefs map[string]ResolvedDefinition

func (f fakeDefs) Resolve(ref string) (ResolvedDefinition, error) {
	d, ok := f[ref]
	if !ok {
		return ResolvedDefinition{}, errors.New("not available")
	}
	return d, nil
}

var sum = strings.Repeat("ab", 32)

func contextSpec(mode policy.ContextMode, def *policy.Definition, unknown policy.UnknownParameters) policy.WAFSpec {
	return policy.WAFSpec{Mode: policy.ModeBlock, Context: mode, Definition: def, UnknownParameters: unknown}.WithDefaults()
}

func TestContextText(t *testing.T) {
	defs := fakeDefs{"apis/shop.json": {Path: "/etc/mxwaf/openapi/apis/shop.json", SHA256: sum}}
	w, err := FromPolicy(contextSpec(policy.ContextBlock, &policy.Definition{Ref: "apis/shop.json", Base: "/api"}, policy.UnknownBlock), defs)
	if err != nil {
		t.Fatal(err)
	}
	text, err := RouteText(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"context block\n", "openapi /etc/mxwaf/openapi/apis/shop.json\n", "openapi_sha256 " + sum + "\n", "openapi_base /api\n", "openapi_unknown_parameters block\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	// The module's defaults are not written: a module from before the
	// layer must still load a configuration that does not use it.
	w, _ = FromPolicy(contextSpec(policy.ContextRecord, &policy.Definition{Ref: "apis/shop.json"}, policy.UnknownUnset), defs)
	text, _ = RouteText(w)
	if strings.Contains(text, "openapi_unknown_parameters") || strings.Contains(text, "openapi_base") {
		t.Errorf("defaults written:\n%s", text)
	}
	w, _ = FromPolicy(contextSpec(policy.ContextOff, &policy.Definition{Ref: "apis/shop.json"}, policy.UnknownBlock), defs)
	if text, _ = RouteText(w); strings.Contains(text, "context") || strings.Contains(text, "openapi") {
		t.Errorf("off, yet written:\n%s", text)
	}
}

func TestContextRefusals(t *testing.T) {
	defs := fakeDefs{"apis/shop.json": {Path: "/etc/mxwaf/openapi/apis/shop.json"}}
	for name, c := range map[string]struct {
		spec policy.WAFSpec
		defs Definitions
	}{
		"no definition": {contextSpec(policy.ContextRecord, nil, policy.UnknownUnset), defs},
		"no resolver":   {contextSpec(policy.ContextRecord, &policy.Definition{Ref: "apis/shop.json"}, policy.UnknownUnset), nil},
		"not available": {contextSpec(policy.ContextRecord, &policy.Definition{Ref: "apis/none.json"}, policy.UnknownUnset), defs},
	} {
		if _, err := FromPolicy(c.spec, c.defs); !errors.Is(err, ErrNotResolved) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]ContextCheck{
		"relative path": {Path: "etc/x.json", Unknown: "record"},
		"dot segment":   {Path: "/etc/../x.json", Unknown: "record"},
		"newline":       {Path: "/etc/x.json\nmode off", Unknown: "record"},
		"bad digest":    {Path: "/etc/x.json", SHA256: "ABC", Unknown: "record"},
	} {
		w := &RouteWAF{MaxBodyBytes: 1, InspectBodyBytes: 1, Engine: &EnginePolicy{Mode: EngineBlock, TruncatedBody: TruncatedBlock, Semantic: SemanticRecord, Context: &c}}
		if _, err := RouteText(w); !errors.Is(err, ErrBadValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
