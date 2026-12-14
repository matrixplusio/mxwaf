package policy

import (
	"net/netip"
	"reflect"
	"testing"
)

func access(ns, name string, scope Scope, target string, spec AccessSpec) Policy[AccessSpec] {
	return Policy[AccessSpec]{
		Meta: Meta{Namespace: ns, Name: name, Created: t0, Target: Target{Scope: scope, Name: target}},
		Spec: spec,
	}
}

func TestAccessUnconfiguredRestrictsNothing(t *testing.T) {
	effs, diags := Resolve[AccessSpec](nil, routes)
	if len(diags) != 0 || effs[0].Spec.Restricts() {
		t.Errorf("%+v %v", effs[0].Spec, diags)
	}
}

// Deny lists add up: a route cannot lift what the system refuses. The most
// specific allow list decides alone, so a route can narrow it.
func TestAccessInheritance(t *testing.T) {
	effs, diags := Resolve([]Policy[AccessSpec]{
		access("infra", "base", ScopeGateway, "edge", AccessSpec{Allow: []string{"10.0.0.0/8"}, Deny: []string{"10.66.0.0/16"}}),
		access("shop", "pay", ScopeRoute, "pay", AccessSpec{Allow: []string{"10.1.0.0/16"}, Deny: []string{"10.1.2.3"}}),
	}, routes)
	if len(diags) != 0 {
		t.Fatal(diags)
	}
	pay := find2(t, effs, pay)
	want := AccessSpec{Allow: []string{"10.1.0.0/16"}, Deny: []string{"10.1.2.3/32", "10.66.0.0/16"}}
	if !sameLists(pay.Spec, want) || len(pay.Relaxations) != 0 {
		t.Errorf("pay: %+v relaxations %v", pay.Spec, pay.Relaxations)
	}
	if cart := find2(t, effs, shop); !sameLists(cart.Spec, AccessSpec{Allow: []string{"10.0.0.0/8"}, Deny: []string{"10.66.0.0/16"}}) {
		t.Errorf("cart: %+v", cart.Spec)
	}
}

// A tenant may narrow what the platform allows, never widen it: the merge is
// invalid, which closes the route instead of opening it.
func TestAccessWideningIsRefused(t *testing.T) {
	effs, _ := Resolve([]Policy[AccessSpec]{
		access("infra", "base", ScopeGateway, "edge", AccessSpec{Allow: []string{"10.0.0.0/8"}}),
		access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: []string{"10.1.0.0/16"}}),
		access("shop", "pay", ScopeRoute, "pay", AccessSpec{Allow: []string{"10.1.2.0/24", "0.0.0.0/0"}}),
		access("shop", "cart", ScopeRoute, "cart", AccessSpec{Deny: []string{"10.9.9.9"}}),
	}, routes)
	p := find2(t, effs, pay)
	// It says how many, never which (review M-2).
	if len(p.Invalid) != 1 || p.Invalid[0] != "1 allow entries are outside what a less specific policy allows" {
		t.Errorf("pay: %v", p.Invalid)
	}
	// Narrower than the gateway but wider than the namespace still counts.
	effs, _ = Resolve([]Policy[AccessSpec]{
		access("infra", "base", ScopeGateway, "edge", AccessSpec{Allow: []string{"10.0.0.0/8"}}),
		access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: []string{"10.1.0.0/16"}}),
		access("shop", "pay", ScopeRoute, "pay", AccessSpec{Allow: []string{"10.2.0.0/16"}}),
	}, routes)
	if p := find2(t, effs, pay); len(p.Invalid) != 1 {
		t.Errorf("pay: %v", p.Invalid)
	}
	// A deny-only route policy keeps the system's allow list.
	c := find2(t, effs, shop)
	if !reflect.DeepEqual(c.Spec.Allow, []string{"10.1.0.0/16"}) || len(c.Invalid) != 0 {
		t.Errorf("cart: %+v %v", c.Spec, c.Invalid)
	}
	// Under an empty allow list nothing can be allowed.
	effs, _ = Resolve([]Policy[AccessSpec]{
		access("infra", "base", ScopeGateway, "edge", AccessSpec{Allow: []string{}}),
		access("shop", "pay", ScopeRoute, "pay", AccessSpec{Allow: []string{"10.0.0.1"}}),
	}, routes)
	if p := find2(t, effs, pay); len(p.Invalid) != 1 {
		t.Errorf("pay under empty: %v", p.Invalid)
	}
}

// An empty, explicit allow list lets nobody through; it is not "unset".
func TestAccessEmptyAllowListRefusesEveryone(t *testing.T) {
	effs, _ := Resolve([]Policy[AccessSpec]{
		access("infra", "base", ScopeGateway, "edge", AccessSpec{Allow: []string{"10.0.0.0/8"}}),
		access("shop", "pay", ScopeRoute, "pay", AccessSpec{Allow: []string{}}),
	}, routes)
	p := find2(t, effs, pay)
	if p.Spec.Allow == nil || len(p.Spec.Allow) != 0 || !p.Spec.Restricts() {
		t.Errorf("pay: %+v", p.Spec)
	}
}

func TestAccessValidation(t *testing.T) {
	// Distinct addresses: the limit counts the set, so one written twice
	// counts once (see the case "repeats").
	many := make([]string, MaxAccessEntries+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String()
	}
	repeats := make([]string, MaxAccessEntries+1)
	for i := range repeats {
		repeats[i] = "10.0.0.1"
	}
	cases := map[string]struct {
		spec AccessSpec
		ok   bool
	}{
		"plain":             {AccessSpec{Allow: []string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.7"}}, true},
		"host bits":         {AccessSpec{Allow: []string{"10.0.0.1/8"}}, false},
		"not an address":    {AccessSpec{Deny: []string{"example.com"}}, false},
		"zone":              {AccessSpec{Deny: []string{"fe80::1%eth0"}}, false},
		"mapped v4 prefix":  {AccessSpec{Deny: []string{"::ffff:10.0.0.0/104"}}, false},
		"mapped v4 address": {AccessSpec{Deny: []string{"::ffff:10.0.0.1"}}, false},
		"prefix too long":   {AccessSpec{Deny: []string{"10.0.0.0/33"}}, false},
		"too many":          {AccessSpec{Deny: many}, false},
		"repeats":           {AccessSpec{Deny: repeats}, true},
		"empty allow":       {AccessSpec{Allow: []string{}}, true},
	}
	for name, c := range cases {
		if got := len(c.spec.Validate()) == 0; got != c.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", name, got, c.ok, c.spec.Validate())
		}
	}
}

func find2(t *testing.T, effs []Effective[AccessSpec], route ObjectRef) Effective[AccessSpec] {
	t.Helper()
	for _, e := range effs {
		if e.Attachment.Route == route {
			return e
		}
	}
	t.Fatalf("no effective policy for %v", route)
	return Effective[AccessSpec]{}
}

// sameLists compares what a spec lets through and refuses, not how it was
// merged.
func sameLists(a, b AccessSpec) bool {
	return reflect.DeepEqual(a.Allow, b.Allow) && reflect.DeepEqual(a.DenyList(), b.DenyList())
}
