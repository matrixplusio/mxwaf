package kube

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func ipGroup(ns, name string, entries ...string) v1alpha1.IPGroup {
	g := v1alpha1.IPGroup{Spec: v1alpha1.IPGroupSpec{Entries: entries}}
	g.Namespace, g.Name = ns, name
	return g
}

func groupPolicy(ns string, allow, deny []v1alpha1.IPGroupRef) *v1alpha1.AccessPolicy {
	p := &v1alpha1.AccessPolicy{}
	p.Namespace, p.Name = ns, "p"
	p.Spec.TargetRef = v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "cart"}
	p.Spec.AllowGroups, p.Spec.DenyGroups = allow, deny
	return p
}

func TestIPGroupExpansion(t *testing.T) {
	groups := NewIPGroups("mxwaf", []v1alpha1.IPGroup{
		ipGroup("shop", "office", "192.0.2.0/24", "198.51.100.7"),
		ipGroup("shop", "vpn", "198.51.100.7", "2001:db8::/32"),
		ipGroup("shop", "empty"),
		ipGroup("shop", "bad", "192.0.2.1/24"),
		ipGroup("mxwaf", "scanners", "203.0.113.0/24"),
		ipGroup("other", "theirs", "203.0.113.9"),
	})
	ref := func(name string) v1alpha1.IPGroupRef { return v1alpha1.IPGroupRef{Name: name} }

	// Own namespace's groups, merged with the policy's entries, once each.
	p := groupPolicy("shop", []v1alpha1.IPGroupRef{ref("office"), ref("vpn")}, []v1alpha1.IPGroupRef{{Name: "scanners", Namespace: "mxwaf"}})
	p.Spec.Allow = []string{"192.0.2.0/24"}
	got := AccessPolicy(p, groups)
	if len(got.Problems) != 0 {
		t.Fatalf("problems: %v", got.Problems)
	}
	// Group entries in canonical form.
	if want := []string{"192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32"}; !reflect.DeepEqual(got.Spec.Allow, want) {
		t.Errorf("allow %v, want %v", got.Spec.Allow, want)
	}
	if want := []string{"203.0.113.0/24"}; !reflect.DeepEqual(got.Spec.Deny, want) {
		t.Errorf("deny %v, want %v", got.Spec.Deny, want)
	}

	// Groups alone set Allow; empty groups let nobody through.
	got = AccessPolicy(groupPolicy("shop", []v1alpha1.IPGroupRef{ref("empty")}, nil), groups)
	if got.Spec.Allow == nil || len(got.Spec.Allow) != 0 || len(got.Problems) != 0 {
		t.Errorf("empty allow group: %+v", got)
	}
	// An empty deny group refuses no one and is no fault.
	got = AccessPolicy(groupPolicy("shop", nil, []v1alpha1.IPGroupRef{ref("empty")}), groups)
	if got.Spec.Allow != nil || len(got.Spec.Deny) != 0 || len(got.Problems) != 0 {
		t.Errorf("empty deny group: %+v", got)
	}

	// Each fault makes the policy invalid: never read as an empty group.
	for name, c := range map[string]struct {
		p    *v1alpha1.AccessPolicy
		g    IPGroups
		want string
	}{
		"missing":       {groupPolicy("shop", []v1alpha1.IPGroupRef{ref("nope")}, nil), groups, "does not exist"},
		"missing deny":  {groupPolicy("shop", nil, []v1alpha1.IPGroupRef{ref("nope")}), groups, "does not exist"},
		"bad entry":     {groupPolicy("shop", nil, []v1alpha1.IPGroupRef{ref("bad")}), groups, "host bits"},
		"other tenant":  {groupPolicy("shop", nil, []v1alpha1.IPGroupRef{{Name: "theirs", Namespace: "other"}}), groups, "out of reach"},
		"no global":     {groupPolicy("shop", nil, []v1alpha1.IPGroupRef{{Name: "scanners", Namespace: "mxwaf"}}), NewIPGroups("", []v1alpha1.IPGroup{ipGroup("mxwaf", "scanners", "203.0.113.0/24")}), "out of reach"},
		"not installed": {groupPolicy("shop", nil, []v1alpha1.IPGroupRef{ref("office")}), IPGroups{Global: "mxwaf"}, "not installed"},
	} {
		got := AccessPolicy(c.p, c.g)
		if len(got.Problems) == 0 || !strings.Contains(strings.Join(got.Problems, ";"), c.want) {
			t.Errorf("%s: problems %v, want %q", name, got.Problems, c.want)
		}
		if strings.Contains(strings.Join(got.Problems, ";"), "203.0.113.9") {
			t.Errorf("%s: a group out of reach shows its entries: %v", name, got.Problems)
		}
	}

	// The global namespace's own policies refer to its groups as their own.
	got = AccessPolicy(groupPolicy("mxwaf", nil, []v1alpha1.IPGroupRef{ref("scanners")}), groups)
	if len(got.Problems) != 0 || len(got.Spec.Deny) != 1 {
		t.Errorf("global namespace: %+v", got)
	}
}

func TestGroupRefs(t *testing.T) {
	p := groupPolicy("shop", []v1alpha1.IPGroupRef{{Name: "a"}, {Name: "a", Namespace: "shop"}}, []v1alpha1.IPGroupRef{{Name: "b", Namespace: "mxwaf"}, {Name: "c", Namespace: "other"}})
	got := GroupRefs(p)
	var keys []string
	for _, r := range got {
		keys = append(keys, r.String())
	}
	if want := []string{"shop/a", "mxwaf/b", "other/c"}; !reflect.DeepEqual(keys, want) {
		t.Errorf("refs %v, want %v", keys, want)
	}
}

// Review H-1: a reference named twice is refused, not read twice.
func TestIPGroupDuplicateReference(t *testing.T) {
	groups := NewIPGroups("mxwaf", []v1alpha1.IPGroup{ipGroup("shop", "office", "192.0.2.0/24")})
	for _, refs := range [][]v1alpha1.IPGroupRef{
		{{Name: "office"}, {Name: "office"}},
		{{Name: "office"}, {Name: "office", Namespace: "shop"}},
	} {
		got := AccessPolicy(groupPolicy("shop", nil, refs), groups)
		if !strings.Contains(strings.Join(got.Problems, ";"), "more than once") {
			t.Errorf("%v: %v", refs, got.Problems)
		}
	}
}

// The oldest groups and group-naming policies of a namespace count; the
// newest past the bound are left out, and what relies on them is invalid.
func TestIPGroupNamespaceBounds(t *testing.T) {
	var items []v1alpha1.IPGroup
	base := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	for i := range MaxGroupsPerNamespace + 1 {
		g := ipGroup("shop", fmt.Sprintf("g%03d", i), "192.0.2.1")
		g.CreationTimestamp = metav1.NewTime(base.Add(time.Duration(i) * time.Second))
		items = append(items, g)
	}
	items = append(items, ipGroup("bank", "other", "198.51.100.1"))
	groups := NewIPGroups("mxwaf", items)
	last := fmt.Sprintf("g%03d", MaxGroupsPerNamespace)
	if got := AccessPolicy(groupPolicy("shop", nil, []v1alpha1.IPGroupRef{{Name: last}}), groups); !strings.Contains(strings.Join(got.Problems, ";"), "past the 64") {
		t.Errorf("newest group past the bound: %v", got.Problems)
	}
	if got := AccessPolicy(groupPolicy("shop", nil, []v1alpha1.IPGroupRef{{Name: "g000"}}), groups); len(got.Problems) != 0 {
		t.Errorf("oldest group: %v", got.Problems)
	}
	if got := AccessPolicy(groupPolicy("bank", nil, []v1alpha1.IPGroupRef{{Name: "other"}}), groups); len(got.Problems) != 0 {
		t.Errorf("another namespace is not counted with shop: %v", got.Problems)
	}

	var policies []v1alpha1.AccessPolicy
	for i := range MaxGroupPoliciesPerNamespace + 1 {
		p := groupPolicy("shop", nil, []v1alpha1.IPGroupRef{{Name: "g000"}})
		p.Name = fmt.Sprintf("p%03d", i)
		p.CreationTimestamp = metav1.NewTime(base.Add(time.Duration(i) * time.Second))
		policies = append(policies, *p)
	}
	plain := groupPolicy("shop", nil, nil)
	plain.Name, plain.Spec.Deny = "plain", []string{"192.0.2.1"}
	policies = append(policies, *plain)
	over := GroupPolicyProblems(policies)
	if len(over) != 1 || over[policy.ObjectRef{Namespace: "shop", Name: fmt.Sprintf("p%03d", MaxGroupPoliciesPerNamespace)}] == "" {
		t.Errorf("over: %v", over)
	}
}

// Review H-1, the regression gate for expansion: a namespace at its bounds,
// 64 groups of 1024 and 64 policies naming four groups each on both lists,
// expanded as on every build. Before the fix one policy naming one group 64
// times took about 4 ms; the bound here is for all 64 policies.
func TestIPGroupExpansionAtTheBoundsIsFast(t *testing.T) {
	var items []v1alpha1.IPGroup
	for g := range MaxGroupsPerNamespace {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = netip.AddrFrom4([4]byte{10, byte(g), byte(i >> 8), byte(i)}).String()
		}
		items = append(items, ipGroup("shop", fmt.Sprintf("g%02d", g), entries...))
	}
	start := time.Now()
	groups := NewIPGroups("mxwaf", items)
	for p := range MaxGroupPoliciesPerNamespace {
		var allow, deny []v1alpha1.IPGroupRef
		for k := range 4 {
			allow = append(allow, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", (p+k)%MaxGroupsPerNamespace)})
			deny = append(deny, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", (p+k+4)%MaxGroupsPerNamespace)})
		}
		got := AccessPolicy(groupPolicy("shop", allow, deny), groups)
		if len(got.Problems) != 0 || len(got.Spec.Allow) != 4096 || len(got.Spec.Validate()) != 0 {
			t.Fatalf("policy %d: %d entries, %v %v", p, len(got.Spec.Allow), got.Problems, got.Spec.Validate())
		}
	}
	took := time.Since(start)
	t.Logf("64 groups read, 64 policies expanded and checked: %v", took)
	if took > timeScale*2*time.Second {
		t.Errorf("expansion took %v; at most 2 s", took)
	}
}
