package kube

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Per-namespace bounds on what makes a build expensive (reviews 1 to 3
// H-1). Past a bound the newest objects (by creation, then name) are left
// out, and the policies relying on them are invalid: their routes close
// (503), never open. A policy left out is not expanded at all, and an
// expansion stops as soon as it passes policy.MaxAccessEntries. Within the
// bounds, MaxGroupEntriesPerNamespace bounds what the expanded lists take;
// AccessCache keeps them from one build to the next, so a build reads what
// has not changed rather than expanding and checking it again.
const (
	MaxGroupsPerNamespace        = 64
	MaxGroupPoliciesPerNamespace = 64
)

// IPGroups is what access policies' group references resolve against.
type IPGroups struct {
	// Served is false when the cluster has no IPGroup resource. Every
	// reference then fails: a policy is never read as if its groups were
	// empty.
	Served bool
	// Global is the control plane's namespace, whose groups any policy may
	// refer to. Empty, there are no global groups.
	Global string
	// Unchecked takes every reference as an empty, sound group: for checks
	// of a policy's own fields, where its references are judged apart.
	Unchecked bool
	groups    map[policy.ObjectRef]*parsedGroup
}

// parsedGroup is a group read once: its entries in canonical form, or why
// it cannot be used.
type parsedGroup struct {
	entries []string
	problem string
	// serial is unique to this reading, never reused (unlike an address).
	serial uint64
}

var groupSerial atomic.Uint64

func (g *parsedGroup) serialOf() uint64 {
	if g == nil {
		return 0
	}
	return g.serial
}

// parseGroup reads a group's entries; past, when not empty, says why it is
// left out of a bound.
func parseGroup(item *v1alpha1.IPGroup, past string) *parsedGroup {
	serial := groupSerial.Add(1)
	if past != "" {
		return &parsedGroup{serial: serial, problem: past}
	}
	pg := &parsedGroup{serial: serial, entries: make([]string, 0, len(item.Spec.Entries))}
	for _, e := range item.Spec.Entries {
		c, err := policy.CanonicalAccessEntry(e)
		if err != nil {
			return &parsedGroup{serial: serial, problem: fmt.Sprintf("entry %s: %v", strconv.Quote(e), err)}
		}
		pg.entries = append(pg.entries, c)
	}
	return pg
}

// NewIPGroups reads the groups the cluster holds, each once, keeping the
// oldest MaxGroupsPerNamespace of each namespace.
func NewIPGroups(global string, items []v1alpha1.IPGroup) IPGroups {
	return (*AccessCache)(nil).Groups(global, items)
}

// groupOrder sorts groups as the bound counts them: by namespace, then
// creation, then name.
func groupOrder(items []v1alpha1.IPGroup) []*v1alpha1.IPGroup {
	order := make([]*v1alpha1.IPGroup, len(items))
	for i := range items {
		order[i] = &items[i]
	}
	slices.SortFunc(order, func(a, b *v1alpha1.IPGroup) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time), cmp.Compare(a.Name, b.Name))
	})
	return order
}

// policyOrder sorts the policies that name groups the same way.
func policyOrder(items []v1alpha1.AccessPolicy) []*v1alpha1.AccessPolicy {
	var named []*v1alpha1.AccessPolicy
	for i := range items {
		if len(items[i].Spec.AllowGroups)+len(items[i].Spec.DenyGroups) > 0 {
			named = append(named, &items[i])
		}
	}
	slices.SortFunc(named, func(a, b *v1alpha1.AccessPolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time), cmp.Compare(a.Name, b.Name))
	})
	return named
}

// GroupsPastBound are the groups left out of their namespace's bound: the
// newest, by creation then name.
func GroupsPastBound(items []v1alpha1.IPGroup) map[policy.ObjectRef]bool {
	out := map[policy.ObjectRef]bool{}
	for ref := range groupsPast(items) {
		out[ref] = true
	}
	return out
}

// groupsPast gives each group left out of its namespace's bound with the
// reason. There is no bound across namespaces: one by creation could be
// filled by a tenant growing older groups, pushing out others' (review 5
// H-2).
func groupsPast(items []v1alpha1.IPGroup) map[policy.ObjectRef]string {
	out := map[policy.ObjectRef]string{}
	count := map[string]int{}
	for _, item := range groupOrder(items) {
		count[item.Namespace]++
		if count[item.Namespace] > MaxGroupsPerNamespace {
			out[policy.ObjectRef{Namespace: item.Namespace, Name: item.Name}] = fmt.Sprintf("is past the %d IP groups a namespace may hold (the newest are left out)", MaxGroupsPerNamespace)
		}
	}
	return out
}

// GroupEnteringOnDelete is the group of a namespace that deleting the one
// named brings within the bound, if any. items are the namespace's groups.
func GroupEnteringOnDelete(items []v1alpha1.IPGroup, name string) (string, bool) {
	order := groupOrder(items)
	if len(order) <= MaxGroupsPerNamespace {
		return "", false
	}
	for _, item := range order[:MaxGroupsPerNamespace] {
		if item.Name == name {
			return order[MaxGroupsPerNamespace].Name, true
		}
	}
	return "", false
}

// GroupPolicyProblems says which access policies are past the namespace's
// bound on policies that name groups: the newest, by creation then name.
func GroupPolicyProblems(items []v1alpha1.AccessPolicy) map[policy.ObjectRef]string {
	out := map[policy.ObjectRef]string{}
	count := map[string]int{}
	for _, p := range policyOrder(items) {
		count[p.Namespace]++
		if count[p.Namespace] > MaxGroupPoliciesPerNamespace {
			out[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}] = fmt.Sprintf("more than %d access policies of this namespace name IP groups; this one, among the newest, is not applied", MaxGroupPoliciesPerNamespace)
		}
	}
	return out
}

// GroupRef is the group a reference made from namespace ns names, and
// whether a policy there may refer to it at all.
func (g IPGroups) GroupRef(ns string, r v1alpha1.IPGroupRef) (policy.ObjectRef, bool) {
	to := r.Namespace
	if to == "" {
		to = ns
	}
	return policy.ObjectRef{Namespace: to, Name: r.Name}, to == ns || g.Global != "" && to == g.Global
}

// GroupRefs are the groups an access policy refers to, reachable or not.
func GroupRefs(p *v1alpha1.AccessPolicy) []policy.ObjectRef {
	var out []policy.ObjectRef
	for _, r := range slices.Concat(p.Spec.AllowGroups, p.Spec.DenyGroups) {
		to := r.Namespace
		if to == "" {
			to = p.Namespace
		}
		if ref := (policy.ObjectRef{Namespace: to, Name: r.Name}); !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out
}

// expand adds to list the entries of the groups refs name, in canonical
// form and each once, and gives one problem for each reference that does not
// resolve to a sound group, or that repeats another (an expensive no-op,
// review H-1). It stops once the list holds more than
// policy.MaxAccessEntries: such a list is refused whatever else it holds.
func (g IPGroups) expand(field, ns string, list []string, refs []v1alpha1.IPGroupRef) (entries, problems []string) {
	if g.Unchecked {
		return list, nil
	}
	have := make(map[string]bool, len(list))
	for _, e := range list {
		if c, err := policy.CanonicalAccessEntry(e); err == nil {
			have[c] = true
		} else {
			have[e] = true
		}
	}
	entries = list
	seen := map[policy.ObjectRef]bool{}
	for _, r := range refs {
		ref, ok := g.GroupRef(ns, r)
		switch {
		case !ok:
			where := "only its own namespace's groups"
			if g.Global != "" {
				where += " and the global ones of namespace " + strconv.Quote(g.Global)
			}
			problems = append(problems, fmt.Sprintf("%s: IP group %s is out of reach: a policy may refer to %s", field, strconv.Quote(ref.String()), where))
			continue
		case seen[ref]:
			problems = append(problems, fmt.Sprintf("%s: IP group %s is named more than once", field, strconv.Quote(ref.String())))
			continue
		case !g.Served:
			problems = append(problems, fmt.Sprintf("%s: IP group %s cannot be read: the IPGroup resource is not installed", field, strconv.Quote(ref.String())))
			continue
		}
		seen[ref] = true
		grp := g.groups[ref]
		switch {
		case grp == nil:
			problems = append(problems, fmt.Sprintf("%s: IP group %s does not exist", field, strconv.Quote(ref.String())))
		case grp.problem != "":
			problems = append(problems, fmt.Sprintf("%s: IP group %s %s", field, strconv.Quote(ref.String()), groupProblemText(grp.problem)))
		default:
			for _, e := range grp.entries {
				if have[e] {
					continue
				}
				if len(have) == policy.MaxAccessEntries {
					return entries, append(problems, fmt.Sprintf("%s: more than %d entries with the groups'", field, policy.MaxAccessEntries))
				}
				have[e] = true
				entries = append(entries, e)
			}
		}
	}
	return entries, problems
}

// groupProblemText reads a group's problem after its name.
func groupProblemText(p string) string {
	if strings.HasPrefix(p, "entry ") {
		return ": " + p
	}
	return p
}

// NearBoundNow says whether a namespace's objects, as listed now, are near
// one of its bounds: at or past its bound on groups or on policies naming
// groups, or with policies whose entries, groups at their full size, could
// take more than half its budget.
func NearBoundNow(groups []v1alpha1.IPGroup, policies []v1alpha1.AccessPolicy) bool {
	if len(groups) >= MaxGroupsPerNamespace || len(policyOrder(policies)) >= MaxGroupPoliciesPerNamespace {
		return true
	}
	size := map[string]int{}
	for i := range groups {
		size[groups[i].Name] = len(groups[i].Spec.Entries)
	}
	total := 0
	for i := range policies {
		p := &policies[i]
		total += len(p.Spec.Allow) + len(p.Spec.Deny)
		for _, r := range slices.Concat(p.Spec.AllowGroups, p.Spec.DenyGroups) {
			if n, ok := size[r.Name]; ok && (r.Namespace == "" || r.Namespace == p.Namespace) {
				total += n
			} else {
				// Another namespace's (global) group: at its largest.
				total += 1024
			}
		}
	}
	return total > MaxGroupEntriesPerNamespace/2
}
