package kube

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// MaxGroupEntriesPerNamespace bounds the entries a namespace's access
// policies take once their IP groups are expanded, all of them added up
// (review 3 M-1). The expanded lists are kept from one build to the next:
// this bounds them, as the bounds on groups bound the groups themselves. Past it the newest policies (by
// creation, then name) are not applied, and their routes answer 503.
const MaxGroupEntriesPerNamespace = 65536

// AccessCache keeps parsed IP groups and expanded, checked access policies
// from one build to the next (reviews 2 H-1, 3 H-1 and M-1): every build
// reads every policy, and expanding and checking a policy that names 64
// groups of 1024 entries is the expensive part of reading it. A group is
// kept by UID and generation; a policy by UID and generation, with the
// groups it named as they were. A nil cache keeps nothing. Safe for
// concurrent use.
type AccessCache struct {
	mu       sync.Mutex
	groups   map[types.UID]cachedGroup
	policies map[types.UID]cachedPolicy
	// excluded are the policies the last build left out, past their
	// namespace's bound or budget: those whose standing others' creation
	// or deletion may change.
	excluded map[types.UID]bool
	// global is the global namespace the last build was given.
	global string
	// near are the namespaces a build saw near one of their bounds, and
	// when: their objects' standing may move with any change, and stays
	// marked a while, so that neither the next build's view nor another
	// build's in between hides a move (review 4 L-2).
	near map[string]time.Time
}

// nearFor is how long a namespace stays marked near its bounds.
const nearFor = 10 * time.Minute

// NearBound says whether a namespace was seen near one of its bounds
// lately: past or at its bound on groups or policies, with a policy left
// out, or using more than half its budget of entries.
func (c *AccessCache) NearBound(ns string, now time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.near[ns]
	return ok && now.Sub(t) < nearFor
}

func (c *AccessCache) markNear(ns string, now time.Time) {
	if c.near == nil {
		c.near = map[string]time.Time{}
	}
	c.near[ns] = now
	for k, t := range c.near {
		if now.Sub(t) >= nearFor {
			delete(c.near, k)
		}
	}
}

// GroupsChangingStanding are the groups listed whose standing against
// their namespace's bound is not the one the last build saw: brought in or
// pushed out by other groups' creation or deletion, however many at once
// (reviews 2 L-1, 3 L-2). A group the last build did not see is not among
// them: its own event covers it.
func (c *AccessCache) GroupsChangingStanding(items []v1alpha1.IPGroup) []policy.ObjectRef {
	if c == nil {
		return nil
	}
	past := groupsPast(items)
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []policy.ObjectRef
	for i := range items {
		ref := policy.ObjectRef{Namespace: items[i].Namespace, Name: items[i].Name}
		if e, ok := c.groups[items[i].UID]; ok && (e.past != "") != (past[ref] != "") {
			out = append(out, ref)
		}
	}
	return out
}

// PoliciesChangingStanding are the policies listed whose standing against
// their namespace's bound may not be the one the last build saw: left out
// then and not past the bound on policies now (they may come in, if within
// the budget), or applied then and past it now.
func (c *AccessCache) PoliciesChangingStanding(items []v1alpha1.AccessPolicy) []*v1alpha1.AccessPolicy {
	if c == nil {
		return nil
	}
	over := GroupPolicyProblems(items)
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*v1alpha1.AccessPolicy
	for i := range items {
		p := &items[i]
		if len(p.Spec.AllowGroups)+len(p.Spec.DenyGroups) == 0 {
			continue
		}
		_, past := over[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]
		if was := c.excluded[p.UID]; was && !past || !was && past {
			out = append(out, p)
		}
	}
	return out
}

type cachedGroup struct {
	generation int64
	past       string
	parsed     *parsedGroup
}

type cachedPolicy struct {
	generation int64
	// with names the parsed groups it was expanded from, by their serial:
	// one changed, or past its bound, is a new one.
	with string
	// entries is what the expanded lists take (policy.AccessSpec.Entries).
	entries int
	// stripped: past the namespace's budget, the lists were dropped and
	// only the count kept.
	stripped bool
	// ready: checked and in canonical form (policy.PrepareAccess), which
	// is done only to what is within the budget.
	ready bool
	out   policy.Policy[policy.AccessSpec]
}

// Holds says whether the group was parsed at its generation, within its
// bound, by the last build: its entries are not needed again.
func (c *AccessCache) Holds(g *v1alpha1.IPGroup) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.groups[g.UID]
	return ok && e.generation == g.Generation && e.past == ""
}

// Groups reads the groups as NewIPGroups does, parsing only those not seen
// at their generation before. Groups no longer listed are forgotten.
func (c *AccessCache) Groups(global string, items []v1alpha1.IPGroup) IPGroups {
	g := IPGroups{Served: true, Global: global, groups: make(map[policy.ObjectRef]*parsedGroup, len(items))}
	past := groupsPast(items)
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.groups == nil {
			c.groups = map[types.UID]cachedGroup{}
		}
		c.global = global
	}
	listed := make(map[types.UID]bool, len(items))
	for i := range items {
		item := &items[i]
		ref := policy.ObjectRef{Namespace: item.Namespace, Name: item.Name}
		if c == nil || item.UID == "" {
			g.groups[ref] = parseGroup(item, past[ref])
			continue
		}
		listed[item.UID] = true
		if past[ref] != "" {
			c.markNear(item.Namespace, time.Now())
		}
		// Generation, not resourceVersion: a group has no status, and only
		// its spec changes it; labels and annotations do not (review 3 L-5).
		e, ok := c.groups[item.UID]
		if !ok || e.generation != item.Generation || e.past != past[ref] {
			e = cachedGroup{generation: item.Generation, past: past[ref], parsed: parseGroup(item, past[ref])}
			c.groups[item.UID] = e
		}
		g.groups[ref] = e.parsed
	}
	if c != nil {
		for uid := range c.groups {
			if !listed[uid] {
				delete(c.groups, uid)
			}
		}
	}
	return g
}

// Policies converts every access policy, its groups expanded from groups
// and its lists checked once (policy.PrepareAccess). One past its
// namespace's bound on policies that name groups is not expanded; one past
// its namespace's budget of expanded entries is expanded to be counted, but
// its lists are not kept. Both are refused for that alone. Policies no
// longer listed are forgotten.
func (c *AccessCache) Policies(items []v1alpha1.AccessPolicy, groups IPGroups) []policy.Policy[policy.AccessSpec] {
	over := GroupPolicyProblems(items)
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.policies == nil {
			c.policies = map[types.UID]cachedPolicy{}
		}
	}
	byRef := make(map[policy.ObjectRef]policy.Policy[policy.AccessSpec], len(items))
	listed := make(map[types.UID]bool, len(items))
	excluded := map[types.UID]bool{}
	used := map[string]int{}
	// The policies naming groups, oldest first, so that the budget is
	// spent as the bound on policies is: the newest are left out.
	for _, item := range policyOrder(items) {
		ref := policy.ObjectRef{Namespace: item.Namespace, Name: item.Name}
		if msg, ok := over[ref]; ok {
			excluded[item.UID] = true
			byRef[ref] = prepared(AccessPolicy(item, IPGroups{Unchecked: true}), msg)
			continue
		}
		e := c.expand(item, groups, listed)
		used[item.Namespace] += e.entries
		if used[item.Namespace] > MaxGroupEntriesPerNamespace {
			excluded[item.UID] = true
			e = c.strip(item, e)
			byRef[ref] = prepared(e.out, budgetProblem)
			continue
		}
		if e.stripped {
			// Back within the budget: expanded again.
			if c != nil {
				delete(c.policies, item.UID)
			}
			e = c.expand(item, groups, listed)
		}
		if !e.ready {
			e.out, e.ready = prepared(e.out, ""), true
			if c != nil && item.UID != "" {
				c.policies[item.UID] = e
			}
		}
		byRef[ref] = e.out
	}
	out := make([]policy.Policy[policy.AccessSpec], 0, len(items))
	for i := range items {
		item := &items[i]
		ref := policy.ObjectRef{Namespace: item.Namespace, Name: item.Name}
		if p, ok := byRef[ref]; ok {
			out = append(out, p)
			continue
		}
		// Without groups: read every build, as before; checked once here
		// rather than on each of the build's resolves.
		out = append(out, prepared(AccessPolicy(item, groups), ""))
	}
	if c != nil {
		for uid := range c.policies {
			if !listed[uid] {
				delete(c.policies, uid)
			}
		}
		c.excluded = excluded
		now := time.Now()
		counted := map[string]int{}
		for _, item := range policyOrder(items) {
			counted[item.Namespace]++
			if counted[item.Namespace] >= MaxGroupPoliciesPerNamespace || excluded[item.UID] {
				c.markNear(item.Namespace, now)
			}
		}
		for ns, n := range used {
			if n > MaxGroupEntriesPerNamespace/2 {
				c.markNear(ns, now)
			}
		}
	}
	return out
}

// budgetProblem is what a policy past its namespace's budget is told.
var budgetProblem = fmt.Sprintf("the access policies of this namespace take more than %d entries with their IP groups expanded; this one, among the newest, is not applied", MaxGroupEntriesPerNamespace)

// GroupPolicyRefused says whether a policy naming groups, of those given,
// is refused as they would be built with groups: past the budget, over
// 4096 entries with its groups, or any other problem. A write that shrinks
// a group or a policy may bring it in, closed (503) till then (reviews 4
// L-4, 5 L-3).
func GroupPolicyRefused(items []v1alpha1.AccessPolicy, groups IPGroups) bool {
	built := (*AccessCache)(nil).Policies(items, groups)
	for i, p := range built {
		if len(items[i].Spec.AllowGroups)+len(items[i].Spec.DenyGroups) > 0 && (len(p.Problems) > 0 || len(p.Spec.Validate()) > 0) {
			return true
		}
	}
	return false
}

// prepared checks a converted policy's lists once, adding a problem.
func prepared(p policy.Policy[policy.AccessSpec], problem string) policy.Policy[policy.AccessSpec] {
	p.Spec = policy.PrepareAccess(p.Spec)
	if problem != "" {
		p.Problems = append(append([]string(nil), p.Problems...), problem)
	}
	return p
}

// expand gives a policy naming groups, from the cache while its generation
// and the groups it names are those it was expanded from. Its count is of
// the lists as expanded: the groups' entries each once, its own as
// written, which a repeat can only make larger (refusing sooner, never
// later).
func (c *AccessCache) expand(item *v1alpha1.AccessPolicy, groups IPGroups, listed map[types.UID]bool) cachedPolicy {
	if c == nil || item.UID == "" {
		p := AccessPolicy(item, groups)
		return cachedPolicy{entries: len(p.Spec.Allow) + len(p.Spec.Deny), out: p}
	}
	listed[item.UID] = true
	with := groups.signature(item)
	e, ok := c.policies[item.UID]
	if !ok || e.generation != item.Generation || e.with != with {
		p := AccessPolicy(item, groups)
		e = cachedPolicy{generation: item.Generation, with: with, entries: len(p.Spec.Allow) + len(p.Spec.Deny), out: p}
		c.policies[item.UID] = e
	}
	return e
}

// strip drops a policy's lists, keeping its count: it is past the budget,
// and its lists would only take memory.
func (c *AccessCache) strip(item *v1alpha1.AccessPolicy, e cachedPolicy) cachedPolicy {
	if e.stripped {
		return e
	}
	e.stripped, e.ready = true, false
	e.out.Spec = policy.AccessSpec{}
	if c != nil && item.UID != "" {
		c.policies[item.UID] = e
	}
	return e
}

// signature names what a policy's references resolve to now.
func (g IPGroups) signature(p *v1alpha1.AccessPolicy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%t|%s|", g.Served, g.Global)
	for _, r := range p.Spec.AllowGroups {
		ref, _ := g.GroupRef(p.Namespace, r)
		fmt.Fprintf(&b, "a%s=%d;", ref, g.groups[ref].serialOf())
	}
	for _, r := range p.Spec.DenyGroups {
		ref, _ := g.GroupRef(p.Namespace, r)
		fmt.Fprintf(&b, "d%s=%d;", ref, g.groups[ref].serialOf())
	}
	return b.String()
}
