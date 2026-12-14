package mgmtapi

import (
	"net/http"
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// The audit record marks writes that may weaken protection. Two marks,
// because a policy's effect depends on the layers above it, which the
// write alone does not show:
//
//   - relaxes: this policy now asks for less than it did. A field that
//     was set and is now left out counts: the value inherited instead may
//     be weaker.
//   - mayRelaxInherited: this policy sets a value that is not the
//     strictest, or adds an exclusion; set on top of a stricter layer, it
//     weakens what that layer asked for.
//
// Both err on the side of marking.

func wafRelaxes(before, after policy.WAFSpec) bool {
	// RelaxedFrom compares sets of rules by binary search: sort both.
	b, a := sortedLists(before), sortedLists(after)
	if len(a.RelaxedFrom(b)) > 0 {
		return true
	}
	return before.MaxBodyBytes != 0 && after.MaxBodyBytes == 0 ||
		before.InspectBodyBytes != 0 && after.InspectBodyBytes == 0 ||
		before.OverInspectLimit != policy.OverLimitUnset && after.OverInspectLimit == policy.OverLimitUnset ||
		before.OnEngineError != policy.FailureUnset && after.OnEngineError == policy.FailureUnset ||
		before.UnparsedBody != policy.UnparsedUnset && after.UnparsedBody == policy.UnparsedUnset ||
		before.MalformedBody != policy.ReadFailureUnset && after.MalformedBody == policy.ReadFailureUnset ||
		before.AmbiguousContentType != policy.ReadFailureUnset && after.AmbiguousContentType == policy.ReadFailureUnset ||
		before.TooManyArguments != policy.ReadFailureUnset && after.TooManyArguments == policy.ReadFailureUnset ||
		before.EncodedBody != policy.ReadFailureUnset && after.EncodedBody == policy.ReadFailureUnset ||
		before.RawScan != policy.RawScanUnset && after.RawScan == policy.RawScanUnset ||
		before.ContextOnFailure != policy.ContextFailureUnset && after.ContextOnFailure == policy.ContextFailureUnset ||
		before.Behavior != nil && after.Behavior == nil
}

func sortedLists(s policy.WAFSpec) policy.WAFSpec {
	d := s.WithDefaults()
	s.ExcludedRules, s.ExcludedTargets, s.ExcludedSemantic, s.Behavior = d.ExcludedRules, d.ExcludedTargets, d.ExcludedSemantic, d.Behavior
	return s
}

func wafMayRelaxInherited(s policy.WAFSpec) bool {
	return s.Mode != policy.ModeUnset && s.Mode != policy.ModeBlock ||
		s.Level != policy.LevelUnset && s.Level != policy.LevelStrict ||
		s.OnEngineError == policy.FailureAllow ||
		s.Semantic != policy.SemanticUnset && s.Semantic != policy.SemanticBlock ||
		s.OverInspectLimit == policy.OverLimitInspectPrefix ||
		s.UnparsedBody == policy.UnparsedRecord ||
		s.MalformedBody == policy.ReadFailureScan || s.AmbiguousContentType == policy.ReadFailureScan ||
		s.TooManyArguments == policy.ReadFailureScan || s.EncodedBody == policy.ReadFailureScan ||
		s.RawScan == policy.RawScanOff || s.ContextOnFailure == policy.ContextFailureSkip ||
		s.Context != policy.ContextUnset && s.Context != policy.ContextBlock ||
		s.UnknownParameters != policy.UnknownUnset && s.UnknownParameters != policy.UnknownBlock ||
		s.Definition != nil ||
		s.MaxBodyBytes != 0 || s.InspectBodyBytes != 0 ||
		len(s.ExcludedRules) > 0 || len(s.ExcludedTargets) > 0 || len(s.ExcludedSemantic) > 0 ||
		behaviorMayRelaxInherited(s.Behavior)
}

// behaviorMayRelaxInherited: any behaviour setting replaces the one above
// whole, rate rules included, and the rate rules above cannot be known to
// be kept by any set below: so any behaviour setting may ask less than what
// it replaces.
func behaviorMayRelaxInherited(b *policy.Behavior) bool { return b != nil }

// accessRelaxes: an allow list widened or dropped, or any deny entry
// removed. Across layers deny lists only add up; between two versions of
// one policy, dropping one lets those addresses in.
func accessRelaxes(before, after policy.AccessSpec) bool {
	if len(after.RelaxedFrom(before)) > 0 {
		return true
	}
	for _, d := range before.Deny {
		if !slices.Contains(after.Deny, d) {
			return true
		}
	}
	return false
}

// groupsRelax: an allow group added to a list that was already set lets
// its addresses in, and a deny group removed does too. What the groups hold
// is not looked at: the references alone are compared, erring on the side
// of marking. (An allow list set by groups alone is compared by
// accessRelaxes, as an empty list.)
func groupsRelax(before, after v1alpha1.AccessPolicySpec) bool {
	// A policy that stops naming groups leaves room within its
	// namespace's bound for one past it, closed (503) till now, which then
	// opens (review L-1).
	if len(before.AllowGroups)+len(before.DenyGroups) > 0 && len(after.AllowGroups)+len(after.DenyGroups) == 0 {
		return true
	}
	// A reference named twice makes the policy invalid (503); written once,
	// the routes open (review 3 L-1).
	if repeats(before.AllowGroups) && !repeats(after.AllowGroups) || repeats(before.DenyGroups) && !repeats(after.DenyGroups) {
		return true
	}
	allowWasSet := before.Allow != nil || len(before.AllowGroups) > 0
	for _, g := range after.AllowGroups {
		if allowWasSet && !slices.Contains(before.AllowGroups, g) {
			return true
		}
	}
	for _, g := range before.DenyGroups {
		if !slices.Contains(after.DenyGroups, g) {
			return true
		}
	}
	return false
}

// accessMayRelaxInherited: an allow list replaces, rather than narrows,
// what a less specific policy allowed when they are not merged the way the
// writer expects; it is marked whenever one is set.
func accessMayRelaxInherited(s policy.AccessSpec) bool { return s.Allow != nil }

// repeats says whether a list of group references names one group twice,
// in either spelling (its namespace written or left out): the namespace is
// not known here, so a reference without one matches any written with one
// of the same name, erring on the side of marking.
func repeats(refs []v1alpha1.IPGroupRef) bool {
	for i, a := range refs {
		for _, b := range refs[:i] {
			if a.Name == b.Name && (a.Namespace == b.Namespace || a.Namespace == "" || b.Namespace == "") {
				return true
			}
		}
	}
	return false
}

// budgetLeavesOut says whether a namespace's access policies naming groups
// now hold one that is refused (past the budget, over 4096 entries, or any
// other problem), read from the cache with the groups they may name. When
// it cannot be read it says yes: marked, rather than not.
func budgetLeavesOut(r *http.Request, g guardContext, ns string) bool {
	if !g.groups {
		return false
	}
	var policies v1alpha1.AccessPolicyList
	if err := g.rd.List(r.Context(), &policies, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return true
	}
	if !slices.ContainsFunc(policies.Items, func(p v1alpha1.AccessPolicy) bool { return len(p.Spec.AllowGroups)+len(p.Spec.DenyGroups) > 0 }) {
		return false
	}
	var own, global v1alpha1.IPGroupList
	if err := g.rd.List(r.Context(), &own, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return true
	}
	if g.ownNamespace != "" && g.ownNamespace != ns {
		if err := g.rd.List(r.Context(), &global, client.InNamespace(g.ownNamespace), client.UnsafeDisableDeepCopy); err != nil {
			return true
		}
	}
	items, err := g.filled(r, append(own.Items, global.Items...))
	if err != nil {
		return true
	}
	return kube.GroupPolicyRefused(policies.Items, kube.NewIPGroups(g.ownNamespace, items))
}
