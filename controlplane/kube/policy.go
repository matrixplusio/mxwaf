// Package kube converts Kubernetes resources into the control plane's
// environment-neutral models. It reads objects it is handed and never talks
// to a cluster.
package kube

import (
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"time"
)

// invalid marks a value that was present in the resource but not understood.
// It must never collapse into "unset": an unset field is inherited, so a
// typo in a strict policy would otherwise silently turn into the parent's
// value. The policy model rejects it, and the rejection is then reported on
// the routes the policy targets.
const invalid = -1

// WAFPolicy converts a WAFPolicy resource. It always returns a policy;
// whatever is wrong with the resource is carried over as an invalid value
// for policy.Resolve to reject and report.
func WAFPolicy(p *v1alpha1.WAFPolicy) policy.Policy[policy.WAFSpec] {
	tgt, problems := target(p.Spec.TargetRef)
	out := policy.Policy[policy.WAFSpec]{
		Meta: policy.Meta{
			Namespace: p.Namespace,
			Name:      p.Name,
			Created:   p.CreationTimestamp.Time,
			Target:    tgt,
		},
		Problems: problems,
	}
	s := p.Spec

	if s.Mode != nil {
		switch *s.Mode {
		case v1alpha1.ModeOff:
			out.Spec.Mode = policy.ModeOff
		case v1alpha1.ModeObserve:
			out.Spec.Mode = policy.ModeObserve
		case v1alpha1.ModeBlock:
			out.Spec.Mode = policy.ModeBlock
		default:
			out.Spec.Mode = invalid
		}
	}
	if s.Level != nil {
		switch *s.Level {
		case v1alpha1.LevelRelaxed:
			out.Spec.Level = policy.LevelRelaxed
		case v1alpha1.LevelBalanced:
			out.Spec.Level = policy.LevelBalanced
		case v1alpha1.LevelStrict:
			out.Spec.Level = policy.LevelStrict
		default:
			out.Spec.Level = invalid
		}
	}
	if s.OnEngineError != nil {
		switch *s.OnEngineError {
		case v1alpha1.FailureAllow:
			out.Spec.OnEngineError = policy.FailureAllow
		case v1alpha1.FailureDeny:
			out.Spec.OnEngineError = policy.FailureDeny
		default:
			out.Spec.OnEngineError = invalid
		}
	}
	if s.OverInspectLimit != nil {
		switch *s.OverInspectLimit {
		case v1alpha1.OverLimitReject:
			out.Spec.OverInspectLimit = policy.OverLimitReject
		case v1alpha1.OverLimitInspectPrefix:
			out.Spec.OverInspectLimit = policy.OverLimitInspectPrefix
		default:
			out.Spec.OverInspectLimit = invalid
		}
	}
	if s.UnparsedBody != nil {
		switch *s.UnparsedBody {
		case v1alpha1.UnparsedRecord:
			out.Spec.UnparsedBody = policy.UnparsedRecord
		case v1alpha1.UnparsedBlock:
			out.Spec.UnparsedBody = policy.UnparsedBlock
		default:
			out.Spec.UnparsedBody = invalid
		}
	}
	for _, f := range []struct {
		from *v1alpha1.ReadFailure
		to   *policy.ReadFailure
	}{{s.MalformedBody, &out.Spec.MalformedBody}, {s.AmbiguousContentType, &out.Spec.AmbiguousContentType}, {s.TooManyArguments, &out.Spec.TooManyArguments}, {s.EncodedBody, &out.Spec.EncodedBody}} {
		if f.from == nil {
			continue
		}
		switch *f.from {
		case v1alpha1.ReadFailureScan:
			*f.to = policy.ReadFailureScan
		case v1alpha1.ReadFailureBlock:
			*f.to = policy.ReadFailureBlock
		default:
			*f.to = invalid
		}
	}
	if s.RawScan != nil {
		switch *s.RawScan {
		case v1alpha1.RawScanOff:
			out.Spec.RawScan = policy.RawScanOff
		case v1alpha1.RawScanSemantic:
			out.Spec.RawScan = policy.RawScanSemantic
		default:
			out.Spec.RawScan = invalid
		}
	}
	if s.Semantic != nil {
		switch *s.Semantic {
		case v1alpha1.SemanticOff:
			out.Spec.Semantic = policy.SemanticOff
		case v1alpha1.SemanticRecord:
			out.Spec.Semantic = policy.SemanticRecord
		case v1alpha1.SemanticCombine:
			out.Spec.Semantic = policy.SemanticCombine
		case v1alpha1.SemanticBlock:
			out.Spec.Semantic = policy.SemanticBlock
		default:
			out.Spec.Semantic = invalid
		}
	}
	out.Spec.MaxBodyBytes = size(s.MaxBodyBytes)
	out.Spec.InspectBodyBytes = size(s.InspectBodyBytes)
	out.Spec.ExcludedRules = append([]int64(nil), s.ExcludedRules...)
	for _, t := range s.ExcludedTargets {
		out.Spec.ExcludedTargets = append(out.Spec.ExcludedTargets, policy.ExcludedTarget{Rule: t.Rule, Target: t.Target})
	}
	for _, e := range s.ExcludedSemantic {
		out.Spec.ExcludedSemantic = append(out.Spec.ExcludedSemantic, policy.SemanticExclusion{Kind: e.Kind, Target: e.Target})
	}
	if c := s.Context; c != nil {
		if c.Mode != nil {
			switch *c.Mode {
			case v1alpha1.ContextOff:
				out.Spec.Context = policy.ContextOff
			case v1alpha1.ContextRecord:
				out.Spec.Context = policy.ContextRecord
			case v1alpha1.ContextBlock:
				out.Spec.Context = policy.ContextBlock
			default:
				out.Spec.Context = invalid
			}
		}
		if c.OnFailure != nil {
			switch *c.OnFailure {
			case v1alpha1.ContextFailureSkip:
				out.Spec.ContextOnFailure = policy.ContextFailureSkip
			case v1alpha1.ContextFailureReject:
				out.Spec.ContextOnFailure = policy.ContextFailureReject
			default:
				out.Spec.ContextOnFailure = invalid
			}
		}
		if c.UnknownParameters != nil {
			switch *c.UnknownParameters {
			case v1alpha1.UnknownAllow:
				out.Spec.UnknownParameters = policy.UnknownAllow
			case v1alpha1.UnknownRecord:
				out.Spec.UnknownParameters = policy.UnknownRecord
			case v1alpha1.UnknownBlock:
				out.Spec.UnknownParameters = policy.UnknownBlock
			default:
				out.Spec.UnknownParameters = invalid
			}
		}
		// The reference stays a name: the Gateway's namespace, where it is
		// looked up, is known only per attachment.
		if d := c.Definition; d != nil {
			out.Spec.Definition = &policy.Definition{Ref: d.ConfigMap + "/" + d.Key, Base: d.Base}
		}
	}
	if b := s.Behavior; b != nil {
		out.Spec.Behavior = behavior(b)
	}
	if w := s.WaitingRoom; w != nil {
		room := &policy.WaitingRoom{ActiveUsers: w.ActiveUsers}
		if w.IdleTimeout != nil {
			d, err := time.ParseDuration(string(*w.IdleTimeout))
			if err != nil {
				// Out of range: the policy model refuses it.
				d = -time.Second
			}
			room.IdleTimeout = d
		}
		out.Spec.WaitingRoom = room
	}
	out.Problems = append(out.Problems, policy.BehaviorScopeProblems(tgt.Scope, out.Spec)...)
	return out
}

// behavior converts the behaviour layer's settings. Values outside the
// fixed sets become invalid for the policy model to refuse.
func behavior(b *v1alpha1.BehaviorSpec) *policy.Behavior {
	out := &policy.Behavior{Exempt: append([]string(nil), b.Exempt...)}
	switch b.Mode {
	case v1alpha1.BehaviorOff:
		out.Mode = policy.BehaviorOff
	case v1alpha1.BehaviorOn:
		out.Mode = policy.BehaviorOn
	case "":
	default:
		out.Mode = invalid
	}
	threshold := func(limit int64, act v1alpha1.BehaviorAction, ban *int64) policy.Threshold {
		t := policy.Threshold{Limit: limit}
		switch act {
		case v1alpha1.BehaviorRecord:
			t.Act = policy.ActRecord
		case v1alpha1.BehaviorChallenge:
			t.Act = policy.ActChallenge
		case v1alpha1.BehaviorBan:
			t.Act = policy.ActBan
		default:
			t.Act = invalid
		}
		if ban != nil {
			// An explicit zero must not read as "not given".
			t.BanSeconds = size(ban)
		}
		return t
	}
	for _, f := range []struct {
		from *v1alpha1.BehaviorThreshold
		to   **policy.Threshold
	}{{b.Score, &out.Score}, {b.Scan, &out.Scan}, {b.Enumeration, &out.Enumeration}} {
		if f.from != nil {
			t := threshold(f.from.Threshold, f.from.Action, f.from.BanSeconds)
			*f.to = &t
		}
	}
	if l := b.Login; l != nil {
		out.Login = &policy.Login{Threshold: threshold(l.Threshold, l.Action, l.BanSeconds), Method: l.Method, Path: l.Path}
		for _, s := range l.FailureStatuses {
			out.Login.Statuses = append(out.Login.Statuses, int(s))
		}
	}
	for _, r := range b.Rate {
		rule := policy.Rate{Name: r.Name, Path: r.Path, Methods: append([]string(nil), r.Methods...), Window: r.WindowSeconds}
		var act v1alpha1.BehaviorAction
		limit := false
		switch r.Action {
		case v1alpha1.RateRecord:
			act = v1alpha1.BehaviorRecord
		case v1alpha1.RateLimit:
			limit = true
		case v1alpha1.RateChallenge:
			act = v1alpha1.BehaviorChallenge
		case v1alpha1.RateBan:
			act = v1alpha1.BehaviorBan
		default:
			act = "invalid"
		}
		rule.Threshold = threshold(r.Threshold, act, r.BanSeconds)
		if limit {
			rule.Act = policy.ActLimit
		}
		// Unset is the default the API server fills in; a client that
		// skipped it gets the same.
		switch r.Per {
		case v1alpha1.RatePerAddress, "":
			rule.Per = policy.PerAddress
		case v1alpha1.RatePerNetwork:
			rule.Per = policy.PerNetwork
		default:
			rule.Per = invalid
		}
		switch r.PathMatch {
		case v1alpha1.PathPrefix, "":
		case v1alpha1.PathExact:
			rule.Exact = true
		default:
			// An unknown match reads as no path at all, refused by the model.
			rule.Path = ""
		}
		out.Rate = append(out.Rate, rule)
	}
	return out
}

// size keeps an explicit zero from reading as "unset".
func size(v *int64) int64 {
	switch {
	case v == nil:
		return 0
	case *v <= 0:
		return invalid
	}
	return *v
}

// target maps a reference to a scope.
//
// A reference that is malformed but still names a kind keeps its scope, with
// the fault reported separately: the policy is rejected either way, but this
// way the rejection shows up on the routes it was written for instead of on
// the policy alone.
func target(t v1alpha1.TargetRef) (policy.Target, []string) {
	var problems []string
	switch t.Kind {
	case v1alpha1.KindGateway, v1alpha1.KindHTTPRoute:
		if t.Group != v1alpha1.GatewayAPIGroup {
			problems = append(problems, "targetRef: group must be "+v1alpha1.GatewayAPIGroup+" for kind "+t.Kind)
		}
		scope := policy.ScopeGateway
		if t.Kind == v1alpha1.KindHTTPRoute {
			scope = policy.ScopeRoute
		}
		return policy.Target{Scope: scope, Name: t.Name}, problems
	case v1alpha1.KindNamespace:
		if t.Group != "" {
			problems = append(problems, "targetRef: group must be empty for kind Namespace")
		}
		// A namespace policy means its own namespace; naming one, even its
		// own, is refused so that nobody reads it as reaching elsewhere.
		if t.Name != "" {
			problems = append(problems, "targetRef: name must be empty for kind Namespace")
		}
		return policy.Target{Scope: policy.ScopeNamespace}, problems
	}
	return policy.Target{}, []string{"targetRef: kind is not supported"}
}

// AccessPolicy converts an AccessPolicy resource, its IP groups expanded
// from groups. Entries are passed on as written for the policy model to
// check; a group reference that does not resolve makes the policy invalid.
func AccessPolicy(p *v1alpha1.AccessPolicy, groups IPGroups) policy.Policy[policy.AccessSpec] {
	tgt, problems := target(p.Spec.TargetRef)
	out := policy.Policy[policy.AccessSpec]{
		Meta: policy.Meta{
			Namespace: p.Namespace,
			Name:      p.Name,
			Created:   p.CreationTimestamp.Time,
			Target:    tgt,
		},
		Problems: problems,
	}
	// The schema refuses an empty allow list; should one get through anyway
	// it is refused here too, rather than read as "nobody" or "not set".
	if p.Spec.Allow != nil && len(p.Spec.Allow) == 0 {
		out.Problems = append(out.Problems, "allow: an empty list is not accepted; deny 0.0.0.0/0 and ::/0 to refuse everyone")
	}
	if p.Spec.Allow != nil {
		out.Spec.Allow = append([]string{}, p.Spec.Allow...)
	}
	out.Spec.Deny = append([]string(nil), p.Spec.Deny...)
	if len(p.Spec.AllowGroups) > 0 {
		// Groups set Allow even when they hold nothing: an allow list made
		// of empty groups lets nobody through rather than everyone.
		entries, problems := groups.expand("allowGroups", p.Namespace, append([]string{}, out.Spec.Allow...), p.Spec.AllowGroups)
		out.Spec.Allow = entries
		out.Problems = append(out.Problems, problems...)
	}
	if len(p.Spec.DenyGroups) > 0 {
		entries, problems := groups.expand("denyGroups", p.Namespace, out.Spec.Deny, p.Spec.DenyGroups)
		out.Spec.Deny = entries
		out.Problems = append(out.Problems, problems...)
	}
	return out
}
