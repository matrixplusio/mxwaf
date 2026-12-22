package policy

import (
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Spec is the behaviour every route-level policy kind provides so that one
// resolver serves all of them.
type Spec[S any] interface {
	// Inherit fills the receiver's unset fields from parent, the next less
	// specific layer. It must not modify either value.
	Inherit(parent S) S
	// SetFields names the fields the policy sets itself.
	SetFields() []string
	// WithDefaults fills unset fields with the secure defaults. On the zero
	// value it returns what an unconfigured route gets.
	WithDefaults() S
	// Validate returns one message per problem, or nil.
	Validate() []string
	// RelaxedFrom lists the fields in which the receiver is weaker than base.
	// Both sides already have their defaults applied.
	RelaxedFrom(base S) []Relaxation
}

// Policy is one policy of kind S.
type Policy[S any] struct {
	Meta Meta
	Spec S
	// Problems are faults found while reading the policy from its source
	// that the model itself cannot express, such as a malformed reference.
	// A policy with any is rejected like an invalid one, and reported on
	// the routes its Meta targets.
	Problems []string
}

// Effective is what one attachment ends up with for one policy kind.
type Effective[S any] struct {
	Attachment Attachment
	// Spec is the merged result with defaults applied.
	Spec S
	// Source is the most specific policy that applies; nil means none does
	// and Spec is the built-in defaults.
	Source *Meta
	// Shadowed lists the less specific policies that also apply and supply
	// the fields Source leaves unset, most specific first.
	Shadowed []Meta
	// Origins maps each field some policy set to the "namespace/name" of the
	// most specific policy that set it. A field that is absent comes from
	// the built-in defaults.
	Origins map[string]string
	// Relaxations lists where Spec is weaker than what each less specific
	// layer would give on its own, and than the built-in defaults. Every
	// layer is compared, not only the next one, so an intermediate policy
	// cannot hide a relaxation.
	Relaxations []Relaxation
	// Invalid lists what is wrong with the merged Spec itself. Each policy
	// can be valid on its own and the merge still not be, e.g. when the
	// accumulated exclusions exceed the limit. When it is not empty Spec
	// must not be used; the caller keeps the previous configuration.
	Invalid []string
	// NotApplied lists policies that target this attachment but were left
	// out: invalid, duplicated, or the loser of a conflict. When it is not
	// empty Spec may be weaker than what was asked for, and a caller that
	// holds a previous configuration should keep that instead.
	NotApplied []ObjectRef
}

func refLess(a, b ObjectRef) int {
	if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

// Resolve computes, for every attachment, the policy it ends up with.
//
// Layers are merged field by field: the most specific policy that sets a
// field wins, and a field nobody sets takes the built-in default. A site
// policy therefore states only what differs from the system setting; with
// whole-policy replacement, excluding one rule for a site would silently
// reset its mode and limits as well.
//
// The result does not depend on the order of the policies; the output follows
// the order of the attachments. Repeated attachments are resolved once; an attachment with an invalid name is left out and
// reported, which leaves that route unserved rather than unprotected.
//
// A policy with an Error diagnostic is not applied and its targets fall back
// to the next layer. That fallback can be weaker than what the rejected
// policy asked for; see Effective.NotApplied.
func Resolve[S Spec[S]](policies []Policy[S], attachments []Attachment) ([]Effective[S], []Diagnostic) {
	var zero S
	return ResolveFrom(zero, policies, attachments)
}

// ResolveFrom is Resolve over a base layer under every policy: the
// installation's own defaults (package defaults), whose fields an
// attachment gets when no policy sets them, before the built-in defaults.
// Origins names the fields it supplies OriginPlatform, and relaxations are
// judged against it, so that a site weaker than the platform asks shows as
// relaxed. A zero base is Resolve.
func ResolveFrom[S Spec[S]](base S, policies []Policy[S], attachments []Attachment) ([]Effective[S], []Diagnostic) {
	var diags []Diagnostic

	count := make(map[ObjectRef]int, len(policies))
	for _, p := range policies {
		count[p.Meta.Ref()]++
	}

	valid := make([]Policy[S], 0, len(policies))
	// rejected holds policies that are not applied but whose namespace and
	// target are sound enough to tell which attachments they were meant for.
	// Their own name may be invalid, so it is kept in its safe form.
	var rejected []Meta
	for _, p := range policies {
		ref := safeRef(p.Meta.Ref())
		metaProblems := p.Meta.validate()
		problems := append(metaProblems, p.Spec.Validate()...)
		problems = append(problems, p.Problems...)
		for _, msg := range problems {
			diags = append(diags, Diagnostic{Severity: Error, Object: ref, Code: CodeInvalid, Message: msg})
		}
		// Keeping "the first" of two policies with one identity would make
		// the outcome depend on input order, so none of them is applied.
		dup := count[p.Meta.Ref()] > 1
		if dup {
			diags = append(diags, Diagnostic{
				Severity: Error, Object: ref, Code: CodeDuplicate,
				Message: "more than one policy has this namespace and name",
			})
		}
		switch {
		case len(problems) == 0 && !dup:
			valid = append(valid, p)
		default:
			probe := p.Meta
			probe.Name = "x"
			if len(probe.validate()) == 0 {
				probe.Name = ref.Name
				rejected = append(rejected, probe)
			}
		}
	}

	// Most specific first. Within a scope the oldest wins, then the name
	// decides (the Gateway API conflict rule). A policy without a timestamp
	// has no claim to being older, so it sorts after those that have one.
	sort.SliceStable(valid, func(i, j int) bool {
		a, b := valid[i].Meta, valid[j].Meta
		if a.Target.Scope != b.Target.Scope {
			return a.Target.Scope > b.Target.Scope
		}
		if az, bz := a.Created.IsZero(), b.Created.IsZero(); az != bz {
			return bz
		}
		if !a.Created.Equal(b.Created) {
			return a.Created.Before(b.Created)
		}
		return refLess(a.Ref(), b.Ref()) < 0
	})

	// By target, so each attachment looks at the policies that may cover
	// it, not at all of them: a policy per route made this quadratic.
	vx := indexMetas(len(valid), func(i int) Meta { return valid[i].Meta })
	rx := indexMetas(len(rejected), func(i int) Meta { return rejected[i] })

	matched := make([]bool, len(valid))
	lostTo := make(map[int]int)

	defaults := base.WithDefaults()
	// The fields the base sets, for the attachments no policy reaches: one
	// map, read only, as the merged chains' are.
	var baseOrigins map[string]string
	for _, f := range base.SetFields() {
		if baseOrigins == nil {
			baseOrigins = map[string]string{}
		}
		baseOrigins[f] = OriginPlatform
	}
	seen := make(map[Attachment]bool, len(attachments))
	// Attachments with the same chain of policies merge alike: a namespace's
	// routes without a policy of their own share one merge, which with long
	// access lists is most of the cost (review M-1).
	merged := map[string]mergedChain[S]{}
	// Chains that differ only in their most specific layers share the rest:
	// each suffix is merged once (review 3 H-1), so a route policy of one
	// entry per route costs one merge of that entry each, not one of the
	// namespace's and gateway's lists.
	suffixes := map[string]mergedSuffix[S]{}
	out := make([]Effective[S], 0, len(attachments))
	for _, att := range attachments {
		if seen[att] {
			continue
		}
		seen[att] = true
		if problems := att.validate(); len(problems) > 0 {
			for _, msg := range problems {
				diags = append(diags, Diagnostic{
					Severity: Error, Object: safeRef(att.Route), Code: CodeInvalidAttachment, Message: msg,
				})
			}
			continue
		}

		eff := Effective[S]{Attachment: att, Spec: defaults, Origins: baseOrigins}

		// chain holds the winner of each scope that has a matching policy,
		// most specific first.
		var chain []int
		var lastScope Scope
		for _, i := range vx.candidates(att) {
			if !valid[i].Meta.matches(att) {
				continue
			}
			matched[i] = true
			// Two policies of one scope that match the same attachment
			// necessarily share a target, so the later one lost a conflict.
			if valid[i].Meta.Target.Scope == lastScope {
				lostTo[i] = chain[len(chain)-1]
				eff.NotApplied = append(eff.NotApplied, valid[i].Meta.Ref())
				continue
			}
			lastScope = valid[i].Meta.Target.Scope
			chain = append(chain, i)
		}
		for _, j := range rx.candidates(att) {
			if m := rejected[j]; m.matches(att) {
				eff.NotApplied = append(eff.NotApplied, m.Ref())
			}
		}
		slices.SortFunc(eff.NotApplied, refLess)
		eff.NotApplied = slices.Compact(eff.NotApplied)

		if len(chain) > 0 {
			key := chainKey(chain)
			m, ok := merged[key]
			if !ok {
				m = mergeChain(valid, chain, base, defaults, suffixes)
				merged[key] = m
			}
			src := m.source
			eff.Source = &src
			eff.Spec, eff.Invalid, eff.Origins = m.spec, m.invalid, m.origins
			eff.Shadowed, eff.Relaxations = m.shadowed, m.relaxations
		}
		out = append(out, eff)
	}

	for i, p := range valid {
		if w, ok := lostTo[i]; ok {
			diags = append(diags, Diagnostic{
				Severity: Error, Object: p.Meta.Ref(), Code: CodeConflict,
				Message: "not applied: " + valid[w].Meta.Ref().String() + " is attached to the same target and takes precedence",
			})
		}
		if !matched[i] {
			diags = append(diags, Diagnostic{
				Severity: Warning, Object: p.Meta.Ref(), Code: CodeUnmatched,
				Message: "target matches no route; the policy protects nothing",
			})
		}
	}

	slices.SortStableFunc(diags, func(a, b Diagnostic) int {
		if c := refLess(a.Object, b.Object); c != 0 {
			return c
		}
		if c := strings.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return strings.Compare(a.Message, b.Message)
	})
	return out, diags
}

// mergedChain is what one chain of policies merges to.
type mergedChain[S Spec[S]] struct {
	source      Meta
	spec        S
	invalid     []string
	origins     map[string]string
	shadowed    []Meta
	relaxations []Relaxation
}

func chainKey(chain []int) string {
	var b strings.Builder
	for _, i := range chain {
		b.WriteString(strconv.Itoa(i))
		b.WriteByte(',')
	}
	return b.String()
}

// mergedSuffix is what a chain's less specific layers merge to.
type mergedSuffix[S any] struct{ raw, at S }

// mergeChain merges a chain, most specific first. Its slices are clipped,
// so that a caller appending to one copy does not write into another's.
func mergeChain[S Spec[S]](valid []Policy[S], chain []int, base, defaults S, suffixes map[string]mergedSuffix[S]) mergedChain[S] {
	m := mergedChain[S]{source: valid[chain[0]].Meta}
	// at[k] is what the attachment would get from layers k and below;
	// at[len(chain)] is the base over the built-in defaults.
	at := make([]S, len(chain)+1)
	at[len(chain)] = defaults
	raw := base
	for k := len(chain) - 1; k >= 0; k-- {
		key := chainKey(chain[k:])
		if sfx, ok := suffixes[key]; ok {
			raw, at[k] = sfx.raw, sfx.at
			continue
		}
		raw = valid[chain[k]].Spec.Inherit(raw)
		at[k] = raw.WithDefaults()
		suffixes[key] = mergedSuffix[S]{raw: raw, at: at[k]}
	}
	m.spec = at[0]
	m.invalid = slices.Clip(m.spec.Validate())
	m.origins = make(map[string]string)
	for k, i := range chain {
		ref := valid[i].Meta.Ref().String()
		for _, f := range valid[i].Spec.SetFields() {
			if _, ok := m.origins[f]; !ok {
				m.origins[f] = ref
			}
		}
		if k == 0 {
			continue
		}
		m.shadowed = append(m.shadowed, valid[i].Meta)
		for _, rel := range m.spec.RelaxedFrom(at[k]) {
			rel.Against = ref
			m.relaxations = append(m.relaxations, rel)
		}
	}
	for _, rel := range m.spec.RelaxedFrom(defaults) {
		rel.Against = AgainstDefaults
		m.relaxations = append(m.relaxations, rel)
	}
	for _, f := range base.SetFields() {
		if _, ok := m.origins[f]; !ok {
			m.origins[f] = OriginPlatform
		}
	}
	m.shadowed, m.relaxations = slices.Clip(m.shadowed), slices.Clip(m.relaxations)
	if b, ok := any(m.spec).(interface{ bare() S }); ok {
		m.spec = b.bare()
	}
	return m
}

// metaIndex lists, by what they target, the positions of policies.
type metaIndex struct {
	gateway, route map[ObjectRef][]int
	namespace      map[string][]int
}

func indexMetas(n int, meta func(int) Meta) metaIndex {
	x := metaIndex{gateway: map[ObjectRef][]int{}, route: map[ObjectRef][]int{}, namespace: map[string][]int{}}
	for i := 0; i < n; i++ {
		m := meta(i)
		switch m.Target.Scope {
		case ScopeGateway:
			k := ObjectRef{Namespace: m.Namespace, Name: m.Target.Name}
			x.gateway[k] = append(x.gateway[k], i)
		case ScopeNamespace:
			x.namespace[m.Namespace] = append(x.namespace[m.Namespace], i)
		case ScopeRoute:
			k := ObjectRef{Namespace: m.Namespace, Name: m.Target.Name}
			x.route[k] = append(x.route[k], i)
		}
	}
	return x
}

// candidates are the positions of the policies that may cover a, in
// ascending order, as a loop over all of them would meet them.
func (x metaIndex) candidates(a Attachment) []int {
	out := append(append(slices.Clone(x.route[a.Route]), x.namespace[a.Route.Namespace]...), x.gateway[a.Gateway]...)
	slices.Sort(out)
	return out
}
