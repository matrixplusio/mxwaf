// Package snapshot assembles everything the data plane needs for one gateway
// into a single versioned unit, and keeps the last good one. Both the
// Kubernetes and the file configuration paths end here.
package snapshot

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/matrixplusio/mxwaf/controlplane/sitelocation"

	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Input is one gateway and the policies that may apply to its routes.
type Input struct {
	Gateway envoycfg.Gateway
	// Attachments lists each route owner once.
	Attachments []policy.Attachment
	// RouteOwner maps the name of every route in Gateway to the object
	// policies refer to.
	RouteOwner map[string]policy.ObjectRef
	Policies   []policy.Policy[policy.WAFSpec]
	// Platform is the installation's defaults layer under every WAF policy
	// (package defaults); zero leaves the built-in defaults alone.
	Platform policy.WAFSpec
	// TrustedProxiesFrom says where Gateway.TrustedProxies came from, for
	// display: "gateway" (its annotation), "platform", or "" for none.
	TrustedProxiesFrom string
	// Location is where the gateway's sites are, for the dashboard; it
	// changes nothing that is built.
	Location *sitelocation.Location
	// Access are the access policies, resolved over the same attachments.
	Access []policy.Policy[policy.AccessSpec]
	// Rules are the rule files the WAF module loads. Required: without them
	// there is no WAF filter, and every route would be served uninspected.
	Rules []dataplane.RuleFile
	// Events is where the WAF module writes its decision events; the zero
	// value writes none.
	Events dataplane.Events
	// Definitions resolves the interface definitions policies name for the
	// context layer; nil when none are available, and a route whose policy
	// turns the layer on then goes without it, or answers 503 if it is set
	// to refuse, saying why.
	Definitions dataplane.Definitions
	// NamespaceWAFQuota is what one namespace's routes may hold of WAF
	// configuration; 0 is DefaultNamespaceWAFQuota.
	NamespaceWAFQuota int
	// Challenge, when set, is the challenge service the Gateway's virtual
	// hosts route /.mxwaf/challenge to.
	Challenge *ChallengeService
	// ChallengeKeyFile is where, on the gateway, the WAF module reads the
	// keys it checks passes with; "" when it has none, and then a route's
	// challenge action only records (behavior.md, section 8).
	ChallengeKeyFile string
	// Replicas is how many proxies the Gateway runs right now: a waiting
	// room's number is split between them. 0 counts as 1.
	Replicas int32
	// HeldRooms are the routes (by RoomHash) that hold a waiting room, as
	// kept across restarts and the snapshot before (HeldRooms): they keep it
	// before any other is given one.
	HeldRooms map[string]bool
	// ProxiesSpread is a Gateway with more than one proxy (or an autoscaler)
	// behind a Service without ClientIP affinity: a waiting room's place is
	// each proxy's own, so its routes say so.
	ProxiesSpread bool
	// Releases are the bans to lift as the gateway's configuration loads
	// (behavior.md, section 12), already checked and current: none when the
	// installation does not send them.
	Releases []dataplane.Release
	// Appearance is the block page's look, the installation's, already
	// checked: the zero value leaves the module's defaults.
	Appearance appearance.Settings
	// PoliciesPast are the WAF policies their namespace's quota leaves out,
	// with why. Each is in Policies as one that cannot be applied, and the
	// routes it targets answer 503 rather than go on with the layers above:
	// the quota does not weaken what a tenant asked for.
	PoliciesPast map[policy.ObjectRef]string
	// AccessBudget is the gateway's budget on access-list entries, its share
	// of the total (GatewayAccessBudget); 0 is the gateway's own maximum,
	// envoycfg.MaxGatewayAccessEntries.
	AccessBudget int
}

// ChallengeService is where the challenge service listens.
type ChallengeService struct {
	Host string
	Port uint32
	// TLS, when set, is how gateways reach it over mutual TLS.
	TLS *envoycfg.ChallengeTLS
}

// State says where a route's WAF configuration came from.
type State int

const (
	// Applied: the policy resolved from the current configuration.
	Applied State = iota + 1
	// Degraded: a policy aimed at this route was rejected, so the route has
	// what the remaining layers give. That can be weaker than what its owner
	// asked for, and is reported as such.
	//
	// There is deliberately no "keep what the route had before": every
	// replica builds its own snapshot, and what one replica saw earlier is
	// not what another saw. Keeping history would let replicas serve
	// different configurations for the same cluster state, invisibly.
	Degraded
	// Unavailable: the route's access policy could not be worked out or does
	// not fit, serving it would let in addresses its owner meant to keep out;
	// or it has no usable WAF configuration and is set to refuse
	// (context.onFailure: Reject). The route answers 503.
	Unavailable
	// Uninspected: no usable WAF configuration exists. The route is served
	// without inspection, its access rules holding, and says so in status and
	// metrics: what cannot be judged passes, by the project's rule. A body limit
	// asked for still holds.
	Uninspected
)

func (s State) String() string {
	switch s {
	case Applied:
		return "applied"
	case Degraded:
		return "degraded"
	case Unavailable:
		return "unavailable"
	case Uninspected:
		return "uninspected"
	}
	return "invalid"
}

// Route is the WAF side of one generated route.
type Route struct {
	// Owner is the object the route belongs to.
	Owner policy.ObjectRef
	// WAF is nil only when State is Unavailable.
	WAF   *dataplane.RouteWAF
	State State
	// Reasons explains any state other than Applied.
	Reasons []string
	// Relaxations and Origins describe the resolved policy, for display and
	// audit. They are those of the current configuration even when the WAF
	// configuration itself is pinned.
	Relaxations []policy.Relaxation
	Origins     map[string]string
	// Notes say something the owner should know about a route that is as
	// configured otherwise, unlike Reasons, which go with its State.
	Notes []string
	// ContextSkipped says why a route asking for the context layer runs
	// without it, its definition being out of reach or refused; "" otherwise.
	ContextSkipped string
	// Spec is the effective WAF policy, defaults applied, and Contributors
	// the policies it was merged from, most specific first: what the
	// management API shows and masks. Spec is the zero value when the
	// merge could not be used.
	Spec         policy.WAFSpec
	Contributors []policy.ObjectRef
	// Access is the resolved access policy. Unlike the WAF side it has no
	// degraded form: a route whose access policy could not be worked out
	// is Unavailable, since serving it would let in addresses its owner
	// meant to keep out.
	Access            policy.AccessSpec
	AccessRelaxations []policy.Relaxation
	AccessOrigins     map[string]string
	// AccessSource is the most specific access policy that applies, if any.
	AccessSource *policy.ObjectRef
	// AccessContributors are the access policies merged, most specific
	// first.
	AccessContributors []policy.ObjectRef
	// Rejected: the route is Unavailable because it is set to refuse rather
	// than go unchecked (context.onFailure: Reject, its own or inherited).
	Rejected bool
	// OverBudget: the route is Unavailable because its access rules do not
	// fit in the route table.
	OverBudget bool
}

// Snapshot is the configuration of one gateway at one version.
//
// A snapshot is immutable once built, and so is everything it points to:
// later builds read from it, and pinned routes share their WAF configuration
// with it. Callers must not modify what they are handed.
type Snapshot struct {
	Gateway string
	// Version identifies the content: equal versions mean identical
	// configuration, so nothing needs to be delivered again.
	Version string
	// Versions are those of each kind of resource, which go to the proxies:
	// a route changing must change the route tables' version and leave the
	// listeners' alone, or the proxies would take it as a listener update and
	// drain their connections.
	Versions  TypeVersions
	Resources *envoycfg.Resources
	// Routes is keyed by generated route name.
	Routes            map[string]Route
	PolicyDiagnostics []policy.Diagnostic
	AccessDiagnostics []policy.Diagnostic
	// Attachments are the input's, kept so that policy status can be
	// worked out over every gateway at once.
	Attachments []policy.Attachment
	// QuotaEvicted and TotalEvicted name, once per route, the namespace of each
	// route that gave way to its namespace's quota, or to the gateway's total.
	QuotaEvicted, TotalEvicted []string
	// ChallengeProblem says why no challenge routes were generated although
	// a challenge service was given, or is empty.
	ChallengeProblem string
	// ReleaseProblem says why some releases given were not written, or is
	// empty.
	ReleaseProblem string
	// WAFPolicies and AccessPolicies are the specs of the policies some
	// route was merged from, as they were for this build: the management
	// API shows who contributed what from these, not from what it reads
	// later, which may already differ from what is served.
	// TrustedProxies are the Gateway's, for display, and where they came
	// from (Input.TrustedProxiesFrom).
	TrustedProxies     []netip.Prefix
	TrustedProxiesFrom string
	Location           *sitelocation.Location
	WAFPolicies        map[policy.ObjectRef]policy.WAFSpec
	AccessPolicies     map[policy.ObjectRef]policy.AccessSpec
	// AccessEntries is what the access rules of the routes kept cost, as
	// the gateway's budget counts them.
	AccessEntries int
	// AppearanceLeftOut says the block page look was given but left out,
	// the gateway's WAF configuration not being valid with it: set by
	// whoever built again without it, to show where the look is not used.
	AppearanceLeftOut bool
}

// ErrInconsistent is returned when the input contradicts itself. That is a
// defect in whatever produced it, not a configuration mistake.
var ErrInconsistent = errors.New("inconsistent input")

// Build assembles a snapshot. The result depends on the input alone, so that
// every replica given the same cluster state builds the same snapshot, down
// to its version.
//
// A problem with one route's policy is contained to that route: it is
// degraded, uninspected or made unavailable, with the reason recorded. Only a gateway the
// generator refuses fails the build as a whole, and then the caller keeps the
// previous snapshot.
func Build(in Input) (*Snapshot, error) {
	global, releaseProblem, err := globalText(in)
	if err != nil {
		return nil, err
	}
	gwRef, seenOwner := policy.ObjectRef{}, map[policy.ObjectRef]bool{}
	for i, a := range in.Attachments {
		// One gateway per build, and one attachment per owner: otherwise
		// which gateway's system policy a route gets would depend on order.
		if i == 0 {
			gwRef = a.Gateway
		} else if a.Gateway != gwRef {
			return nil, fmt.Errorf("%w: attachments name more than one gateway", ErrInconsistent)
		}
		if seenOwner[a.Route] {
			return nil, fmt.Errorf("%w: %s is attached twice", ErrInconsistent, a.Route)
		}
		seenOwner[a.Route] = true
	}
	effs, diags := policy.ResolveFrom(in.Platform, in.Policies, in.Attachments)
	byOwner := make(map[policy.ObjectRef]policy.Effective[policy.WAFSpec], len(effs))
	for _, e := range effs {
		byOwner[e.Attachment.Route] = e
	}
	accessEffs, accessDiags := policy.Resolve(in.Access, in.Attachments)
	accessByOwner := make(map[policy.ObjectRef]policy.Effective[policy.AccessSpec], len(accessEffs))
	for _, e := range accessEffs {
		accessByOwner[e.Attachment.Route] = e
	}

	snap := &Snapshot{Gateway: in.Gateway.Name, Routes: map[string]Route{}, PolicyDiagnostics: diags, AccessDiagnostics: accessDiags, ReleaseProblem: releaseProblem,
		Attachments: slices.Clone(in.Attachments), TrustedProxies: slices.Clone(in.Gateway.TrustedProxies), TrustedProxiesFrom: in.TrustedProxiesFrom, Location: in.Location}
	// The gateway is copied before routes are marked unavailable: the
	// caller's model must not change under it.
	gw := in.Gateway
	gw.WAF = &envoycfg.WAFFilter{Config: global}
	gw.Look = in.Appearance
	gw.Listeners = slices.Clone(in.Gateway.Listeners)
	texts := map[string]string{}
	for li := range gw.Listeners {
		gw.Listeners[li].Routes = slices.Clone(gw.Listeners[li].Routes)
		for ri := range gw.Listeners[li].Routes {
			r := &gw.Listeners[li].Routes[ri]
			owner, ok := in.RouteOwner[r.Name]
			if !ok {
				return nil, fmt.Errorf("%w: route %q has no owner", ErrInconsistent, r.Name)
			}
			eff, ok := byOwner[owner]
			accessEff, accessOK := accessByOwner[owner]
			if !ok || !accessOK {
				return nil, fmt.Errorf("%w: route %q: its owner is not attached", ErrInconsistent, r.Name)
			}
			// A route can sit on several listeners; its WAF side is the
			// same on each.
			route, seen := snap.Routes[r.Name]
			if !seen {
				// Before deciding: a definition describes HTTP paths, so one
				// that cannot be had does not close a gRPC route either.
				var notes []string
				if r.GRPC && eff.Spec.Context != policy.ContextOff && eff.Spec.Context != policy.ContextUnset {
					// Asked for and not given: said where weakenings are.
					eff.Relaxations = append(slices.Clone(eff.Relaxations), policy.Relaxation{Field: "context", From: eff.Spec.Context.String(), To: policy.ContextOff.String(), Against: policy.AgainstDefaults})
					eff.Spec.Context, eff.Spec.Definition, eff.Spec.UnknownParameters = policy.ContextOff, nil, policy.UnknownUnset
					notes = append(notes, "the context layer is off here: it does not apply to gRPC routes")
				}
				eff, skipped, skipKind := skipContext(eff, in.Definitions)
				route = decide(eff, in.Definitions)
				if route.WAF != nil {
					route.WAF.RouteNamespace, route.WAF.RouteName = route.Owner.Namespace, route.Owner.Name
				}
				switch inspected := route.WAF != nil && route.WAF.Engine != nil; {
				case skipped == "":
				case inspected && eff.Spec.ContextOnFailure == policy.ContextFailureReject:
					// Asked for by the route's owner: a sensitive route is not
					// served without the check it depends on.
					route.WAF, route.State, route.Rejected = nil, Unavailable, true
					route.Reasons = append(route.Reasons, "the context layer is set to refuse without its definition: "+skipped)
					route.Relaxations = withoutContextSkip(route.Relaxations)
					skipped = ""
				case inspected:
					route.WAF.Engine.ContextSkipped = skipKind
					notes = append(notes, contextSkipNote+skipped)
				default:
					route.Relaxations = withoutContextSkip(route.Relaxations)
					skipped = ""
				}
				route.Notes, route.ContextSkipped = notes, skipped
				restrict(&route, accessEff)
				for _, ref := range eff.NotApplied {
					if why, past := in.PoliciesPast[ref]; past && route.State != Unavailable {
						route.WAF, route.State = nil, Unavailable
						route.Reasons = append(route.Reasons, "WAF policy "+nameFor(ref, route.Owner)+" is "+why+"; the route answers 503 rather than go on without it")
					}
				}
				if route.State == Unavailable {
					forgetSkip(&route)
				}
				if r.GRPC && route.WAF != nil {
					route.WAF = dataplane.ForGRPC(route.WAF)
				}
				if route.WAF != nil && route.WAF.WaitingRoom != nil {
					// Each proxy counts its own share: rounded up, so that
					// a small number is not rounded away.
					replicas := int64(max(in.Replicas, 1))
					route.WAF.WaitingRoom.Share = (route.WAF.WaitingRoom.ActiveUsers + replicas - 1) / replicas
				}
				// One owner's policy that cannot be written, or is too
				// long for the module, takes inspection off that owner's
				// route only: it must not hold back every other route of
				// the gateway.
				if route.State != Unavailable {
					text, err := dataplane.RouteText(route.WAF)
					// Measured with the bulkhead lines generation adds (one per
					// backend): the module refuses a text over the limit, and
					// with it the whole route table, other owners' routes too.
					if err == nil {
						withLines := *r
						withLines.WAFConfig = text
						if n := len(envoycfg.WithBulkhead(gw, withLines)); n > envoycfg.MaxWAFText {
							err = fmt.Errorf("its WAF configuration, with one bulkhead line per backend, is %d bytes, longer than %d", n, envoycfg.MaxWAFText)
						}
					}
					if err != nil {
						route.Reasons = append(route.Reasons, err.Error())
						giveUp(&route)
					}
					if route.State == Uninspected {
						text = uninspectedText(route.WAF)
					}
					texts[r.Name] = text
				}
				// The module records instead of challenging when it has no
				// keys (behavior.md, section 8); the owner should not have to
				// read its metrics to learn that.
				if in.ChallengeKeyFile == "" && route.State != Unavailable && route.WAF != nil && route.WAF.Engine != nil && route.WAF.Engine.Behavior != nil && route.Spec.Behavior.AsksForChallenge() {
					route.Notes = append(route.Notes, "the behaviour layer asks for a challenge, but this gateway has no keys to check passes with (yet): the challenge action only records")
				}
				// Rate rules wait for a module that takes them; until the
				// installation says so they are not applied (behavior.md,
				// section 13).
				switch b := route.Spec.Behavior; {
				case policy.BehaviorRateEnabled() || route.State == Unavailable || !b.On() || len(b.Rate) == 0:
				case b.RateOnly():
					// The layer above was replaced by rate rules alone: nothing
					// of the layer holds, which the owner must not take for on.
					route.Notes = append(route.Notes, "the behaviour layer is not in effect on this route: it holds rate rules only, which this data plane does not take yet (controlplane.behavior.rate); the thresholds and bans of less specific policies do not apply either")
				default:
					route.Notes = append(route.Notes, "the behaviour layer's rate rules are not applied: this data plane does not take them yet (controlplane.behavior.rate)")
				}
				snap.Routes[r.Name] = route
			}
			if route.State == Unavailable {
				r.Unavailable = true
			} else {
				// Only counted here: the lists are made once the budget
				// below has kept the route (review 4 H-1).
				r.Access = deferredAccess(route.Access)
				r.WAFConfig = texts[r.Name]
				// The module stays on a route that did not get its policy,
				// whatever it fell back to (envoycfg.wafIdle).
				r.KeepWAF = route.State != Applied
			}
		}
	}

	// A definition that could not be looked up for a passing reason (the
	// API server busy, say) is not a verdict on it: closing its routes
	// would replace a configuration that works. The build fails instead,
	// so that the snapshot in effect stays, and is tried again.
	if u, ok := in.Definitions.(interface{ Unsettled() error }); ok {
		if err := u.Unsettled(); err != nil {
			return nil, err
		}
	}

	closeRoute := func(name string, overAccess bool, reason string) {
		route := snap.Routes[name]
		route.WAF, route.State = nil, Unavailable
		// Its lists go with it: a closed route keeps none (review 4 H-1).
		route.Access = policy.AccessSpec{}
		route.OverBudget = route.OverBudget || overAccess
		route.Reasons = append(route.Reasons, reason)
		forgetSkip(&route)
		snap.Routes[name] = route
		for li := range gw.Listeners {
			for ri := range gw.Listeners[li].Routes {
				if r := &gw.Listeners[li].Routes[ri]; r.Name == name {
					r.Unavailable, r.WAFConfig, r.Access = true, "", nil
				}
			}
		}
	}
	// One owner's oversized access lists must not fail the build for every
	// other owner; their routes are closed instead. Shared by the namespace
	// a route is in, so that no tenant closes another's routes, whoever
	// wrote the lists (quota review 2 H-A).
	budget := in.AccessBudget
	if budget <= 0 {
		budget = envoycfg.MaxGatewayAccessEntries
	}
	for _, name := range envoycfg.OverAccessBudget(gw, budget, func(route string) string { return snap.Routes[route].Owner.Namespace }) {
		closeRoute(name, true, fmt.Sprintf("its access rules do not fit in the route table (at most %d entries per listener, %d on this gateway: its share of the control plane's total), and its namespace holds more than its fair share", envoycfg.MaxAccessEntries, budget))
	}
	snap.AccessEntries = envoycfg.GatewayAccessEntries(gw)
	// The lists of the routes kept, made once a route, however many
	// listeners and virtual hosts it is in.
	made := map[string]*envoycfg.Access{}
	for li := range gw.Listeners {
		for ri := range gw.Listeners[li].Routes {
			r := &gw.Listeners[li].Routes[ri]
			if r.Access == nil || !r.Access.Deferred {
				continue
			}
			a, ok := made[r.Name]
			if !ok {
				a = toAccess(snap.Routes[r.Name].Access)
				made[r.Name] = a
			}
			r.Access = a
		}
	}
	// The WAF configurations, which every proxy holds in full: each namespace
	// has a quota, and past it only its own routes give way, whatever the
	// others hold. See planBudget for the total, where that no longer holds.
	quota := in.NamespaceWAFQuota
	if quota <= 0 {
		quota = DefaultNamespaceWAFQuota
	}
	// The waiting rooms first, so that the budget counts the texts as they
	// will be: a room refused shortens its route's text, and those bytes
	// make no other route give way. A route the budget then evicts gives
	// its room up: the rooms are handed out once more without it, and the
	// budget planned again on what that gives, which applies. Two rounds at
	// most: a route the second plan evicts loses the room it got with its
	// configuration, and one the first plan evicted that the second keeps
	// (texts changed) has no room.
	before := keepRooms(snap, gw)
	granted := allocateGatewayRooms(snap, &gw, in, nil)
	plan := planBudget(budgetRoutes(gw, snap.Routes, in), MaxGatewayWAFText, quota)
	if evicted := evictedRoutes(plan); slices.ContainsFunc(slices.Collect(maps.Keys(evicted)), func(name string) bool { return granted[name] }) {
		before.restore(snap, &gw)
		allocateGatewayRooms(snap, &gw, in, evicted)
		plan = planBudget(budgetRoutes(gw, snap.Routes, in), MaxGatewayWAFText, quota)
	}
	// Left out of the second hand-out for the first plan, kept by the
	// second: it did not give way, it fits only without its room.
	final := evictedRoutes(plan)
	for name, route := range snap.Routes {
		if final[name] || !slices.Contains(route.Notes, roomsBudgetNote) {
			continue
		}
		route.Notes = slices.Clone(route.Notes)
		route.Notes[slices.Index(route.Notes, roomsBudgetNote)] = roomsRefitNote
		snap.Routes[name] = route
	}
	for _, e := range plan {
		route := snap.Routes[e.route]
		if e.overTotal {
			route.Reasons = append(route.Reasons, fmt.Sprintf("the gateway's WAF configurations together exceed %d bytes with the namespaces within their quotas, and this namespace holds the most of them (%d bytes); this can come of what other namespaces hold", MaxGatewayWAFText, e.used))
			snap.TotalEvicted = append(snap.TotalEvicted, e.namespace)
		} else {
			route.Reasons = append(route.Reasons, fmt.Sprintf("namespace %q holds %d bytes of WAF configuration, over its quota of %d, and this route is among its longest", e.namespace, e.used, quota))
			snap.QuotaEvicted = append(snap.QuotaEvicted, e.namespace)
		}
		hadRoom := route.WAF != nil && route.WAF.WaitingRoom != nil
		giveUp(&route)
		route.Notes = slices.DeleteFunc(slices.Clone(route.Notes), func(n string) bool { return strings.HasPrefix(n, roomSetNote) })
		if hadRoom && !slices.Contains(route.Notes, roomsBudgetNote) {
			route.Notes = append(route.Notes, roomsBudgetNote)
		}
		snap.Routes[e.route] = route
		for li := range gw.Listeners {
			for ri := range gw.Listeners[li].Routes {
				if r := &gw.Listeners[li].Routes[ri]; r.Name == e.route {
					if route.State == Unavailable {
						r.Unavailable, r.WAFConfig, r.Access = true, "", nil
					} else {
						r.WAFConfig, r.KeepWAF = uninspectedText(route.WAF), true
					}
				}
			}
		}
	}

	if in.Challenge != nil {
		c, problem := challenge(in, gwRef)
		gw.Challenge, snap.ChallengeProblem = c, problem
	}
	snap.WAFPolicies = contributing(in.Policies, snap.Routes, func(r Route) []policy.ObjectRef { return r.Contributors })
	snap.AccessPolicies = contributing(in.Access, snap.Routes, func(r Route) []policy.ObjectRef { return r.AccessContributors })

	res, err := envoycfg.Generate(gw)
	if err != nil {
		return nil, err
	}
	snap.Resources = res
	// The configuration texts are part of the route tables, so the version
	// already covers what the module receives.
	snap.Version, snap.Versions, err = version(snap)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// TypeVersions are the versions of a snapshot's resources, kind by kind. Each
// covers its kind alone: what is unchanged keeps its version, and the proxies
// are not sent it again.
type TypeVersions struct {
	Listeners, Routes, Clusters, Endpoints, Secrets string
	// Extensions: the filter configurations delivered apart (ECDS).
	Extensions string
}

func contributing[S any](ps []policy.Policy[S], routes map[string]Route, of func(Route) []policy.ObjectRef) map[policy.ObjectRef]S {
	used := map[policy.ObjectRef]bool{}
	for _, r := range routes {
		for _, ref := range of(r) {
			used[ref] = true
		}
	}
	out := make(map[policy.ObjectRef]S, len(used))
	for _, p := range ps {
		if ref := p.Meta.Ref(); used[ref] {
			out[ref] = p.Spec
		}
	}
	return out
}

// skipContext takes the context layer off a route whose definition cannot be
// had, or that the module would not load, and says why. What cannot be judged
// is let through and reported, by the project's rule: the route's other layers
// go on as they were. Anything that says nothing of the definition, such as the
// API server being down, is for the caller to find through Unsettled, and fails
// the build before this result is used.
func skipContext(eff policy.Effective[policy.WAFSpec], defs dataplane.Definitions) (policy.Effective[policy.WAFSpec], string, string) {
	s := eff.Spec
	if len(eff.Invalid) != 0 || (s.Context != policy.ContextRecord && s.Context != policy.ContextBlock) {
		return eff, "", ""
	}
	reason, kind := "", dataplane.SkipUnavailable
	switch {
	case s.Definition == nil:
		reason = "the context layer is on without an interface definition"
	case defs == nil:
		reason = "interface definitions are not available here"
	default:
		_, err := defs.Resolve(s.Definition.Ref)
		if err == nil {
			return eff, "", ""
		}
		reason = err.Error()
		var p *dataplane.DefinitionProblem
		if errors.As(err, &p) {
			reason = p.Reason
			if p.Skip != "" {
				kind = p.Skip
			}
		}
	}
	eff.Relaxations = append(slices.Clone(eff.Relaxations), policy.Relaxation{Field: "context", From: s.Context.String(), To: policy.ContextOff.String(), Against: policy.AgainstDefaults})
	eff.Spec.Context, eff.Spec.Definition, eff.Spec.UnknownParameters = policy.ContextOff, nil, policy.UnknownUnset
	return eff, reason, kind
}

// rejects says the route is set to refuse rather than go unchecked: the
// sensitive route of the project's rule on what cannot be judged. It is the
// effective setting, so a Gateway or namespace policy's counts for every route
// below it. Only what could be read of the policies counts: a policy itself
// rejected says nothing, even over an unrelated field.
func rejects(s policy.WAFSpec) bool { return s.ContextOnFailure == policy.ContextFailureReject }

// giveUp takes inspection off a route, or closes it if it is set to refuse.
func giveUp(route *Route) {
	forgetSkip(route)
	if rejects(route.Spec) {
		route.WAF, route.State, route.Rejected = nil, Unavailable, true
		return
	}
	route.WAF, route.State = noPolicy(route.WAF.MaxBodyBytes, route.Owner), Uninspected
}

// noPolicy is the WAF side of a route with no usable configuration.
func noPolicy(maxBody int64, owner policy.ObjectRef) *dataplane.RouteWAF {
	return &dataplane.RouteWAF{NoPolicy: true, MaxBodyBytes: maxBody, RouteNamespace: owner.Namespace, RouteName: owner.Name}
}

// forgetSkip drops what says a route runs without just the context layer, once
// it does not run at all or runs without any inspection.
func forgetSkip(route *Route) {
	route.ContextSkipped = ""
	route.Notes = slices.DeleteFunc(slices.Clone(route.Notes), func(n string) bool { return strings.HasPrefix(n, contextSkipNote) })
	route.Relaxations = withoutContextSkip(route.Relaxations)
}

// MaxWaitingRooms is how many routes of a Gateway may have a waiting room,
// the most rooms a proxy keeps (the module's MAX_ROOMS); beyond it the module
// would let the extra routes through unseen in their status.
// MaxWaitingRoomsPerNamespace keeps one namespace from taking them all.
const (
	MaxWaitingRooms             = 256
	MaxWaitingRoomsPerNamespace = 64
)

// roomClaim is a route's claim to a waiting room: by the route (namespace
// and name, as the module names rooms, so a route on several listeners is
// one claim), held when it had a room in the snapshot before.
type roomClaim struct {
	key, namespace string
	order          int
	held           bool
}

const (
	roomsTakenNote          = "the waiting room is not applied: the gateway's waiting rooms are all taken"
	namespaceRoomsTakenNote = "the waiting room is not applied: this namespace's share of the gateway's waiting rooms is taken"
	roomsBudgetNote         = "the waiting room is not applied: the route gave way to the gateway's WAF configuration budget"
	roomsRefitNote          = "the waiting room is not applied: with it the route was over the gateway's WAF configuration budget when the rooms were handed out; it fits without it"
	roomsUnlistedNote       = "the waiting room is not applied: the route is on no listener of the gateway"
	// roomSetNote starts the notes of a room applied, which go if the
	// route is evicted after all.
	roomSetNote = "the waiting room is set, but"
)

// evictedRoutes are the routes a plan evicts, by name.
func evictedRoutes(plan []budgetEviction) map[string]bool {
	out := make(map[string]bool, len(plan))
	for _, e := range plan {
		out[e.route] = true
	}
	return out
}

// roomsBefore is what allocateGatewayRooms changes, to hand the rooms out
// again from the start.
type roomsBefore struct {
	routes map[string]Route
	rooms  map[string]*dataplane.WaitingRoom
	texts  [][]string
}

func keepRooms(snap *Snapshot, gw envoycfg.Gateway) roomsBefore {
	out := roomsBefore{routes: map[string]Route{}, rooms: map[string]*dataplane.WaitingRoom{}}
	for name, r := range snap.Routes {
		r.Notes, r.Reasons = slices.Clone(r.Notes), slices.Clone(r.Reasons)
		out.routes[name] = r
		if r.WAF != nil {
			out.rooms[name] = r.WAF.WaitingRoom
		}
	}
	for _, l := range gw.Listeners {
		texts := make([]string, len(l.Routes))
		for i, r := range l.Routes {
			texts[i] = r.WAFConfig
		}
		out.texts = append(out.texts, texts)
	}
	return out
}

func (b roomsBefore) restore(snap *Snapshot, gw *envoycfg.Gateway) {
	for name, r := range b.routes {
		r.Notes, r.Reasons = slices.Clone(r.Notes), slices.Clone(r.Reasons)
		if r.WAF != nil {
			// The configuration itself is shared, and was changed in place.
			r.WAF.WaitingRoom = b.rooms[name]
		}
		snap.Routes[name] = r
	}
	for li := range gw.Listeners {
		for ri := range gw.Listeners[li].Routes {
			gw.Listeners[li].Routes[ri].WAFConfig = b.texts[li][ri]
		}
	}
}

// allocateGatewayRooms hands out the gateway's waiting rooms once every route
// is decided or closed: only routes that still have a room in their
// configuration ask for one, so a route closed (a broken access policy, say)
// takes no place from another, and nor do those in evicted (given way to
// the WAF budget). Over every route at once, not in the order routes are
// built (listeners by port), so a new route on a lower port takes no older
// route's room. A route refused has its room taken off its configuration,
// which only shortens it. Reports the routes given one, by name.
func allocateGatewayRooms(snap *Snapshot, gw *envoycfg.Gateway, in Input, evicted map[string]bool) map[string]bool {
	claims := map[string]roomClaim{}
	for _, l := range gw.Listeners {
		for _, r := range l.Routes {
			route, ok := snap.Routes[r.Name]
			if !ok || evicted[r.Name] || route.State == Unavailable || route.WAF == nil || route.WAF.WaitingRoom == nil {
				continue
			}
			key := route.WAF.RouteNamespace + "/" + route.WAF.RouteName
			c, seen := claims[key]
			if !seen || r.Order < c.order {
				c = roomClaim{key: key, namespace: route.WAF.RouteNamespace, order: r.Order, held: in.HeldRooms[RoomHash(key)]}
			}
			claims[key] = c
		}
	}
	rooms := allocateRooms(claims)
	granted := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(snap.Routes)) {
		route := snap.Routes[name]
		if route.State == Unavailable || route.WAF == nil || route.WAF.WaitingRoom == nil {
			continue
		}
		why, claimed := rooms[route.WAF.RouteNamespace+"/"+route.WAF.RouteName]
		switch {
		case claimed:
		case evicted[name]:
			// Said again once the plan that applies is known: given way,
			// or fitting only without the room.
			why = roomsBudgetNote
		default:
			// No claim, no room: only one with a room may keep it.
			why = roomsUnlistedNote
		}
		if why != "" {
			route.WAF.WaitingRoom = nil
			route.Notes = append(route.Notes, why)
			text, err := dataplane.RouteText(route.WAF)
			if err != nil {
				// Only shorter than a text that was written: not expected.
				route.Reasons = append(route.Reasons, err.Error())
				giveUp(&route)
				text = uninspectedText(route.WAF)
			}
			for li := range gw.Listeners {
				for ri := range gw.Listeners[li].Routes {
					if r := &gw.Listeners[li].Routes[ri]; r.Name == name && !r.Unavailable {
						r.WAFConfig = text
					}
				}
			}
			snap.Routes[name] = route
			continue
		}
		// The waiting room signs its tickets with the same keys: without
		// them it lets everyone through (counted), which the owner should
		// read here rather than in its metrics.
		if in.ChallengeKeyFile == "" {
			route.Notes = append(route.Notes, "the waiting room is set, but this gateway has no keys to sign its tickets with (yet; list the gateway in challenge.gateways): everyone is let through and counted under waiting-room-no-key")
		}
		if in.ProxiesSpread {
			route.Notes = append(route.Notes, spreadNote)
		}
		granted[name] = true
		snap.Routes[name] = route
	}
	return granted
}

// RoomHash names a route (namespace/name) among the rooms held, as the
// control plane keeps them (controller.RoomHolds): the first 8 bytes of its
// SHA-256, in hex.
func RoomHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// allocateRooms gives each claim a room or a reason. Rooms already held come
// first, so that one is never taken from a route in use; then by age (the
// route's creation, then namespace and name), as Gateway API ranks routes.
// The reasons hold no numbers: how many rooms other tenants have is theirs.
func allocateRooms(claims map[string]roomClaim) map[string]string {
	list := slices.Collect(maps.Values(claims))
	slices.SortFunc(list, func(a, b roomClaim) int {
		if a.held != b.held {
			if a.held {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.order, b.order); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	out := make(map[string]string, len(list))
	total, perNamespace := 0, map[string]int{}
	for _, c := range list {
		switch {
		case perNamespace[c.namespace] >= MaxWaitingRoomsPerNamespace:
			out[c.key] = namespaceRoomsTakenNote
		case total >= MaxWaitingRooms:
			out[c.key] = roomsTakenNote
		default:
			out[c.key] = ""
			total++
			perNamespace[c.namespace]++
		}
	}
	return out
}

// HeldRooms are the routes that have a waiting room in s, by RoomHash: the
// next build keeps theirs first (Input.HeldRooms).
func HeldRooms(s *Snapshot) map[string]bool {
	if s == nil {
		return nil
	}
	out := map[string]bool{}
	for _, r := range s.Routes {
		if r.State != Unavailable && r.WAF != nil && r.WAF.WaitingRoom != nil {
			out[RoomHash(r.WAF.RouteNamespace+"/"+r.WAF.RouteName)] = true
		}
	}
	return out
}

const spreadNote = "the waiting room is set, but this gateway runs more than one proxy (or autoscales) and its Service has no session affinity: a visitor sent to another proxy loses their place and queues again. Set service.sessionAffinity to ClientIP (the class's parameters or the install's gateway.service), or run one proxy"

const contextSkipNote = "the context layer is skipped here: "

// withoutContextSkip removes what skipContext added.
func withoutContextSkip(r []policy.Relaxation) []policy.Relaxation {
	return slices.DeleteFunc(slices.Clone(r), func(x policy.Relaxation) bool {
		return x.Field == "context" && x.Against == policy.AgainstDefaults && x.To == policy.ContextOff.String()
	})
}

// uninspectedText is the configuration of a route with no usable one: "mode
// off", which the module counts as no-route-policy and not as a route set Off,
// with a body limit asked for and what names the route in its events.
func uninspectedText(w *dataplane.RouteWAF) string {
	text, err := dataplane.RouteText(w)
	if err != nil {
		return ""
	}
	return text
}

// decide works out one route's WAF configuration.
func decide(eff policy.Effective[policy.WAFSpec], defs dataplane.Definitions) Route {
	out := Route{Owner: eff.Attachment.Route, Relaxations: eff.Relaxations, Origins: eff.Origins, Contributors: contributors(eff)}
	if len(eff.Invalid) == 0 {
		out.Spec = eff.Spec
	}

	var waf *dataplane.RouteWAF
	usable := len(eff.Invalid) == 0
	for _, msg := range eff.Invalid {
		out.Reasons = append(out.Reasons, "the merged policy is not valid: "+msg)
	}
	if usable {
		var err error
		if waf, err = dataplane.FromPolicy(eff.Spec, defs); err != nil {
			usable = false
			out.Reasons = append(out.Reasons, err.Error())
		}
	}
	for _, ref := range eff.NotApplied {
		out.Reasons = append(out.Reasons, "policy "+nameFor(ref, out.Owner)+" was not applied")
	}

	switch {
	case usable && len(eff.NotApplied) == 0:
		out.WAF, out.State = waf, Applied
	case usable:
		out.WAF, out.State = waf, Degraded
	case rejects(eff.Spec):
		// As far as the merge can be read: an invalid merge still has the
		// setting; a policy rejected on its own does not count.
		out.State, out.Rejected = Unavailable, true
	default:
		// The limit an invalid merge still names is kept when it can be: each
		// policy's was checked on its own.
		out.WAF, out.State = noPolicy(0, out.Owner), Uninspected
		if m := eff.Spec.MaxBodyBytes; m > 0 && m <= policy.HardMaxBodyBytes {
			out.WAF.MaxBodyBytes = m
		}
	}
	return out
}

// restrict adds a route's access policy to its WAF side. Any problem with
// the access policy makes the route unavailable: falling back to a less
// specific layer would drop deny entries its owner asked for.
func restrict(route *Route, eff policy.Effective[policy.AccessSpec]) {
	route.AccessRelaxations, route.AccessOrigins = eff.Relaxations, eff.Origins
	route.AccessContributors = contributors(eff)
	if eff.Source != nil {
		src := eff.Source.Ref()
		route.AccessSource = &src
	}
	failed := false
	for _, msg := range eff.Invalid {
		failed = true
		route.Reasons = append(route.Reasons, "the merged access policy is not valid: "+msg)
	}
	for _, ref := range eff.NotApplied {
		failed = true
		route.Reasons = append(route.Reasons, "access policy "+nameFor(ref, route.Owner)+" was not applied")
	}
	if failed {
		route.WAF, route.State = nil, Unavailable
		return
	}
	route.Access = eff.Spec
}

// nameFor names a policy in a route's reasons, which its owner reads: a
// policy of another namespace, such as the Gateway owner's, is named by its
// namespace only.
func nameFor(ref, owner policy.ObjectRef) string {
	if ref.Namespace == owner.Namespace {
		return ref.String()
	}
	return "of namespace " + ref.Namespace
}

// deferredAccess is a route's rules as the budget counts them, before its
// lists are made.
func deferredAccess(s policy.AccessSpec) *envoycfg.Access {
	if !s.Restricts() {
		return nil
	}
	return &envoycfg.Access{Deferred: true, Counted: s.Entries()}
}

// toAccess converts the resolved lists, which are canonical by now.
func toAccess(s policy.AccessSpec) *envoycfg.Access {
	if !s.Restricts() {
		return nil
	}
	parse := func(list []string) []netip.Prefix {
		if list == nil {
			return nil
		}
		out := make([]netip.Prefix, 0, len(list))
		for _, e := range list {
			// An entry that does not parse is kept as the zero prefix, which
			// the generator refuses, rather than dropped.
			p, _ := netip.ParsePrefix(e)
			out = append(out, p)
		}
		return out
	}
	return &envoycfg.Access{Allow: parse(s.Allow), Deny: parse(s.DenyList()), Counted: s.Entries()}
}

// version hashes everything a data plane would receive, as a whole and kind
// by kind. The whole is the kinds' versions in turn.
func version(s *Snapshot) (string, TypeVersions, error) {
	opts := proto.MarshalOptions{Deterministic: true}
	digest := func(write func(h hash.Hash, writeBytes func([]byte)) error) (string, error) {
		h := sha256.New()
		writeBytes := func(b []byte) {
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], uint64(len(b)))
			h.Write(n[:])
			h.Write(b)
		}
		if err := write(h, writeBytes); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	messages := func(ms []proto.Message) func(hash.Hash, func([]byte)) error {
		return func(_ hash.Hash, writeBytes func([]byte)) error {
			for _, m := range ms {
				b, err := opts.Marshal(m)
				if err != nil {
					return err
				}
				writeBytes(b)
			}
			return nil
		}
	}
	var v TypeVersions
	var err error
	if v.Listeners, err = digest(messages(asMessages(s.Resources.Listeners))); err != nil {
		return "", v, err
	}
	// The WAF side of each route goes with the route tables, where its text
	// is, field by field as well.
	v.Routes, err = digest(func(h hash.Hash, writeBytes func([]byte)) error {
		if err := messages(asMessages(s.Resources.Routes))(h, writeBytes); err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(s.Routes)) {
			writeBytes([]byte(name))
			writeWAF(h, s.Routes[name].WAF, writeBytes)
		}
		return nil
	})
	if err != nil {
		return "", v, err
	}
	if v.Clusters, err = digest(messages(asMessages(s.Resources.Clusters))); err != nil {
		return "", v, err
	}
	// The endpoints' version follows the clusters' as well. Envoy keeps a
	// changed EDS cluster warming, and the old one serving, until endpoints
	// are sent for it, and holds back further cluster updates meanwhile; the
	// cache sends none of a version the proxy has. A cluster changing alone,
	// such as a backend's CA or server name, would then never take effect,
	// and the old CA stay trusted, until the proxy restarts.
	v.Endpoints, err = digest(func(h hash.Hash, writeBytes func([]byte)) error {
		writeBytes([]byte(v.Clusters))
		return messages(asMessages(s.Resources.Endpoints))(h, writeBytes)
	})
	if err != nil {
		return "", v, err
	}
	// A renewed certificate must change the version, or it would not be
	// delivered. The digest does not reveal the key.
	if v.Secrets, err = digest(messages(asMessages(s.Resources.Secrets))); err != nil {
		return "", v, err
	}
	if v.Extensions, err = digest(messages(asMessages(s.Resources.Extensions))); err != nil {
		return "", v, err
	}
	whole, err := digest(func(_ hash.Hash, writeBytes func([]byte)) error {
		for _, x := range []string{v.Listeners, v.Routes, v.Clusters, v.Endpoints, v.Secrets, v.Extensions} {
			writeBytes([]byte(x))
		}
		return nil
	})
	return whole, v, err
}

func asMessages[M proto.Message](ms []M) []proto.Message {
	out := make([]proto.Message, len(ms))
	for i, m := range ms {
		out[i] = m
	}
	return out
}

// writeWAF feeds a route's WAF configuration to the hash field by field.
// Every field must be listed here: one left out would let a change to it go
// undelivered. TestVersionCoversEveryField guards that.
func writeWAF(h hash.Hash, w *dataplane.RouteWAF, writeBytes func([]byte)) {
	num := func(v int64) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(v))
		h.Write(n[:])
	}
	flag := func(b bool) {
		if b {
			num(1)
		} else {
			num(0)
		}
	}
	flag(w != nil)
	if w == nil {
		return
	}
	writeBytes([]byte(w.RouteNamespace))
	writeBytes([]byte(w.RouteName))
	flag(w.NoPolicy)
	flag(w.DenyOnEngineError)
	num(w.MaxBodyBytes)
	num(w.InspectBodyBytes)
	flag(w.WaitingRoom != nil)
	if wr := w.WaitingRoom; wr != nil {
		num(wr.ActiveUsers)
		num(wr.Share)
		num(wr.IdleSeconds)
	}
	flag(w.Engine != nil)
	if w.Engine == nil {
		return
	}
	num(int64(w.Engine.Mode))
	num(int64(w.Engine.TruncatedBody))
	num(int64(w.Engine.Semantic))
	flag(w.Engine.GRPCHeadersOnly)
	num(int64(len(w.Engine.Variables)))
	for _, v := range w.Engine.Variables {
		writeBytes([]byte(v.Name))
		writeBytes([]byte(v.Value))
	}
	num(int64(len(w.Engine.ExcludedRules)))
	for _, r := range w.Engine.ExcludedRules {
		num(r.First)
		num(r.Last)
	}
	num(int64(len(w.Engine.ExcludedTargets)))
	for _, t := range w.Engine.ExcludedTargets {
		num(t.Rules.First)
		num(t.Rules.Last)
		writeBytes([]byte(t.Target))
	}
	num(int64(len(w.Engine.SemanticExclusions)))
	for _, x := range w.Engine.SemanticExclusions {
		writeBytes([]byte(x.Kind))
		writeBytes([]byte(x.Target))
	}
	writeBytes([]byte(w.Engine.ContextSkipped))
	flag(w.Engine.BlockUnparsed)
	flag(w.Engine.BlockMalformed)
	flag(w.Engine.BlockAmbiguousType)
	flag(w.Engine.BlockTooManyArguments)
	flag(w.Engine.BlockEncoded)
	flag(w.Engine.RawScanOff)
	flag(w.Engine.Context != nil)
	if c := w.Engine.Context; c != nil {
		flag(c.Block)
		writeBytes([]byte(c.Path))
		writeBytes([]byte(c.SHA256))
		writeBytes([]byte(c.Base))
		writeBytes([]byte(c.Unknown))
	}
	flag(w.Engine.Behavior != nil)
	if b := w.Engine.Behavior; b != nil {
		threshold := func(t *dataplane.BehaviorThreshold) {
			flag(t != nil)
			if t != nil {
				num(t.Limit)
				writeBytes([]byte(t.Act))
				num(t.BanSeconds)
			}
		}
		threshold(b.Score)
		threshold(b.Scan)
		threshold(b.Enumeration)
		flag(b.Login != nil)
		if l := b.Login; l != nil {
			threshold(&l.BehaviorThreshold)
			writeBytes([]byte(l.Method))
			writeBytes([]byte(l.Path))
			num(int64(len(l.Statuses)))
			for _, st := range l.Statuses {
				num(int64(st))
			}
		}
		num(int64(len(b.Rate)))
		for _, r := range b.Rate {
			for _, f := range []string{r.Name, r.Per, r.Match, r.Path, r.Methods} {
				writeBytes([]byte(f))
			}
			num(r.Window)
			threshold(&r.BehaviorThreshold)
		}
		num(int64(len(b.Exempt)))
		for _, x := range b.Exempt {
			writeBytes([]byte(x))
		}
	}
}

// Store keeps the snapshot in effect for each gateway.
type Store struct {
	mu      sync.Mutex
	current map[string]*Snapshot
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{current: map[string]*Snapshot{}} }

// Update builds a snapshot from new input and puts it into effect.
//
// On failure nothing changes: the snapshot already in effect, which may be
// nil, is returned together with the error, so the data plane keeps running
// on the last configuration that was good.
func (s *Store) Update(in Input) (snap *Snapshot, changed bool, err error) {
	// Outside the lock: a build may read the API server and run a tool, and
	// neither readers nor other gateways wait for that. One gateway's updates
	// do not overlap: a work queue never runs one key twice at once, and file
	// mode has one loop.
	next, err := Build(in)
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.current[in.Gateway.Name]
	if err != nil {
		return prev, false, err
	}
	// Stored even when the version is unchanged: the states and reasons of
	// its routes are not part of the version and may have changed.
	s.current[in.Gateway.Name] = next
	return next, prev == nil || prev.Version != next.Version, nil
}

// Get returns the snapshot in effect for a gateway, or nil.
func (s *Store) Get(gateway string) *Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current[gateway]
}

// All returns every snapshot in effect, in gateway order.
func (s *Store) All() []*Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.current))
	for name := range s.current {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]*Snapshot, 0, len(names))
	for _, name := range names {
		out = append(out, s.current[name])
	}
	return out
}

// Delete forgets a gateway that no longer exists.
func (s *Store) Delete(gateway string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.current, gateway)
}

// MaxGatewayWAFText bounds the WAF configuration texts of one gateway's
// routes together, counted once per listener a route is on.
const MaxGatewayWAFText = 32 << 20

// DefaultNamespaceWAFQuota is what one namespace's routes may hold of the
// gateway's WAF configuration, as billed. An eighth of MaxGatewayWAFText, so eight
// namespaces at full quota fit on one port with no exclusions at the Gateway. The
// total counts real bytes: a route on two ports holds twice what it is billed, and
// the Gateway's exclusions add to every route unbilled, so fewer fit then. It holds
// about 8,000 routes of the 500 bytes a policy without exclusions takes, past the
// limit on a Gateway's routes, or 64 of the longest the module accepts.
const DefaultNamespaceWAFQuota = 4 << 20

// ValidNamespaceWAFQuota says whether a quota can be set: at least one route of
// the longest kind, at most the total.
func ValidNamespaceWAFQuota(q int) bool {
	return q >= envoycfg.MaxWAFText && q <= MaxGatewayWAFText
}

// budgetRoute is a route that can give way: one being inspected. A route set
// to Off holds next to nothing and is as asked for.
type budgetRoute struct {
	name, namespace string
	// billed is what its namespace is charged: once, however many listeners it
	// is on, and without what the Gateway's own policy adds to every route,
	// which the namespace did not write. A namespace-level policy is charged:
	// it is the tenant's, and free it would multiply over routes past any quota.
	billed int
	// text is what the proxies hold for it, per listener, and left what remains
	// of that if it gives way.
	text, left int
}

// budgetEviction is a route that gives way, and what its namespace held then.
type budgetEviction struct {
	route, namespace string
	used             int
	// overTotal: it gave way to the gateway's total, not to its own quota.
	overTotal bool
}

// budgetRoutes lists the candidates, with held counting what is not one.
func budgetRoutes(gw envoycfg.Gateway, routes map[string]Route, in Input) budgetInput {
	text := map[string]int{}
	first := map[string]int{}
	out := budgetInput{}
	for _, l := range gw.Listeners {
		for _, r := range l.Routes {
			text[r.Name] += len(r.WAFConfig)
			first[r.Name] = len(r.WAFConfig)
		}
	}
	system := gatewayLayer(in.Policies)
	for _, name := range slices.Sorted(maps.Keys(text)) {
		route := routes[name]
		if route.WAF == nil || route.WAF.Engine == nil {
			out.held += text[name]
			continue
		}
		copies := 1
		if first[name] > 0 {
			copies = text[name] / first[name]
		}
		out.routes = append(out.routes, budgetRoute{
			name: name, namespace: route.Owner.Namespace,
			billed: billedBytes(route, first[name], system, in.Definitions),
			text:   text[name], left: copies * len(uninspectedText(noPolicy(route.WAF.MaxBodyBytes, route.Owner))),
		})
	}
	return out
}

type budgetInput struct {
	routes []budgetRoute
	held   int
}

// gatewayLayer is what Gateway-level policies exclude, by policy.
func gatewayLayer(ps []policy.Policy[policy.WAFSpec]) map[policy.ObjectRef]policy.WAFSpec {
	out := map[policy.ObjectRef]policy.WAFSpec{}
	for _, p := range ps {
		if p.Meta.Target.Scope == policy.ScopeGateway {
			out[p.Meta.Ref()] = p.Spec
		}
	}
	return out
}

// billedBytes is the route's text without the exclusions of Gateway-level
// policies among those it was merged from.
func billedBytes(route Route, text int, system map[policy.ObjectRef]policy.WAFSpec, defs dataplane.Definitions) int {
	s := route.Spec
	found := false
	for _, ref := range route.Contributors {
		g, ok := system[ref]
		if !ok || (len(g.ExcludedRules) == 0 && len(g.ExcludedTargets) == 0 && len(g.ExcludedSemantic) == 0) {
			continue
		}
		found = true
		s.ExcludedRules = slices.DeleteFunc(slices.Clone(s.ExcludedRules), func(id int64) bool { return slices.Contains(g.ExcludedRules, id) })
		s.ExcludedTargets = slices.DeleteFunc(slices.Clone(s.ExcludedTargets), func(t policy.ExcludedTarget) bool {
			return slices.ContainsFunc(g.ExcludedTargets, func(o policy.ExcludedTarget) bool { return o.Rule == t.Rule && strings.EqualFold(o.Target, t.Target) })
		})
		s.ExcludedSemantic = slices.DeleteFunc(slices.Clone(s.ExcludedSemantic), func(t policy.SemanticExclusion) bool {
			return slices.ContainsFunc(g.ExcludedSemantic, func(o policy.SemanticExclusion) bool {
				return o.Kind == t.Kind && strings.EqualFold(o.Target, t.Target)
			})
		})
	}
	if !found {
		return text
	}
	w, err := dataplane.FromPolicy(s, defs)
	if err != nil {
		return text
	}
	// The route's own identity, without which rate rules cannot be written.
	w.RouteNamespace, w.RouteName = route.WAF.RouteNamespace, route.WAF.RouteName
	without, err := dataplane.RouteText(w)
	if err != nil || len(without) > text {
		return text
	}
	return len(without)
}

// planBudget picks the routes that give way, in two steps.
//
// A namespace over its quota loses its own longest routes until it is within
// it. This looks at nothing but that namespace, so no tenant's writing can
// reach another's routes here.
//
// Only if the gateway's total is still exceeded, with every namespace within
// its quota, does the namespace holding the most real bytes lose its longest
// route, again and again: whoever holds the space pays first, billed or not. This
// is the one place where what one tenant holds can cost another: it takes quotas,
// ports and Gateway exclusions that together exceed the total, which is for
// whoever sets them to avoid, and it is reported apart.
//
// Ties go by name, so that every replica picks the same routes.
func planBudget(in budgetInput, total, quota int) []budgetEviction {
	byNamespace := map[string][]budgetRoute{}
	used, real := map[string]int{}, map[string]int{}
	held := in.held
	for _, r := range in.routes {
		byNamespace[r.namespace] = append(byNamespace[r.namespace], r)
		used[r.namespace] += r.billed
		real[r.namespace] += r.text
		held += r.text
	}
	namespaces := slices.Sorted(maps.Keys(byNamespace))
	// Longest last, to be taken from the end.
	for _, ns := range namespaces {
		slices.SortFunc(byNamespace[ns], func(a, b budgetRoute) int {
			if c := cmp.Compare(a.billed, b.billed); c != 0 {
				return c
			}
			return strings.Compare(b.name, a.name)
		})
	}
	var out []budgetEviction
	evict := func(ns string, overTotal bool) {
		rs := byNamespace[ns]
		r := rs[len(rs)-1]
		byNamespace[ns] = rs[:len(rs)-1]
		reported := used[ns]
		if overTotal {
			reported = real[ns]
		}
		out = append(out, budgetEviction{route: r.name, namespace: ns, used: reported, overTotal: overTotal})
		used[ns] -= r.billed
		real[ns] -= r.text - r.left
		held -= r.text - r.left
	}
	for _, ns := range namespaces {
		for used[ns] > quota && len(byNamespace[ns]) > 0 {
			evict(ns, false)
		}
	}
	if held > total {
		// By what is really held from here on.
		for _, ns := range namespaces {
			slices.SortFunc(byNamespace[ns], func(a, b budgetRoute) int {
				if c := cmp.Compare(a.text, b.text); c != 0 {
					return c
				}
				return strings.Compare(b.name, a.name)
			})
		}
	}
	for held > total {
		top := ""
		for _, ns := range namespaces {
			if len(byNamespace[ns]) > 0 && (top == "" || real[ns] > real[top]) {
				top = ns
			}
		}
		if top == "" {
			break
		}
		evict(top, true)
	}
	return out
}

// challenge is the challenge service with the WAF configuration of its
// routes: that of the Gateway's system policy alone. No namespace or route
// policy is passed in, so none can reach these routes, which belong to no
// one's namespace. Behaviour settings are never part of it, so the routes
// are inspected but never challenged themselves.
func challenge(in Input, gw policy.ObjectRef) (*envoycfg.Challenge, string) {
	if gw.Name == "" {
		return nil, "the gateway has no routes"
	}
	var system []policy.Policy[policy.WAFSpec]
	for _, p := range in.Policies {
		if p.Meta.Target.Scope == policy.ScopeGateway {
			// An interface definition describes the site, not the
			// challenge's own paths: checked against it, every challenge
			// request would be unknown.
			p.Spec.Context, p.Spec.Definition, p.Spec.UnknownParameters = policy.ContextOff, nil, policy.UnknownUnset
			// As said above: the challenge's own routes are never challenged,
			// limited or banned, and rate rules would need a route identity
			// these routes do not have, which would drop the routes altogether.
			p.Spec.Behavior = nil
			system = append(system, p)
		}
	}
	att := policy.Attachment{Route: policy.ObjectRef{Namespace: gw.Namespace, Name: "mxwaf-challenge"}, Gateway: gw}
	effs, _ := policy.ResolveFrom(in.Platform, system, []policy.Attachment{att})
	if len(effs) != 1 {
		return nil, "the system policy could not be resolved for the challenge routes"
	}
	// As for the Gateway's own routes: a rejected system policy leaves the
	// built-in defaults (degraded, said so), and only no usable
	// configuration at all leaves the routes out rather than uninspected.
	route := decide(effs[0], nil)
	if route.State == Uninspected || route.State == Unavailable {
		return nil, "no usable WAF configuration: " + strings.Join(route.Reasons, "; ")
	}
	text, err := dataplane.RouteText(route.WAF)
	if err != nil {
		return nil, "the system policy cannot be written for the challenge routes"
	}
	problem := ""
	if route.State == Degraded {
		problem = "degraded: " + strings.Join(route.Reasons, "; ")
	}
	return &envoycfg.Challenge{Host: in.Challenge.Host, Port: in.Challenge.Port, WAFConfig: text, TLS: in.Challenge.TLS}, problem
}

// contributors are the policies an effective result was merged from.
func contributors[S any](eff policy.Effective[S]) []policy.ObjectRef {
	var out []policy.ObjectRef
	if eff.Source != nil {
		out = append(out, eff.Source.Ref())
	}
	for _, m := range eff.Shadowed {
		out = append(out, m.Ref())
	}
	return out
}
