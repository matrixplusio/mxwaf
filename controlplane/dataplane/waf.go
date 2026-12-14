// Package dataplane turns an effective policy into what is delivered to the
// data plane for one route: the part the Envoy module enforces and the part
// the rule engine receives. It defines content, not encoding.
package dataplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// EngineMode is the engine's own mode. There is no "off": a route that is not
// inspected never reaches the engine, so "not called" and "called but told to
// ignore" cannot be confused.
type EngineMode int

const (
	EngineObserve EngineMode = iota + 1
	EngineBlock
)

// TruncatedBody is what the engine does with a body the module cut at the
// inspection limit.
type TruncatedBody int

const (
	TruncatedBlock TruncatedBody = iota + 1
	TruncatedInspectPrefix
)

// Variable is a transaction variable set before the rules run. The name has
// no "tx." prefix.
type Variable struct {
	Name  string
	Value string
}

// RuleRange is an inclusive range of rule ids; a single rule has First == Last.
type RuleRange struct {
	First int64
	Last  int64
}

// TargetExclusion keeps the rules in Rules from reading Target, which is
// "COLLECTION:name".
type TargetExclusion struct {
	Rules  RuleRange
	Target string
}

// SemanticExclusion keeps semantic findings of Kind on Target from
// blocking.
type SemanticExclusion struct {
	Kind, Target string
}

// EnginePolicy is the rule engine's per-route input.
type EnginePolicy struct {
	Mode          EngineMode
	TruncatedBody TruncatedBody
	// GRPCHeadersOnly judges a gRPC request by its headers alone and lets
	// its messages through uninspected, reported as such. Only gRPC routes
	// set it; see ForGRPC.
	GRPCHeadersOnly bool
	Variables       []Variable
	ExcludedRules   []RuleRange
	// ExcludedTargets are sorted by rule, then target.
	ExcludedTargets []TargetExclusion
	// SemanticExclusions are sorted by kind, then target.
	SemanticExclusions []SemanticExclusion
	Semantic           Semantic
	// Context is the context layer's check, nil when it is off.
	Context *ContextCheck
	// ContextSkipped says why a route asking for the context layer goes
	// without it: one of the Skip values, or "" when it is not skipped.
	ContextSkipped string
	// What cannot be judged passes unless one of these sends it back.
	BlockUnparsed, BlockMalformed, BlockAmbiguousType, BlockTooManyArguments, BlockEncoded bool
	// RawScanOff leaves raw content unscanned where the body is not refused.
	RawScanOff bool
	// Behavior is the behaviour layer, nil when it is off.
	Behavior *BehaviorSettings
}

// BehaviorSettings is the behaviour layer on a route (behavior.md,
// section 6). At least one threshold is set.
type BehaviorSettings struct {
	Score, Scan, Enumeration *BehaviorThreshold
	Login                    *BehaviorLogin
	// Rate rules, sorted by name; only where the data plane takes them.
	Rate []BehaviorRate
	// Exempt are sorted networks, as address/length.
	Exempt []string
}

// BehaviorThreshold is a count and its action: "record", "challenge" or
// "ban", BanSeconds with the last.
type BehaviorThreshold struct {
	Limit      int64
	Act        string
	BanSeconds int64
}

// BehaviorRate is a rate rule: Per "address" or "network", Match "prefix"
// or "exact", Methods "*" or upper-case names joined by commas, Act one of
// those of BehaviorThreshold or "limit".
type BehaviorRate struct {
	Name, Per, Match, Path, Methods string
	Window                          int64
	BehaviorThreshold
}

// BehaviorLogin counts failed logins: Method and Path answered with one of
// Statuses, sorted.
type BehaviorLogin struct {
	Method, Path string
	Statuses     []int
	BehaviorThreshold
}

// How a skipped context layer is reported to the module.
const (
	SkipUnavailable = "unavailable"
	SkipRefused     = "refused"
	SkipNotChecked  = "not_checked"
)

// ContextCheck is the context layer on a route: an interface definition the
// module reads from Path, checked against SHA256 when it is given.
type ContextCheck struct {
	// Block lets a request that does not fit block on its own; otherwise
	// it is recorded.
	Block bool
	Path  string
	// SHA256 is lower-case hex, or empty when the file's digest is not known
	// to the control plane.
	SHA256  string
	Base    string
	Unknown string
}

// ResolvedDefinition is where an interface definition is on the gateway.
type ResolvedDefinition struct {
	Path, SHA256 string
}

// Definitions resolves a policy's definition reference, failing for one
// that is not available to the gateway.
type Definitions interface {
	Resolve(ref string) (ResolvedDefinition, error)
}

// DefinitionProblem is how a resolver whose details are not for everyone
// fails: route states and views are read by tenants, and the details may
// name the platform's objects. Reason alone is shown; the resolver logs
// the rest.
type DefinitionProblem struct {
	Reason string
	// Skip is one of the Skip values; "" reads as SkipUnavailable.
	Skip string
}

func (p *DefinitionProblem) Error() string { return p.Reason }

// OpenAPIProblem checks what the module checks first when it compiles a
// definition, returning what is wrong or "". The module refuses a whole
// route configuration over one definition, holding back every update of
// the gateway, so the plainest mistakes are caught before delivery and
// close the one route instead. It is not the module's whole check: a
// definition passing it may still be refused.
func OpenAPIProblem(data []byte) string {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return "not a JSON object"
	}
	var version string
	if err := json.Unmarshal(root["openapi"], &version); err != nil || !(strings.HasPrefix(version, "3.0.") || strings.HasPrefix(version, "3.1.")) {
		return "openapi is not 3.0.x or 3.1.x"
	}
	var paths map[string]json.RawMessage
	if raw, ok := root["paths"]; !ok || json.Unmarshal(raw, &paths) != nil || paths == nil {
		return "no paths object"
	}
	for p := range paths {
		if !strings.HasPrefix(p, "/") {
			return "a path does not start with /"
		}
	}
	return ""
}

// Semantic is what the module's semantic analysers do.
type Semantic int

const (
	SemanticOff Semantic = iota + 1
	SemanticRecord
	SemanticCombine
	SemanticBlock
)

// RouteWAF is everything the data plane needs for one route.
type RouteWAF struct {
	// Engine is nil when the route is not inspected. The module must count
	// the requests it lets through this way.
	Engine *EnginePolicy

	// The remaining fields are enforced by the module, around the engine.

	// RouteNamespace and RouteName say whose route this is, in its events; each
	// is left out if empty or not a name the module takes.
	RouteNamespace, RouteName string
	// NoPolicy: not inspected for want of a usable policy, as opposed to set Off,
	// so that the module counts it apart. Only with a nil Engine.
	NoPolicy bool
	// DenyOnEngineError rejects a request the engine failed on or timed out
	// for, instead of forwarding it.
	DenyOnEngineError bool
	// MaxBodyBytes: a longer request body is rejected outright; 0 is no limit.
	MaxBodyBytes int64
	// InspectBodyBytes: at most this much of the body is handed to the
	// engine. When the body is longer the module must tell the engine it was
	// cut; otherwise the unseen part leaves no trace.
	InspectBodyBytes int64
	// WaitingRoom, when on, limits how many are on the route at once.
	WaitingRoom *WaitingRoom
}

// WaitingRoom is a route's waiting room as the module takes it.
type WaitingRoom struct {
	// ActiveUsers is the route's number; Share is one proxy's part of it,
	// set once the number of proxies is known. Not written while 0.
	ActiveUsers, Share int64
	IdleSeconds        int64
}

// level is what a protection level means in rule-set terms.
type level struct {
	// paranoia selects how many tiers of rules run; higher tiers catch more
	// and misfire more.
	paranoia int
	// threshold is the anomaly score at which a request is blocked. A single
	// critical rule scores 5.
	threshold int
}

// levels is a product decision, not something the engine knows about: it
// only ever sees the resulting variables. Both variables are always sent, so
// the outcome does not depend on the rule set's own defaults.
var levels = map[policy.Level]level{
	policy.LevelRelaxed:  {paranoia: 1, threshold: 10},
	policy.LevelBalanced: {paranoia: 1, threshold: 5},
	policy.LevelStrict:   {paranoia: 2, threshold: 5},
}

// grpcContentTypes are the types a gRPC route forwards, gRPC's and
// gRPC-Web's (envoycfg's grpcContentTypeRE); the gateway answers anything
// else with 415 before the WAF sees it. gRPC-Web reaches the WAF as the
// browser sent it, ahead of Envoy's translation.
const grpcContentTypes = "|application/grpc| |application/grpc+proto|" +
	" |application/grpc-web| |application/grpc-web+proto|" +
	" |application/grpc-web-text| |application/grpc-web-text+proto|"

// ForGRPC adapts a route's WAF input to gRPC. The engine has no protobuf
// parser: left as is, every gRPC body would be blocked as unparsed, a
// client stream would be held until enough of it arrived, and the gRPC
// types are not in the rule set's accepted list. Headers and path are still
// inspected; the messages are not, which the module reports on every call.
// The input is not modified.
func ForGRPC(w *RouteWAF) *RouteWAF {
	out := *w
	if w.Engine == nil {
		return &out
	}
	e := *w.Engine
	e.GRPCHeadersOnly = true
	// An interface definition describes HTTP paths: every gRPC method would
	// be an unknown one, and answered 403.
	e.Context, e.ContextSkipped = nil, ""
	// Read only by rule 920420, which the default rules remove: this is for a
	// rule set of one's own that keeps it, which would refuse every call.
	e.Variables = append(slices.Clone(e.Variables), Variable{Name: "allowed_request_content_type", Value: grpcContentTypes})
	out.Engine = &e
	return &out
}

// ErrNotResolved is returned for a spec that still has unset or unknown
// fields.
var ErrNotResolved = errors.New("policy is not fully resolved")

// FromPolicy translates an effective WAF policy.
//
// It accepts only a fully resolved spec (policy.Effective.Spec) and guesses
// nothing: an unset or unknown field is an error, and the caller must then
// not publish a partial configuration: snapshot.Build takes inspection off the
// route, or closes it if it is set to refuse.
//
// The result is a pointer so that a failure is nil: a zero RouteWAF would
// read as "not inspected, no size limit" to a caller that forgot the error.
func FromPolicy(s policy.WAFSpec, defs Definitions) (*RouteWAF, error) {
	if problems := s.Validate(); len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotResolved, problems[0])
	}

	out := &RouteWAF{MaxBodyBytes: s.MaxBodyBytes, InspectBodyBytes: s.InspectBodyBytes}
	if w := s.WaitingRoom; w.On() {
		out.WaitingRoom = &WaitingRoom{ActiveUsers: w.ActiveUsers, IdleSeconds: int64(w.IdleTimeout / time.Second)}
	}
	if s.MaxBodyBytes < 0 || s.InspectBodyBytes <= 0 || (s.MaxBodyBytes > 0 && s.InspectBodyBytes > s.MaxBodyBytes) {
		return nil, fmt.Errorf("%w: body limits", ErrNotResolved)
	}

	switch s.OnEngineError {
	case policy.FailureAllow:
	case policy.FailureDeny:
		out.DenyOnEngineError = true
	default:
		return nil, fmt.Errorf("%w: engine-error behaviour", ErrNotResolved)
	}

	var e EnginePolicy
	switch s.OverInspectLimit {
	case policy.OverLimitReject:
		e.TruncatedBody = TruncatedBlock
	case policy.OverLimitInspectPrefix:
		e.TruncatedBody = TruncatedInspectPrefix
	default:
		return nil, fmt.Errorf("%w: over-limit action", ErrNotResolved)
	}

	switch s.Semantic {
	case policy.SemanticOff:
		e.Semantic = SemanticOff
	case policy.SemanticRecord:
		e.Semantic = SemanticRecord
	case policy.SemanticCombine:
		e.Semantic = SemanticCombine
	case policy.SemanticBlock:
		e.Semantic = SemanticBlock
	default:
		return nil, fmt.Errorf("%w: semantic mode", ErrNotResolved)
	}

	switch s.UnparsedBody {
	case policy.UnparsedRecord:
	case policy.UnparsedBlock:
		e.BlockUnparsed = true
	default:
		return nil, fmt.Errorf("%w: unparsedBody", ErrNotResolved)
	}
	for _, f := range []struct {
		v  policy.ReadFailure
		to *bool
	}{{s.MalformedBody, &e.BlockMalformed}, {s.AmbiguousContentType, &e.BlockAmbiguousType}, {s.TooManyArguments, &e.BlockTooManyArguments}, {s.EncodedBody, &e.BlockEncoded}} {
		switch f.v {
		case policy.ReadFailureScan:
		case policy.ReadFailureBlock:
			*f.to = true
		default:
			return nil, fmt.Errorf("%w: body read failure", ErrNotResolved)
		}
	}
	switch s.RawScan {
	case policy.RawScanSemantic:
	case policy.RawScanOff:
		e.RawScanOff = true
	default:
		return nil, fmt.Errorf("%w: rawScan", ErrNotResolved)
	}

	lv, ok := levels[s.Level]
	if !ok {
		return nil, fmt.Errorf("%w: protection level", ErrNotResolved)
	}
	e.Variables = []Variable{
		{Name: "blocking_paranoia_level", Value: strconv.Itoa(lv.paranoia)},
		{Name: "inbound_anomaly_score_threshold", Value: strconv.Itoa(lv.threshold)},
	}
	e.ExcludedRules = ranges(s.ExcludedRules)
	for _, t := range s.ExcludedTargets {
		e.ExcludedTargets = append(e.ExcludedTargets, TargetExclusion{Rules: RuleRange{First: t.Rule, Last: t.Rule}, Target: t.Target})
	}
	for _, x := range s.ExcludedSemantic {
		e.SemanticExclusions = append(e.SemanticExclusions, SemanticExclusion{Kind: x.Kind, Target: x.Target})
	}

	switch s.Context {
	case policy.ContextOff:
	case policy.ContextRecord, policy.ContextBlock:
		// Resolved here, on the merged policy: one layer may set the mode
		// and another the definition.
		if s.Definition == nil {
			return nil, fmt.Errorf("%w: the context layer is on without an interface definition", ErrNotResolved)
		}
		if defs == nil {
			return nil, fmt.Errorf("%w: interface definitions are not available here", ErrNotResolved)
		}
		d, err := defs.Resolve(s.Definition.Ref)
		if err != nil {
			var p *DefinitionProblem
			if errors.As(err, &p) {
				return nil, fmt.Errorf("%w: interface definition unavailable: %s", ErrNotResolved, p.Reason)
			}
			return nil, fmt.Errorf("%w: interface definition %s: %v", ErrNotResolved, s.Definition.Ref, err)
		}
		unknown, ok := map[policy.UnknownParameters]string{policy.UnknownAllow: "allow", policy.UnknownRecord: "record", policy.UnknownBlock: "block"}[s.UnknownParameters]
		if !ok {
			return nil, fmt.Errorf("%w: unknownParameters", ErrNotResolved)
		}
		e.Context = &ContextCheck{Block: s.Context == policy.ContextBlock, Path: d.Path, SHA256: d.SHA256, Base: s.Definition.Base, Unknown: unknown}
	default:
		return nil, fmt.Errorf("%w: context mode", ErrNotResolved)
	}

	if s.Behavior.On() {
		b, err := behaviorSettings(s.Behavior)
		if err != nil {
			return nil, err
		}
		e.Behavior = b
	}

	switch s.Mode {
	case policy.ModeOff:
		// Everything above is still checked, so a broken policy is reported
		// even for a route that is not inspected.
		return out, nil
	case policy.ModeObserve:
		e.Mode = EngineObserve
	case policy.ModeBlock:
		e.Mode = EngineBlock
	default:
		return nil, fmt.Errorf("%w: mode", ErrNotResolved)
	}
	out.Engine = &e
	return out, nil
}

func behaviorSettings(b *policy.Behavior) (*BehaviorSettings, error) {
	acts := map[policy.BehaviorAct]string{policy.ActRecord: "record", policy.ActChallenge: "challenge", policy.ActBan: "ban"}
	threshold := func(t policy.Threshold) (BehaviorThreshold, error) {
		act, ok := acts[t.Act]
		if !ok {
			return BehaviorThreshold{}, fmt.Errorf("%w: behaviour action", ErrNotResolved)
		}
		return BehaviorThreshold{Limit: t.Limit, Act: act, BanSeconds: t.BanSeconds}, nil
	}
	out := &BehaviorSettings{Exempt: slices.Clone(b.Exempt)}
	for _, f := range []struct {
		from *policy.Threshold
		to   **BehaviorThreshold
	}{{b.Score, &out.Score}, {b.Scan, &out.Scan}, {b.Enumeration, &out.Enumeration}} {
		if f.from == nil {
			continue
		}
		t, err := threshold(*f.from)
		if err != nil {
			return nil, err
		}
		*f.to = &t
	}
	if l := b.Login; l != nil {
		t, err := threshold(l.Threshold)
		if err != nil {
			return nil, err
		}
		out.Login = &BehaviorLogin{Method: l.Method, Path: l.Path, Statuses: slices.Clone(l.Statuses), BehaviorThreshold: t}
	}
	// Rate rules reach a data plane that takes them only; held back, the
	// route is told so (snapshot) and the rest of the layer stands.
	if policy.BehaviorRateEnabled() {
		rateActs := map[policy.BehaviorAct]string{policy.ActRecord: "record", policy.ActLimit: "limit", policy.ActChallenge: "challenge", policy.ActBan: "ban"}
		for _, r := range b.Rate {
			act, ok := rateActs[r.Act]
			if !ok {
				return nil, fmt.Errorf("%w: rate rule action", ErrNotResolved)
			}
			match := "prefix"
			if r.Exact {
				match = "exact"
			}
			methods := "*"
			if len(r.Methods) > 0 {
				methods = strings.Join(r.Methods, ",")
			}
			out.Rate = append(out.Rate, BehaviorRate{Name: r.Name, Per: r.Per.String(), Match: match, Path: r.Path, Methods: methods, Window: r.Window,
				BehaviorThreshold: BehaviorThreshold{Limit: r.Limit, Act: act, BanSeconds: r.BanSeconds}})
		}
	}
	if out.Score == nil && out.Scan == nil && out.Enumeration == nil && out.Login == nil && len(out.Rate) == 0 {
		if len(b.Rate) > 0 {
			// Rate rules alone, held back: the layer has nothing to count.
			return nil, nil
		}
		return nil, fmt.Errorf("%w: the behaviour layer is on without a threshold", ErrNotResolved)
	}
	return out, nil
}

// ranges folds rule ids into inclusive ranges. Only consecutive ids are
// merged, so a range never covers a rule that was not listed.
func ranges(ids []int64) []RuleRange {
	if len(ids) == 0 {
		return nil
	}
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	out := []RuleRange{{First: sorted[0], Last: sorted[0]}}
	for _, id := range sorted[1:] {
		if last := &out[len(out)-1]; id == last.Last+1 {
			last.Last = id
		} else {
			out = append(out, RuleRange{First: id, Last: id})
		}
	}
	return out
}
