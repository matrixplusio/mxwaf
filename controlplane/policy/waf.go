package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/inventory"
)

// Mode is how a WAF policy acts on what it detects. The numeric order is the
// strictness order, which RelaxedFrom relies on.
type Mode int

const (
	ModeUnset Mode = iota
	// ModeOff disables inspection. It is an exemption and always explicit.
	ModeOff
	// ModeObserve records but never blocks.
	ModeObserve
	// ModeBlock rejects requests the decision layer condemns.
	ModeBlock
)

func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeObserve:
		return "observe"
	case ModeBlock:
		return "block"
	}
	return "unset"
}

// Level is the protection level: a named preset that operators pick instead
// of tuning the engine. The numeric order is the strictness order.
type Level int

const (
	LevelUnset Level = iota
	LevelRelaxed
	LevelBalanced
	LevelStrict
)

func (l Level) String() string {
	switch l {
	case LevelRelaxed:
		return "relaxed"
	case LevelBalanced:
		return "balanced"
	case LevelStrict:
		return "strict"
	}
	return "unset"
}

// FailureMode is what happens to a request when the engine errors or times out.
type FailureMode int

const (
	FailureUnset FailureMode = iota
	// FailureAllow forwards the request; every such pass is counted.
	FailureAllow
	// FailureDeny rejects the request.
	FailureDeny
)

func (f FailureMode) String() string {
	switch f {
	case FailureAllow:
		return "allow"
	case FailureDeny:
		return "deny"
	}
	return "unset"
}

// OverLimitAction is what happens to a body longer than the inspection limit.
type OverLimitAction int

const (
	OverLimitUnset OverLimitAction = iota
	// OverLimitReject treats the excess as a hit of a dedicated rule: blocked
	// in block mode, recorded in observe mode.
	OverLimitReject
	// OverLimitInspectPrefix inspects the first part and forwards the rest
	// unseen.
	OverLimitInspectPrefix
)

func (a OverLimitAction) String() string {
	switch a {
	case OverLimitReject:
		return "reject"
	case OverLimitInspectPrefix:
		return "inspect-prefix"
	}
	return "unset"
}

// SemanticMode is what the semantic analysers do on a route: the layer that
// parses SQL, script, shell, path and template syntax in request values.
// Ordered from weakest to strongest.
type SemanticMode int

const (
	SemanticUnset SemanticMode = iota
	// SemanticOff does not run the analysers.
	SemanticOff
	// SemanticRecord runs them and reports what they find; the rules decide.
	SemanticRecord
	// SemanticCombine blocks when the analysers and a rule of the same
	// attack class both find something; neither alone is enough.
	SemanticCombine
	// SemanticBlock lets a high-confidence finding block on its own.
	SemanticBlock
)

func (m SemanticMode) String() string {
	switch m {
	case SemanticOff:
		return "off"
	case SemanticRecord:
		return "record"
	case SemanticCombine:
		return "combine"
	case SemanticBlock:
		return "block"
	}
	return "unset"
}

// UnparsedAction is what happens to a body in a format no parser reads.
// Ordered from weakest to strongest.
type UnparsedAction int

const (
	UnparsedUnset UnparsedAction = iota
	// UnparsedRecord lets it through and records it.
	UnparsedRecord
	// UnparsedBlock treats it as a hit of a dedicated rule.
	UnparsedBlock
)

func (a UnparsedAction) String() string {
	switch a {
	case UnparsedRecord:
		return "record"
	case UnparsedBlock:
		return "block"
	}
	return "unset"
}

// ReadFailure is what happens to a body that cannot be read as it says it
// is. Ordered from weakest to strongest.
type ReadFailure int

const (
	ReadFailureUnset ReadFailure = iota
	// ReadFailureScan checks what parses and scans the rest as raw content;
	// only a finding blocks.
	ReadFailureScan
	// ReadFailureBlock refuses it.
	ReadFailureBlock
)

func (f ReadFailure) String() string {
	switch f {
	case ReadFailureScan:
		return "scan"
	case ReadFailureBlock:
		return "block"
	}
	return "unset"
}

// RawScanMode is what scans a body's raw content when it cannot be read.
// Ordered from weakest to strongest.
type RawScanMode int

const (
	RawScanUnset RawScanMode = iota
	RawScanOff
	RawScanSemantic
)

func (m RawScanMode) String() string {
	switch m {
	case RawScanOff:
		return "off"
	case RawScanSemantic:
		return "semantic"
	}
	return "unset"
}

// ContextMode is what the context layer (docs/design/context.md) does: it
// checks requests against an interface definition. Ordered from weakest to
// strongest.
type ContextMode int

const (
	ContextUnset ContextMode = iota
	// ContextOff does not check.
	ContextOff
	// ContextRecord reports requests that do not fit the definition.
	ContextRecord
	// ContextBlock lets a request that does not fit block on its own.
	ContextBlock
)

func (m ContextMode) String() string {
	switch m {
	case ContextOff:
		return "off"
	case ContextRecord:
		return "record"
	case ContextBlock:
		return "block"
	}
	return "unset"
}

// UnknownParameters is what the context layer does with query parameters
// the definition does not have. Ordered from weakest to strongest.
type UnknownParameters int

const (
	UnknownUnset UnknownParameters = iota
	UnknownAllow
	UnknownRecord
	UnknownBlock
)

func (u UnknownParameters) String() string {
	switch u {
	case UnknownAllow:
		return "allow"
	case UnknownRecord:
		return "record"
	case UnknownBlock:
		return "block"
	}
	return "unset"
}

// ContextFailure is what a route asking for the context layer does when its
// definition cannot be had, is refused or cannot be checked. Ordered from
// weakest to strongest.
type ContextFailure int

const (
	ContextFailureUnset ContextFailure = iota
	// ContextFailureSkip goes without the layer, the rest as it was.
	ContextFailureSkip
	// ContextFailureReject answers 503.
	ContextFailureReject
)

func (f ContextFailure) String() string {
	switch f {
	case ContextFailureSkip:
		return "skip"
	case ContextFailureReject:
		return "reject"
	}
	return "unset"
}

// Definition names an interface definition and the prefix of its paths. Ref
// is "configmap/key" in the Gateway's namespace (Kubernetes) or an absolute
// path on the gateway (a file); it is resolved when the data plane's
// configuration is made.
type Definition struct {
	Ref  string
	Base string
}

const (
	// DefaultMaxBodyBytes is 0, no limit, as in the module: what is past the
	// inspection limit is forwarded unbuffered, so size alone is no reason to
	// refuse a request. An effective policy reads 0 only in this sense.
	DefaultMaxBodyBytes int64 = 0
	// DefaultInspectBodyBytes is how much non-file body content is inspected.
	DefaultInspectBodyBytes int64 = 1 << 20

	// The hard caps bound what any policy may ask for. The inspected part is
	// buffered in memory per request, so an unbounded value would let one
	// policy exhaust the proxy.
	HardMaxBodyBytes        int64 = 1 << 30
	HardMaxInspectBodyBytes int64 = 16 << 20

	maxExcludedRules   = 1024
	maxExcludedTargets = 1024
	// maxTarget is the longest value the module takes in one setting.
	maxTarget = 256
	// maxTargetBytes bounds one policy's targets together, well inside the
	// 64 KiB a route's whole WAF configuration may take. Targets merged
	// from several layers can still exceed that; the route is then closed,
	// not the gateway's other routes.
	maxTargetBytes = 32 << 10
	// maxListedTargets is how many new targets a relaxation names.
	maxListedTargets = 10
)

// ExcludedTarget keeps one rule from reading one named member of a request
// collection, such as one parameter, cookie or header.
type ExcludedTarget struct {
	Rule int64
	// Target is "COLLECTION:name", for example "ARGS:q".
	Target string
}

// targetCollections are the collections a target may name. Only named
// members of request collections: a whole collection, a regular expression
// or a response variable would remove far more inspection than the false
// positive on one value calls for, and is said with excludedRules if meant.
var targetCollections = []string{"ARGS", "ARGS_NAMES", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_HEADERS"}

// targetProblem says what is wrong with a target, or "" when nothing is.
func targetProblem(t string) string {
	collection, name, ok := strings.Cut(t, ":")
	if !ok || !slices.Contains(targetCollections, collection) {
		return "must be COLLECTION:name with COLLECTION one of " + strings.Join(targetCollections, ", ")
	}
	if name == "" || len(t) > maxTarget {
		return fmt.Sprintf("the target must name a member and be at most %d characters", maxTarget)
	}
	// The engine names the parameter that holds a JSON body's top-level
	// array or scalar "json": removing it removes the whole body.
	if (collection == "ARGS" || collection == "ARGS_NAMES") && strings.EqualFold(name, "json") {
		return "json names the whole JSON body when it is not an object; exclude the rule instead if that is meant"
	}
	// A narrow character set: the name goes into the module's configuration
	// text, and a leading "/" would make the engine read it as a regular
	// expression matching any number of names.
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-[]$@~:", c) >= 0) {
			return "the name may only contain letters, digits and _.-[]$@~:"
		}
	}
	return ""
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// canonicalTarget writes the name in lower case. The engine compares
// member names without regard to case, so "ARGS:q" also removes "Q": the
// policy says so rather than appear narrower than it is.
func canonicalTarget(t string) string {
	collection, name, _ := strings.Cut(t, ":")
	return collection + ":" + strings.ToLower(name)
}

// SemanticExclusion keeps semantic findings of one attack kind on one
// named value from blocking; they are still reported.
type SemanticExclusion struct {
	// Kind is one of semanticKinds.
	Kind string
	// Target is "COLLECTION:name", as for ExcludedTarget.
	Target string
}

// SemanticKinds are the attack kinds a semantic exclusion may name.
func SemanticKinds() []string { return slices.Clone(semanticKinds) }

// semanticKinds are the attack kinds the semantic layer reports.
var semanticKinds = []string{"sqli", "xss", "path-traversal", "file-inclusion", "command-injection", "template-injection"}

func compareSemantic(a, b SemanticExclusion) int {
	if c := strings.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}
	return strings.Compare(a.Target, b.Target)
}

// semanticCollections are those whose values the engine's semantic
// analysers read; only they can be left out of a kind. RAW_BODY is the scan of
// bodies that cannot be read, and takes only the name "all": it has no members.
// ARGS:name reaches that scan only on a body declared as a form.
var semanticCollections = []string{"RAW_BODY", "ARGS", "ARGS_NAMES", "REQUEST_COOKIES"}

func compareTargets(a, b ExcludedTarget) int {
	if c := cmp.Compare(a.Rule, b.Rule); c != 0 {
		return c
	}
	return strings.Compare(a.Target, b.Target)
}

// WAFSpec is the WAF policy. Zero values mean "unset": the field is taken
// from the next layer up and finally from the built-in defaults.
type WAFSpec struct {
	Mode             Mode
	Level            Level
	OnEngineError    FailureMode
	MaxBodyBytes     int64
	InspectBodyBytes int64
	OverInspectLimit OverLimitAction
	Semantic         SemanticMode
	// What cannot be judged passes by default; each of these can send it back
	// to being refused, route by route.
	UnparsedBody         UnparsedAction
	MalformedBody        ReadFailure
	AmbiguousContentType ReadFailure
	TooManyArguments     ReadFailure
	EncodedBody          ReadFailure
	RawScan              RawScanMode
	// ExcludedRules are rule ids that are not evaluated. They add up across
	// layers.
	ExcludedRules []int64
	// ExcludedTargets keep rules from reading single values. They add up
	// across layers like ExcludedRules. They do not reach the semantic
	// layer.
	ExcludedTargets []ExcludedTarget
	// ExcludedSemantic keep one kind of semantic finding on single values
	// from blocking. They add up across layers.
	ExcludedSemantic []SemanticExclusion
	// Context, Definition and UnknownParameters set the context layer.
	// Definition is taken whole from one layer: its prefix belongs to it.
	Context           ContextMode
	Definition        *Definition
	UnknownParameters UnknownParameters
	ContextOnFailure  ContextFailure
	// Behavior is the behaviour layer, taken whole from one layer: nil is
	// unset, and off once defaults are applied.
	Behavior *Behavior
	// WaitingRoom is taken whole from one layer, like Behavior: nil is
	// unset; ActiveUsers 0 turns an inherited one off.
	WaitingRoom *WaitingRoom
}

// Inherit implements Spec. Exclusions accumulate instead of being replaced:
// a rule the system setting excludes stays excluded for a site that adds one
// of its own.
func (s WAFSpec) Inherit(parent WAFSpec) WAFSpec {
	if s.Mode == ModeUnset {
		s.Mode = parent.Mode
	}
	if s.Level == LevelUnset {
		s.Level = parent.Level
	}
	if s.OnEngineError == FailureUnset {
		s.OnEngineError = parent.OnEngineError
	}
	if s.MaxBodyBytes == 0 {
		s.MaxBodyBytes = parent.MaxBodyBytes
	}
	if s.InspectBodyBytes == 0 {
		s.InspectBodyBytes = parent.InspectBodyBytes
	}
	if s.OverInspectLimit == OverLimitUnset {
		s.OverInspectLimit = parent.OverInspectLimit
	}
	if s.Semantic == SemanticUnset {
		s.Semantic = parent.Semantic
	}
	if s.UnparsedBody == UnparsedUnset {
		s.UnparsedBody = parent.UnparsedBody
	}
	if s.MalformedBody == ReadFailureUnset {
		s.MalformedBody = parent.MalformedBody
	}
	if s.AmbiguousContentType == ReadFailureUnset {
		s.AmbiguousContentType = parent.AmbiguousContentType
	}
	if s.TooManyArguments == ReadFailureUnset {
		s.TooManyArguments = parent.TooManyArguments
	}
	if s.EncodedBody == ReadFailureUnset {
		s.EncodedBody = parent.EncodedBody
	}
	if s.RawScan == RawScanUnset {
		s.RawScan = parent.RawScan
	}
	if s.Context == ContextUnset {
		s.Context = parent.Context
	}
	if s.Definition == nil {
		s.Definition = parent.Definition
	}
	if s.UnknownParameters == UnknownUnset {
		s.UnknownParameters = parent.UnknownParameters
	}
	if s.ContextOnFailure == ContextFailureUnset {
		s.ContextOnFailure = parent.ContextOnFailure
	}
	if s.Behavior == nil {
		s.Behavior = parent.Behavior
	}
	if s.WaitingRoom == nil {
		s.WaitingRoom = parent.WaitingRoom
	}
	if len(parent.ExcludedRules) > 0 {
		// A fresh slice: neither input may be modified.
		merged := make([]int64, 0, len(s.ExcludedRules)+len(parent.ExcludedRules))
		merged = append(append(merged, s.ExcludedRules...), parent.ExcludedRules...)
		s.ExcludedRules = merged
	}
	if len(parent.ExcludedTargets) > 0 {
		merged := make([]ExcludedTarget, 0, len(s.ExcludedTargets)+len(parent.ExcludedTargets))
		merged = append(append(merged, s.ExcludedTargets...), parent.ExcludedTargets...)
		s.ExcludedTargets = merged
	}
	if len(parent.ExcludedSemantic) > 0 {
		merged := make([]SemanticExclusion, 0, len(s.ExcludedSemantic)+len(parent.ExcludedSemantic))
		merged = append(append(merged, s.ExcludedSemantic...), parent.ExcludedSemantic...)
		s.ExcludedSemantic = merged
	}
	return s
}

// SetFields implements Spec.
func (s WAFSpec) SetFields() []string {
	var f []string
	if s.Mode != ModeUnset {
		f = append(f, "mode")
	}
	if s.Level != LevelUnset {
		f = append(f, "level")
	}
	if s.OnEngineError != FailureUnset {
		f = append(f, "onEngineError")
	}
	if s.MaxBodyBytes != 0 {
		f = append(f, "maxBodyBytes")
	}
	if s.InspectBodyBytes != 0 {
		f = append(f, "inspectBodyBytes")
	}
	if s.OverInspectLimit != OverLimitUnset {
		f = append(f, "overInspectLimit")
	}
	if s.Semantic != SemanticUnset {
		f = append(f, "semantic")
	}
	if s.UnparsedBody != UnparsedUnset {
		f = append(f, "unparsedBody")
	}
	if s.MalformedBody != ReadFailureUnset {
		f = append(f, "malformedBody")
	}
	if s.AmbiguousContentType != ReadFailureUnset {
		f = append(f, "ambiguousContentType")
	}
	if s.TooManyArguments != ReadFailureUnset {
		f = append(f, "tooManyArguments")
	}
	if s.EncodedBody != ReadFailureUnset {
		f = append(f, "encodedBody")
	}
	if s.RawScan != RawScanUnset {
		f = append(f, "rawScan")
	}
	if len(s.ExcludedRules) > 0 {
		f = append(f, "excludedRules")
	}
	if len(s.ExcludedTargets) > 0 {
		f = append(f, "excludedTargets")
	}
	if len(s.ExcludedSemantic) > 0 {
		f = append(f, "excludedSemantic")
	}
	if s.Context != ContextUnset {
		f = append(f, "context")
	}
	if s.Definition != nil {
		f = append(f, "definition")
	}
	if s.UnknownParameters != UnknownUnset {
		f = append(f, "unknownParameters")
	}
	if s.ContextOnFailure != ContextFailureUnset {
		f = append(f, "contextOnFailure")
	}
	if s.Behavior != nil {
		f = append(f, "behavior")
	}
	if s.WaitingRoom != nil {
		f = append(f, "waitingRoom")
	}
	return f
}

// WithDefaults implements Spec. Out of the box a route is inspected and
// recorded but not blocked, so that putting a site behind the gateway cannot
// break it; blocking is switched on in the system setting or per site.
func (s WAFSpec) WithDefaults() WAFSpec {
	if s.Mode == ModeUnset {
		s.Mode = ModeObserve
	}
	if s.Level == LevelUnset {
		s.Level = LevelBalanced
	}
	if s.OnEngineError == FailureUnset {
		s.OnEngineError = FailureAllow
	}
	if s.MaxBodyBytes == 0 {
		s.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if s.InspectBodyBytes == 0 {
		s.InspectBodyBytes = DefaultInspectBodyBytes
	}
	// The two limits can come from different layers, or a low limit meet the
	// default inspection limit; clamping keeps the pair consistent without
	// rejecting either policy, as the module would refuse the route.
	if s.MaxBodyBytes > 0 {
		s.InspectBodyBytes = min(s.InspectBodyBytes, s.MaxBodyBytes)
	}
	// What cannot be judged passes and is counted: the start is inspected,
	// and the rest forwarded.
	if s.OverInspectLimit == OverLimitUnset {
		s.OverInspectLimit = OverLimitInspectPrefix
	}
	// As the module defaults to; a test holds them to it.
	if s.UnparsedBody == UnparsedUnset {
		s.UnparsedBody = UnparsedRecord
	}
	if s.MalformedBody == ReadFailureUnset {
		s.MalformedBody = ReadFailureScan
	}
	if s.AmbiguousContentType == ReadFailureUnset {
		s.AmbiguousContentType = ReadFailureScan
	}
	if s.TooManyArguments == ReadFailureUnset {
		s.TooManyArguments = ReadFailureScan
	}
	if s.EncodedBody == ReadFailureUnset {
		s.EncodedBody = ReadFailureScan
	}
	if s.RawScan == RawScanUnset {
		s.RawScan = RawScanSemantic
	}
	// Record, as the WAF module defaults to: findings are reported and the
	// rules decide, in line with observing by default.
	if s.Semantic == SemanticUnset {
		s.Semantic = SemanticRecord
	}
	// Off and record, as the module defaults to: a definition is needed
	// before the layer can run, and undeclared parameters are reported.
	if s.Context == ContextUnset {
		s.Context = ContextOff
	}
	if s.UnknownParameters == UnknownUnset {
		s.UnknownParameters = UnknownRecord
	}
	if s.ContextOnFailure == ContextFailureUnset {
		s.ContextOnFailure = ContextFailureSkip
	}
	if s.Definition != nil {
		d := *s.Definition
		s.Definition = &d
	}
	s.Behavior = s.Behavior.clone()
	s.WaitingRoom = s.WaitingRoom.withDefaults()
	// Copy so the effective policy never aliases caller-owned memory; sort,
	// deduplicate and fold "empty" into nil, so equal policies compare equal.
	if len(s.ExcludedRules) == 0 {
		s.ExcludedRules = nil
	} else {
		s.ExcludedRules = slices.Clone(s.ExcludedRules)
		slices.Sort(s.ExcludedRules)
		s.ExcludedRules = slices.Compact(s.ExcludedRules)
	}
	if len(s.ExcludedTargets) == 0 {
		s.ExcludedTargets = nil
	} else {
		targets := make([]ExcludedTarget, len(s.ExcludedTargets))
		for i, t := range s.ExcludedTargets {
			targets[i] = ExcludedTarget{Rule: t.Rule, Target: canonicalTarget(t.Target)}
		}
		slices.SortFunc(targets, compareTargets)
		s.ExcludedTargets = slices.Compact(targets)
	}
	if len(s.ExcludedSemantic) == 0 {
		s.ExcludedSemantic = nil
	} else {
		ex := make([]SemanticExclusion, len(s.ExcludedSemantic))
		for i, e := range s.ExcludedSemantic {
			ex[i] = SemanticExclusion{Kind: e.Kind, Target: canonicalTarget(e.Target)}
		}
		slices.SortFunc(ex, compareSemantic)
		s.ExcludedSemantic = slices.Compact(ex)
	}
	return s
}

// Validate implements Spec.
func (s WAFSpec) Validate() []string {
	var problems []string
	if s.Mode < ModeUnset || s.Mode > ModeBlock {
		problems = append(problems, fmt.Sprintf("unknown mode %d", int(s.Mode)))
	}
	if s.Level < LevelUnset || s.Level > LevelStrict {
		problems = append(problems, fmt.Sprintf("unknown protection level %d", int(s.Level)))
	}
	if s.OnEngineError < FailureUnset || s.OnEngineError > FailureDeny {
		problems = append(problems, fmt.Sprintf("unknown engine-error behaviour %d", int(s.OnEngineError)))
	}
	if s.OverInspectLimit < OverLimitUnset || s.OverInspectLimit > OverLimitInspectPrefix {
		problems = append(problems, fmt.Sprintf("unknown over-limit action %d", int(s.OverInspectLimit)))
	}
	if s.Semantic < SemanticUnset || s.Semantic > SemanticBlock {
		problems = append(problems, fmt.Sprintf("unknown semantic mode %d", int(s.Semantic)))
	}
	if s.UnparsedBody < UnparsedUnset || s.UnparsedBody > UnparsedBlock {
		problems = append(problems, fmt.Sprintf("unknown unparsedBody %d", int(s.UnparsedBody)))
	}
	for _, f := range []struct {
		name string
		v    ReadFailure
	}{{"malformedBody", s.MalformedBody}, {"ambiguousContentType", s.AmbiguousContentType}, {"tooManyArguments", s.TooManyArguments}, {"encodedBody", s.EncodedBody}} {
		if f.v < ReadFailureUnset || f.v > ReadFailureBlock {
			problems = append(problems, fmt.Sprintf("unknown %s %d", f.name, int(f.v)))
		}
	}
	if s.RawScan < RawScanUnset || s.RawScan > RawScanSemantic {
		problems = append(problems, fmt.Sprintf("unknown rawScan %d", int(s.RawScan)))
	}
	if s.Context < ContextUnset || s.Context > ContextBlock {
		problems = append(problems, fmt.Sprintf("unknown context mode %d", int(s.Context)))
	}
	if s.UnknownParameters < UnknownUnset || s.UnknownParameters > UnknownBlock {
		problems = append(problems, fmt.Sprintf("unknown unknownParameters %d", int(s.UnknownParameters)))
	}
	if s.ContextOnFailure < ContextFailureUnset || s.ContextOnFailure > ContextFailureReject {
		problems = append(problems, fmt.Sprintf("unknown context onFailure %d", int(s.ContextOnFailure)))
	}
	if d := s.Definition; d != nil {
		// Both end up in the module's configuration text, one per line.
		if d.Ref == "" || len(d.Ref) > 512 || strings.ContainsFunc(d.Ref, unprintable) {
			problems = append(problems, "definition: the reference must be 1 to 512 printable characters without spaces")
		}
		if d.Base != "" && (len(d.Base) > 512 || d.Base[0] != '/' || strings.HasSuffix(d.Base, "/") || strings.ContainsFunc(d.Base, unprintable)) {
			problems = append(problems, "definition: the base path starts with /, does not end with one, and has no spaces")
		}
	}
	if s.MaxBodyBytes < 0 || s.MaxBodyBytes > HardMaxBodyBytes {
		problems = append(problems, fmt.Sprintf("maximum body size must be between 1 and %d bytes", HardMaxBodyBytes))
	}
	if s.InspectBodyBytes < 0 || s.InspectBodyBytes > HardMaxInspectBodyBytes {
		problems = append(problems, fmt.Sprintf("inspection limit must be between 1 and %d bytes", HardMaxInspectBodyBytes))
	}
	// Only a contradiction within one policy is an error; limits that come
	// from different layers are reconciled in WithDefaults.
	if s.MaxBodyBytes > 0 && s.InspectBodyBytes > s.MaxBodyBytes {
		problems = append(problems, "inspection limit exceeds the maximum body size")
	}
	if len(s.ExcludedRules) > maxExcludedRules {
		problems = append(problems, fmt.Sprintf("more than %d excluded rules", maxExcludedRules))
	} else {
		seen := make(map[int64]bool, len(s.ExcludedRules))
		for _, id := range s.ExcludedRules {
			if ok, why := excludable(id); !ok {
				problems = append(problems, fmt.Sprintf("rule id %d cannot be excluded: %s", id, why))
			} else if seen[id] {
				problems = append(problems, fmt.Sprintf("excluded rule id %d is listed twice", id))
			}
			seen[id] = true
		}
	}
	total := 0
	for _, t := range s.ExcludedTargets {
		total += len(t.Target)
	}
	if len(s.ExcludedTargets) > maxExcludedTargets {
		problems = append(problems, fmt.Sprintf("more than %d excluded targets", maxExcludedTargets))
	} else if total > maxTargetBytes {
		problems = append(problems, fmt.Sprintf("the excluded targets are longer than %d bytes together", maxTargetBytes))
	} else {
		seen := make(map[ExcludedTarget]bool, len(s.ExcludedTargets))
		for _, t := range s.ExcludedTargets {
			// The target text comes from the policy author; a bad one is
			// quoted, never echoed in full.
			if why := targetProblem(t.Target); why != "" {
				problems = append(problems, fmt.Sprintf("excluded target %s of rule %d: %s", strconv.Quote(clip(t.Target)), t.Rule, why))
				continue
			}
			if ok, why := excludable(t.Rule); !ok {
				problems = append(problems, fmt.Sprintf("rule id %d cannot have targets excluded: %s", t.Rule, why))
				continue
			}
			c := ExcludedTarget{Rule: t.Rule, Target: canonicalTarget(t.Target)}
			if seen[c] {
				problems = append(problems, fmt.Sprintf("excluded target %s of rule %d is listed twice", c.Target, t.Rule))
			}
			seen[c] = true
		}
	}
	problems = append(problems, semanticProblems(s.ExcludedSemantic)...)
	problems = append(problems, s.Behavior.problems()...)
	problems = append(problems, s.WaitingRoom.problems()...)
	return problems
}

// ruleInventory, when set, is the authority on which rules may be excluded
// and what excluding them releases: the engine's own account of the rule
// set the gateways load. It is set once at start, before any policy is
// checked, and only when it describes exactly those rule files.
var ruleInventory *inventory.Inventory

// UseInventory makes inv the authority on exclusions, or, with nil, falls
// back to guessing by rule id ranges.
func UseInventory(inv *inventory.Inventory) { ruleInventory = inv }

// CurrentInventory is the inventory exclusions are judged by, or nil.
func CurrentInventory() *inventory.Inventory { return ruleInventory }

// UsingInventory reports whether exclusions are judged by an inventory.
func UsingInventory() bool { return ruleInventory != nil }

func excludable(id int64) (bool, string) {
	if ruleInventory != nil {
		return ruleInventory.Excludable(id)
	}
	if !ExcludableRule(id) {
		return false, "only detection rules can"
	}
	return true, ""
}

// ExcludableRule reports by rule id ranges whether a rule id may appear in
// ExcludedRules. It is what is left when no inventory describes the rules.
//
// Only detection rules may be switched off one by one. The rule set also
// contains rules that initialise it, gate the paranoia levels and turn the
// accumulated score into a block; excluding one of those disables blocking as
// a whole while the mode still reads "block".
//
// The ranges are those of the OWASP Core Rule Set request rules, a guess
// that is known to be wrong for a few rules (see UseInventory).
func ExcludableRule(id int64) bool {
	if id < 910000 || id > 944999 {
		return false
	}
	// xxx011 to xxx018 are the per-file paranoia-level gates.
	last := id % 1000
	return last < 11 || last > 18
}

// RelaxedFrom implements Spec.
func (s WAFSpec) RelaxedFrom(base WAFSpec) []Relaxation {
	var r []Relaxation
	if s.Mode < base.Mode {
		r = append(r, Relaxation{Field: "mode", From: base.Mode.String(), To: s.Mode.String()})
	}
	if s.Level < base.Level {
		r = append(r, Relaxation{Field: "level", From: base.Level.String(), To: s.Level.String()})
	}
	if s.OnEngineError == FailureAllow && base.OnEngineError == FailureDeny {
		r = append(r, Relaxation{Field: "onEngineError", From: base.OnEngineError.String(), To: s.OnEngineError.String()})
	}
	// 0 is no limit: above any number.
	if base.MaxBodyBytes > 0 && (s.MaxBodyBytes == 0 || s.MaxBodyBytes > base.MaxBodyBytes) {
		r = append(r, Relaxation{Field: "maxBodyBytes", From: strconv.FormatInt(base.MaxBodyBytes, 10), To: strconv.FormatInt(s.MaxBodyBytes, 10)})
	}
	// A lower limit is not weaker when the body cannot be longer than it anyway.
	if floor := base.InspectBodyBytes; s.InspectBodyBytes < floor && (s.MaxBodyBytes == 0 || s.InspectBodyBytes < min(floor, s.MaxBodyBytes)) {
		r = append(r, Relaxation{Field: "inspectBodyBytes", From: strconv.FormatInt(base.InspectBodyBytes, 10), To: strconv.FormatInt(s.InspectBodyBytes, 10)})
	}
	if s.OverInspectLimit == OverLimitInspectPrefix && base.OverInspectLimit == OverLimitReject {
		r = append(r, Relaxation{Field: "overInspectLimit", From: base.OverInspectLimit.String(), To: s.OverInspectLimit.String()})
	}
	if s.Semantic < base.Semantic {
		r = append(r, Relaxation{Field: "semantic", From: base.Semantic.String(), To: s.Semantic.String()})
	}
	if s.UnparsedBody < base.UnparsedBody {
		r = append(r, Relaxation{Field: "unparsedBody", From: base.UnparsedBody.String(), To: s.UnparsedBody.String()})
	}
	for _, f := range []struct {
		name    string
		v, base ReadFailure
	}{{"malformedBody", s.MalformedBody, base.MalformedBody}, {"ambiguousContentType", s.AmbiguousContentType, base.AmbiguousContentType}, {"tooManyArguments", s.TooManyArguments, base.TooManyArguments}, {"encodedBody", s.EncodedBody, base.EncodedBody}} {
		if f.v < f.base {
			r = append(r, Relaxation{Field: f.name, From: f.base.String(), To: f.v.String()})
		}
	}
	if s.RawScan < base.RawScan {
		r = append(r, Relaxation{Field: "rawScan", From: base.RawScan.String(), To: s.RawScan.String()})
	}
	if s.Context < base.Context {
		r = append(r, Relaxation{Field: "context", From: base.Context.String(), To: s.Context.String()})
	}
	if s.UnknownParameters < base.UnknownParameters {
		r = append(r, Relaxation{Field: "unknownParameters", From: base.UnknownParameters.String(), To: s.UnknownParameters.String()})
	}
	if s.ContextOnFailure < base.ContextOnFailure {
		r = append(r, Relaxation{Field: "contextOnFailure", From: base.ContextOnFailure.String(), To: s.ContextOnFailure.String()})
	}
	// Another definition can allow what the one replaced did not: said so,
	// whatever it holds.
	if base.Definition != nil && (s.Definition == nil || *s.Definition != *base.Definition) {
		to := "none"
		if s.Definition != nil {
			to = s.Definition.Ref + " " + s.Definition.Base
		}
		r = append(r, Relaxation{Field: "definition", From: base.Definition.Ref + " " + base.Definition.Base, To: to})
	}
	// Excluding a rule also keeps semantic findings of its attack class from
	// blocking. The setting itself still reads "block", so this is said
	// separately.
	if s.Semantic >= SemanticCombine {
		var classes []string
		for _, id := range s.ExcludedRules {
			if _, found := slices.BinarySearch(base.ExcludedRules, id); found {
				continue
			}
			for _, c := range semanticClassesOf(id) {
				if !slices.Contains(classes, c) {
					classes = append(classes, c)
				}
			}
		}
		if len(classes) > 0 {
			slices.Sort(classes)
			r = append(r, Relaxation{Field: "semantic", From: s.Semantic.String(), To: s.Semantic.String() + " except " + strings.Join(classes, ",")})
		}
	}
	// One entry however many rules: a relaxation per id would let a single
	// long list multiply into millions of records across routes and layers.
	// Both lists are sorted and deduplicated by WithDefaults.
	var added []string
	for _, id := range s.ExcludedRules {
		if _, found := slices.BinarySearch(base.ExcludedRules, id); !found {
			added = append(added, strconv.FormatInt(id, 10))
		}
	}
	if len(added) > 0 {
		r = append(r, Relaxation{Field: "excludedRules", From: "evaluated", To: "excluded " + strings.Join(added, ",")})
	}
	added = nil
	for _, t := range s.ExcludedTargets {
		if _, found := slices.BinarySearchFunc(base.ExcludedTargets, t, compareTargets); !found {
			added = append(added, strconv.FormatInt(t.Rule, 10)+" "+t.Target)
		}
	}
	if len(added) > 0 {
		// Targets are long: a full list per route and layer would add up to
		// tens of megabytes for one namespace's policy. The policy itself
		// has the whole list.
		to := "excluded " + strings.Join(added[:min(len(added), maxListedTargets)], ",")
		if len(added) > maxListedTargets {
			to += fmt.Sprintf(" and %d more", len(added)-maxListedTargets)
		}
		r = append(r, Relaxation{Field: "excludedTargets", From: "evaluated", To: to})
	}
	added = nil
	for _, e := range s.ExcludedSemantic {
		if _, found := slices.BinarySearchFunc(base.ExcludedSemantic, e, compareSemantic); !found {
			added = append(added, e.Kind+" "+e.Target)
		}
	}
	if len(added) > 0 {
		// Recorded whatever the semantic setting: under "record" it has no
		// effect yet, but a stricter setting above would bring it into play.
		to := "not blocking " + strings.Join(added[:min(len(added), maxListedTargets)], ",")
		if len(added) > maxListedTargets {
			to += fmt.Sprintf(" and %d more", len(added)-maxListedTargets)
		}
		r = append(r, Relaxation{Field: "excludedSemantic", From: "blocking", To: to})
	}
	r = append(r, behaviorRelaxed(s.Behavior, base.Behavior)...)
	return r
}

// SiteChoice is the three-way choice the interface offers per site.
type SiteChoice int

const (
	// SiteFollowSystem: the site has no policy of its own.
	SiteFollowSystem SiteChoice = iota + 1
	// SiteLogOnly: inspect and record, never block; everything else follows
	// the system setting.
	SiteLogOnly
	// SiteCustom: anything else.
	SiteCustom
)

// SiteChoiceOf classifies a site's own policy (nil when it has none).
//
// The choice is derived, not stored: a stored field could contradict the
// policy next to it ("log only" with mode block), and one of the two would
// then be silently wrong.
func SiteChoiceOf(sitePolicy *WAFSpec) SiteChoice {
	if sitePolicy == nil {
		return SiteFollowSystem
	}
	if f := sitePolicy.SetFields(); len(f) == 1 && f[0] == "mode" && sitePolicy.Mode == ModeObserve {
		return SiteLogOnly
	}
	return SiteCustom
}

// semanticClassesOf names the semantic attack classes a rule belongs to:
// the inventory's account when there is one. Without it this goes by the
// engine's category ranges (crates/engine/src/category.rs), which the
// inventory is written from: by id, not by tag, so a Java or response rule
// tagged for remote code execution releases nothing.
func semanticClassesOf(id int64) []string {
	if ruleInventory != nil {
		return ruleInventory.Releases(id)
	}
	in := func(first, last int64) bool { return id >= first && id <= last }
	switch {
	case in(930100, 930999), in(931100, 931999):
		return []string{"path-traversal", "file-inclusion"}
	case in(932100, 932999):
		return []string{"command-injection"}
	case in(934100, 934101), in(934140, 934160), in(934180, 934180), in(934200, 934220), in(944150, 944152):
		return []string{"template-injection"}
	case in(941100, 941999):
		return []string{"xss"}
	case in(942100, 942999):
		return []string{"sqli"}
	}
	return nil
}

// semanticProblems checks semantic exclusions as excluded targets are
// checked, with a kind instead of a rule and only the collections the
// semantic layer reads.
func semanticProblems(list []SemanticExclusion) []string {
	var problems []string
	total := 0
	for _, e := range list {
		total += len(e.Target)
	}
	switch {
	case len(list) > maxExcludedTargets:
		return []string{fmt.Sprintf("more than %d semantic exclusions", maxExcludedTargets)}
	case total > maxTargetBytes:
		return []string{fmt.Sprintf("the semantic exclusions are longer than %d bytes together", maxTargetBytes)}
	}
	seen := make(map[SemanticExclusion]bool, len(list))
	for _, e := range list {
		if !slices.Contains(semanticKinds, e.Kind) {
			problems = append(problems, fmt.Sprintf("semantic exclusion of %s: unknown kind %s; the kinds are %s", strconv.Quote(clip(e.Target)), strconv.Quote(clip(e.Kind)), strings.Join(semanticKinds, ", ")))
			continue
		}
		// No member to name, so not a target like the others.
		if e.Target == "RAW_BODY:all" {
			if seen[e] {
				problems = append(problems, fmt.Sprintf("semantic exclusion %s of %s is listed twice", e.Target, e.Kind))
			}
			seen[e] = true
			continue
		}
		if strings.HasPrefix(e.Target, "RAW_BODY:") {
			problems = append(problems, fmt.Sprintf("semantic exclusion %s of %s: RAW_BODY takes the name all", strconv.Quote(clip(e.Target)), e.Kind))
			continue
		}
		if why := targetProblem(e.Target); why != "" {
			problems = append(problems, fmt.Sprintf("semantic exclusion %s of %s: %s", strconv.Quote(clip(e.Target)), e.Kind, why))
			continue
		}
		if collection, _, _ := strings.Cut(e.Target, ":"); !slices.Contains(semanticCollections, collection) {
			problems = append(problems, fmt.Sprintf("semantic exclusion %s of %s: the semantic layer reads only %s", strconv.Quote(clip(e.Target)), e.Kind, strings.Join(semanticCollections, ", ")))
			continue
		}
		c := SemanticExclusion{Kind: e.Kind, Target: canonicalTarget(e.Target)}
		if seen[c] {
			problems = append(problems, fmt.Sprintf("semantic exclusion %s of %s is listed twice", c.Target, e.Kind))
		}
		seen[c] = true
	}
	return problems
}

// unprintable is a space, a control character or anything outside ASCII.
func unprintable(r rune) bool { return r <= ' ' || r >= 0x7f }
