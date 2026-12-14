package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The fields below mirror the control plane's policy model one to one. The
// schema limits repeat the model's limits so that most mistakes are refused
// by the API server; the control plane validates again and never relies on
// that.

// Mode is how a WAF policy acts on what it detects.
// +kubebuilder:validation:Enum=Off;Observe;Block
type Mode string

const (
	ModeOff     Mode = "Off"
	ModeObserve Mode = "Observe"
	ModeBlock   Mode = "Block"
)

// Level is the protection level.
// +kubebuilder:validation:Enum=Relaxed;Balanced;Strict
type Level string

const (
	LevelRelaxed  Level = "Relaxed"
	LevelBalanced Level = "Balanced"
	LevelStrict   Level = "Strict"
)

// FailureMode is what happens to a request the engine failed on.
// +kubebuilder:validation:Enum=Allow;Deny
type FailureMode string

const (
	FailureAllow FailureMode = "Allow"
	FailureDeny  FailureMode = "Deny"
)

// OverLimitAction is what happens to a body longer than the inspection limit.
// +kubebuilder:validation:Enum=Reject;InspectPrefix
type OverLimitAction string

const (
	OverLimitReject        OverLimitAction = "Reject"
	OverLimitInspectPrefix OverLimitAction = "InspectPrefix"
)

// UnparsedAction is what happens to a body in a format no parser reads.
// +kubebuilder:validation:Enum=Record;Block
type UnparsedAction string

const (
	UnparsedRecord UnparsedAction = "Record"
	UnparsedBlock  UnparsedAction = "Block"
)

// ReadFailure is what happens to a body that cannot be read as it says it is.
// +kubebuilder:validation:Enum=Scan;Block
type ReadFailure string

const (
	ReadFailureScan  ReadFailure = "Scan"
	ReadFailureBlock ReadFailure = "Block"
)

// RawScanMode is what scans a body's raw content when it cannot be read.
// +kubebuilder:validation:Enum=Off;Semantic
type RawScanMode string

const (
	RawScanOff      RawScanMode = "Off"
	RawScanSemantic RawScanMode = "Semantic"
)

// SemanticMode is what the semantic analysers do on a route.
// +kubebuilder:validation:Enum=Off;Record;Combine;Block
type SemanticMode string

const (
	SemanticOff     SemanticMode = "Off"
	SemanticRecord  SemanticMode = "Record"
	SemanticCombine SemanticMode = "Combine"
	SemanticBlock   SemanticMode = "Block"
)

// Target kinds.
const (
	GatewayAPIGroup = "gateway.networking.k8s.io"
	KindGateway     = "Gateway"
	KindHTTPRoute   = "HTTPRoute"
	KindNamespace   = "Namespace"
)

// TargetRef names what a policy is attached to. It has no namespace: a
// policy only reaches objects in its own namespace.
//
// The rule avoids an empty string literal on purpose: gofmt rewrites two
// adjacent quotes in a comment into one typographic quote, which breaks it.
//
// +kubebuilder:validation:XValidation:rule="self.kind == 'Namespace' ? (!has(self.group) || size(self.group) == 0) && (!has(self.name) || size(self.name) == 0) : (has(self.group) && self.group == 'gateway.networking.k8s.io' && has(self.name) && size(self.name) > 0)",message="a Namespace target takes no group and no name; a Gateway or HTTPRoute target needs group gateway.networking.k8s.io and a name"
type TargetRef struct {
	// Group is "gateway.networking.k8s.io" for a Gateway or HTTPRoute and
	// empty for a Namespace.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Group string `json:"group,omitempty"`
	// +kubebuilder:validation:Enum=Gateway;HTTPRoute;Namespace
	Kind string `json:"kind"`
	// Name of the Gateway or HTTPRoute. Must be empty for a Namespace, which
	// always means the policy's own namespace.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`
}

// WAFPolicySpec is the desired WAF behaviour for the target. An omitted
// field is inherited from the next less specific policy and finally from the
// built-in defaults.
//
// +kubebuilder:validation:XValidation:rule="!has(self.inspectBodyBytes) || !has(self.maxBodyBytes) || self.inspectBodyBytes <= self.maxBodyBytes",message="inspectBodyBytes must not exceed maxBodyBytes"
type WAFPolicySpec struct {
	TargetRef TargetRef `json:"targetRef"`

	// +optional
	Mode *Mode `json:"mode,omitempty"`
	// +optional
	Level *Level `json:"level,omitempty"`
	// +optional
	OnEngineError *FailureMode `json:"onEngineError,omitempty"`
	// MaxBodyBytes: a longer request body is rejected outright. Without it,
	// on any layer, there is no limit: what is past inspectBodyBytes is
	// forwarded unbuffered.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1073741824
	// +optional
	MaxBodyBytes *int64 `json:"maxBodyBytes,omitempty"`
	// InspectBodyBytes: at most this much of the body is inspected.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=16777216
	// +optional
	InspectBodyBytes *int64 `json:"inspectBodyBytes,omitempty"`
	// OverInspectLimit is what happens to a body over inspectBodyBytes:
	// InspectPrefix, the default, inspects the start and forwards the rest
	// unseen; Reject treats the excess as a hit of a dedicated rule.
	// +optional
	OverInspectLimit *OverLimitAction `json:"overInspectLimit,omitempty"`
	// UnparsedBody is what happens to a body in a format no parser reads:
	// Record, the default, lets it through and records it.
	// +optional
	UnparsedBody *UnparsedAction `json:"unparsedBody,omitempty"`
	// MalformedBody is what happens to a body its Content-Type's parser
	// cannot read: Scan, the default, checks its raw content and blocks only
	// on a finding; Block refuses it.
	// +optional
	MalformedBody *ReadFailure `json:"malformedBody,omitempty"`
	// AmbiguousContentType is the same for an unknown, repeated or missing
	// Content-Type.
	// +optional
	AmbiguousContentType *ReadFailure `json:"ambiguousContentType,omitempty"`
	// TooManyArguments is the same for more arguments, or deeper nesting,
	// than are read.
	// +optional
	TooManyArguments *ReadFailure `json:"tooManyArguments,omitempty"`
	// EncodedBody is the same for a body with a Content-Encoding, which is
	// not decompressed.
	// +optional
	EncodedBody *ReadFailure `json:"encodedBody,omitempty"`
	// RawScan is what scans raw content under Scan: Semantic, the default,
	// has the semantic analysers do so; Off leaves it unscanned.
	// +optional
	RawScan *RawScanMode `json:"rawScan,omitempty"`
	// Semantic is what the analysers that parse SQL, script, shell, path
	// and template syntax in request values do: Off does not run them,
	// Record reports what they find and leaves the decision to the rules,
	// Combine blocks when they and a rule of the same attack class agree,
	// Block lets a high-confidence finding block on its own. Excluding any
	// one rule of an attack class keeps all of that class's semantic
	// findings from blocking, on the routes the exclusion applies to.
	// +optional
	Semantic *SemanticMode `json:"semantic,omitempty"`
	// ExcludedRules are ids of detection rules that are not evaluated. They
	// add up with those of less specific policies.
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:Minimum=910000
	// +kubebuilder:validation:items:Maximum=944999
	// +listType=set
	// +optional
	ExcludedRules []int64 `json:"excludedRules,omitempty"`
	// ExcludedTargets keep one rule from reading one named parameter,
	// cookie or header, for a value the rule misjudges. They add up with
	// those of less specific policies. A target excluded from a rule of an
	// attack class also keeps that class's semantic findings on the value
	// from blocking.
	// +kubebuilder:validation:MaxItems=1024
	// +listType=map
	// +listMapKey=rule
	// +listMapKey=target
	// +optional
	ExcludedTargets []ExcludedTarget `json:"excludedTargets,omitempty"`
	// ExcludedSemantic keep semantic findings of one attack kind on one
	// named parameter or cookie from blocking, for a value the semantic
	// layer misjudges; they are still reported. They add up with those of
	// less specific policies.
	// +kubebuilder:validation:MaxItems=1024
	// +listType=map
	// +listMapKey=kind
	// +listMapKey=target
	// +optional
	ExcludedSemantic []SemanticExclusion `json:"excludedSemantic,omitempty"`
	// Context checks requests against an interface definition
	// (docs/design/context.md).
	// +optional
	Context *ContextSpec `json:"context,omitempty"`
	// Behavior counts what each source does over a window and acts at a
	// threshold (docs/design/behavior.md). It is taken whole from the most
	// specific policy that sets it: thresholds from different layers would
	// make a set nobody wrote.
	// +optional
	Behavior *BehaviorSpec `json:"behavior,omitempty"`
	// WaitingRoom limits how many people are on the route at once and lets
	// the others in first come, first served (docs/design/waiting-room.md).
	// Taken whole from the most specific policy that sets it.
	// +optional
	WaitingRoom *WaitingRoomSpec `json:"waitingRoom,omitempty"`
}

// WaitingRoomSpec is a route's waiting room. It manages load, not attacks:
// those let in are inspected as usual.
type WaitingRoomSpec struct {
	// ActiveUsers is how many may be on the route at once, across all of
	// the Gateway's proxies, each counting its share. 0 turns off a waiting
	// room set on a broader layer.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000000
	ActiveUsers int64 `json:"activeUsers"`
	// IdleTimeout is how long without a request before someone counts as
	// gone and frees a place: 1m to 1h, 5m by default.
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m') && duration(self) <= duration('1h')",message="idleTimeout is 1m to 1h"
	// +optional
	IdleTimeout *Duration `json:"idleTimeout,omitempty"`
}

// BehaviorMode switches the behaviour layer on a route.
// +kubebuilder:validation:Enum=Off;On
type BehaviorMode string

const (
	BehaviorOff BehaviorMode = "Off"
	BehaviorOn  BehaviorMode = "On"
)

// BehaviorAction is what a threshold does when a source reaches it: Record
// only reports, Challenge asks for a proof-of-work pass, Ban refuses the
// source for banSeconds.
// +kubebuilder:validation:Enum=Record;Challenge;Ban
type BehaviorAction string

const (
	BehaviorRecord    BehaviorAction = "Record"
	BehaviorChallenge BehaviorAction = "Challenge"
	BehaviorBan       BehaviorAction = "Ban"
)

// BehaviorThreshold is a count within the window and what reaching it does.
// The scan threshold is at most 32, the distinct rules the module keeps per
// source.
// +kubebuilder:validation:XValidation:rule="self.action == 'Ban' ? has(self.banSeconds) : !has(self.banSeconds)",message="banSeconds goes with Ban, and only with it"
type BehaviorThreshold struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4294967295
	Threshold int64          `json:"threshold"`
	Action    BehaviorAction `json:"action"`
	// BanSeconds is set with Ban, and only with it.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=86400
	// +optional
	BanSeconds *int64 `json:"banSeconds,omitempty"`
}

// BehaviorLogin counts a route's failed logins: requests with this method
// and path answered with one of the failure statuses.
// +kubebuilder:validation:XValidation:rule="self.action == 'Ban' ? has(self.banSeconds) : !has(self.banSeconds)",message="banSeconds goes with Ban, and only with it"
type BehaviorLogin struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4294967295
	Threshold int64          `json:"threshold"`
	Action    BehaviorAction `json:"action"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=86400
	// +optional
	BanSeconds *int64 `json:"banSeconds,omitempty"`
	// +kubebuilder:validation:Pattern=`^[A-Z]{1,16}$`
	Method string `json:"method"`
	// Path is matched as written: printable, without spaces, a query or a
	// fragment.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[!"$-/0-9:->@-~]*$`
	Path string `json:"path"`
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Minimum=300
	// +kubebuilder:validation:items:Maximum=599
	FailureStatuses []int32 `json:"failureStatuses"`
}

// RateAction is what a rate rule does to a source over its threshold:
// Record only reports, Limit answers 429 on this rule's requests while the
// count is over, Challenge and Ban are those of the thresholds.
// +kubebuilder:validation:Enum=Record;Limit;Challenge;Ban
type RateAction string

const (
	RateRecord    RateAction = "Record"
	RateLimit     RateAction = "Limit"
	RateChallenge RateAction = "Challenge"
	RateBan       RateAction = "Ban"
)

// RatePer is what a rate rule counts as one source: Address a single
// address (an IPv6 /64), Network the wider network (IPv4 /24, IPv6 /48).
// +kubebuilder:validation:Enum=Address;Network
type RatePer string

const (
	RatePerAddress RatePer = "Address"
	RatePerNetwork RatePer = "Network"
)

// PathMatch is how a rate rule's path is compared.
// +kubebuilder:validation:Enum=Prefix;Exact
type PathMatch string

const (
	PathPrefix PathMatch = "Prefix"
	PathExact  PathMatch = "Exact"
)

// BehaviorRate counts every request a source sends to some paths within a
// window, clean ones included (docs/design/behavior.md, section 13).
// +kubebuilder:validation:XValidation:rule="self.action == 'Ban' ? has(self.banSeconds) : !has(self.banSeconds)",message="banSeconds goes with Ban, and only with it"
type BehaviorRate struct {
	// Name keeps a rule's counts across changes of its threshold or window.
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]{1,63}$`
	Name string `json:"name"`
	// Per is Address unless set: counting by network would hold back the
	// ordinary users behind one carrier NAT or company egress too.
	// +kubebuilder:default=Address
	// +optional
	Per RatePer `json:"per,omitempty"`
	// +kubebuilder:default=Prefix
	// +optional
	PathMatch PathMatch `json:"pathMatch,omitempty"`
	// Path is compared with the normalised path without its query:
	// printable, without spaces, a query or a fragment.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[!"$-/0-9:->@-~]*$`
	Path string `json:"path"`
	// Methods are those counted; all when unset.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[A-Z]{1,16}$`
	// +listType=set
	// +optional
	Methods []string `json:"methods,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000000
	Threshold int64 `json:"threshold"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=3600
	WindowSeconds int64      `json:"windowSeconds"`
	Action        RateAction `json:"action"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=86400
	// +optional
	BanSeconds *int64 `json:"banSeconds,omitempty"`
}

// BehaviorSpec sets the behaviour layer. With mode On at least one
// threshold or rate rule is needed.
// +kubebuilder:validation:XValidation:rule="self.mode != 'On' || has(self.score) || has(self.scan) || has(self.enumeration) || has(self.login) || (has(self.rate) && size(self.rate) > 0)",message="mode On needs at least one of score, scan, enumeration, login and rate"
// +kubebuilder:validation:XValidation:rule="!has(self.scan) || self.scan.threshold <= 32",message="the scan threshold is at most 32"
type BehaviorSpec struct {
	Mode BehaviorMode `json:"mode"`
	// +optional
	Score *BehaviorThreshold `json:"score,omitempty"`
	// +optional
	Scan *BehaviorThreshold `json:"scan,omitempty"`
	// +optional
	Enumeration *BehaviorThreshold `json:"enumeration,omitempty"`
	// +optional
	Login *BehaviorLogin `json:"login,omitempty"`
	// Rate rules count every request; the list is taken whole with the rest
	// of the layer, never merged by name across policies.
	// +kubebuilder:validation:MaxItems=16
	// +listType=map
	// +listMapKey=name
	// +optional
	Rate []BehaviorRate `json:"rate,omitempty"`
	// Exempt networks are neither counted nor acted on; their requests are
	// still inspected.
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=43
	// +listType=set
	// +optional
	Exempt []string `json:"exempt,omitempty"`
}

// ContextMode is what the context layer does with a request that does not
// fit the definition: Off does not check, Record reports it, Block refuses
// it.
// +kubebuilder:validation:Enum=Off;Record;Block
type ContextMode string

const (
	ContextOff    ContextMode = "Off"
	ContextRecord ContextMode = "Record"
	ContextBlock  ContextMode = "Block"
)

// ContextFailure is what a route does when its definition cannot be used.
// +kubebuilder:validation:Enum=Skip;Reject
type ContextFailure string

const (
	ContextFailureSkip   ContextFailure = "Skip"
	ContextFailureReject ContextFailure = "Reject"
)

// UnknownParameters is what is done with a query parameter the definition
// does not have.
// +kubebuilder:validation:Enum=Allow;Record;Block
type UnknownParameters string

const (
	UnknownAllow  UnknownParameters = "Allow"
	UnknownRecord UnknownParameters = "Record"
	UnknownBlock  UnknownParameters = "Block"
)

// ContextSpec sets the context layer. Each field is inherited on its own;
// the definition is taken whole, with its base.
type ContextSpec struct {
	// OnFailure is what the route does when its definition cannot be had, is
	// refused or cannot be checked, as the control plane sees it: Skip, the
	// default, goes without the layer and reports it; Reject answers 503, and
	// also when the route has no usable WAF configuration at all. Reject does
	// not reach a definition only a proxy cannot read, whose route still goes
	// without the layer, counted as context-unavailable; nor a policy that is
	// itself rejected, even over another field, whose setting is then unknown.
	// It inherits: set on a Gateway or namespace, it closes every route below
	// that goes unchecked, not only those that named it.
	// +optional
	OnFailure *ContextFailure `json:"onFailure,omitempty"`
	// +optional
	Mode *ContextMode `json:"mode,omitempty"`
	// +optional
	Definition *DefinitionRef `json:"definition,omitempty"`
	// UnknownParameters applies under Block; Record by default, since many
	// definitions are incomplete.
	// +optional
	UnknownParameters *UnknownParameters `json:"unknownParameters,omitempty"`
}

// DefinitionRef names an OpenAPI 3.0 or 3.1 definition, as JSON, in a
// ConfigMap of the Gateway's namespace. The platform provides these: the
// ConfigMap must be immutable and one the Gateway's installation mounts.
type DefinitionRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	ConfigMap string `json:"configMap"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	Key string `json:"key"`
	// Base is the prefix before the definition's paths, such as /api.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^(/[-._~a-zA-Z0-9]+)+$`
	// +optional
	Base string `json:"base,omitempty"`
}

// SemanticExclusion names an attack kind and the value it is not blocked on.
type SemanticExclusion struct {
	// +kubebuilder:validation:Enum=sqli;xss;path-traversal;file-inclusion;command-injection;template-injection
	Kind string `json:"kind"`
	// Target is COLLECTION:name with COLLECTION one of ARGS, ARGS_NAMES and
	// REQUEST_COOKIES, the values the semantic layer reads, and the name
	// written out; or RAW_BODY:all, the scan of bodies that cannot be read, as a
	// whole. ARGS:name reaches that scan only on a body declared as a form.
	// Names match without regard to case.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^(RAW_BODY:all|(ARGS|ARGS_NAMES|REQUEST_COOKIES):[A-Za-z0-9_.\-\[\]$@~:]+)$`
	Target string `json:"target"`
}

// ExcludedTarget names a rule and the value it no longer reads.
type ExcludedTarget struct {
	// Rule is the id of a detection rule.
	// +kubebuilder:validation:Minimum=910000
	// +kubebuilder:validation:Maximum=944999
	Rule int64 `json:"rule"`
	// Target is COLLECTION:name with COLLECTION one of ARGS, ARGS_NAMES,
	// REQUEST_COOKIES, REQUEST_COOKIES_NAMES and REQUEST_HEADERS, and the
	// name written out; patterns are not accepted. Names match without
	// regard to case, as the engine compares them.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^(ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.\-\[\]$@~:]+$`
	Target string `json:"target"`
}

// WAFPolicyStatus reports whether the policy is in effect.
type WAFPolicyStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// WAFPolicy attaches WAF behaviour to a Gateway, a namespace or an HTTPRoute.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=mxwaf
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.targetRef.kind`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Level",type=string,JSONPath=`.spec.level`
type WAFPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WAFPolicySpec   `json:"spec"`
	Status WAFPolicyStatus `json:"status,omitempty"`
}

// WAFPolicyList is a list of WAFPolicy.
//
// +kubebuilder:object:root=true
type WAFPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WAFPolicy `json:"items"`
}
