package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The limits below are checked again by the control plane, which does not
// rely on the API server having applied them.

// Duration is Gateway API's duration syntax (GEP-2257), such as 1s, 500ms or
// 1h30m.
// +kubebuilder:validation:Pattern=`^([0-9]{1,5}(h|m|s|ms)){1,4}$`
type Duration string

// KindService is the kind a BackendPolicy targets.
const KindService = "Service"

// BackendPolicyTargetRef names a Service of the policy's own namespace, and
// optionally one of its ports by name.
//
// size() rather than an empty string literal: see TargetRef.
//
// +kubebuilder:validation:XValidation:rule="!has(self.group) || size(self.group) == 0",message="group must be empty: only core Services are targeted"
type BackendPolicyTargetRef struct {
	// Group is empty, the core group.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Group string `json:"group,omitempty"`
	// +kubebuilder:validation:Enum=Service
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// SectionName is the name of one of the Service's ports; without it the
	// policy applies to all of them.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	SectionName *string `json:"sectionName,omitempty"`
}

// LoadBalancerType is how requests are spread over a backend's endpoints.
// +kubebuilder:validation:Enum=RoundRobin;LeastRequest;Random;ConsistentHash
type LoadBalancerType string

const (
	LoadBalancerRoundRobin     LoadBalancerType = "RoundRobin"
	LoadBalancerLeastRequest   LoadBalancerType = "LeastRequest"
	LoadBalancerRandom         LoadBalancerType = "Random"
	LoadBalancerConsistentHash LoadBalancerType = "ConsistentHash"
)

// LoadBalancer sets the balancing algorithm.
//
// Envoy has slow start for round robin and least request only.
//
// +kubebuilder:validation:XValidation:rule="self.type == 'ConsistentHash' ? has(self.consistentHash) : !has(self.consistentHash)",message="consistentHash goes with type ConsistentHash, and only with it"
// +kubebuilder:validation:XValidation:rule="!has(self.slowStart) || self.type == 'RoundRobin' || self.type == 'LeastRequest'",message="slowStart goes with RoundRobin or LeastRequest only"
type LoadBalancer struct {
	Type LoadBalancerType `json:"type"`
	// +optional
	ConsistentHash *ConsistentHash `json:"consistentHash,omitempty"`
	// +optional
	SlowStart *SlowStart `json:"slowStart,omitempty"`
}

// SlowStart ramps up the traffic a new endpoint gets over the window.
// +kubebuilder:validation:XValidation:rule="duration(self.window) >= duration('1s') && duration(self.window) <= duration('10m')",message="window must be from 1s to 10m"
type SlowStart struct {
	Window Duration `json:"window"`
}

// ConsistentHash keeps requests with the same key on the same endpoint while
// the endpoints stay the same; when they change, part of the keys move.
// Exactly one key is set.
// +kubebuilder:validation:XValidation:rule="(has(self.header) ? 1 : 0) + (has(self.cookie) ? 1 : 0) + (has(self.sourceIP) ? 1 : 0) == 1",message="exactly one of header, cookie and sourceIP"
type ConsistentHash struct {
	// Header hashes on a request header. The client chooses its value, and
	// so the endpoint.
	// +optional
	Header *HashHeader `json:"header,omitempty"`
	// Cookie hashes on a cookie, which the proxy sets when the request has
	// none.
	// +optional
	Cookie *HashCookie `json:"cookie,omitempty"`
	// SourceIP hashes on the client address.
	// +optional
	SourceIP *HashSourceIP `json:"sourceIP,omitempty"`
}

// HashHeader names the header hashed on.
type HashHeader struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9!#$%&'*+\-.^_|~]+$`
	Name string `json:"name"`
}

// HashCookie names the cookie hashed on and how long the one the proxy sets
// lasts.
// +kubebuilder:validation:XValidation:rule="duration(self.ttl) >= duration('1s') && duration(self.ttl) <= duration('24h')",message="ttl must be from 1s to 24h"
type HashCookie struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_.-]+$`
	Name string   `json:"name"`
	TTL  Duration `json:"ttl"`
	// Path is the cookie's Path attribute; no semicolon, so it cannot add
	// attributes of its own.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[!-:<-~]*$`
	// +optional
	Path string `json:"path,omitempty"`
}

// HashSourceIP has no settings.
type HashSourceIP struct{}

// CircuitBreaker caps what the proxies send one backend at once. Unset
// fields keep the gateway's defaults: for a backend of HTTP routes,
// connections capped at the proxies' own client connection cap and 1024
// requests waiting for a connection, over which Envoy answers 503 at once;
// active requests uncapped; retries held to a budget. maxConnections may
// lower that cap, never raise it: a value over the proxies' own cap is held
// to it, as their memory is sized for that many.
type CircuitBreaker struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	// +optional
	MaxConnections *int32 `json:"maxConnections,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	// +optional
	MaxPendingRequests *int32 `json:"maxPendingRequests,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	// +optional
	MaxRequests *int32 `json:"maxRequests,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	// +optional
	MaxRetries *int32 `json:"maxRetries,omitempty"`
}

// OutlierDetection ejects endpoints that keep failing for a while. Unset
// fields keep Envoy's defaults.
// +kubebuilder:validation:XValidation:rule="!has(self.interval) || duration(self.interval) >= duration('1s') && duration(self.interval) <= duration('5m')",message="interval must be from 1s to 5m"
// +kubebuilder:validation:XValidation:rule="!has(self.baseEjectionTime) || duration(self.baseEjectionTime) >= duration('1s') && duration(self.baseEjectionTime) <= duration('1h')",message="baseEjectionTime must be from 1s to 1h"
type OutlierDetection struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000
	// +optional
	Consecutive5xx *int32 `json:"consecutive5xx,omitempty"`
	// ConsecutiveGatewayErrors counts 502, 503 and 504 and failed
	// connections.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000
	// +optional
	ConsecutiveGatewayErrors *int32 `json:"consecutiveGatewayErrors,omitempty"`
	// +optional
	Interval *Duration `json:"interval,omitempty"`
	// +optional
	BaseEjectionTime *Duration `json:"baseEjectionTime,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// +optional
	MaxEjectionPercent *int32 `json:"maxEjectionPercent,omitempty"`
}

// StatusRange is a range of HTTP statuses, both ends included.
// +kubebuilder:validation:XValidation:rule="self.start <= self.end",message="start must not exceed end"
type StatusRange struct {
	// +kubebuilder:validation:Minimum=100
	// +kubebuilder:validation:Maximum=599
	Start int32 `json:"start"`
	// +kubebuilder:validation:Minimum=100
	// +kubebuilder:validation:Maximum=599
	End int32 `json:"end"`
}

// HTTPHealthCheck is the request the proxies send each endpoint.
type HTTPHealthCheck struct {
	// Path is sent to the endpoint's own address: printable, no spaces, no
	// scheme or host.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[!-\[\]-~]*$`
	// +kubebuilder:validation:XValidation:rule="!self.startsWith('//')",message="path must not start with //"
	Path string `json:"path"`
	// ExpectedStatuses are the healthy answers; 200 when unset.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	// +optional
	ExpectedStatuses []StatusRange `json:"expectedStatuses,omitempty"`
}

// HealthCheck checks each endpoint actively. Only HTTP is supported.
// +kubebuilder:validation:XValidation:rule="duration(self.interval) >= duration('1s') && duration(self.interval) <= duration('5m')",message="interval must be from 1s to 5m"
// +kubebuilder:validation:XValidation:rule="duration(self.timeout) > duration('0s') && duration(self.timeout) <= duration(self.interval)",message="timeout must be above 0 and not exceed interval"
type HealthCheck struct {
	HTTP     HTTPHealthCheck `json:"http"`
	Interval Duration        `json:"interval"`
	Timeout  Duration        `json:"timeout"`
	// HealthyThreshold is 2 when unset.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	// +optional
	HealthyThreshold *int32 `json:"healthyThreshold,omitempty"`
	// UnhealthyThreshold is 3 when unset.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	// +optional
	UnhealthyThreshold *int32 `json:"unhealthyThreshold,omitempty"`
}

// BackendPolicySpec sets how the proxies treat the targeted Service ports.
// An omitted section keeps Envoy's defaults.
type BackendPolicySpec struct {
	// TargetRefs are Services of the policy's namespace. A Service port
	// that several policies target takes the oldest one's settings.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(a, self.exists_one(b, a.name == b.name && (has(a.sectionName) ? has(b.sectionName) && a.sectionName == b.sectionName : !has(b.sectionName))))",message="each target may be listed once"
	// +listType=atomic
	TargetRefs []BackendPolicyTargetRef `json:"targetRefs"`
	// +optional
	LoadBalancer *LoadBalancer `json:"loadBalancer,omitempty"`
	// +optional
	CircuitBreaker *CircuitBreaker `json:"circuitBreaker,omitempty"`
	// +optional
	OutlierDetection *OutlierDetection `json:"outlierDetection,omitempty"`
	// +optional
	HealthCheck *HealthCheck `json:"healthCheck,omitempty"`
	// SendTimeout is how long data sent to a backend of HTTP routes may go
	// unacknowledged, a backend that stopped reading included, before the
	// connection is ended: 10s to 5m, 30s when unset. A backend that pauses
	// reading an upload for longer than this has the request cut with a
	// 503. It does not apply to forwarded connections (TLSRoute, TCPRoute).
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('10s') && duration(self) <= duration('5m')",message="sendTimeout is 10s to 5m"
	// +optional
	SendTimeout *Duration `json:"sendTimeout,omitempty"`
}

// BackendPolicyTargetStatus is what became of one targetRef. Its reference
// is a copy without the spec's validation, so that status can still be
// written for a target the spec should not have let through.
type BackendPolicyTargetStatus struct {
	TargetRef BackendPolicyStatusRef `json:"targetRef"`
	// Conditions holds Accepted, with reason Accepted, Invalid, Conflicted
	// or TargetNotFound.
	// +kubebuilder:validation:MaxItems=8
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// BackendPolicyStatusRef repeats a targetRef in status.
type BackendPolicyStatusRef struct {
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Group string `json:"group,omitempty"`
	// +kubebuilder:validation:MaxLength=253
	Kind string `json:"kind"`
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=253
	// +optional
	SectionName string `json:"sectionName,omitempty"`
}

// BackendPolicyStatus has one entry per targetRef, in the spec's order.
type BackendPolicyStatus struct {
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	// +optional
	Targets []BackendPolicyTargetStatus `json:"targets,omitempty"`
}

// BackendPolicy sets load balancing, circuit breaking, outlier detection and
// health checks for Services of its namespace.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=mxwaf
type BackendPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   BackendPolicySpec   `json:"spec"`
	Status BackendPolicyStatus `json:"status,omitempty"`
}

// BackendPolicyList is a list of BackendPolicy.
//
// +kubebuilder:object:root=true
type BackendPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BackendPolicy `json:"items"`
}
