package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The ranges below are checked again by the control plane, which does not
// rely on the API server having applied them. They match the vendor-safe
// bounds documented in docs/design/configurable-layer.md; an unset field
// falls back to the layer above, not to any value chosen here.

// GatewayKind and GatewayGroup are what a GatewayPolicy targets.
const (
	GatewayKind  = "Gateway"
	GatewayGroup = "gateway.networking.k8s.io"
)

// GatewayPolicyTargetRef names the one Gateway, in the policy's own
// namespace, whose listener-level parameters this policy sets. Cross-namespace
// is refused: a tenant must not reach another's listener.
//
// +kubebuilder:validation:XValidation:rule="self.group == 'gateway.networking.k8s.io'",message="group must be gateway.networking.k8s.io"
// +kubebuilder:validation:XValidation:rule="self.kind == 'Gateway'",message="kind must be Gateway"
type GatewayPolicyTargetRef struct {
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group"`
	// +kubebuilder:validation:Enum=Gateway
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Name string `json:"name"`
}

// HTTP2Settings tunes the listeners' HTTP/2. Both values can only be made
// tighter than the gateway's defaults: a wider window or more streams per
// connection multiplies what one client connection can make the proxy hold,
// and the default connection cap is derived from a per-connection cost these
// would exceed, which would let any client exhaust the proxy's memory.
// Widening them belongs with that accounting (configurable-layer.md, batch
// 2). The per-stream window is not exposed: its default is already Envoy's
// minimum.
type HTTP2Settings struct {
	// ConnectionWindowBytes is the initial per-connection flow-control window.
	// +kubebuilder:validation:Minimum=65536
	// +kubebuilder:validation:Maximum=1048576
	// +optional
	ConnectionWindowBytes *int32 `json:"connectionWindowBytes,omitempty"`
	// MaxConcurrentStreams caps streams a client may hold open on one
	// connection at once.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// +optional
	MaxConcurrentStreams *int32 `json:"maxConcurrentStreams,omitempty"`
}

// GatewayPolicySpec sets listener-level Envoy parameters for the targeted
// Gateway. These belong to the whole listener and cannot be set per route;
// an omitted field keeps the value inherited from the GatewayClass or install
// level. No field here turns a safety baseline off: the idle and
// request-headers timeouts bound how long a slow or silent client holds a
// connection slot, so their ceilings stay a small multiple of the defaults
// (keeping every slot from being taken needs per-source limits, which these
// are not); buffers and connection caps are not exposed (see batch 2).
//
// +kubebuilder:validation:XValidation:rule="!has(self.connectTimeout) || duration(self.connectTimeout) >= duration('1s') && duration(self.connectTimeout) <= duration('75s')",message="connectTimeout must be from 1s to 75s"
// +kubebuilder:validation:XValidation:rule="!has(self.idleConnectionTimeout) || duration(self.idleConnectionTimeout) >= duration('1s') && duration(self.idleConnectionTimeout) <= duration('10m')",message="idleConnectionTimeout must be from 1s to 10m"
// +kubebuilder:validation:XValidation:rule="!has(self.requestHeadersTimeout) || duration(self.requestHeadersTimeout) >= duration('1s') && duration(self.requestHeadersTimeout) <= duration('30s')",message="requestHeadersTimeout must be from 1s to 30s"
// +kubebuilder:validation:XValidation:rule="!has(self.streamIdleTimeout) || duration(self.streamIdleTimeout) >= duration('1s') && duration(self.streamIdleTimeout) <= duration('1h')",message="streamIdleTimeout must be from 1s to 1h"
type GatewayPolicySpec struct {
	// TargetRef is the Gateway this policy sets parameters for.
	TargetRef    GatewayPolicyTargetRef `json:"targetRef"`
	ListenerSpec `json:",inline"`
	// MaxConnections lowers the client connections each of the Gateway's
	// proxies holds, below what the installation derives from their memory
	// limit; a higher value has no effect and the status says so. It is the
	// proxies' own setting: changing it rolls the Gateway's proxy pods.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10000000
	// +optional
	MaxConnections *int64 `json:"maxConnections,omitempty"`
	// Location is where the Gateway's sites are, for the dashboard's map;
	// it changes nothing the Gateway does.
	// +optional
	Location *SiteLocation `json:"location,omitempty"`
}

// SiteLocation is a named point. Degrees are text: Kubernetes objects carry
// no floating point numbers.
type SiteLocation struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Name string `json:"name"`
	// +kubebuilder:validation:Pattern=`^[A-Z]{2}$`
	// +optional
	Country string `json:"country,omitempty"`
	// +kubebuilder:validation:Pattern=`^-?[0-9]{1,2}(\.[0-9]{1,6})?$`
	Lat string `json:"lat"`
	// +kubebuilder:validation:Pattern=`^-?[0-9]{1,3}(\.[0-9]{1,6})?$`
	Lon string `json:"lon"`
}

// ListenerSpec is the listener parameters, as a GatewayPolicy, a class's
// parameter ConfigMap and the install's values all write them: one shape, so
// that the three layers read alike and are checked by one function.
type ListenerSpec struct {
	// +optional
	ConnectTimeout *Duration `json:"connectTimeout,omitempty"`
	// +optional
	IdleConnectionTimeout *Duration `json:"idleConnectionTimeout,omitempty"`
	// +optional
	RequestHeadersTimeout *Duration `json:"requestHeadersTimeout,omitempty"`
	// +optional
	StreamIdleTimeout *Duration `json:"streamIdleTimeout,omitempty"`
	// +optional
	HTTP2 *HTTP2Settings `json:"http2,omitempty"`
	// MaxRequestHeaders caps the number of request headers the listeners
	// accept. Their total size stays capped at 60 KiB whatever this is.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=200
	// +optional
	MaxRequestHeaders *int32 `json:"maxRequestHeaders,omitempty"`
}

// GatewayPolicyStatus carries Accepted, with reason Accepted, Invalid,
// Conflicted (another policy already targets this Gateway) or TargetNotFound.
type GatewayPolicyStatus struct {
	// +kubebuilder:validation:MaxItems=8
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// GatewayPolicy sets listener-level parameters for one Gateway of its
// namespace. A Gateway that several policies target takes the oldest one's
// settings; the others are marked Conflicted.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=mxwaf
type GatewayPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GatewayPolicySpec   `json:"spec"`
	Status GatewayPolicyStatus `json:"status,omitempty"`
}

// GatewayPolicyList is a list of GatewayPolicy.
//
// +kubebuilder:object:root=true
type GatewayPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatewayPolicy `json:"items"`
}
