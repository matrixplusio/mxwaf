package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessPolicySpec says which client addresses may reach the target. The
// client address is the one the gateway derives from the connection and its
// trusted-proxies annotation, never a header the client sets on its own.
//
// Entries are an IPv4 or IPv6 address or a CIDR prefix without host bits,
// such as 10.0.0.0/8. The control plane checks them; a policy with a bad
// entry closes the routes it targets rather than being skipped.
type AccessPolicySpec struct {
	TargetRef TargetRef `json:"targetRef"`

	// Allow, when set, is the only set of addresses let through. The most
	// specific policy that sets it decides it on its own, so a route can
	// narrow what its namespace or gateway allows. To refuse everyone, deny
	// 0.0.0.0/0 and ::/0; an empty list is not accepted, because an empty
	// list and an absent one are too easily confused.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:MaxLength=64
	// +listType=set
	// +optional
	Allow []string `json:"allow,omitempty"`
	// Deny addresses are refused whatever Allow says. They add up with those
	// of less specific policies: a route cannot lift what its gateway denies.
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:MaxLength=64
	// +listType=set
	// +optional
	Deny []string `json:"deny,omitempty"`
	// AllowGroups adds the entries of these IP groups to Allow. Setting it
	// sets Allow, even without entries of its own: the policy then lets
	// through only the groups' addresses, and nobody if they are empty.
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	// +optional
	AllowGroups []IPGroupRef `json:"allowGroups,omitempty"`
	// DenyGroups adds the entries of these IP groups to Deny.
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	// +optional
	DenyGroups []IPGroupRef `json:"denyGroups,omitempty"`
}

// IPGroupRef names an IPGroup: one of the policy's own namespace, or a
// global one in the control plane's namespace. A group elsewhere, or one
// that does not exist, makes the policy invalid.
type IPGroupRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// Namespace is empty for the policy's own namespace, or the control
	// plane's for a global group.
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// AccessPolicyStatus reports whether the policy is in effect.
type AccessPolicyStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AccessPolicy allows or denies client addresses on a Gateway, a namespace
// or an HTTPRoute. A refused request is answered 403 before the WAF sees it.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=mxwaf
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.targetRef.kind`
type AccessPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessPolicySpec   `json:"spec"`
	Status AccessPolicyStatus `json:"status,omitempty"`
}

// AccessPolicyList is a list of AccessPolicy.
//
// +kubebuilder:object:root=true
type AccessPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessPolicy `json:"items"`
}
