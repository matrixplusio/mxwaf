package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// IPGroupSpec is a named list of client addresses that access policies refer
// to by name, so that one list kept in one place serves many policies.
//
// Entries are written as in an access policy: an IPv4 or IPv6 address or a
// CIDR prefix without host bits. The control plane checks them; a policy
// that refers to a group with a bad entry, or to a group that does not
// exist, closes the routes it targets rather than being skipped.
type IPGroupSpec struct {
	// Description says what the addresses are, for whoever reads the group.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Description string `json:"description,omitempty"`
	// Entries are the group's addresses. An empty group is accepted: as an
	// allow group it lets nobody through, as a deny group it refuses no one.
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:MaxLength=64
	// +listType=set
	// +optional
	Entries []string `json:"entries,omitempty"`
}

// IPGroup is a list of client addresses for access policies to allow or deny
// by name. A policy may refer to the groups of its own namespace and to the
// global groups, which live in the control plane's namespace; groups of any
// other namespace are out of its reach.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:categories=mxwaf
// +kubebuilder:printcolumn:name="Description",type=string,JSONPath=`.spec.description`
type IPGroup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec IPGroupSpec `json:"spec"`
}

// IPGroupList is a list of IPGroup.
//
// +kubebuilder:object:root=true
type IPGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []IPGroup `json:"items"`
}
