// Package v1alpha1 contains the Kubernetes resources of the control plane.
//
// +kubebuilder:object:generate=true
// +groupName=mxwaf.matrixplus.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupName is the API group of every resource in this package.
const GroupName = "mxwaf.matrixplus.io"

// AnnotationTrustedProxies on a Gateway lists, comma-separated, the address
// ranges of the proxies in front of it, such as a cloud load balancer.
// X-Forwarded-For is believed only as far as those proxies wrote it; the
// client address that access policies and the WAF see is taken from there.
// Absent means none: the address is the connection's peer.
const AnnotationTrustedProxies = GroupName + "/trusted-proxies"

// GroupVersion identifies this version of the API group.
var GroupVersion = schema.GroupVersion{Group: GroupName, Version: "v1alpha1"}

// AddToScheme registers the types of this package.
func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &WAFPolicy{}, &WAFPolicyList{}, &AccessPolicy{}, &AccessPolicyList{}, &BackendPolicy{}, &BackendPolicyList{}, &AuthPolicy{}, &AuthPolicyList{}, &GatewayPolicy{}, &GatewayPolicyList{}, &IPGroup{}, &IPGroupList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
