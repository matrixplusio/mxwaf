package kube

import (
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// RouteServices are the Services a route of any kind sends to: its
// backends and its mirrors' targets, in any namespace, whether or not a
// ReferenceGrant permits it. The controller watches them; the management
// API's route guard asks who already serves a Service. One list for both
// routes' own references, so that a filter carrying a backend cannot be
// counted by one and not the other. The Services an AuthPolicy calls are
// not here: the controller adds them, the guard does not count them yet.
func RouteServices(obj client.Object) []policy.ObjectRef {
	var out []policy.ObjectRef
	switch o := obj.(type) {
	case *gatewayv1.HTTPRoute:
		for _, rule := range o.Spec.Rules {
			for _, b := range rule.BackendRefs {
				out = append(out, ServiceOf(o.Namespace, b.BackendRef.BackendObjectReference))
				out = append(out, mirroredServices(o.Namespace, b.Filters)...)
			}
			out = append(out, mirroredServices(o.Namespace, rule.Filters)...)
		}
	case *gatewayv1.GRPCRoute:
		for _, rule := range o.Spec.Rules {
			for _, b := range rule.BackendRefs {
				out = append(out, ServiceOf(o.Namespace, b.BackendRef.BackendObjectReference))
				out = append(out, grpcMirroredServices(o.Namespace, b.Filters)...)
			}
			out = append(out, grpcMirroredServices(o.Namespace, rule.Filters)...)
		}
	case *gatewayv1.TLSRoute:
		for _, rule := range o.Spec.Rules {
			for _, b := range rule.BackendRefs {
				out = append(out, ServiceOf(o.Namespace, b.BackendObjectReference))
			}
		}
	case *gatewayv1.TCPRoute:
		for _, rule := range o.Spec.Rules {
			for _, b := range rule.BackendRefs {
				out = append(out, ServiceOf(o.Namespace, b.BackendObjectReference))
			}
		}
	}
	return out
}

// mirroredServices are the Services an HTTPRoute's mirror filters copy
// requests to. They are backends like any other: without them their
// EndpointSlices would never be read, and a mirror would send to a cluster
// with no endpoints.
func mirroredServices(routeNamespace string, filters []gatewayv1.HTTPRouteFilter) []policy.ObjectRef {
	var out []policy.ObjectRef
	for _, f := range filters {
		if f.RequestMirror != nil {
			out = append(out, ServiceOf(routeNamespace, f.RequestMirror.BackendRef))
		}
	}
	return out
}

// grpcMirroredServices is mirroredServices for a GRPCRoute's filters.
func grpcMirroredServices(routeNamespace string, filters []gatewayv1.GRPCRouteFilter) []policy.ObjectRef {
	var out []policy.ObjectRef
	for _, f := range filters {
		if f.RequestMirror != nil {
			out = append(out, ServiceOf(routeNamespace, f.RequestMirror.BackendRef))
		}
	}
	return out
}

// ServiceOf names the Service a backend reference points at: in its own
// namespace when it names one, else in the route's. Kind and group are not
// looked at: counting a non-Service by name errs on the side of watching.
func ServiceOf(routeNamespace string, b gatewayv1.BackendObjectReference) policy.ObjectRef {
	ns := routeNamespace
	if b.Namespace != nil {
		ns = string(*b.Namespace)
	}
	return policy.ObjectRef{Namespace: ns, Name: string(b.Name)}
}
