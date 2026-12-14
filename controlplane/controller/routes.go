package controller

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// routeObject is a route of any kind as far as attachment and status go,
// which is the same for all.
type routeObject struct {
	// obj is the object itself; status points into it, so that a change to
	// status is written by updating obj.
	obj        client.Object
	kind       string
	namespace  string
	generation int64
	parents    []gatewayv1.ParentReference
	status     *gatewayv1.RouteStatus
	// services are the Services the route's rules refer to, in any
	// namespace, whether or not a ReferenceGrant permits it: a grant that
	// appears later must find them.
	services []policy.ObjectRef
	// ref is how the conversion names the route (see kube.GRPCRouteRef).
	ref policy.ObjectRef
}

func asRoute(obj client.Object) (routeObject, bool) {
	var out routeObject
	switch o := obj.(type) {
	case *gatewayv1.HTTPRoute:
		out = routeObject{obj: o, kind: "HTTPRoute", namespace: o.Namespace, generation: o.Generation,
			parents: o.Spec.ParentRefs, status: &o.Status.RouteStatus,
			ref: policy.ObjectRef{Namespace: o.Namespace, Name: o.Name}}
	case *gatewayv1.GRPCRoute:
		out = routeObject{obj: o, kind: "GRPCRoute", namespace: o.Namespace, generation: o.Generation,
			parents: o.Spec.ParentRefs, status: &o.Status.RouteStatus, ref: kube.GRPCRouteRef(o.Namespace, o.Name)}
	case *gatewayv1.TLSRoute:
		out = routeObject{obj: o, kind: "TLSRoute", namespace: o.Namespace, generation: o.Generation,
			parents: o.Spec.ParentRefs, status: &o.Status.RouteStatus, ref: kube.L4RouteRef("TLSRoute", o.Namespace, o.Name)}
	case *gatewayv1.TCPRoute:
		out = routeObject{obj: o, kind: "TCPRoute", namespace: o.Namespace, generation: o.Generation,
			parents: o.Spec.ParentRefs, status: &o.Status.RouteStatus, ref: kube.L4RouteRef("TCPRoute", o.Namespace, o.Name)}
	default:
		return routeObject{}, false
	}
	out.services = kube.RouteServices(obj)
	return out, true
}

// allRoutes lists the routes of every kind the cluster has.
func (r *Reconciler) allRoutes(ctx context.Context, opts ...client.ListOption) ([]routeObject, error) {
	out, err := r.listRoutes(ctx, opts...)
	if err != nil {
		return nil, err
	}
	// The Services an HTTPRoute's AuthPolicy asks (keys, authorization) are
	// the route's as much as its backends: their endpoints are read, and
	// their changes rebuild the route's Gateways, the same way.
	if r.AuthPolicies {
		var auth v1alpha1.AuthPolicyList
		if err := r.Client.List(ctx, &auth, opts...); err != nil {
			return nil, err
		}
		services := kube.AuthServiceRefs(auth.Items)
		for i := range out {
			if out[i].kind == "HTTPRoute" {
				out[i].services = append(out[i].services, services[out[i].ref]...)
			}
		}
	}
	return out, nil
}

// listRoutes lists the routes of every kind the cluster has, as they are.
func (r *Reconciler) listRoutes(ctx context.Context, opts ...client.ListOption) ([]routeObject, error) {
	var https gatewayv1.HTTPRouteList
	if err := r.Client.List(ctx, &https, opts...); err != nil {
		return nil, err
	}
	var grpcs gatewayv1.GRPCRouteList
	if r.GRPCRoutes {
		if err := r.Client.List(ctx, &grpcs, opts...); err != nil {
			return nil, err
		}
	}
	var tlss gatewayv1.TLSRouteList
	if r.TLSRoutes {
		if err := r.Client.List(ctx, &tlss, opts...); err != nil {
			return nil, err
		}
	}
	var tcps gatewayv1.TCPRouteList
	if r.TCPRoutes {
		if err := r.Client.List(ctx, &tcps, opts...); err != nil {
			return nil, err
		}
	}
	out := make([]routeObject, 0, len(https.Items)+len(grpcs.Items)+len(tlss.Items)+len(tcps.Items))
	for i := range https.Items {
		ro, _ := asRoute(&https.Items[i])
		out = append(out, ro)
	}
	for i := range grpcs.Items {
		ro, _ := asRoute(&grpcs.Items[i])
		out = append(out, ro)
	}
	for i := range tlss.Items {
		ro, _ := asRoute(&tlss.Items[i])
		out = append(out, ro)
	}
	for i := range tcps.Items {
		ro, _ := asRoute(&tcps.Items[i])
		out = append(out, ro)
	}
	return out, nil
}

// routeRefersTo reports whether any parent reference of the route names the
// Gateway, by the same rule the conversion uses.
func routeRefersTo(ro routeObject, gw *gatewayv1.Gateway) bool {
	for _, ref := range ro.parents {
		if kube.RefersTo(ref, ro.namespace, gw) {
			return true
		}
	}
	return false
}
