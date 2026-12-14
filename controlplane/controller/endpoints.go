package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// The control plane reads every EndpointSlice in the cluster: a route may
// name a Service in any namespace that has routes, and that set changes with
// the routes, while the cache's namespaces are fixed when it starts. It is
// read-only, as for Services, and the cache keeps only what the conversion
// reads (EndpointSliceTransform), and, unless hand-written slices are allowed,
// only the endpointslice controller's slices (EndpointSliceSelector).
//
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch

// endpointCoalesce is the least time between two rebuilds of one Gateway that
// endpoint changes set off: a rolling update changes slices many times a
// second, and each rebuild is the whole Gateway. Endpoints reach the proxies
// over EDS, so the rebuild does not touch their listeners.
const endpointCoalesce = time.Second

// EndpointSliceSelector is what the manager's cache holds of EndpointSlices
// when only the endpointslice controller's count.
func EndpointSliceSelector() map[string]string {
	return map[string]string{discoveryv1.LabelManagedBy: kube.EndpointSliceController}
}

// EndpointSliceTransform drops what the conversion does not read from an
// EndpointSlice before the cache keeps it: in a large cluster these are most
// of the bytes (topology, hints, the Pods they point to).
func EndpointSliceTransform(obj any) (any, error) {
	s, ok := obj.(*discoveryv1.EndpointSlice)
	if !ok {
		return obj, nil
	}
	s.ManagedFields, s.Annotations, s.OwnerReferences = nil, nil, nil
	for i := range s.Endpoints {
		e := &s.Endpoints[i]
		e.Hostname, e.TargetRef, e.NodeName, e.Zone, e.Hints, e.DeprecatedTopology = nil, nil, nil, nil, nil, nil
	}
	return s, nil
}

// endpoints reads the EndpointSlices of the Services the Gateway's routes
// refer to. Each Service's own are listed by its label, in its namespace:
// listing every slice of the cluster on every rebuild would copy them all.
func (r *Reconciler) endpoints(ctx context.Context, in kube.Input, routes []routeObject, families map[policy.ObjectRef]corev1.IPFamily) (map[policy.ObjectRef]kube.ServiceEndpoints, error) {
	seen := map[policy.ObjectRef]bool{}
	var items []discoveryv1.EndpointSlice
	for _, ro := range routes {
		for _, ref := range ro.services {
			if _, ok := in.Services[ref]; !ok || seen[ref] || !kube.ServiceGranted(in.Grants, ro.kind, ro.namespace, ref.Namespace, ref.Name) {
				continue
			}
			seen[ref] = true
			var list discoveryv1.EndpointSliceList
			if err := r.Client.List(ctx, &list, client.InNamespace(ref.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: ref.Name}); err != nil {
				return nil, fmt.Errorf("listing the EndpointSlices of %s: %w", ref, err)
			}
			items = append(items, list.Items...)
		}
	}
	return kube.Endpoints(items, families, r.UnmanagedEndpointSlices), nil
}

// forgetThrottled drops what the endpoint throttle keeps of a Gateway that
// is gone, so that its table does not grow with every Gateway ever made.
func (r *Reconciler) forgetThrottled(namespace, name string) {
	if r.endpointThrottle != nil {
		r.endpointThrottle.forget(namespace + "/" + name)
	}
}

// gatewaysOfEndpointSlice passes a slice's change on to the Gateways whose
// routes use its Service, through the throttle.
func (r *Reconciler) gatewaysOfEndpointSlice(ctx context.Context, obj client.Object) []reconcile.Request {
	s, ok := obj.(*discoveryv1.EndpointSlice)
	if !ok || r.endpointThrottle == nil {
		return nil
	}
	name := s.Labels[discoveryv1.LabelServiceName]
	if name == "" || (!r.UnmanagedEndpointSlices && s.Labels[discoveryv1.LabelManagedBy] != kube.EndpointSliceController) {
		return nil
	}
	svc := &corev1.Service{}
	svc.Namespace, svc.Name = s.Namespace, name
	for _, req := range r.gatewaysUsingService(ctx, svc) {
		r.endpointThrottle.signal(req.Namespace + "/" + req.Name)
	}
	return nil
}
