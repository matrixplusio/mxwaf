package controller

import (
	"context"
	"slices"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Field indexes over the cache. Any tenant can make events (a Gateway of
// another class, a Service, a policy naming nothing); with these an event
// costs what concerns this controller, not a list of every route on every
// replica.
const (
	// indexRouteParents: the Gateways (namespace/name) this controller's
	// entries in a route's status are about. A superset is fine: readers
	// check each entry with ourEntryFor.
	indexRouteParents = "mxwaf.routeParents"
	// indexRouteServices: the Services (namespace/name) a route sends to.
	indexRouteServices = "mxwaf.routeServices"
	// indexAuthServices: the Services an AuthPolicy calls, which are its
	// target route's as much as its backends (see allRoutes).
	indexAuthServices = "mxwaf.authServices"
	// indexConfigMaps: the ConfigMaps an object names that the CA cache
	// holds (configMapNamed): a Gateway's client certificate CAs, an
	// AuthPolicy's keys and CAs, an HTTPRoute's direct responses, a
	// BackendTLSPolicy's CAs.
	indexConfigMaps = "mxwaf.configMaps"
	// indexOIDCSecrets: the sign-in client Secrets an AuthPolicy names.
	indexOIDCSecrets = "mxwaf.oidcSecrets"
	// indexAccessGroups: the IP groups (namespace/name) an AccessPolicy
	// refers to, reachable or not.
	indexAccessGroups = "mxwaf.accessGroups"
)

// refKeys are refs as index values, once each.
func refKeys(refs []policy.ObjectRef) []string {
	var out []string
	for _, r := range refs {
		if k := objectKey(r.Namespace, r.Name); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// accessGroupKeys indexes the groups an access policy may refer to: its own
// namespace's and the global ones. A reference out of reach makes the
// policy invalid whatever the group holds, and is not followed: otherwise
// any tenant could tie its policies to another's group's events (review 4
// L-1).
func accessGroupKeys(global string) client.IndexerFunc {
	return func(obj client.Object) []string {
		p, ok := obj.(*v1alpha1.AccessPolicy)
		if !ok {
			return nil
		}
		var refs []policy.ObjectRef
		for _, r := range kube.GroupRefs(p) {
			if r.Namespace == p.Namespace || global != "" && r.Namespace == global {
				refs = append(refs, r)
			}
		}
		return refKeys(refs)
	}
}

func configMapKeys(obj client.Object) []string {
	switch o := obj.(type) {
	case *gatewayv1.Gateway:
		return refKeys(kube.FrontendCARefs(o))
	case *v1alpha1.AuthPolicy:
		return refKeys(kube.AuthConfigMapRefs([]v1alpha1.AuthPolicy{*o}))
	case *gatewayv1.HTTPRoute:
		return refKeys(kube.DirectResponseConfigMapRefs([]*gatewayv1.HTTPRoute{o}))
	case *gatewayv1.BackendTLSPolicy:
		return refKeys(kube.CAConfigMapRefs([]*gatewayv1.BackendTLSPolicy{o}))
	}
	return nil
}

func oidcSecretKeys(obj client.Object) []string {
	if p, ok := obj.(*v1alpha1.AuthPolicy); ok {
		return refKeys(kube.OIDCSecretRefs([]v1alpha1.AuthPolicy{*p}))
	}
	return nil
}

func objectKey(namespace, name string) string { return namespace + "/" + name }

func routeParentKeys(obj client.Object) []string {
	ro, ok := asRoute(obj)
	if !ok {
		return nil
	}
	var out []string
	for _, p := range ro.status.Parents {
		if string(p.ControllerName) != ControllerName {
			continue
		}
		ns := ro.namespace
		if p.ParentRef.Namespace != nil {
			ns = string(*p.ParentRef.Namespace)
		}
		if k := objectKey(ns, string(p.ParentRef.Name)); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

func routeServiceKeys(obj client.Object) []string {
	var out []string
	for _, s := range kube.RouteServices(obj) {
		if k := objectKey(s.Namespace, s.Name); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

func authServiceKeys(obj client.Object) []string {
	p, ok := obj.(*v1alpha1.AuthPolicy)
	if !ok {
		return nil
	}
	var out []string
	for _, refs := range kube.AuthServiceRefs([]v1alpha1.AuthPolicy{*p}) {
		for _, s := range refs {
			if k := objectKey(s.Namespace, s.Name); !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// routeTypes are the route kinds the cluster has, as allRoutes lists them.
func (r *Reconciler) routeTypes() []client.Object {
	out := []client.Object{&gatewayv1.HTTPRoute{}}
	if r.GRPCRoutes {
		out = append(out, &gatewayv1.GRPCRoute{})
	}
	if r.TLSRoutes {
		out = append(out, &gatewayv1.TLSRoute{})
	}
	if r.TCPRoutes {
		out = append(out, &gatewayv1.TCPRoute{})
	}
	return out
}

// indexFields registers the indexes above; before the cache starts.
func (r *Reconciler) indexFields(ctx context.Context, idx client.FieldIndexer) error {
	for _, o := range r.routeTypes() {
		if err := idx.IndexField(ctx, o, indexRouteParents, routeParentKeys); err != nil {
			return err
		}
		if err := idx.IndexField(ctx, o, indexRouteServices, routeServiceKeys); err != nil {
			return err
		}
	}
	if err := idx.IndexField(ctx, &v1alpha1.AccessPolicy{}, indexAccessGroups, accessGroupKeys(r.GroupNamespace)); err != nil {
		return err
	}
	named := []client.Object{&gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}}
	if r.AuthPolicies {
		if err := idx.IndexField(ctx, &v1alpha1.AuthPolicy{}, indexAuthServices, authServiceKeys); err != nil {
			return err
		}
		if err := idx.IndexField(ctx, &v1alpha1.AuthPolicy{}, indexOIDCSecrets, oidcSecretKeys); err != nil {
			return err
		}
		named = append(named, &v1alpha1.AuthPolicy{})
	}
	if r.BackendTLSPolicies {
		named = append(named, &gatewayv1.BackendTLSPolicy{})
	}
	for _, o := range named {
		if err := idx.IndexField(ctx, o, indexConfigMaps, configMapKeys); err != nil {
			return err
		}
	}
	return nil
}

// routesBy lists the routes of every kind whose index field holds value,
// without the Services of their AuthPolicies (allRoutes adds those).
func (r *Reconciler) routesBy(ctx context.Context, field, value string) ([]routeObject, error) {
	return r.listRoutes(ctx, client.MatchingFields{field: value})
}

// predicateTimeout bounds the cache reads of gatewayEvents.
const predicateTimeout = 2 * time.Second

// remembers reports whether memory holds anything of a Gateway, at the cost
// of a few map lookups.
func (r *Reconciler) remembers(namespace, name string) bool {
	key := storeKey(namespace, name)
	if _, ok := r.touched.Load(key); ok {
		return true
	}
	if r.Store.Get(key) != nil {
		return true
	}
	if _, ok := r.roomsBuiltFor.Load(key); ok {
		return true
	}
	r.mu.Lock()
	_, pending := r.pending[key]
	r.mu.Unlock()
	return pending || r.endpointThrottle != nil && r.endpointThrottle.has(namespace+"/"+name)
}

// gatewayEvents lets through the events of a Gateway this controller has
// to do with: of a class it owns before or after the change, or one it has
// built or written route status about, whatever its class now (moved away
// or deleted, it still has its cleanup). Any other Gateway (another
// implementation's, a made-up class) is not reconciled at all: each event
// would otherwise be a reconcile on every replica.
func (r *Reconciler) gatewayEvents() predicate.Predicate {
	concerns := func(objs ...client.Object) bool {
		// Bounded: this runs in the informer's handler, and a cache that
		// does not sync would hold every Gateway event behind it. Not
		// knowing in time lets the event through, as any error does.
		ctx, cancel := context.WithTimeout(context.Background(), predicateTimeout)
		defer cancel()
		for _, o := range objs {
			gw, ok := o.(*gatewayv1.Gateway)
			if !ok {
				// Not known not to be.
				return true
			}
			ours, err := r.ownsClass(ctx, string(gw.Spec.GatewayClassName))
			if err != nil || ours {
				return true
			}
		}
		gw, _ := objs[len(objs)-1].(*gatewayv1.Gateway)
		return r.knows(ctx, gw)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return concerns(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool { return concerns(e.ObjectOld, e.ObjectNew) },
		// Anything left of it in memory has its cleanup to run, whatever
		// became of its class (deleted first, say).
		DeleteFunc: func(e event.DeleteEvent) bool {
			return e.Object == nil || r.remembers(e.Object.GetNamespace(), e.Object.GetName()) || concerns(e.Object)
		},
		// Generic events come from this controller's own channels.
		GenericFunc: func(event.GenericEvent) bool { return true },
	}
}
