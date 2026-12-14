package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// authInput reads what client certificate validation and AuthPolicies need:
// the ConfigMaps they name, and the policies, resolved into in.Auth. It
// returns the policies, for their status.
func (r *Reconciler) authInput(ctx context.Context, gw *gatewayv1.Gateway, in *kube.Input) ([]v1alpha1.AuthPolicy, error) {
	var list v1alpha1.AuthPolicyList
	if r.AuthPolicies {
		if err := r.Client.List(ctx, &list); err != nil {
			return nil, err
		}
	}
	in.ConfigMaps = map[policy.ObjectRef]map[string]string{}
	// The Gateway's own: its client certificate CAs, its routes' direct
	// responses. What the policies name comes with authJudgeInput.
	if err := r.readConfigMaps(ctx, append(kube.FrontendCARefs(gw), kube.DirectResponseConfigMapRefs(in.Routes)...), in); err != nil {
		return nil, err
	}
	past := pastOf[v1alpha1.AuthPolicy](r, kube.QuotaAuthPolicies, list.Items)
	if err := r.authJudgeInput(ctx, within[v1alpha1.AuthPolicy](list.Items, past), in); err != nil {
		return nil, err
	}
	in.Auth = kube.ResolveAuthPoliciesPast(list.Items, *in, r.JWKSAllowedHosts, past)
	return list.Items, nil
}

// readConfigMaps adds to in.ConfigMaps those of refs the CA cache holds.
func (r *Reconciler) readConfigMaps(ctx context.Context, refs []policy.ObjectRef, in *kube.Input) error {
	in.ConfigMapsReadable = r.CAConfigMaps != nil
	if in.ConfigMaps == nil {
		in.ConfigMaps = map[policy.ObjectRef]map[string]string{}
	}
	if !in.ConfigMapsReadable {
		return nil
	}
	for _, ref := range refs {
		if _, done := in.ConfigMaps[ref]; done {
			continue
		}
		var cm corev1.ConfigMap
		if err := r.CAConfigMaps.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &cm); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return err
		}
		in.ConfigMaps[ref] = cm.Data
	}
	return nil
}

// authJudgeInput fills what judging AuthPolicies reads, the one way for
// every Gateway's build and for the status refresh
// (refreshServicePolicyStatus): judged on different input, the two would
// write different status and undo each other's. The caller has put in the
// cluster's Services (r.services) and grants (r.grants), and the backend
// TLS of their ports (r.backendTLS), which a policy's Services are resolved
// with as a route's backends are (kube.resolveBackend). Added here: how
// backends are reached and spoken to (WebSocket off, EndpointSlices or
// cluster IP), the ConfigMaps the policies name, the routes they target,
// each read from the cluster by name rather than taken from a Gateway's
// own (a Gateway not serving a route would judge a sign-in on it
// otherwise), and the sign-ins' client secrets.
func (r *Reconciler) authJudgeInput(ctx context.Context, items []v1alpha1.AuthPolicy, in *kube.Input) error {
	in.WebSocketOff = r.WebSocketOff
	if !r.ClusterIPBackends {
		// Non-nil is what says backends are reached by their endpoints;
		// which endpoints a policy's Service has changes no verdict, and a
		// Gateway's build holds only those its routes use.
		in.UnmanagedEndpointSlices = r.UnmanagedEndpointSlices
		if in.Endpoints == nil {
			in.Endpoints = map[policy.ObjectRef]kube.ServiceEndpoints{}
		}
	}
	if err := r.readConfigMaps(ctx, kube.AuthConfigMapRefs(items), in); err != nil {
		return err
	}
	in.ClusterHTTPRoutes = map[policy.ObjectRef]bool{}
	in.AuthRoutes = map[policy.ObjectRef]*gatewayv1.HTTPRoute{}
	for i := range items {
		ref := policy.ObjectRef{Namespace: items[i].Namespace, Name: items[i].Spec.TargetRef.Name}
		if ref.Name == "" {
			// No such route, and no name to ask the cache about.
			continue
		}
		if _, done := in.AuthRoutes[ref]; done {
			continue
		}
		var route gatewayv1.HTTPRoute
		switch err := r.Client.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &route); {
		case err == nil:
			in.ClusterHTTPRoutes[ref] = true
			in.AuthRoutes[ref] = &route
		case !apierrors.IsNotFound(err):
			return err
		}
	}
	return r.oidcInput(ctx, items, in)
}

// gatewaysOfAuthPolicy rebuilds the Gateways of the route the policy
// targets. Old and new objects are both mapped on an update, so a route the
// policy stopped targeting is rebuilt too; policies on one route rank among
// themselves there alone (kube.ResolveAuthPolicies). A target that is no
// route of this controller's Gateways still has the policy's status to be
// told: that alone is asked for (policyStatusRequest).
func (r *Reconciler) gatewaysOfAuthPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	p, ok := obj.(*v1alpha1.AuthPolicy)
	if !ok {
		return nil
	}
	var route gatewayv1.HTTPRoute
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}, &route)
	switch {
	case err == nil:
		if out := r.gatewaysOfRoute(ctx, &route); len(out) > 0 {
			return out
		}
	case !apierrors.IsNotFound(err):
		// Unreadable is not absent: rebuilt everywhere rather than missed.
		return r.allGateways(ctx, obj)
	}
	return []reconcile.Request{policyStatusRequest}
}

// AuthPolicyPending is the Accepted reason of a policy whose route is held
// at 503 until the proxies run its filters (authgate.go).
const AuthPolicyPending = "Pending"

// authPolicyStatus writes each policy's Accepted condition. It does not
// depend on the Gateway being reconciled: resolution looks at every policy.
func (r *Reconciler) authPolicyStatus(ctx context.Context, items []v1alpha1.AuthPolicy, resolved kube.AuthPolicies) error {
	var errs []error
	for i := range items {
		p := &items[i]
		st, ok := resolved.Status[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]
		if !ok {
			continue
		}
		if st.Reason == kube.AuthPolicyAccepted {
			switch r.authGate.blocked(policy.ObjectRef{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}) {
			case "refused":
				st = kube.AuthStatus{Reason: AuthPolicyPending, Message: "a proxy of the gateway refused its configuration (see the Gateway's status): what it runs instead may not hold this policy"}
			case "held":
				// Not in effect until the proxies run the filters; the route
				// answers 503 meanwhile, never unauthenticated.
				st = kube.AuthStatus{Reason: AuthPolicyPending, Message: "the gateway's proxies have not yet confirmed the authentication filters: the route answers 503 until they have, and a drain period has passed"}
			}
		}
		updated := p.DeepCopy()
		cond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: st.Reason, Message: clip(st.Message), ObservedGeneration: p.Generation}
		if st.Reason != kube.AuthPolicyAccepted {
			cond.Status = metav1.ConditionFalse
		}
		meta.SetStatusCondition(&updated.Status.Conditions, cond)
		if equality.Semantic.DeepEqual(p.Status, updated.Status) {
			continue
		}
		if err := r.Client.Status().Update(ctx, updated); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("status of AuthPolicy %s/%s: %w", p.Namespace, p.Name, err))
		}
	}
	return errors.Join(errs...)
}

// configMapNamed says whether a ConfigMap is named by a Gateway's client
// certificate validation, an AuthPolicy or a route's direct response, whose
// changes rebuild Gateways.
func (r *Reconciler) configMapNamed(ctx context.Context, ref policy.ObjectRef) bool {
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err == nil {
		for i := range gws.Items {
			for _, x := range kube.FrontendCARefs(&gws.Items[i]) {
				if x == ref {
					return true
				}
			}
		}
	}
	if r.AuthPolicies {
		var list v1alpha1.AuthPolicyList
		if err := r.Client.List(ctx, &list); err == nil {
			for _, x := range kube.AuthConfigMapRefs(list.Items) {
				if x == ref {
					return true
				}
			}
		}
	}
	// A direct response is named from the ConfigMap's own namespace.
	var routes gatewayv1.HTTPRouteList
	if err := r.Client.List(ctx, &routes, client.InNamespace(ref.Namespace)); err == nil {
		ptrs := make([]*gatewayv1.HTTPRoute, len(routes.Items))
		for i := range routes.Items {
			ptrs[i] = &routes.Items[i]
		}
		if slices.Contains(kube.DirectResponseConfigMapRefs(ptrs), ref) {
			return true
		}
	}
	return false
}
