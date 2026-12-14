package controller

import (
	"context"
	"errors"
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
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// maxAncestors is Gateway API's bound on a policy's status entries.
const maxAncestors = 16

// backendTLS reads the BackendTLSPolicies and the CA certificates they name,
// and gives the conversion the TLS settings of the ports they target.
func (r *Reconciler) backendTLS(ctx context.Context, in *kube.Input) ([]gatewayv1.BackendTLSPolicy, map[policy.ObjectRef]kube.BackendTLSVerdict, error) {
	if !r.BackendTLSPolicies {
		return nil, nil, nil
	}
	var list gatewayv1.BackendTLSPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, nil, err
	}
	ptrs := make([]*gatewayv1.BackendTLSPolicy, len(list.Items))
	for i := range list.Items {
		ptrs[i] = &list.Items[i]
	}
	// Counted only where they target a Service routes of ours send to
	// (quota review M-2).
	routes, err := r.listRoutes(ctx)
	if err != nil {
		return nil, nil, err
	}
	ours, err := ourGateways(ctx, r.Client)
	if err != nil {
		return nil, nil, err
	}
	past := pastOf[gatewayv1.BackendTLSPolicy](r, kube.QuotaBackendTLSPolicies, countedTLS(list.Items, quotaServices(routes, ours)))
	cas := map[policy.ObjectRef]string{}
	if r.BackendTLS && r.CAConfigMaps != nil {
		// Of the policies within their quota alone: the others are not read.
		inQuota := slices.DeleteFunc(slices.Clone(ptrs), func(p *gatewayv1.BackendTLSPolicy) bool {
			_, over := past[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]
			return over
		})
		for _, ref := range kube.CAConfigMapRefs(inQuota) {
			var cm corev1.ConfigMap
			if err := r.CAConfigMaps.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &cm); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return nil, nil, err
			}
			if v, ok := cm.Data[kube.CAKey]; ok {
				cas[ref] = v
			}
		}
	}
	var verdicts map[policy.ObjectRef]kube.BackendTLSVerdict
	in.BackendTLS, verdicts = kube.ResolveBackendTLS(ptrs, in.Services, cas, r.BackendTLS && r.CAConfigMaps != nil, past)
	return list.Items, verdicts, nil
}

// backendTLSStatus writes this controller's entry for the Gateway into the
// status of each BackendTLSPolicy whose Service a route of the Gateway sends
// to, and takes it out of the others. With no policies given, as for a
// Gateway gone, it lists them and takes the entry out of all.
func (r *Reconciler) backendTLSStatus(ctx context.Context, gw *gatewayv1.Gateway, in kube.Input, policies []gatewayv1.BackendTLSPolicy, verdicts map[policy.ObjectRef]kube.BackendTLSVerdict) error {
	if !r.BackendTLSPolicies {
		return nil
	}
	if policies == nil {
		var list gatewayv1.BackendTLSPolicyList
		if err := r.Client.List(ctx, &list); err != nil {
			return err
		}
		policies = list.Items
	}
	used := servicesSentTo(in, gw)
	group, kind, ns := gatewayv1.Group(gatewayv1.GroupName), gatewayv1.Kind("Gateway"), gatewayv1.Namespace(gw.Namespace)
	ancestor := gatewayv1.ParentReference{Group: &group, Kind: &kind, Namespace: &ns, Name: gatewayv1.ObjectName(gw.Name)}
	var errs []error
	for i := range policies {
		p := &policies[i]
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		v, judged := verdicts[ref]
		relevant := judged && slices.ContainsFunc(v.Targets, func(t policy.ObjectRef) bool { return used[t] })
		original := p.Status.DeepCopy()
		mine := func(a gatewayv1.PolicyAncestorStatus) bool {
			return string(a.ControllerName) == ControllerName && kube.RefersTo(a.AncestorRef, p.Namespace, gw)
		}
		j := slices.IndexFunc(p.Status.Ancestors, mine)
		switch {
		case !relevant && j < 0:
			continue
		case !relevant:
			p.Status.Ancestors = slices.Delete(p.Status.Ancestors, j, j+1)
		default:
			if j < 0 {
				if len(p.Status.Ancestors) >= maxAncestors {
					continue
				}
				p.Status.Ancestors = append(p.Status.Ancestors, gatewayv1.PolicyAncestorStatus{AncestorRef: ancestor, ControllerName: ControllerName})
				j = len(p.Status.Ancestors) - 1
			}
			conds := &p.Status.Ancestors[j].Conditions
			accepted := metav1.Condition{Type: string(gatewayv1.PolicyConditionAccepted), Status: metav1.ConditionTrue,
				Reason: string(gatewayv1.PolicyReasonAccepted), ObservedGeneration: p.Generation}
			if v.NotAccepted != "" {
				accepted.Status, accepted.Reason, accepted.Message = metav1.ConditionFalse, v.NotAccepted, clip(v.Message)
			}
			resolved := metav1.Condition{Type: string(gatewayv1.BackendTLSPolicyConditionResolvedRefs), Status: metav1.ConditionTrue,
				Reason: string(gatewayv1.BackendTLSPolicyReasonResolvedRefs), ObservedGeneration: p.Generation}
			if v.Unresolved != "" {
				resolved.Status, resolved.Reason, resolved.Message = metav1.ConditionFalse, v.Unresolved, clip(v.Message)
			}
			meta.SetStatusCondition(conds, accepted)
			meta.SetStatusCondition(conds, resolved)
		}
		if equality.Semantic.DeepEqual(original, &p.Status) {
			continue
		}
		if err := r.Client.Status().Update(ctx, p); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// servicesSentTo are the Services the Gateway's HTTP and gRPC routes may
// send to: in their own namespace, or granted. A BackendTLSPolicy does not
// apply to forwarded connections.
func servicesSentTo(in kube.Input, gw *gatewayv1.Gateway) map[policy.ObjectRef]bool {
	out := map[policy.ObjectRef]bool{}
	add := func(kind, ns string, parents []gatewayv1.ParentReference, b gatewayv1.BackendObjectReference) {
		if !slices.ContainsFunc(parents, func(p gatewayv1.ParentReference) bool { return kube.RefersTo(p, ns, gw) }) {
			return
		}
		s := kube.ServiceOf(ns, b)
		if kube.ServiceGranted(in.Grants, kind, ns, s.Namespace, s.Name) {
			out[s] = true
		}
	}
	// Mirror targets are backends too, which the policy applies to.
	for _, rt := range in.Routes {
		for _, rule := range rt.Spec.Rules {
			for _, b := range rule.BackendRefs {
				add("HTTPRoute", rt.Namespace, rt.Spec.ParentRefs, b.BackendObjectReference)
			}
			for _, f := range rule.Filters {
				if f.RequestMirror != nil {
					add("HTTPRoute", rt.Namespace, rt.Spec.ParentRefs, f.RequestMirror.BackendRef)
				}
			}
		}
	}
	for _, rt := range in.GRPCRoutes {
		for _, rule := range rt.Spec.Rules {
			for _, b := range rule.BackendRefs {
				add("GRPCRoute", rt.Namespace, rt.Spec.ParentRefs, b.BackendObjectReference)
			}
			for _, f := range rule.Filters {
				if f.RequestMirror != nil {
					add("GRPCRoute", rt.Namespace, rt.Spec.ParentRefs, f.RequestMirror.BackendRef)
				}
			}
		}
	}
	return out
}

// gatewaysOfBackendTLSPolicy rebuilds the Gateways whose routes use a
// Service the policy targets, where its settings and its ancestor entries
// apply. Old and new objects are both mapped on an update, so a Service it
// stopped targeting is rebuilt too. Any kind is taken for a Service by name,
// which errs on the side of rebuilding. With none, only the policies'
// status is asked for: no Gateway of this controller has an entry to write.
func (r *Reconciler) gatewaysOfBackendTLSPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	p, ok := obj.(*gatewayv1.BackendTLSPolicy)
	if !ok {
		return nil
	}
	var out []reconcile.Request
	for _, t := range p.Spec.TargetRefs {
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: string(t.Name)}}
		for _, req := range r.gatewaysUsingService(ctx, svc) {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	if len(out) == 0 {
		return []reconcile.Request{policyStatusRequest}
	}
	return out
}

// gatewaysOfCAConfigMap rebuilds, when a ConfigMap changes that a
// BackendTLSPolicy, a Gateway's client certificate validation, an
// AuthPolicy or a route's direct response names, the Gateways of what names
// it, this controller's alone; others, which the cache holds as well, are no
// one's concern. Every ConfigMap of the cluster comes here, which any tenant
// can write: what names one is found through the index, not by listing.
func (r *Reconciler) gatewaysOfCAConfigMap(ctx context.Context, cm *corev1.ConfigMap) []reconcile.Request {
	ref := policy.ObjectRef{Namespace: cm.Namespace, Name: cm.Name}
	// Deletions come here too, with the object as it was: what it held of
	// the direct response budget is given back once the cache has let go.
	if r.CAConfigMaps != nil {
		var still corev1.ConfigMap
		if err := r.CAConfigMaps.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &still); apierrors.IsNotFound(err) {
			r.DirectResponses.Forget(ref)
		}
	}
	if out, err := r.gatewaysNamingConfigMap(ctx, ref); err == nil {
		return out
	}
	// Without the indexes (a client that has none): a scan, as before.
	return r.gatewaysOfCAConfigMapScan(ctx, cm, ref)
}

// gatewaysNamingConfigMap finds through the index what names a ConfigMap,
// and gives the Gateways each concerns; a policy reaching none of this
// controller's Gateways asks for its status alone.
func (r *Reconciler) gatewaysNamingConfigMap(ctx context.Context, ref policy.ObjectRef) ([]reconcile.Request, error) {
	match := client.MatchingFields{indexConfigMaps: objectKey(ref.Namespace, ref.Name)}
	var out []reconcile.Request
	add := func(reqs ...reconcile.Request) {
		for _, req := range reqs {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws, match); err != nil {
		return nil, err
	}
	var own []reconcile.Request
	for i := range gws.Items {
		own = append(own, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&gws.Items[i])})
	}
	add(r.ownedOnly(ctx, own)...)
	var routes gatewayv1.HTTPRouteList
	if err := r.Client.List(ctx, &routes, match); err != nil {
		return nil, err
	}
	for i := range routes.Items {
		add(r.gatewaysOfRoute(ctx, &routes.Items[i])...)
	}
	if r.AuthPolicies {
		var auth v1alpha1.AuthPolicyList
		if err := r.Client.List(ctx, &auth, match); err != nil {
			return nil, err
		}
		for i := range auth.Items {
			add(r.gatewaysOfAuthPolicy(ctx, &auth.Items[i])...)
		}
	}
	if r.BackendTLSPolicies {
		var tls gatewayv1.BackendTLSPolicyList
		if err := r.Client.List(ctx, &tls, match); err != nil {
			return nil, err
		}
		for i := range tls.Items {
			add(r.gatewaysOfBackendTLSPolicy(ctx, &tls.Items[i])...)
		}
	}
	return out, nil
}

// gatewaysOfCAConfigMapScan is gatewaysOfCAConfigMap by listing: every
// Gateway of this controller when anything names the ConfigMap.
func (r *Reconciler) gatewaysOfCAConfigMapScan(ctx context.Context, cm *corev1.ConfigMap, ref policy.ObjectRef) []reconcile.Request {
	if r.configMapNamed(ctx, ref) {
		return r.ownedGateways(ctx, cm)
	}
	if !r.BackendTLSPolicies {
		return nil
	}
	var list gatewayv1.BackendTLSPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	ptrs := make([]*gatewayv1.BackendTLSPolicy, len(list.Items))
	for i := range list.Items {
		ptrs[i] = &list.Items[i]
	}
	if !slices.Contains(kube.CAConfigMapRefs(ptrs), ref) {
		return nil
	}
	return r.ownedGateways(ctx, cm)
}

// CAConfigMapTransform keeps of a ConfigMap only what the control plane
// reads: its name, the "ca.crt" key (backend TLS, client certificates) and
// the "jwks.json" key (AuthPolicy); DirectResponseBudget adds the direct
// response keys. Every ConfigMap of the cluster passes through the cache, and
// the rest of them is not the control plane's to hold. A value too large is
// cut just past its limit, so that it is still refused as too large rather
// than taken for missing.
func CAConfigMapTransform(obj any) (any, error) {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok {
		return obj, nil
	}
	out := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Namespace: cm.Namespace, Name: cm.Name, UID: cm.UID, ResourceVersion: cm.ResourceVersion,
	}}
	if v, ok := cm.Data[kube.CAKey]; ok {
		if len(v) > envoycfg.MaxCABundle {
			v = v[:envoycfg.MaxCABundle+1]
		}
		out.Data = map[string]string{kube.CAKey: v}
	}
	if v, ok := cm.Data[kube.JWKSKey]; ok {
		if len(v) > envoycfg.MaxJWKSBytes {
			v = v[:envoycfg.MaxJWKSBytes+1]
		}
		if out.Data == nil {
			out.Data = map[string]string{}
		}
		out.Data[kube.JWKSKey] = v
	}
	return out, nil
}
