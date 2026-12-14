package controller

import (
	"context"
	"errors"
	"slices"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/event"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// gatewaysOfPolicy rebuilds the Gateways a WAF or access policy's target
// reaches (see policy.Meta.matches): the Gateway it names, the Gateways of
// the HTTPRoute it names, or those of every route of its namespace. An
// update maps the old object as well, so a target changed away is rebuilt
// too. A target reaching none still has its status to be told: that alone is
// asked for (policyStatusRequest), with no Gateway rebuilt.
func (r *Reconciler) gatewaysOfPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	var t v1alpha1.TargetRef
	switch p := obj.(type) {
	case *v1alpha1.WAFPolicy:
		t = p.Spec.TargetRef
	case *v1alpha1.AccessPolicy:
		t = p.Spec.TargetRef
	default:
		return nil
	}
	ns := obj.GetNamespace()
	var out []reconcile.Request
	add := func(reqs ...reconcile.Request) {
		for _, req := range reqs {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	switch t.Kind {
	case v1alpha1.KindGateway:
		add(reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: t.Name}})
	case v1alpha1.KindHTTPRoute:
		var route gatewayv1.HTTPRoute
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ns, Name: t.Name}, &route); err == nil {
			add(r.gatewaysOfRoute(ctx, &route)...)
		}
	case v1alpha1.KindNamespace:
		routes, err := r.allRoutes(ctx, client.InNamespace(ns))
		if err != nil {
			return r.allGateways(ctx, obj)
		}
		for _, route := range routes {
			add(r.gatewaysOfRoute(ctx, route.obj)...)
		}
	}
	// Of those, the ones this controller builds, which write the status.
	out = r.ownedOnly(ctx, out)
	if len(out) == 0 {
		// Its status is still to be told, by no Gateway's build.
		return []reconcile.Request{policyStatusRequest}
	}
	return out
}

// policyStatusRequest asks for the WAF and access policies' status alone,
// with no Gateway built: no Gateway is named by an empty namespace.
var policyStatusRequest = reconcile.Request{NamespacedName: types.NamespacedName{Name: "policy-status"}}

// refreshPolicyStatus writes every policy's status from what is served now,
// on the leader: WAF and access policies, and the backend, Gateway and
// authentication policies whose status no Gateway's build depends on
// either, which their own events ask for when they reach none of this
// controller's Gateways.
func (r *Reconciler) refreshPolicyStatus(ctx context.Context) error {
	if !r.leader() {
		return nil
	}
	var wafList v1alpha1.WAFPolicyList
	if err := r.Client.List(ctx, &wafList); err != nil {
		return err
	}
	policies, _ := r.convertWAF(wafList.Items)
	accessList, access, err := r.accessPolicies(ctx)
	if err != nil {
		return err
	}
	errs := []error{r.policyStatus(ctx, wafList.Items, policies), r.accessPolicyStatus(ctx, accessList, access)}
	if r.GatewayPolicies {
		errs = append(errs, r.refreshGatewayPolicyStatus(ctx))
	}
	if r.BackendPolicies || r.AuthPolicies {
		errs = append(errs, r.refreshServicePolicyStatus(ctx))
	}
	return errors.Join(errs...)
}

// refreshServicePolicyStatus writes the backend and authentication
// policies' status as a Gateway's build does (see Reconcile), from what the
// cluster holds rather than a Gateway's input: their resolution looks at
// every policy, Service and grant, and an AuthPolicy is judged on what
// authJudgeInput gives, as in every build, never on a Gateway's own routes.
func (r *Reconciler) refreshServicePolicyStatus(ctx context.Context) error {
	services, _, err := r.services(ctx)
	if err != nil {
		return err
	}
	var errs []error
	if r.BackendPolicies {
		var list v1alpha1.BackendPolicyList
		if err := r.Client.List(ctx, &list); err != nil {
			return err
		}
		errs = append(errs, r.backendPolicyStatus(ctx, list.Items, r.resolveBackendPolicies(list.Items, services)))
	}
	if r.AuthPolicies {
		var list v1alpha1.AuthPolicyList
		if err := r.Client.List(ctx, &list); err != nil {
			return err
		}
		if len(list.Items) == 0 {
			return errors.Join(errs...)
		}
		// As a build has them before judging (Reconcile): the same Services,
		// grants and backend TLS, then the same judging input.
		in := kube.Input{Services: services}
		if in.Grants, err = r.grants(ctx); err != nil {
			return err
		}
		if _, _, err := r.backendTLS(ctx, &in); err != nil {
			return err
		}
		past := pastOf[v1alpha1.AuthPolicy](r, kube.QuotaAuthPolicies, list.Items)
		if err := r.authJudgeInput(ctx, within[v1alpha1.AuthPolicy](list.Items, past), &in); err != nil {
			return err
		}
		errs = append(errs, r.authPolicyStatus(ctx, list.Items, kube.ResolveAuthPoliciesPast(list.Items, in, r.JWKSAllowedHosts, past)))
	}
	return errors.Join(errs...)
}

// gatewaysOfGrant rebuilds the Gateways a ReferenceGrant can concern: of the
// namespaces it grants from, those whose own references cross into the
// grant's namespace for a kind it grants. A Gateway's certificates (Secret),
// a route's backends (Service); any other kind granted to a Gateway, every
// Gateway of that namespace. A kind or group the grants are not read for
// (kube.GrantsOf) concerns none. Of those, this controller's alone.
func (r *Reconciler) gatewaysOfGrant(ctx context.Context, obj client.Object) []reconcile.Request {
	grant, ok := obj.(*gatewayv1.ReferenceGrant)
	if !ok {
		return nil
	}
	to := map[string][]string{}
	for _, t := range grant.Spec.To {
		if t.Group != "" {
			continue
		}
		name := ""
		if t.Name != nil {
			// An empty name grants nothing (kube.GrantsOf), not everything.
			if *t.Name == "" {
				continue
			}
			name = string(*t.Name)
		}
		to[string(t.Kind)] = append(to[string(t.Kind)], name)
	}
	grants := func(kind, name string) bool {
		for _, n := range to[kind] {
			if n == "" || n == name {
				return true
			}
		}
		return false
	}
	var out []reconcile.Request
	add := func(reqs ...reconcile.Request) {
		for _, req := range reqs {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	for _, from := range grant.Spec.From {
		if string(from.Group) != gatewayv1.GroupName {
			continue
		}
		ns := string(from.Namespace)
		// Grants nothing either (kube.GrantsOf), and an empty namespace
		// would list the whole cluster.
		if ns == "" {
			continue
		}
		switch string(from.Kind) {
		case "Gateway":
			var gws gatewayv1.GatewayList
			if err := r.Client.List(ctx, &gws, client.InNamespace(ns)); err != nil {
				return r.allGateways(ctx, obj)
			}
			// A Gateway refers across namespaces to certificates (Secret) and
			// to client certificate CAs (ConfigMap), nothing else this
			// controller reads (kube.GrantsOf): any other kind concerns none.
			for i := range gws.Items {
				gw := &gws.Items[i]
				if refersAcross(gw, grant.Namespace, grants) || casAcross(gw, grant.Namespace, grants) {
					add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
				}
			}
		case "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute":
			if len(to["Service"]) == 0 {
				continue
			}
			routes, err := r.allRoutes(ctx, client.InNamespace(ns))
			if err != nil {
				return r.allGateways(ctx, obj)
			}
			for _, route := range routes {
				if route.kind != string(from.Kind) {
					continue
				}
				if slices.ContainsFunc(route.services, func(svc policy.ObjectRef) bool {
					return svc.Namespace == grant.Namespace && grants("Service", svc.Name)
				}) {
					add(r.gatewaysOfRoute(ctx, route.obj)...)
				}
			}
		}
	}
	return r.ownedOnly(ctx, out)
}

// refersAcross reports whether a Gateway's listeners name a certificate in
// namespace ns that grants allows.
func refersAcross(gw *gatewayv1.Gateway, ns string, grants func(kind, name string) bool) bool {
	for _, l := range gw.Spec.Listeners {
		if l.TLS == nil {
			continue
		}
		for _, ref := range l.TLS.CertificateRefs {
			if ref.Namespace == nil || string(*ref.Namespace) != ns {
				continue
			}
			if (ref.Group == nil || *ref.Group == "") && (ref.Kind == nil || *ref.Kind == "Secret") && grants("Secret", string(ref.Name)) {
				return true
			}
		}
	}
	return false
}

// casAcross reports whether a Gateway's client certificate validation names
// a CA (ConfigMap) in namespace ns that grants allows.
func casAcross(gw *gatewayv1.Gateway, ns string, grants func(kind, name string) bool) bool {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return false
	}
	f := gw.Spec.TLS.Frontend
	validations := []*gatewayv1.FrontendTLSValidation{f.Default.Validation}
	for _, pp := range f.PerPort {
		validations = append(validations, pp.TLS.Validation)
	}
	for _, v := range validations {
		if v == nil {
			continue
		}
		for _, ref := range v.CACertificateRefs {
			if ref.Group == "" && ref.Kind == "ConfigMap" && ref.Namespace != nil && string(*ref.Namespace) == ns && grants("ConfigMap", string(ref.Name)) {
				return true
			}
		}
	}
	return false
}

// ownedOnly keeps the Gateways this controller builds: there, of a class it
// owns, not being deleted.
func (r *Reconciler) ownedOnly(ctx context.Context, reqs []reconcile.Request) []reconcile.Request {
	return slices.DeleteFunc(reqs, func(req reconcile.Request) bool {
		var gw gatewayv1.Gateway
		if err := r.Client.Get(ctx, req.NamespacedName, &gw); err != nil || gw.DeletionTimestamp != nil {
			return true
		}
		ours, err := r.ownsClass(ctx, string(gw.Spec.GatewayClassName))
		return err != nil || !ours
	})
}

// askPolicyStatus asks for the policies' status to be written, through the
// queue: a burst of asks is one write. Without a manager, written at once.
func (r *Reconciler) askPolicyStatus(ctx context.Context) {
	if r.statusAsks == nil {
		_ = r.refreshPolicyStatus(ctx)
		return
	}
	select {
	case r.statusAsks <- event.GenericEvent{Object: &gatewayv1.Gateway{}}:
	default:
	}
}

// knows reports whether gw is, or was, one of this controller's Gateways:
// built here, or named in a route's status by this controller. Any route
// may name any Gateway, and one never had is nothing to clean up after.
func (r *Reconciler) knows(ctx context.Context, gw *gatewayv1.Gateway) bool {
	key := storeKey(gw.Namespace, gw.Name)
	if r.Store.Get(key) != nil {
		return true
	}
	if _, ok := r.roomsBuiltFor.Load(key); ok {
		return true
	}
	// The routes whose status has an entry of this controller about it,
	// from the index, not every route: any tenant can make a Gateway of
	// another class, and each of its events comes here.
	routes, err := r.routesBy(ctx, indexRouteParents, objectKey(gw.Namespace, gw.Name))
	if err != nil {
		// Without the index (a client that has none): every route.
		if routes, err = r.listRoutes(ctx); err != nil {
			// Not known not to be: cleaned up as before.
			return true
		}
	}
	for _, route := range routes {
		for _, p := range route.status.Parents {
			if ourEntryFor(p, route.namespace, gw) {
				return true
			}
		}
	}
	return false
}

// dropHolds forgets a Gateway's rooms, and on the leader removes its entry
// (cheap where there is none), coming back only for a write that failed.
func (r *Reconciler) dropHolds(ctx context.Context, namespace, name string) reconcile.Result {
	if r.RoomHolds == nil {
		return reconcile.Result{}
	}
	r.RoomHolds.forget(namespace, name)
	if !r.leader() {
		return reconcile.Result{}
	}
	return reconcile.Result{RequeueAfter: r.RoomHolds.store(ctx, r.Client, namespace, name, "", nil, true)}
}

// accessPolicies lists the access policies and converts them, their IP
// groups expanded from what the cluster holds now.
func (r *Reconciler) accessPolicies(ctx context.Context) ([]v1alpha1.AccessPolicy, []policy.Policy[policy.AccessSpec], error) {
	// Read only, so not copied: converting copies what it keeps
	// (kube.AccessPolicy), and status is written to a copy
	// (accessPolicyStatus).
	var accessList v1alpha1.AccessPolicyList
	if err := r.Client.List(ctx, &accessList, client.UnsafeDisableDeepCopy); err != nil {
		return nil, nil, err
	}
	groups := kube.IPGroups{Global: r.GroupNamespace}
	if r.IPGroups {
		// Read only, so not copied: groups can be large, and are read on
		// every build (review H-1).
		var list v1alpha1.IPGroupList
		if err := r.Client.List(ctx, &list, client.UnsafeDisableDeepCopy); err != nil {
			return nil, nil, err
		}
		// Groups the cache holds without their entries, past their
		// namespace's share of whole ones, and that the bound keeps: read
		// whole, unless parsed at their generation already.
		live := r.Reader
		if live == nil {
			live = r.Client
		}
		items, err := r.GroupSlim.Fill(ctx, live, list.Items, func(g *v1alpha1.IPGroup) bool { return !r.accessCache.Holds(g) })
		if err != nil {
			return nil, nil, err
		}
		groups = (&r.accessCache).Groups(r.GroupNamespace, items)
		entries := 0
		for i := range list.Items {
			entries += len(list.Items[i].Spec.Entries)
		}
		groupEntries.Set(float64(entries))
		accessObjects.WithLabelValues("IPGroup").Set(float64(len(list.Items)))
	}
	accessObjects.WithLabelValues("AccessPolicy").Set(float64(len(accessList.Items)))
	// Those past their quota are not expanded at all: each is a policy that
	// cannot be applied, and its routes answer 503. Being the namespace's
	// newest, leaving them out moves no other policy against the bounds on
	// IP groups (kube.GroupPolicyProblems counts older ones only).
	past := kube.AccessPoliciesPast(accessList.Items, r.Quotas[kube.QuotaAccessPolicies])
	noteUsage(string(kube.QuotaAccessPolicies), kube.QuotaUsages(kube.QuotaAccessPolicies, kube.QuotaObjects(accessList.Items), r.Quotas[kube.QuotaAccessPolicies], past))
	out := (&r.accessCache).Policies(within[v1alpha1.AccessPolicy](accessList.Items, past), groups)
	for i := range accessList.Items {
		p := &accessList.Items[i]
		if why, over := past[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]; over {
			out = append(out, kube.AccessPolicyPast(p, why))
		}
	}
	return accessList.Items, out, nil
}

// gatewaysOfIPGroup rebuilds the Gateways of the access policies that refer
// to a group, found by index: a tenant's group must not rebuild everybody's.
// So are those of the policies naming groups whose standing against the
// namespace's bound this change moved, however many at once (reviews 2 and
// 3 L-1, L-2): the cache knows what the last build left out. Policies
// themselves past their bound are only told their status (review 3 M-3).
func (r *Reconciler) gatewaysOfIPGroup(ctx context.Context, obj client.Object) []reconcile.Request {
	keys := []string{objectKey(obj.GetNamespace(), obj.GetName())}
	var groups v1alpha1.IPGroupList
	if err := r.Client.List(ctx, &groups, client.InNamespace(obj.GetNamespace()), client.UnsafeDisableDeepCopy); err != nil {
		return r.allGateways(ctx, obj)
	}
	for _, ref := range r.accessCache.GroupsChangingStanding(groups.Items) {
		if k := objectKey(ref.Namespace, ref.Name); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	var policies []*v1alpha1.AccessPolicy
	seen := map[policy.ObjectRef]bool{}
	add := func(p *v1alpha1.AccessPolicy) {
		if ref := (policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}); !seen[ref] {
			seen[ref] = true
			policies = append(policies, p)
		}
	}
	for _, k := range keys {
		var list v1alpha1.AccessPolicyList
		if err := r.Client.List(ctx, &list, client.MatchingFields{indexAccessGroups: k}, client.UnsafeDisableDeepCopy); err != nil {
			return r.allGateways(ctx, obj)
		}
		for i := range list.Items {
			add(&list.Items[i])
		}
	}
	out := r.gatewaysOfPolicies(ctx, policies, true)
	near, err := r.nearBoundPolicies(ctx, obj.GetNamespace(), groups.Items)
	if err != nil {
		return r.allGateways(ctx, obj)
	}
	for _, req := range r.gatewaysOfPolicies(ctx, near, false) {
		if !slices.Contains(out, req) {
			out = append(out, req)
		}
	}
	return out
}

// nearBoundPolicies are, in a namespace near one of its bounds (now or
// lately), the policies whose standing any change may move: those naming
// groups within the bound now, and those whose standing differs from the
// last build's. Elsewhere none: there a change moves nobody else (review 4
// L-2). At most about twice the bound.
func (r *Reconciler) nearBoundPolicies(ctx context.Context, ns string, groups []v1alpha1.IPGroup) ([]*v1alpha1.AccessPolicy, error) {
	var list v1alpha1.AccessPolicyList
	if err := r.Client.List(ctx, &list, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, err
	}
	if groups == nil {
		var gl v1alpha1.IPGroupList
		if err := r.Client.List(ctx, &gl, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
			return nil, err
		}
		groups = gl.Items
	}
	if !r.accessCache.NearBound(ns, time.Now()) && !kube.NearBoundNow(groups, list.Items) {
		return nil, nil
	}
	past := kube.GroupPolicyProblems(list.Items)
	var out []*v1alpha1.AccessPolicy
	seen := map[policy.ObjectRef]bool{}
	for i := range list.Items {
		p := &list.Items[i]
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		if _, over := past[ref]; !over && len(p.Spec.AllowGroups)+len(p.Spec.DenyGroups) > 0 {
			seen[ref] = true
			out = append(out, p)
		}
	}
	for _, p := range r.accessCache.PoliciesChangingStanding(list.Items) {
		if ref := (policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}); !seen[ref] {
			seen[ref] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// gatewaysOfAccessPolicy rebuilds a policy's Gateways, and those of the
// policies of its namespace whose standing against the bound and budget
// this change may have moved, however many at once (reviews 2 and 3 L-1,
// L-2).
func (r *Reconciler) gatewaysOfAccessPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	out := r.gatewaysOfPolicy(ctx, obj)
	var list v1alpha1.AccessPolicyList
	if err := r.Client.List(ctx, &list, client.InNamespace(obj.GetNamespace()), client.UnsafeDisableDeepCopy); err != nil {
		return r.allGateways(ctx, obj)
	}
	near, err := r.nearBoundPolicies(ctx, obj.GetNamespace(), nil)
	if err != nil {
		return r.allGateways(ctx, obj)
	}
	var moved []*v1alpha1.AccessPolicy
	for _, p := range append(near, r.accessCache.PoliciesChangingStanding(list.Items)...) {
		if p.Name != obj.GetName() {
			moved = append(moved, p)
		}
	}
	for _, req := range r.gatewaysOfPolicies(ctx, moved, false) {
		if !slices.Contains(out, req) {
			out = append(out, req)
		}
	}
	return out
}

// gatewaysOfPolicies are the Gateways of the access policies given, each
// target looked up once: a namespace's routes once for all its
// namespace-wide policies. With skipPast, those past their namespace's
// bound are not applied, and are only told their status.
func (r *Reconciler) gatewaysOfPolicies(ctx context.Context, policies []*v1alpha1.AccessPolicy, skipPast bool) []reconcile.Request {
	if len(policies) == 0 {
		return nil
	}
	over := map[policy.ObjectRef]string{}
	if skipPast {
		namespaces := map[string]bool{}
		for _, p := range policies {
			namespaces[p.Namespace] = true
		}
		var all []v1alpha1.AccessPolicy
		for ns := range namespaces {
			var l v1alpha1.AccessPolicyList
			if err := r.Client.List(ctx, &l, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
				return r.allGateways(ctx, nil)
			}
			all = append(all, l.Items...)
		}
		over = kube.GroupPolicyProblems(all)
	}
	var out []reconcile.Request
	add := func(reqs ...reconcile.Request) {
		for _, req := range reqs {
			if req != policyStatusRequest && !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	type target struct{ ns, kind, name string }
	done := map[target]bool{}
	for _, p := range policies {
		if _, past := over[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]; past {
			continue
		}
		t := target{ns: p.Namespace, kind: p.Spec.TargetRef.Kind}
		if t.kind != v1alpha1.KindNamespace {
			t.name = p.Spec.TargetRef.Name
		}
		if done[t] {
			continue
		}
		done[t] = true
		add(r.gatewaysOfPolicy(ctx, p)...)
	}
	if len(out) == 0 {
		// Their status is still to be told, by no Gateway's build.
		return []reconcile.Request{policyStatusRequest}
	}
	return out
}
