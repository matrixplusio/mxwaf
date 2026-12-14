package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// The quotas' use, for the 80% and over-quota alerts and the management
// API. object_namespace is empty for a quota of the whole control plane
// (gateways_total, access_entries_total). A quota without a limit has no
// limit series, so that a ratio over it is never taken.
var (
	quotaUsed = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_quota_used",
		Help: "What a namespace (or, with object_namespace empty, the control plane) holds of a processing quota, in effect or not: objects, or for access_entries_total the access-list entries the gateways hold.",
	}, []string{"kind", "object_namespace"})
	quotaLimit = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_quota_limit",
		Help: "The limit of a processing quota, for the namespaces holding any of it; absent while the quota has no limit.",
	}, []string{"kind", "object_namespace"})
	quotaOver = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_quota_over",
		Help: "Objects a processing quota leaves out (not in effect; their status says why), or for access_entries_total the routes closed (503) for their gateways' budgets.",
	}, []string{"kind", "object_namespace"})
)

func init() { metrics.Registry.MustRegister(quotaUsed, quotaLimit, quotaOver) }

// Gateway quota kinds, beside kube.QuotaKinds.
const (
	quotaGateways      = "gateways"
	quotaGatewaysTotal = "gateways_total"
	quotaAccessTotal   = "access_entries_total"
)

// noteUsage replaces what the metrics say of one kind.
func noteUsage(kind string, us []kube.QuotaUsage) {
	l := prometheus.Labels{"kind": kind}
	quotaUsed.DeletePartialMatch(l)
	quotaLimit.DeletePartialMatch(l)
	quotaOver.DeletePartialMatch(l)
	for _, u := range us {
		quotaUsed.WithLabelValues(kind, u.Namespace).Set(float64(u.Used))
		quotaOver.WithLabelValues(kind, u.Namespace).Set(float64(u.Over))
		if u.Limit > 0 {
			quotaLimit.WithLabelValues(kind, u.Namespace).Set(float64(u.Limit))
		}
	}
}

// past gives the objects of a kind its quota leaves out, and says how the
// kind stands in the metrics.
func (r *Reconciler) past(kind kube.QuotaKind, objs []kube.QuotaObject) map[policy.ObjectRef]string {
	limit := r.Quotas[kind]
	p := kube.PastQuota(kind, objs, limit)
	noteUsage(string(kind), kube.QuotaUsages(kind, objs, limit, p))
	return p
}

// pastOf is past for a list's items.
func pastOf[T any, P interface {
	*T
	metav1.Object
}](r *Reconciler, kind kube.QuotaKind, items []T) map[policy.ObjectRef]string {
	return r.past(kind, kube.QuotaObjects[T, P](items))
}

// within are the items not in past.
func within[T any, P interface {
	*T
	metav1.Object
}](items []T, past map[policy.ObjectRef]string) []T {
	if len(past) == 0 {
		return items
	}
	out := make([]T, 0, len(items))
	for i := range items {
		o := P(&items[i])
		if _, over := past[policy.ObjectRef{Namespace: o.GetNamespace(), Name: o.GetName()}]; !over {
			out = append(out, items[i])
		}
	}
	return out
}

// routesPast are the routes of every kind their namespace's quota leaves
// out, by the conversion's ref (which tells the kinds apart). Only routes
// attached to a Gateway of this controller count (quota review M-2): those
// of another implementation's, as while moving from it, are not ours to
// count or leave out.
func (r *Reconciler) routesPast(routes []routeObject, ours map[policy.ObjectRef]bool) map[policy.ObjectRef]string {
	objs := make([]kube.QuotaObject, 0, len(routes))
	for _, ro := range quotaRoutes(routes, ours) {
		objs = append(objs, kube.QuotaObjectOf(ro.ref, ro.obj))
	}
	return r.past(kube.QuotaRoutes, objs)
}

// quotaRoutes are the routes attached to one of ours, the Gateways of this
// controller's classes.
func quotaRoutes(routes []routeObject, ours map[policy.ObjectRef]bool) []routeObject {
	var out []routeObject
	for _, ro := range routes {
		if slices.ContainsFunc(ro.parents, func(p gatewayv1.ParentReference) bool {
			if p.Group != nil && string(*p.Group) != gatewayv1.GroupName || p.Kind != nil && *p.Kind != "Gateway" {
				return false
			}
			ns := ro.namespace
			if p.Namespace != nil {
				ns = string(*p.Namespace)
			}
			return ours[policy.ObjectRef{Namespace: ns, Name: string(p.Name)}]
		}) {
			out = append(out, ro)
		}
	}
	return out
}

// ourGateways are the Gateways of this controller's classes, not being
// deleted, by namespace and name.
func ourGateways(ctx context.Context, rd client.Reader) (map[policy.ObjectRef]bool, error) {
	gws, err := servedGateways(ctx, rd)
	if err != nil {
		return nil, err
	}
	out := make(map[policy.ObjectRef]bool, len(gws))
	for _, gw := range gws {
		out[policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}] = true
	}
	return out, nil
}

// quotaServices are the Services the routes attached to ours send to: a
// BackendTLSPolicy counts against its quota when it targets one of them.
func quotaServices(routes []routeObject, ours map[policy.ObjectRef]bool) map[policy.ObjectRef]bool {
	out := map[policy.ObjectRef]bool{}
	for _, ro := range quotaRoutes(routes, ours) {
		for _, s := range ro.services {
			out[s] = true
		}
	}
	return out
}

// targetsAny says whether a BackendTLSPolicy targets one of services.
func targetsAny(p *gatewayv1.BackendTLSPolicy, services map[policy.ObjectRef]bool) bool {
	return slices.ContainsFunc(p.Spec.TargetRefs, func(t gatewayv1.LocalPolicyTargetReferenceWithSectionName) bool {
		return t.Group == "" && t.Kind == "Service" && services[policy.ObjectRef{Namespace: p.Namespace, Name: string(t.Name)}]
	})
}

// countedTLS are the BackendTLSPolicies the quota counts.
func countedTLS(items []gatewayv1.BackendTLSPolicy, services map[policy.ObjectRef]bool) []gatewayv1.BackendTLSPolicy {
	var out []gatewayv1.BackendTLSPolicy
	for i := range items {
		if targetsAny(&items[i], services) {
			out = append(out, items[i])
		}
	}
	return out
}

// convertWAF converts the WAF policies, those past their quota as
// policies that cannot be applied (kube.WAFPolicyPast).
func (r *Reconciler) convertWAF(items []v1alpha1.WAFPolicy) ([]policy.Policy[policy.WAFSpec], map[policy.ObjectRef]string) {
	past := pastOf[v1alpha1.WAFPolicy](r, kube.QuotaWAFPolicies, items)
	out := make([]policy.Policy[policy.WAFSpec], 0, len(items))
	for i := range items {
		p := &items[i]
		if why, over := past[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]; over {
			out = append(out, kube.WAFPolicyPast(p, why))
			continue
		}
		out = append(out, kube.WAFPolicy(p))
	}
	return out, past
}

// gatewayLimits are the bounds on Gateways built: the provisioner's, which
// are also those on proxies, else the Reconciler's own; 0 is none.
func (r *Reconciler) gatewayLimits() (maxGateways, perNamespace int) {
	if p := r.Provisioner; p != nil {
		// As Admit has it (quota review L-1): 0 is the default there.
		if perNamespace = p.MaxPerNamespace; perNamespace <= 0 {
			perNamespace = provision.DefaultMaxGatewaysPerNamespace
		}
		return p.MaxGateways, perNamespace
	}
	return r.MaxGateways, r.MaxGatewaysPerNamespace
}

// admit ranks the candidates with the bounds of gatewayLimits.
func (r *Reconciler) admit(cands []provision.Candidate) *provision.Admission {
	maxGateways, perNS := r.gatewayLimits()
	prefix := ""
	if r.Provisioner != nil {
		prefix = r.Provisioner.Defaults.NamePrefix
	} else {
		// No bound is no bound, not Admit's defaults.
		if maxGateways <= 0 {
			maxGateways = math.MaxInt
		}
		if perNS <= 0 {
			perNS = math.MaxInt
		}
	}
	adm := provision.Admit(cands, maxGateways, perNS, prefix)
	noteGatewayUsage(cands, adm)
	return adm
}

// noteGatewayUsage says how the Gateways stand against their quotas.
func noteGatewayUsage(cands []provision.Candidate, adm *provision.Admission) {
	byNS := map[string]*kube.QuotaUsage{}
	total := kube.QuotaUsage{Namespace: ""}
	if adm.Max < math.MaxInt {
		total.Limit = adm.Max
	}
	for _, c := range cands {
		// One that cannot be served takes no place and is no one's excess
		// (quota review L-4): a tenant's typo must not page the platform.
		if c.Problem != "" {
			continue
		}
		u := byNS[c.Namespace]
		if u == nil {
			u = &kube.QuotaUsage{Namespace: c.Namespace}
			if adm.PerNamespace < math.MaxInt {
				u.Limit = adm.PerNamespace
			}
			byNS[c.Namespace] = u
		}
		u.Used++
		total.Used++
		if !adm.Admitted(c.Ref()) {
			u.Over++
			total.Over++
		}
	}
	us := make([]kube.QuotaUsage, 0, len(byNS))
	for _, u := range byNS {
		us = append(us, *u)
	}
	noteUsage(quotaGateways, us)
	noteUsage(quotaGatewaysTotal, []kube.QuotaUsage{total})
}

// noteAccessTotal says how the access rules of all gateways stand: what
// the snapshots in effect hold, and the routes closed for their budgets.
func (r *Reconciler) noteAccessTotal() {
	if r.AccessTotal <= 0 {
		return
	}
	held, closed := r.AccessHeld()
	noteUsage(quotaAccessTotal, []kube.QuotaUsage{{Namespace: "", Used: held, Limit: r.AccessTotal, Over: closed}})
}

// AccessHeld is what the snapshots in effect hold of access-list entries,
// and how many routes their budgets closed.
func (r *Reconciler) AccessHeld() (held, closed int) {
	for _, s := range r.Store.All() {
		held += s.AccessEntries
		for _, rt := range s.Routes {
			if rt.OverBudget {
				closed++
			}
		}
	}
	return held, closed
}

// accessBudget is the budget of each gateway: an equal share of the total
// for each place among the Gateways served.
func (r *Reconciler) accessBudget() int {
	maxGateways, _ := r.gatewayLimits()
	return snapshot.GatewayAccessBudget(r.AccessTotal, maxGateways)
}

// ranks says whether Gateways are ranked at all: with proxies to give, or a
// bound on Gateways.
func (r *Reconciler) ranks() bool {
	maxGateways, perNS := r.gatewayLimits()
	return r.Provisioner != nil || maxGateways > 0 || perNS > 0
}

// ConditionAdmitted is the Gateway condition, True since it was first
// admitted among the Gateways served, that keeps its place (review H-1):
// the ranking reads its time, so a Gateway made long ago and admitted only
// now comes after those served already. Gone when it leaves; back, it is
// admitted again at the end.
const ConditionAdmitted = "mxwaf.matrixplus.io/Admitted"

// admittedSince is when the Gateway was first admitted, from its status, or
// zero. Never before its creation: whoever could write status anyway could
// only bring back the ranking by creation.
func admittedSince(gw *gatewayv1.Gateway) time.Time {
	c := meta.FindStatusCondition(gw.Status.Conditions, ConditionAdmitted)
	if c == nil || c.Status != metav1.ConditionTrue {
		return time.Time{}
	}
	if t := c.LastTransitionTime.Time; t.After(gw.CreationTimestamp.Time) {
		return t
	}
	return gw.CreationTimestamp.Time
}

// setAdmitted marks the status of a Gateway built: a time already there
// stays (setCondition).
func setAdmitted(gw *gatewayv1.Gateway, conds *[]metav1.Condition) {
	setCondition(conds, metav1.Condition{Type: ConditionAdmitted, Status: metav1.ConditionTrue, Reason: "Admitted", ObservedGeneration: gw.Generation,
		Message: "holds a place among the Gateways served, since this condition's time; it keeps it while it is served"})
}

// dropAdmitted takes the place away from a Gateway no longer ours, on the
// leader: back under our class, it is admitted again at the end. Its status
// is written only when it had the condition, and nothing else of it changes.
func (r *Reconciler) dropAdmitted(ctx context.Context, gw *gatewayv1.Gateway) error {
	if meta.FindStatusCondition(gw.Status.Conditions, ConditionAdmitted) == nil {
		return nil
	}
	updated := gw.DeepCopy()
	meta.RemoveStatusCondition(&updated.Status.Conditions, ConditionAdmitted)
	if err := r.Client.Status().Update(ctx, updated); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// gatewayQuotaMessage says why a Gateway is not built.
func gatewayQuotaMessage(adm *provision.Admission, ref string) string {
	if adm.OverNamespace[ref] {
		return "not served: at most " + strconv.Itoa(adm.PerNamespace) + " Gateways of one namespace are served (--max-gateways-per-namespace), the oldest first; this one is past them, and its configuration is not built"
	}
	if r, ok := adm.Rank[ref]; ok {
		return "not served: at most " + strconv.Itoa(adm.Max) + " Gateways of this control plane are served (--max-gateways), the oldest first, and this one is number " + strconv.Itoa(r+1) + "; its configuration is not built"
	}
	return "not served: its configuration is not built"
}

// unadmitted handles a Gateway past the quota on Gateways (or one that
// cannot be served at all): nothing of it is built or kept, its status says
// why, and done is true. A Gateway admitted gives done false. The ranking
// is the provisioner's (provision.Admit), so the Gateways built are exactly
// those given proxies: an older Gateway is never pushed out by a newer one.
func (r *Reconciler) unadmitted(ctx context.Context, gw *gatewayv1.Gateway) (reconcile.Result, bool, error) {
	if !r.ranks() {
		return reconcile.Result{}, false, nil
	}
	adm, _, err := r.admission(ctx, gw.Namespace+"/"+gw.Name)
	if err != nil {
		return reconcile.Result{}, true, err
	}
	ref := gw.Namespace + "/" + gw.Name
	if adm.Admitted(ref) {
		return reconcile.Result{}, false, nil
	}
	key := storeKey(gw.Namespace, gw.Name)
	// Asked before forgetting, as for a Gateway gone: what was said of it in
	// route status is taken back.
	known := r.knows(ctx, gw)
	r.forget(key)
	r.forgetThrottled(gw.Namespace, gw.Name)
	if r.RoomHolds != nil {
		r.RoomHolds.forget(gw.Namespace, gw.Name)
	}
	if !r.leader() {
		return reconcile.Result{RequeueAfter: resyncWhileFollower}, true, nil
	}
	var again reconcile.Result
	if known && r.RoomHolds != nil {
		again.RequeueAfter = r.RoomHolds.store(ctx, r.Client, gw.Namespace, gw.Name, "", nil, true)
	}
	reason, msg := kube.ReasonOverQuota, gatewayQuotaMessage(adm, ref)
	if problem := provision.Eligibility(gw, key); problem != "" {
		reason, msg = string(gatewayv1.GatewayReasonInvalid), "not served: "+problem
		if _, addr := provision.RequestedAddresses(gw); addr != "" {
			reason = string(gatewayv1.GatewayReasonUnsupportedAddress)
		}
	}
	errs := []error{r.unadmittedStatus(ctx, gw, reason, msg), r.collect(ctx)}
	if known {
		r.askPolicyStatus(ctx)
		errs = append(errs, r.forgetRouteEntries(ctx, gw), r.backendTLSStatus(ctx, gw, kube.Input{}, nil, nil))
	}
	return again, true, errors.Join(errs...)
}

// unadmittedStatus says in a Gateway's status that it is not served: not
// accepted, not programmed, with no listeners or addresses of its own.
func (r *Reconciler) unadmittedStatus(ctx context.Context, gw *gatewayv1.Gateway, reason, msg string) error {
	updated := gw.DeepCopy()
	for _, t := range []gatewayv1.GatewayConditionType{gatewayv1.GatewayConditionAccepted, gatewayv1.GatewayConditionProgrammed} {
		why := reason
		if t == gatewayv1.GatewayConditionProgrammed && reason == kube.ReasonOverQuota {
			why = string(gatewayv1.GatewayReasonNoResources)
		}
		setCondition(&updated.Status.Conditions, metav1.Condition{Type: string(t), Status: metav1.ConditionFalse, Reason: why, Message: clip(msg), ObservedGeneration: gw.Generation})
	}
	meta.RemoveStatusCondition(&updated.Status.Conditions, ConditionPageLook)
	// Out of the ranking, it loses its place.
	meta.RemoveStatusCondition(&updated.Status.Conditions, ConditionAdmitted)
	updated.Status.Listeners, updated.Status.Addresses = nil, nil
	if equality.Semantic.DeepEqual(gw.Status, updated.Status) {
		return nil
	}
	return r.Client.Status().Update(ctx, updated)
}

// resolveBackendPolicies resolves the backend policies within their quota;
// those past it take no part (their backends keep the defaults, as with a
// policy that is invalid) and their status says why.
func (r *Reconciler) resolveBackendPolicies(items []v1alpha1.BackendPolicy, services map[policy.ObjectRef]kube.Service) kube.BackendPolicies {
	past := pastOf[v1alpha1.BackendPolicy](r, kube.QuotaBackendPolicies, items)
	out := kube.ResolveBackendPolicies(within[v1alpha1.BackendPolicy](items, past), services)
	for i := range items {
		p := &items[i]
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		why, over := past[ref]
		if !over {
			continue
		}
		var sts []kube.BackendTargetStatus
		for _, t := range p.Spec.TargetRefs[:min(len(p.Spec.TargetRefs), kube.MaxBackendTargets)] {
			sts = append(sts, kube.BackendTargetStatus{Ref: t, Reason: kube.ReasonOverQuota, Message: why})
		}
		out.Status[ref] = sts
	}
	return out
}

// withQuota says in a policy's status that its quota leaves it out.
func withQuota(st *policyStatusOf, why string) *policyStatusOf {
	if why == "" {
		return st
	}
	if st == nil {
		st = &policyStatusOf{}
	}
	st.overQuota = why
	return st
}

// TenantObject is a kind tenants write that the cache holds; Optional is
// its name in OptionalKinds, "" for one every cluster has.
type TenantObject struct {
	Optional string
	Object   client.Object
}

// TenantObjects are those kinds, for the cache's transform
// (kube.TransformCached). IP groups have a transform of their own.
func TenantObjects() []TenantObject {
	return []TenantObject{
		{"", &gatewayv1.Gateway{}}, {"", &gatewayv1.HTTPRoute{}}, {"", &gatewayv1.ReferenceGrant{}},
		{"", &v1alpha1.WAFPolicy{}}, {"", &v1alpha1.AccessPolicy{}},
		{"GRPCRoute", &gatewayv1.GRPCRoute{}}, {"TLSRoute", &gatewayv1.TLSRoute{}}, {"TCPRoute", &gatewayv1.TCPRoute{}},
		{"BackendTLSPolicy", &gatewayv1.BackendTLSPolicy{}}, {"BackendPolicy", &v1alpha1.BackendPolicy{}},
		{"GatewayPolicy", &v1alpha1.GatewayPolicy{}}, {"AuthPolicy", &v1alpha1.AuthPolicy{}},
	}
}

// QuotaSettings are an installation's processing quotas, as its flags give
// them: what ReportQuota checks against.
type QuotaSettings struct {
	Namespaces kube.Quotas
	// MaxGateways and MaxGatewaysPerNamespace bound the Gateways served; 0
	// is none.
	MaxGateways, MaxGatewaysPerNamespace int
}

// QuotaPast is an object a quota leaves out, with why.
type QuotaPast struct {
	Kind, Namespace, Name, Reason string
}

// QuotaReport is how every namespace stands against the quotas.
type QuotaReport struct {
	// Usage is by kind (kube.QuotaKinds, then "ipgroups" and "gateways"),
	// then namespace.
	Usage []kube.QuotaUsage
	// Past are the objects left out, by kind, namespace and name.
	Past []QuotaPast
}

// ReportQuota works out, from what rd holds, which objects the quotas leave
// out and how each namespace stands: by the functions the builds use, so
// that it says what a build does. served are the optional kinds the cluster
// has (Served). With namespace set only that namespace's objects are read,
// the Gateways of all namespaces excepted, whose ranking crosses them; only
// that namespace is reported.
func ReportQuota(ctx context.Context, rd client.Reader, s QuotaSettings, served map[string]bool, namespace string) (QuotaReport, error) {
	var opts []client.ListOption
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	var out QuotaReport
	add := func(kind kube.QuotaKind, objKind string, objs []kube.QuotaObject, limit int, past map[policy.ObjectRef]string, name func(policy.ObjectRef) string) {
		out.Usage = append(out.Usage, kube.QuotaUsages(kind, objs, limit, past)...)
		var refs []policy.ObjectRef
		for ref := range past {
			refs = append(refs, ref)
		}
		slices.SortFunc(refs, func(a, b policy.ObjectRef) int {
			return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
		})
		for _, ref := range refs {
			out.Past = append(out.Past, QuotaPast{Kind: objKind, Namespace: ref.Namespace, Name: name(ref), Reason: past[ref]})
		}
	}
	plain := func(ref policy.ObjectRef) string { return ref.Name }
	list := func(kind kube.QuotaKind, objKind string, l client.ObjectList, objs func() []kube.QuotaObject) error {
		if err := rd.List(ctx, l, append(slices.Clone(opts), client.UnsafeDisableDeepCopy)...); err != nil {
			return err
		}
		o := objs()
		limit := s.Namespaces[kind]
		add(kind, objKind, o, limit, kube.PastQuota(kind, o, limit), plain)
		return nil
	}

	// Routes: every kind against one quota, named as routesPast names them
	// (asRoute).
	gws, err := servedGateways(ctx, rd)
	if err != nil {
		return out, err
	}
	ours := map[policy.ObjectRef]bool{}
	for _, gw := range gws {
		ours[policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}] = true
	}
	routeObjs, err := listRouteObjects(ctx, rd, served, opts)
	if err != nil {
		return out, err
	}
	var routes []kube.QuotaObject
	kindOf := map[policy.ObjectRef]string{}
	names := map[policy.ObjectRef]string{}
	// As the build counts them (routesPast, quota review M-2).
	for _, ro := range quotaRoutes(routeObjs, ours) {
		routes = append(routes, kube.QuotaObjectOf(ro.ref, ro.obj))
		kindOf[ro.ref], names[ro.ref] = ro.kind, ro.obj.GetName()
	}
	routesPast := kube.PastQuota(kube.QuotaRoutes, routes, s.Namespaces[kube.QuotaRoutes])
	out.Usage = append(out.Usage, kube.QuotaUsages(kube.QuotaRoutes, routes, s.Namespaces[kube.QuotaRoutes], routesPast)...)
	var routeRefs []policy.ObjectRef
	for ref := range routesPast {
		routeRefs = append(routeRefs, ref)
	}
	slices.SortFunc(routeRefs, func(a, b policy.ObjectRef) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(kindOf[a], kindOf[b]), cmp.Compare(names[a], names[b]))
	})
	for _, ref := range routeRefs {
		out.Past = append(out.Past, QuotaPast{Kind: kindOf[ref], Namespace: ref.Namespace, Name: names[ref], Reason: routesPast[ref]})
	}

	var waf v1alpha1.WAFPolicyList
	if err := list(kube.QuotaWAFPolicies, "WAFPolicy", &waf, func() []kube.QuotaObject { return kube.QuotaObjects(waf.Items) }); err != nil {
		return out, err
	}
	var access v1alpha1.AccessPolicyList
	if err := rd.List(ctx, &access, append(slices.Clone(opts), client.UnsafeDisableDeepCopy)...); err != nil {
		return out, err
	}
	add(kube.QuotaAccessPolicies, "AccessPolicy", kube.QuotaObjects(access.Items), s.Namespaces[kube.QuotaAccessPolicies],
		kube.AccessPoliciesPast(access.Items, s.Namespaces[kube.QuotaAccessPolicies]), plain)
	if served["BackendPolicy"] {
		var l v1alpha1.BackendPolicyList
		if err := list(kube.QuotaBackendPolicies, "BackendPolicy", &l, func() []kube.QuotaObject { return kube.QuotaObjects(l.Items) }); err != nil {
			return out, err
		}
	}
	if served["GatewayPolicy"] {
		var l v1alpha1.GatewayPolicyList
		if err := list(kube.QuotaGatewayPolicies, "GatewayPolicy", &l, func() []kube.QuotaObject { return kube.QuotaObjects(l.Items) }); err != nil {
			return out, err
		}
	}
	if served["AuthPolicy"] {
		var l v1alpha1.AuthPolicyList
		if err := list(kube.QuotaAuthPolicies, "AuthPolicy", &l, func() []kube.QuotaObject { return kube.QuotaObjects(l.Items) }); err != nil {
			return out, err
		}
	}
	if served["BackendTLSPolicy"] {
		// With a namespace given, routes of other namespaces may send to its
		// Services: all routes are read for this.
		all := routeObjs
		if namespace != "" {
			var err error
			if all, err = listRouteObjects(ctx, rd, served, nil); err != nil {
				return out, err
			}
		}
		services := quotaServices(all, ours)
		var l gatewayv1.BackendTLSPolicyList
		if err := list(kube.QuotaBackendTLSPolicies, "BackendTLSPolicy", &l, func() []kube.QuotaObject { return kube.QuotaObjects(countedTLS(l.Items, services)) }); err != nil {
			return out, err
		}
	}
	if served["IPGroup"] {
		// Their bound is IP groups' own (kube.MaxGroupsPerNamespace).
		var l v1alpha1.IPGroupList
		if err := rd.List(ctx, &l, append(slices.Clone(opts), client.UnsafeDisableDeepCopy)...); err != nil {
			return out, err
		}
		past := map[policy.ObjectRef]string{}
		for ref := range kube.GroupsPastBound(l.Items) {
			past[ref] = fmt.Sprintf("is past the %d IP groups a namespace may hold (the newest are left out)", kube.MaxGroupsPerNamespace)
		}
		add("ipgroups", "IPGroup", kube.QuotaObjects(l.Items), kube.MaxGroupsPerNamespace, past, plain)
	}

	maxGateways, perNS := s.MaxGateways, s.MaxGatewaysPerNamespace
	if maxGateways <= 0 {
		maxGateways = math.MaxInt
	}
	if perNS <= 0 {
		perNS = math.MaxInt
	}
	var cands []provision.Candidate
	for i := range gws {
		gw := &gws[i]
		cands = append(cands, provision.Candidate{Namespace: gw.Namespace, Name: gw.Name, Created: gw.CreationTimestamp.Time, Since: admittedSince(gw),
			Problem: provision.Eligibility(gw, storeKey(gw.Namespace, gw.Name))})
	}
	adm := provision.Admit(cands, maxGateways, perNS, "")
	byNS := map[string]*kube.QuotaUsage{}
	for _, c := range cands {
		if namespace != "" && c.Namespace != namespace {
			continue
		}
		if c.Problem != "" {
			// Not built, said so, but no one's excess (quota review L-4).
			out.Past = append(out.Past, QuotaPast{Kind: "Gateway", Namespace: c.Namespace, Name: c.Name, Reason: "not served: " + c.Problem})
			continue
		}
		u := byNS[c.Namespace]
		if u == nil {
			u = &kube.QuotaUsage{Kind: quotaGateways, Namespace: c.Namespace}
			if perNS < math.MaxInt {
				u.Limit = perNS
			}
			byNS[c.Namespace] = u
		}
		u.Used++
		if adm.Admitted(c.Ref()) {
			continue
		}
		u.Over++
		out.Past = append(out.Past, QuotaPast{Kind: "Gateway", Namespace: c.Namespace, Name: c.Name, Reason: gatewayQuotaMessage(adm, c.Ref())})
	}
	for _, ns := range slices.Sorted(maps.Keys(byNS)) {
		out.Usage = append(out.Usage, *byNS[ns])
	}
	return out, nil
}

// listRouteObjects lists the routes of every kind served, as allRoutes
// does, from rd.
func listRouteObjects(ctx context.Context, rd client.Reader, served map[string]bool, opts []client.ListOption) ([]routeObject, error) {
	lists := []client.ObjectList{&gatewayv1.HTTPRouteList{}}
	for _, k := range []struct {
		kind string
		list client.ObjectList
	}{{"GRPCRoute", &gatewayv1.GRPCRouteList{}}, {"TLSRoute", &gatewayv1.TLSRouteList{}}, {"TCPRoute", &gatewayv1.TCPRouteList{}}} {
		if served[k.kind] {
			lists = append(lists, k.list)
		}
	}
	var out []routeObject
	for _, l := range lists {
		if err := rd.List(ctx, l, append(slices.Clone(opts), client.UnsafeDisableDeepCopy)...); err != nil {
			return nil, err
		}
		items, err := meta.ExtractList(l)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if ro, ok := asRoute(item.(client.Object)); ok {
				out = append(out, ro)
			}
		}
	}
	return out, nil
}

// servedGateways are the Gateways of this controller's classes, not being
// deleted: those admission ranks (candidates).
func servedGateways(ctx context.Context, rd client.Reader) ([]gatewayv1.Gateway, error) {
	var classes gatewayv1.GatewayClassList
	if err := rd.List(ctx, &classes); err != nil {
		return nil, err
	}
	ours := map[string]bool{}
	for _, gc := range classes.Items {
		if string(gc.Spec.ControllerName) == ControllerName {
			ours[gc.Name] = true
		}
	}
	var gws gatewayv1.GatewayList
	if err := rd.List(ctx, &gws); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(gws.Items, func(gw gatewayv1.Gateway) bool {
		return !ours[string(gw.Spec.GatewayClassName)] || gw.DeletionTimestamp != nil
	}), nil
}

// ReportAccessBudgets builds every Gateway served as a follower would,
// writing nothing, and gives the routes their gateway's access budget
// closes (503) with total shared among them (quota review L-1), and that
// budget. Each build reads the cluster through c. A Gateway whose build
// fails is named with why, as not checked.
func ReportAccessBudgets(ctx context.Context, c client.Client, s QuotaSettings, served map[string]bool, total int) ([]QuotaPast, int, error) {
	r := &Reconciler{Client: c, Store: snapshot.NewStore(), Rules: dataplane.DefaultRules, IsLeader: func() bool { return false },
		Quotas: s.Namespaces, MaxGateways: s.MaxGateways, MaxGatewaysPerNamespace: s.MaxGatewaysPerNamespace, AccessTotal: total,
		GRPCRoutes: served["GRPCRoute"], TLSRoutes: served["TLSRoute"], TCPRoutes: served["TCPRoute"], BackendTLSPolicies: served["BackendTLSPolicy"],
		BackendPolicies: served["BackendPolicy"], GatewayPolicies: served["GatewayPolicy"], AuthPolicies: served["AuthPolicy"], IPGroups: served["IPGroup"]}
	gws, err := servedGateways(ctx, c)
	if err != nil {
		return nil, 0, err
	}
	var out []QuotaPast
	for i := range gws {
		gw := &gws[i]
		if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
			out = append(out, QuotaPast{Kind: "Gateway", Namespace: gw.Namespace, Name: gw.Name, Reason: "not checked: " + err.Error()})
			continue
		}
		snap := r.Store.Get(storeKey(gw.Namespace, gw.Name))
		if snap == nil {
			continue
		}
		var names []string
		for name, rt := range snap.Routes {
			if rt.OverBudget {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			rt := snap.Routes[name]
			out = append(out, QuotaPast{Kind: "route rule " + name, Namespace: rt.Owner.Namespace, Name: rt.Owner.Name,
				Reason: "closed (503) on Gateway " + gw.Namespace + "/" + gw.Name + ": " + strings.Join(rt.Reasons, "; ")})
		}
	}
	return out, r.accessBudget(), nil
}
