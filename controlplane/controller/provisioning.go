package controller

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// SupportedFeatures are the Gateway API features this implementation
// claims on its GatewayClasses, in the order the API asks for. Only what is
// served as the specification says; core HTTPRoute is claimed so that the
// conformance suite runs its tests, and like the rest is to be withdrawn if
// a run fails (docs/design/gateway-api.md). WebSocket is left out by the
// caller when the installation turns it off, and core GRPCRoute is added
// only where the cluster has the resource (Features).
var SupportedFeatures = []gatewayv1.SupportedFeature{
	{Name: "Gateway"},
	// GatewayStaticAddresses is not claimed until a load balancer of a test
	// cluster is seen to give the addresses asked for.
	{Name: "GatewayAddressEmpty"},
	{Name: "HTTPRoute"},
	{Name: "HTTPRoute303RedirectStatusCode"},
	{Name: "HTTPRoute307RedirectStatusCode"},
	{Name: "HTTPRoute308RedirectStatusCode"},
	{Name: "HTTPRouteBackendProtocolH2C"},
	{Name: webSocketFeature},
	{Name: "HTTPRouteBackendTimeout"},
	// HTTPRouteCORS is not claimed: its conformance test wants "*" with
	// credentials to echo the Origin, which is refused on purpose (it would
	// let any site use a user's session).
	{Name: "HTTPRouteHostRewrite"},
	{Name: "HTTPRouteMethodMatching"},
	{Name: "HTTPRouteParentRefPort"},
	{Name: "HTTPRoutePathRedirect"},
	{Name: "HTTPRoutePathRewrite"},
	{Name: "HTTPRoutePortRedirect"},
	{Name: "HTTPRouteQueryParamMatching"},
	{Name: "HTTPRouteRequestMirror"},
	{Name: "HTTPRouteRequestMultipleMirrors"},
	{Name: "HTTPRouteRequestPercentageMirror"},
	{Name: "HTTPRouteRequestTimeout"},
	{Name: "HTTPRouteResponseHeaderModification"},
	{Name: "HTTPRouteSchemeRedirect"},
	{Name: "ReferenceGrant"},
}

const webSocketFeature = "HTTPRouteBackendProtocolWebSocket"

// Optional says which features beyond SupportedFeatures an installation
// serves: those of resources the cluster may not have, and backend TLS,
// which it may turn off. Each is claimed only when served.
type Optional struct {
	GRPCRoute, TLSRoute, TCPRoute, BackendTLSPolicy bool
	// FrontendClientCertificate: client certificates can be verified,
	// which takes reading ConfigMaps. Strict validation only; the insecure
	// fallback is never claimed.
	FrontendClientCertificate bool
}

// Features are the SupportedFeatures of an installation, without WebSocket
// when it takes no upgrades, with the optional ones it serves. TLS
// termination on TLS listeners (TLSRouteModeTerminate, TLSRouteModeMixed) is
// not implemented and never claimed.
func Features(webSocketOff bool, o Optional) []gatewayv1.SupportedFeature {
	out := slices.Clone(SupportedFeatures)
	if webSocketOff {
		out = slices.DeleteFunc(out, func(f gatewayv1.SupportedFeature) bool { return f.Name == webSocketFeature })
	}
	// Core only: exact method and header matches, listener hostnames and
	// weights, which are what its core tests take.
	if o.GRPCRoute {
		out = append(out, gatewayv1.SupportedFeature{Name: "GRPCRoute"})
	}
	if o.TLSRoute {
		out = append(out, gatewayv1.SupportedFeature{Name: "TLSRoute"})
	}
	if o.TCPRoute {
		out = append(out, gatewayv1.SupportedFeature{Name: "TCPRoute"})
	}
	if o.BackendTLSPolicy {
		out = append(out, gatewayv1.SupportedFeature{Name: "BackendTLSPolicy"}, gatewayv1.SupportedFeature{Name: "BackendTLSPolicySANValidation"})
	}
	if o.FrontendClientCertificate {
		out = append(out, gatewayv1.SupportedFeature{Name: "GatewayFrontendClientCertificateValidation"})
	}
	return out
}

// provisioned is what became of a Gateway's proxies, for its status.
type provisioned struct {
	provision.Result
	// known: the result describes the proxies; false when this pass could
	// not look, and what the status said stays.
	known bool
}

// classState is what holds a class's proxies still, if anything.
type classState struct {
	conflict bool
	// problem: its parameters are unusable.
	problem string
	params  *provision.Parameters
}

// classStates judges every class of ours. A class whose parameters cannot be
// read for a passing reason makes the whole pass fail and be retried: it is
// neither a verdict on them nor a reason to fall back on the defaults.
func (r *Reconciler) classStates(ctx context.Context) (map[string]classState, error) {
	var classes gatewayv1.GatewayClassList
	if err := r.Client.List(ctx, &classes); err != nil {
		return nil, err
	}
	out := map[string]classState{}
	for i := range classes.Items {
		gc := &classes.Items[i]
		if string(gc.Spec.ControllerName) != ControllerName {
			continue
		}
		p, using, problem, err := r.classParams(ctx, gc)
		if err != nil {
			return nil, err
		}
		r.noteClassParams(ctx, gc.Name, using+"\x00"+problem)
		out[gc.Name] = classState{conflict: r.classConflict(gc.Name) != "", problem: problem, params: p}
	}
	return out, nil
}

// candidates are the Gateways of our classes, for admission.
func (r *Reconciler) candidates(ctx context.Context, states map[string]classState) ([]provision.Candidate, error) {
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err != nil {
		return nil, err
	}
	var out []provision.Candidate
	for i := range gws.Items {
		gw := &gws.Items[i]
		st, ours := states[string(gw.Spec.GatewayClassName)]
		if !ours || gw.DeletionTimestamp != nil {
			continue
		}
		// Unusable parameters freeze the class's proxies as a conflict does:
		// neither made from the defaults nor removed.
		// Only addresses the class allows take one from another Gateway:
		// otherwise an older Gateway asking for one it cannot have would
		// keep it from a Gateway that can.
		want, _ := provision.RequestedAddresses(gw)
		if r.Provisioner == nil || st.params.AddressProblem(r.Provisioner.Defaults.Service.Type, want) != "" {
			want = nil
		}
		out = append(out, provision.Candidate{Namespace: gw.Namespace, Name: gw.Name, Created: gw.CreationTimestamp.Time, Since: admittedSince(gw), Addresses: want,
			Problem: provision.Eligibility(gw, storeKey(gw.Namespace, gw.Name)), Conflict: st.conflict, Frozen: st.problem != ""})
	}
	return out, nil
}

// admission works out who gets proxies, and has those whose place changed
// looked at again: a Gateway let in when another goes says so only once
// reconciled.
func (r *Reconciler) admission(ctx context.Context, current string) (*provision.Admission, map[string]classState, error) {
	states, err := r.classStates(ctx)
	if err != nil {
		return nil, nil, err
	}
	cands, err := r.candidates(ctx, states)
	if err != nil {
		return nil, nil, err
	}
	adm := r.admit(cands)
	for class, st := range states {
		// A conflict counts whether or not a Gateway of it is left; a
		// parameter freeze holds that class's objects alone.
		adm.Conflict = adm.Conflict || st.conflict
		if st.problem != "" {
			adm.FrozenClasses[class] = true
		}
	}
	now := map[string]bool{}
	for _, c := range cands {
		now[c.Ref()] = adm.Admitted(c.Ref())
	}
	r.mu.Lock()
	before := r.admitted
	r.admitted = now
	r.mu.Unlock()
	// The first pass has nothing to compare with: every Gateway is
	// reconciled at start anyway.
	if r.enqueue != nil && before != nil {
		for ref, in := range now {
			if was, ok := before[ref]; ref != current && (!ok || was != in) {
				ns, name, _ := strings.Cut(ref, "/")
				r.enqueue(types.NamespacedName{Namespace: ns, Name: name})
			}
		}
	}
	return adm, states, nil
}

// classConflict names the namespace of another control plane claiming the
// class, or "".
func (r *Reconciler) classConflict(class string) string {
	if r.ClassConflict == nil {
		return ""
	}
	return r.ClassConflict(class)
}

// collect removes the proxies of Gateways that have none to have. Without
// a provisioner it still works out admission, under a quota on Gateways:
// a Gateway let in as another goes is built only once looked at again.
func (r *Reconciler) collect(ctx context.Context) error {
	if !r.leader() {
		return nil
	}
	if r.Provisioner == nil {
		if r.ranks() {
			_, _, err := r.admission(ctx, "")
			return err
		}
		return nil
	}
	adm, _, err := r.admission(ctx, "")
	if err != nil {
		return err
	}
	return r.Provisioner.Collect(ctx, adm)
}

// provision makes the Gateway's proxies, removes what nobody holds, and says
// how the proxies stand. Leader only.
func (r *Reconciler) provision(ctx context.Context, gw *gatewayv1.Gateway, res kube.Result, defs []string, maxConnections int64) (provisioned, error) {
	p := r.Provisioner
	ref := gw.Namespace + "/" + gw.Name
	adm, states, err := r.admission(ctx, ref)
	if err != nil {
		return provisioned{}, err
	}
	var out provisioned
	class := string(gw.Spec.GatewayClassName)
	st, ours := states[class]
	var errs []error
	key := storeKey(gw.Namespace, gw.Name)
	name := provision.ObjectName(p.Defaults.NamePrefix, gw.Namespace, gw.Name)
	// Frozen: the proxies there stay, and so do their addresses in status,
	// for they go on serving; a frozen class must not empty them.
	frozenFor := func(problem string, reason gatewayv1.GatewayConditionReason) {
		res, err := p.Observe(ctx, ref, name)
		if err != nil {
			errs = append(errs, err)
			return
		}
		res.Problem, res.Reason = problem, string(reason)
		out = provisioned{Result: res, known: true}
	}
	frozen := func(problem string) { frozenFor(problem, gatewayv1.GatewayReasonInvalid) }
	want, _ := provision.RequestedAddresses(gw)
	switch {
	case !ours:
		// The class went between the reconcile's look and this one: say
		// nothing, change nothing, and look again.
		errs = append(errs, errors.New("the Gateway's class changed while it was reconciled"))
	case st.conflict:
		// The same words from both control planes, so that neither rewrites
		// the other's; the GatewayClass names the namespaces.
		frozen("no proxies made or removed: two control planes serve this Gateway's class (see its GatewayClass's status); keep one")
	case st.problem != "":
		frozen(paramsUnusable)
	case provision.Eligibility(gw, key) != "":
		reason := gatewayv1.GatewayReasonInvalid
		out = provisioned{Result: provision.Result{Problem: "no proxies: " + provision.Eligibility(gw, key), Reason: string(reason)}, known: true}
	case adm.OverNamespace[ref]:
		out = provisioned{Result: provision.Result{
			Problem: "no proxies: at most " + strconv.Itoa(adm.PerNamespace) + " Gateways of one namespace get proxies (--max-gateways-per-namespace), the oldest first",
			Reason:  string(gatewayv1.GatewayReasonNoResources),
		}, known: true}
	case !adm.Admitted(ref):
		out = provisioned{Result: provision.Result{
			Problem: "no proxies: at most " + strconv.Itoa(p.MaxGateways) + " Gateways of this control plane get proxies (--max-gateways), the oldest first, and this one is number " + strconv.Itoa(adm.Rank[ref]+1),
			Reason:  string(gatewayv1.GatewayReasonNoResources),
		}, known: true}
	case addressProblem(st.params, p.Defaults.Service.Type, want, adm, ref) != "":
		// The proxies there stay as they are, at the addresses they have,
		// rather than going for what may be a passing edit.
		frozenFor("no proxies made or changed: "+addressProblem(st.params, p.Defaults.Service.Type, want, adm, ref), gatewayv1.GatewayReasonAddressNotUsable)
	case noListener(gw, res):
		// Nothing to listen on: no proxies are made for it, and those there
		// stay as they are, with their addresses, rather than being removed
		// for what may be a passing edit. The Gateway keeps its place, as a
		// frozen one does; collection of the others goes on.
		frozen("no proxies made or changed: no listener of the Gateway is accepted; the listeners' status says why")
	default:
		g := provision.Gateway{Namespace: gw.Namespace, Name: gw.Name, Key: key, Definitions: defs, Parameters: st.params, Class: class, Addresses: want,
			ChallengeKeys: r.ChallengeKeys != nil && r.ChallengeKeys.mounts(gw.Namespace, gw.Name), MaxConnections: maxConnections}
		for _, l := range res.Listeners {
			if l.Accepted() {
				g.Ports = append(g.Ports, provision.Port{Port: l.Port, Protocol: l.Protocol})
			}
		}
		ensure := p.Ensure
		if res.Listeners == nil && len(gw.Spec.Listeners) > 0 {
			// The Gateway as a whole was not converted, and its previous
			// configuration stays: so do its proxies and their ports, rather
			// than the Service losing every port.
			ensure = func(ctx context.Context, g provision.Gateway, _ *provision.Admission) (provision.Result, error) {
				return p.Observe(ctx, g.Ref(), name)
			}
		}
		result, err := ensure(ctx, g, adm)
		if err != nil {
			errs = append(errs, err)
		} else {
			out = provisioned{Result: result, known: true}
		}
	}
	errs = append(errs, p.Collect(ctx, adm))
	return out, errors.Join(errs...)
}

// addressProblem says why the Gateway cannot have the addresses it asks
// for: the class does not allow them, or an older Gateway has one.
func addressProblem(params *provision.Parameters, d corev1.ServiceType, want []netip.Addr, adm *provision.Admission, ref string) string {
	if problem := params.AddressProblem(d, want); problem != "" {
		return problem
	}
	for _, a := range want {
		// Not named: the other Gateway may be another tenant's.
		if holder, ok := adm.AddressHolders[a]; ok && holder != ref {
			return "spec.addresses: " + a.String() + " is asked for by an older Gateway"
		}
	}
	return ""
}

var errNothingServed = errors.New("no listener of the Gateway can be served; the listeners' status says why")

// keepPrevious says the converted Gateway has no listeners for a reason
// other than TLS or TCP listeners waiting for routes: listeners not
// accepted, or HTTP and HTTPS ones not served (a certificate missing,
// unusable or not yet granted). Delivered, the empty configuration would
// take down everything the proxies serve over what is often a passing
// edit. Only a Gateway whose listeners are all served L4 ones without
// routes gets it: those ports are meant to refuse connections until a
// route comes.
func keepPrevious(res kube.Result) bool {
	// A conversion that gave up is refused by the generator itself.
	if len(res.Gateway.Listeners) > 0 || len(res.Listeners) == 0 {
		return false
	}
	for _, l := range res.Listeners {
		if !l.Served || l.Protocol != "tls" && l.Protocol != "tcp" {
			return true
		}
	}
	return false
}

// noListener says the Gateway was converted and none of its listeners is
// accepted.
func noListener(gw *gatewayv1.Gateway, res kube.Result) bool {
	valid, invalid := listenersAccepted(res)
	return len(gw.Spec.Listeners) > 0 && valid == 0 && invalid > 0
}

// gatewayOfProxyObject finds the Gateway a generated object belongs to,
// while it is this controller's: one gone or moved away was cleaned up by
// its own event, and its objects are collected (collect) without it.
func (r *Reconciler) gatewayOfProxyObject(ctx context.Context, o client.Object) []reconcile.Request {
	if r.Provisioner == nil || o.GetNamespace() != r.Provisioner.Namespace || o.GetLabels()[provision.LabelManagedBy] != provision.ManagedBy {
		return nil
	}
	ns, name, ok := strings.Cut(o.GetAnnotations()[provision.AnnotationGatewayRef], "/")
	if !ok || ns == "" || name == "" {
		return nil
	}
	return r.ownedOnly(ctx, []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}})
}

// ProxyObjects are what the provisioner makes, for the watches.
func ProxyObjects() []client.Object {
	return []client.Object{&appsv1.Deployment{}, &policyv1.PodDisruptionBudget{}, &provision.Certificate{}, &networkingv1.NetworkPolicy{}, &autoscalingv2.HorizontalPodAutoscaler{}}
}

// epoch: a condition time before it is the API's placeholder (the CRD's
// default status carries 1970-01-01), not a transition.
var epoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// setCondition sets a condition, and gives it a real transition time where
// it has the placeholder: SetStatusCondition keeps the old time while the
// status does not change, and the default status starts at 1970.
func setCondition(conds *[]metav1.Condition, c metav1.Condition) {
	meta.SetStatusCondition(conds, c)
	if got := meta.FindStatusCondition(*conds, c.Type); got != nil && got.LastTransitionTime.Time.Before(epoch) {
		got.LastTransitionTime = metav1.Now()
	}
}

var listenerConditions = []string{
	string(gatewayv1.ListenerConditionAccepted), string(gatewayv1.ListenerConditionProgrammed),
	string(gatewayv1.ListenerConditionResolvedRefs), string(gatewayv1.ListenerConditionConflicted),
}

// listenerStatus is the Gateway's status.listeners. programmed says whether
// the Gateway's configuration is in effect at all; a listener served is
// programmed only then.
func listenerStatus(gw *gatewayv1.Gateway, have []gatewayv1.ListenerStatus, ls []kube.ListenerStatus, programmed bool, why string) []gatewayv1.ListenerStatus {
	out := make([]gatewayv1.ListenerStatus, 0, len(ls))
	group := gatewayv1.Group(gatewayv1.GroupName)
	for _, l := range ls {
		st := gatewayv1.ListenerStatus{Name: gatewayv1.SectionName(l.Name), AttachedRoutes: l.AttachedRoutes, SupportedKinds: []gatewayv1.RouteGroupKind{}}
		if i := slices.IndexFunc(have, func(h gatewayv1.ListenerStatus) bool { return string(h.Name) == l.Name }); i >= 0 {
			st.Conditions = slices.DeleteFunc(slices.Clone(have[i].Conditions), func(c metav1.Condition) bool { return !slices.Contains(listenerConditions, c.Type) })
		}
		for _, k := range l.SupportedKinds {
			st.SupportedKinds = append(st.SupportedKinds, gatewayv1.RouteGroupKind{Group: &group, Kind: gatewayv1.Kind(k)})
		}
		set := func(t gatewayv1.ListenerConditionType, status metav1.ConditionStatus, reason, msg string) {
			setCondition(&st.Conditions, metav1.Condition{Type: string(t), Status: status, Reason: reason, Message: clip(msg), ObservedGeneration: gw.Generation})
		}
		cond := func(problem string, okReason gatewayv1.ListenerConditionReason) (metav1.ConditionStatus, string, string) {
			if problem == "" {
				return metav1.ConditionTrue, string(okReason), ""
			}
			return metav1.ConditionFalse, problem, l.Message
		}
		s, reason, msg := cond(l.NotAccepted, gatewayv1.ListenerReasonAccepted)
		if s == metav1.ConditionTrue {
			msg = l.Note
		}
		set(gatewayv1.ListenerConditionAccepted, s, reason, msg)
		s, reason, msg = cond(l.Unresolved, gatewayv1.ListenerReasonResolvedRefs)
		set(gatewayv1.ListenerConditionResolvedRefs, s, reason, msg)
		if l.Conflicted != "" {
			set(gatewayv1.ListenerConditionConflicted, metav1.ConditionTrue, l.Conflicted, l.Message)
		} else {
			set(gatewayv1.ListenerConditionConflicted, metav1.ConditionFalse, string(gatewayv1.ListenerReasonNoConflicts), "")
		}
		switch {
		case !l.Served:
			set(gatewayv1.ListenerConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.ListenerReasonInvalid), l.Message)
		case !programmed:
			set(gatewayv1.ListenerConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.ListenerReasonPending), why)
		default:
			set(gatewayv1.ListenerConditionProgrammed, metav1.ConditionTrue, string(gatewayv1.ListenerReasonProgrammed), "")
		}
		out = append(out, st)
	}
	return out
}

// gatewaysOfService: a generated Service's status (its load balancer's
// address) is what the Gateway's addresses come from.
func (r *Reconciler) gatewaysOfService(ctx context.Context, obj client.Object) []reconcile.Request {
	if _, ok := obj.(*corev1.Service); !ok {
		return nil
	}
	out := r.gatewaysUsingService(ctx, obj)
	for _, req := range r.gatewayOfProxyObject(ctx, obj) {
		if !slices.Contains(out, req) {
			out = append(out, req)
		}
	}
	return out
}
