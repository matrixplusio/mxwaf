package controller

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

var quotaT0 = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)

func quotaRoute(ns, name string, at time.Duration) *gatewayv1.HTTPRoute {
	return &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 1, CreationTimestamp: metav1.NewTime(quotaT0.Add(at))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}},
			Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(name + ".example.com")},
			Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
				Name: "web", Port: ptr(int32(80)),
			}}}}}},
		},
	}
}

func routeTarget(name string) v1alpha1.TargetRef {
	return v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: name}
}

// routeOf is the state of the route an object owns in the snapshot.
func routeOf(t *testing.T, snap *snapshot.Snapshot, ns, name string) (snapshot.Route, bool) {
	t.Helper()
	for _, rt := range snap.Routes {
		if rt.Owner == (policy.ObjectRef{Namespace: ns, Name: name}) {
			return rt, true
		}
	}
	return snapshot.Route{}, false
}

func routeAccepted(t *testing.T, c client.Client, ns, name string) *metav1.Condition {
	t.Helper()
	var rt gatewayv1.HTTPRoute
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, &rt); err != nil {
		t.Fatal(err)
	}
	for _, p := range rt.Status.Parents {
		if p.ControllerName == ControllerName {
			return meta.FindStatusCondition(p.Conditions, "Accepted")
		}
	}
	return nil
}

func accepted(t *testing.T, c client.Client, obj client.Object) *metav1.Condition {
	t.Helper()
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	var conds []metav1.Condition
	switch o := obj.(type) {
	case *v1alpha1.WAFPolicy:
		conds = o.Status.Conditions
	case *v1alpha1.AccessPolicy:
		conds = o.Status.Conditions
	case *v1alpha1.AuthPolicy:
		conds = o.Status.Conditions
	case *v1alpha1.GatewayPolicy:
		conds = o.Status.Conditions
	case *v1alpha1.BackendPolicy:
		if len(o.Status.Targets) > 0 {
			conds = o.Status.Targets[0].Conditions
		}
	}
	return meta.FindStatusCondition(conds, "Accepted")
}

// Each per-namespace quota leaves the namespace's newest out of the build,
// with OverQuota in its status; the routes a policy left out targets answer
// 503 rather than go without it (WAF, access, authentication), and a tuning
// policy left out leaves its target on the defaults, as an invalid one does.
func TestQuotasLeaveTheNewestOut(t *testing.T) {
	objs := objects()
	objs = append(objs,
		quotaRoute("shop", "a", time.Hour), quotaRoute("shop", "b", 2*time.Hour), quotaRoute("shop", "c", 3*time.Hour),
		// A TCPRoute counts with the others, the newest of all.
		&gatewayv1.TCPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "t", Generation: 1, CreationTimestamp: metav1.NewTime(quotaT0.Add(4 * time.Hour))},
			Spec: gatewayv1.TCPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}}}},
		// Older than every other WAF policy of shop ("typo" has none): the
		// quota of 2 keeps it and "typo".
		&v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "waf-a", CreationTimestamp: metav1.NewTime(quotaT0)},
			Spec: v1alpha1.WAFPolicySpec{TargetRef: routeTarget("a"), Mode: ptr(v1alpha1.ModeBlock)}},
		&v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "waf-b", CreationTimestamp: metav1.NewTime(quotaT0.Add(time.Hour))},
			Spec: v1alpha1.WAFPolicySpec{TargetRef: routeTarget("b"), Mode: ptr(v1alpha1.ModeBlock)}},
		&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "acc-a", CreationTimestamp: metav1.NewTime(quotaT0)},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: routeTarget("site"), Deny: []string{"192.0.2.1"}}},
		&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "acc-b", CreationTimestamp: metav1.NewTime(quotaT0.Add(time.Hour))},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: routeTarget("a"), Deny: []string{"192.0.2.2"}}},
		&v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "auth-a", CreationTimestamp: metav1.NewTime(quotaT0)},
			Spec: v1alpha1.AuthPolicySpec{TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"}}},
		&v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "auth-b", CreationTimestamp: metav1.NewTime(quotaT0.Add(time.Hour))},
			Spec: v1alpha1.AuthPolicySpec{TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "broken"}}},
		&v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "gp-a", CreationTimestamp: metav1.NewTime(quotaT0)},
			Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "edge"}}},
		&v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "gp-b", CreationTimestamp: metav1.NewTime(quotaT0.Add(time.Hour))},
			Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "edge"}}},
		&v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "bp-a", CreationTimestamp: metav1.NewTime(quotaT0)},
			Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: "web"}}}},
		&v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "bp-b", CreationTimestamp: metav1.NewTime(quotaT0.Add(time.Hour))},
			Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: "web"}}}},
	)
	r, c, _ := setup(t, objs...)
	r.TCPRoutes = true
	r.Quotas = kube.Quotas{kube.QuotaRoutes: 4, kube.QuotaWAFPolicies: 2, kube.QuotaAccessPolicies: 1, kube.QuotaAuthPolicies: 1,
		kube.QuotaGatewayPolicies: 1, kube.QuotaBackendPolicies: 1}
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get("infra.edge")
	if snap == nil {
		t.Fatal("not built")
	}

	// Routes: site and broken (no time), a and b kept; c and the TCPRoute,
	// the newest, left out.
	if _, ok := routeOf(t, snap, "shop", "c"); ok {
		t.Error("the route past the quota is built")
	}
	if cond := routeAccepted(t, c, "shop", "c"); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != kube.ReasonOverQuota {
		t.Errorf("c: %+v", cond)
	}
	if cond := routeAccepted(t, c, "shop", "b"); cond == nil || cond.Reason == kube.ReasonOverQuota {
		t.Errorf("b: %+v", cond)
	}
	var tcp gatewayv1.TCPRoute
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "t"}, &tcp); err != nil {
		t.Fatal(err)
	}
	if len(tcp.Status.Parents) != 1 || meta.FindStatusCondition(tcp.Status.Parents[0].Conditions, "Accepted").Reason != kube.ReasonOverQuota {
		t.Errorf("t: %+v", tcp.Status.Parents)
	}

	// WAF: waf-b, the newest of three, left out; route b answers 503.
	if b, _ := routeOf(t, snap, "shop", "b"); b.State != snapshot.Unavailable || !strings.Contains(strings.Join(b.Reasons, ";"), "past the 2 wafpolicies") {
		t.Errorf("route b: %+v", b)
	}
	if a, _ := routeOf(t, snap, "shop", "a"); a.State == snapshot.Unavailable && !strings.Contains(strings.Join(a.Reasons, ";"), "access") {
		t.Errorf("route a closed for its WAF policy: %+v", a)
	}
	for name, want := range map[string]string{"waf-b": kube.ReasonOverQuota, "waf-a": "Accepted"} {
		if cond := accepted(t, c, &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}}); cond == nil || cond.Reason != want {
			t.Errorf("%s: %+v", name, cond)
		}
	}

	// Access: acc-b left out; route a answers 503.
	if a, _ := routeOf(t, snap, "shop", "a"); a.State != snapshot.Unavailable {
		t.Errorf("route a: %+v", a)
	}
	if cond := accepted(t, c, &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "acc-b"}}); cond == nil || cond.Reason != kube.ReasonOverQuota {
		t.Errorf("acc-b: %+v", cond)
	}

	// Authentication: auth-b left out, unread; route broken answers 503.
	if cond := accepted(t, c, &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "auth-b"}}); cond == nil || cond.Reason != kube.ReasonOverQuota {
		t.Errorf("auth-b: %+v", cond)
	}
	if o, ok := r.authOutcome(t, "shop", "broken"); !ok || o.Problem == "" {
		t.Errorf("the route of auth-b is not closed: %+v", o)
	}

	// Tuning policies: left out, said so.
	if cond := accepted(t, c, &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "gp-b"}}); cond == nil || cond.Reason != kube.ReasonOverQuota {
		t.Errorf("gp-b: %+v", cond)
	}
	if cond := accepted(t, c, &v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "bp-b"}}); cond == nil || cond.Reason != kube.ReasonOverQuota {
		t.Errorf("bp-b: %+v", cond)
	}

	// check-quota says the same of every object (one function decides).
	rep, err := ReportQuota(context.Background(), c, QuotaSettings{Namespaces: r.Quotas}, map[string]bool{"GRPCRoute": true, "TCPRoute": true, "BackendPolicy": true, "GatewayPolicy": true, "AuthPolicy": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range rep.Past {
		got = append(got, p.Kind+" "+p.Namespace+"/"+p.Name)
	}
	want := []string{"HTTPRoute shop/c", "TCPRoute shop/t", "WAFPolicy shop/waf-b", "AccessPolicy shop/acc-b", "BackendPolicy shop/bp-b", "GatewayPolicy infra/gp-b", "AuthPolicy shop/auth-b"}
	if !slices.Equal(got, want) {
		t.Errorf("check-quota lists %v, the build left out %v", got, want)
	}
	// And a tenant's view of its namespace counts its own alone.
	rep, _ = ReportQuota(context.Background(), c, QuotaSettings{Namespaces: r.Quotas}, map[string]bool{}, "infra")
	for _, u := range rep.Usage {
		if u.Namespace != "infra" {
			t.Errorf("a namespace's report holds %+v", u)
		}
	}
}

// authOutcome is the authentication the last build gave a route.
func (r *Reconciler) authOutcome(t *testing.T, ns, name string) (kube.AuthOutcome, bool) {
	t.Helper()
	in, _, err := r.input(context.Background(), &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	gw := getGateway(t, r.Client, "infra", "edge")
	if _, err := r.authInput(context.Background(), gw, &in); err != nil {
		t.Fatal(err)
	}
	return in.Auth.For(policy.ObjectRef{Namespace: ns, Name: name})
}

func quotaGateway(ns, name string, at time.Duration) *gatewayv1.Gateway {
	from := gatewayv1.NamespacesFromAll
	return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 1, CreationTimestamp: metav1.NewTime(quotaT0.Add(at))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
			Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		}}}}
}

// The quota on Gateways holds the build too, first come first served: a
// Gateway made later never pushes out one served, whatever its name; one
// let in as another goes is built.
func TestGatewayQuotaFirstComeFirstServed(t *testing.T) {
	objs := append(objects(), quotaGateway("t", "zz-old", time.Hour), quotaGateway("t", "aa-new", 2*time.Hour), quotaGateway("u", "other", 3*time.Hour))
	r, c, _ := setup(t, objs...)
	// infra/edge (no time, the oldest), then t/zz-old; t/aa-new would be
	// the third of three.
	r.MaxGateways, r.MaxGatewaysPerNamespace = 2, 1
	for _, g := range [][2]string{{"t", "aa-new"}, {"t", "zz-old"}, {"infra", "edge"}, {"u", "other"}} {
		reconcileGateway(t, r, g[0], g[1])
	}
	for key, built := range map[string]bool{"infra.edge": true, "t.zz-old": true, "t.aa-new": false, "u.other": false} {
		if (r.Store.Get(key) != nil) != built {
			t.Errorf("%s built %v, want %v", key, r.Store.Get(key) != nil, built)
		}
	}
	for _, g := range [][3]string{{"t", "aa-new", "Gateways of one namespace"}, {"u", "other", "number 3"}} {
		gw := getGateway(t, c, g[0], g[1])
		if a := condition(gw, gatewayv1.GatewayConditionAccepted); a == nil || a.Status != metav1.ConditionFalse || a.Reason != kube.ReasonOverQuota || !strings.Contains(a.Message, g[2]) {
			t.Errorf("%s/%s: %+v", g[0], g[1], a)
		}
		if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p == nil || p.Reason != string(gatewayv1.GatewayReasonNoResources) {
			t.Errorf("%s/%s: Programmed %+v", g[0], g[1], p)
		}
	}
	// The one served goes: the next in line is served once looked at.
	if err := c.Delete(context.Background(), &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "t", Name: "zz-old"}}); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "t", "zz-old")
	reconcileGateway(t, r, "t", "aa-new")
	if r.Store.Get("t.aa-new") == nil || r.Store.Get("t.zz-old") != nil {
		t.Error("the Gateway next in line is not built")
	}
	if a := condition(getGateway(t, c, "t", "aa-new"), gatewayv1.GatewayConditionAccepted); a == nil || a.Reason == kube.ReasonOverQuota {
		t.Errorf("aa-new: %+v", a)
	}
	rep, err := ReportQuota(context.Background(), c, QuotaSettings{MaxGateways: 2, MaxGatewaysPerNamespace: 1}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Past) != 1 || rep.Past[0].Kind != "Gateway" || rep.Past[0].Name != "other" {
		t.Errorf("check-quota: %+v", rep.Past)
	}
}

// Review H-1: a Gateway made long ago, of another class or with addresses
// it cannot have, comes into the ranking at the end, whatever its creation:
// switched back, it pushes no Gateway being served out. Leaving again loses
// the place it then had.
func TestDormantGatewayComesLast(t *testing.T) {
	for _, park := range []string{"class", "addresses"} {
		t.Run(park, func(t *testing.T) {
			attacker := quotaGateway("x", "old", -time.Hour)
			switch park {
			case "class":
				attacker.Spec.GatewayClassName = "someone-else"
			case "addresses":
				attacker.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Type: ptr(gatewayv1.HostnameAddressType), Value: "x.example.com"}}
			}
			r, c, _ := setup(t, append(objects(), quotaGateway("v", "web", time.Hour), attacker)...)
			r.MaxGateways = 2
			for _, g := range [][2]string{{"infra", "edge"}, {"v", "web"}, {"x", "old"}} {
				reconcileGateway(t, r, g[0], g[1])
			}
			if r.Store.Get("v.web") == nil {
				t.Fatal("the victim is not served to begin with")
			}
			gw := getGateway(t, c, "x", "old")
			gw.Spec.GatewayClassName, gw.Spec.Addresses = "mxwaf", nil
			if err := c.Update(context.Background(), gw); err != nil {
				t.Fatal(err)
			}
			for _, g := range [][2]string{{"x", "old"}, {"v", "web"}, {"infra", "edge"}, {"x", "old"}} {
				reconcileGateway(t, r, g[0], g[1])
			}
			if r.Store.Get("v.web") == nil || r.Store.Get("x.old") != nil {
				t.Errorf("victim built %v, attacker built %v", r.Store.Get("v.web") != nil, r.Store.Get("x.old") != nil)
			}
			if a := condition(getGateway(t, c, "x", "old"), gatewayv1.GatewayConditionAccepted); a == nil || a.Reason != kube.ReasonOverQuota {
				t.Errorf("attacker: %+v", a)
			}
			if condition(getGateway(t, c, "v", "web"), ConditionAdmitted) == nil {
				t.Error("the victim's place is not in its status")
			}
		})
	}
	// Served, then moved to another class and back: it lost its place, and
	// one admitted meanwhile keeps its own.
	r, c, _ := setup(t, append(objects(), quotaGateway("v", "web", time.Hour), quotaGateway("x", "old", -time.Hour))...)
	r.MaxGateways = 2
	reconcileGateway(t, r, "x", "old")
	reconcileGateway(t, r, "infra", "edge")
	if r.Store.Get("x.old") == nil {
		t.Fatal("the oldest is not served")
	}
	gw := getGateway(t, c, "x", "old")
	gw.Spec.GatewayClassName = "someone-else"
	if err := c.Update(context.Background(), gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "x", "old")
	reconcileGateway(t, r, "v", "web")
	if condition(getGateway(t, c, "x", "old"), ConditionAdmitted) != nil || r.Store.Get("v.web") == nil {
		t.Fatal("leaving did not give the place up")
	}
	gw = getGateway(t, c, "x", "old")
	gw.Spec.GatewayClassName = "mxwaf"
	if err := c.Update(context.Background(), gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "x", "old")
	reconcileGateway(t, r, "v", "web")
	if r.Store.Get("v.web") == nil || r.Store.Get("x.old") != nil {
		t.Errorf("back again: victim built %v, returning built %v", r.Store.Get("v.web") != nil, r.Store.Get("x.old") != nil)
	}
}

// Quota review M-2: routes attached to another implementation's Gateways
// are not counted, and do not push ours out, however old.
func TestQuotaCountsOurRoutesOnly(t *testing.T) {
	objs := objects()
	for i := range 3 {
		r := quotaRoute("shop", fmt.Sprintf("istio-%d", i), -time.Duration(i+1)*time.Hour)
		r.Spec.ParentRefs = []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "foreign"}}
		objs = append(objs, r)
	}
	r, c, _ := setup(t, objs...)
	r.Quotas = kube.Quotas{kube.QuotaRoutes: 2}
	reconcileGateway(t, r, "infra", "edge")
	for _, name := range []string{"site", "broken"} {
		if cond := routeAccepted(t, c, "shop", name); cond == nil || cond.Reason == kube.ReasonOverQuota {
			t.Errorf("%s: %+v", name, cond)
		}
	}
	rep, err := ReportQuota(context.Background(), c, QuotaSettings{Namespaces: r.Quotas}, nil, "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range rep.Usage {
		if u.Kind == kube.QuotaRoutes && (u.Used != 2 || u.Over != 0) {
			t.Errorf("routes %+v", u)
		}
	}
	if len(rep.Past) != 0 {
		t.Errorf("past %+v", rep.Past)
	}
}

// Quota review L-4: a Gateway that cannot be served is said to be so, but
// counts against no quota: a tenant's typo does not raise the platform's
// alert.
func TestUnservableGatewayIsNoExcess(t *testing.T) {
	bad := quotaGateway("t", "bad", time.Hour)
	bad.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Type: ptr(gatewayv1.HostnameAddressType), Value: "x.example.com"}}
	r, c, _ := setup(t, append(objects(), bad)...)
	r.MaxGateways = 32
	rep, err := ReportQuota(context.Background(), c, QuotaSettings{MaxGateways: 32, MaxGatewaysPerNamespace: 4}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range rep.Usage {
		if u.Namespace == "t" {
			t.Errorf("counted: %+v", u)
		}
	}
	if len(rep.Past) != 1 || !strings.Contains(rep.Past[0].Reason, "not served") {
		t.Errorf("past %+v", rep.Past)
	}
	reconcileGateway(t, r, "t", "bad")
	if a := condition(getGateway(t, c, "t", "bad"), gatewayv1.GatewayConditionAccepted); a == nil || a.Reason == kube.ReasonOverQuota {
		t.Errorf("Accepted %+v", a)
	}
}

// Quota review L-1: check-quota names the routes a gateway's share of the
// total closes, from a build that writes nothing.
func TestReportAccessBudgets(t *testing.T) {
	deny := make([]string, 3000)
	for i := range deny {
		deny[i] = netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}).String()
	}
	objs := append(objects(), &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "big"},
		Spec: v1alpha1.AccessPolicySpec{TargetRef: routeTarget("site"), Deny: deny}})
	_, c, _ := setup(t, objs...)
	// One place: the whole total is the gateway's (a fixed share, quota
	// review 2 M-A).
	past, budget, err := ReportAccessBudgets(context.Background(), c, QuotaSettings{MaxGateways: 1, MaxGatewaysPerNamespace: 4}, map[string]bool{"GRPCRoute": true}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if budget != 1000 || len(past) != 1 || past[0].Namespace != "shop" || past[0].Name != "site" || !strings.Contains(past[0].Reason, "infra/edge") {
		t.Errorf("budget %d, %+v", budget, past)
	}
	// Nothing was written.
	if cond := routeAccepted(t, c, "shop", "site"); cond != nil {
		t.Errorf("status written: %+v", cond)
	}
}
