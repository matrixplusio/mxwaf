package controller

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// Round 9 M-3: a tenant's WAF or access policy rebuilds the Gateways its
// target reaches, not every Gateway; one that reaches none still has one
// Gateway built, to have its status written.
func TestGatewaysOfPolicy(t *testing.T) {
	other := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "other"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"},
	}
	r, _, _ := setup(t, append(objects(), other)...)
	ctx := context.Background()
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	waf := func(ns string, ref v1alpha1.TargetRef) client.Object {
		return &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "p"}, Spec: v1alpha1.WAFPolicySpec{TargetRef: ref}}
	}
	access := func(ns string, ref v1alpha1.TargetRef) client.Object {
		return &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "p"}, Spec: v1alpha1.AccessPolicySpec{TargetRef: ref}}
	}
	gw := func(name string) v1alpha1.TargetRef {
		return v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: name}
	}
	route := func(name string) v1alpha1.TargetRef {
		return v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: name}
	}
	namespace := v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}
	for _, tc := range []struct {
		name string
		obj  client.Object
	}{
		{"gateway", waf("infra", gw("edge"))},
		{"route", waf("shop", route("site"))},
		{"namespace", waf("shop", namespace)},
		{"access route", access("shop", route("site"))},
		{"access namespace", access("shop", namespace)},
	} {
		if got := r.gatewaysOfPolicy(ctx, tc.obj); len(got) != 1 || got[0] != edge {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	// The other Gateway alone, not edge.
	if got := r.gatewaysOfPolicy(ctx, waf("infra", gw("other"))); len(got) != 1 || got[0].Name != "other" {
		t.Errorf("other: %v", got)
	}
	// Reaching nothing, or a Gateway of another controller: the status
	// alone, no Gateway rebuilt (round 10 L-3).
	first := policyStatusRequest
	for _, obj := range []client.Object{
		waf("shop", route("missing")),
		waf("infra", gw("foreign")),
		waf("empty", namespace),
		access("infra", gw("missing")),
	} {
		if got := r.gatewaysOfPolicy(ctx, obj); len(got) != 1 || got[0] != first {
			t.Errorf("%s/%v: %v", obj.GetNamespace(), obj, got)
		}
	}
}

// Round 10 L-3: the status asked for alone is written, a policy reaching
// nothing told so, with no Gateway built.
func TestPolicyStatusAlone(t *testing.T) {
	missing := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "gone"},
		Spec:       v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "missing"}},
	}
	r, c, published := setup(t, append(objects(), missing)...)
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, policyStatusRequest); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.WAFPolicy
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "gone"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "TargetNotFound" {
		t.Errorf("%+v", got.Status.Conditions)
	}
	if len(*published) != 0 || r.Store.Get("infra.edge") != nil {
		t.Error("a Gateway was built")
	}
}

// Round 10, round 12 M-2: a ReferenceGrant rebuilds this controller's
// Gateways whose references cross into its namespace for a kind it grants,
// not every Gateway of the namespaces it grants from.
func TestGatewaysOfGrant(t *testing.T) {
	other := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "other"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"},
	}
	secretNs := gatewayv1.Namespace("certs")
	tls := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "tls"},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
			Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
			TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "wild", Namespace: &secretNs}}},
		}}},
	}
	backendNs := gatewayv1.Namespace("backends")
	cross := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "cross"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "other"}}},
			Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
				Name: "api", Namespace: &backendNs, Port: ptr(gatewayv1.PortNumber(80)),
			}}}}}},
		},
	}
	caNs := gatewayv1.Namespace("cas")
	mtls := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "mtls"},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", TLS: &gatewayv1.GatewayTLSConfig{Frontend: &gatewayv1.FrontendTLSConfig{
			Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{CACertificateRefs: []gatewayv1.ObjectReference{{Kind: "ConfigMap", Name: "ca", Namespace: &caNs}}}},
		}}},
	}
	r, _, _ := setup(t, append(objects(), other, tls, cross, mtls)...)
	ctx := context.Background()
	grant := func(ns, kind, from, toKind string) *gatewayv1.ReferenceGrant {
		return &gatewayv1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "g"},
			Spec: gatewayv1.ReferenceGrantSpec{
				From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.GroupName, Kind: gatewayv1.Kind(kind), Namespace: gatewayv1.Namespace(from)}},
				To:   []gatewayv1.ReferenceGrantTo{{Kind: gatewayv1.Kind(toKind)}},
			},
		}
	}
	names := func(reqs []reconcile.Request) []string {
		var out []string
		for _, req := range reqs {
			out = append(out, req.Name)
		}
		return out
	}
	// Routes of shop whose backends are in backends: cross, on other.
	if got := names(r.gatewaysOfGrant(ctx, grant("backends", "HTTPRoute", "shop", "Service"))); len(got) != 1 || got[0] != "other" {
		t.Errorf("routes into backends: %v", got)
	}
	// A grant somewhere no route of shop refers into: none.
	if got := r.gatewaysOfGrant(ctx, grant("elsewhere", "HTTPRoute", "shop", "Service")); len(got) != 0 {
		t.Errorf("no reference across: %v", got)
	}
	// Gateways of infra with a certificate in certs: tls alone.
	if got := names(r.gatewaysOfGrant(ctx, grant("certs", "Gateway", "infra", "Secret"))); len(got) != 1 || got[0] != "tls" {
		t.Errorf("certificates in certs: %v", got)
	}
	// Granting Services to Gateways concerns none; an unknown kind or group
	// none either (round 11 L-1).
	if got := r.gatewaysOfGrant(ctx, grant("backends", "Gateway", "infra", "Service")); len(got) != 0 {
		t.Errorf("services to Gateways: %v", got)
	}
	if got := r.gatewaysOfGrant(ctx, grant("backends", "Unknown", "shop", "Service")); len(got) != 0 {
		t.Errorf("an unknown kind: %v", got)
	}
	g := grant("backends", "HTTPRoute", "shop", "Service")
	g.Spec.From[0].Group = "example.com"
	if got := r.gatewaysOfGrant(ctx, g); len(got) != 0 {
		t.Errorf("another group: %v", got)
	}
	// Round 13 M-1: kinds a Gateway refers to nothing of concern none; a
	// ConfigMap only the Gateways whose client certificate CAs are there.
	for _, kind := range []string{"Foo", "Pod", "Service"} {
		if got := r.gatewaysOfGrant(ctx, grant("certs", "Gateway", "infra", kind)); len(got) != 0 {
			t.Errorf("%s: %v", kind, got)
		}
	}
	if got := r.gatewaysOfGrant(ctx, grant("certs", "Gateway", "infra", "ConfigMap")); len(got) != 0 {
		t.Errorf("ConfigMap, no CA there: %v", got)
	}
	if got := names(r.gatewaysOfGrant(ctx, grant("cas", "Gateway", "infra", "ConfigMap"))); len(got) != 1 || got[0] != "mtls" {
		t.Errorf("ConfigMap, a CA there: %v", got)
	}
}

// Round 13 M-2: a route's parents are rebuilt only where they are this
// controller's Gateways: made-up names cost no reconcile at all.
func TestGatewaysOfRouteAreOurs(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	ctx := context.Background()
	var parents []gatewayv1.ParentReference
	for i := range 32 {
		parents = append(parents, gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("shop")), Name: gatewayv1.ObjectName("made-up-" + string(rune('a'+i%26)) + string(rune('a'+i/26)))})
	}
	parents = append(parents, gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}, gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "foreign"})
	route := &gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "many"}, Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parents}}}
	if got := r.gatewaysOfRoute(ctx, route); len(got) != 1 || got[0].Name != "edge" {
		t.Errorf("%v", got)
	}
}

// Round 11 L-2: with the last Gateway gone, the policies' status is written
// still: a policy on it no longer reads as applied.
func TestPolicyStatusWhenTheLastGatewayGoes(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = c.Get(ctx, types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if err := c.Delete(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	var p v1alpha1.WAFPolicy
	_ = c.Get(ctx, types.NamespacedName{Namespace: "infra", Name: "system"}, &p)
	if cond := meta.FindStatusCondition(p.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "TargetNotFound" {
		t.Errorf("%+v", p.Status.Conditions)
	}
}

// Round 11 L-3: a new leader writes the policies' status too.
func TestElectedRequestsHoldThePolicyStatus(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	got := r.electedRequests(context.Background(), nil)
	if len(got) != 3 || got[len(got)-1] != policyStatusRequest {
		t.Errorf("%v", got)
	}
}

// IP groups: a policy's groups are expanded into its lists, a missing group
// closes its routes (503) and says so, and a group's change rebuilds only
// the Gateways of the policies naming it.
func TestIPGroups(t *testing.T) {
	ctx := context.Background()
	office := &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "office"}, Spec: v1alpha1.IPGroupSpec{Entries: []string{"192.0.2.0/24"}}}
	scanners := &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf", Name: "scanners"}, Spec: v1alpha1.IPGroupSpec{Entries: []string{"203.0.113.0/24"}}}
	unused := &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "unused"}}
	p := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "office"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef:   v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			AllowGroups: []v1alpha1.IPGroupRef{{Name: "office"}},
			DenyGroups:  []v1alpha1.IPGroupRef{{Name: "scanners", Namespace: "mxwaf"}},
		},
	}
	r, c, _ := setup(t, append(objects(), office, scanners, unused, p)...)
	reconcileGateway(t, r, "infra", "edge")
	site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]
	if site.State == snapshot.Unavailable || !reflect.DeepEqual(site.Access.Allow, []string{"192.0.2.0/24"}) || !reflect.DeepEqual(site.Access.DenyList(), []string{"203.0.113.0/24"}) {
		t.Fatalf("site: %+v", site)
	}

	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	if got := r.gatewaysOfIPGroup(ctx, office); len(got) != 1 || got[0] != edge {
		t.Errorf("office: %v", got)
	}
	if got := r.gatewaysOfIPGroup(ctx, scanners); len(got) != 1 || got[0] != edge {
		t.Errorf("scanners: %v", got)
	}
	// Nobody names it: nothing at all.
	if got := r.gatewaysOfIPGroup(ctx, unused); len(got) != 0 {
		t.Errorf("unused: %v", got)
	}

	// The group goes: the route is closed, not served without its list.
	if err := c.Delete(ctx, office); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State != snapshot.Unavailable {
		t.Errorf("site without its group: %+v", site)
	}
	var got v1alpha1.AccessPolicy
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "does not exist") {
		t.Errorf("status %+v", got.Status.Conditions)
	}

	// Without the resource installed, a reference is a fault too.
	r.IPGroups = false
	reconcileGateway(t, r, "infra", "edge")
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "not installed") {
		t.Errorf("status without the resource %+v", got.Status.Conditions)
	}
}

// Reviews 2 and 3 L-1, L-2: deleting an older group brings the newest past
// the bound in,
// and the Gateways of the policies naming that one are rebuilt with it; so
// are those of a policy that comes within the bound on policies.
func TestIPGroupBoundShift(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var objs []client.Object
	for i := range kube.MaxGroupsPerNamespace + 1 {
		objs = append(objs, &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("g%03d", i), UID: types.UID(fmt.Sprintf("g-%d", i)), Generation: 1, CreationTimestamp: metav1.NewTime(at.Add(time.Duration(i) * time.Minute))},
			Spec: v1alpha1.IPGroupSpec{Entries: []string{"192.0.2.1"}}})
	}
	p := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "newest", UID: "p-newest", Generation: 1, CreationTimestamp: metav1.NewTime(at)},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef:  v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			DenyGroups: []v1alpha1.IPGroupRef{{Name: fmt.Sprintf("g%03d", kube.MaxGroupsPerNamespace)}},
		},
	}
	r, c, _ := setup(t, append(append(objects(), objs...), p)...)
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State != snapshot.Unavailable {
		t.Fatalf("site, its group past the bound: %+v", site)
	}
	if err := c.Delete(ctx, objs[0]); err != nil {
		t.Fatal(err)
	}
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	if got := r.gatewaysOfIPGroup(ctx, objs[0]); !slices.Contains(got, edge) {
		t.Errorf("deleting the oldest group rebuilds %v", got)
	}
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State == snapshot.Unavailable {
		t.Errorf("site, its group now within the bound: %+v", site)
	}

	// Policies: 65 naming groups, the newest on site; deleting an older one
	// rebuilds site's Gateway.
	var policies []client.Object
	for i := range kube.MaxGroupPoliciesPerNamespace {
		policies = append(policies, &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("p%03d", i), UID: types.UID(fmt.Sprintf("p-%d", i)), Generation: 1, CreationTimestamp: metav1.NewTime(at.Add(-time.Duration(100-i) * time.Minute))},
			Spec: v1alpha1.AccessPolicySpec{
				TargetRef:  v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: fmt.Sprintf("none-%d", i)},
				DenyGroups: []v1alpha1.IPGroupRef{{Name: "g001"}},
			},
		})
	}
	for _, o := range policies {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	// 64 older ones came: the newest is pushed past the bound, and its
	// Gateway rebuilt to close its route.
	if got := r.gatewaysOfAccessPolicy(ctx, policies[1]); !slices.Contains(got, edge) {
		t.Errorf("pushing a policy past the bound rebuilds %v", got)
	}
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State != snapshot.Unavailable {
		t.Errorf("site, its policy past the bound: %+v", site)
	}
	// Once built, a change elsewhere moves nobody.
	if got := r.gatewaysOfAccessPolicy(ctx, policies[1]); slices.Contains(got, edge) {
		t.Errorf("a change moving nobody rebuilds %v", got)
	}
	// Two older ones go, seen together (review 3 L-2): the newest is within
	// the bound, and its Gateway is rebuilt.
	for _, o := range policies[:2] {
		if err := c.Delete(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.gatewaysOfAccessPolicy(ctx, policies[0]); !slices.Contains(got, edge) {
		t.Errorf("deleting older policies naming groups rebuilds %v, not the edge one of the policy brought within the bound", got)
	}
}

// listCounter counts the lists a mapping makes.
type listCounter struct {
	client.Client
	lists int
}

func (l *listCounter) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	l.lists++
	return l.Client.List(ctx, list, opts...)
}

// Review 3 M-3, the regression gate: a group named by 640 namespace-wide
// policies (576 past the bound) in a namespace of 200 routes. One event
// looks up the namespace's routes once, not once per policy: before, 1922
// lists and 128,641 objects copied.
func TestIPGroupEventMappingIsBounded(t *testing.T) {
	ctx := context.Background()
	objs := objects()
	site := objs[4].(*gatewayv1.HTTPRoute)
	for i := range 200 {
		r := site.DeepCopy()
		r.Name = fmt.Sprintf("r%03d", i)
		objs = append(objs, r)
	}
	g := &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "g", UID: "g", Generation: 1}, Spec: v1alpha1.IPGroupSpec{Entries: []string{"192.0.2.1"}}}
	objs = append(objs, g)
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for i := range 640 {
		objs = append(objs, &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("p%03d", i), UID: types.UID(fmt.Sprintf("p%d", i)), Generation: 1, CreationTimestamp: metav1.NewTime(at.Add(time.Duration(i) * time.Second))},
			Spec:       v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}, DenyGroups: []v1alpha1.IPGroupRef{{Name: "g"}}},
		})
	}
	r, c, _ := setup(t, objs...)
	counter := &listCounter{Client: c}
	r.Client = counter
	start := time.Now()
	got := r.gatewaysOfIPGroup(ctx, g)
	took := time.Since(start)
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	if !slices.Contains(got, edge) {
		t.Errorf("the group's event rebuilds %v", got)
	}
	t.Logf("640 policies x 200 routes: %d lists, %v", counter.lists, took)
	if counter.lists > 10 {
		t.Errorf("one group event made %d lists; at most 10", counter.lists)
	}
}

// Review 4 L-2: in a namespace near its budget, a change to one group maps
// every policy naming groups there, not only those naming it: the budget
// moves the others.
func TestNearBoundPoliciesFollowTheBudget(t *testing.T) {
	ctx := context.Background()
	big := make([]string, 1024)
	for i := range big {
		big[i] = fmt.Sprintf("10.9.%d.%d", i/256, i%256)
	}
	var objs []client.Object
	for g := range 40 {
		objs = append(objs, &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("g%02d", g), UID: types.UID(fmt.Sprintf("g%d", g)), Generation: 1}, Spec: v1alpha1.IPGroupSpec{Entries: big}})
	}
	var refs []v1alpha1.IPGroupRef
	for g := range 40 {
		refs = append(refs, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", g)})
	}
	objs = append(objs,
		&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "older", UID: "older", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"}, DenyGroups: refs[:32]}},
		&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "newer", UID: "newer", Generation: 1},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "broken"}, DenyGroups: refs[32:]}},
	)
	r, _, _ := setup(t, append(objects(), objs...)...)
	near, err := r.nearBoundPolicies(ctx, "shop", nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, p := range near {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"newer", "older"}) {
		t.Errorf("near the budget, mapped %v", names)
	}
	if far, _ := r.nearBoundPolicies(ctx, "infra", nil); len(far) != 0 {
		t.Errorf("far from it, mapped %v", far)
	}
}
