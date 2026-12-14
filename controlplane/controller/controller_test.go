package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

func ptr[T any](v T) *T { return &v }

func scheme(t *testing.T) *runtime.Scheme {
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func objects() []client.Object {
	from := gatewayv1.NamespacesFromAll
	prefix := func(v string) []gatewayv1.HTTPRouteMatch {
		return []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr(v)}}}
	}
	backend := func(name string) []gatewayv1.HTTPBackendRef {
		return []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
			Name: gatewayv1.ObjectName(name), Port: ptr(int32(80)),
		}}}}
	}
	parent := []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}
	return []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "someone-else"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"}},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge", Generation: 1},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
				Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
			}}},
		},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "foreign"},
			Spec:       gatewayv1.GatewaySpec{GatewayClassName: "someone-else"},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "site", Generation: 3},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parent},
				Rules:           []gatewayv1.HTTPRouteRule{{Matches: prefix("/"), BackendRefs: backend("web")}},
			},
			// Another implementation's entry, which must survive.
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{
				ParentRef: gatewayv1.ParentReference{Name: "elsewhere"}, ControllerName: "example.com/other",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()}},
			}}}},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "broken"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parent},
				Rules:           []gatewayv1.HTTPRouteRule{{Matches: prefix("/broken"), BackendRefs: backend("missing")}},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.10", Selector: map[string]string{"app": "web"}, Ports: []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}}},
		},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "system"},
			Spec: v1alpha1.WAFPolicySpec{
				TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: "edge"},
				Mode:      ptr(v1alpha1.ModeBlock),
			},
		},
		&v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "typo"},
			Spec: v1alpha1.WAFPolicySpec{
				TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
				Mode:      ptr(v1alpha1.Mode("block")),
			},
		},
	}
}

func setup(t *testing.T, objs ...client.Object) (*Reconciler, client.Client, *[]*snapshot.Snapshot) {
	c := withIndexes(fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).
		WithStatusSubresource(&gatewayv1.GatewayClass{}, &gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{}, &gatewayv1.TCPRoute{}, &v1alpha1.WAFPolicy{}, &v1alpha1.AccessPolicy{}, &v1alpha1.BackendPolicy{}, &v1alpha1.AuthPolicy{}, &v1alpha1.GatewayPolicy{}, &gatewayv1.BackendTLSPolicy{})).Build()
	var published []*snapshot.Snapshot
	r := &Reconciler{
		Client: c, Store: snapshot.NewStore(), GRPCRoutes: true, BackendPolicies: true, GatewayPolicies: true, AuthPolicies: true, IPGroups: true, GroupNamespace: "mxwaf",
		Rules: []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf", SHA256: strings.Repeat("ab", 32)}},
		Publish: func(_ context.Context, s *snapshot.Snapshot) error {
			// Recorded once per version, as a cache keyed by version would.
			if len(published) == 0 || published[len(published)-1].Version != s.Version {
				published = append(published, s)
			}
			return nil
		},
	}
	return r, c, &published
}

func reconcileGateway(t *testing.T, r *Reconciler, ns, name string) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileBuildsTheSnapshotAndReports(t *testing.T) {
	r, c, published := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")

	snap := r.Store.Get("infra.edge")
	if snap == nil || len(*published) != 1 {
		t.Fatalf("snapshot %v, published %d", snap, len(*published))
	}
	site := snap.Routes["shop.site.r0-m0"]
	// The site's own policy has a typo, so it keeps the system setting and
	// says so.
	if site.State != snapshot.Degraded || site.WAF.Engine.Mode != dataplane.EngineBlock {
		t.Errorf("site: %+v", site)
	}

	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if !meta.IsStatusConditionTrue(gw.Status.Conditions, "Accepted") || !meta.IsStatusConditionTrue(gw.Status.Conditions, "Programmed") {
		t.Errorf("gateway status %+v", gw.Status.Conditions)
	}

	var site2, broken gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &site2)
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "broken"}, &broken)
	if len(site2.Status.Parents) != 2 || site2.Status.Parents[0].ControllerName != "example.com/other" {
		t.Errorf("another controller's entry was not kept: %+v", site2.Status.Parents)
	}
	ours := site2.Status.Parents[1]
	if ours.ControllerName != ControllerName || !meta.IsStatusConditionTrue(ours.Conditions, "Accepted") {
		t.Errorf("site status %+v", ours)
	}
	if c := meta.FindStatusCondition(ours.Conditions, "Accepted"); c == nil || c.ObservedGeneration != 3 {
		t.Errorf("observed generation %+v", c)
	}
	// A rule whose backend does not exist answers 500: the route is
	// accepted, its references are not resolved.
	if len(broken.Status.Parents) != 1 || !meta.IsStatusConditionTrue(broken.Status.Parents[0].Conditions, "Accepted") ||
		!strings.Contains(meta.FindStatusCondition(broken.Status.Parents[0].Conditions, "Accepted").Message, "Service missing does not exist") {
		t.Errorf("broken status %+v", broken.Status.Parents)
	}
	if c := meta.FindStatusCondition(broken.Status.Parents[0].Conditions, "ResolvedRefs"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "BackendNotFound" {
		t.Errorf("broken references %+v", c)
	}
	if c := meta.FindStatusCondition(ours.Conditions, "ResolvedRefs"); c == nil || c.Status != metav1.ConditionTrue {
		t.Errorf("site references %+v", c)
	}

	var typo, system v1alpha1.WAFPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "typo"}, &typo)
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "system"}, &system)
	if meta.IsStatusConditionTrue(typo.Status.Conditions, "Accepted") || !strings.Contains(typo.Status.Conditions[0].Message, "unknown mode") {
		t.Errorf("typo status %+v", typo.Status.Conditions)
	}
	if !meta.IsStatusConditionTrue(system.Status.Conditions, "Accepted") {
		t.Errorf("system status %+v", system.Status.Conditions)
	}
}

// A second pass over unchanged objects writes nothing and delivers nothing.
func TestReconcileIsIdempotent(t *testing.T) {
	r, c, published := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")
	versions := map[string]string{}
	for _, key := range []types.NamespacedName{{Namespace: "infra", Name: "edge"}, {Namespace: "shop", Name: "site"}, {Namespace: "shop", Name: "typo"}} {
		var obj client.Object = &gatewayv1.HTTPRoute{}
		switch key.Name {
		case "edge":
			obj = &gatewayv1.Gateway{}
		case "typo":
			obj = &v1alpha1.WAFPolicy{}
		}
		_ = c.Get(context.Background(), key, obj)
		versions[key.String()] = obj.GetResourceVersion()
	}
	reconcileGateway(t, r, "infra", "edge")
	if len(*published) != 1 {
		t.Errorf("an unchanged snapshot was delivered again")
	}
	for key, rv := range versions {
		var obj client.Object = &gatewayv1.HTTPRoute{}
		if strings.HasSuffix(key, "/edge") {
			obj = &gatewayv1.Gateway{}
		} else if strings.HasSuffix(key, "/typo") {
			obj = &v1alpha1.WAFPolicy{}
		}
		ns, name, _ := strings.Cut(key, "/")
		_ = c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, obj)
		if obj.GetResourceVersion() != rv {
			t.Errorf("%s was written again without a change", key)
		}
	}
}

// Gateways of another class are none of this controller's business.
func TestForeignGatewayIsLeftAlone(t *testing.T) {
	r, c, published := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "foreign")
	if r.Store.Get("infra.foreign") != nil || len(*published) != 0 {
		t.Error("a foreign Gateway was built")
	}
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "foreign"}, &gw)
	if len(gw.Status.Conditions) != 0 {
		t.Errorf("a foreign Gateway's status was written: %+v", gw.Status)
	}
}

func TestDeletedGatewayIsForgotten(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if err := c.Delete(context.Background(), &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if r.Store.Get("infra.edge") != nil {
		t.Error("the snapshot of a deleted Gateway is still there")
	}
}

// Held by a finalizer, a Gateway being deleted is gone already.
func TestGatewayBeingDeletedIsForgotten(t *testing.T) {
	r, c, published := setup(t, objects()...)
	var removed []string
	r.Remove = func(gateway string) { removed = append(removed, gateway) }
	var gw gatewayv1.Gateway
	key := types.NamespacedName{Namespace: "infra", Name: "edge"}
	_ = c.Get(context.Background(), key, &gw)
	gw.Finalizers = []string{"example.com/hold"}
	if err := c.Update(context.Background(), &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	before := len(*published)
	_ = c.Get(context.Background(), key, &gw)
	if err := c.Delete(context.Background(), &gw); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), key, &gw); err != nil || gw.DeletionTimestamp == nil {
		t.Fatalf("not held: %v", err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if r.Store.Get("infra.edge") != nil || !slices.Contains(removed, "infra.edge") {
		t.Errorf("not forgotten: removed %v", removed)
	}
	if len(*published) != before {
		t.Error("published while being deleted")
	}
}

// A Gateway the generator refuses keeps its last good snapshot, and says so.
func TestRefusedGatewayKeepsTheLastGood(t *testing.T) {
	r, c, published := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")
	good := r.Store.Get("infra.edge")

	var gw gatewayv1.Gateway
	// Refused by the generator: nothing on the Gateway itself gets that
	// far (an empty listener set is served), so the control plane's own
	// challenge setting is made unusable.
	r.Challenge = &snapshot.ChallengeService{Host: "challenge.mxwaf.svc", Port: 0}
	reconcileGateway(t, r, "infra", "edge")
	if r.Store.Get("infra.edge") != good || len(*published) != 1 {
		t.Error("the last good snapshot was replaced")
	}
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if p := meta.FindStatusCondition(gw.Status.Conditions, "Programmed"); p == nil || p.Status == metav1.ConditionTrue || !strings.Contains(p.Message, "challenge") {
		t.Errorf("status %+v", gw.Status.Conditions)
	}
}

func TestMappers(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	ctx := context.Background()
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}

	var site gatewayv1.HTTPRoute
	_ = r.Client.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	if got := r.gatewaysOfRoute(ctx, &site); len(got) != 1 || got[0] != edge {
		t.Errorf("route: %v", got)
	}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"}}
	if got := r.gatewaysUsingService(ctx, svc); len(got) != 1 || got[0] != edge {
		t.Errorf("service: %v", got)
	}
	unused := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "unused"}}
	if got := r.gatewaysUsingService(ctx, unused); len(got) != 0 {
		t.Errorf("unused service: %v", got)
	}
	if got := r.gatewaysOfClass(ctx, &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}}); len(got) != 1 || got[0] != edge {
		t.Errorf("class: %v", got)
	}
	if got := r.allGateways(ctx, nil); len(got) != 2 {
		t.Errorf("all: %v", got)
	}
}

// A route whose parent is a Service of the same name (a mesh route) is not
// this controller's business.
func TestRouteForAnotherKindOfParentIsLeftAlone(t *testing.T) {
	mesh := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "mesh"},
		Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
			Group: ptr(gatewayv1.Group("")), Kind: ptr(gatewayv1.Kind("Service")), Name: "edge",
		}}}},
	}
	r, c, _ := setup(t, append(objects(), mesh)...)
	reconcileGateway(t, r, "infra", "edge")
	var got gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "mesh"}, &got)
	if len(got.Status.Parents) != 0 {
		t.Errorf("status written for a parent that is not a Gateway: %+v", got.Status.Parents)
	}
}

// A route that moves to another Gateway stops being reported as accepted by
// the one it left, and so does a route whose Gateway is deleted.
func TestStaleRouteEntriesAreRemoved(t *testing.T) {
	second := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge2"},
		Spec:       objects()[2].(*gatewayv1.Gateway).Spec,
	}
	r, c, _ := setup(t, append(objects(), second)...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")

	var site gatewayv1.HTTPRoute
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	site.Spec.ParentRefs[0].Name = "edge2"
	if err := c.Update(ctx, &site); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	reconcileGateway(t, r, "infra", "edge2")
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	var names []string
	for _, p := range site.Status.Parents {
		if string(p.ControllerName) == ControllerName {
			names = append(names, string(p.ParentRef.Name))
		}
	}
	if len(names) != 1 || names[0] != "edge2" {
		t.Errorf("entries after the move: %v", names)
	}

	var gw gatewayv1.Gateway
	_ = c.Get(ctx, types.NamespacedName{Namespace: "infra", Name: "edge2"}, &gw)
	if err := c.Delete(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge2")
	_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	for _, p := range site.Status.Parents {
		if string(p.ControllerName) == ControllerName {
			t.Errorf("an entry for a deleted Gateway remains: %+v", p)
		}
	}
	if len(site.Status.Parents) != 1 || site.Status.Parents[0].ControllerName != "example.com/other" {
		t.Errorf("another controller's entry was touched: %+v", site.Status.Parents)
	}
}

// Of two valid policies on one route, the one not applied says so.
func TestPolicyConflictIsReported(t *testing.T) {
	older := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "old", CreationTimestamp: metav1.Unix(100, 0)},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			Mode:      ptr(v1alpha1.ModeObserve),
		},
	}
	newer := older.DeepCopy()
	newer.Name, newer.CreationTimestamp = "new", metav1.Unix(200, 0)
	newer.Spec.Mode = ptr(v1alpha1.ModeBlock)
	r, c, _ := setup(t, append(objects(), older, newer)...)
	reconcileGateway(t, r, "infra", "edge")
	var gotOld, gotNew v1alpha1.WAFPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "old"}, &gotOld)
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "new"}, &gotNew)
	if !meta.IsStatusConditionTrue(gotOld.Status.Conditions, "Accepted") {
		t.Errorf("the winner: %+v", gotOld.Status.Conditions)
	}
	if meta.IsStatusConditionTrue(gotNew.Status.Conditions, "Accepted") ||
		!strings.Contains(gotNew.Status.Conditions[0].Message, "policy old is attached to the same target") {
		t.Errorf("the loser: %+v", gotNew.Status.Conditions)
	}
}

// Every replica builds and delivers; only the leader writes status.
func TestFollowerBuildsButDoesNotWriteStatus(t *testing.T) {
	r, c, published := setup(t, objects()...)
	var removed []string
	r.IsLeader = func() bool { return false }
	r.Remove = func(gw string) { removed = append(removed, gw) }
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Store.Get("infra.edge") == nil || len(*published) != 1 {
		t.Error("a follower did not build or deliver")
	}
	if res.RequeueAfter == 0 {
		t.Error("a follower must come back, to write status once it leads")
	}
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if len(gw.Status.Conditions) != 0 {
		t.Errorf("a follower wrote status: %+v", gw.Status.Conditions)
	}
	if err := c.Delete(context.Background(), &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if len(removed) != 1 || removed[0] != "infra.edge" {
		t.Errorf("removed %v", removed)
	}
}

// A delivery that failed is tried again on the next reconcile, although the
// snapshot itself has not changed.
func TestFailedDeliveryIsRetried(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	calls, fail := 0, true
	r.Publish = func(context.Context, *snapshot.Snapshot) error {
		calls++
		if fail {
			return errors.New("down")
		}
		return nil
	}
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err == nil {
		t.Error("a failed delivery was not reported")
	}
	// While delivery fails, the Gateway does not claim to be programmed.
	var gw gatewayv1.Gateway
	_ = r.Client.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if c := meta.FindStatusCondition(gw.Status.Conditions, "Programmed"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "Pending" {
		t.Errorf("status while delivery fails: %+v", c)
	}
	fail = false
	reconcileGateway(t, r, "infra", "edge")
	if calls != 2 {
		t.Errorf("%d delivery attempts, want 2", calls)
	}
	_ = r.Client.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if !meta.IsStatusConditionTrue(gw.Status.Conditions, "Programmed") {
		t.Errorf("status after delivery: %+v", gw.Status.Conditions)
	}
}

// An HTTPS listener gets its certificate from a TLS Secret; a Secret of
// another type with the same name is not used, and a renewed Secret is
// delivered.
func TestHTTPSCertificateFromSecret(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})

	objs := objects()
	gw := objs[2].(*gatewayv1.Gateway)
	from := gatewayv1.NamespacesFromAll
	gw.Spec.Listeners = []gatewayv1.Listener{{
		Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		TLS:           &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "edge-cert"}}},
	}}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge-cert"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}
	r, c, _ := setup(t, append(objs, sec)...)
	reconcileGateway(t, r, "infra", "edge")
	if s := r.Store.Get("infra.edge"); s != nil && len(s.Resources.Listeners) != 0 {
		t.Fatalf("served with an Opaque Secret: %v", s.Resources.Listeners)
	}

	sec.Type = corev1.SecretTypeTLS
	_ = c.Delete(context.Background(), sec)
	sec.ResourceVersion = ""
	if err := c.Create(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	if got := r.gatewaysUsingSecret(context.Background(), sec); len(got) != 1 || got[0].Name != "edge" {
		t.Errorf("mapper: %v", got)
	}
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get("infra.edge")
	if snap == nil || len(snap.Resources.Secrets) != 1 || snap.Resources.Secrets[0].Name != "tls/p443/_default/0" {
		t.Fatalf("snapshot %v", snap)
	}
	before := snap.Version

	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der2, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key2.Public(), key2)
	pk2, _ := x509.MarshalPKCS8PrivateKey(key2)
	sec.Data = map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der2}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk2}),
	}
	if err := c.Update(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if after := r.Store.Get("infra.edge").Version; after == before {
		t.Error("a renewed certificate did not change the version")
	}
	// Nothing about the key reaches status.
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, gw)
	for _, cond := range gw.Status.Conditions {
		if strings.Contains(cond.Message, "PRIVATE") {
			t.Error("key material in status")
		}
	}
}

func TestAccessPolicy(t *testing.T) {
	office := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "office"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			Allow:     []string{"10.0.0.0/8"},
		},
	}
	r, c, _ := setup(t, append(objects(), office)...)
	reconcileGateway(t, r, "infra", "edge")
	site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]
	if site.State == snapshot.Unavailable || !reflect.DeepEqual(site.Access.Allow, []string{"10.0.0.0/8"}) {
		t.Errorf("site: %+v", site)
	}
	var got v1alpha1.AccessPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, "Accepted") {
		t.Errorf("status %+v", got.Status.Conditions)
	}

	// A bad entry closes the route and says so on the policy.
	got.Spec.Allow = []string{"10.0.0.1/8"}
	if err := c.Update(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State != snapshot.Unavailable {
		t.Errorf("site: %+v", site)
	}
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse ||
		!strings.Contains(cond.Message, "503") || !strings.Contains(cond.Message, "host bits") {
		t.Errorf("status %+v", got.Status.Conditions)
	}
}

// A policy that reaches no route says so, and a route policy that widens
// what the gateway allows is refused and closes the route.
func TestAccessPolicyTargetAndWidening(t *testing.T) {
	gwPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "office-only"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: "edge"},
			Allow:     []string{"203.0.113.0/24"},
		},
	}
	widen := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "everyone"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace},
			Allow:     []string{"0.0.0.0/0"},
		},
	}
	typo := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "typo"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "sit"},
			Deny:      []string{"192.0.2.0/24"},
		},
	}
	r, c, _ := setup(t, append(objects(), gwPolicy, widen, typo)...)
	reconcileGateway(t, r, "infra", "edge")
	if site := r.Store.Get("infra.edge").Routes["shop.site.r0-m0"]; site.State != snapshot.Unavailable {
		t.Errorf("site: %+v", site)
	}
	cond := func(name string) *metav1.Condition {
		var p v1alpha1.AccessPolicy
		_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &p)
		return meta.FindStatusCondition(p.Status.Conditions, "Accepted")
	}
	// The count, never the entries (review M-2).
	if got := cond("everyone"); got == nil || got.Reason != "Invalid" || !strings.Contains(got.Message, "1 allow entries are outside") ||
		!strings.Contains(got.Message, "shop/site") {
		t.Errorf("everyone: %+v", got)
	}
	if got := cond("typo"); got == nil || got.Status != metav1.ConditionFalse || got.Reason != "TargetNotFound" {
		t.Errorf("typo: %+v", got)
	}
}

// While a Gateway's configuration cannot be delivered, the policies on it
// are not in effect there and do not say they are; the route's status says
// why it is closed.
func TestPendingAndRouteReasons(t *testing.T) {
	office := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "office"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			Deny:      []string{"192.0.2.0/24"},
		},
	}
	r, c, _ := setup(t, append(objects(), office)...)
	r.Publish = func(context.Context, *snapshot.Snapshot) error { return errors.New("proxy unreachable") }
	_, _ = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	var got v1alpha1.AccessPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Pending" {
		t.Errorf("while undelivered: %+v", got.Status.Conditions)
	}

	r.Publish = nil
	reconcileGateway(t, r, "infra", "edge")
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "office"}, &got)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, "Accepted") {
		t.Errorf("once delivered: %+v", got.Status.Conditions)
	}

	// The site's WAF policy has a typo, so the route is degraded; its
	// status says so.
	var site gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	if cond := meta.FindStatusCondition(site.Status.Parents[1].Conditions, "Accepted"); cond == nil || !strings.Contains(cond.Message, "degraded") {
		t.Errorf("site: %+v", site.Status.Parents)
	}
}

// A Gateway the conversion gives up on keeps its previous configuration; the
// policies on it are pending, not reported as in effect.
func TestPendingWhenTheGatewayCannotBeConverted(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")

	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	gw.Annotations = map[string]string{v1alpha1.AnnotationTrustedProxies: "0.0.0.0/0"}
	if err := c.Update(context.Background(), &gw); err != nil {
		t.Fatal(err)
	}
	block := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "block"},
		Spec: v1alpha1.AccessPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			Deny:      []string{"192.0.2.0/24"},
		},
	}
	if err := c.Create(context.Background(), block); err != nil {
		t.Fatal(err)
	}
	_, _ = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	var got v1alpha1.AccessPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "block"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Pending" {
		t.Errorf("status %+v", got.Status.Conditions)
	}
}

// A GRPCRoute is served and reported like an HTTPRoute, and one of the same
// name as an HTTPRoute does not take that route's status; its gRPC rule gets
// the gRPC WAF settings.
func TestGRPCRouteStatus(t *testing.T) {
	parent := []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}
	g := &gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "site", Generation: 2},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parent},
			Rules: []gatewayv1.GRPCRouteRule{{
				Matches: []gatewayv1.GRPCRouteMatch{{Method: &gatewayv1.GRPCMethodMatch{Service: ptr("shop.Cart")}}},
				BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: "web", Port: ptr(int32(80)),
				}}}},
			}},
		},
	}
	r, c, published := setup(t, append(objects(), g)...)
	reconcileGateway(t, r, "infra", "edge")
	var got gatewayv1.GRPCRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &got)
	if len(got.Status.Parents) != 1 || !meta.IsStatusConditionTrue(got.Status.Parents[0].Conditions, "Accepted") ||
		!meta.IsStatusConditionTrue(got.Status.Parents[0].Conditions, "ResolvedRefs") {
		t.Fatalf("status %+v", got.Status)
	}
	if c := meta.FindStatusCondition(got.Status.Parents[0].Conditions, "Accepted"); c.ObservedGeneration != 2 {
		t.Errorf("generation %+v", c)
	}
	var h gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &h)
	if len(h.Status.Parents) != 2 {
		t.Errorf("HTTPRoute status %+v", h.Status.Parents)
	}
	if len(*published) == 0 {
		var gw gatewayv1.Gateway
		_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
		t.Fatalf("nothing published: %+v", gw.Status.Conditions)
	}
	route, ok := (*published)[len(*published)-1].Routes["shop.site.g0-m0"]
	if !ok || route.WAF == nil || route.WAF.Engine == nil || !route.WAF.Engine.GRPCHeadersOnly {
		t.Errorf("gRPC route %+v", route)
	}
}

// noGRPCRoutes is a client of a cluster without the GRPCRoute resource.
type noGRPCRoutes struct{ client.Client }

func (c noGRPCRoutes) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*gatewayv1.GRPCRouteList); ok {
		return errors.New("no matches for kind GRPCRoute")
	}
	return c.Client.List(ctx, list, opts...)
}

// Without the GRPCRoute resource, HTTPRoutes are served as before.
func TestWithoutGRPCRoutes(t *testing.T) {
	r, c, published := setup(t, objects()...)
	r.Client, r.GRPCRoutes = noGRPCRoutes{c}, false
	reconcileGateway(t, r, "infra", "edge")
	if len(*published) != 1 {
		t.Fatalf("published %d", len(*published))
	}
	var site gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	if len(site.Status.Parents) != 2 || !meta.IsStatusConditionTrue(site.Status.Parents[1].Conditions, "Accepted") {
		t.Errorf("status %+v", site.Status.Parents)
	}
}

func TestHasGRPCRoutes(t *testing.T) {
	with := meta.NewDefaultRESTMapper(nil)
	with.Add(schema.GroupVersionKind{Group: gatewayv1.GroupName, Version: gatewayv1.GroupVersion.Version, Kind: "GRPCRoute"}, meta.RESTScopeNamespace)
	if ok, err := HasGRPCRoutes(with); !ok || err != nil {
		t.Errorf("with: %v %v", ok, err)
	}
	if ok, err := HasGRPCRoutes(meta.NewDefaultRESTMapper(nil)); ok || err != nil {
		t.Errorf("without: %v %v", ok, err)
	}
}

// Falling back to id ranges is said in the Gateway's status.
func TestRangeFallbackIsReported(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if c := meta.FindStatusCondition(gw.Status.Conditions, "Accepted"); c == nil || !strings.Contains(c.Message, "rule id ranges") {
		t.Errorf("%+v", c)
	}
}

// Challenge routes that are degraded or left out say so on the Gateway:
// otherwise the path would silently fall through to the tenants' routes.
func TestChallengeProblemIsReported(t *testing.T) {
	second := &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", CreationTimestamp: metav1.Unix(200, 0)},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: "edge"},
			Mode:      ptr(v1alpha1.ModeObserve),
		},
	}
	r, c, _ := setup(t, append(objects(), second)...)
	r.Challenge = &snapshot.ChallengeService{Host: "challenge.mxwaf.svc", Port: 8080}
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if c := meta.FindStatusCondition(gw.Status.Conditions, "Accepted"); c == nil || !strings.Contains(c.Message, "challenge routes: degraded") {
		t.Errorf("%+v", c)
	}
}

// Proxies that refused what they were sent make the Gateway not
// programmed, and policies and routes not in effect, until they accept.
func TestRefusalByProxiesIsReported(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	refused := "version 1 of the listener resources, by 1 of the 2 proxies connected to this control plane replica"
	r.Rejected = func(gateway string) string {
		if gateway != "infra.edge" {
			return ""
		}
		return refused
	}
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = r.Client.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if c := meta.FindStatusCondition(gw.Status.Conditions, "Programmed"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "Invalid" || !strings.Contains(c.Message, refused) {
		t.Errorf("status while refused: %+v", c)
	}
	if len(r.pendingAttachments()) == 0 {
		t.Error("the policies read as in effect while refused")
	}
	refused = ""
	reconcileGateway(t, r, "infra", "edge")
	_ = r.Client.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if !meta.IsStatusConditionTrue(gw.Status.Conditions, "Programmed") {
		t.Errorf("status once accepted: %+v", gw.Status.Conditions)
	}
	if len(r.pendingAttachments()) != 0 {
		t.Error("still pending once accepted")
	}
}

// Programmed is for what proxies confirmed, not for what they did not refuse.
func TestProgrammedSpeaksForTheProxiesConnectedHere(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	var s xds.Standing
	r.Standing = func(string) xds.Standing { return s }
	programmed := func() *metav1.Condition {
		t.Helper()
		reconcileGateway(t, r, "infra", "edge")
		var gw gatewayv1.Gateway
		_ = r.Client.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
		return meta.FindStatusCondition(gw.Status.Conditions, "Programmed")
	}
	if c := programmed(); c == nil || c.Status != metav1.ConditionUnknown || c.Reason != "Pending" {
		t.Errorf("none connected: %+v", c)
	}
	if len(r.pendingAttachments()) != 0 {
		t.Error("none connected is not pending")
	}
	s = xds.Standing{Connected: 2, Confirmed: 2}
	if c := programmed(); c == nil || c.Status != metav1.ConditionTrue || strings.ContainsAny(c.Message, "0123456789") {
		t.Errorf("all confirmed: %+v", c)
	}
	// A new version: left as it was while proxies answer, not flipped.
	s = xds.Standing{Connected: 2, Confirmed: 0, Settling: true}
	if c := programmed(); c == nil || c.Status != metav1.ConditionTrue {
		t.Errorf("settling: %+v", c)
	}
	if len(r.pendingAttachments()) != 0 {
		t.Error("settling is not pending")
	}
	s = xds.Standing{Connected: 2, Confirmed: 1}
	if c := programmed(); c == nil || c.Status != metav1.ConditionUnknown || !strings.Contains(c.Message, "1 of the 2") {
		t.Errorf("one behind: %+v", c)
	}
	if len(r.pendingAttachments()) == 0 {
		t.Error("the policies read as in effect with a proxy behind")
	}
	// Having said nothing at all: not confirmed, and no sign of anything wrong.
	s = xds.Standing{Connected: 2, Confirmed: 1, Silent: 1}
	if c := programmed(); c == nil || c.Status != metav1.ConditionUnknown {
		t.Errorf("one silent: %+v", c)
	}
	if len(r.pendingAttachments()) != 0 {
		t.Error("a proxy saying nothing made the policies pending")
	}
	// The look again is decided by what the status was decided by.
	s = xds.Standing{Connected: 2, Settling: true}
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	if err != nil || res.RequeueAfter != xds.SettleTime {
		t.Errorf("settling: %+v %v", res, err)
	}
}

// Policies and routes carry the limit too: they read as in effect otherwise,
// on the strength of proxies this replica cannot hear.
func TestPoliciesAndRoutesSayWhatTheyCannotKnow(t *testing.T) {
	for name, c := range map[string]struct {
		s        xds.Standing
		replicas int
		want     string
	}{
		"none here":     {xds.Standing{}, 1, "no proxy of this Gateway"},
		"none, several": {xds.Standing{}, 2, "no proxy of this Gateway"},
		"several":       {xds.Standing{Connected: 1, Confirmed: 1}, 2, "only those connected"},
		"the only one":  {xds.Standing{Connected: 1, Confirmed: 1}, 1, ""},
	} {
		r, cl, _ := setup(t, objects()...)
		r.Standing, r.Replicas = func(string) xds.Standing { return c.s }, c.replicas
		reconcileGateway(t, r, "infra", "edge")
		var p v1alpha1.WAFPolicy
		_ = cl.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "system"}, &p)
		cond := meta.FindStatusCondition(p.Status.Conditions, "Accepted")
		var route gatewayv1.HTTPRoute
		_ = cl.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &route)
		// The entry for the listener that serves it; a route's condition is
		// not per parent.
		var rc *metav1.Condition
		for _, parent := range route.Status.Parents {
			if got := meta.FindStatusCondition(parent.Conditions, "Accepted"); got != nil && got.Status == metav1.ConditionTrue && (rc == nil || got.Message != "") {
				rc = got
			}
		}
		if cond == nil || rc == nil {
			t.Fatalf("%s: %+v %+v %+v", name, cond, rc, route.Status)
		}
		if c.want == "" {
			if cond.Message != "" {
				t.Errorf("%s: policy %q", name, cond.Message)
			}
			continue
		}
		if !strings.Contains(cond.Message, c.want) || !strings.Contains(rc.Message, c.want) {
			t.Errorf("%s: policy %q route %q", name, cond.Message, rc.Message)
		}
	}
}

func TestClipKeepsCharactersWhole(t *testing.T) {
	got := clip(strings.Repeat("语", maxMessage))
	if !utf8.ValidString(got) || len(got) > maxMessage {
		t.Errorf("%d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// A Programmed condition left as it was still speaks for the current
// generation: conformance expects every condition to carry it.
func TestKeptProgrammedCarriesTheGeneration(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	s := xds.Standing{Connected: 2, Confirmed: 2}
	r.Standing = func(string) xds.Standing { return s }
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	gw.Generation = 5
	if err := c.Update(context.Background(), gw); err != nil {
		t.Fatal(err)
	}
	s = xds.Standing{Connected: 2, Settling: true}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	if gw.Generation != 5 {
		t.Fatalf("generation %d", gw.Generation)
	}
	check := func(when string, conds []metav1.Condition) {
		t.Helper()
		for _, cond := range conds {
			if cond.ObservedGeneration != gw.Generation {
				t.Errorf("%s: %s observed generation %d, want %d", when, cond.Type, cond.ObservedGeneration, gw.Generation)
			}
		}
	}
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p == nil || p.Status != metav1.ConditionTrue {
		t.Errorf("settling: %+v", p)
	}
	check("settling", gw.Status.Conditions)
	for _, l := range gw.Status.Listeners {
		check("settling, listener "+string(l.Name), l.Conditions)
	}
	// Proxies not looked at this pass: the condition stands, for this
	// generation too.
	gw.Generation = 6
	if err := r.gatewayStatus(context.Background(), gw, kube.Result{}, nil, s, nil, nil, nil, &provisioned{}, false, ""); err != nil {
		t.Fatal(err)
	}
	gw = getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p == nil || p.Status != metav1.ConditionTrue || p.ObservedGeneration != 6 {
		t.Errorf("not looked at: %+v", p)
	}
	// With the listeners rewritten in such a pass, they agree with the
	// Gateway instead of turning to Pending.
	gw.Generation = 7
	res := kube.Result{Listeners: []kube.ListenerStatus{{Name: "http", Port: 80, Served: true, SupportedKinds: []string{"HTTPRoute"}}}}
	if err := r.gatewayStatus(context.Background(), gw, res, nil, s, nil, nil, nil, &provisioned{}, false, ""); err != nil {
		t.Fatal(err)
	}
	gw = getGateway(t, c, "infra", "edge")
	if len(gw.Status.Listeners) != 1 {
		t.Fatalf("listeners %+v", gw.Status.Listeners)
	}
	if lp := meta.FindStatusCondition(gw.Status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed)); lp == nil || lp.Status != metav1.ConditionTrue || lp.ObservedGeneration != 7 {
		t.Errorf("listener while the proxies are not looked at: %+v", lp)
	}
}
