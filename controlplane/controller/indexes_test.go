package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// withIndexes registers the indexes SetupWithManager does.
func withIndexes(b *fake.ClientBuilder) *fake.ClientBuilder {
	for _, o := range []client.Object{&gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{}, &gatewayv1.TLSRoute{}, &gatewayv1.TCPRoute{}} {
		b = b.WithIndex(o, indexRouteParents, routeParentKeys).WithIndex(o, indexRouteServices, routeServiceKeys)
	}
	for _, o := range []client.Object{&gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}, &v1alpha1.AuthPolicy{}, &gatewayv1.BackendTLSPolicy{}} {
		b = b.WithIndex(o, indexConfigMaps, configMapKeys)
	}
	b = b.WithIndex(&v1alpha1.AccessPolicy{}, indexAccessGroups, accessGroupKeys("mxwaf"))
	return b.WithIndex(&v1alpha1.AuthPolicy{}, indexAuthServices, authServiceKeys).WithIndex(&v1alpha1.AuthPolicy{}, indexOIDCSecrets, oidcSecretKeys)
}

// countingClient counts lists by type: whole ones (no field selector) and
// those through an index, and the objects each copies.
type countingClient struct {
	client.Client
	mu      sync.Mutex
	whole   map[string]int
	indexed map[string]int
	copied  map[string]int
}

func counting(c client.Client) *countingClient {
	return &countingClient{Client: c, whole: map[string]int{}, indexed: map[string]int{}, copied: map[string]int{}}
}

func (c *countingClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	lo := (&client.ListOptions{}).ApplyOptions(opts)
	name := fmt.Sprintf("%T", list)
	c.mu.Lock()
	defer c.mu.Unlock()
	if lo.FieldSelector != nil && !lo.FieldSelector.Empty() {
		c.indexed[name]++
	} else {
		c.whole[name]++
	}
	c.copied[name] += meta.LenList(list)
	return err
}

func (c *countingClient) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.whole)
	clear(c.indexed)
	clear(c.copied)
}

const httpRouteList = "*v1.HTTPRouteList"

// manyRoutes are n routes on infra/edge, sending to shop/web, with this
// controller's entry in their status, as after a build.
func manyRoutes(n int) []client.Object {
	var out []client.Object
	for i := range n {
		out = append(out, &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("r%03d", i)},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}},
				Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: "web", Port: ptr(gatewayv1.PortNumber(80)),
				}}}}}},
			},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{
				ParentRef: gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}, ControllerName: ControllerName,
			}}}},
		})
	}
	return out
}

// madeUp is a Gateway of a class no one has.
func madeUp() *gatewayv1.Gateway {
	return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "fake"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "made-up"}}
}

// Round 14 M-1, the review's probe as assertions: with 200 routes, events of
// another class's Gateway, or of a made-up class's, list no route at all, on
// the leader or a follower; neither does a reconcile of one, which only the
// controller's own sources still send (all Gateways at an election, say).
func TestForeignGatewayEventsListNoRoutes(t *testing.T) {
	r, base, _ := setup(t, append(append(objects(), madeUp()), manyRoutes(200)...)...)
	cc := counting(base)
	r.Client = cc
	ctx := context.Background()
	pred := r.gatewayEvents()
	for _, name := range []types.NamespacedName{{Namespace: "infra", Name: "foreign"}, {Namespace: "shop", Name: "fake"}} {
		var gw gatewayv1.Gateway
		if err := base.Get(ctx, name, &gw); err != nil {
			t.Fatal(err)
		}
		for i := range 10 {
			changed := gw.DeepCopy()
			changed.Annotations = map[string]string{"touch": fmt.Sprint(i)}
			if pred.Update(event.UpdateEvent{ObjectOld: &gw, ObjectNew: changed}) || pred.Create(event.CreateEvent{Object: changed}) || pred.Delete(event.DeleteEvent{Object: changed}) {
				t.Fatalf("%s: let through", name)
			}
		}
		for _, leader := range []bool{true, false} {
			r.IsLeader = func() bool { return leader }
			for range 10 {
				if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: name}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if cc.whole[httpRouteList] != 0 || cc.copied[httpRouteList] != 0 {
		t.Errorf("routes listed: %d whole, %d copied (indexed %d)", cc.whole[httpRouteList], cc.copied[httpRouteList], cc.indexed[httpRouteList])
	}
	if cc.whole["*v1alpha1.AuthPolicyList"] != 0 {
		t.Errorf("AuthPolicies listed: %d", cc.whole["*v1alpha1.AuthPolicyList"])
	}
}

// What the filter must still let through: a Gateway of this controller's
// class, one moving to another class or away from one, one deleted, and one
// of another class that this controller wrote route status about (moved
// while it was down), which has that status to take back.
func TestGatewayEventsKeepWhatConcernsUs(t *testing.T) {
	moved := manyRoutes(1)[0].(*gatewayv1.HTTPRoute)
	moved.Name = "moved"
	moved.Status.Parents[0].ParentRef.Name = "foreign"
	r, base, _ := setup(t, append(objects(), moved)...)
	ctx := context.Background()
	pred := r.gatewayEvents()
	get := func(name string) *gatewayv1.Gateway {
		var gw gatewayv1.Gateway
		if err := base.Get(ctx, types.NamespacedName{Namespace: "infra", Name: name}, &gw); err != nil {
			t.Fatal(err)
		}
		return &gw
	}
	edge := get("edge")
	away := edge.DeepCopy()
	away.Spec.GatewayClassName = "someone-else"
	for name, ok := range map[string]bool{
		"ours":       pred.Update(event.UpdateEvent{ObjectOld: edge, ObjectNew: edge}),
		"moved away": pred.Update(event.UpdateEvent{ObjectOld: edge, ObjectNew: away}),
		"moved here": pred.Update(event.UpdateEvent{ObjectOld: away, ObjectNew: edge}),
		"deleted":    pred.Delete(event.DeleteEvent{Object: edge}),
		"known":      pred.Create(event.CreateEvent{Object: get("foreign")}),
	} {
		if !ok {
			t.Errorf("%s: filtered out", name)
		}
	}
	// And the known one's entry is taken back.
	reconcileGateway(t, r, "infra", "foreign")
	var got gatewayv1.HTTPRoute
	_ = base.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "moved"}, &got)
	if len(got.Status.Parents) != 0 {
		t.Errorf("not taken back: %+v", got.Status.Parents)
	}
}

// A Service's change considers the routes that send to it, not every route;
// one an AuthPolicy calls, the route the policy targets.
func TestServiceEventsUseTheIndex(t *testing.T) {
	api := manyRoutes(1)[0].(*gatewayv1.HTTPRoute)
	api.Name = "api"
	api.Spec.Rules[0].BackendRefs[0].Name = "api"
	authz := &v1alpha1.AuthPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "authz"},
		Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
			ExtAuth:   &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolGRPC, BackendRef: v1alpha1.AuthBackendRef{Name: "authz", Port: 9000}},
		},
	}
	r, base, _ := setup(t, append(append(objects(), api, authz), manyRoutes(200)...)...)
	cc := counting(base)
	r.Client = cc
	ctx := context.Background()
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	svc := func(name string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}}
	}
	if got := r.gatewaysUsingService(ctx, svc("api")); len(got) != 1 || got[0] != edge {
		t.Errorf("api: %v", got)
	}
	if cc.whole[httpRouteList] != 0 || cc.copied[httpRouteList] != 1 {
		t.Errorf("api: %d whole lists, %d routes copied", cc.whole[httpRouteList], cc.copied[httpRouteList])
	}
	cc.reset()
	if got := r.gatewaysUsingService(ctx, svc("authz")); len(got) != 1 || got[0] != edge {
		t.Errorf("authz: %v", got)
	}
	if got := r.gatewaysUsingService(ctx, svc("unused")); len(got) != 0 {
		t.Errorf("unused: %v", got)
	}
	if cc.whole[httpRouteList] != 0 || cc.copied[httpRouteList] != 0 || cc.whole["*v1alpha1.AuthPolicyList"] != 0 {
		t.Errorf("authz, unused: %v whole, %v copied", cc.whole, cc.copied)
	}
	// The same answers as a scan over every route.
	for _, name := range []string{"api", "authz", "web", "unused"} {
		if a, b := r.gatewaysUsingService(ctx, svc(name)), r.gatewaysUsingServiceScan(ctx, svc(name)); !slices.Equal(a, b) {
			t.Errorf("%s: index %v, scan %v", name, a, b)
		}
	}
}

// A policy reaching none of this controller's Gateways asks for the
// policies' status alone, not for every Gateway; one reaching some, those.
func TestPolicyTargetsMapped(t *testing.T) {
	elsewhere := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "elsewhere"},
		Spec:       gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "foreign"}}}},
	}
	r, base, _ := setup(t, append(append(objects(), elsewhere), manyRoutes(200)...)...)
	cc := counting(base)
	r.Client = cc
	ctx := context.Background()
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	auth := func(target string) client.Object {
		return &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "a"}, Spec: v1alpha1.AuthPolicySpec{TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: target}}}
	}
	tls := func(svc string) client.Object {
		return &gatewayv1.BackendTLSPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "t"}, Spec: gatewayv1.BackendTLSPolicySpec{TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: gatewayv1.ObjectName(svc)},
		}}}}
	}
	backend := func(svc string) client.Object {
		return &v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "b"}, Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: svc}}}}
	}
	gwPolicy := func(ns, gw string) client.Object {
		return &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "g"}, Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{Kind: "Gateway", Name: gw}}}
	}
	mappers := map[string]func(context.Context, client.Object) []reconcile.Request{
		"AuthPolicy": r.gatewaysOfAuthPolicy, "BackendTLSPolicy": r.gatewaysOfBackendTLSPolicy,
		"BackendPolicy": r.gatewaysOfBackendPolicy, "GatewayPolicy": r.gatewaysOfGatewayPolicy,
	}
	for _, tc := range []struct {
		kind string
		obj  client.Object
		want reconcile.Request
	}{
		{"AuthPolicy", auth("site"), edge},
		{"AuthPolicy", auth("missing"), policyStatusRequest},
		{"AuthPolicy", auth("elsewhere"), policyStatusRequest},
		{"BackendTLSPolicy", tls("web"), edge},
		{"BackendTLSPolicy", tls("unused"), policyStatusRequest},
		{"BackendPolicy", backend("web"), edge},
		{"BackendPolicy", backend("unused"), policyStatusRequest},
		{"GatewayPolicy", gwPolicy("infra", "edge"), edge},
		{"GatewayPolicy", gwPolicy("infra", "missing"), policyStatusRequest},
		{"GatewayPolicy", gwPolicy("infra", "foreign"), policyStatusRequest},
	} {
		if got := mappers[tc.kind](ctx, tc.obj); len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s %s: %v", tc.kind, tc.obj.GetName(), got)
		}
	}
	if cc.whole[httpRouteList] != 0 || cc.whole["*v1.GatewayList"] != 0 {
		t.Errorf("whole lists: %v", cc.whole)
	}
}

// The status a policy reaching none of this controller's Gateways is told,
// by the status request alone, with no Gateway built.
func TestPolicyStatusAloneTellsEveryKind(t *testing.T) {
	authp := &v1alpha1.AuthPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "lost"},
		Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "missing"},
			ExtAuth:   &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolGRPC, BackendRef: v1alpha1.AuthBackendRef{Name: "web", Port: 80}},
		},
	}
	gwp := &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "lost"}, Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "foreign"}}}
	bp := &v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "lost"}, Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: "nowhere"}}}}
	r, c, published := setup(t, append(objects(), authp, gwp, bp)...)
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, policyStatusRequest); err != nil {
		t.Fatal(err)
	}
	var a v1alpha1.AuthPolicy
	_ = c.Get(ctx, client.ObjectKeyFromObject(authp), &a)
	if cond := meta.FindStatusCondition(a.Status.Conditions, "Accepted"); cond == nil || cond.Reason != kube.AuthPolicyTargetNotFound {
		t.Errorf("AuthPolicy: %+v", a.Status.Conditions)
	}
	var g v1alpha1.GatewayPolicy
	_ = c.Get(ctx, client.ObjectKeyFromObject(gwp), &g)
	if cond := meta.FindStatusCondition(g.Status.Conditions, "Accepted"); cond == nil || cond.Status != metav1.ConditionFalse {
		t.Errorf("GatewayPolicy: %+v", g.Status.Conditions)
	}
	var b v1alpha1.BackendPolicy
	_ = c.Get(ctx, client.ObjectKeyFromObject(bp), &b)
	if len(b.Status.Targets) != 1 || meta.FindStatusCondition(b.Status.Targets[0].Conditions, "Accepted") == nil {
		t.Errorf("BackendPolicy: %+v", b.Status)
	}
	if len(*published) != 0 || r.Store.Get("infra.edge") != nil {
		t.Error("a Gateway was built")
	}
	// As a build would have said: the same status after one.
	reconcileGateway(t, r, "infra", "edge")
	var after v1alpha1.AuthPolicy
	_ = c.Get(ctx, client.ObjectKeyFromObject(authp), &after)
	if !slices.EqualFunc(a.Status.Conditions, after.Status.Conditions, func(x, y metav1.Condition) bool { return x.Reason == y.Reason && x.Message == y.Message }) {
		t.Errorf("a build says otherwise: %+v, %+v", a.Status.Conditions, after.Status.Conditions)
	}
}

// Classes, Secrets and the proxies' own objects lead to this controller's
// Gateways alone; another class's only to those it knows.
func TestOtherMappersAreOurs(t *testing.T) {
	cert := []gatewayv1.Listener{{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
		TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "wild"}}}}}
	ours := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "tls"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: cert}}
	theirs := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "theirs"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "someone-else", Listeners: cert}}
	r, _, _ := setup(t, append(objects(), ours, theirs)...)
	ctx := context.Background()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "wild"}}
	if got := r.gatewaysUsingSecret(ctx, secret); len(got) != 1 || got[0].Name != "tls" {
		t.Errorf("secret: %v", got)
	}
	foreignClass := &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "someone-else"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"}}
	if got := r.gatewaysOfClass(ctx, foreignClass); len(got) != 0 {
		t.Errorf("another class: %v", got)
	}
	r.Provisioner = &provision.Provisioner{Config: provision.Config{Namespace: "mxwaf-system"}}
	proxy := func(gw string) client.Object {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "p",
			Labels: map[string]string{provision.LabelManagedBy: provision.ManagedBy}, Annotations: map[string]string{provision.AnnotationGatewayRef: gw}}}
	}
	if got := r.gatewayOfProxyObject(ctx, proxy("infra/edge")); len(got) != 1 || got[0].Name != "edge" {
		t.Errorf("proxy of ours: %v", got)
	}
	for _, gw := range []string{"infra/foreign", "infra/theirs", "infra/missing"} {
		if got := r.gatewayOfProxyObject(ctx, proxy(gw)); len(got) != 0 {
			t.Errorf("proxy of %s: %v", gw, got)
		}
	}
	// Our class, deleted: its Gateways still have their cleanup.
	ourClass := &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: ControllerName}}
	if err := r.Client.Delete(ctx, ourClass); err != nil {
		t.Fatal(err)
	}
	if got := r.gatewaysOfClass(ctx, ourClass); len(got) != 2 {
		t.Errorf("our class, deleted: %v", got)
	}
}

// Round 14 L-1: a Gateway this controller does not know (never built, no
// route status) still has what memory holds of it dropped when it goes.
func TestUnknownGatewayGoneIsForgotten(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	ghost := []policy.Attachment{{Route: policy.ObjectRef{Namespace: "shop", Name: "site"}, Gateway: policy.ObjectRef{Namespace: "infra", Name: "ghost"}}}
	r.setPending(storeKey("infra", "ghost"), ghost)
	r.setPending(storeKey("infra", "foreign"), ghost)
	reconcileGateway(t, r, "infra", "ghost")
	reconcileGateway(t, r, "infra", "foreign")
	if got := r.pendingAttachments(); len(got) != 0 {
		t.Errorf("pending kept: %v", got)
	}
}

// Round 14 L-4: a grant naming "" grants nothing, and one from no namespace
// lists nothing.
func TestGrantEdges(t *testing.T) {
	r, base, _ := setup(t, objects()...)
	cc := counting(base)
	r.Client = cc
	ctx := context.Background()
	empty := gatewayv1.ObjectName("")
	g := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "g"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Namespace: "infra"}, {Group: gatewayv1.GroupName, Kind: "Gateway", Namespace: ""}},
			To:   []gatewayv1.ReferenceGrantTo{{Kind: "Service", Name: &empty}},
		},
	}
	if got := r.gatewaysOfGrant(ctx, g); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if n := cc.whole["*v1.GatewayList"] + cc.whole[httpRouteList]; n != 0 {
		t.Errorf("listed: %v", cc.whole)
	}
}

// Round 14 L-3: a conflict is counted apart from write failures; a missing
// ConfigMap once, not at every build.
func TestRoomHoldErrorLabels(t *testing.T) {
	ctx := context.Background()
	conflict := testutil.ToFloat64(roomHoldErrors.WithLabelValues("conflict"))
	write := testutil.ToFloat64(roomHoldErrors.WithLabelValues("write"))
	read := testutil.ToFloat64(roomHoldErrors.WithLabelValues("read"))
	base := holdsClient(t, holdsMap(map[string]string{}), gwObj("infra", "edge"))
	c := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
			return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "holds", fmt.Errorf("changed"))
		},
	})
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: base}
	h.held(ctx, "infra", "edge", "u1")
	if due := h.store(ctx, c, "infra", "edge", "u1", map[string]bool{"0011223344556677": true}, false); due <= 0 {
		t.Errorf("a conflict is not tried again: %v", due)
	}
	if testutil.ToFloat64(roomHoldErrors.WithLabelValues("conflict")) != conflict+1 || testutil.ToFloat64(roomHoldErrors.WithLabelValues("write")) != write {
		t.Error("a conflict counted as a write failure")
	}
	missing := &RoomHolds{Namespace: "mxwaf-system", Name: "absent", Reader: base}
	for range 5 {
		missing.held(ctx, "infra", "edge", "u1")
	}
	if got := testutil.ToFloat64(roomHoldErrors.WithLabelValues("read")); got != read+1 {
		t.Errorf("a missing ConfigMap counted %v times", got-read)
	}
}

// Review M-1: the status refresh and every Gateway's build judge a sign-in
// on the same target route, so that their writes never undo each other's:
// a route naming no hostnames is refused by the build of the Gateway
// serving it, the build of one that does not, and the refresh alike.
func TestSignInStatusAgreesBetweenBuildsAndRefresh(t *testing.T) {
	signIn := &v1alpha1.AuthPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "login", UID: "u-login"},
		Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
			OIDC: &v1alpha1.OIDCAuth{Issuer: "https://idp.example.com", AuthorizationEndpoint: "https://idp.example.com/auth", TokenEndpoint: "https://idp.example.com/token",
				ClientID: "c", ClientSecretRef: v1alpha1.LocalSecretRef{Name: "client"}, Scopes: []string{"openid"}},
		},
	}
	other := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "other"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}}
	r, c, _ := setup(t, append(objects(), signIn, other)...)
	r.OIDCKey = make([]byte, 32)
	ctx := context.Background()
	steps := []func(){
		func() { reconcileGateway(t, r, "infra", "edge") },
		func() {
			if _, err := r.Reconcile(ctx, policyStatusRequest); err != nil {
				t.Fatal(err)
			}
		},
		func() { reconcileGateway(t, r, "infra", "other") },
	}
	for round := range 3 {
		for i, step := range steps {
			step()
			var got v1alpha1.AuthPolicy
			_ = c.Get(ctx, client.ObjectKeyFromObject(signIn), &got)
			cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted")
			if cond == nil || cond.Reason != kube.AuthPolicyInvalid || !strings.Contains(cond.Message, "hostnames") {
				t.Fatalf("round %d, step %d: %+v", round, i, got.Status.Conditions)
			}
		}
	}
}

// Review M-2: a ConfigMap or sign-in Secret a tenant's own policy or route
// names rebuilds only that route's Gateway, however often it changes, found
// without listing; one nothing names rebuilds nothing.
func TestConfigMapAndSecretEventsUseTheIndex(t *testing.T) {
	keys := &v1alpha1.AuthPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "keys"},
		Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
			OIDC:      &v1alpha1.OIDCAuth{ClientSecretRef: v1alpha1.LocalSecretRef{Name: "client"}, JWKS: v1alpha1.JWKSSource{ConfigMapRef: &v1alpha1.LocalConfigMapRef{Name: "jwks"}}},
		},
	}
	page := manyRoutes(1)[0].(*gatewayv1.HTTPRoute)
	page.Name = "page"
	page.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Kind: "ConfigMap", Name: "sorry"}}}
	caNs := gatewayv1.Namespace("infra")
	mtls := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "mtls"},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", TLS: &gatewayv1.GatewayTLSConfig{Frontend: &gatewayv1.FrontendTLSConfig{
			Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{CACertificateRefs: []gatewayv1.ObjectReference{{Kind: "ConfigMap", Name: "ca", Namespace: &caNs}}}},
		}}},
	}
	theirs := mtls.DeepCopy()
	theirs.Name, theirs.Spec.GatewayClassName = "theirs", "someone-else"
	r, base, _ := setup(t, append(append(objects(), keys, page, mtls, theirs), manyRoutes(200)...)...)
	cc := counting(base)
	r.Client = cc
	ctx := context.Background()
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	cm := func(ns, name string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	}
	for range 10 {
		if got := r.gatewaysOfCAConfigMap(ctx, cm("shop", "jwks")); len(got) != 1 || got[0] != edge {
			t.Fatalf("policy's keys: %v", got)
		}
		if got := r.gatewaysOfCAConfigMap(ctx, cm("shop", "sorry")); len(got) != 1 || got[0] != edge {
			t.Fatalf("direct response: %v", got)
		}
		if got := r.gatewaysOfOIDCSecret(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "client"}}); len(got) != 1 || got[0] != edge {
			t.Fatalf("sign-in secret: %v", got)
		}
	}
	if got := r.gatewaysOfCAConfigMap(ctx, cm("infra", "ca")); len(got) != 1 || got[0].Name != "mtls" {
		t.Errorf("client certificate CA: %v", got)
	}
	for _, name := range []string{"unnamed", "other"} {
		if got := r.gatewaysOfCAConfigMap(ctx, cm("shop", name)); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := r.gatewaysOfOIDCSecret(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "unnamed"}}); len(got) != 0 {
		t.Errorf("unnamed secret: %v", got)
	}
	for _, list := range []string{httpRouteList, "*v1.GatewayList", "*v1alpha1.AuthPolicyList", "*v1.BackendTLSPolicyList"} {
		if cc.whole[list] != 0 {
			t.Errorf("%s listed whole %d times", list, cc.whole[list])
		}
	}
	if cc.copied[httpRouteList] > 20 {
		t.Errorf("%d routes copied", cc.copied[httpRouteList])
	}
	// Namespace labels and resolved names rebuild this controller's
	// Gateways, never another's.
	for _, req := range r.ownedGateways(ctx, nil) {
		if req.Name == "foreign" || req.Name == "theirs" {
			t.Errorf("another's Gateway: %v", req)
		}
	}
}

// Review L-1: a Gateway whose class went first still has its deletion let
// through while memory holds anything of it.
func TestDeletionWithClassGoneIsLetThrough(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "ghost"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "gone"}}
	pred := r.gatewayEvents()
	if pred.Delete(event.DeleteEvent{Object: gw}) {
		t.Fatal("let through with nothing in memory")
	}
	r.setPending(storeKey("infra", "ghost"), []policy.Attachment{})
	if !pred.Delete(event.DeleteEvent{Object: gw}) {
		t.Error("pending left behind")
	}
	r.setPending(storeKey("infra", "ghost"), nil)
	r.touched.Store(storeKey("infra", "ghost"), struct{}{})
	if !pred.Delete(event.DeleteEvent{Object: gw}) {
		t.Error("a build's leftovers left behind")
	}
	reconcileGateway(t, r, "infra", "ghost")
	if r.remembers("infra", "ghost") {
		t.Error("not forgotten")
	}
}

// Review L-3: the filter's cache reads are bounded, and not knowing in time
// lets the event through.
func TestGatewayEventsLetThroughWhenTheCacheCannotSay(t *testing.T) {
	r, base, _ := setup(t, objects()...)
	r.Client = interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, _ client.WithWatch, _ client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})
	start := time.Now()
	if !r.gatewayEvents().Create(event.CreateEvent{Object: &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "foreign"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "someone-else"}}}) {
		t.Error("dropped while the cache could not say")
	}
	if d := time.Since(start); d > 2*predicateTimeout {
		t.Errorf("took %v", d)
	}
}

// Review 2 M-1: the status refresh judges an AuthPolicy on the same input as
// a build, through authJudgeInput: its authorization service resolved with
// the ports' backend TLS, the installation's WebSocket setting and how
// backends are reached. Each case alternates the build of edge and the
// status request, and the condition must never change.
func TestAuthStatusAgreesWithTheBuild(t *testing.T) {
	authz := func(protocol v1alpha1.ExtAuthProtocol) *v1alpha1.AuthPolicy {
		return &v1alpha1.AuthPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "authz"},
			Spec: v1alpha1.AuthPolicySpec{
				TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
				ExtAuth:   &v1alpha1.ExtAuth{Protocol: protocol, BackendRef: v1alpha1.AuthBackendRef{Name: "authz", Port: 9000}},
			},
		}
	}
	service := func(clusterIP, appProtocol string) *corev1.Service {
		port := corev1.ServicePort{Port: 9000, Protocol: corev1.ProtocolTCP}
		if appProtocol != "" {
			port.AppProtocol = &appProtocol
		}
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "authz"},
			Spec: corev1.ServiceSpec{ClusterIP: clusterIP, Selector: map[string]string{"app": "authz"}, Ports: []corev1.ServicePort{port}}}
	}
	for _, tc := range []struct {
		name   string
		objs   []client.Object
		tune   func(*Reconciler, client.Client)
		reason string
		says   string
	}{
		{"backend TLS without its CA", []client.Object{authz(v1alpha1.ExtAuthProtocolGRPC), service("10.96.0.20", ""), caPolicy("authz-tls", "authz", "missing-ca")},
			func(r *Reconciler, c client.Client) {
				r.BackendTLSPolicies, r.BackendTLS, r.CAConfigMaps = true, true, c
			}, kube.AuthPolicyInvalid, "BackendTLSPolicy"},
		{"WebSocket off", []client.Object{authz(v1alpha1.ExtAuthProtocolHTTP), service("10.96.0.20", "kubernetes.io/ws")},
			func(r *Reconciler, _ client.Client) { r.WebSocketOff = true }, kube.AuthPolicyInvalid, "WebSocket"},
		{"headless, by EndpointSlices", []client.Object{authz(v1alpha1.ExtAuthProtocolGRPC), service("None", "")},
			func(*Reconciler, client.Client) {}, AuthPolicyPending, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c, _ := setup(t, append(objects(), tc.objs...)...)
			tc.tune(r, c)
			ctx := context.Background()
			var seen []string
			for range 2 {
				reconcileGateway(t, r, "infra", "edge")
				for _, by := range []string{"build", "refresh"} {
					if by == "refresh" {
						if _, err := r.Reconcile(ctx, policyStatusRequest); err != nil {
							t.Fatal(err)
						}
					}
					var got v1alpha1.AuthPolicy
					_ = c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "authz"}, &got)
					cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted")
					if cond == nil {
						t.Fatalf("%s: no condition", by)
					}
					seen = append(seen, by+": "+string(cond.Status)+"/"+cond.Reason+": "+cond.Message)
					if cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.says) {
						t.Errorf("%s: %s/%s %s", by, cond.Status, cond.Reason, cond.Message)
					}
				}
			}
			for _, s := range seen[1:] {
				if strings.SplitN(s, ": ", 2)[1] != strings.SplitN(seen[0], ": ", 2)[1] {
					t.Errorf("flips: %q", seen)
					break
				}
			}
		})
	}
}

// Review 4 L-1: a reference out of reach is not indexed, so another
// namespace's group events never reach the policy.
func TestAccessGroupIndexKeepsReachableRefs(t *testing.T) {
	p := &v1alpha1.AccessPolicy{}
	p.Namespace = "shop"
	p.Spec.DenyGroups = []v1alpha1.IPGroupRef{{Name: "own"}, {Name: "scan", Namespace: "mxwaf"}, {Name: "office", Namespace: "victim"}}
	got := accessGroupKeys("mxwaf")(p)
	if len(got) != 2 || !slices.Contains(got, objectKey("shop", "own")) || !slices.Contains(got, objectKey("mxwaf", "scan")) {
		t.Errorf("%v", got)
	}
}
