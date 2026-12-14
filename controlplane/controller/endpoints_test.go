package controller

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func webSlice(name, managedBy string, addrs ...string) *discoveryv1.EndpointSlice {
	s := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, Labels: map[string]string{
			discoveryv1.LabelServiceName: "web", discoveryv1.LabelManagedBy: managedBy,
		}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr(""), Port: ptr(int32(8080)), Protocol: ptr(corev1.ProtocolTCP)}},
	}
	for _, a := range addrs {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{a}, Conditions: discoveryv1.EndpointConditions{Ready: ptr(true)},
			NodeName: ptr("node-1"), TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "web-1"}})
	}
	return s
}

func webEndpoints(t *testing.T, r *Reconciler) []string {
	t.Helper()
	snap := r.Store.Get("infra.edge")
	if snap == nil {
		t.Fatal("no snapshot")
	}
	var out []string
	for _, cla := range snap.Resources.Endpoints {
		if cla.ClusterName != "infra.edge/shop.web.80" {
			continue
		}
		for _, l := range cla.Endpoints {
			for _, e := range l.LbEndpoints {
				a := e.GetEndpoint().GetAddress().GetSocketAddress()
				out = append(out, a.GetAddress()+":"+strconv.FormatUint(uint64(a.GetPortValue()), 10))
			}
		}
	}
	return out
}

// The backend is the Service's ready Pods, from the endpointslice
// controller's slices; a hand-written slice is left out and the route's owner
// told. The route stays accepted.
func TestBackendsAreTheReadyEndpoints(t *testing.T) {
	objs := append(objects(), webSlice("web-a", kube.EndpointSliceController, "10.244.0.5", "10.244.0.6"), webSlice("web-hand", "someone", "10.0.0.1"))
	r, c, _ := setup(t, objs...)
	reconcileGateway(t, r, "infra", "edge")
	if got := strings.Join(webEndpoints(t, r), ","); got != "10.244.0.5:8080,10.244.0.6:8080" {
		t.Errorf("endpoints %s", got)
	}
	var site gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &site)
	ours := site.Status.Parents[len(site.Status.Parents)-1]
	accepted := meta.FindStatusCondition(ours.Conditions, "Accepted")
	if accepted == nil || accepted.Status != metav1.ConditionTrue || !strings.Contains(accepted.Message, "1 EndpointSlices not managed by endpointslice-controller.k8s.io are ignored") {
		t.Errorf("site status %+v", ours.Conditions)
	}

	// Allowed by the installation, the hand-written one counts too.
	r2, _, _ := setup(t, objs...)
	r2.UnmanagedEndpointSlices = true
	reconcileGateway(t, r2, "infra", "edge")
	if got := strings.Join(webEndpoints(t, r2), ","); got != "10.0.0.1:8080,10.244.0.5:8080,10.244.0.6:8080" {
		t.Errorf("unmanaged allowed: %s", got)
	}

	// The clusterIP setting goes back to the Service's address.
	r3, _, _ := setup(t, objs...)
	r3.ClusterIPBackends = true
	reconcileGateway(t, r3, "infra", "edge")
	if got := strings.Join(webEndpoints(t, r3), ","); got != "10.96.0.10:80" {
		t.Errorf("cluster IP: %s", got)
	}
}

// A slice's change reaches the Gateways using its Service through the
// throttle, once per burst; slices that do not count, and slices of no
// Service, reach nothing.
func TestEndpointSliceChangesAreThrottled(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	var mu sync.Mutex
	got := map[string]int{}
	r.endpointThrottle = newGatewayThrottle(50*time.Millisecond, func(key string) {
		mu.Lock()
		got[key]++
		mu.Unlock()
	})
	for range 5 {
		r.gatewaysOfEndpointSlice(context.Background(), webSlice("web-a", kube.EndpointSliceController))
	}
	r.gatewaysOfEndpointSlice(context.Background(), webSlice("web-hand", "someone"))
	orphan := webSlice("x", kube.EndpointSliceController)
	delete(orphan.Labels, discoveryv1.LabelServiceName)
	r.gatewaysOfEndpointSlice(context.Background(), orphan)
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got["infra/edge"] < 1 || got["infra/edge"] > 2 {
		t.Errorf("signals %v", got)
	}
}

// The cache keeps what the conversion reads and drops the rest.
func TestEndpointSliceTransform(t *testing.T) {
	s := webSlice("web-a", kube.EndpointSliceController, "10.244.0.5")
	s.Annotations = map[string]string{"a": "b"}
	s.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "x"}}
	out, err := EndpointSliceTransform(s)
	if err != nil {
		t.Fatal(err)
	}
	got := out.(*discoveryv1.EndpointSlice)
	e := got.Endpoints[0]
	if got.Annotations != nil || got.ManagedFields != nil || e.NodeName != nil || e.TargetRef != nil ||
		e.Addresses[0] != "10.244.0.5" || *e.Conditions.Ready != true || got.Labels[discoveryv1.LabelServiceName] != "web" || len(got.Ports) != 1 {
		t.Errorf("%+v", got)
	}
	var other client.Object = &corev1.Service{}
	if o, _ := EndpointSliceTransform(other); o != other {
		t.Error("another kind was changed")
	}
}

// A mirror's Service is a backend like any other: its EndpointSlices are read,
// so the mirror cluster has the Pods, and a change to them reaches the
// Gateway. Without that the mirror cluster had no endpoints and every copy
// was dropped (found by the Gateway API conformance tests).
func TestMirrorTargetsGetEndpoints(t *testing.T) {
	shadow := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "shadow"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.11", Selector: map[string]string{"app": "shadow"}, Ports: []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}}},
	}
	shadowSlice := webSlice("shadow-a", kube.EndpointSliceController, "10.244.1.7")
	shadowSlice.Labels[discoveryv1.LabelServiceName] = "shadow"
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "copied"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr("/copied")}}},
				Filters: []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestMirror, RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
					BackendRef: gatewayv1.BackendObjectReference{Name: "shadow", Port: ptr(int32(80))},
				}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "web", Port: ptr(int32(80))}}}},
			}},
		},
	}
	objs := append(objects(), shadow, shadowSlice, route, webSlice("web-a", kube.EndpointSliceController, "10.244.0.5"))
	r, _, _ := setup(t, objs...)
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get("infra.edge")
	if snap == nil {
		t.Fatal("no snapshot")
	}
	var got []string
	for _, cla := range snap.Resources.Endpoints {
		if cla.ClusterName != "infra.edge/shop.shadow.80.mirror" {
			continue
		}
		for _, l := range cla.Endpoints {
			for _, e := range l.LbEndpoints {
				got = append(got, e.GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			}
		}
	}
	if strings.Join(got, ",") != "10.244.1.7" {
		t.Errorf("mirror endpoints %v", got)
	}
	// A change to the mirror's slices reaches the Gateway.
	ro, ok := asRoute(route)
	if !ok || !slices.Contains(ro.services, policy.ObjectRef{Namespace: "shop", Name: "shadow"}) {
		t.Errorf("services of the route %v", ro.services)
	}
}
