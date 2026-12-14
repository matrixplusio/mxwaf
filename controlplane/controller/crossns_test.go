package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// crossObjects adds a route in blog to the Service shop/api, whose Pods
// only it uses.
func crossObjects() []client.Object {
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api-a", Labels: map[string]string{
			discoveryv1.LabelServiceName: "api", discoveryv1.LabelManagedBy: kube.EndpointSliceController,
		}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr(""), Port: ptr(int32(9090)), Protocol: ptr(corev1.ProtocolTCP)}},
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.244.1.7"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr(true)}}},
	}
	return append(objects(),
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api"},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.11", Selector: map[string]string{"app": "api"},
				Ports: []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP, AppProtocol: ptr("kubernetes.io/ws")}}},
		},
		slice,
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "blog", Name: "cross"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr("/cross")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
						Name: "api", Namespace: ptr(gatewayv1.Namespace("shop")), Port: ptr(int32(80)),
					}}}},
				}},
			},
		},
	)
}

func apiEndpoints(r *Reconciler) []string {
	var out []string
	for _, cla := range r.Store.Get("infra.edge").Resources.Endpoints {
		if cla.ClusterName != "infra.edge/shop.api.80" {
			continue
		}
		for _, l := range cla.Endpoints {
			for _, e := range l.LbEndpoints {
				out = append(out, e.GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			}
		}
	}
	return out
}

func crossResolved(t *testing.T, c client.Client) *metav1.Condition {
	t.Helper()
	var route gatewayv1.HTTPRoute
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "blog", Name: "cross"}, &route); err != nil {
		t.Fatal(err)
	}
	if len(route.Status.Parents) != 1 {
		t.Fatalf("parents %+v", route.Status.Parents)
	}
	return meta.FindStatusCondition(route.Status.Parents[0].Conditions, "ResolvedRefs")
}

// A route's Service in another namespace is used only once a grant there
// permits it; until then its endpoints are not even read. A grant appearing
// or going away takes effect on the next pass (ReferenceGrants map to every
// Gateway, see SetupWithManager).
func TestCrossNamespaceBackendNeedsGrant(t *testing.T) {
	r, c, _ := setup(t, crossObjects()...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")
	if cond := crossResolved(t, c); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "RefNotPermitted" {
		t.Errorf("without a grant: %+v", cond)
	}
	if got := apiEndpoints(r); len(got) != 0 {
		t.Errorf("endpoints read without a grant: %v", got)
	}

	grant := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "blog-to-api"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Namespace: "blog"}},
			To:   []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Service", Name: ptr(gatewayv1.ObjectName("api"))}},
		},
	}
	if err := c.Create(ctx, grant); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if cond := crossResolved(t, c); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Errorf("with a grant: %+v", cond)
	}
	if got := strings.Join(apiEndpoints(r), ","); got != "10.244.1.7" {
		t.Errorf("endpoints %q", got)
	}
	// The Service's changes reach the Gateway of a route in another
	// namespace.
	edge := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	if got := r.gatewaysUsingService(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api"}}); len(got) != 1 || got[0] != edge {
		t.Errorf("service mapper: %v", got)
	}

	if err := c.Delete(ctx, grant); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if cond := crossResolved(t, c); cond == nil || cond.Reason != "RefNotPermitted" {
		t.Errorf("grant withdrawn: %+v", cond)
	}
}

// With WebSocket off for the installation, a port that asks for it is
// refused rather than served without upgrades.
func TestWebSocketOffRefusesWSPorts(t *testing.T) {
	objs := crossObjects()
	objs = append(objs, &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "blog-to-api"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Namespace: "blog"}},
			To:   []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Service"}},
		},
	})
	r, c, _ := setup(t, objs...)
	r.WebSocketOff = true
	reconcileGateway(t, r, "infra", "edge")
	if cond := crossResolved(t, c); cond == nil || cond.Reason != "UnsupportedProtocol" {
		t.Errorf("%+v", cond)
	}
}
