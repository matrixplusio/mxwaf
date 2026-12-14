package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// The Services an AuthPolicy asks are read like a route's backends: their
// ready Pods reach the proxies over EDS, and their changes rebuild the
// Gateways of the route.
func TestAuthServiceEndpoints(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "authz"},
		Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.70", Selector: map[string]string{"app": "authz"}, Ports: []corev1.ServicePort{{Port: 9001, Protocol: corev1.ProtocolTCP}}}}
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "authz-1", Labels: map[string]string{
			discoveryv1.LabelServiceName: "authz", discoveryv1.LabelManagedBy: kube.EndpointSliceController}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr(""), Port: ptr(int32(9001)), Protocol: ptr(corev1.ProtocolTCP)}},
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.7"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr(true)}}},
	}
	p := &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "p", Generation: 1}, Spec: v1alpha1.AuthPolicySpec{
		TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
		ExtAuth:   &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolGRPC, BackendRef: v1alpha1.AuthBackendRef{Name: "authz", Port: 9001}},
	}}
	r, _, _ := setup(t, append(objects(), svc, slice, p)...)
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get("infra.edge")
	if snap == nil {
		t.Fatal("no snapshot")
	}
	var got []string
	for _, cla := range snap.Resources.Endpoints {
		if cla.ClusterName != "infra.edge/shop.authz.9001.h2" {
			continue
		}
		for _, l := range cla.Endpoints {
			for _, e := range l.LbEndpoints {
				got = append(got, e.GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			}
		}
	}
	if len(got) != 1 || got[0] != "10.1.0.7" {
		t.Errorf("authorization service endpoints %v", got)
	}
	if reqs := r.gatewaysUsingService(context.Background(), svc); !containsRequest(reqs, "infra", "edge") {
		t.Errorf("a change to the Service rebuilds %v", reqs)
	}
}
