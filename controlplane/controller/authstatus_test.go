package controller

import (
	"context"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// Each Gateway's reconcile writes every AuthPolicy's status. With two
// Gateways, a policy on a route of one must read the same whichever was
// looked at last: not missing for the other, and not Accepted while the one
// it is on still holds the route at 503.
func TestAuthPolicyStatusAcrossGateways(t *testing.T) {
	from := gatewayv1.NamespacesFromAll
	second := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
			Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		}}},
	}
	policyOn := func(name, route string) *v1alpha1.AuthPolicy {
		return &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, Generation: 1}, Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: route},
			ExtAuth:   &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolHTTP, BackendRef: v1alpha1.AuthBackendRef{Name: "web", Port: 80}},
		}}
	}
	r, c, published := setup(t, append(objects(), second, policyOn("p", "site"), policyOn("lost", "gone"))...)
	reason := func(name string) string {
		t.Helper()
		var p v1alpha1.AuthPolicy
		if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &p); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(p.Status.Conditions, "Accepted"); cond != nil {
			return cond.Reason
		}
		return ""
	}
	both := func(want string) {
		t.Helper()
		for _, gw := range []string{"edge", "second", "edge", "second"} {
			reconcileGateway(t, r, "infra", gw)
			if got := reason("p"); got != want {
				t.Fatalf("after %s: %s, want %s", gw, got, want)
			}
			if got := reason("lost"); got != "TargetNotFound" {
				t.Fatalf("after %s: lost is %s", gw, got)
			}
		}
	}

	// Held at 503 on edge: Pending, whichever Gateway wrote last.
	both(AuthPolicyPending)

	// Its filter confirmed on edge's proxy and drained: Accepted, likewise.
	clock := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return clock }
	r.AuthSettle = time.Second
	var edgeListeners string
	for i := len(*published) - 1; i >= 0; i-- {
		if s := (*published)[i]; s.Gateway == "infra.edge" {
			edgeListeners = s.Versions.Listeners
			break
		}
	}
	r.AuthAccepted = func(gw string) []map[string]string {
		if gw != "infra.edge" {
			return nil
		}
		return []map[string]string{{resourcev3.ListenerType: edgeListeners}}
	}
	reconcileGateway(t, r, "infra", "edge")
	clock = clock.Add(time.Minute)
	both(kube.AuthPolicyAccepted)
}
