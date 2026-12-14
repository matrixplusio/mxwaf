package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Passed on at once, then held; the held one still arrives, once, and other
// gateways are not held by it.
func TestGatewayThrottle(t *testing.T) {
	got := make(chan string, 8)
	th := newGatewayThrottle(50*time.Millisecond, func(k string) { got <- k })
	th.signal("a/x")
	th.signal("a/x")
	th.signal("a/x")
	th.signal("b/y")
	// Each on its own goroutine, so in either order.
	if a, b := <-got, <-got; !(a == "a/x" && b == "b/y" || a == "b/y" && b == "a/x") {
		t.Fatalf("got %q %q", a, b)
	}
	select {
	case k := <-got:
		if k != "a/x" {
			t.Fatalf("got %q", k)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the held signal was lost")
	}
	select {
	case k := <-got:
		t.Fatalf("one more: %q", k)
	case <-time.After(150 * time.Millisecond):
	}
}

// The keys proxies are filed under: dotted names, and digests of long ones.
func TestGatewayOfKey(t *testing.T) {
	long := strings.Repeat("a", 253)
	mk := func(ns, name string) *gatewayv1.Gateway {
		return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(mk("infra", "edge"), mk("infra", "edge.b"), mk("infra", long), mk("other", "edge")).Build()
	r := &Reconciler{Client: c}
	for _, want := range []struct{ ns, name string }{{"infra", "edge"}, {"infra", "edge.b"}, {"infra", long}} {
		got := r.gatewayOfKey(context.Background(), mk("", storeKey(want.ns, want.name)))
		if len(got) != 1 || got[0].Namespace != want.ns || got[0].Name != want.name {
			t.Errorf("%s/%s: %v", want.ns, want.name, got)
		}
	}
	if got := r.gatewayOfKey(context.Background(), mk("", "no.such")); len(got) != 0 {
		t.Errorf("an unknown key found %v", got)
	}
}
