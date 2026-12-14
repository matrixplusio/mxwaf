package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

func setAddresses(t *testing.T, c client.Client, ns, name string, addrs ...gatewayv1.GatewaySpecAddress) {
	t.Helper()
	gw := getGateway(t, c, ns, name)
	gw.Spec.Addresses = addrs
	if err := c.Update(context.Background(), gw); err != nil {
		t.Fatal(err)
	}
}

func wantCondition(t *testing.T, gw *gatewayv1.Gateway, ct gatewayv1.GatewayConditionType, status metav1.ConditionStatus, reason string) {
	t.Helper()
	if c := condition(gw, ct); c == nil || c.Status != status || c.Reason != reason {
		t.Errorf("%s: want %s %s, got %+v", ct, status, reason, c)
	}
}

// The steps of Gateway API's GatewayStaticAddresses test: an address type
// not supported refuses the Gateway; an address the class does not allow
// leaves it accepted but not programmed, with no proxies made; an address
// allowed is asked of the load balancer, and only it is in status.
func TestStaticAddresses(t *testing.T) {
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"addresses":{"cidrs":["192.0.2.0/24"]}}`))
	ctx := context.Background()
	fake := gatewayv1.AddressType("test/fake-invalid-type")
	usable, unusable := gatewayv1.GatewaySpecAddress{Value: "192.0.2.10"}, gatewayv1.GatewaySpecAddress{Value: "198.51.100.1"}
	key := proxyKey("infra", "edge")

	setAddresses(t, c, "infra", "edge", gatewayv1.GatewaySpecAddress{Type: &fake, Value: "x"}, unusable, usable)
	reconcileGateway(t, r, "infra", "edge")
	wantCondition(t, getGateway(t, c, "infra", "edge"), gatewayv1.GatewayConditionAccepted, metav1.ConditionFalse, string(gatewayv1.GatewayReasonUnsupportedAddress))
	if err := c.Get(ctx, key, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("proxies for an address type not supported: %v", err)
	}

	setAddresses(t, c, "infra", "edge", unusable, usable)
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	wantCondition(t, gw, gatewayv1.GatewayConditionAccepted, metav1.ConditionTrue, string(gatewayv1.GatewayReasonAccepted))
	wantCondition(t, gw, gatewayv1.GatewayConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.GatewayReasonAddressNotUsable))
	if err := c.Get(ctx, key, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Errorf("a Service for an address not allowed: %v", err)
	}

	setAddresses(t, c, "infra", "edge", usable)
	reconcileGateway(t, r, "infra", "edge")
	var svc corev1.Service
	if err := c.Get(ctx, key, &svc); err != nil || svc.Spec.LoadBalancerIP != "192.0.2.10" {
		t.Fatalf("Service %v %+v", err, svc.Spec)
	}
	wantCondition(t, getGateway(t, c, "infra", "edge"), gatewayv1.GatewayConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.GatewayReasonAddressNotAssigned))

	// Given, with another the load balancer added: only the one asked for.
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.5"}, {IP: "192.0.2.10"}}
	if err := c.Status().Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	var dep appsv1.Deployment
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	dep.Status.ReadyReplicas = 1
	if err := c.Status().Update(ctx, &dep); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	wantCondition(t, gw, gatewayv1.GatewayConditionProgrammed, metav1.ConditionTrue, "Programmed")
	if len(gw.Status.Addresses) != 1 || gw.Status.Addresses[0].Value != "192.0.2.10" || *gw.Status.Addresses[0].Type != gatewayv1.IPAddressType {
		t.Errorf("status addresses %+v", gw.Status.Addresses)
	}

	// Given up: spec.loadBalancerIP goes too.
	setAddresses(t, c, "infra", "edge")
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(ctx, key, &svc); err != nil || svc.Spec.LoadBalancerIP != "" {
		t.Errorf("Service after: %v %+v", err, svc.Spec)
	}
}

// An address without a value asks for any: the Service's.
func TestAddressWithoutValue(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	setAddresses(t, c, "infra", "edge", gatewayv1.GatewaySpecAddress{})
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	wantCondition(t, gw, gatewayv1.GatewayConditionAccepted, metav1.ConditionTrue, string(gatewayv1.GatewayReasonAccepted))
	if err := c.Get(context.Background(), proxyKey("infra", "edge"), &corev1.Service{}); err != nil {
		t.Errorf("no Service: %v", err)
	}
}

// Of two Gateways asking for one address the older has it; the class's
// annotation carries several, and is taken off once given up.
func TestAddressHolderAndAnnotation(t *testing.T) {
	newer := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", CreationTimestamp: metav1.Now()},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}}}
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"),
		paramsMap("listed", `{"service":{"loadBalancerIPAnnotation":"lb.example/ips"},"addresses":{"cidrs":["192.0.2.0/24","2001:db8::/32"]}}`), newer)
	ctx := context.Background()
	both := []gatewayv1.GatewaySpecAddress{{Value: "192.0.2.10"}, {Value: "2001:db8::10"}}
	setAddresses(t, c, "infra", "edge", both...)
	setAddresses(t, c, "infra", "second", both[0])
	reconcileGateway(t, r, "infra", "edge")
	reconcileGateway(t, r, "infra", "second")
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil || svc.Annotations["lb.example/ips"] != "192.0.2.10,2001:db8::10" || svc.Spec.LoadBalancerIP != "" {
		t.Fatalf("Service %v %v %q", err, svc.Annotations, svc.Spec.LoadBalancerIP)
	}
	wantCondition(t, getGateway(t, c, "infra", "second"), gatewayv1.GatewayConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.GatewayReasonAddressNotUsable))

	setAddresses(t, c, "infra", "edge")
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Annotations["lb.example/ips"]; ok {
		t.Errorf("annotation kept: %v", svc.Annotations)
	}
	if _, ok := svc.Annotations[provision.AnnotationAddressKey]; ok {
		t.Errorf("record kept: %v", svc.Annotations)
	}
}

// A Gateway whose class does not allow the address holds nothing: a newer
// one of a class that does gets it.
func TestAddressNotAllowedHoldsNothing(t *testing.T) {
	newer := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", CreationTimestamp: metav1.Now()},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}}}
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"addresses":{"cidrs":["192.0.2.0/25"]}}`), newer)
	ctx := context.Background()
	setAddresses(t, c, "infra", "edge", gatewayv1.GatewaySpecAddress{Value: "192.0.2.200"}, gatewayv1.GatewaySpecAddress{Value: "192.0.2.10"})
	setAddresses(t, c, "infra", "second", gatewayv1.GatewaySpecAddress{Value: "192.0.2.10"})
	reconcileGateway(t, r, "infra", "edge")
	reconcileGateway(t, r, "infra", "second")
	wantCondition(t, getGateway(t, c, "infra", "edge"), gatewayv1.GatewayConditionProgrammed, metav1.ConditionFalse, string(gatewayv1.GatewayReasonAddressNotUsable))
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "second"), &svc); err != nil || svc.Spec.LoadBalancerIP != "192.0.2.10" {
		t.Errorf("the Gateway allowed the address did not get it: %v %q", err, svc.Spec.LoadBalancerIP)
	}
}
