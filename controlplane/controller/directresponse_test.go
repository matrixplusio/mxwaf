package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// A rule's ExtensionRef reads its ConfigMap through the ConfigMap reader,
// and a change to that ConfigMap rebuilds the Gateways.
func TestDirectResponseReconcile(t *testing.T) {
	objs := objects()
	for _, o := range objs {
		if hr, ok := o.(*gatewayv1.HTTPRoute); ok && hr.Name == "site" {
			hr.Spec.Rules[0].BackendRefs = nil
			hr.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExtensionRef,
				ExtensionRef: &gatewayv1.LocalObjectReference{Kind: "ConfigMap", Name: "down"}}}
		}
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "down"}, Data: map[string]string{
		kube.DirectResponseStatusKey: "503", kube.DirectResponseContentTypeKey: "text/plain", kube.DirectResponseBodyKey: "maintenance\n",
	}}
	r, c, published := setup(t, append(objs, cm)...)

	// Not read by this installation: the rule answers 500.
	reconcileGateway(t, r, "infra", "edge")
	if dr := authSiteRoute(t, (*published)[len(*published)-1]).GetDirectResponse(); dr == nil || dr.Status != 500 {
		t.Errorf("without ConfigMaps: %v", dr)
	}

	r.CAConfigMaps = c
	reconcileGateway(t, r, "infra", "edge")
	dr := authSiteRoute(t, (*published)[len(*published)-1]).GetDirectResponse()
	if dr == nil || dr.Status != 503 || dr.GetBody().GetInlineString() != "maintenance\n" {
		t.Errorf("direct response %v", dr)
	}
	if reqs := r.gatewaysOfCAConfigMap(context.Background(), cm); !containsRequest(reqs, "infra", "edge") {
		t.Errorf("a change to the ConfigMap does not rebuild: %v", reqs)
	}
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "down"}}
	if reqs := r.gatewaysOfCAConfigMap(context.Background(), other); len(reqs) != 0 {
		t.Errorf("a ConfigMap of another namespace rebuilds: %v", reqs)
	}
}
