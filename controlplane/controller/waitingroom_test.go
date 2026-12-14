package controller

import (
	"context"
	"testing"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// Visitors are spread when more than one proxy may serve them and the
// Service does not keep a source on one; what is told is read from the
// objects that run, and an object made for another Gateway is not taken.
func TestProxiesSpread(t *testing.T) {
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}}
	name := provision.ObjectName("mxwaf-gw", "infra", "edge")
	meta := func(ref string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: "mxwaf-system", Name: name, Annotations: map[string]string{provision.AnnotationGatewayRef: ref}}
	}
	svc := func(a corev1.ServiceAffinity, ref string) *corev1.Service {
		return &corev1.Service{ObjectMeta: meta(ref), Spec: corev1.ServiceSpec{SessionAffinity: a}}
	}
	hpa := func(hi int32) *autoscalingv2.HorizontalPodAutoscaler {
		return &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: meta("infra/edge"), Spec: autoscalingv2.HorizontalPodAutoscalerSpec{MaxReplicas: hi}}
	}
	for _, c := range []struct {
		name     string
		replicas int32
		objs     []client.Object
		want     bool
	}{
		{"two, no affinity", 2, []client.Object{svc(corev1.ServiceAffinityNone, "infra/edge")}, true},
		{"two, ClientIP", 2, []client.Object{svc(corev1.ServiceAffinityClientIP, "infra/edge")}, false},
		{"one", 1, []client.Object{svc(corev1.ServiceAffinityNone, "infra/edge")}, false},
		{"one, autoscaled", 1, []client.Object{svc(corev1.ServiceAffinityNone, "infra/edge"), hpa(4)}, true},
		{"one, autoscaled to one", 1, []client.Object{svc(corev1.ServiceAffinityNone, "infra/edge"), hpa(1)}, false},
		{"one, autoscaled, ClientIP", 1, []client.Object{svc(corev1.ServiceAffinityClientIP, "infra/edge"), hpa(4)}, false},
		{"no Service", 2, nil, false},
		{"another Gateway's Service", 2, []client.Object{svc(corev1.ServiceAffinityNone, "infra/other")}, false},
	} {
		r, _ := provisioning(t, 10, c.objs...)
		if got := r.proxiesSpread(context.Background(), gw, c.replicas); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	var none Reconciler
	if none.proxiesSpread(context.Background(), gw, 3) {
		t.Error("without a provisioner")
	}
}
