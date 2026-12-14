package controller

import (
	"context"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// proxyReplicas is how many proxies the Gateway's Deployment asks for now,
// the autoscaler's choice included: a waiting room's number is split between
// them. The Deployment is watched, so a change of it builds again. 1 when it
// cannot be told: one proxy then lets in up to the whole number.
func (r *Reconciler) proxyReplicas(ctx context.Context, gw *gatewayv1.Gateway) int32 {
	p := r.Provisioner
	if p == nil {
		return 1
	}
	var dep appsv1.Deployment
	name := provision.ObjectName(p.Defaults.NamePrefix, gw.Namespace, gw.Name)
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: name}, &dep); err != nil {
		return 1
	}
	if dep.Annotations[provision.AnnotationGatewayRef] != gw.Namespace+"/"+gw.Name || dep.Spec.Replicas == nil {
		return 1
	}
	return max(*dep.Spec.Replicas, 1)
}

// proxiesSpread says whether a Gateway's visitors may land on more than one
// proxy: more than one now, or an autoscaler that may make more, and a
// Service without ClientIP affinity. A waiting room's place is each proxy's
// own (waiting-room.md), which the route's status should tell rather than
// the visitors losing theirs. Read from the objects as they are, not from
// the parameters, so that what is told is what runs; false when they cannot
// be read, as nothing is then known to be wrong.
func (r *Reconciler) proxiesSpread(ctx context.Context, gw *gatewayv1.Gateway, replicas int32) bool {
	p := r.Provisioner
	if p == nil {
		return false
	}
	name := types.NamespacedName{Namespace: p.Namespace, Name: provision.ObjectName(p.Defaults.NamePrefix, gw.Namespace, gw.Name)}
	ref := gw.Namespace + "/" + gw.Name
	many := replicas > 1
	if !many {
		var hpa autoscalingv2.HorizontalPodAutoscaler
		if err := r.Client.Get(ctx, name, &hpa); err == nil && hpa.Annotations[provision.AnnotationGatewayRef] == ref && hpa.Spec.MaxReplicas > 1 {
			many = true
		}
	}
	if !many {
		return false
	}
	var svc corev1.Service
	if err := r.Client.Get(ctx, name, &svc); err != nil || svc.Annotations[provision.AnnotationGatewayRef] != ref {
		return false
	}
	return svc.Spec.SessionAffinity != corev1.ServiceAffinityClientIP
}
