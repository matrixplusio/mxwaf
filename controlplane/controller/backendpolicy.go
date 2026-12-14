package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// gatewaysOfBackendPolicy rebuilds the Gateways whose routes use a Service
// the policy targets. Old and new objects are both mapped on an update, so a
// target taken away is rebuilt too. A policy whose Services no route of
// this controller's Gateways uses still has its status to be told: that
// alone is asked for (policyStatusRequest), with no Gateway rebuilt.
func (r *Reconciler) gatewaysOfBackendPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	p, ok := obj.(*v1alpha1.BackendPolicy)
	if !ok {
		return nil
	}
	var out []reconcile.Request
	for _, t := range p.Spec.TargetRefs {
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: t.Name}}
		for _, req := range r.gatewaysUsingService(ctx, svc) {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	if len(out) == 0 {
		return []reconcile.Request{policyStatusRequest}
	}
	return out
}

// backendPolicyStatus writes each policy's per-target Accepted condition.
// It does not depend on the Gateway being reconciled: resolution looks at
// every policy and Service.
func (r *Reconciler) backendPolicyStatus(ctx context.Context, items []v1alpha1.BackendPolicy, resolved kube.BackendPolicies) error {
	var errs []error
	for i := range items {
		p := &items[i]
		updated := p.DeepCopy()
		updated.Status.Targets = nil
		for j, st := range resolved.Status[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}] {
			ts := v1alpha1.BackendPolicyTargetStatus{TargetRef: statusRef(st.Ref)}
			// Keep the transition time of a condition that did not change.
			if j < len(p.Status.Targets) && p.Status.Targets[j].TargetRef == ts.TargetRef {
				ts.Conditions = append([]metav1.Condition(nil), p.Status.Targets[j].Conditions...)
			}
			cond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: st.Reason, Message: clip(st.Message), ObservedGeneration: p.Generation}
			if st.Reason != kube.BackendPolicyAccepted {
				cond.Status = metav1.ConditionFalse
			}
			meta.SetStatusCondition(&ts.Conditions, cond)
			updated.Status.Targets = append(updated.Status.Targets, ts)
		}
		if equality.Semantic.DeepEqual(p.Status, updated.Status) {
			continue
		}
		if err := r.Client.Status().Update(ctx, updated); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("status of BackendPolicy %s/%s: %w", p.Namespace, p.Name, err))
		}
	}
	return errors.Join(errs...)
}

// statusRef copies a target into status within the status schema's bounds,
// which a target the API server did not check may exceed.
func statusRef(t v1alpha1.BackendPolicyTargetRef) v1alpha1.BackendPolicyStatusRef {
	cut := func(s string) string {
		if len(s) > 253 {
			return s[:253]
		}
		return s
	}
	out := v1alpha1.BackendPolicyStatusRef{Group: cut(t.Group), Kind: cut(t.Kind), Name: cut(t.Name)}
	if t.SectionName != nil {
		out.SectionName = cut(*t.SectionName)
	}
	return out
}
