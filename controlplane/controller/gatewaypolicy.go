package controller

import (
	"context"
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// gatewaysOfGatewayPolicy rebuilds the Gateway the policy targets. Old and
// new objects are both mapped on an update, so a Gateway the policy stopped
// targeting is rebuilt too. A policy whose Gateway does not exist, or is not
// this controller's, still has its status to be told: that alone is asked
// for (policyStatusRequest), with no Gateway rebuilt.
func (r *Reconciler) gatewaysOfGatewayPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	p, ok := obj.(*v1alpha1.GatewayPolicy)
	if !ok {
		return nil
	}
	target := types.NamespacedName{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}
	if out := r.ownedOnly(ctx, []reconcile.Request{{NamespacedName: target}}); len(out) > 0 {
		return out
	}
	return []reconcile.Request{policyStatusRequest}
}

// gatewayPolicies lists and resolves every GatewayPolicy against the Gateways
// this controller serves: of a class it owns and not being deleted. A policy
// on any other Gateway has nothing applying it, and is told so rather than
// accepted. Without the CRD there are none, and nothing is listed.
func (r *Reconciler) gatewayPolicies(ctx context.Context) ([]v1alpha1.GatewayPolicy, kube.GatewayPolicies, error) {
	if !r.GatewayPolicies {
		return nil, kube.ResolveGatewayPolicies(nil, nil, 0), nil
	}
	var list v1alpha1.GatewayPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, kube.GatewayPolicies{}, err
	}
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err != nil {
		return nil, kube.GatewayPolicies{}, err
	}
	served := make(map[policy.ObjectRef]bool, len(gws.Items))
	owned := map[string]bool{}
	for _, gw := range gws.Items {
		if gw.DeletionTimestamp != nil {
			continue
		}
		class := string(gw.Spec.GatewayClassName)
		ours, seen := owned[class]
		if !seen {
			var err error
			if ours, err = r.ownsClass(ctx, class); err != nil {
				return nil, kube.GatewayPolicies{}, err
			}
			owned[class] = ours
		}
		if ours {
			served[policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}] = true
		}
	}
	var connectionCap int64
	if r.Provisioner != nil {
		connectionCap = r.Provisioner.Defaults.ConnectionLimit()
	}
	// Those past their quota take no part: their Gateways keep what the
	// install and class layers give, as with a policy that is invalid.
	past := pastOf[v1alpha1.GatewayPolicy](r, kube.QuotaGatewayPolicies, list.Items)
	out := kube.ResolveGatewayPolicies(within[v1alpha1.GatewayPolicy](list.Items, past), served, connectionCap)
	for ref, why := range past {
		out.Status[ref] = kube.GatewayPolicyStatus{Reason: kube.ReasonOverQuota, Message: why}
	}
	return list.Items, out, nil
}

// refreshGatewayPolicyStatus resolves and writes every policy's status, for
// the reconciles that end early (a Gateway gone or no longer ours), which
// must not leave a policy on it Accepted.
func (r *Reconciler) refreshGatewayPolicyStatus(ctx context.Context) error {
	items, resolved, err := r.gatewayPolicies(ctx)
	if err != nil {
		return err
	}
	return r.gatewayPolicyStatus(ctx, items, resolved)
}

// gatewayPolicyStatus writes each policy's Accepted condition. It does not
// depend on the Gateway being reconciled: resolution looks at every policy.
func (r *Reconciler) gatewayPolicyStatus(ctx context.Context, items []v1alpha1.GatewayPolicy, resolved kube.GatewayPolicies) error {
	var errs []error
	for i := range items {
		p := &items[i]
		st, ok := resolved.Status[policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}]
		if !ok {
			continue
		}
		updated := p.DeepCopy()
		cond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: st.Reason, Message: clip(st.Message), ObservedGeneration: p.Generation}
		if st.Reason != kube.GatewayPolicyAccepted {
			cond.Status = metav1.ConditionFalse
		}
		meta.SetStatusCondition(&updated.Status.Conditions, cond)
		if equality.Semantic.DeepEqual(p.Status, updated.Status) {
			continue
		}
		if err := r.Client.Status().Update(ctx, updated); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("status of GatewayPolicy %s/%s: %w", p.Namespace, p.Name, err))
		}
	}
	return errors.Join(errs...)
}
