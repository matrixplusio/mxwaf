package controller

import (
	"context"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// OIDCSecretSelector restricts the cache of sign-in Secrets to their own
// type: the one cache that may hold Opaque-like Secrets holds these and no
// other, which no RBAC rule can say.
func OIDCSecretSelector() fields.Selector {
	return fields.OneTermEqualSelector("type", v1alpha1.OIDCClientSecretType)
}

// oidcInput reads what the policies' sign-ins need: the client secrets they
// name, one by one, from the cache of that Secret type alone.
func (r *Reconciler) oidcInput(ctx context.Context, items []v1alpha1.AuthPolicy, in *kube.Input) error {
	in.OIDC = kube.OIDCInput{Allowed: r.OIDCAllowedHosts, Key: r.OIDCKey, ClientSecrets: map[policy.ObjectRef][]byte{}}
	if r.OIDCSecrets == nil || len(r.OIDCKey) == 0 {
		return nil
	}
	for _, ref := range kube.OIDCSecretRefs(items) {
		var s corev1.Secret
		if err := r.OIDCSecrets.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &s); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return err
		}
		// The cache holds only this type; checked again in case it is
		// configured otherwise.
		if string(s.Type) != v1alpha1.OIDCClientSecretType {
			continue
		}
		if v := s.Data[v1alpha1.OIDCClientSecretKey]; len(v) > 0 {
			in.OIDC.ClientSecrets[ref] = slices.Clone(v)
		}
	}
	return nil
}

// gatewaysOfOIDCSecret rebuilds, when a sign-in Secret a policy names
// changes, the Gateways of the routes the policies naming it target, found
// through the index: the Secret is the tenant's to change as often as it
// likes.
func (r *Reconciler) gatewaysOfOIDCSecret(ctx context.Context, s *corev1.Secret) []reconcile.Request {
	if !r.AuthPolicies {
		return nil
	}
	var named v1alpha1.AuthPolicyList
	if err := r.Client.List(ctx, &named, client.MatchingFields{indexOIDCSecrets: objectKey(s.Namespace, s.Name)}); err == nil {
		var out []reconcile.Request
		for i := range named.Items {
			for _, req := range r.gatewaysOfAuthPolicy(ctx, &named.Items[i]) {
				if !slices.Contains(out, req) {
					out = append(out, req)
				}
			}
		}
		return out
	}
	// Without the index (a client that has none): a scan, as before.
	var list v1alpha1.AuthPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	if !slices.Contains(kube.OIDCSecretRefs(list.Items), policy.ObjectRef{Namespace: s.Namespace, Name: s.Name}) {
		return nil
	}
	return r.ownedGateways(ctx, s)
}
