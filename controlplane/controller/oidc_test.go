package controller

import (
	"context"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// A route that signs in answers 503 until every proxy runs the sign-in
// filter as well as the JWT one, and the drain has passed.
func TestAuthGateHoldsSignIn(t *testing.T) {
	gw := func() *envoycfg.Gateway {
		return &envoycfg.Gateway{Listeners: []envoycfg.Listener{{Routes: []envoycfg.Route{{Name: "app", Auth: &envoycfg.RouteAuth{OIDC: &envoycfg.OIDCAuth{}}}}}}}
	}
	owners := map[string]policy.ObjectRef{"app": {Namespace: "shop", Name: "app"}}
	proxies := []map[string]string{{resourcev3.ListenerType: "v1", resourcev3.ExtensionConfigType: "e1"}}
	var g authGate
	t0 := time.Now()
	g.sent("k", "v1", envoycfg.AuthFilters{JWT: true})
	g1 := gw()
	if g.hold("k", g1, owners, proxies, time.Minute, t0) == 0 || !g1.Listeners[0].Routes[0].AuthPending {
		t.Fatal("released without the sign-in filter")
	}
	g.sent("k", "v2", envoycfg.AuthFilters{JWT: true, OIDC: true})
	proxies[0][resourcev3.ListenerType] = "v2"
	g2 := gw()
	if g.hold("k", g2, owners, proxies, time.Minute, t0) == 0 || !g2.Listeners[0].Routes[0].AuthPending {
		t.Fatal("released before the drain")
	}
	g3 := gw()
	if g.hold("k", g3, owners, proxies, time.Minute, t0.Add(2*time.Minute)) != 0 || g3.Listeners[0].Routes[0].AuthPending {
		t.Fatal("still held")
	}
}

// Only Secrets of the sign-in type are taken, whatever the cache holds.
func TestOIDCInputTakesItsTypeOnly(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "good"}, Type: v1alpha1.OIDCClientSecretType, Data: map[string][]byte{v1alpha1.OIDCClientSecretKey: []byte("x")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "opaque"}, Type: corev1.SecretTypeOpaque, Data: map[string][]byte{v1alpha1.OIDCClientSecretKey: []byte("y")}},
	).Build()
	pol := func(name, secret string) v1alpha1.AuthPolicy {
		return v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Spec: v1alpha1.AuthPolicySpec{
			TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "r"},
			OIDC:      &v1alpha1.OIDCAuth{ClientSecretRef: v1alpha1.LocalSecretRef{Name: secret}},
		}}
	}
	r := &Reconciler{OIDCKey: make([]byte, 32), OIDCSecrets: c}
	var in kube.Input
	if err := r.oidcInput(context.Background(), []v1alpha1.AuthPolicy{pol("a", "good"), pol("b", "opaque"), pol("c", "missing")}, &in); err != nil {
		t.Fatal(err)
	}
	if len(in.OIDC.ClientSecrets) != 1 || string(in.OIDC.ClientSecrets[policy.ObjectRef{Namespace: "shop", Name: "good"}]) != "x" {
		t.Errorf("%v", in.OIDC.ClientSecrets)
	}
}
