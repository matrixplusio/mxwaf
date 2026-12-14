package controller

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func authSiteRoute(t *testing.T, s *snapshot.Snapshot) *routev3.Route {
	t.Helper()
	for _, rc := range s.Resources.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == "shop.site.r0-m0" {
					return r
				}
			}
		}
	}
	t.Fatal("no route shop.site.r0-m0")
	return nil
}

func authCondition(t *testing.T, c interface {
	Get(context.Context, types.NamespacedName, *v1alpha1.AuthPolicy) error
}, name string) *metav1.Condition {
	t.Helper()
	var got v1alpha1.AuthPolicy
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &got); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(got.Status.Conditions, "Accepted")
}

// A route an AuthPolicy targets answers 503 while the policy cannot be
// applied, and asks for a token once it can.
func TestAuthPolicyReconcile(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	b64 := base64.RawURLEncoding.EncodeToString
	keys, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "n": b64(k.N.Bytes()), "e": b64([]byte{1, 0, 1})}}})
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "keys"}, Data: map[string]string{"jwks.json": string(keys)}}
	p := &v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "p", Generation: 1}, Spec: v1alpha1.AuthPolicySpec{
		TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "site"},
		JWT: &v1alpha1.JWTAuth{Providers: []v1alpha1.JWTProvider{{Name: "idp", Issuer: "https://idp.example.com", Audiences: []string{"shop"},
			JWKS: v1alpha1.JWKSSource{ConfigMapRef: &v1alpha1.LocalConfigMapRef{Name: "keys"}}}}},
	}}
	r, c, published := setup(t, append(objects(), p, cm)...)

	// ConfigMaps not read by this installation: closed, and said so.
	reconcileGateway(t, r, "infra", "edge")
	last := (*published)[len(*published)-1]
	if dr := authSiteRoute(t, last).GetDirectResponse(); dr == nil || dr.Status != 503 || len(last.Resources.Extensions) != 0 {
		t.Errorf("route %v", authSiteRoute(t, last))
	}
	get := func(ctx context.Context, n types.NamespacedName, o *v1alpha1.AuthPolicy) error {
		return c.Get(ctx, n, o)
	}
	if cond := authCondition(t, getter(get), "p"); cond == nil || cond.Reason != "Invalid" || !strings.Contains(cond.Message, "ConfigMaps") {
		t.Errorf("%+v", cond)
	}

	// The proxy runs the listener of before, without the filter.
	before := last.Versions
	clock := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return clock }
	r.AuthSettle = 10 * time.Second
	proxy := map[string]string{resourcev3.ListenerType: before.Listeners}
	r.AuthAccepted = func(string) []map[string]string { return []map[string]string{proxy} }
	held := func(when string) {
		t.Helper()
		last := (*published)[len(*published)-1]
		if dr := authSiteRoute(t, last).GetDirectResponse(); dr == nil || dr.Status != 503 || len(last.Resources.Extensions) != 1 {
			t.Errorf("%s: route %v", when, authSiteRoute(t, last))
		}
		if cond := authCondition(t, getter(get), "p"); cond == nil || cond.Reason != AuthPolicyPending || cond.Status != metav1.ConditionFalse {
			t.Errorf("%s: %+v", when, cond)
		}
	}

	// Valid now: the filter goes into the listener, the route stays closed
	// while the proxy runs a listener without it (refused, or not yet).
	r.CAConfigMaps = c
	reconcileGateway(t, r, "infra", "edge")
	held("listener without the filter")
	armed := (*published)[len(*published)-1].Versions
	if armed.Listeners == before.Listeners {
		t.Fatal("the listener did not change")
	}
	clock = clock.Add(time.Hour)
	reconcileGateway(t, r, "infra", "edge")
	held("still refused an hour on")

	// Accepted, with its JWT configuration: still closed for the drain time.
	proxy = map[string]string{resourcev3.ListenerType: armed.Listeners, resourcev3.ExtensionConfigType: armed.Extensions}
	reconcileGateway(t, r, "infra", "edge")
	held("just accepted")
	clock = clock.Add(11 * time.Second)
	reconcileGateway(t, r, "infra", "edge")
	last = (*published)[len(*published)-1]
	sr := authSiteRoute(t, last)
	if sr.GetDirectResponse() != nil || sr.TypedPerFilterConfig["envoy.filters.http.jwt_authn"] == nil || len(last.Resources.Extensions) != 1 {
		t.Errorf("route %v, %d extensions", sr, len(last.Resources.Extensions))
	}
	if last.Versions.Listeners != armed.Listeners {
		t.Error("releasing the route changed the listener")
	}
	if cond := authCondition(t, getter(get), "p"); cond == nil || cond.Reason != "Accepted" || cond.Status != metav1.ConditionTrue {
		t.Errorf("%+v", cond)
	}
	// A proxy coming back with a listener of before closes it again; one
	// that runs nothing yet does not.
	fresh := map[string]string{}
	r.AuthAccepted = func(string) []map[string]string {
		return []map[string]string{proxy, fresh}
	}
	reconcileGateway(t, r, "infra", "edge")
	if authSiteRoute(t, (*published)[len(*published)-1]).GetDirectResponse() != nil {
		t.Error("a new proxy closed the route")
	}
	fresh[resourcev3.ListenerType] = before.Listeners
	reconcileGateway(t, r, "infra", "edge")
	held("a stale proxy")

	// A proxy refusing the route tables (or anything else in effect) runs
	// older ones, which may lack the policy: never called Accepted.
	r.AuthAccepted = func(string) []map[string]string { return []map[string]string{proxy} }
	reconcileGateway(t, r, "infra", "edge")
	clock = clock.Add(time.Hour)
	reconcileGateway(t, r, "infra", "edge")
	if cond := authCondition(t, getter(get), "p"); cond == nil || cond.Reason != "Accepted" {
		t.Fatalf("before refusal: %+v", cond)
	}
	r.Rejected = func(string) string { return "version x of the route resources, by 1 of the 1 proxies" }
	reconcileGateway(t, r, "infra", "edge")
	if cond := authCondition(t, getter(get), "p"); cond == nil || cond.Reason != AuthPolicyPending || !strings.Contains(cond.Message, "refused") {
		t.Errorf("refused: %+v", cond)
	}
	// A ConfigMap the policy names rebuilds Gateways; another does not.
	if reqs := r.gatewaysOfCAConfigMap(context.Background(), cm); !containsRequest(reqs, "infra", "edge") {
		t.Errorf("%v", reqs)
	}
	if reqs := r.gatewaysOfCAConfigMap(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "other"}}); len(reqs) != 0 {
		t.Errorf("%v", reqs)
	}
}

type getter func(context.Context, types.NamespacedName, *v1alpha1.AuthPolicy) error

func (g getter) Get(ctx context.Context, n types.NamespacedName, o *v1alpha1.AuthPolicy) error {
	return g(ctx, n, o)
}

func TestTransformKeepsJWKS(t *testing.T) {
	cm := &corev1.ConfigMap{Data: map[string]string{"jwks.json": "{}", "other": "x"}}
	out, _ := CAConfigMapTransform(cm)
	if d := out.(*corev1.ConfigMap).Data; len(d) != 1 || d["jwks.json"] != "{}" {
		t.Errorf("%v", d)
	}
	big := &corev1.ConfigMap{Data: map[string]string{"jwks.json": strings.Repeat("x", envoycfg.MaxJWKSBytes*2)}}
	out, _ = CAConfigMapTransform(big)
	if n := len(out.(*corev1.ConfigMap).Data["jwks.json"]); n != envoycfg.MaxJWKSBytes+1 {
		t.Errorf("kept %d", n)
	}
}

func TestFrontendFeatureClaimed(t *testing.T) {
	has := func(fs []gatewayv1.SupportedFeature, name string) bool {
		for _, f := range fs {
			if string(f.Name) == name {
				return true
			}
		}
		return false
	}
	if !has(Features(false, Optional{FrontendClientCertificate: true}), "GatewayFrontendClientCertificateValidation") ||
		has(Features(false, Optional{}), "GatewayFrontendClientCertificateValidation") ||
		has(Features(false, Optional{FrontendClientCertificate: true}), "GatewayFrontendClientCertificateValidationInsecureFallback") {
		t.Error("features")
	}
}
