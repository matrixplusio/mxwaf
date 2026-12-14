package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// A mirror target is a backend the policy applies to, so its Gateway is
// one of the policy's ancestors.
func TestServicesSentToIncludesMirrors(t *testing.T) {
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}}
	rt := &gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "r"}}
	rt.Spec.ParentRefs = []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}
	rt.Spec.Rules = []gatewayv1.HTTPRouteRule{{Filters: []gatewayv1.HTTPRouteFilter{{
		Type:          gatewayv1.HTTPRouteFilterRequestMirror,
		RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: gatewayv1.BackendObjectReference{Name: "copy", Port: ptr(int32(80))}},
	}}}}
	used := servicesSentTo(kube.Input{Routes: []*gatewayv1.HTTPRoute{rt}}, gw)
	if !used[policy.ObjectRef{Namespace: "shop", Name: "copy"}] {
		t.Errorf("%v", used)
	}
}

func testCA(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// l4Setup is setup with the resources of this batch and their status.
func l4Setup(t *testing.T, objs ...client.Object) (*Reconciler, client.Client) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).
		WithStatusSubresource(&gatewayv1.GatewayClass{}, &gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{},
			&gatewayv1.TLSRoute{}, &gatewayv1.TCPRoute{}, &gatewayv1.BackendTLSPolicy{}, &v1alpha1.WAFPolicy{}, &v1alpha1.AccessPolicy{}).Build()
	r, _, _ := setup(t)
	r.Client, r.CAConfigMaps = c, c
	r.TLSRoutes, r.TCPRoutes, r.BackendTLSPolicies, r.BackendTLS = true, true, true, true
	return r, c
}

func caPolicy(name string, service string, cm string) *gatewayv1.BackendTLSPolicy {
	p := &gatewayv1.BackendTLSPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, Generation: 4}}
	p.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: gatewayv1.ObjectName(service)}}}
	p.Spec.Validation.Hostname = "web.example.com"
	p.Spec.Validation.CACertificateRefs = []gatewayv1.LocalObjectReference{{Kind: "ConfigMap", Name: gatewayv1.ObjectName(cm)}}
	return p
}

func policyCondition(t *testing.T, c client.Client, name, typ string) *metav1.Condition {
	t.Helper()
	var p gatewayv1.BackendTLSPolicy
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Status.Ancestors {
		if a.AncestorRef.Name == "edge" && string(a.ControllerName) == ControllerName {
			return meta.FindStatusCondition(a.Conditions, typ)
		}
	}
	return nil
}

func TestBackendTLSPolicyStatusAndCluster(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "ca"}, Data: map[string]string{"ca.crt": testCA(t)}}
	good := caPolicy("good", "web", "ca")
	good.CreationTimestamp = metav1.NewTime(time.Now())
	missing := caPolicy("missing", "web", "nope")
	missing.CreationTimestamp = metav1.NewTime(time.Now().Add(time.Hour))
	// Targets a Service no route of the Gateway sends to: no entry.
	elsewhere := caPolicy("elsewhere", "other", "ca")
	r, c := l4Setup(t, append(objects(), cm, good, missing, elsewhere)...)
	reconcileGateway(t, r, "infra", "edge")

	if cond := policyCondition(t, c, "good", "Accepted"); cond == nil || cond.Status != metav1.ConditionTrue || cond.ObservedGeneration != 4 {
		t.Errorf("good: %+v", cond)
	}
	if cond := policyCondition(t, c, "good", "ResolvedRefs"); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Errorf("good: %+v", cond)
	}
	if cond := policyCondition(t, c, "missing", "Accepted"); cond == nil || cond.Reason != string(gatewayv1.PolicyReasonConflicted) {
		t.Errorf("missing: %+v", cond)
	}
	if cond := policyCondition(t, c, "elsewhere", "Accepted"); cond != nil {
		t.Errorf("elsewhere: %+v", cond)
	}
	snap := r.Store.Get("infra.edge")
	found := false
	for _, cl := range snap.Resources.Clusters {
		if cl.Name == "infra.edge/shop.web.80.tls" {
			found = cl.TransportSocket != nil
		}
		if cl.Name == "infra.edge/shop.web.80" {
			t.Error("the Service is still reached in plain text")
		}
	}
	if !found {
		t.Error("no TLS cluster")
	}

	// The CA going away closes the port; the policy says why.
	_ = c.Delete(context.Background(), cm)
	reconcileGateway(t, r, "infra", "edge")
	if cond := policyCondition(t, c, "good", "Accepted"); cond == nil || cond.Reason != string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate) {
		t.Errorf("good without its CA: %+v", cond)
	}
	if cond := policyCondition(t, c, "good", "ResolvedRefs"); cond == nil || cond.Reason != string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
		t.Errorf("good without its CA: %+v", cond)
	}
	for _, cl := range r.Store.Get("infra.edge").Resources.Clusters {
		if strings.HasPrefix(cl.Name, "infra.edge/shop.web.80") {
			t.Errorf("cluster %s still there", cl.Name)
		}
	}

	// The Gateway gone, its entries go too.
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	_ = c.Delete(context.Background(), &gw)
	reconcileGateway(t, r, "infra", "edge")
	if cond := policyCondition(t, c, "good", "Accepted"); cond != nil {
		t.Errorf("entry left behind: %+v", cond)
	}
}

// upstreamOf is the server name and trusted CA the cluster of a Service
// verifies its backend with.
func upstreamOf(t *testing.T, r *Reconciler, cluster string) (sni, ca string) {
	t.Helper()
	for _, cl := range r.Store.Get("infra.edge").Resources.Clusters {
		if cl.Name != cluster {
			continue
		}
		var ctx tlsv3.UpstreamTlsContext
		if cl.TransportSocket == nil || cl.TransportSocket.GetTypedConfig().UnmarshalTo(&ctx) != nil {
			t.Fatalf("cluster %s has no TLS", cluster)
		}
		return ctx.Sni, string(ctx.GetCommonTlsContext().GetValidationContext().GetTrustedCa().GetInlineBytes())
	}
	t.Fatalf("no cluster %s", cluster)
	return "", ""
}

// Changes to a BackendTLSPolicy or its CA reach a running proxy: the cluster
// changes, and with it the endpoints' version, without which Envoy keeps the
// old cluster and its CA (see snapshot.version). Each change is one the
// controller is woken for: a ConfigMap's data has no generation, so its
// watch has no generation filter.
func TestBackendTLSChangesReachTheProxies(t *testing.T) {
	caA, caB := testCA(t), testCA(t)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "ca"}, Data: map[string]string{"ca.crt": caA}}
	r, c := l4Setup(t, append(objects(), cm, caPolicy("good", "web", "ca"))...)
	ctx := context.Background()
	const name = "infra.edge/shop.web.80.tls"
	reconcileGateway(t, r, "infra", "edge")
	if sni, ca := upstreamOf(t, r, name); sni != "web.example.com" || strings.TrimSpace(ca) != strings.TrimSpace(caA) {
		t.Fatalf("first: %q", sni)
	}
	last := r.Store.Get("infra.edge").Versions
	changed := func(what string) {
		t.Helper()
		v := r.Store.Get("infra.edge").Versions
		if v.Clusters == last.Clusters || v.Endpoints == last.Endpoints {
			t.Errorf("%s: versions %+v from %+v", what, v, last)
		}
		last = v
	}

	// The CA replaced in its ConfigMap.
	cm.Data["ca.crt"] = caB
	if err := c.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
	if got := r.gatewaysOfCAConfigMap(ctx, cm); !slices.ContainsFunc(got, func(q reconcile.Request) bool { return q.Name == "edge" }) {
		t.Errorf("CA ConfigMap wakes %v", got)
	}
	reconcileGateway(t, r, "infra", "edge")
	if _, ca := upstreamOf(t, r, name); strings.TrimSpace(ca) != strings.TrimSpace(caB) {
		t.Error("the new CA is not in the cluster")
	}
	changed("new CA")

	// The server name changed.
	var p gatewayv1.BackendTLSPolicy
	if err := c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "good"}, &p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Validation.Hostname = "other.example.com"
	if err := c.Update(ctx, &p); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if sni, _ := upstreamOf(t, r, name); sni != "other.example.com" {
		t.Errorf("server name %q", sni)
	}
	changed("new server name")

	// Deleted and created again with the first CA.
	if err := c.Delete(ctx, &p); err != nil {
		t.Fatal(err)
	}
	cm.Data["ca.crt"] = caA
	if err := c.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, caPolicy("good", "web", "ca")); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if sni, ca := upstreamOf(t, r, name); sni != "web.example.com" || strings.TrimSpace(ca) != strings.TrimSpace(caA) {
		t.Errorf("re-created: %q", sni)
	}
	changed("re-created")
}

func TestBackendTLSTurnedOff(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "ca"}, Data: map[string]string{"ca.crt": testCA(t)}}
	r, c := l4Setup(t, append(objects(), cm, caPolicy("good", "web", "ca"))...)
	r.BackendTLS, r.CAConfigMaps = false, nil
	reconcileGateway(t, r, "infra", "edge")
	if cond := policyCondition(t, c, "good", "Accepted"); cond == nil || cond.Reason != string(gatewayv1.PolicyReasonInvalid) || !strings.Contains(cond.Message, "turned off") {
		t.Errorf("%+v", cond)
	}
	for _, cl := range r.Store.Get("infra.edge").Resources.Clusters {
		if strings.HasPrefix(cl.Name, "infra.edge/shop.web.80") {
			t.Errorf("cluster %s: the Service is reached all the same", cl.Name)
		}
	}
}

func TestTLSAndTCPRouteStatus(t *testing.T) {
	from := gatewayv1.NamespacesFromAll
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "l4", Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{
			{Name: "tls", Port: 443, Protocol: gatewayv1.TLSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: ptr(gatewayv1.TLSModePassthrough)},
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}}},
			{Name: "tcp", Port: 5432, Protocol: gatewayv1.TCPProtocolType, AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}}},
		}},
	}
	parent := []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "l4"}}
	ref := gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "web", Port: ptr(int32(80))}}
	tls := &gatewayv1.TLSRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "db", Generation: 2}}
	tls.Spec.ParentRefs, tls.Spec.Hostnames = parent, []gatewayv1.Hostname{"db.example.com"}
	tls.Spec.Rules = []gatewayv1.TLSRouteRule{{BackendRefs: []gatewayv1.BackendRef{ref}}}
	tcp := &gatewayv1.TCPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "db", Generation: 3}}
	tcp.Spec.ParentRefs = parent
	missing := ref
	missing.Name = "gone"
	tcp.Spec.Rules = []gatewayv1.TCPRouteRule{{BackendRefs: []gatewayv1.BackendRef{missing}}}
	r, c := l4Setup(t, append(objects(), gw, tls, tcp)...)
	reconcileGateway(t, r, "infra", "l4")

	var gotTLS gatewayv1.TLSRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "db"}, &gotTLS)
	if len(gotTLS.Status.Parents) != 1 || !meta.IsStatusConditionTrue(gotTLS.Status.Parents[0].Conditions, "Accepted") ||
		!meta.IsStatusConditionTrue(gotTLS.Status.Parents[0].Conditions, "ResolvedRefs") {
		t.Errorf("TLSRoute %+v", gotTLS.Status)
	}
	var gotTCP gatewayv1.TCPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "db"}, &gotTCP)
	if len(gotTCP.Status.Parents) != 1 || !meta.IsStatusConditionTrue(gotTCP.Status.Parents[0].Conditions, "Accepted") {
		t.Fatalf("TCPRoute %+v", gotTCP.Status)
	}
	if cond := meta.FindStatusCondition(gotTCP.Status.Parents[0].Conditions, "ResolvedRefs"); cond.Reason != string(gatewayv1.RouteReasonBackendNotFound) || cond.ObservedGeneration != 3 {
		t.Errorf("TCPRoute %+v", cond)
	}
	if !strings.Contains(meta.FindStatusCondition(gotTCP.Status.Parents[0].Conditions, "Accepted").Message, "refused") {
		t.Errorf("TCPRoute %+v", gotTCP.Status.Parents[0].Conditions)
	}

	var g gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "l4"}, &g)
	for _, l := range g.Status.Listeners {
		acc := meta.FindStatusCondition(l.Conditions, "Accepted")
		if acc == nil || acc.Status != metav1.ConditionTrue || !strings.Contains(acc.Message, "WAF") || l.AttachedRoutes != 1 {
			t.Errorf("listener %s: %+v", l.Name, l)
		}
	}
	snap := r.Store.Get("infra.l4")
	if snap == nil || len(snap.Resources.Listeners) != 2 || len(snap.Resources.Routes) != 0 {
		t.Fatalf("%v", snap)
	}
	// The reject cluster takes the missing backend's share.
	var reject bool
	for _, cl := range snap.Resources.Clusters {
		reject = reject || cl.Name == "infra.l4/.mxwaf-reject"
	}
	if !reject {
		t.Error("no reject cluster")
	}
}

func TestCAConfigMapTransform(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "b", Labels: map[string]string{"x": "y"}, Annotations: map[string]string{"k": "v"}},
		Data: map[string]string{"ca.crt": "pem", "password": "secret"}, BinaryData: map[string][]byte{"blob": []byte("x")}}
	out, _ := CAConfigMapTransform(cm)
	got := out.(*corev1.ConfigMap)
	if got.Name != "b" || got.Namespace != "a" || len(got.Labels) != 0 || len(got.Annotations) != 0 || len(got.Data) != 1 || got.Data["ca.crt"] != "pem" || got.BinaryData != nil {
		t.Errorf("%+v", got)
	}
	big := &corev1.ConfigMap{Data: map[string]string{"ca.crt": strings.Repeat("x", envoycfg.MaxCABundle*2)}}
	out, _ = CAConfigMapTransform(big)
	if n := len(out.(*corev1.ConfigMap).Data["ca.crt"]); n != envoycfg.MaxCABundle+1 {
		t.Errorf("kept %d", n)
	}
	none, _ := CAConfigMapTransform(&corev1.ConfigMap{Data: map[string]string{"other": "x"}})
	if none.(*corev1.ConfigMap).Data != nil {
		t.Error("kept another key")
	}
	if s, _ := CAConfigMapTransform("tombstone"); s != "tombstone" {
		t.Error("changed something that is not a ConfigMap")
	}
}
