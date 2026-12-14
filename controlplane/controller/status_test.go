package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func tlsSecret(t *testing.T, ns, name string) *corev1.Secret {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
		},
	}
}

func listenerCondition(t *testing.T, gw *gatewayv1.Gateway, listener, typ string) *metav1.Condition {
	t.Helper()
	for _, l := range gw.Status.Listeners {
		if string(l.Name) == listener {
			return meta.FindStatusCondition(l.Conditions, typ)
		}
	}
	t.Fatalf("no status for listener %s: %+v", listener, gw.Status.Listeners)
	return nil
}

func attachedRoutes(t *testing.T, gw *gatewayv1.Gateway, listener string) int32 {
	t.Helper()
	for _, l := range gw.Status.Listeners {
		if string(l.Name) == listener {
			return l.AttachedRoutes
		}
	}
	t.Fatalf("no status for listener %s", listener)
	return 0
}

// The GatewaySecret* conformance cases end to end: the listener's status
// follows a ReferenceGrant as it comes, changes and goes.
func TestListenerStatusFollowsReferenceGrants(t *testing.T) {
	objs := objects()
	gw := objs[2].(*gatewayv1.Gateway)
	gw.Spec.Listeners = []gatewayv1.Listener{{
		Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
		TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "shared", Namespace: ptr(gatewayv1.Namespace("certs"))}}},
	}}
	r, c, _ := setup(t, append(objs, tlsSecret(t, "certs", "shared"))...)
	ctx := context.Background()
	check := func(step, resolved string, programmed bool) {
		t.Helper()
		reconcileGateway(t, r, "infra", "edge")
		gw := getGateway(t, c, "infra", "edge")
		rr := listenerCondition(t, gw, "https", "ResolvedRefs")
		want := metav1.ConditionTrue
		if resolved != "ResolvedRefs" {
			want = metav1.ConditionFalse
		}
		if rr == nil || rr.Status != want || rr.Reason != resolved {
			t.Errorf("%s: ResolvedRefs %+v", step, rr)
		}
		if p := listenerCondition(t, gw, "https", "Programmed"); p == nil || (p.Status == metav1.ConditionTrue) != programmed {
			t.Errorf("%s: Programmed %+v", step, p)
		}
		if a := listenerCondition(t, gw, "https", "Accepted"); a == nil || a.Status != metav1.ConditionTrue {
			t.Errorf("%s: Accepted %+v", step, a)
		}
		for _, l := range gw.Status.Listeners {
			for _, cond := range l.Conditions {
				if strings.Contains(cond.Message, "PRIVATE") || strings.Contains(cond.Message, "CERTIFICATE") {
					t.Errorf("%s: key material in status", step)
				}
			}
		}
	}
	check("missing grant", "RefNotPermitted", false)

	grant := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: "gateways"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{Group: gatewayv1.GroupName, Kind: "Gateway", Namespace: "infra"}},
			To:   []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Secret", Name: ptr(gatewayv1.ObjectName("not-the-one"))}},
		},
	}
	if err := c.Create(ctx, grant); err != nil {
		t.Fatal(err)
	}
	// The watch on grants reaches this Gateway.
	if got := r.allGateways(ctx, grant); !containsRequest(got, "infra", "edge") {
		t.Fatalf("grant mapper: %v", got)
	}
	check("invalid grant", "RefNotPermitted", false)

	update := func(to gatewayv1.ReferenceGrantTo) {
		t.Helper()
		if err := c.Get(ctx, client.ObjectKeyFromObject(grant), grant); err != nil {
			t.Fatal(err)
		}
		grant.Spec.To = []gatewayv1.ReferenceGrantTo{to}
		if err := c.Update(ctx, grant); err != nil {
			t.Fatal(err)
		}
	}
	update(gatewayv1.ReferenceGrantTo{Kind: "Secret", Name: ptr(gatewayv1.ObjectName("shared"))})
	check("specific grant", "ResolvedRefs", true)
	update(gatewayv1.ReferenceGrantTo{Kind: "Secret"})
	check("grant for the namespace", "ResolvedRefs", true)

	if err := c.Delete(ctx, grant); err != nil {
		t.Fatal(err)
	}
	check("grant withdrawn", "RefNotPermitted", false)

	// Same namespace: a missing Secret is an invalid reference.
	gw = getGateway(t, c, "infra", "edge")
	gw.Spec.Listeners[0].TLS.CertificateRefs[0].Namespace = nil
	if err := c.Update(ctx, gw); err != nil {
		t.Fatal(err)
	}
	check("missing Secret", "InvalidCertificateRef", false)
}

func containsRequest(reqs []reconcile.Request, ns, name string) bool {
	for _, r := range reqs {
		if r.Namespace == ns && r.Name == name {
			return true
		}
	}
	return false
}

// GatewayWithAttachedRoutes: two routes with the same match are both
// attached and accepted; a listener whose certificate does not resolve still
// counts the route it admits, whose own backend does not resolve.
func TestAttachedRoutesStatus(t *testing.T) {
	objs := objects()
	twin := objs[4].(*gatewayv1.HTTPRoute).DeepCopy()
	twin.Name, twin.Status = "twin", gatewayv1.HTTPRouteStatus{}
	twin.CreationTimestamp = metav1.NewTime(time.Now().Add(time.Hour))
	r, c, _ := setup(t, append(objs, twin)...)
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	// site, broken and twin.
	if n := attachedRoutes(t, gw, "http"); n != 3 {
		t.Errorf("attached %d", n)
	}
	var got gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "twin"}, &got)
	if len(got.Status.Parents) != 1 || !meta.IsStatusConditionTrue(got.Status.Parents[0].Conditions, "Accepted") {
		t.Errorf("twin %+v", got.Status.Parents)
	}

	from := gatewayv1.NamespacesFromAll
	objs = objects()
	objs[2].(*gatewayv1.Gateway).Spec.Listeners = []gatewayv1.Listener{{
		Name: "tls", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		TLS:           &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "nope"}}},
	}}
	r, c, _ = setup(t, objs...)
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	if n := attachedRoutes(t, gw, "tls"); n != 2 {
		t.Errorf("unresolved listener attached %d", n)
	}
	if rr := listenerCondition(t, gw, "tls", "ResolvedRefs"); rr.Status != metav1.ConditionFalse || rr.Reason != "InvalidCertificateRef" {
		t.Errorf("ResolvedRefs %+v", rr)
	}
	if p := listenerCondition(t, gw, "tls", "Programmed"); p.Status != metav1.ConditionFalse || p.Reason != "Invalid" {
		t.Errorf("Programmed %+v", p)
	}
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "broken"}, &got)
	if len(got.Status.Parents) != 1 || !meta.IsStatusConditionTrue(got.Status.Parents[0].Conditions, "Accepted") {
		t.Fatalf("broken %+v", got.Status.Parents)
	}
	if rr := meta.FindStatusCondition(got.Status.Parents[0].Conditions, "ResolvedRefs"); rr == nil || rr.Status != metav1.ConditionFalse || rr.Reason != "BackendNotFound" {
		t.Errorf("broken references %+v", rr)
	}
}

// One entry per parent reference, each with its own reason; a reference to
// another controller's Gateway is left alone.
func TestRouteStatusPerParentReference(t *testing.T) {
	objs := objects()
	same := gatewayv1.NamespacesFromSame
	objs[2].(*gatewayv1.Gateway).Spec.Listeners = append(objs[2].(*gatewayv1.Gateway).Spec.Listeners,
		gatewayv1.Listener{Name: "internal", Port: 81, Protocol: gatewayv1.HTTPProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &same}}},
		gatewayv1.Listener{Name: "named", Port: 82, Protocol: gatewayv1.HTTPProtocolType, Hostname: ptr(gatewayv1.Hostname("shop.example.com")),
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: ptr(gatewayv1.NamespacesFromAll)}}},
	)
	site := objs[4].(*gatewayv1.HTTPRoute)
	section := func(s string) gatewayv1.ParentReference {
		return gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge", SectionName: ptr(gatewayv1.SectionName(s))}
	}
	site.Spec.Hostnames = []gatewayv1.Hostname{"blog.example.com"}
	site.Spec.ParentRefs = []gatewayv1.ParentReference{section("http"), section("nope"), section("internal"), section("named"),
		{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "foreign"}}
	r, c, _ := setup(t, objs...)
	reconcileGateway(t, r, "infra", "edge")
	var got gatewayv1.HTTPRoute
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "site"}, &got)
	want := map[string]string{"http": "Accepted", "nope": "NoMatchingParent", "internal": "NotAllowedByListeners", "named": "NoMatchingListenerHostname"}
	seen := 0
	for _, p := range got.Status.Parents {
		if p.ControllerName != ControllerName {
			continue
		}
		seen++
		if p.ParentRef.Name == "foreign" {
			t.Errorf("an entry for another controller's Gateway: %+v", p)
			continue
		}
		s := string(*p.ParentRef.SectionName)
		a := meta.FindStatusCondition(p.Conditions, "Accepted")
		if a == nil || a.Reason != want[s] || (a.Status == metav1.ConditionTrue) != (want[s] == "Accepted") {
			t.Errorf("%s: %+v", s, a)
		}
		// Written on every reference, accepted or not: the backend exists.
		if rr := meta.FindStatusCondition(p.Conditions, "ResolvedRefs"); rr == nil || rr.Status != metav1.ConditionTrue {
			t.Errorf("%s: ResolvedRefs %+v", s, rr)
		}
	}
	if seen != 4 {
		t.Errorf("%d entries: %+v", seen, got.Status.Parents)
	}
}

// GatewayListenerUnsupportedProtocol: some listeners not accepted, the
// Gateway is accepted with ListenersNotValid; none accepted, it is not, no
// proxies are made, and those already there stay with their addresses.
func TestGatewayWithInvalidListeners(t *testing.T) {
	objs := objects()
	tcp := gatewayv1.Listener{Name: "tcp", Port: 5432, Protocol: gatewayv1.TCPProtocolType}
	edge := objs[2].(*gatewayv1.Gateway)
	edge.Spec.Listeners = append(edge.Spec.Listeners, tcp)
	only := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "only-tcp", Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{tcp}}}
	other := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "other", Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}}}
	r, c := provisioning(t, 8, append(objs, only, other)...)
	ctx := context.Background()
	for _, n := range []string{"edge", "only-tcp", "other"} {
		reconcileGateway(t, r, "infra", n)
	}
	gw := getGateway(t, c, "infra", "edge")
	if a := condition(gw, gatewayv1.GatewayConditionAccepted); a.Status != metav1.ConditionTrue || a.Reason != "ListenersNotValid" {
		t.Errorf("some invalid: %+v", a)
	}
	if a := listenerCondition(t, gw, "tcp", "Accepted"); a.Status != metav1.ConditionFalse || a.Reason != "UnsupportedProtocol" {
		t.Errorf("tcp listener %+v", a)
	}
	gw = getGateway(t, c, "infra", "only-tcp")
	if a := condition(gw, gatewayv1.GatewayConditionAccepted); a.Status != metav1.ConditionFalse || a.Reason != "ListenersNotValid" {
		t.Errorf("none valid: %+v", a)
	}
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse || p.Reason != "Invalid" {
		t.Errorf("none valid, programmed: %+v", p)
	}
	if err := c.Get(ctx, proxyKey("infra", "only-tcp"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("proxies for a Gateway with no listener: %v", err)
	}

	// edge, served, gets an address; then all its listeners turn invalid.
	key := proxyKey("infra", "edge")
	var svc corev1.Service
	if err := c.Get(ctx, key, &svc); err != nil {
		t.Fatal(err)
	}
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}}
	if err := c.Status().Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	gw.Spec.Listeners = []gatewayv1.Listener{tcp}
	if err := c.Update(ctx, gw); err != nil {
		t.Fatal(err)
	}
	// Deleting another Gateway meanwhile: its proxies still go.
	if err := c.Delete(ctx, getGateway(t, c, "infra", "other")); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse || p.Reason != "Invalid" || !strings.Contains(p.Message, "no listener") {
		t.Errorf("frozen: %+v", p)
	}
	if len(gw.Status.Addresses) != 1 || gw.Status.Addresses[0].Value != "192.0.2.10" {
		t.Errorf("addresses emptied: %+v", gw.Status.Addresses)
	}
	if err := c.Get(ctx, key, &svc); err != nil || len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Port != 80 {
		t.Errorf("the Service changed: %v %+v", err, svc.Spec.Ports)
	}
	if err := c.Get(ctx, key, &appsv1.Deployment{}); err != nil {
		t.Errorf("the proxies were removed: %v", err)
	}
	// Nor their configuration: an empty listener set is valid, but not
	// what a Gateway with no accepted listener is given.
	if snap := r.Store.Get("infra.edge"); snap == nil || len(snap.Resources.Listeners) != 1 {
		t.Errorf("the last configuration was replaced: %v", snap)
	}
	if err := c.Get(ctx, proxyKey("infra", "other"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("a deleted Gateway's proxies were kept: %v", err)
	}
}

// A Gateway that cannot have proxies (here its namespace and name are too
// long for the gateway its proxies claim) still gets its whole status, every
// condition at the current generation: GatewayStatusMustHaveListeners asks
// for that.
func TestGatewayWithoutProxiesGetsWholeStatus(t *testing.T) {
	g63 := strings.Repeat("g", 63)
	long := g63 + "." + g63 + "." + g63 + "." + strings.Repeat("g", 59)
	from := gatewayv1.NamespacesFromSame
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: long, Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
			Name: "tls", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
			TLS:           &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "nope"}}},
		}}}}
	rt := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "unresolved", Generation: 1},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(long)}}},
			Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
				Name: "missing", Port: ptr(int32(80)),
			}}}}}},
		},
	}
	r, c := provisioning(t, 4, append(objects(), gw, rt)...)
	ctx := context.Background()
	// It cannot be served (no proxy can claim so long a name), so nothing
	// of it is built (the quota batch): its status says why, with no
	// listeners of its own.
	check := func(step string) {
		t.Helper()
		reconcileGateway(t, r, "infra", long)
		got := getGateway(t, c, "infra", long)
		if len(got.Status.Listeners) != 0 {
			t.Fatalf("%s: listeners %+v", step, got.Status.Listeners)
		}
		for _, ct := range []gatewayv1.GatewayConditionType{gatewayv1.GatewayConditionAccepted, gatewayv1.GatewayConditionProgrammed} {
			if p := condition(got, ct); p == nil || p.Status != metav1.ConditionFalse || !strings.Contains(p.Message, "characters") {
				t.Errorf("%s: %s %+v", step, ct, p)
			}
		}
		for _, cond := range got.Status.Conditions {
			if cond.ObservedGeneration != got.Generation {
				t.Errorf("%s: gateway %s at generation %d of %d", step, cond.Type, cond.ObservedGeneration, got.Generation)
			}
		}
		if r.Store.Get(storeKey("infra", long)) != nil {
			t.Errorf("%s: built", step)
		}
	}
	check("first")
	got := getGateway(t, c, "infra", long)
	got.Generation = 2
	got.Spec.Listeners[0].Hostname = ptr(gatewayv1.Hostname("shop.example.com"))
	if err := c.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if g := getGateway(t, c, "infra", long); g.Generation != 2 {
		t.Fatalf("the fake client kept generation %d", g.Generation)
	}
	check("after a change")
	if err := c.Get(ctx, proxyKey("infra", long), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("proxies for a name too long: %v", err)
	}
}

// With the class in dispute: the whole status, the Gateway being built.
// Out of quota: not built at all (the quota batch), and said so.
func TestGatewayHeldBackGetsWholeStatus(t *testing.T) {
	for _, held := range []string{"quota", "conflict"} {
		max := 4
		if held == "quota" {
			max = 0
		}
		r, c := provisioning(t, max, objects()...)
		if held == "conflict" {
			r.ClassConflict = func(string) string { return "other-ns" }
		}
		reconcileGateway(t, r, "infra", "edge")
		gw := getGateway(t, c, "infra", "edge")
		if held == "quota" {
			if a := condition(gw, gatewayv1.GatewayConditionAccepted); a == nil || a.Reason != "OverQuota" || len(gw.Status.Listeners) != 0 {
				t.Errorf("quota: Accepted %+v, listeners %+v", a, gw.Status.Listeners)
			}
		} else if len(gw.Status.Listeners) != 1 || gw.Status.Listeners[0].AttachedRoutes != 2 || len(gw.Status.Listeners[0].Conditions) != 4 {
			t.Errorf("%s: listeners %+v", held, gw.Status.Listeners)
		}
		if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p == nil || p.Status != metav1.ConditionFalse {
			t.Errorf("%s: Programmed %+v", held, p)
		}
		for _, cond := range gw.Status.Conditions {
			if cond.ObservedGeneration != gw.Generation {
				t.Errorf("%s: %s at generation %d of %d", held, cond.Type, cond.ObservedGeneration, gw.Generation)
			}
		}
	}
}

// HTTPRouteInvalidCrossNamespaceParentRef: a route refused by a listener
// taking its own namespace only still says whether its backends resolve,
// and is not attached.
func TestRefusedRouteStillHasResolvedRefs(t *testing.T) {
	objs := objects()
	same := gatewayv1.NamespacesFromSame
	objs[2].(*gatewayv1.Gateway).Spec.Listeners[0].AllowedRoutes.Namespaces.From = &same
	r, c, _ := setup(t, objs...)
	reconcileGateway(t, r, "infra", "edge")
	for name, want := range map[string]string{"site": "ResolvedRefs", "broken": "BackendNotFound"} {
		var got gatewayv1.HTTPRoute
		_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &got)
		var ours *gatewayv1.RouteParentStatus
		for i := range got.Status.Parents {
			if got.Status.Parents[i].ControllerName == ControllerName {
				ours = &got.Status.Parents[i]
			}
		}
		if ours == nil {
			t.Fatalf("%s: no entry", name)
		}
		if a := meta.FindStatusCondition(ours.Conditions, "Accepted"); a == nil || a.Status != metav1.ConditionFalse || a.Reason != "NotAllowedByListeners" {
			t.Errorf("%s: Accepted %+v", name, a)
		}
		if rr := meta.FindStatusCondition(ours.Conditions, "ResolvedRefs"); rr == nil || rr.Reason != want || (rr.Status == metav1.ConditionTrue) != (want == "ResolvedRefs") {
			t.Errorf("%s: ResolvedRefs %+v", name, rr)
		}
	}
	if n := attachedRoutes(t, getGateway(t, c, "infra", "edge"), "http"); n != 0 {
		t.Errorf("attached %d", n)
	}
}

// TLS and TCP listeners that no route attaches to are accepted and
// programmed: the Gateway is served with no listener on those ports, and the
// routes that do not fit say why (TLSRouteInvalidNoMatchingListener and
// friends in the conformance suite).
func TestL4ListenersWithoutRoutesAreProgrammed(t *testing.T) {
	passthrough := gatewayv1.TLSModePassthrough
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "l4", Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{
			{Name: "tls", Port: 443, Protocol: gatewayv1.TLSProtocolType, Hostname: ptr(gatewayv1.Hostname("a.example.com")), TLS: &gatewayv1.ListenerTLSConfig{Mode: &passthrough}},
			{Name: "tcp", Port: 9000, Protocol: gatewayv1.TCPProtocolType},
		}}}
	route := &gatewayv1.TLSRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "other-host", Generation: 1}}
	route.Spec.ParentRefs = []gatewayv1.ParentReference{{Name: "l4", SectionName: ptr(gatewayv1.SectionName("tls"))}}
	route.Spec.Hostnames = []gatewayv1.Hostname{"b.example.com"}
	route.Spec.Rules = []gatewayv1.TLSRouteRule{{BackendRefs: []gatewayv1.BackendRef{{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "web", Port: ptr(int32(443))}}}}}
	r, c := l4Setup(t, append(objects(), gw, route)...)
	reconcileGateway(t, r, "infra", "l4")

	got := getGateway(t, c, "infra", "l4")
	for _, typ := range []string{"Accepted", "Programmed"} {
		if cond := condition(got, gatewayv1.GatewayConditionType(typ)); cond == nil || cond.Status != metav1.ConditionTrue {
			t.Errorf("%s: %+v", typ, cond)
		}
		for _, l := range []string{"tls", "tcp"} {
			if cond := listenerCondition(t, got, l, typ); cond == nil || cond.Status != metav1.ConditionTrue {
				t.Errorf("listener %s %s: %+v", l, typ, cond)
			}
		}
	}
	if n := attachedRoutes(t, got, "tls"); n != 0 {
		t.Errorf("%d attached routes", n)
	}
	snap := r.Store.Get("infra.l4")
	if snap == nil || len(snap.Resources.Listeners) != 0 {
		t.Fatalf("snapshot %v", snap)
	}
	var tr gatewayv1.TLSRoute
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "other-host"}, &tr); err != nil {
		t.Fatal(err)
	}
	if len(tr.Status.Parents) != 1 {
		t.Fatalf("%+v", tr.Status.Parents)
	}
	if a := meta.FindStatusCondition(tr.Status.Parents[0].Conditions, "Accepted"); a == nil || a.Status != metav1.ConditionFalse || a.Reason != string(gatewayv1.RouteReasonNoMatchingListenerHostname) {
		t.Errorf("route: %+v", a)
	}
}

// A Gateway left with no listener to serve for any other reason than L4
// listeners waiting for routes keeps the configuration its proxies have: an
// HTTPS listener whose certificate is missing is accepted (only its
// references are unresolved) but not served, and an empty configuration
// would take the whole site down.
func TestUnservedListenersKeepThePreviousConfiguration(t *testing.T) {
	https := gatewayv1.Listener{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
		TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "gone"}}}}
	tcp := gatewayv1.Listener{Name: "tcp", Port: 9000, Protocol: gatewayv1.TCPProtocolType}
	for name, listeners := range map[string][]gatewayv1.Listener{
		"https without its secret":           {https},
		"https without its secret, idle tcp": {https, tcp},
	} {
		t.Run(name, func(t *testing.T) {
			r, c := l4Setup(t, objects()...)
			reconcileGateway(t, r, "infra", "edge")
			good := r.Store.Get("infra.edge")
			if good == nil || len(good.Resources.Listeners) != 1 {
				t.Fatalf("first snapshot %v", good)
			}
			gw := getGateway(t, c, "infra", "edge")
			gw.Spec.Listeners = listeners
			if err := c.Update(context.Background(), gw); err != nil {
				t.Fatal(err)
			}
			reconcileGateway(t, r, "infra", "edge")
			if r.Store.Get("infra.edge") != good {
				t.Error("the previous configuration was replaced")
			}
			gw = getGateway(t, c, "infra", "edge")
			if a := listenerCondition(t, gw, "https", "Accepted"); a == nil || a.Status != metav1.ConditionTrue {
				t.Errorf("https accepted: %+v", a)
			}
			if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p == nil || p.Status != metav1.ConditionFalse || !strings.Contains(p.Message, "can be served") {
				t.Errorf("programmed: %+v", p)
			}
		})
	}
}
