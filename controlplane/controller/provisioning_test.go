package controller

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

const proxyDefaults = `{
  "release": "mxwaf", "namePrefix": "mxwaf-gw",
  "images": {"gateway": "mxwaf-gateway:0.1.0", "controlplane": "mxwaf-controlplane:0.1.0", "pullPolicy": "IfNotPresent"},
  "replicas": 2, "concurrency": 0, "maxConnections": 0, "memoryGuard": false,
  "resources": {}, "service": {"type": "LoadBalancer"}, "metrics": {"enabled": true, "port": 19001},
  "podDisruptionBudget": true, "gracefulShutdown": {"delaySeconds": 10, "drainSeconds": 20},
  "xds": {"host": "mxwaf-controlplane.mxwaf-system.svc", "port": 18000, "issuerRef": {"name": "ca", "kind": "Issuer", "group": "cert-manager.io"},
    "duration": "2160h", "renewBefore": "360h"},
  "openapiConfigMaps": [],
  "events": {"socket": "", "kafka": {"enabled": false, "brokers": "", "topic": "", "plaintext": false,
    "tls": {"secretName": "", "serverName": "", "clientCertificate": false}, "sasl": {"mechanism": "", "secretName": ""}},
    "store": {"enabled": false, "url": "", "all": false}, "maxBuffered": 1, "maxBufferedBytes": 65507, "deliveryTimeout": "2m",
    "metricsPort": 9102, "maxDatagramQueue": 0, "resources": {}}
}`

// provisioning is setup with a provisioner over the same fake cluster.
func provisioning(t *testing.T, max int, objs ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.AddToScheme, v1alpha1.AddToScheme, provision.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithStatusSubresource(&gatewayv1.GatewayClass{}, &gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{}, &v1alpha1.WAFPolicy{}, &v1alpha1.AccessPolicy{}, &appsv1.Deployment{}, &corev1.Service{}).Build()
	d, err := provision.Parse([]byte(proxyDefaults))
	if err != nil {
		t.Fatal(err)
	}
	r := &Reconciler{
		Client: c, Store: snapshot.NewStore(), GRPCRoutes: true,
		Rules:       []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf", SHA256: strings.Repeat("ab", 32)}},
		Provisioner: &provision.Provisioner{Config: provision.Config{Defaults: d, Namespace: "mxwaf-system"}, MaxGateways: max, Client: c, Reader: c, Log: logr.Discard()},
	}
	return r, c
}

func getGateway(t *testing.T, c client.Client, ns, name string) *gatewayv1.Gateway {
	t.Helper()
	var gw gatewayv1.Gateway
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, &gw); err != nil {
		t.Fatal(err)
	}
	return &gw
}

func condition(gw *gatewayv1.Gateway, t gatewayv1.GatewayConditionType) *metav1.Condition {
	return meta.FindStatusCondition(gw.Status.Conditions, string(t))
}

func proxyKey(ns, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: "mxwaf-system", Name: provision.ObjectName("mxwaf-gw", ns, name)}
}

// A namespace and name longer than a common name may be still get proxies:
// the certificate names the hash, the proxies claim namespace.name.
func TestLongGatewayGetsProxies(t *testing.T) {
	long := strings.Repeat("g", 40) + "." + strings.Repeat("g", 31)
	if len("infra."+long) != 78 {
		t.Fatal("the key is not 78 long")
	}
	from := gatewayv1.NamespacesFromSame
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: long, Generation: 1},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{
			Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		}}}}
	r, c := provisioning(t, 4, append(objects(), gw)...)
	reconcileGateway(t, r, "infra", long)
	key := proxyKey("infra", long)
	var dep appsv1.Deployment
	if err := c.Get(context.Background(), key, &dep); err != nil {
		t.Fatalf("no Deployment: %v", err)
	}
	var cert provision.Certificate
	if err := c.Get(context.Background(), key, &cert); err != nil || cert.Spec.CommonName != gatewayid.CommonName("infra", long) || len(cert.Spec.CommonName) != 55 {
		t.Fatalf("Certificate %v %+v", err, cert.Spec)
	}
	if !slices.Contains(dep.Spec.Template.Spec.InitContainers[0].Command, "-ads-gateway=infra."+long) {
		t.Errorf("render %v", dep.Spec.Template.Spec.InitContainers[0].Command)
	}
	if !gatewayid.Matches(cert.Spec.CommonName, "infra."+long) {
		t.Error("the certificate is not of the gateway the proxies claim")
	}
}

func TestProvisionedGatewayStatus(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")

	key := proxyKey("infra", "edge")
	var dep appsv1.Deployment
	var svc corev1.Service
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatalf("no Deployment: %v", err)
	}
	if err := c.Get(ctx, key, &svc); err != nil || len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Port != 80 {
		t.Fatalf("Service %v %+v", err, svc.Spec.Ports)
	}
	var cert provision.Certificate
	if err := c.Get(ctx, key, &cert); err != nil || cert.Spec.CommonName != gatewayid.CommonName("infra", "edge") {
		t.Fatalf("Certificate %v %+v", err, cert.Spec)
	}
	gw := getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse || p.Reason != string(gatewayv1.GatewayReasonAddressNotAssigned) {
		t.Errorf("before an address: %+v", p)
	}
	if len(gw.Status.Listeners) != 1 {
		t.Fatalf("listeners %+v", gw.Status.Listeners)
	}
	l := gw.Status.Listeners[0]
	if l.Name != "http" || l.AttachedRoutes != 2 || len(l.SupportedKinds) != 2 || *l.SupportedKinds[0].Group != gatewayv1.GroupName ||
		!meta.IsStatusConditionTrue(l.Conditions, "Accepted") || !meta.IsStatusConditionTrue(l.Conditions, "ResolvedRefs") ||
		!meta.IsStatusConditionFalse(l.Conditions, "Conflicted") || !meta.IsStatusConditionFalse(l.Conditions, "Programmed") {
		t.Errorf("listener %+v", l)
	}

	// An address, but no ready proxy.
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}}
	if err := c.Status().Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionUnknown || len(gw.Status.Addresses) != 1 || gw.Status.Addresses[0].Value != "192.0.2.10" {
		t.Errorf("before a ready proxy: %+v %v", p, gw.Status.Addresses)
	}

	dep.Status.ReadyReplicas = 1
	if err := c.Status().Update(ctx, &dep); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw = getGateway(t, c, "infra", "edge")
	if !meta.IsStatusConditionTrue(gw.Status.Conditions, "Programmed") || !meta.IsStatusConditionTrue(gw.Status.Listeners[0].Conditions, "Programmed") {
		t.Errorf("ready: %+v %+v", gw.Status.Conditions, gw.Status.Listeners)
	}

	// Gone: its proxies go, and the Secret stays (none was made here).
	if err := c.Delete(ctx, gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	for _, o := range []client.Object{&appsv1.Deployment{}, &corev1.Service{}, &provision.Certificate{}} {
		if err := c.Get(ctx, key, o); !apierrors.IsNotFound(err) {
			t.Errorf("%T of a deleted Gateway: %v", o, err)
		}
	}
}

func TestProvisioningQuotaAndAddresses(t *testing.T) {
	objs := objects()
	old := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, o := range objs {
		if gw, ok := o.(*gatewayv1.Gateway); ok && gw.Name == "edge" {
			gw.CreationTimestamp = old
		}
	}
	listeners := []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}
	hostname := gatewayv1.HostnameAddressType
	newer := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", CreationTimestamp: metav1.NewTime(old.Add(time.Hour))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: listeners}}
	static := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "static", CreationTimestamp: metav1.NewTime(old.Add(-time.Hour))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: listeners, Addresses: []gatewayv1.GatewaySpecAddress{{Type: &hostname, Value: "gw.example.com"}}}}
	r, c := provisioning(t, 1, append(objs, newer, static)...)
	ctx := context.Background()
	for _, n := range []string{"edge", "second", "static"} {
		reconcileGateway(t, r, "infra", n)
	}
	if err := c.Get(ctx, proxyKey("infra", "edge"), &appsv1.Deployment{}); err != nil {
		t.Errorf("the oldest Gateway has no proxies: %v", err)
	}
	gw := getGateway(t, c, "infra", "second")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse || p.Reason != string(gatewayv1.GatewayReasonNoResources) || !strings.Contains(p.Message, "--max-gateways") {
		t.Errorf("over quota: %+v", p)
	}
	if err := c.Get(ctx, proxyKey("infra", "second"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("a Gateway over quota got proxies: %v", err)
	}
	// An address of a type not supported: refused as a whole, and it takes
	// no place.
	gw = getGateway(t, c, "infra", "static")
	if a := condition(gw, gatewayv1.GatewayConditionAccepted); a.Status != metav1.ConditionFalse || a.Reason != string(gatewayv1.GatewayReasonUnsupportedAddress) {
		t.Errorf("addresses: %+v", a)
	}
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse {
		t.Errorf("addresses programmed: %+v", p)
	}
	if err := c.Get(ctx, proxyKey("infra", "static"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Error("a Gateway with static addresses got proxies")
	}

	// The oldest goes: the next one is let in, and told so when reconciled.
	var queued []types.NamespacedName
	r.enqueue = func(nn types.NamespacedName) { queued = append(queued, nn) }
	if err := c.Delete(ctx, getGateway(t, c, "infra", "edge")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 || queued[0].Name != "second" {
		t.Errorf("queued %v", queued)
	}
	reconcileGateway(t, r, "infra", "second")
	if err := c.Get(ctx, proxyKey("infra", "second"), &appsv1.Deployment{}); err != nil {
		t.Errorf("the next Gateway got no proxies: %v", err)
	}
}

func TestReservedListenerPortAndInfrastructure(t *testing.T) {
	objs := objects()
	for _, o := range objs {
		if gw, ok := o.(*gatewayv1.Gateway); ok && gw.Name == "edge" {
			gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{Name: "stats", Port: 19001, Protocol: gatewayv1.HTTPProtocolType})
			gw.Spec.Infrastructure = &gatewayv1.GatewayInfrastructure{Labels: map[gatewayv1.LabelKey]gatewayv1.LabelValue{"team": "a"}}
		}
	}
	r, c := provisioning(t, 4, objs...)
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	// One listener of two is not accepted: the Gateway is, with the reason
	// Gateway API has for it; the listener's own problem is in its status.
	if a := condition(gw, gatewayv1.GatewayConditionAccepted); a.Status != metav1.ConditionTrue || a.Reason != string(gatewayv1.GatewayReasonListenersNotValid) ||
		!strings.Contains(a.Message, "spec.infrastructure is not supported") || strings.Contains(a.Message, "19001") {
		t.Errorf("accepted %+v", a)
	}
	var stats *gatewayv1.ListenerStatus
	for i := range gw.Status.Listeners {
		if gw.Status.Listeners[i].Name == "stats" {
			stats = &gw.Status.Listeners[i]
		}
	}
	if stats == nil {
		t.Fatal("no status for the listener")
	}
	if c := meta.FindStatusCondition(stats.Conditions, "Accepted"); c.Status != metav1.ConditionFalse || c.Reason != string(gatewayv1.ListenerReasonPortUnavailable) {
		t.Errorf("reserved port %+v", c)
	}
	var svc corev1.Service
	if err := c.Get(context.Background(), proxyKey("infra", "edge"), &svc); err != nil || len(svc.Spec.Ports) != 1 {
		t.Errorf("the reserved port is in the Service: %v %+v", err, svc.Spec.Ports)
	}
}

// The CRD's default status carries 1970 as the time, which SetStatusCondition
// keeps while the status stays Unknown.
func TestPlaceholderTransitionTimeIsReplaced(t *testing.T) {
	objs := objects()
	for _, o := range objs {
		if gw, ok := o.(*gatewayv1.Gateway); ok && gw.Name == "edge" {
			gw.Status.Conditions = []metav1.Condition{{Type: "Programmed", Status: metav1.ConditionUnknown, Reason: "Pending", LastTransitionTime: metav1.NewTime(time.Unix(0, 0))}}
		}
	}
	r, c, _ := setup(t, objs...)
	// No proxy connected: Programmed stays Unknown.
	r.Standing = func(string) xds.Standing { return xds.Standing{} }
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionUnknown {
		t.Fatalf("%+v", p)
	}
	for _, cond := range gw.Status.Conditions {
		if cond.LastTransitionTime.Time.Before(epoch) {
			t.Errorf("%s at %v", cond.Type, cond.LastTransitionTime)
		}
	}
}

func TestGuardWritesSupportedFeatures(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	g := &Guard{Client: c, Namespace: "mxwaf", Now: time.Now, Log: slog.Default(), Features: []gatewayv1.SupportedFeature{{Name: "HTTPRouteMethodMatching"}, {Name: "Gateway"}}}
	if err := g.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	var gc gatewayv1.GatewayClass
	if err := r.Client.Get(context.Background(), types.NamespacedName{Name: "mxwaf"}, &gc); err != nil {
		t.Fatal(err)
	}
	if f := gc.Status.SupportedFeatures; len(f) != 2 || f[0].Name != "Gateway" || f[1].Name != "HTTPRouteMethodMatching" {
		t.Errorf("features %v", f)
	}
	for i := 1; i < len(SupportedFeatures); i++ {
		if SupportedFeatures[i-1].Name >= SupportedFeatures[i].Name {
			t.Error("SupportedFeatures is not sorted")
		}
	}
	// WebSocket is claimed only while the installation takes it.
	has := func(fs []gatewayv1.SupportedFeature) bool {
		return slices.ContainsFunc(fs, func(f gatewayv1.SupportedFeature) bool { return f.Name == "HTTPRouteBackendProtocolWebSocket" })
	}
	if !has(Features(false, Optional{})) || has(Features(true, Optional{})) || len(Features(true, Optional{})) != len(SupportedFeatures)-1 || !has(SupportedFeatures) {
		t.Errorf("features with WebSocket off %v", Features(true, Optional{}))
	}
	// The optional ones only when served; termination of TLS listeners never.
	names := func(fs []gatewayv1.SupportedFeature) []string {
		var out []string
		for _, f := range fs {
			out = append(out, string(f.Name))
		}
		return out
	}
	all := names(Features(false, Optional{GRPCRoute: true, TLSRoute: true, TCPRoute: true, BackendTLSPolicy: true}))
	for _, want := range []string{"GRPCRoute", "TLSRoute", "TCPRoute", "BackendTLSPolicy", "BackendTLSPolicySANValidation"} {
		if !slices.Contains(all, want) || slices.Contains(names(Features(false, Optional{})), want) {
			t.Errorf("%s: %v", want, all)
		}
	}
	if slices.Contains(all, "TLSRouteModeTerminate") || slices.Contains(all, "TLSRouteModeMixed") {
		t.Error("TLS termination on TLS listeners claimed")
	}
}

// A Gateway refused as a whole keeps its previous configuration, and its
// proxies keep their ports.
func TestUnconvertedGatewayKeepsItsService(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	gw.Spec.TLS = &gatewayv1.GatewayTLSConfig{}
	if err := c.Update(ctx, gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil || len(svc.Spec.Ports) != 1 {
		t.Errorf("the Service lost its ports: %v %+v", err, svc.Spec.Ports)
	}
	if gw := getGateway(t, c, "infra", "edge"); len(gw.Status.Listeners) != 1 {
		t.Errorf("listener status dropped: %+v", gw.Status.Listeners)
	}
}

// Another control plane claims the class: neither makes nor removes proxies,
// and says so in words both write alike.
func TestClassConflictFreezesProvisioning(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	ctx := context.Background()
	reconcileGateway(t, r, "infra", "edge")
	key := proxyKey("infra", "edge")
	var dep appsv1.Deployment
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	r.ClassConflict = func(class string) string {
		if class == "mxwaf" {
			return "other-ns"
		}
		return ""
	}
	// A change that would roll the pods is not made.
	r.Provisioner.Defaults.Replicas = 3
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(ctx, key, &dep); err != nil || *dep.Spec.Replicas != 2 {
		t.Errorf("proxies changed during a conflict: %v %v", err, dep.Spec.Replicas)
	}
	gw := getGateway(t, c, "infra", "edge")
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Status != metav1.ConditionFalse || !strings.Contains(p.Message, "two control planes") || strings.Contains(p.Message, "other-ns") {
		t.Errorf("%+v", p)
	}
	// Deleted meanwhile: its proxies stay, for the class it was of is in dispute.
	if err := c.Delete(ctx, gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(ctx, key, &appsv1.Deployment{}); err != nil {
		t.Errorf("collected during a conflict: %v", err)
	}
}

func TestPerNamespaceQuotaStatus(t *testing.T) {
	objs := objects()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	listeners := []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}
	for _, o := range objs {
		if gw, ok := o.(*gatewayv1.Gateway); ok && gw.Name == "edge" {
			gw.CreationTimestamp = metav1.NewTime(t0)
		}
	}
	second := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "second", CreationTimestamp: metav1.NewTime(t0.Add(time.Minute))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: listeners}}
	other := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "own", CreationTimestamp: metav1.NewTime(t0.Add(time.Hour))},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: listeners}}
	r, c := provisioning(t, 2, append(objs, second, other)...)
	r.Provisioner.MaxPerNamespace = 1
	for _, gw := range [][2]string{{"infra", "edge"}, {"infra", "second"}, {"shop", "own"}} {
		reconcileGateway(t, r, gw[0], gw[1])
	}
	p := condition(getGateway(t, c, "infra", "second"), gatewayv1.GatewayConditionProgrammed)
	if p.Status != metav1.ConditionFalse || p.Reason != string(gatewayv1.GatewayReasonNoResources) || !strings.Contains(p.Message, "--max-gateways-per-namespace") {
		t.Errorf("%+v", p)
	}
	// infra's second takes no place: shop's Gateway, newer, still gets proxies.
	if err := c.Get(context.Background(), proxyKey("shop", "own"), &appsv1.Deployment{}); err != nil {
		t.Errorf("another namespace was crowded out: %v", err)
	}
}

type forbiddenReader struct{ client.Reader }

func (forbiddenReader) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewForbidden(corev1.Resource("configmaps"), key.Name, nil)
}

func TestForbiddenDefinitionInStatus(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	r.Provisioner.Defaults.OpenAPIConfigMaps = []string{"shop-api"}
	r.Provisioner.Reader = forbiddenReader{c}
	reconcileGateway(t, r, "infra", "edge")
	a := condition(getGateway(t, c, "infra", "edge"), gatewayv1.GatewayConditionAccepted)
	if !strings.Contains(a.Message, "1 listed ConfigMaps cannot be read") || strings.Contains(a.Message, "shop-api") {
		t.Errorf("%+v", a)
	}
}

// A follower makes no proxies and comes back only at its resync; becoming
// leader looks at every Gateway at once.
func TestElectionLooksAtEveryGateway(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	ctx := context.Background()
	elected := make(chan struct{})
	r.IsLeader = func() bool {
		select {
		case <-elected:
			return true
		default:
			return false
		}
	}
	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	if err != nil || res.RequeueAfter != resyncWhileFollower {
		t.Fatalf("follower: %+v %v", res, err)
	}
	if err := c.Get(ctx, proxyKey("infra", "edge"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a follower made proxies: %v", err)
	}

	events := electionEvents(elected)
	select {
	case ev := <-events:
		t.Fatalf("an event before the election: %+v", ev)
	case <-time.After(20 * time.Millisecond):
	}
	close(elected)
	var reqs []reconcile.Request
	select {
	case ev := <-events:
		reqs = r.allGateways(ctx, ev.Object)
	case <-time.After(time.Second):
		t.Fatal("no event on election")
	}
	var gws gatewayv1.GatewayList
	if err := c.List(ctx, &gws); err != nil {
		t.Fatal(err)
	}
	if len(reqs) == 0 || len(reqs) != len(gws.Items) {
		t.Fatalf("election asked for %v of %d Gateways", reqs, len(gws.Items))
	}
	for _, req := range reqs {
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Get(ctx, proxyKey("infra", "edge"), &appsv1.Deployment{}); err != nil {
		t.Fatalf("no proxies once leader: %v", err)
	}
}

// The installation's operational settings reach every Gateway's
// configuration; nothing of the Gateway decides them.
func TestOperationsReachTheSnapshot(t *testing.T) {
	r, _ := provisioning(t, 4, objects()...)
	r.Provisioner.Defaults.AccessLog.Enabled = true
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get(storeKey("infra", "edge"))
	if snap == nil || snap.Resources == nil || len(snap.Resources.Listeners) == 0 {
		t.Fatalf("no snapshot: %v", snap)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := snap.Resources.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	if len(hcm.AccessLog) != 1 {
		t.Errorf("access log %v", hcm.AccessLog)
	}
}

func tracingOn(r *Reconciler) {
	t := &r.Provisioner.Defaults.Tracing
	t.Enabled, t.SamplingPercent = true, 5
	t.OTLP.Service, t.OTLP.TLS.CAConfigMap = "observability/otel:4317", "otel-ca"
}

func gatewayMessages(gw *gatewayv1.Gateway) string {
	var out []string
	for _, c := range gw.Status.Conditions {
		out = append(out, c.Message)
	}
	return strings.Join(out, " | ")
}

// The collector's CA is read by the control plane and inlined: with the
// ConfigMap there, spans go over TLS to it; missing, no spans, the Gateway's
// status says so, and the rest of its configuration is delivered as ever.
func TestTracingCAInlined(t *testing.T) {
	r, c := provisioning(t, 4, objects()...)
	tracingOn(r)
	r.Provisioner.Defaults.AccessLog.Enabled = true
	reconcileGateway(t, r, "infra", "edge")
	snap := r.Store.Get(storeKey("infra", "edge"))
	if snap == nil || snap.Resources == nil {
		t.Fatal("configuration held up by the missing CA")
	}
	for _, cl := range snap.Resources.Clusters {
		if strings.HasSuffix(cl.Name, "/.mxwaf-otlp") {
			t.Errorf("collector cluster without a CA: %s", cl.Name)
		}
	}
	if m := gatewayMessages(getGateway(t, c, "infra", "edge")); !strings.Contains(m, "otel-ca does not exist") {
		t.Errorf("status: %s", m)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := snap.Resources.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil || len(hcm.AccessLog) != 1 || hcm.Tracing != nil {
		t.Errorf("access log %v, tracing %v, %v", hcm.AccessLog, hcm.Tracing, err)
	}
	// A ConfigMap without a CA in it: the same.
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "otel-ca"}, Data: map[string]string{"ca.crt": "junk"}}
	if err := c.Create(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if m := gatewayMessages(getGateway(t, c, "infra", "edge")); !strings.Contains(m, "no usable ca.crt") {
		t.Errorf("status: %s", m)
	}
	// A CA: inlined into the collector cluster, and the note goes.
	cm.Data["ca.crt"] = testCA(t)
	if err := c.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	snap = r.Store.Get(storeKey("infra", "edge"))
	found := false
	for _, cl := range snap.Resources.Clusters {
		if strings.HasSuffix(cl.Name, "/.mxwaf-otlp") {
			found = cl.GetTransportSocket() != nil
		}
	}
	if !found {
		t.Error("no collector cluster with TLS")
	}
	if m := gatewayMessages(getGateway(t, c, "infra", "edge")); strings.Contains(m, "tracing:") {
		t.Errorf("status still: %s", m)
	}
}
