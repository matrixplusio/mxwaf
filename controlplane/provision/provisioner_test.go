package provision

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func newProvisioner(t *testing.T, objs ...client.Object) (*Provisioner, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
	return &Provisioner{Config: *config(t), MaxGateways: 2, Client: c, Reader: c, Log: logr.Discard()}, c
}

func TestAdmit(t *testing.T) {
	p, _ := newProvisioner(t)
	t0 := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	adm := p.Admit([]Candidate{
		{Namespace: "b", Name: "late", Created: t0.Add(time.Hour)},
		{Namespace: "b", Name: "tie", Created: t0},
		{Namespace: "a", Name: "tie", Created: t0},
		{Namespace: "a", Name: "bad", Created: t0.Add(-time.Hour), Problem: "spec.addresses"},
	})
	if !adm.Admitted("a/tie") || !adm.Admitted("b/tie") || adm.Admitted("b/late") || adm.Admitted("a/bad") {
		t.Errorf("admission %+v", adm.Rank)
	}
	if adm.Rank["a/tie"] != 0 || adm.Rank["b/late"] != 2 {
		t.Errorf("ranks %v", adm.Rank)
	}
	if _, ok := adm.Rank["a/bad"]; ok {
		t.Error("an ineligible Gateway takes a place")
	}
	if adm.Names[ObjectName("mxwaf-gw", "a", "tie")] != "a/tie" || len(adm.Names) != 2 {
		t.Errorf("names %v", adm.Names)
	}
}

func TestEligibility(t *testing.T) {
	named := func(ns, name string) *gatewayv1.Gateway {
		return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	}
	gw := named("infra", "edge")
	if Eligibility(gw, "infra.edge") != "" {
		t.Error("a plain Gateway refused")
	}
	// Longer than the 63 a common name could hold: the certificate names a
	// hash.
	long := strings.Repeat("g", 40) + "." + strings.Repeat("g", 31)
	if p := Eligibility(named("infra", long), "infra."+long); p != "" {
		t.Errorf("a long name refused: %s", p)
	}
	// An IP address is the class's to allow (AddressProblem); any other
	// type, or a value that is not an address, cannot be served at all.
	gw.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Value: "10.0.0.1"}, {}}
	if p := Eligibility(gw, "infra.edge"); p != "" {
		t.Errorf("an IP address refused: %s", p)
	}
	hostname := gatewayv1.HostnameAddressType
	for _, a := range []gatewayv1.GatewaySpecAddress{{Type: &hostname, Value: "gw.example.com"}, {Value: "gw.example.com"}, {Value: "fe80::1%eth0"}} {
		gw.Spec.Addresses = []gatewayv1.GatewaySpecAddress{a}
		if Eligibility(gw, "infra.edge") == "" {
			t.Errorf("%+v accepted", a)
		}
	}
	// A key shortened to fit, which the proxies could not be checked by, one
	// of another Gateway, and none.
	if Eligibility(named("infra", "edge"), "infra.xabc") == "" || Eligibility(named("infra", "edge"), "infra.other") == "" ||
		Eligibility(named("infra", "edge"), "") == "" {
		t.Error("a key that does not read back as the Gateway accepted")
	}
}

func admitted(p *Provisioner, gs ...Gateway) *Admission {
	var cands []Candidate
	for _, g := range gs {
		cands = append(cands, Candidate{Namespace: g.Namespace, Name: g.Name})
	}
	return p.Admit(cands)
}

func TestEnsureCreatesAndKeeps(t *testing.T) {
	p, c := newProvisioner(t)
	ctx := context.Background()
	g := edge()
	adm := admitted(p, g)
	res, err := p.Ensure(ctx, g, adm)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing ready, and no load balancer yet.
	if res.Problem != "" || res.ReadyReplicas != 0 || len(res.Addresses) != 0 {
		t.Errorf("%+v", res)
	}
	name := ObjectName("mxwaf-gw", "infra", "edge")
	key := types.NamespacedName{Namespace: "mxwaf-system", Name: name}
	var dep appsv1.Deployment
	var svc corev1.Service
	var pdb policyv1.PodDisruptionBudget
	var cert Certificate
	for _, o := range []client.Object{&dep, &svc, &pdb, &cert} {
		if err := c.Get(ctx, key, o); err != nil {
			t.Fatalf("%T: %v", o, err)
		}
		if o.GetAnnotations()[AnnotationSpecHash] == "" {
			t.Errorf("%T has no spec hash", o)
		}
	}
	versions := map[string]string{"dep": dep.ResourceVersion, "svc": svc.ResourceVersion, "cert": cert.ResourceVersion}

	// Again with nothing changed: nothing is written.
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	for _, o := range []client.Object{&dep, &svc, &cert} {
		if err := c.Get(ctx, key, o); err != nil {
			t.Fatal(err)
		}
	}
	if dep.ResourceVersion != versions["dep"] || svc.ResourceVersion != versions["svc"] || cert.ResourceVersion != versions["cert"] {
		t.Error("unchanged objects were written")
	}

	// A new listener port: the Service changes, the pods do not; a node
	// port given by the API server stays.
	svc.Spec.Ports[0].NodePort = 31080
	if err := c.Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	g.Ports = append(g.Ports, Port{Port: 8080})
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &svc); err != nil {
		t.Fatal(err)
	}
	if dep.ResourceVersion != versions["dep"] || len(svc.Spec.Ports) != 3 || svc.Spec.Ports[0].NodePort != 31080 {
		t.Errorf("deployment rewritten or service %+v", svc.Spec.Ports)
	}

	// Session affinity alone: the Service changes, the pods do not (the
	// install's and the class's alike), and back again.
	for _, set := range []func(){
		func() {
			p.Defaults.Service.SessionAffinity, p.Defaults.Service.SessionAffinityTimeoutSeconds = corev1.ServiceAffinityClientIP, 600
		},
		func() {
			ip := corev1.ServiceAffinityNone
			g.Parameters = &Parameters{Service: &ServiceParameters{SessionAffinity: &ip}}
		},
		func() { g.Parameters = nil },
	} {
		set()
		want, _ := g.Parameters.Affinity(p.Defaults.Service.SessionAffinity, p.Defaults.Service.SessionAffinityTimeoutSeconds)
		if _, err := p.Ensure(ctx, g, adm); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, key, &dep); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, key, &svc); err != nil {
			t.Fatal(err)
		}
		if dep.ResourceVersion != versions["dep"] || svc.Spec.SessionAffinity != want {
			t.Errorf("affinity %v: deployment rewritten, or the Service has %v", want, svc.Spec.SessionAffinity)
		}
		if want == corev1.ServiceAffinityClientIP && (svc.Spec.SessionAffinityConfig == nil || *svc.Spec.SessionAffinityConfig.ClientIP.TimeoutSeconds != 600) {
			t.Errorf("timeout: %+v", svc.Spec.SessionAffinityConfig)
		}
	}

	// Ready and addressed.
	dep.Status.ReadyReplicas = 1
	if err := c.Status().Update(ctx, &dep); err != nil {
		t.Fatal(err)
	}
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}, {Hostname: "lb.example.com"}}
	if err := c.Status().Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	res, err = p.Ensure(ctx, g, adm)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReadyReplicas != 1 || len(res.Addresses) != 2 || res.Addresses[0].Value != "192.0.2.10" || *res.Addresses[1].Type != gatewayv1.HostnameAddressType {
		t.Errorf("%+v", res)
	}

	// No accepted listener: no Service. One replica: no PDB.
	g.Ports = nil
	p.Defaults.Replicas = 1
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &svc); !apierrors.IsNotFound(err) {
		t.Errorf("service kept: %v", err)
	}
	if err := c.Get(ctx, key, &pdb); !apierrors.IsNotFound(err) {
		t.Errorf("PDB kept: %v", err)
	}
}

func TestEnsureCollision(t *testing.T) {
	name := ObjectName("mxwaf-gw", "infra", "edge")
	// Someone else's object under the name: never overwritten.
	other := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: name, Labels: map[string]string{"app": "mine"}}}
	p, c := newProvisioner(t, other)
	res, err := p.Ensure(context.Background(), edge(), admitted(p, edge()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Problem == "" || res.Reason != string(gatewayv1.GatewayReasonInvalid) {
		t.Errorf("%+v", res)
	}
	var dep appsv1.Deployment
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(other), &dep); err != nil || dep.Labels["app"] != "mine" || dep.Spec.Template.Spec.Containers != nil {
		t.Errorf("the other object was touched: %v %+v", err, dep.ObjectMeta)
	}
	// Another Gateway's, by annotation.
	theirs := other.DeepCopy()
	theirs.ResourceVersion = ""
	theirs.Labels = map[string]string{LabelManagedBy: ManagedBy}
	theirs.Annotations = map[string]string{AnnotationGatewayRef: "infra/other"}
	p, _ = newProvisioner(t, theirs)
	if res, _ := p.Ensure(context.Background(), edge(), admitted(p, edge())); res.Problem == "" {
		t.Error("another Gateway's object taken over")
	}
}

func TestCollect(t *testing.T) {
	ctx := context.Background()
	p, c := newProvisioner(t)
	keep, gone := edge(), Gateway{Namespace: "shop", Name: "old", Key: "shop.old", Ports: []Port{{Port: 80}}}
	if _, err := p.Ensure(ctx, keep, admitted(p, keep, gone)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Ensure(ctx, gone, admitted(p, keep, gone)); err != nil {
		t.Fatal(err)
	}
	goneName := ObjectName("mxwaf-gw", "shop", "old")
	// cert-manager's Secret of the Certificate, which stays.
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: SecretName(goneName)}, Type: corev1.SecretTypeTLS}
	// Not ours: not labelled, though it carries a reference.
	stranger := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "stranger", Annotations: map[string]string{AnnotationGatewayRef: "shop/old"}}}
	for _, o := range []client.Object{secret, stranger} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	before := testutil.ToFloat64(orphanedSecrets)
	if err := p.Collect(ctx, admitted(p, keep)); err != nil {
		t.Fatal(err)
	}
	for _, o := range []client.Object{&appsv1.Deployment{}, &corev1.Service{}, &policyv1.PodDisruptionBudget{}, &Certificate{}, &networkingv1.NetworkPolicy{}} {
		if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: goneName}, o); !apierrors.IsNotFound(err) {
			t.Errorf("%T of a Gateway gone kept: %v", o, err)
		}
		if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "infra", "edge")}, o); err != nil {
			t.Errorf("%T of an admitted Gateway: %v", o, err)
		}
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(stranger), &appsv1.Deployment{}); err != nil {
		t.Errorf("an object not ours was deleted: %v", err)
	}
	// The Secret is not deleted, only counted.
	if err := c.Get(ctx, client.ObjectKeyFromObject(secret), &corev1.Secret{}); err != nil {
		t.Errorf("the Secret: %v", err)
	}
	if got := testutil.ToFloat64(orphanedSecrets) - before; got != 1 {
		t.Errorf("orphaned secrets counted %v", got)
	}
	// Over quota counts as gone.
	p.MaxGateways = 0
	if err := p.Collect(ctx, admitted(p, keep)); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "infra", "edge")}, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("a Gateway over quota kept its proxies: %v", err)
	}
}

func TestAddresses(t *testing.T) {
	lb := &corev1.Service{Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.96.0.5"}}
	if a := Addresses(lb); len(a) != 0 {
		t.Errorf("a pending load balancer has %v", a)
	}
	cluster := &corev1.Service{Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, ClusterIP: "10.96.0.5", ClusterIPs: []string{"10.96.0.5", "fd00::5"}}}
	if a := Addresses(cluster); len(a) != 2 || a[1].Value != "fd00::5" || *a[0].Type != gatewayv1.IPAddressType {
		t.Errorf("%v", a)
	}
	if a := Addresses(&corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "None"}}); len(a) != 0 {
		t.Errorf("%v", a)
	}
}

// forbidding refuses reads of the named ConfigMaps, as RBAC would.
type forbidding struct {
	client.Reader
	names map[string]bool
}

func (f forbidding) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if f.names[key.Name] {
		return apierrors.NewForbidden(corev1.Resource("configmaps"), key.Name, nil)
	}
	return f.Reader.Get(ctx, key, obj, opts...)
}

func TestDefinitions(t *testing.T) {
	cm := func(name, for_ string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: name, Annotations: map[string]string{DefinitionForAnnotation: for_}}}
	}
	p, c := newProvisioner(t, cm("shop-api", "infra/edge, other/gw"), cm("unlisted", "infra/edge"), cm("denied", "infra/edge"))
	p.Reader = forbidding{Reader: c, names: map[string]bool{"denied": true}}
	p.Defaults.OpenAPIConfigMaps = []string{"shop-api", "missing", "unlisted-not", "denied"}
	before := testutil.ToFloat64(forbiddenDefinitions.WithLabelValues("denied"))
	got, forbidden, err := p.Definitions(context.Background(), "infra", "edge")
	if err != nil || len(got) != 1 || got[0] != "shop-api" || forbidden != 1 {
		t.Errorf("%v %d %v", got, forbidden, err)
	}
	if n := testutil.ToFloat64(forbiddenDefinitions.WithLabelValues("denied")) - before; n != 1 {
		t.Errorf("forbidden reads counted %v", n)
	}
	if got, _, _ := p.Definitions(context.Background(), "infra", "else"); len(got) != 0 {
		t.Errorf("mounted for a Gateway not named: %v", got)
	}
}

func TestAdmitPerNamespace(t *testing.T) {
	p, _ := newProvisioner(t)
	p.MaxGateways, p.MaxPerNamespace = 3, 2
	t0 := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	var cands []Candidate
	for i, n := range []string{"a1", "a2", "a3", "a4"} {
		cands = append(cands, Candidate{Namespace: "greedy", Name: n, Created: t0.Add(time.Duration(i) * time.Minute)})
	}
	cands = append(cands, Candidate{Namespace: "other", Name: "late", Created: t0.Add(time.Hour)})
	adm := p.Admit(cands)
	// Two of greedy's, then other's: greedy's excess takes no place.
	if !adm.Admitted("greedy/a1") || !adm.Admitted("greedy/a2") || adm.Admitted("greedy/a3") || !adm.Admitted("other/late") {
		t.Errorf("rank %v over %v", adm.Rank, adm.OverNamespace)
	}
	if !adm.OverNamespace["greedy/a3"] || !adm.OverNamespace["greedy/a4"] || adm.OverNamespace["other/late"] {
		t.Errorf("over namespace %v", adm.OverNamespace)
	}
	// The same on every pass, whatever the input order.
	slices.Reverse(cands)
	again := p.Admit(cands)
	if !maps.Equal(adm.Rank, again.Rank) || !maps.Equal(adm.OverNamespace, again.OverNamespace) {
		t.Errorf("%v vs %v", adm.Rank, again.Rank)
	}
}

// With another control plane claiming a class, its Gateways' proxies stay,
// and so do those of Gateways gone, which may have been of it.
func TestCollectLeavesFrozenAlone(t *testing.T) {
	ctx := context.Background()
	p, c := newProvisioner(t)
	frozen, gone := edge(), Gateway{Namespace: "shop", Name: "old", Key: "shop.old"}
	for _, g := range []Gateway{frozen, gone} {
		if _, err := p.Ensure(ctx, g, admitted(p, frozen, gone)); err != nil {
			t.Fatal(err)
		}
	}
	adm := p.Admit([]Candidate{{Namespace: "infra", Name: "edge", Conflict: true}})
	// It keeps its place: its proxies keep running.
	if !adm.Admitted("infra/edge") {
		t.Error("a frozen Gateway lost its place")
	}
	if err := p.Collect(ctx, adm); err != nil {
		t.Fatal(err)
	}
	for _, g := range []Gateway{frozen, gone} {
		if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", g.Namespace, g.Name)}, &appsv1.Deployment{}); err != nil {
			t.Errorf("%s collected during a conflict: %v", g.Ref(), err)
		}
	}
	// Once the conflict is over, the one gone goes.
	if err := p.Collect(ctx, admitted(p, frozen)); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "shop", "old")}, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("kept after the conflict: %v", err)
	}
}

// A class's unusable parameters hold that class's objects, and no one
// else's: another tenant's Gateway gone is still collected.
func TestCollectParameterFreezeIsPerClass(t *testing.T) {
	ctx := context.Background()
	p, c := newProvisioner(t)
	p.MaxGateways = 10
	frozen := Gateway{Namespace: "a", Name: "kept", Key: "a.kept", Class: "broken", Ports: []Port{{Port: 80}}}
	goneFrozen := Gateway{Namespace: "a", Name: "gone", Key: "a.gone", Class: "broken", Ports: []Port{{Port: 80}}}
	goneOther := Gateway{Namespace: "b", Name: "gone", Key: "b.gone", Class: "fine", Ports: []Port{{Port: 80}}}
	legacy := Gateway{Namespace: "c", Name: "old", Key: "c.old", Ports: []Port{{Port: 80}}}
	all := admitted(p, frozen, goneFrozen, goneOther, legacy)
	for _, g := range []Gateway{frozen, goneFrozen, goneOther, legacy} {
		if res, err := p.Ensure(ctx, g, all); err != nil || res.Problem != "" {
			t.Fatal(err, res.Problem)
		}
	}
	var dep appsv1.Deployment
	if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "a", "kept")}, &dep); err != nil || dep.Annotations[AnnotationGatewayClass] != "broken" {
		t.Fatalf("class annotation: %v %v", err, dep.Annotations)
	}
	if dep.Spec.Template.Annotations[AnnotationGatewayClass] != "" {
		t.Error("the class is on the pod template: changing it would roll pods")
	}
	adm := p.Admit([]Candidate{{Namespace: "a", Name: "kept", Frozen: true}})
	adm.FrozenClasses["broken"] = true
	if adm.Conflict {
		t.Fatal("a parameter freeze counts as a class conflict")
	}
	if err := p.Collect(ctx, adm); err != nil {
		t.Fatal(err)
	}
	exists := func(g Gateway) bool {
		err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", g.Namespace, g.Name)}, &appsv1.Deployment{})
		return err == nil
	}
	if !exists(frozen) || !exists(goneFrozen) {
		t.Error("the frozen class's objects were collected")
	}
	if exists(goneOther) {
		t.Error("another class's Gateway gone was kept: one broken class stops collection for all")
	}
	// Made before objects named their class: kept while some class is frozen.
	if !exists(legacy) {
		t.Error("an object of unknown class was collected during a parameter freeze")
	}
	adm = p.Admit([]Candidate{{Namespace: "a", Name: "kept"}})
	if err := p.Collect(ctx, adm); err != nil {
		t.Fatal(err)
	}
	if exists(legacy) || exists(goneFrozen) {
		t.Error("kept after the freeze ended")
	}
}

func TestAddressProblem(t *testing.T) {
	addr := func(s ...string) []netip.Addr {
		var out []netip.Addr
		for _, a := range s {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	lb, cip := corev1.ServiceTypeLoadBalancer, corev1.ServiceTypeClusterIP
	allowed := &Parameters{AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	var none *Parameters
	for name, c := range map[string]struct {
		p    *Parameters
		d    corev1.ServiceType
		want []netip.Addr
		ok   bool
	}{
		"nothing asked":      {none, cip, nil, true},
		"no list":            {none, lb, addr("192.0.2.1"), false},
		"listed":             {allowed, lb, addr("192.0.2.1"), true},
		"not listed":         {allowed, lb, addr("198.51.100.1"), false},
		"not a balancer":     {allowed, cip, addr("192.0.2.1"), false},
		"two, no annotation": {allowed, lb, addr("192.0.2.1", "192.0.2.2"), false},
		"two, annotation":    {&Parameters{AddressCIDRs: allowed.AddressCIDRs, Service: &ServiceParameters{LoadBalancerIPAnnotation: "lb.example/ips"}}, lb, addr("192.0.2.1", "192.0.2.2"), true},
	} {
		if got := c.p.AddressProblem(c.d, c.want); (got == "") != c.ok {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Quota review 2 L-B: admitted in the same second, the older Gateway ranks
// first, not the one first by name; those holding a place come before any
// that holds none, however old.
func TestAdmitSameSecond(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	adm := Admit([]Candidate{
		{Namespace: "a", Name: "young", Created: t0.Add(time.Hour), Since: t0.Add(2 * time.Hour)},
		{Namespace: "z", Name: "old", Created: t0, Since: t0.Add(2 * time.Hour)},
		{Namespace: "b", Name: "ancient", Created: t0.Add(-time.Hour)},
	}, 1, 4, "")
	if !adm.Admitted("z/old") || adm.Admitted("a/young") || adm.Rank["b/ancient"] != 2 {
		t.Errorf("ranks %v", adm.Rank)
	}
}
