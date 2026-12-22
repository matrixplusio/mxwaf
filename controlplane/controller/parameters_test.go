package controller

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

func kubeResultWithPort80() kube.Result {
	return kube.Result{Listeners: []kube.ListenerStatus{{Name: "http", Port: 80, Served: true}}}
}

func paramsMap(name, body string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: name}, Data: map[string]string{provision.ParametersKey: body}}
}

func ref(group, kind, ns, name string) *gatewayv1.ParametersReference {
	r := &gatewayv1.ParametersReference{Group: gatewayv1.Group(group), Kind: gatewayv1.Kind(kind), Name: name}
	if ns != "" {
		r.Namespace = (*gatewayv1.Namespace)(&ns)
	}
	return r
}

// withParameters is the provisioning setup with the class mxwaf naming r,
// and the listed parameter ConfigMaps read from the same fake cluster.
func withParameters(t *testing.T, pr *gatewayv1.ParametersReference, extra ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	objs := objects()
	for _, o := range objs {
		if gc, ok := o.(*gatewayv1.GatewayClass); ok && gc.Name == "mxwaf" {
			gc.Spec.ParametersRef = pr
		}
	}
	r, c := provisioning(t, 4, append(objs, extra...)...)
	r.Parameters = &ClassParameters{Namespace: "mxwaf-system", Readers: map[string]client.Reader{"listed": c, "missing": c}}
	return r, c
}

func TestClassParameterRefs(t *testing.T) {
	good := paramsMap("listed", `{"service":{"type":"ClusterIP"}}`)
	cases := map[string]struct {
		ref     *gatewayv1.ParametersReference
		problem string
	}{
		"none":          {nil, ""},
		"good":          {ref("", "ConfigMap", "mxwaf-system", "listed"), ""},
		"group":         {ref("apps", "ConfigMap", "mxwaf-system", "listed"), paramsNotRegistered},
		"kind":          {ref("", "Secret", "mxwaf-system", "listed"), paramsNotRegistered},
		"namespace":     {ref("", "ConfigMap", "tenant", "listed"), paramsNotRegistered},
		"no namespace":  {ref("", "ConfigMap", "", "listed"), paramsNotRegistered},
		"unlisted name": {ref("", "ConfigMap", "mxwaf-system", "mxwaf-pg"), paramsNotRegistered},
		"missing":       {ref("", "ConfigMap", "mxwaf-system", "missing"), "does not exist"},
	}
	for name, c := range cases {
		r, _ := withParameters(t, c.ref, good)
		var gc gatewayv1.GatewayClass
		if err := r.Client.Get(context.Background(), types.NamespacedName{Name: "mxwaf"}, &gc); err != nil {
			t.Fatal(err)
		}
		problem, using, err := r.GuardParameters(context.Background(), &gc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.problem == "" && problem != "" || c.problem != "" && !strings.Contains(problem, c.problem) {
			t.Errorf("%s: %q", name, problem)
		}
		if name == "good" && using != "mxwaf-system/listed" {
			t.Errorf("using %q", using)
		}
		// Nothing of the ConfigMap's content, nor of what else exists.
		if name == "unlisted name" && problem != paramsNotRegistered {
			t.Errorf("unlisted: %q", problem)
		}
	}
	// Without any listed, any reference is refused.
	r, _ := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), good)
	r.Parameters = nil
	var gc gatewayv1.GatewayClass
	_ = r.Client.Get(context.Background(), types.NamespacedName{Name: "mxwaf"}, &gc)
	if problem, _, _ := r.GuardParameters(context.Background(), &gc); problem != paramsNotRegistered {
		t.Errorf("%q", problem)
	}
}

func TestClassParametersApplied(t *testing.T) {
	ctx := context.Background()
	// The pod template without parameters, to compare with.
	plain, pc := provisioning(t, 4, objects()...)
	reconcileGateway(t, plain, "infra", "edge")
	var before appsv1.Deployment
	if err := pc.Get(ctx, proxyKey("infra", "edge"), &before); err != nil {
		t.Fatal(err)
	}

	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"service":{"type":"ClusterIP"},"replicas":1}`))
	reconcileGateway(t, r, "infra", "edge")
	var dep appsv1.Deployment
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "edge"), &dep); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil {
		t.Fatal(err)
	}
	if *dep.Spec.Replicas != 1 || svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Errorf("replicas %d type %s", *dep.Spec.Replicas, svc.Spec.Type)
	}
	if !reflect.DeepEqual(dep.Spec.Template, before.Spec.Template) {
		t.Error("parameters changed the pod template: pods would roll")
	}

	// A change of the parameters changes the replicas and the Service, not
	// the template.
	var cm corev1.ConfigMap
	if err := c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: "listed"}, &cm); err != nil {
		t.Fatal(err)
	}
	cm.Data[provision.ParametersKey] = `{"service":{"type":"NodePort"},"replicas":3}`
	if err := c.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	// The change reaches the class's Gateways.
	if reqs := r.gatewaysOfParameters(ctx, &cm); len(reqs) != 1 || reqs[0].Name != "edge" {
		t.Errorf("re-enqueued %v", reqs)
	}
	if reqs := r.gatewaysOfParameters(ctx, paramsMap("other", "{}")); len(reqs) != 0 {
		t.Errorf("an unrelated ConfigMap re-enqueued %v", reqs)
	}
	reconcileGateway(t, r, "infra", "edge")
	template := dep.Spec.Template
	if err := c.Get(ctx, proxyKey("infra", "edge"), &dep); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil {
		t.Fatal(err)
	}
	if *dep.Spec.Replicas != 3 || svc.Spec.Type != corev1.ServiceTypeNodePort || !reflect.DeepEqual(dep.Spec.Template, template) {
		t.Errorf("after the change: replicas %d type %s", *dep.Spec.Replicas, svc.Spec.Type)
	}
}

// Unusable parameters: no proxies from the defaults for a new Gateway, and
// the proxies already there neither changed nor removed.
func TestClassParametersUnusableFreeze(t *testing.T) {
	ctx := context.Background()
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"replicas":1}`))
	var stamped []string
	r.ClassStatus = func(_ context.Context, class string) error { stamped = append(stamped, class); return nil }
	reconcileGateway(t, r, "infra", "edge")
	var dep appsv1.Deployment
	if err := c.Get(ctx, proxyKey("infra", "edge"), &dep); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	_ = c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: "listed"}, &cm)
	cm.Data[provision.ParametersKey] = `{"replicas":1,"image":"elsewhere"}`
	if err := c.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	fresh := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "fresh"},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}}}
	if err := c.Create(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	// The defaults would be 2 replicas: a fallback would show here.
	r.Provisioner.Defaults.Replicas = 2
	reconcileGateway(t, r, "infra", "edge")
	reconcileGateway(t, r, "infra", "fresh")
	if err := c.Get(ctx, proxyKey("infra", "fresh"), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Errorf("a new Gateway got proxies from the defaults: %v", err)
	}
	var now appsv1.Deployment
	if err := c.Get(ctx, proxyKey("infra", "edge"), &now); err != nil || *now.Spec.Replicas != 1 || now.ResourceVersion != dep.ResourceVersion {
		t.Errorf("the existing proxies changed: %v %v", err, now.Spec.Replicas)
	}
	for _, n := range []string{"edge", "fresh"} {
		p := condition(getGateway(t, c, "infra", n), gatewayv1.GatewayConditionProgrammed)
		if p.Status != metav1.ConditionFalse || p.Message != paramsUnusable {
			t.Errorf("%s: %+v", n, p)
		}
	}
	// Deleted meanwhile: kept, as for a class in conflict.
	if err := c.Delete(ctx, getGateway(t, c, "infra", "edge")); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(ctx, proxyKey("infra", "edge"), &appsv1.Deployment{}); err != nil {
		t.Errorf("collected while the parameters are unusable: %v", err)
	}
	// The class's status was asked for when the parameters went bad.
	if len(stamped) < 2 {
		t.Errorf("class status written %v", stamped)
	}
}

func TestGuardWritesInvalidParameters(t *testing.T) {
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"replicas":99,"secretish":"s3cr3t-value"}`))
	g := &Guard{Client: c, Namespace: "mxwaf-system", Now: time.Now, Log: slog.Default(), Parameters: r.GuardParameters}
	ctx := context.Background()
	if err := g.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	class := func() (*gatewayv1.GatewayClass, *metav1.Condition) {
		var gc gatewayv1.GatewayClass
		if err := c.Get(ctx, types.NamespacedName{Name: "mxwaf"}, &gc); err != nil {
			t.Fatal(err)
		}
		return &gc, meta.FindStatusCondition(gc.Status.Conditions, "Accepted")
	}
	gc, a := class()
	// Fixed words: the ConfigMap's name, not what is in it, not even its
	// field names.
	if a.Status != metav1.ConditionFalse || a.Reason != "InvalidParameters" || a.ObservedGeneration != gc.Generation ||
		!strings.Contains(a.Message, "listed") || strings.Contains(a.Message, "99") || strings.Contains(a.Message, "secretish") || strings.Contains(a.Message, "s3cr3t") {
		t.Errorf("%+v", a)
	}
	var cm corev1.ConfigMap
	_ = c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: "listed"}, &cm)
	cm.Data[provision.ParametersKey] = `{"replicas":1}`
	if err := c.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	if err := g.StampClass(ctx, "mxwaf"); err != nil {
		t.Fatal(err)
	}
	if _, a := class(); a.Status != metav1.ConditionTrue || a.Reason != "Accepted" || a.Message != "proxies made with the parameters in ConfigMap mxwaf-system/listed" {
		t.Errorf("%+v", a)
	}
	// A passing read failure leaves Accepted as it was.
	r.Parameters.Readers["listed"] = failingReader{}
	if err := g.StampClass(ctx, "mxwaf"); err != nil {
		t.Fatal(err)
	}
	if _, a := class(); a.Status != metav1.ConditionTrue {
		t.Errorf("a read failure changed Accepted: %+v", a)
	}
}

type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return apierrors.NewServiceUnavailable("etcd is busy")
}

// A passing failure to read the parameters: retried, never a verdict, and
// nothing about the proxies changes.
func TestClassParametersReadFailureRetries(t *testing.T) {
	ctx := context.Background()
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"service":{"type":"ClusterIP"},"replicas":1}`))
	reconcileGateway(t, r, "infra", "edge")
	var before appsv1.Deployment
	if err := c.Get(ctx, proxyKey("infra", "edge"), &before); err != nil {
		t.Fatal(err)
	}
	r.Parameters.Readers["listed"] = failingReader{}
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err == nil {
		t.Error("a read failure was not returned for a retry")
	}
	var after appsv1.Deployment
	var svc corev1.Service
	_ = c.Get(ctx, proxyKey("infra", "edge"), &after)
	_ = c.Get(ctx, proxyKey("infra", "edge"), &svc)
	if after.ResourceVersion != before.ResourceVersion || svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Errorf("proxies changed on a read failure: %s", svc.Spec.Type)
	}
	if p := condition(getGateway(t, c, "infra", "edge"), gatewayv1.GatewayConditionProgrammed); p != nil && p.Message == paramsUnusable {
		t.Error("a read failure reported as unusable parameters")
	}
}

// The class going away mid-reconcile never makes the proxies from the
// defaults (which would turn ClusterIP into LoadBalancer).
func TestClassGoneMidwayNoDefaults(t *testing.T) {
	ctx := context.Background()
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"service":{"type":"ClusterIP"}}`))
	reconcileGateway(t, r, "infra", "edge")
	var gc gatewayv1.GatewayClass
	_ = c.Get(ctx, types.NamespacedName{Name: "mxwaf"}, &gc)
	if err := c.Delete(ctx, &gc); err != nil {
		t.Fatal(err)
	}
	gw := getGateway(t, c, "infra", "edge")
	_, err := r.provision(ctx, gw, kubeResultWithPort80(), nil, 0)
	if err == nil {
		t.Error("no error for a class gone midway")
	}
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err == nil && svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Errorf("the Service went back to the default: %s", svc.Spec.Type)
	}
}

// While frozen, the proxies go on serving, and status keeps their addresses.
func TestFrozenKeepsAddresses(t *testing.T) {
	ctx := context.Background()
	r, c := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"service":{"type":"ClusterIP"}}`))
	reconcileGateway(t, r, "infra", "edge")
	var svc corev1.Service
	if err := c.Get(ctx, proxyKey("infra", "edge"), &svc); err != nil {
		t.Fatal(err)
	}
	svc.Spec.ClusterIP, svc.Spec.ClusterIPs = "10.96.7.7", []string{"10.96.7.7"}
	if err := c.Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if a := getGateway(t, c, "infra", "edge").Status.Addresses; len(a) != 1 || a[0].Value != "10.96.7.7" {
		t.Fatalf("addresses %v", a)
	}
	var cm corev1.ConfigMap
	_ = c.Get(ctx, types.NamespacedName{Namespace: "mxwaf-system", Name: "listed"}, &cm)
	cm.Data[provision.ParametersKey] = `{"replicas":"one"}`
	if err := c.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	gw := getGateway(t, c, "infra", "edge")
	if a := gw.Status.Addresses; len(a) != 1 || a[0].Value != "10.96.7.7" {
		t.Errorf("a frozen class emptied the addresses: %v", a)
	}
	if p := condition(gw, gatewayv1.GatewayConditionProgrammed); p.Message != paramsUnusable {
		t.Errorf("%+v", p)
	}
}

// With the installation's PROXY protocol on, a class cannot ask for a node
// port: the proxies' peer would be a node, or a pod reaching one.
func TestClassNodePortRefusedWithProxyProtocol(t *testing.T) {
	r, _ := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), paramsMap("listed", `{"service":{"type":"NodePort"}}`))
	var gc gatewayv1.GatewayClass
	if err := r.Client.Get(context.Background(), types.NamespacedName{Name: "mxwaf"}, &gc); err != nil {
		t.Fatal(err)
	}
	if problem, _, _ := r.GuardParameters(context.Background(), &gc); problem != "" {
		t.Fatalf("without PROXY: %q", problem)
	}
	r.Provisioner.Defaults.ProxyProtocol = provision.ProxyProtocol{Enabled: true, TrustedProxies: []string{"203.0.113.0/28"}}
	if problem, _, _ := r.GuardParameters(context.Background(), &gc); !strings.Contains(problem, "NodePort") {
		t.Errorf("with PROXY: %q", problem)
	}
}

// The class's HTTP openings and error pages reach its Gateways' listeners;
// parameters that are unusable give the strict default, never a wider one.
func TestClassHTTPReachesTheSnapshot(t *testing.T) {
	listenerHCM := func(t *testing.T, r *Reconciler) *hcmv3.HttpConnectionManager {
		t.Helper()
		reconcileGateway(t, r, "infra", "edge")
		snap := r.Store.Get(storeKey("infra", "edge"))
		if snap == nil || snap.Resources == nil || len(snap.Resources.Listeners) == 0 {
			t.Fatalf("no snapshot: %v", snap)
		}
		hcm := &hcmv3.HttpConnectionManager{}
		if err := snap.Resources.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		return hcm
	}
	good := paramsMap("listed", `{"http":{"extraMethods":["PROPFIND"],"http10":true}}`)
	good.Data["errorPage.503.html"] = "<p>later</p>"
	r, _ := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), good)
	hcm := listenerHCM(t, r)
	// The class's page is there; the access refusal, default site and
	// default error pages around it are not counted here.
	classPage := func(hcm *hcmv3.HttpConnectionManager) bool {
		for _, m := range hcm.GetLocalReplyConfig().GetMappers() {
			if m.GetBody().GetInlineString() == "<p>later</p>" {
				return true
			}
		}
		return false
	}
	if !hcm.HttpProtocolOptions.AcceptHttp_10 || !classPage(hcm) {
		t.Errorf("class HTTP not applied: %v %v", hcm.HttpProtocolOptions, hcm.LocalReplyConfig)
	}

	bad := paramsMap("listed", `{"http":{"extraMethods":["TRACE"],"http10":true}}`)
	r, _ = withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), bad)
	if hcm := listenerHCM(t, r); hcm.HttpProtocolOptions.AcceptHttp_10 || classPage(hcm) {
		t.Errorf("unusable parameters widened the gateway: %v", hcm.HttpProtocolOptions)
	}
}

func TestTransformKeepsDirectResponse(t *testing.T) {
	cm := &corev1.ConfigMap{Data: map[string]string{
		kube.DirectResponseStatusKey: "503", kube.DirectResponseContentTypeKey: "text/plain",
		kube.DirectResponseBodyKey: strings.Repeat("x", envoycfg.MaxDirectResponseBody*2), "body": "not ours",
	}}
	b := &DirectResponseBudget{MaxConfigMaps: DefaultDirectResponseConfigMaps, MaxBytes: DefaultDirectResponseBytes}
	out, _ := b.Transform(cm)
	d := out.(*corev1.ConfigMap).Data
	if len(d) != 3 || d[kube.DirectResponseStatusKey] != "503" || len(d[kube.DirectResponseBodyKey]) != envoycfg.MaxDirectResponseBody+1 {
		t.Errorf("%d keys, body %d", len(d), len(d[kube.DirectResponseBodyKey]))
	}
	// The plain transform keeps none of them.
	if out, _ := CAConfigMapTransform(cm); len(out.(*corev1.ConfigMap).Data) != 0 {
		t.Errorf("%v", out.(*corev1.ConfigMap).Data)
	}
}

// The cache never holds more than the budget: past it a ConfigMap is marked
// left out, first come first served, and a ConfigMap gone gives its room back.
func TestDirectResponseBudget(t *testing.T) {
	named := func(name, body string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Data: map[string]string{
			kube.DirectResponseStatusKey: "200", kube.DirectResponseContentTypeKey: "text/plain", kube.DirectResponseBodyKey: body,
		}}
	}
	kept := func(b *DirectResponseBudget, cm *corev1.ConfigMap) bool {
		t.Helper()
		out, err := b.Transform(cm)
		if err != nil {
			t.Fatal(err)
		}
		d := out.(*corev1.ConfigMap).Data
		_, dropped := d[kube.DirectResponseDroppedKey]
		if dropped == (d[kube.DirectResponseStatusKey] != "") {
			t.Fatalf("both or neither: %v", d)
		}
		return !dropped
	}
	b := &DirectResponseBudget{MaxConfigMaps: 2, MaxBytes: 1 << 20}
	if !kept(b, named("a", "x")) || !kept(b, named("b", "x")) || kept(b, named("c", "x")) {
		t.Fatal("count bound")
	}
	// A new version of one held replaces it rather than adding to it.
	if !kept(b, named("a", "y")) {
		t.Error("an update of a held ConfigMap was left out")
	}
	b.Forget(policy.ObjectRef{Namespace: "shop", Name: "a"})
	if !kept(b, named("c", "x")) {
		t.Error("room given back was not taken")
	}
	// Bytes: the second does not fit beside the first.
	b = &DirectResponseBudget{MaxConfigMaps: 10, MaxBytes: 3000}
	if !kept(b, named("a", strings.Repeat("x", 2000))) || kept(b, named("b", strings.Repeat("x", 2000))) || !kept(b, named("c", "x")) {
		t.Error("byte bound")
	}
	// A ConfigMap without the keys takes no room and gets no mark.
	out, _ := b.Transform(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "x", Name: "y"}, Data: map[string]string{"ca.crt": "c"}})
	if _, dropped := out.(*corev1.ConfigMap).Data[kube.DirectResponseDroppedKey]; dropped {
		t.Error("marked without direct response keys")
	}
}
