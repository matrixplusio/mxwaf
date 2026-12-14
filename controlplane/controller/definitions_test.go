package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

const shopAPI = `{"openapi":"3.0.3","info":{"title":"shop","version":"1"},"paths":{}}`

// The proxies, and the definitions with them, run in "mxwaf"; the index is
// in the Gateway's namespace, "infra". for is the definitions' annotation.
func definitionObjects(immutable bool, indexed, forGW string) []client.Object {
	yes := immutable
	ann := map[string]string{DefinitionForAnnotation: forGW}
	objs := []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf", Name: "apis", Annotations: ann}, Immutable: &yes,
			Data: map[string]string{"shop.json": shopAPI, "bad.json": "{", "plain.json": "{}", "relative.json": `{"openapi":"3.1.0","paths":{"items":{}}}`}},
		// The same name in the Gateway's namespace is not the one read.
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "apis", Annotations: ann}, Immutable: &yes, Data: map[string]string{"shop.json": "{}"}},
	}
	if indexed != "" {
		objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge" + DefinitionIndexSuffix},
			Data: map[string]string{"namespace": "mxwaf", "configMaps": indexed + "\n"}})
	}
	return objs
}

func contextPolicy(key string) *v1alpha1.WAFPolicy {
	mode := v1alpha1.ContextBlock
	return &v1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api"},
		Spec: v1alpha1.WAFPolicySpec{
			TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
			Context:   &v1alpha1.ContextSpec{Mode: &mode, Definition: &v1alpha1.DefinitionRef{ConfigMap: "apis", Key: key, Base: "/api"}},
		},
	}
}

func siteRoute(t *testing.T, r *Reconciler) (string, []string, reconcile.Result) {
	t.Helper()
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := r.Store.Get("infra.edge")
	for name, rt := range snap.Routes {
		if rt.Owner.Name == "site" {
			text := ""
			if rt.WAF != nil {
				text, _ = dataplane.RouteText(rt.WAF)
			}
			return text, append(slices.Clone(rt.Reasons), rt.Notes...), res
		}
		_ = name
	}
	t.Fatal("no route of site")
	return "", nil, res
}

func TestDefinitionResolved(t *testing.T) {
	r, _, _ := setup(t, append(append(objects(), contextPolicy("shop.json")), definitionObjects(true, "apis", "other/gw, infra/edge")...)...)
	text, reasons, res := siteRoute(t, r)
	sum := sha256.Sum256([]byte(shopAPI))
	for _, want := range []string{"context block", "openapi /etc/mxwaf/openapi/apis/shop.json", "openapi_sha256 " + hex.EncodeToString(sum[:]), "openapi_base /api"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q (reasons %v) in\n%s", want, reasons, text)
		}
	}
	if res.RequeueAfter != time.Minute {
		t.Errorf("not looked at again: %+v", res)
	}
}

// What the proxies could not read, or might read differently, is not sent:
// the route goes on without the context layer, saying why, its other layers as
// they were; the reason names none of the platform's objects.
func TestDefinitionRefused(t *testing.T) {
	const ok = "infra/edge"
	for name, c := range map[string]struct {
		objs   []client.Object
		key    string
		reason string
	}{
		"mutable":       {definitionObjects(false, "apis", ok), "shop.json", reasonMutable},
		"not mounted":   {definitionObjects(true, "others", ok), "shop.json", reasonNotAvailable},
		"not for it":    {definitionObjects(true, "apis", "infra/other"), "shop.json", reasonNotAvailable},
		"no annotation": {definitionObjects(true, "apis", ""), "shop.json", reasonNotAvailable},
		"no index":      {definitionObjects(true, "", ok), "shop.json", reasonNoIndex},
		"not JSON":      {definitionObjects(true, "apis", ok), "bad.json", reasonNotJSON},
		"no key":        {definitionObjects(true, "apis", ok), "none.json", reasonNoKey},
		"not OpenAPI":   {definitionObjects(true, "apis", ok), "plain.json", reasonNotOpenAPI},
		"relative path": {definitionObjects(true, "apis", ok), "relative.json", reasonNotOpenAPI},
	} {
		r, _, _ := setup(t, append(append(objects(), contextPolicy(c.key)), c.objs...)...)
		text, reasons, _ := siteRoute(t, r)
		joined := strings.Join(reasons, " ")
		if text == "" || strings.Contains(text, "openapi") || !strings.Contains(joined, c.reason) {
			t.Errorf("%s: %q %v", name, text, reasons)
		}
		if strings.Contains(joined, "apis") || strings.Contains(joined, "mxwaf") {
			t.Errorf("%s: the reason names the platform's objects: %v", name, reasons)
		}
	}
}

// flakyReader fails reads of ConfigMaps while down is set, as an API server
// that cannot be reached does.
type flakyReader struct {
	client.Reader
	down bool
}

func (f *flakyReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.ConfigMap); ok && f.down {
		return apierrors.NewServerTimeout(corev1.Resource("configmaps"), "get", 1)
	}
	return f.Reader.Get(ctx, key, obj, opts...)
}

// A read that fails for a passing reason keeps the snapshot in effect and
// is returned, to be retried, rather than closing the routes that use the
// definition.
func TestDefinitionReadFailureKeepsTheSnapshot(t *testing.T) {
	r, c, published := setup(t, append(append(objects(), contextPolicy("shop.json")), definitionObjects(true, "apis", "infra/edge")...)...)
	flaky := &flakyReader{Reader: c}
	r.Reader = flaky
	text, _, _ := siteRoute(t, r)
	if !strings.Contains(text, "context block") || len(*published) != 1 {
		t.Fatalf("not applied first: %q, %d published", text, len(*published))
	}
	before := r.Store.Get("infra.edge").Version

	flaky.down = true
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err == nil {
		t.Error("the failure was not returned")
	}
	if got := r.Store.Get("infra.edge"); got.Version != before || len(*published) != 1 {
		t.Errorf("the snapshot changed: %s, %d published", got.Version, len(*published))
	}
	for _, rt := range r.Store.Get("infra.edge").Routes {
		if rt.Owner.Name == "site" && rt.State == snapshot.Unavailable {
			t.Errorf("the route is closed: %v", rt.Reasons)
		}
	}
}

// Past the minimal check and refused by the module: this route loses the
// context layer and nothing else, and no route closes.
func TestDefinitionTheModuleRefusesSkipsTheContextLayer(t *testing.T) {
	for body, want := range map[string]string{"exit 1": reasonRefused, "exit 3": reasonNotChecked} {
		r, _, _ := setup(t, append(append(objects(), contextPolicy("shop.json")), definitionObjects(true, "apis", "infra/edge")...)...)
		r.Preflight = preflightTool(t, body)
		text, reasons, _ := siteRoute(t, r)
		if !strings.Contains(strings.Join(reasons, ";"), want) || strings.Contains(text, "openapi") || text == "" {
			t.Errorf("%s: %q %v", body, text, reasons)
		}
		for name, rt := range r.Store.Get("infra.edge").Routes {
			if rt.State == snapshot.Unavailable {
				t.Errorf("%s: %s closed: %v", body, name, rt.Reasons)
			}
			if rt.Owner.Name == "site" && (rt.ContextSkipped != want || rt.Spec.Context != policy.ContextOff) {
				t.Errorf("%s: %+v", body, rt)
			}
		}
	}
}

// A policy turning the context layer on over a gRPC route: the route stays
// open whatever becomes of the definition, and both statuses say it is off.
func TestContextOverGRPCRouteIsSaidInStatus(t *testing.T) {
	parent := []gatewayv1.ParentReference{{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}}
	g := &gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "calls"},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parent},
			Rules: []gatewayv1.GRPCRouteRule{{
				BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "web", Port: ptr(int32(80))}}}},
			}},
		},
	}
	p := contextPolicy("shop.json")
	p.Name = "ns"
	p.Spec.TargetRef = v1alpha1.TargetRef{Kind: "Namespace"}
	// No index: the definition cannot be had.
	r, c, _ := setup(t, append(objects(), g, p)...)
	reconcileGateway(t, r, "infra", "edge")
	var got gatewayv1.GRPCRoute
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "calls"}, &got); err != nil || len(got.Status.Parents) != 1 {
		t.Fatalf("%v %+v", err, got.Status)
	}
	const note = "does not apply to gRPC routes"
	if cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, "Accepted"); cond == nil || !strings.Contains(cond.Message, note) {
		t.Errorf("route status: %+v", cond)
	}
	for name, rt := range r.Store.Get("infra.edge").Routes {
		if rt.Owner.Name == "calls" || strings.Contains(name, "calls") {
			if rt.State == snapshot.Unavailable {
				t.Errorf("%s closed: %v", name, rt.Reasons)
			}
		}
	}
	var pol v1alpha1.WAFPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "ns"}, &pol)
	if cond := meta.FindStatusCondition(pol.Status.Conditions, "Accepted"); cond == nil || !strings.Contains(cond.Message, note) {
		t.Errorf("policy status: %+v", cond)
	}
}
