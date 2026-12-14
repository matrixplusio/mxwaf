package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	appsv1 "k8s.io/api/apps/v1"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

type fakeSnapshots map[string]*snapshot.Snapshot

func (f fakeSnapshots) Snapshot(namespace, name string) *snapshot.Snapshot {
	return f[controller.SnapshotKey(namespace, name)]
}

var (
	carol = User{Name: "carol"}
	admin = User{Name: "admin"}
)

func ptrTo[T any](v T) *T { return &v }

func ref(ns, name string) policy.ObjectRef { return policy.ObjectRef{Namespace: ns, Name: name} }

// viewServer has a tenant route shop/web on the platform's Gateway
// infra/edge, merged from the tenant's own policies and the platform's.
func viewServer(t *testing.T, authz fakeAuthz) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ns := gatewayv1.Namespace("infra")
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf",
			Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}, {Name: "tls", Port: 443, Protocol: gatewayv1.TLSProtocolType}}}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "foreign"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "other"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "gw"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		// "infra-b/a" sorts before "infra/edge" as a string, after it as a
		// pair: paging must not skip it.
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra-b", Name: "a"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
			Spec: gatewayv1.HTTPRouteSpec{Hostnames: []gatewayv1.Hostname{"shop.example"}},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{
				{ParentRef: gatewayv1.ParentReference{Namespace: &ns, Name: "edge"}, ControllerName: controller.ControllerName,
					Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()}}},
				{ParentRef: gatewayv1.ParentReference{Namespace: &ns, Name: "edge", SectionName: ptrTo(gatewayv1.SectionName("tls"))}, ControllerName: controller.ControllerName,
					Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()}}},
				{ParentRef: gatewayv1.ParentReference{Namespace: &ns, Name: "foreign"}, ControllerName: "example.com/other"},
				{ParentRef: gatewayv1.ParentReference{Namespace: ptrTo(gatewayv1.Namespace("team")), Name: "gw"}, ControllerName: controller.ControllerName},
			}}}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api"}},
		// The proxies made for infra/edge.
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "mxwaf-gw-edge",
			Labels:      map[string]string{provision.LabelManagedBy: provision.ManagedBy},
			Annotations: map[string]string{provision.AnnotationGatewayRef: "infra/edge"}},
			Spec: appsv1.DeploymentSpec{Replicas: ptrTo(int32(2))}, Status: appsv1.DeploymentStatus{ReadyReplicas: 1}},
	}
	snap := &snapshot.Snapshot{
		Version:        "v123",
		Attachments:    []policy.Attachment{{Route: ref("shop", "web"), Gateway: ref("infra", "edge")}, {Route: ref("other", "x"), Gateway: ref("infra", "edge")}},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Routes: map[string]snapshot.Route{
			"shop.web.r0-m0": {
				Owner: ref("shop", "web"), State: snapshot.Applied,
				Spec: policy.WAFSpec{Mode: policy.ModeBlock, Level: policy.LevelRelaxed, OnEngineError: policy.FailureAllow, MaxBodyBytes: 1 << 20, InspectBodyBytes: 1 << 16, ExcludedRules: []int64{920350, 942100}, Context: policy.ContextBlock, UnknownParameters: policy.UnknownRecord, Definition: &policy.Definition{Ref: "platform-apis/shop.json", Base: "/api"},
					Behavior: &policy.Behavior{Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 50, Act: policy.ActBan, BanSeconds: 600}, Rate: []policy.Rate{{Name: "api", Path: "/api/", Threshold: policy.Threshold{Limit: 300, Act: policy.ActLimit}, Window: 10}}, Exempt: []string{"10.1.0.0/16"}}},
				Contributors: []policy.ObjectRef{ref("shop", "own"), ref("infra", "sys")},
				Origins:      map[string]string{"mode": "infra/sys", "level": "shop/own", "excludedRules": "shop/own", "definition": "infra/sys", "behavior": "infra/sys"},
				Relaxations: []policy.Relaxation{{Field: "level", From: "balanced", To: "relaxed", Against: "infra/sys"}, {Field: "maxBodyBytes", From: "1", To: "2", Against: policy.AgainstDefaults},
					{Field: "excludedRules", From: "evaluated", To: "excluded 920350,942100", Against: policy.AgainstDefaults},
					{Field: "definition", From: "old-apis/shop.json /api", To: "platform-apis/shop.json /api", Against: "infra/sys"},
					{Field: "behavior.exempt", From: "counted", To: "exempt 10.1.0.0/16", Against: policy.AgainstDefaults}},
				AccessRelaxations:  []policy.Relaxation{{Field: "allow", From: "only 192.0.2.0/24", To: "also 198.18.0.0/15", Against: "shop/acl"}},
				Access:             policy.AccessSpec{Allow: []string{"192.0.2.0/24"}, Deny: []string{"198.51.100.1/32", "203.0.113.0/24"}},
				AccessOrigins:      map[string]string{"allow": "infra/acl", "deny": "shop/acl"},
				AccessContributors: []policy.ObjectRef{ref("shop", "acl"), ref("infra", "acl")},
			},
			"shop.web.r1-m0": {Owner: ref("shop", "web"), State: snapshot.Unavailable, Reasons: []string{"policy of namespace infra was not applied"}},
			"other.x.r0-m0":  {Owner: ref("other", "x"), State: snapshot.Applied},
		},
		WAFPolicies: map[policy.ObjectRef]policy.WAFSpec{
			ref("shop", "own"):  {ExcludedRules: []int64{942100}, ExcludedTargets: []policy.ExcludedTarget{{Rule: 942100, Target: "ARGS:q"}}},
			ref("infra", "sys"): {ExcludedRules: []int64{920350}},
		},
		AccessPolicies: map[policy.ObjectRef]policy.AccessSpec{
			ref("shop", "acl"):  {Deny: []string{"198.51.100.1/32"}},
			ref("infra", "acl"): {Allow: []string{"192.0.2.0/24"}, Deny: []string{"203.0.113.0/24"}},
		},
	}
	return mustHandler(t, Config{
		Authn:             fakeAuthn{"alice-token": alice, "bob-token": bob, "carol-token": carol, "admin-token": admin},
		Authz:             authz,
		Reader:            fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(),
		Snapshots:         fakeSnapshots{controller.SnapshotKey("infra", "edge"): snap},
		OwnNamespace:      "mxwaf-system",
		ProvisionsProxies: true,
		Log:               logr.Discard(),
	})
}

// The gateway page shows how many proxies serve a Gateway: those this control
// plane made for it, asked for and ready; none for another's.
func TestGatewayProxies(t *testing.T) {
	h := viewServer(t, fakeAuthz{"carol list gateways  ": true})
	w := call(h, "GET", "/api/v1/gateways", "carol-token")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"proxies":{"desired":2,"ready":1}`) || strings.Count(w.Body.String(), `"proxies"`) != 1 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Without the provisioner the Reader holds no proxy Deployments: the
// gateway views read none, rather than start a watch of every Deployment.
func TestGatewayProxiesWithoutProvisioner(t *testing.T) {
	var listed bool
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, gatewayv1.Install, appsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	r := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*appsv1.DeploymentList); ok {
				listed = true
			}
			return c.List(ctx, list, opts...)
		},
	}).Build()
	h := mustHandler(t, Config{
		Authn:        fakeAuthn{"carol-token": carol},
		Authz:        fakeAuthz{"carol list gateways  ": true},
		Reader:       r,
		Snapshots:    fakeSnapshots{},
		OwnNamespace: "mxwaf-system",
		Log:          logr.Discard(),
	})
	if w := call(h, "GET", "/api/v1/gateways", "carol-token"); w.Code != 200 || strings.Contains(w.Body.String(), `"proxies"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if listed {
		t.Error("Deployments listed without the provisioner")
	}
}

func decode(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func names(items any) []string {
	var out []string
	for _, it := range items.([]any) {
		md := it.(map[string]any)["metadata"].(map[string]any)
		out = append(out, md["namespace"].(string)+"/"+md["name"].(string))
	}
	return out
}

func TestGatewayList(t *testing.T) {
	h := viewServer(t, fakeAuthz{
		"carol list gateways  ":     true,
		"alice get gateways infra ": true,
	})
	for _, c := range []struct {
		token string
		want  []string
	}{
		{"carol-token", []string{"infra-b/a", "infra/edge", "team/gw"}},
		{"alice-token", []string{"infra/edge"}},
		{"bob-token", nil},
	} {
		w := call(h, "GET", "/api/v1/gateways", c.token)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", c.token, w.Code, w.Body)
		}
		if got := names(decode(t, w.Body.Bytes())["items"]); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.token, got, c.want)
		}
	}
	var paged []string
	tok, first := "", ""
	for page := 0; page < 5; page++ {
		target := "/api/v1/gateways?limit=1"
		if tok != "" {
			target += "&continue=" + tok
		}
		m := decode(t, call(h, "GET", target, "carol-token").Body.Bytes())
		paged = append(paged, names(m["items"])...)
		tok, _ = m["continue"].(string)
		if page == 0 {
			first = tok
		}
		if tok == "" {
			break
		}
	}
	if !reflect.DeepEqual(paged, []string{"infra-b/a", "infra/edge", "team/gw"}) {
		t.Errorf("one by one: %v", paged)
	}
	tok = first
	if w := call(h, "GET", "/api/v1/gateways?limit=1&continue="+tok, "alice-token"); w.Code != 400 {
		t.Errorf("another caller's token: %d", w.Code)
	}
}

func TestGatewayView(t *testing.T) {
	h := viewServer(t, fakeAuthz{"alice get gateways infra edge": true, "alice get gateways infra foreign": true})
	w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge", "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	m := decode(t, w.Body.Bytes())
	if m["configVersion"] != "v123" || !reflect.DeepEqual(m["trustedProxies"], []any{"10.0.0.0/8"}) {
		t.Errorf("%s", w.Body)
	}
	ls := m["listeners"].([]any)
	if len(ls) != 2 || ls[0].(map[string]any)["served"] != true || ls[1].(map[string]any)["served"] != false {
		t.Errorf("listeners: %v", ls)
	}
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/foreign", "alice-token"); w.Code != 404 {
		t.Errorf("another class's Gateway: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge", "bob-token"); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
}

func TestRouteList(t *testing.T) {
	h := viewServer(t, fakeAuthz{"alice list httproutes shop ": true})
	w := call(h, "GET", "/api/v1/namespaces/shop/httproutes", "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	items := decode(t, w.Body.Bytes())["items"].([]any)
	if got := names(items); !reflect.DeepEqual(got, []string{"shop/api", "shop/web"}) {
		t.Fatalf("%v", got)
	}
	gws := items[1].(map[string]any)["gateways"].([]any)
	if len(gws) != 2 {
		t.Fatalf("this control plane's parents, one per Gateway: %v", gws)
	}
	g := gws[0].(map[string]any)
	if g["accepted"] != true || g["served"] != true || g["unavailableRules"] != 1.0 || g["degradedRules"] != 0.0 ||
		!reflect.DeepEqual(g["gateway"], map[string]any{"namespace": "infra", "name": "edge"}) {
		t.Errorf("%v", g)
	}
	// No snapshot: unknown, not "no problems".
	if g := gws[1].(map[string]any); g["served"] != false || g["unavailableRules"] != nil || g["degradedRules"] != nil {
		t.Errorf("without a snapshot: %v", g)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/httproutes", "bob-token"); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
}

func rule(t *testing.T, h http.Handler, token string) map[string]any {
	t.Helper()
	w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/web", token)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	atts := decode(t, w.Body.Bytes())["attachments"].([]any)
	if len(atts) != 2 {
		t.Fatalf("attachments: %v", atts)
	}
	if a := atts[1].(map[string]any); a["served"] != false || a["rules"] != nil {
		t.Errorf("without a snapshot: %v", a)
	}
	rules := atts[0].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules: %v", rules)
	}
	if r1 := rules[1].(map[string]any); r1["state"] != "unavailable" || r1["waf"] != nil {
		t.Errorf("unavailable rule: %v", r1)
	}
	return rules[0].(map[string]any)
}

func TestRouteViewMasked(t *testing.T) {
	h := viewServer(t, fakeAuthz{
		"alice get httproutes shop web":     true,
		"alice get wafpolicies shop own":    true,
		"alice get accesspolicies shop acl": true,
	})
	r := rule(t, h, "alice-token")
	waf := r["waf"].(map[string]any)
	if waf["mode"] != "Block" || waf["level"] != "Relaxed" || waf["onEngineError"] != "Allow" || waf["maxBodyBytes"] != float64(1<<20) {
		t.Errorf("settings are given as they are: %v", waf)
	}
	if !reflect.DeepEqual(waf["excludedRules"], []any{942100.0}) || waf["excludedElsewhere"] != true {
		t.Errorf("exclusions: %v", waf)
	}
	if len(waf["excludedTargets"].([]any)) != 1 {
		t.Errorf("targets: %v", waf["excludedTargets"])
	}
	if c := waf["context"].(map[string]any); c["mode"] != "Block" || c["definition"] != "masked" {
		t.Errorf("context: %v", c)
	}
	acc := r["access"].(map[string]any)
	if acc["allow"] != "masked" || acc["allowEntries"] != nil || !reflect.DeepEqual(acc["deny"], []any{"198.51.100.1/32"}) || acc["deniedElsewhere"] != true {
		t.Errorf("access: %v", acc)
	}
	// The platform's behaviour settings name its exempt networks: the mode
	// alone is shown.
	if b := waf["behavior"].(map[string]any); b["mode"] != "On" || b["settings"] != "masked" || b["exempt"] != nil || b["score"] != nil || b["rate"] != nil || b["rateApplied"] != nil {
		t.Errorf("behavior: %v", b)
	}
	want := map[string]any{"mode": "infra", "level": "shop/own", "excludedRules": "shop/own", "definition": "infra", "behavior": "infra", "access.allow": "infra", "access.deny": "shop/acl"}
	if !reflect.DeepEqual(r["origins"], want) {
		t.Errorf("origins: %v", r["origins"])
	}
	relax := r["relaxations"].([]any)
	for _, x := range relax {
		if m := x.(map[string]any); m["field"] == "definition" && (m["from"] != "masked" || m["to"] != "masked") {
			t.Errorf("definition relaxation: %v", m)
		}
		if m := x.(map[string]any); m["field"] == "behavior.exempt" && m["to"] != "masked" {
			t.Errorf("behaviour relaxation: %v", m)
		}
	}
	if got := relax[0].(map[string]any); got["against"] != "infra" || got["from"] != "masked" {
		t.Errorf("relaxation against a policy the caller may not read: %v", got)
	}
	if got := relax[1].(map[string]any); got["against"] != "defaults" || got["from"] != "1" {
		t.Errorf("relaxation against the defaults: %v", got)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/web", "bob-token"); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/none", "alice-token"); w.Code != 403 {
		t.Errorf("unauthorised name: %d", w.Code)
	}
}

// Nothing of a policy the caller may not read appears anywhere in the
// view: not in the lists, the relaxations or the origins.
func TestRouteViewLeaksNothing(t *testing.T) {
	h := viewServer(t, fakeAuthz{
		"alice get httproutes shop web":     true,
		"alice get wafpolicies shop own":    true,
		"alice get accesspolicies shop acl": true,
	})
	w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/web", "alice-token")
	for _, secret := range []string{"920350", "192.0.2.", "203.0.113.", "198.18.", "infra/sys", "infra/acl", "\"sys\"", "\"acl\"", "platform-apis"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("%s in %s", secret, w.Body)
		}
	}
	r := rule(t, h, "alice-token")
	for _, x := range r["relaxations"].([]any) {
		x := x.(map[string]any)
		if (x["field"] == "excludedRules" || x["field"] == "allow") && x["to"] != "masked" {
			t.Errorf("list relaxation shown: %v", x)
		}
	}
}

// A policy of the caller's own namespace it may not read is masked too.
func TestRouteViewOwnNamespaceMasked(t *testing.T) {
	h := viewServer(t, fakeAuthz{"alice get httproutes shop web": true})
	r := rule(t, h, "alice-token")
	waf := r["waf"].(map[string]any)
	if len(waf["excludedRules"].([]any)) != 0 || len(waf["excludedTargets"].([]any)) != 0 || waf["excludedElsewhere"] != true {
		t.Errorf("%v", waf)
	}
	if r["origins"].(map[string]any)["level"] != "shop" {
		t.Errorf("%v", r["origins"])
	}
}

func TestRouteViewFull(t *testing.T) {
	h := viewServer(t, fakeAuthz{
		"admin get httproutes shop web":      true,
		"admin get wafpolicies shop own":     true,
		"admin get wafpolicies infra sys":    true,
		"admin get accesspolicies shop acl":  true,
		"admin get accesspolicies infra acl": true,
	})
	r := rule(t, h, "admin-token")
	if r["notAcceptedByProxies"] != "unknown" || r["notAcceptedByProxiesSeenFrom"] == nil {
		t.Errorf("acceptance: %v %v", r["notAcceptedByProxies"], r["notAcceptedByProxiesSeenFrom"])
	}
	waf := r["waf"].(map[string]any)
	if !reflect.DeepEqual(waf["excludedRules"], []any{920350.0, 942100.0}) || waf["excludedElsewhere"] != false {
		t.Errorf("%v", waf)
	}
	if d, _ := waf["context"].(map[string]any)["definition"].(map[string]any); d["configMap"] != "platform-apis" || d["key"] != "shop.json" || d["base"] != "/api" {
		t.Errorf("context definition: %v", waf["context"])
	}
	acc := r["access"].(map[string]any)
	if acc["allow"] != "listed" || !reflect.DeepEqual(acc["allowEntries"], []any{"192.0.2.0/24"}) || len(acc["deny"].([]any)) != 2 || acc["deniedElsewhere"] != false {
		t.Errorf("%v", acc)
	}
	if got := r["relaxations"].([]any)[0].(map[string]any); got["against"] != "infra/sys" || got["from"] != "balanced" {
		t.Errorf("%v", got)
	}
}

// A route accepted in status but not in this replica's snapshot is
// unknown here, and a view too large to write is refused.
func TestRouteViewUnknownAndTooLarge(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	ns := gatewayv1.Namespace("infra")
	parent := gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{ParentRef: gatewayv1.ParentReference{Namespace: &ns, Name: "edge"},
		ControllerName: controller.ControllerName, Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()}}}}}
	objs := []client.Object{
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "late"}, Status: gatewayv1.HTTPRouteStatus{RouteStatus: parent}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "big"}, Status: gatewayv1.HTTPRouteStatus{RouteStatus: parent}},
	}
	excluded := make([]int64, 1000)
	for i := range excluded {
		excluded[i] = int64(900000 + i)
	}
	snap := &snapshot.Snapshot{Attachments: []policy.Attachment{{Route: ref("shop", "big"), Gateway: ref("infra", "edge")}}, Routes: map[string]snapshot.Route{},
		WAFPolicies: map[policy.ObjectRef]policy.WAFSpec{ref("shop", "own"): {ExcludedRules: excluded}}}
	for i := range 2000 {
		snap.Routes[fmt.Sprintf("shop.big.r%d", i)] = snapshot.Route{Owner: ref("shop", "big"), State: snapshot.Applied,
			Spec: policy.WAFSpec{ExcludedRules: excluded}, Contributors: []policy.ObjectRef{ref("shop", "own")}}
	}
	h := mustHandler(t, Config{
		Authn:     fakeAuthn{"alice-token": alice},
		Authz:     fakeAuthz{"alice list httproutes shop ": true, "alice get httproutes shop late": true, "alice get httproutes shop big": true, "alice get wafpolicies shop own": true},
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(),
		Snapshots: fakeSnapshots{controller.SnapshotKey("infra", "edge"): snap},
		Log:       logr.Discard(),
	})
	w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/late", "alice-token")
	att := decode(t, w.Body.Bytes())["attachments"].([]any)[0].(map[string]any)
	if att["served"] != false || att["rules"] != nil {
		t.Errorf("not in the snapshot: %v", att)
	}
	items := decode(t, call(h, "GET", "/api/v1/namespaces/shop/httproutes", "alice-token").Body.Bytes())["items"].([]any)
	if g := items[1].(map[string]any)["gateways"].([]any)[0].(map[string]any); g["served"] != false || g["unavailableRules"] != nil {
		t.Errorf("listed while not in the snapshot: %v", g)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/big", "alice-token"); w.Code != 503 || w.Body.Len() > 4096 {
		t.Errorf("too large: %d, %d bytes", w.Code, w.Body.Len())
	}
}
