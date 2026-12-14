package mgmtapi

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// linkServer has the platform's Gateway infra/edge with an HTTP and a TCP
// listener, routes on it from two tenants (shop, team), and one route of
// shop on another Gateway.
func linkServer(t *testing.T, authz Authorizer, extra ...client.Object) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	infra := gatewayv1.Namespace("infra")
	cond := func(typ string, s metav1.ConditionStatus, reason string) metav1.Condition {
		return metav1.Condition{Type: typ, Status: s, Reason: reason, ObservedGeneration: 1, LastTransitionTime: metav1.Now()}
	}
	on := func(gw string, section string) gatewayv1.RouteParentStatus {
		p := gatewayv1.RouteParentStatus{ParentRef: gatewayv1.ParentReference{Namespace: &infra, Name: gatewayv1.ObjectName(gw)}, ControllerName: controller.ControllerName,
			Conditions: []metav1.Condition{cond("Accepted", metav1.ConditionTrue, "Accepted")}}
		if section != "" {
			p.ParentRef.SectionName = ptrTo(gatewayv1.SectionName(section))
		}
		return p
	}
	exact := gatewayv1.PathMatchExact
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "infra"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge", Generation: 1}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf",
			Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}, {Name: "db", Port: 5432, Protocol: gatewayv1.TCPProtocolType}}},
			Status: gatewayv1.GatewayStatus{Listeners: []gatewayv1.ListenerStatus{
				{Name: "http", Conditions: []metav1.Condition{cond("Accepted", metav1.ConditionTrue, "Accepted"), cond("Programmed", metav1.ConditionTrue, "Programmed")}},
				{Name: "db", Conditions: []metav1.Condition{cond("Accepted", metav1.ConditionTrue, "Accepted"), cond("Programmed", metav1.ConditionFalse, "Pending")}},
			}}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "inner"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
			Spec: gatewayv1.HTTPRouteSpec{Hostnames: []gatewayv1.Hostname{"shop.example"}, Rules: []gatewayv1.HTTPRouteRule{{
				Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &exact, Value: ptrTo("/cart")},
					Headers: []gatewayv1.HTTPHeaderMatch{{Name: "X-Debug", Value: "match-s3cret"}}}},
				Filters: []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
					RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{Set: []gatewayv1.HTTPHeader{{Name: "Authorization", Value: "Bearer set-s3cret"}}, Remove: []string{"Cookie"}}}},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: "cart", Namespace: ptrTo(gatewayv1.Namespace("backends")), Port: ptrTo(gatewayv1.PortNumber(8080))}, Weight: ptrTo(int32(90))}}},
			}}},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{on("edge", "http")}}}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "app"},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{on("edge", "")}}}},
		&gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "elsewhere"},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{on("inner", "")}}}},
		&v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "cart-lb"},
			Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: "cart"}}},
			Status: v1alpha1.BackendPolicyStatus{Targets: []v1alpha1.BackendPolicyTargetStatus{{TargetRef: v1alpha1.BackendPolicyStatusRef{Kind: "Service", Name: "cart"},
				Conditions: []metav1.Condition{cond("Accepted", metav1.ConditionTrue, "Accepted")}}}}},
		&gatewayv1.TCPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "db"},
			Status: gatewayv1.TCPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{on("edge", "db")}}}},
	}
	objs = append(objs, extra...)
	snap := &snapshot.Snapshot{
		Version:     "v1",
		Attachments: []policy.Attachment{{Route: ref("shop", "web"), Gateway: ref("infra", "edge")}, {Route: ref("team", "app"), Gateway: ref("infra", "edge")}},
		Routes: map[string]snapshot.Route{
			"shop.web.r0-m0": {Owner: ref("shop", "web"), State: snapshot.Applied, Spec: policy.WAFSpec{Mode: policy.ModeBlock}},
			"shop.web.r0-m1": {Owner: ref("shop", "web"), State: snapshot.Degraded, Spec: policy.WAFSpec{Mode: policy.ModeObserve}},
			"shop.web.r0-m2": {Owner: ref("shop", "web"), State: snapshot.Applied, Spec: policy.WAFSpec{Mode: policy.ModeBlock}},
			"team.app.r0-m0": {Owner: ref("team", "app"), State: snapshot.Uninspected},
		},
	}
	return mustHandler(t, Config{
		Authn:     fakeAuthn{"alice-token": alice, "bob-token": bob, "carol-token": carol},
		Authz:     authz,
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(),
		Snapshots: fakeSnapshots{controller.SnapshotKey("infra", "edge"): snap},
		Kinds:     map[string]bool{"TCPRoute": true, "BackendPolicy": true},
		Log:       logr.Discard(),
	})
}

func kindNames(items any) []string {
	var out []string
	for _, it := range items.([]any) {
		m := it.(map[string]any)
		kind, _ := m["kind"].(string)
		if kind == "" {
			kind = "HTTPRoute"
		}
		md := m["metadata"].(map[string]any)
		out = append(out, kind+" "+md["namespace"].(string)+"/"+md["name"].(string))
	}
	return out
}

// A tenant sees on the Gateway only the routes of namespaces it may list,
// of each kind; nothing says others are there.
func TestGatewayRoutes(t *testing.T) {
	h := linkServer(t, fakeAuthz{
		"alice get gateways infra edge": true, "alice list httproutes shop ": true, "alice list tcproutes shop ": true,
		"carol get gateways infra edge": true, "carol list httproutes  ": true,
		"bob list httproutes  ": true,
	})
	for _, c := range []struct {
		token string
		want  []string
	}{
		{"alice-token", []string{"HTTPRoute shop/web", "TCPRoute shop/db"}},
		{"carol-token", []string{"HTTPRoute shop/web", "HTTPRoute team/app"}},
	} {
		w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/routes", c.token)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", c.token, w.Code, w.Body)
		}
		items := decode(t, w.Body.Bytes())["items"].([]any)
		if got := kindNames(items); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.token, got, c.want)
		}
		if strings.Contains(w.Body.String(), "elsewhere") || (c.token == "alice-token" && strings.Contains(w.Body.String(), "team")) {
			t.Errorf("%s: %s", c.token, w.Body)
		}
		for _, it := range items {
			if gws := it.(map[string]any)["gateways"].([]any); len(gws) != 1 {
				t.Errorf("%s: only this Gateway's entry: %v", c.token, gws)
			}
		}
		if c.token == "alice-token" {
			web := items[0].(map[string]any)["gateways"].([]any)[0].(map[string]any)
			if !reflect.DeepEqual(web["sectionNames"], []any{"http"}) || !reflect.DeepEqual(web["wafModes"], []any{"Block", "Observe"}) || web["served"] != true || web["degradedRules"] != 1.0 {
				t.Errorf("web: %v", web)
			}
			db := items[1].(map[string]any)["gateways"].([]any)[0].(map[string]any)
			if db["served"] != true || db["wafModes"] != nil || db["unavailableRules"] != nil || !reflect.DeepEqual(db["sectionNames"], []any{"db"}) {
				t.Errorf("db: %v", db)
			}
		} else {
			app := items[1].(map[string]any)["gateways"].([]any)[0].(map[string]any)
			// Attached to the whole Gateway; uninspected only: no modes.
			if app["sectionNames"] != nil || app["wafModes"] != nil || app["uninspectedRules"] != 1.0 {
				t.Errorf("app: %v", app)
			}
		}
	}
	// Cluster-wide route access without the Gateway is not enough.
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/routes", "bob-token"); w.Code != 403 {
		t.Errorf("without the Gateway: %d", w.Code)
	}
	var paged []string
	tok := ""
	for range 4 {
		target := "/api/v1/namespaces/infra/gateways/edge/routes?limit=1"
		if tok != "" {
			target += "&continue=" + tok
		}
		m := decode(t, call(h, "GET", target, "carol-token").Body.Bytes())
		paged = append(paged, kindNames(m["items"])...)
		if tok, _ = m["continue"].(string); tok == "" {
			break
		}
	}
	if !reflect.DeepEqual(paged, []string{"HTTPRoute shop/web", "HTTPRoute team/app"}) {
		t.Errorf("one by one: %v", paged)
	}
}

func TestListenerStatusAndRouteSpec(t *testing.T) {
	h := linkServer(t, fakeAuthz{"alice get gateways infra edge": true, "alice get httproutes shop web": true, "alice list tcproutes shop ": true})
	m := decode(t, call(h, "GET", "/api/v1/namespaces/infra/gateways/edge", "alice-token").Body.Bytes())
	ls := m["listeners"].([]any)
	httpL, db := ls[0].(map[string]any), ls[1].(map[string]any)
	if httpL["served"] != true || httpL["programmed"] != true || db["served"] != true || db["programmed"] != false {
		t.Errorf("listeners: %v", ls)
	}
	w := call(h, "GET", "/api/v1/namespaces/shop/httproutes/web", "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// Values of matched or set headers never leave.
	if strings.Contains(w.Body.String(), "s3cret") {
		t.Errorf("header values in the view: %s", w.Body)
	}
	route := decode(t, w.Body.Bytes())
	if att := route["attachments"].([]any)[0].(map[string]any); !reflect.DeepEqual(att["sectionNames"], []any{"http"}) {
		t.Errorf("attachment: %v", att)
	}
	// Without a forwarder nothing is editable, and nothing to start from.
	if ed := route["edit"].(map[string]any); ed["editable"] != false || ed["wizardSpec"] != nil || ed["reason"] == "" {
		t.Errorf("edit: %v", ed)
	}
	rule := route["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	want := map[string]any{
		"matches":  []any{map[string]any{"path": map[string]any{"type": "Exact", "value": "/cart"}, "headers": []any{"X-Debug"}}},
		"backends": []any{map[string]any{"namespace": "backends", "name": "cart", "port": 8080.0, "weight": 90.0}},
		"filters":  []any{map[string]any{"type": "RequestHeaderModifier", "set": []any{"Authorization"}, "remove": []any{"Cookie"}}},
	}
	if !reflect.DeepEqual(rule, want) {
		t.Errorf("rule: %v\nwant %v", rule, want)
	}
	w = call(h, "GET", "/api/v1/namespaces/shop/tcproutes", "alice-token")
	if items := decode(t, w.Body.Bytes())["items"]; w.Code != 200 || !reflect.DeepEqual(kindNames(items), []string{"TCPRoute shop/db"}) {
		t.Errorf("tcproutes: %d %s", w.Code, w.Body)
	}
	// Not served by the cluster: not listed.
	if w := call(h, "GET", "/api/v1/namespaces/shop/tlsroutes", "alice-token"); w.Code != 404 {
		t.Errorf("tlsroutes: %d", w.Code)
	}
	if info := decode(t, call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes()); !reflect.DeepEqual(info["routeKinds"], []any{"HTTPRoute", "TCPRoute"}) {
		t.Errorf("info: %v", info["routeKinds"])
	}
}

// The read-only policies: there for the kinds the cluster serves, never
// written here.
func TestReadOnlyPolicies(t *testing.T) {
	h := linkServer(t, fakeAuthz{"alice list backendpolicies shop ": true, "alice get backendpolicies shop cart-lb": true})
	w := call(h, "GET", "/api/v1/namespaces/shop/backendpolicies", "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	items := decode(t, w.Body.Bytes())["items"].([]any)
	if got := names(items); !reflect.DeepEqual(got, []string{"shop/cart-lb"}) {
		t.Fatalf("%v", got)
	}
	targets := items[0].(map[string]any)["status"].(map[string]any)["targets"].([]any)
	if tg := targets[0].(map[string]any); len(targets) != 1 || tg["target"] != "Service/cart" || tg["conditions"].([]any)[0].(map[string]any)["status"] != "True" {
		t.Errorf("targets: %v", targets)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/backendpolicies/cart-lb", "alice-token"); w.Code != 200 {
		t.Errorf("get: %d", w.Code)
	}
	if w := call(h, "POST", "/api/v1/namespaces/shop/backendpolicies", "alice-token"); w.Code != 405 {
		t.Errorf("write: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/backendpolicies", "bob-token"); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
	// Not served by the cluster: not there.
	if w := call(h, "GET", "/api/v1/namespaces/shop/gatewaypolicies", "alice-token"); w.Code != 404 {
		t.Errorf("gatewaypolicies: %d", w.Code)
	}
	if info := decode(t, call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes()); !reflect.DeepEqual(info["readOnlyPolicies"], []any{"backendpolicies"}) {
		t.Errorf("info: %v", info["readOnlyPolicies"])
	}
}

// countingAuthz counts the reviews asked of it.
type countingAuthz struct {
	fakeAuthz
	n *int
}

func (c countingAuthz) Allowed(ctx context.Context, u User, a Attributes) (bool, error) {
	*c.n++
	return c.fakeAuthz.Allowed(ctx, u, a)
}

// Others' routes on a shared Gateway change neither what a tenant is
// answered nor how many reviews it takes: which namespaces are checked
// follows from the cluster's namespaces, not from the routes attached.
func TestGatewayRoutesChecksDoNotDependOnOthers(t *testing.T) {
	infra := gatewayv1.Namespace("infra")
	// With infra, shop and team, 97 more make the 100 checked one by one.
	others := func(withRoutes bool) []client.Object {
		var out []client.Object
		for i := range 97 {
			ns := fmt.Sprintf("other-%02d", i)
			out = append(out, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
			if withRoutes {
				out = append(out, &gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "r"},
					Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{
						ParentRef: gatewayv1.ParentReference{Namespace: &infra, Name: "edge"}, ControllerName: controller.ControllerName}}}}})
			}
		}
		return out
	}
	grants := fakeAuthz{"alice get gateways infra edge": true, "alice list httproutes shop ": true, "alice list tcproutes shop ": true}
	answer := func(withRoutes bool) (int, string) {
		n := 0
		h := linkServer(t, countingAuthz{grants, &n}, others(withRoutes)...)
		w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/routes", "alice-token")
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return n, w.Body.String()
	}
	n0, body0 := answer(false)
	n1, body1 := answer(true)
	if n0 != n1 || body0 != body1 {
		t.Errorf("reviews %d vs %d; answers\n%s\n%s", n0, n1, body0, body1)
	}
	if m := decode(t, []byte(body1)); m["truncated"] != false || !reflect.DeepEqual(kindNames(m["items"]), []string{"HTTPRoute shop/web", "TCPRoute shop/db"}) {
		t.Errorf("answer: %s", body1)
	}
	// More namespaces than are checked one by one: the first of them by
	// name are, and the answer says so instead of failing.
	more := append(others(true), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "a-first"}})
	h := linkServer(t, grants, more...)
	w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/routes", "alice-token")
	// team, last by name, is past the checks; shop is the hundredth.
	if m := decode(t, w.Body.Bytes()); w.Code != 200 || m["truncated"] != true || len(kindNames(m["items"])) != 2 {
		t.Errorf("past the checks: %d %s", w.Code, w.Body)
	}
}

// An account reads the routes the WAF does not see and the read-only
// policies in its namespaces, writes none of them, and its scope on a
// Gateway's routes is its namespaces, with no review per namespace.
func TestAccountsReadUninspectedRoutesAndPolicies(t *testing.T) {
	admin := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop"}}
	for _, res := range [][2]string{
		{gatewayGroup, "grpcroutes"}, {gatewayGroup, "tlsroutes"}, {gatewayGroup, "tcproutes"},
		{v1alpha1.GroupVersion.Group, "backendpolicies"}, {v1alpha1.GroupVersion.Group, "gatewaypolicies"},
		{gatewayv1.GroupName, "backendtlspolicies"},
	} {
		at := func(verb, ns string) Attributes {
			return Attributes{Group: res[0], Resource: res[1], Verb: verb, Namespace: ns}
		}
		if !accountAllows(admin, at("list", "shop")) || !accountAllows(admin, at("get", "shop")) {
			t.Errorf("%v: not read in the account's namespace", res)
		}
		if accountAllows(admin, at("list", "bank")) {
			t.Errorf("%v: read outside the account's namespaces", res)
		}
		for _, v := range []string{"create", "patch", "delete"} {
			if accountAllows(admin, at(v, "shop")) {
				t.Errorf("%v: %s", res, v)
			}
		}
	}
	n := 0
	s := &server{cfg: Config{Authz: accountAuthz{next: countingAuthz{fakeAuthz{}, &n}}}}
	u := User{Name: "ops", account: &admin}
	var names []string
	truncated := false
	r, _ := http.NewRequest("GET", "/", nil)
	scope, err := s.routeScope(r, u, otherRouteKinds[2], &names, &truncated)
	if err != nil || !scope.allows("shop") || scope.allows("bank") || n != 0 || names != nil || truncated {
		t.Errorf("account scope: err %v shop %v bank %v reviews %d names %v", err, scope.allows("shop"), scope.allows("bank"), n, names)
	}
	all := accounts.Account{Name: "root", Role: accounts.Viewer, AllNamespaces: true}
	scope, _ = s.routeScope(r, User{Name: "root", account: &all}, otherRouteKinds[2], &names, &truncated)
	if !scope.all {
		t.Error("an account that sees all namespaces is not cluster-wide")
	}
}

// A forwarded route the Gateway refused is not served, though the Gateway
// has a configuration.
func TestRefusedForwardedRouteIsNotServed(t *testing.T) {
	infra := gatewayv1.Namespace("infra")
	refused := &gatewayv1.TCPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "refused"},
		Status: gatewayv1.TCPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{
			ParentRef: gatewayv1.ParentReference{Namespace: &infra, Name: "edge"}, ControllerName: controller.ControllerName,
			Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "NotAllowedByListeners", LastTransitionTime: metav1.Now()}}}}}}}
	h := linkServer(t, fakeAuthz{"alice get gateways infra edge": true, "alice list tcproutes team ": true}, refused)
	w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/routes", "alice-token")
	items := decode(t, w.Body.Bytes())["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	gw := items[0].(map[string]any)["gateways"].([]any)[0].(map[string]any)
	if gw["accepted"] != false || gw["served"] != false {
		t.Errorf("refused: %v", gw)
	}
}
