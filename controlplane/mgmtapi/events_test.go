package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

type fakeEvents struct {
	unattributed bool
	queries      []eventstore.Query
	items        []eventstore.Event
	hold         chan struct{}
	holding      chan struct{}
}

func (f *fakeEvents) ListEvents(_ context.Context, q eventstore.Query) ([]eventstore.Event, error) {
	if f.hold != nil {
		f.holding <- struct{}{}
		<-f.hold
		return nil, nil
	}
	f.queries = append(f.queries, q)
	return f.items, nil
}

func (f *fakeEvents) Unattributed(context.Context, eventstore.Query) (bool, error) {
	return f.unattributed, nil
}

func (f *fakeEvents) Counts(_ context.Context, q eventstore.Query) (eventstore.Counts, error) {
	f.queries = append(f.queries, q)
	return eventstore.Counts{Blocked: 7, Flagged: 2, Unjudged: 1, Total: 30}, nil
}

func (f *fakeEvents) Summary(_ context.Context, q eventstore.Query) ([]eventstore.ReasonCount, error) {
	f.queries = append(f.queries, q)
	return []eventstore.ReasonCount{{Reason: "route-off", Passed: 2, Refused: 1}}, nil
}

func eventServer(t *testing.T, authz fakeAuthz, events EventQuerier) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, gatewayv1.Install, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	class := "mxwaf"
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: class}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: gatewayv1.ObjectName(class)}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "reborn", CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour))}, Spec: gatewayv1.GatewaySpec{GatewayClassName: gatewayv1.ObjectName(class)}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "gw"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: gatewayv1.ObjectName(class)}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "secret-team"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "reborn", CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour))}},
	}
	snaps := fakeSnapshots{
		controller.SnapshotKey("infra", "edge"):   {Gateway: "infra.edge", Attachments: []policy.Attachment{{Route: ref("shop", "web")}}},
		controller.SnapshotKey("infra", "reborn"): {Gateway: "infra.reborn"},
		controller.SnapshotKey("infra", "gone"):   {Gateway: "infra.gone"},
		controller.SnapshotKey("team", "gw"):      {Gateway: "team.gw", Attachments: []policy.Attachment{{Route: ref("other", "x")}, {Route: ref("reborn", "x")}}},
	}
	return mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice, "bob-token": bob}, Authz: authz,
		Reader: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Snapshots: snaps, Events: events, Log: logr.Discard()})
}

const canList = "alice list httproutes shop "

func TestEventsNeedTheNamespacesPermission(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	const base = "/api/v1/namespaces/"
	for name, c := range map[string]struct {
		path, token string
		want        int
	}{
		"no token":         {base + "shop/events", "", http.StatusUnauthorized},
		"other caller":     {base + "shop/events", "bob-token", http.StatusForbidden},
		"other namespace":  {base + "other/events", "alice-token", http.StatusForbidden},
		"bad name":         {base + "SHOP/events", "alice-token", http.StatusForbidden},
		"summary too":      {base + "other/events/uninspected-summary", "alice-token", http.StatusForbidden},
		"platform view":    {base + "infra/gateways/edge/events", "alice-token", http.StatusForbidden},
		"platform summary": {base + "infra/gateways/edge/events/uninspected-summary", "alice-token", http.StatusForbidden},
	} {
		if w := call(h, "GET", c.path, c.token); w.Code != c.want {
			t.Errorf("%s: %d, want %d", name, w.Code, c.want)
		}
	}
	if len(ev.queries) != 0 {
		t.Errorf("the store was asked: %+v", ev.queries)
	}
}

// What a caller can see is bounded by the gateways that really serve the
// namespace, whatever an event claims.
func TestTenantScope(t *testing.T) {
	now := time.Now()
	ev := &fakeEvents{items: []eventstore.Event{{Time: now, Gateway: "infra.edge", Namespace: "shop", Type: "decision"}}}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	w := call(h, "GET", "/api/v1/namespaces/shop/events?type=uninspected&reason=route-off&route=web", "alice-token")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	q := ev.queries[0]
	if q.Namespace != "shop" || len(q.Gateways) != 1 || q.Gateways[0] != "infra.edge" || q.Kind != eventstore.KindUninspected || q.Reason != "route-off" || q.Route != "web" {
		t.Errorf("%+v", q)
	}
	if strings.Contains(w.Body.String(), "infra.edge") {
		t.Errorf("the gateway shows to a tenant: %s", w.Body)
	}
	// A route the namespace has no such attachment for: no gateway, no rows.
	ev.queries = nil
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?route=nope", "alice-token"); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	if len(ev.queries[0].Gateways) != 0 {
		t.Errorf("%+v", ev.queries[0])
	}
	ev.queries = nil
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?type=blocked", "alice-token"); w.Code != http.StatusOK || ev.queries[0].Kind != eventstore.KindBlocked {
		t.Errorf("blocked: %d %+v", w.Code, ev.queries)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?type=blocked&reason=body-truncated", "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("blocked with a reason: %d", w.Code)
	}
	ev.queries = nil
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?type=release", "alice-token"); w.Code != http.StatusOK || ev.queries[0].Kind != eventstore.KindRelease {
		t.Errorf("release: %d %+v", w.Code, ev.queries)
	}
}

func TestPlatformScopeSeesItsGatewayOnly(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{"alice get gateways/events infra edge": true}, ev)
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/events", "alice-token"); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	q := ev.queries[0]
	if q.Namespace != "" || len(q.Gateways) != 1 || q.Gateways[0] != "infra.edge" {
		t.Errorf("%+v", q)
	}
	if w := call(h, "GET", "/api/v1/namespaces/team/gateways/gw/events", "alice-token"); w.Code != http.StatusForbidden {
		t.Errorf("another gateway: %d", w.Code)
	}
}

// Reading a shared Gateway is not reading what its tenants' clients sent.
func TestReadingAGatewayIsNotReadingItsEvents(t *testing.T) {
	h := eventServer(t, fakeAuthz{"alice get gateways infra edge": true}, &fakeEvents{})
	for _, path := range []string{"events", "events/uninspected-summary"} {
		if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/"+path, "alice-token"); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

// An empty answer must say when it may be empty for want of attribution.
func TestTenantAnswerSaysWhatItMayLack(t *testing.T) {
	ev := &fakeEvents{unattributed: true}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	for _, path := range []string{"events", "events/uninspected-summary"} {
		w := call(h, "GET", "/api/v1/namespaces/shop/"+path, "alice-token")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), incompleteNoRoute) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	ev.unattributed = false
	if w := call(h, "GET", "/api/v1/namespaces/shop/events", "alice-token"); strings.Contains(w.Body.String(), "incomplete") {
		t.Errorf("%s", w.Body)
	}
}

func TestEventQueryBounds(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	for name, q := range map[string]string{
		"type":      "type=everything",
		"reason":    "reason=" + url.QueryEscape("' OR 1=1--"),
		"route":     "route=" + url.QueryEscape("a b"),
		"since":     "since=yesterday",
		"until":     "until=now",
		"reversed":  "since=2026-11-02T00:00:00Z&until=2026-11-01T00:00:00Z",
		"too long":  "since=2026-01-01T00:00:00Z&until=2026-11-01T00:00:00Z",
		"twice":     "route=a&route=b",
		"limit":     "limit=100000",
		"unknown":   "gateway=infra.edge",
		"bad token": "continue=abc",
	} {
		if w := call(h, "GET", "/api/v1/namespaces/shop/events?"+q, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/events/uninspected-summary?limit=5", "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("summary limit: %d", w.Code)
	}
	if len(ev.queries) != 0 {
		t.Errorf("%+v", ev.queries)
	}
}

func TestEventPagingIsBoundToTheQuery(t *testing.T) {
	now := time.Now()
	ev := &fakeEvents{items: []eventstore.Event{{ID: 7, Time: now, Type: "decision"}}}
	h := eventServer(t, fakeAuthz{canList: true, "bob list httproutes shop ": true}, ev)
	w := call(h, "GET", "/api/v1/namespaces/shop/events?limit=1", "alice-token")
	var body struct {
		Continue string `json:"continue"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Continue == "" {
		t.Fatalf("%s %v", w.Body, err)
	}
	tok := url.QueryEscape(body.Continue)
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?limit=1&continue="+tok, "alice-token"); w.Code != http.StatusOK {
		t.Errorf("%d", w.Code)
	}
	q := ev.queries[1]
	if q.AfterID != 7 || q.AfterTime.UnixMicro() != now.UnixMicro() {
		t.Errorf("%+v", q)
	}
	for name, target := range map[string][2]string{
		"another caller": {"/api/v1/namespaces/shop/events?limit=1&continue=" + tok, "bob-token"},
		"another query":  {"/api/v1/namespaces/shop/events?limit=1&route=web&continue=" + tok, "alice-token"},
	} {
		if w := call(h, "GET", target[0], target[1]); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestNoEventStore(t *testing.T) {
	h := eventServer(t, fakeAuthz{canList: true}, nil)
	if w := call(h, "GET", "/api/v1/namespaces/shop/events", "alice-token"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("%d", w.Code)
	}
}

func TestSummary(t *testing.T) {
	h := eventServer(t, fakeAuthz{canList: true}, &fakeEvents{})
	w := call(h, "GET", "/api/v1/namespaces/shop/events/uninspected-summary", "alice-token")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reason":"route-off","passed":2,"refused":1`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestNamespacesAreThoseTheCallerMayRead(t *testing.T) {
	h := eventServer(t, fakeAuthz{canList: true, "alice list wafpolicies other ": true}, nil)
	w := call(h, "GET", "/api/v1/namespaces", "alice-token")
	if w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	var body struct {
		Items []string `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || strings.Join(body.Items, ",") != "other,shop" {
		t.Errorf("%s %v", w.Body, err)
	}
	w = call(h, "GET", "/api/v1/namespaces", "bob-token")
	if !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%s", w.Body)
	}
}

// A namespace's name can come back with another owner.
func TestEventsStartWithTheNamespace(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{"alice list httproutes reborn ": true}, ev)
	since := url.QueryEscape(time.Now().Add(-48 * time.Hour).Format(time.RFC3339))
	if w := call(h, "GET", "/api/v1/namespaces/reborn/events?since="+since, "alice-token"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := time.Since(ev.queries[0].Since); got > 2*time.Hour {
		t.Errorf("reads back %v", got)
	}
	// Wholly from before it: no events, and no need to ask.
	until := url.QueryEscape(time.Now().Add(-47 * time.Hour).Format(time.RFC3339))
	w := call(h, "GET", "/api/v1/namespaces/reborn/events?since="+since+"&until="+until, "alice-token")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if ev.queries[len(ev.queries)-1].Gateways != nil {
		t.Errorf("%+v", ev.queries[len(ev.queries)-1])
	}
}

// With no gateway serving it now, an empty answer has to say why.
func TestRouteOnNoGatewaySaysSo(t *testing.T) {
	h := eventServer(t, fakeAuthz{canList: true}, &fakeEvents{})
	w := call(h, "GET", "/api/v1/namespaces/shop/events?route=gone", "alice-token")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), incompleteNotServed) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	w = call(h, "GET", "/api/v1/namespaces/shop/events?route=web", "alice-token")
	if strings.Contains(w.Body.String(), incompleteNotServed) {
		t.Errorf("%s", w.Body)
	}
}

// One caller's slow queries leave connections for the others.
func TestEventQueriesPerCaller(t *testing.T) {
	ev := &fakeEvents{hold: make(chan struct{}), holding: make(chan struct{}, 8)}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	done := make(chan int, eventQueriesPerCaller)
	for range eventQueriesPerCaller {
		go func() { done <- call(h, "GET", "/api/v1/namespaces/shop/events", "alice-token").Code }()
	}
	for range eventQueriesPerCaller {
		<-ev.holding
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/events", "alice-token"); w.Code != http.StatusTooManyRequests {
		t.Errorf("%d", w.Code)
	}
	// Another caller still gets as far as its own permissions.
	if w := call(h, "GET", "/api/v1/namespaces/shop/events", "bob-token"); w.Code != http.StatusForbidden {
		t.Errorf("%d", w.Code)
	}
	close(ev.hold)
	for range eventQueriesPerCaller {
		if code := <-done; code != http.StatusOK {
			t.Errorf("%d", code)
		}
	}
	ev.hold = nil
	if w := call(h, "GET", "/api/v1/namespaces/shop/events", "alice-token"); w.Code != http.StatusOK {
		t.Errorf("the slots were not given back: %d", w.Code)
	}
}

// A Gateway's name can come back with another owner: its view starts when
// the Gateway now under the name was made, for the list and the summary.
func TestPlatformScopeStartsAtTheGateway(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{"alice get gateways/events infra reborn": true, "alice get gateways/events infra gone": true}, ev)
	for _, path := range []string{"events", "events/uninspected-summary"} {
		ev.queries = nil
		if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/reborn/"+path, "alice-token"); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if q := ev.queries[0]; q.Since.Before(time.Now().Add(-time.Hour-time.Minute)) || len(q.Gateways) != 1 {
			t.Errorf("%s: the query reaches %v, before the Gateway was made", path, q.Since)
		}
		// A window wholly before it reads nothing.
		ev.queries = nil
		until := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
		if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/reborn/"+path+"?until="+until, "alice-token"); w.Code != http.StatusOK {
			t.Fatalf("%s before: %d", path, w.Code)
		}
		for _, q := range ev.queries {
			if len(q.Gateways) != 0 {
				t.Errorf("%s before: %+v", path, q)
			}
		}
		// Served still, but no Gateway under the name: nothing to read.
		if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/gone/"+path, "alice-token"); w.Code != http.StatusNotFound {
			t.Errorf("%s gone: %d", path, w.Code)
		}
	}
}

// Counts of a namespace's events by what they came to, for the console's
// figures; a range of at most 7 days, no kind or reason.
func TestNamespaceCounts(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{canList: true}, ev)
	w := call(h, "GET", "/api/v1/namespaces/shop/events/counts", "alice-token")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"counts":{"blocked":7,"flagged":2,"unjudged":1,"total":30}`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if q := ev.queries[len(ev.queries)-1]; q.Namespace != "shop" || !q.Tenant || q.Kind != "" {
		t.Errorf("%+v", q)
	}
	if w := call(h, "GET", "/api/v1/namespaces/other/events/counts", "alice-token"); w.Code != http.StatusForbidden {
		t.Errorf("another namespace: %d", w.Code)
	}
	since := url.QueryEscape(time.Now().Add(-8 * 24 * time.Hour).Format(time.RFC3339))
	if w := call(h, "GET", "/api/v1/namespaces/shop/events/counts?since="+since, "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("8 days: %d", w.Code)
	}
	// "The last 7 days" from the page's clock, a little older than the
	// server's own 7 days by the time it arrives: counted, not refused.
	late := url.QueryEscape(time.Now().Add(-7*24*time.Hour - 5*time.Second).Format(time.RFC3339Nano))
	if w := call(h, "GET", "/api/v1/namespaces/shop/events/counts?since="+late, "alice-token"); w.Code != http.StatusOK {
		t.Errorf("7 days from a page's clock: %d %s", w.Code, w.Body)
	}
	// Refused before anything is read for it.
	before := len(ev.queries)
	for _, q := range []string{"type=blocked", "reason=route-off", "limit=5", "since=" + since} {
		if w := call(h, "GET", "/api/v1/namespaces/shop/events/counts?"+q, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, w.Code)
		}
		if w := call(h, "GET", "/api/v1/events/counts?"+q, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("platform %s: %d", q, w.Code)
		}
	}
	if len(ev.queries) != before {
		t.Errorf("refused requests read %d times", len(ev.queries)-before)
	}
}

// Every namespace's counts: global administrators alone (a cluster-wide
// list of WAF policies), as the platform's traffic view.
func TestPlatformCounts(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{canList: true, "alice list wafpolicies  ": true}, ev)
	if w := call(h, "GET", "/api/v1/events/counts", "bob-token"); w.Code != http.StatusForbidden {
		t.Errorf("not a global administrator: %d", w.Code)
	}
	w := call(h, "GET", "/api/v1/events/counts", "alice-token")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"blocked":7`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if q := ev.queries[len(ev.queries)-1]; q.Namespace != "" || q.Tenant {
		t.Errorf("%+v", q)
	}
	if w := call(h, "GET", "/api/v1/events/counts?route=web", "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("route without a namespace: %d", w.Code)
	}
}

// A request id narrows a list to that request, within the scope the caller
// has anyway: it never reaches another namespace or gateway.
func TestEventsByRequestID(t *testing.T) {
	ev := &fakeEvents{}
	h := eventServer(t, fakeAuthz{canList: true, "alice get gateways/events infra edge": true, "alice list wafpolicies  ": true}, ev)
	const id = "0f8fad5b-d9cb-469f-a165-70867728950e"
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?requestId="+id, "alice-token"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	q := ev.queries[0]
	if q.RequestID != id || q.Namespace != "shop" || !q.Tenant || len(q.Gateways) != 1 || q.Gateways[0] != "infra.edge" {
		t.Errorf("%+v", q)
	}
	ev.queries = nil
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/edge/events?requestId="+id, "alice-token"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if q := ev.queries[0]; q.RequestID != id || q.Namespace != "" || len(q.Gateways) != 1 || q.Gateways[0] != "infra.edge" {
		t.Errorf("%+v", q)
	}
	// No request id opens what the caller may not list.
	ev.queries = nil
	for _, path := range []string{"other/events", "team/gateways/gw/events"} {
		if w := call(h, "GET", "/api/v1/namespaces/"+path+"?requestId="+id, "alice-token"); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	for name, raw := range map[string]string{
		"too long":  strings.Repeat("a", 65),
		"quote":     url.QueryEscape("' OR '1'='1"),
		"percent":   url.QueryEscape("abc%"),
		"underline": "a_b",
		"space":     url.QueryEscape("a b"),
		"non-ascii": url.QueryEscape("ａbc"),
		"twice":     id + "&requestId=" + id,
	} {
		if w := call(h, "GET", "/api/v1/namespaces/shop/events?requestId="+raw, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// Counts and the summary take no request id.
	for _, path := range []string{"/api/v1/namespaces/shop/events/counts", "/api/v1/events/counts",
		"/api/v1/namespaces/shop/events/uninspected-summary", "/api/v1/namespaces/infra/gateways/edge/events/uninspected-summary"} {
		if w := call(h, "GET", path+"?requestId="+id, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if len(ev.queries) != 0 {
		t.Errorf("the store was asked: %+v", ev.queries)
	}
	// A page's token is bound to the request id it was made for.
	ev.items = []eventstore.Event{{ID: 7, Time: time.Now(), Type: "decision"}}
	w := call(h, "GET", "/api/v1/namespaces/shop/events?limit=1&requestId="+id, "alice-token")
	var body struct {
		Continue string `json:"continue"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Continue == "" {
		t.Fatalf("%s %v", w.Body, err)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/events?limit=1&continue="+url.QueryEscape(body.Continue), "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("token reused without the request id: %d", w.Code)
	}
}
