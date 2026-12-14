package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/defaults"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// flaggedEvents answers the preview's count of flagged requests.
type flaggedEvents struct {
	fakeEvents
	counts map[string]int64
}

func (f *flaggedEvents) FlaggedByRoute(context.Context, time.Time, time.Time, int) (map[string]int64, bool, error) {
	return f.counts, true, nil
}

func defaultsMap(raw string) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "mxwaf-defaults"}}
	if raw != "" {
		cm.Data = map[string]string{defaults.Key: raw}
	}
	return cm
}

// defaultsServer has two Gateways of ours, infra/edge without the
// trusted-proxies annotation and infra/own with it, and on edge three
// routes: shop/a inheriting everything, shop/b with its own mode, shop/c
// with a body limit under the inspection limits.
func defaultsServer(t *testing.T, audit *[]string, stored string) (http.Handler, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "own", Annotations: map[string]string{v1alpha1.AnnotationTrustedProxies: ""}},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		defaultsMap(stored),
	).Build()
	observe := policy.WAFSpec{}.WithDefaults()
	small := observe
	small.MaxBodyBytes, small.InspectBodyBytes = 64<<10, 64<<10
	own := observe
	own.Mode = policy.ModeBlock
	snap := &snapshot.Snapshot{
		Attachments: []policy.Attachment{{Route: ref("shop", "a"), Gateway: ref("infra", "edge")}, {Route: ref("shop", "b"), Gateway: ref("infra", "edge")}, {Route: ref("shop", "c"), Gateway: ref("infra", "edge")}},
		Routes: map[string]snapshot.Route{
			"shop.a.r0": {Owner: ref("shop", "a"), State: snapshot.Applied, Spec: observe},
			"shop.a.r1": {Owner: ref("shop", "a"), State: snapshot.Applied, Spec: observe},
			"shop.b.r0": {Owner: ref("shop", "b"), State: snapshot.Applied, Spec: own, Origins: map[string]string{"mode": "shop/b"}},
			"shop.c.r0": {Owner: ref("shop", "c"), State: snapshot.Applied, Spec: small, Origins: map[string]string{"maxBodyBytes": "shop/c"}},
			// The challenge's own routes are no owner's.
			"mxwaf-challenge": {Owner: ref("infra", "mxwaf-challenge"), State: snapshot.Applied, Spec: observe},
		},
	}
	ownSnap := &snapshot.Snapshot{TrustedProxiesFrom: "gateway"}
	h := settingsServer(t, audit, func(cfg *Config) {
		cfg.Reader = c
		cfg.Defaults = &KubeDefaults{Reader: c, Writer: c, Namespace: "mxwaf-system", Name: "mxwaf-defaults"}
		cfg.OwnNamespace = "mxwaf-system"
		cfg.Snapshots = fakeSnapshots{controller.SnapshotKey("infra", "edge"): snap, controller.SnapshotKey("infra", "own"): ownSnap}
		cfg.Events = &flaggedEvents{counts: map[string]int64{"shop/a": 7, "shop/b": 100, "shop/c": 3, "other/x": 50}}
	})
	return h, c
}

func readDefaults(t *testing.T, h http.Handler) defaultsView {
	t.Helper()
	w := ask(h, "GET", "/api/v1/settings/defaults", asked{session: testSession})
	var v defaultsView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return v
}

func previewDefaults(t *testing.T, h http.Handler, settings string) (defaultsPreview, int) {
	t.Helper()
	w := ask(h, "POST", "/api/v1/settings/defaults/preview", asked{session: testSession, csrf: accounts.CSRFToken(testSession), body: `{"settings":` + settings + `}`, contentType: "application/json"})
	var p defaultsPreview
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	return p, w.Code
}

func putDefaults(h http.Handler, as asked, body string) *httptest.ResponseRecorder {
	as.body, as.contentType = body, "application/json"
	return ask(h, "PUT", "/api/v1/settings/defaults", as)
}

func TestDefaultsRead(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, `{"trustedProxies":["10.0.0.0/8"]}`)
	for _, rd := range platformReaders {
		if w := ask(h, "GET", "/api/v1/settings/defaults", rd.as); w.Code != rd.want {
			t.Errorf("read, %s: %d", rd.name, w.Code)
		}
	}
	v := readDefaults(t, h)
	if v.BuiltIn.Mode != "Observe" || v.BuiltIn.Level != "Balanced" || v.BuiltIn.InspectBodyBytes != policy.DefaultInspectBodyBytes || v.ResourceVersion == "" ||
		len(v.Warnings) != 1 || v.Limits.MaxTrustedProxies != defaults.MaxTrustedProxies {
		t.Errorf("%+v", v)
	}
}

// The preview counts what would change, route by route, as the merge would
// give it: a route with its own value, or whose body limit clamps the
// inspection limit, is not counted.
func TestDefaultsPreview(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, "")
	p, code := previewDefaults(t, h, `{"mode":"Block","inspectBodyBytes":2097152,"trustedProxies":["192.0.2.0/24"]}`)
	if code != 200 {
		t.Fatalf("%d %+v", code, p)
	}
	// shop/c sets its body limit only: its mode follows too.
	if a := p.Affected["mode"]; a == nil || a.Count != 2 || a.Sample[0] != "shop/a" || a.Sample[1] != "shop/c" {
		t.Errorf("mode: %+v", a)
	}
	// shop/c's body limit keeps its inspection limit where it is.
	if a := p.Affected["inspectBodyBytes"]; a == nil || a.Count != 2 || strings.Join(a.Sample, ",") != "shop/a,shop/b" {
		t.Errorf("inspect: %+v", a)
	}
	if a := p.Affected["trustedProxies"]; a == nil || a.Count != 1 || a.Sample[0] != "infra/edge" || !p.Reconnects {
		t.Errorf("proxies: %+v", a)
	}
	// Only the routes going to Block are counted, shop/b blocks already.
	if p.Flagged == nil || p.Flagged.Requests != 10 || !p.Flagged.Complete {
		t.Errorf("flagged: %+v", p.Flagged)
	}
	if !p.Relaxes {
		t.Error("a trusted proxy added is not marked relaxing")
	}
	// Nothing changes: nothing counted.
	if p, code := previewDefaults(t, h, `{"mode":"Observe"}`); code != 200 || len(p.Changes) != 0 || len(p.Affected) != 0 {
		t.Errorf("%d %+v", code, p)
	}
	if _, code := previewDefaults(t, h, `{"mode":"Off"}`); code != 422 {
		t.Errorf("off previewed: %d", code)
	}
	// Readers of the platform may preview; others not.
	w := ask(h, "POST", "/api/v1/settings/defaults/preview", asked{session: narrowSession, csrf: accounts.CSRFToken(narrowSession), body: `{"settings":{}}`, contentType: "application/json"})
	if w.Code != 403 {
		t.Errorf("one namespace's account: %d", w.Code)
	}
}

func TestDefaultsWrite(t *testing.T) {
	var audit []string
	h, c := defaultsServer(t, &audit, `{"mode":"Block"}`)
	v := readDefaults(t, h)
	csrf := accounts.CSRFToken(testSession)
	admin := asked{session: testSession, csrf: csrf}
	body := func(settings, extra string) string {
		return `{"settings":` + settings + `,"resourceVersion":"` + v.ResourceVersion + `"` + extra + `}`
	}
	for name, as := range map[string]asked{
		"viewer of every namespace":  {session: viewerSession, csrf: accounts.CSRFToken(viewerSession)},
		"admin of one namespace":     {session: narrowSession, csrf: accounts.CSRFToken(narrowSession)},
		"a token, even cluster-wide": {token: "carol-token"},
		"no CSRF token":              {session: testSession},
	} {
		if w := putDefaults(h, as, body(`{"mode":"Block","level":"Strict"}`, "")); w.Code != 403 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	for name, bad := range map[string]string{
		"off":      `{"mode":"Off"}`,
		"too big":  `{"inspectBodyBytes":33554432}`,
		"every IP": `{"trustedProxies":["0.0.0.0/0"]}`,
	} {
		if w := putDefaults(h, admin, body(bad, "")); w.Code != 422 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Block to Observe relaxes: refused without a confirmation and a reason.
	if w := putDefaults(h, admin, body(`{}`, "")); w.Code != 409 || !strings.Contains(w.Body.String(), "confirmRelax") {
		t.Errorf("unconfirmed: %d %s", w.Code, w.Body)
	}
	if w := putDefaults(h, admin, body(`{}`, `,"confirmRelax":true`)); w.Code != 409 {
		t.Errorf("no reason: %d", w.Code)
	}
	// Tightening needs neither.
	audit = nil
	if w := putDefaults(h, admin, body(`{"mode":"Block","level":"Strict"}`, "")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if rec := lastWrite(audit); rec == nil || rec["relaxes"] != false || rec["resource"] != defaultsResource || !strings.Contains(rec["after"].(string), "Strict") {
		t.Errorf("audit: %v", audit)
	}
	v = readDefaults(t, h)
	audit = nil
	if w := putDefaults(h, admin, body(`{"trustedProxies":["192.0.2.0/24"]}`, `,"confirmRelax":true,"reason":"behind the new load balancer"`)); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if rec := lastWrite(audit); rec == nil || rec["relaxes"] != true || rec["callerReason"] != "behind the new load balancer" {
		t.Errorf("audit: %v", audit)
	}
	var cm corev1.ConfigMap
	_ = c.Get(context.Background(), client.ObjectKey{Namespace: "mxwaf-system", Name: "mxwaf-defaults"}, &cm)
	if s, err := defaults.Parse([]byte(cm.Data[defaults.Key])); err != nil || s.Mode != "" || len(s.Proxies()) != 1 || s.Proxies()[0] != netip.MustParsePrefix("192.0.2.0/24") {
		t.Errorf("%v %+v", err, s)
	}
	// Over a version no longer stored: a conflict.
	if w := putDefaults(h, admin, body(`{"mode":"Block"}`, "")); w.Code != 409 {
		t.Errorf("stale: %d", w.Code)
	}
}

// Stored past the API and not valid: any write over it may relax, as
// replicas keep what they read last.
func TestDefaultsOverUnreadable(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, `{"mode":"Off"}`)
	v := readDefaults(t, h)
	if v.Problem != "unreadable" {
		t.Fatalf("%+v", v)
	}
	admin := asked{session: testSession, csrf: accounts.CSRFToken(testSession)}
	if w := putDefaults(h, admin, `{"settings":{"mode":"Block"},"resourceVersion":"`+v.ResourceVersion+`"}`); w.Code != 409 {
		t.Errorf("unconfirmed over unreadable: %d", w.Code)
	}
	if p, _ := previewDefaults(t, h, `{"mode":"Block"}`); !p.Relaxes {
		t.Errorf("preview over unreadable: %+v", p)
	}
}

func lastWrite(audit []string) map[string]any {
	for i := len(audit) - 1; i >= 0; i-- {
		var rec map[string]any
		if json.Unmarshal([]byte(audit[i]), &rec) == nil && rec["event"] == "write" {
			return rec
		}
	}
	return nil
}

// Every change is kept with what it replaced, newest first.
func TestDefaultsHistory(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, "")
	admin := asked{session: testSession, csrf: accounts.CSRFToken(testSession)}
	for i, level := range []string{"Strict", "Balanced", "Strict"} {
		v := readDefaults(t, h)
		if w := putDefaults(h, admin, `{"settings":{"level":"`+level+`"},"resourceVersion":"`+v.ResourceVersion+`","confirmRelax":true,"reason":"step `+string(rune('a'+i))+`"}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	v := readDefaults(t, h)
	if len(v.History) != 3 || v.History[0].After.Level != "Strict" || v.History[0].Before.Level != "Balanced" || !v.History[1].Relaxes || v.History[2].Before.Level != "" || v.History[0].By == "" {
		t.Errorf("%+v", v.History)
	}
}

// The history names who changed what: global administrator accounts see it,
// other platform readers do not.
func TestDefaultsHistoryIsAdmins(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, "")
	admin := asked{session: testSession, csrf: accounts.CSRFToken(testSession)}
	v := readDefaults(t, h)
	if w := putDefaults(h, admin, `{"settings":{"level":"Strict"},"resourceVersion":"`+v.ResourceVersion+`"}`); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	for name, as := range map[string]asked{"viewer of every namespace": {session: viewerSession}, "token": {token: "alice-token"}} {
		w := ask(h, "GET", "/api/v1/settings/defaults", as)
		var got defaultsView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.History) != 0 {
			t.Errorf("%s: %d, %d revisions", name, w.Code, len(got.History))
		}
	}
	if v := readDefaults(t, h); len(v.History) != 1 || v.History[0].By == "" {
		t.Errorf("admin: %+v", v.History)
	}
}

// Review M-2: a route on two Gateways is judged on each. On infra/a its mode
// is the Gateway policy's, on infra/b it follows the platform: going to
// Block changes it, and counts it, though infra/a sorts first.
func TestDefaultsPreviewTwoGateways(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "a"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "b"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		defaultsMap(""),
	).Build()
	observe := policy.WAFSpec{}.WithDefaults()
	on := func(gw string, origins map[string]string) *snapshot.Snapshot {
		return &snapshot.Snapshot{Attachments: []policy.Attachment{{Route: ref("shop", "x"), Gateway: ref("infra", gw)}},
			Routes: map[string]snapshot.Route{"shop.x.r0": {Owner: ref("shop", "x"), State: snapshot.Applied, Spec: observe, Origins: origins}}}
	}
	var audit []string
	h := settingsServer(t, &audit, func(cfg *Config) {
		cfg.Reader = c
		cfg.Defaults = &KubeDefaults{Reader: c, Writer: c, Namespace: "mxwaf-system", Name: "mxwaf-defaults"}
		cfg.Snapshots = fakeSnapshots{controller.SnapshotKey("infra", "a"): on("a", map[string]string{"mode": "infra/system"}), controller.SnapshotKey("infra", "b"): on("b", nil)}
		cfg.Events = &flaggedEvents{counts: map[string]int64{"shop/x": 4}}
	})
	p, code := previewDefaults(t, h, `{"mode":"Block"}`)
	if code != 200 || p.Affected["mode"] == nil || p.Affected["mode"].Count != 1 || p.Flagged == nil || p.Flagged.Requests != 4 {
		t.Errorf("%d %+v %+v", code, p.Affected["mode"], p.Flagged)
	}
	// The challenge and waiting-room routes follow too, and are said not to
	// be counted (review L-5).
	if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "challenge") }) {
		t.Errorf("warnings %v", p.Warnings)
	}
}

// Review L-3: over stored settings that do not read, the record says so
// rather than naming {} as what was before, and the change is not one to go
// back to.
func TestDefaultsOverUnreadableRecord(t *testing.T) {
	var audit []string
	h, _ := defaultsServer(t, &audit, `{"mode":"Off"}`)
	v := readDefaults(t, h)
	admin := asked{session: testSession, csrf: accounts.CSRFToken(testSession)}
	if w := putDefaults(h, admin, `{"settings":{"mode":"Block"},"resourceVersion":"`+v.ResourceVersion+`","confirmRelax":true,"reason":"over bad data"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if rec := lastWrite(audit); rec == nil || rec["before"] != nil || rec["beforeNote"] != "the stored settings did not read" {
		t.Errorf("%v", rec)
	}
	if v := readDefaults(t, h); len(v.History) != 1 || !v.History[0].BeforeUnknown {
		t.Errorf("%+v", v.History)
	}
}
