package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/releases"
)

var releaseClock = time.Unix(1_800_000_000, 0)

// releaseServer serves releases for infra/edge (ours) and infra/foreign (not
// ours); alice may write WAF policies in infra and read them, bob may read
// them only. Each call gets a server of its own, so that the write limit of
// one does not reach the next.
func releaseServer(t *testing.T, audit *[]string, store ReleaseStore) http.Handler {
	t.Helper()
	return releaseServerReading(t, audit, store, nil)
}

// releaseServerReading is releaseServer reading Gateways with rd, if set.
func releaseServerReading(t *testing.T, audit *[]string, store ReleaseStore, rd client.Reader) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "foreign"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "other"}},
	}
	var reader client.Reader = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	if rd != nil {
		reader = rd
	}
	return mustHandler(t, Config{
		Authn: fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz: fakeAuthz{"alice create wafpolicies infra ": true, "alice list wafpolicies infra ": true, "bob list wafpolicies infra ": true,
			"alice create wafpolicies shop ": true},
		Reader:   reader,
		Audit:    recorder{audit},
		Releases: store,
		Log:      logr.Discard(),
	})
}

func releaseStore(t *testing.T, objs ...client.Object) (*releases.Store, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if len(objs) == 0 {
		// As the chart makes it.
		objs = []client.Object{&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "rel"}}}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	return &releases.Store{Client: c, Namespace: "mxwaf-system", Name: "rel", Now: func() time.Time { return releaseClock }}, c
}

const releasesPath = "/api/v1/namespaces/infra/gateways/edge/behavior/releases"

func TestReleaseRefusals(t *testing.T) {
	defer policy.EnableBehaviorRelease(false)
	policy.EnableBehaviorRelease(true)
	const good = `{"network":"203.0.113.0/24"}`
	for name, c := range map[string]struct {
		token, target, ctype, body string
		want                       int
		audited                    bool
	}{
		"no token":            {"", releasesPath, "application/json", good, 401, true},
		"not permitted":       {"bob-token", releasesPath, "application/json", good, 403, true},
		"other namespace":     {"alice-token", "/api/v1/namespaces/other/gateways/edge/behavior/releases", "application/json", good, 403, true},
		"no such gateway":     {"alice-token", "/api/v1/namespaces/infra/gateways/none/behavior/releases", "application/json", good, 404, true},
		"another class's":     {"alice-token", "/api/v1/namespaces/infra/gateways/foreign/behavior/releases", "application/json", good, 404, true},
		"permitted elsewhere": {"alice-token", "/api/v1/namespaces/shop/gateways/edge/behavior/releases", "application/json", good, 404, true},
		"not json":            {"alice-token", releasesPath, "text/plain", good, 415, true},
		"broken json":         {"alice-token", releasesPath, "application/json", `{"network":`, 400, true},
		"a time given":        {"alice-token", releasesPath, "application/json", `{"network":"203.0.113.0/24","time":9999999999}`, 400, true},
		"twice":               {"alice-token", releasesPath, "application/json", `{"network":"203.0.113.0/24","network":"198.51.100.0/24"}`, 400, true},
		"case variant":        {"alice-token", releasesPath, "application/json", `{"Network":"203.0.113.0/24"}`, 400, true},
		"not a string":        {"alice-token", releasesPath, "application/json", `{"network":24}`, 400, true},
		"null":                {"alice-token", releasesPath, "application/json", `{"network":null}`, 400, true},
		"a query":             {"alice-token", releasesPath + "?x=1", "application/json", good, 400, true},
		"too large":           {"alice-token", releasesPath, "application/json", `{"network":"` + strings.Repeat("1", 2000) + `"}`, 413, true},
		"everything":          {"alice-token", releasesPath, "application/json", `{"network":"0.0.0.0/0"}`, 422, true},
		"all of IPv6":         {"alice-token", releasesPath, "application/json", `{"network":"::/0"}`, 422, true},
		"wider than /16":      {"alice-token", releasesPath, "application/json", `{"network":"10.0.0.0/15"}`, 422, true},
		"wider than /32":      {"alice-token", releasesPath, "application/json", `{"network":"2001:db8::/31"}`, 422, true},
		"host bits":           {"alice-token", releasesPath, "application/json", `{"network":"203.0.113.1/24"}`, 422, true},
		"IPv4 as IPv6":        {"alice-token", releasesPath, "application/json", `{"network":"::ffff:203.0.113.7"}`, 422, true},
		"NAT64":               {"alice-token", releasesPath, "application/json", `{"network":"64:ff9b::cb00:7100/120"}`, 422, true},
		"a name":              {"alice-token", releasesPath, "application/json", `{"network":"example.com"}`, 422, true},
	} {
		var audit []string
		store, _ := releaseStore(t)
		h := releaseServer(t, &audit, store)
		w := send(h, "POST", c.target, c.token, c.ctype, c.body)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
			continue
		}
		if c.want == 403 && strings.Contains(w.Body.String(), "edge") {
			t.Errorf("%s: says more than no: %s", name, w.Body)
		}
		if c.audited != (len(audit) == 1) || len(audit) == 1 && !strings.Contains(audit[0], fmt.Sprintf(`"status":%d`, c.want)) {
			t.Errorf("%s: audit %v", name, audit)
		}
		if len(audit) == 1 && strings.Contains(audit[0], "token") {
			t.Errorf("%s: token in the record: %s", name, audit[0])
		}
		if list, _ := store.List(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}); len(list) != 0 {
			t.Errorf("%s: stored %v", name, list)
		}
	}
}

func TestReleaseIsStoredAndAudited(t *testing.T) {
	defer policy.EnableBehaviorRelease(false)
	policy.EnableBehaviorRelease(true)
	var audit []string
	store, _ := releaseStore(t)
	h := releaseServer(t, &audit, store)
	w := send(h, "POST", releasesPath, "alice-token", "application/json", `{"network":"203.0.113.7"}`)
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got releaseView
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Network != "203.0.113.7/32" || !got.Time.Equal(releaseClock) || !got.Expires.Equal(releaseClock.Add(24*time.Hour)) {
		t.Errorf("%+v", got)
	}
	if len(audit) != 1 {
		t.Fatalf("%v", audit)
	}
	var rec map[string]any
	_ = json.Unmarshal([]byte(audit[0]), &rec)
	if rec["event"] != "behavior release" || rec["caller"] != "alice" || rec["namespace"] != "infra" || rec["gateway"] != "edge" ||
		rec["network"] != "203.0.113.7/32" || rec["time"] != float64(releaseClock.Unix()) || rec["status"] != float64(201) || rec["outcome"] != "accepted" || rec["source"] == "" {
		t.Errorf("%v", rec)
	}
	// Read as the namespace's policies are read.
	for token, want := range map[string]int{"bob-token": 200, "alice-token": 200, "": 401} {
		w := call(h, "GET", releasesPath, token)
		if w.Code != want {
			t.Errorf("%q: %d", token, w.Code)
			continue
		}
		if want == 200 && !strings.Contains(w.Body.String(), `"network":"203.0.113.7/32"`) {
			t.Errorf("%q: %s", token, w.Body)
		}
	}
	if w := call(h, "GET", "/api/v1/namespaces/other/gateways/edge/behavior/releases", "alice-token"); w.Code != 403 {
		t.Errorf("other namespace: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/namespaces/infra/gateways/foreign/behavior/releases", "alice-token"); w.Code != 404 {
		t.Errorf("another class's: %d", w.Code)
	}
	if w := call(h, "DELETE", releasesPath, "alice-token"); w.Code != 405 {
		t.Errorf("delete: %d", w.Code)
	}
}

// Full is a refusal the caller can act on: said, audited, nothing stored.
func TestReleaseWhenFull(t *testing.T) {
	defer policy.EnableBehaviorRelease(false)
	policy.EnableBehaviorRelease(true)
	var lines strings.Builder
	for i := range releases.MaxEntries {
		fmt.Fprintf(&lines, "10.%d.%d.0/24 %d\n", i/256, i%256, releaseClock.Unix())
	}
	gw := types.NamespacedName{Namespace: "infra", Name: "edge"}
	cm := releasesConfigMap(gw, lines.String())
	store, _ := releaseStore(t, cm)
	var audit []string
	h := releaseServer(t, &audit, store)
	w := send(h, "POST", releasesPath, "alice-token", "application/json", `{"network":"203.0.113.0/24"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "as many releases as it can take") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if len(audit) != 1 || !strings.Contains(audit[0], `"status":409`) || !strings.Contains(audit[0], `"outcome":"refused"`) {
		t.Errorf("%v", audit)
	}
	// One already there is released again: its time moves.
	w = send(h, "POST", releasesPath, "alice-token", "application/json", `{"network":"10.0.0.0/24"}`)
	if w.Code != 201 {
		t.Errorf("again: %d %s", w.Code, w.Body)
	}
}

// Off, nothing is taken or shown: the gateways' modules may refuse the item.
func TestReleaseSwitchedOff(t *testing.T) {
	policy.EnableBehaviorRelease(false)
	var audit []string
	store, _ := releaseStore(t)
	h := releaseServer(t, &audit, store)
	for _, method := range []string{"POST", "GET"} {
		w := send(h, method, releasesPath, "alice-token", "application/json", `{"network":"203.0.113.0/24"}`)
		if w.Code != 503 || !strings.Contains(w.Body.String(), "controlplane.behavior.release") {
			t.Errorf("%s: %d %s", method, w.Code, w.Body)
		}
	}
	if list, _ := store.List(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}); len(list) != 0 {
		t.Errorf("stored %v", list)
	}
	// Switched on but without a store, the same.
	policy.EnableBehaviorRelease(true)
	defer policy.EnableBehaviorRelease(false)
	h = releaseServer(t, &audit, nil)
	if w := send(h, "POST", releasesPath, "alice-token", "application/json", `{"network":"203.0.113.0/24"}`); w.Code != 503 {
		t.Errorf("no store: %d", w.Code)
	}
	var info map[string]any
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if info["behaviorRelease"] != false {
		t.Errorf("info without a store: %v", info)
	}
	h = releaseServer(t, &audit, store)
	info = nil
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if info["behaviorRelease"] != true {
		t.Errorf("info: %v", info)
	}
}

// Releases are written as the control plane: no audit sink, no writes.
func TestReleasesNeedAnAuditSink(t *testing.T) {
	store, _ := releaseStore(t)
	if _, err := Handler(Config{Authn: fakeAuthn{}, Authz: fakeAuthz{}, Releases: store, Log: logr.Discard()}); err == nil {
		t.Error("accepted")
	}
}

// Accounts: administrators of the namespace may release, viewers may only
// look.
func TestReleaseAccounts(t *testing.T) {
	admin := accounts.Account{Name: "a", Role: accounts.Admin, Namespaces: []string{"infra"}}
	viewer := accounts.Account{Name: "v", Role: accounts.Viewer, Namespaces: []string{"infra"}}
	if !accountAllows(admin, releaseAttributes("infra", "create")) || accountAllows(admin, releaseAttributes("shop", "create")) {
		t.Error("admin")
	}
	if accountAllows(viewer, releaseAttributes("infra", "create")) || !accountAllows(viewer, releaseAttributes("infra", "list")) {
		t.Error("viewer")
	}
}

func releasesConfigMap(gw types.NamespacedName, data string) client.Object {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "rel"},
		Data: map[string]string{releases.Key(gw): "gateway " + gw.Namespace + "/" + gw.Name + "\n" + data}}
}

// failingReader cannot read Gateways: the API server is away.
type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("connection refused")
}

// Every refusal is recorded with the status the caller was given; none of
// these stored anything.
func TestReleaseOutcomesAreRecordedAsAnswered(t *testing.T) {
	defer policy.EnableBehaviorRelease(false)
	policy.EnableBehaviorRelease(true)
	const good = `{"network":"203.0.113.0/24"}`
	conflicting, _ := releaseStore(t)
	conflicting.Client = interceptor.NewClient(conflicting.Client.(client.WithWatch), interceptor.Funcs{
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
			return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "rel", errors.New("changed"))
		}})
	missing, _ := releaseStore(t, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "unrelated"}})
	ok, _ := releaseStore(t)
	for name, c := range map[string]struct {
		store  ReleaseStore
		reader client.Reader
		want   int
	}{
		"gateways unreadable": {ok, failingReader{}, 503},
		"conflict throughout": {conflicting, nil, 409},
		"no ConfigMap":        {missing, nil, 503},
	} {
		var audit []string
		h := releaseServerReading(t, &audit, c.store, c.reader)
		w := send(h, "POST", releasesPath, "alice-token", "application/json", good)
		if w.Code != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if len(audit) != 1 || !strings.Contains(audit[0], fmt.Sprintf(`"status":%d`, c.want)) || !strings.Contains(audit[0], `"outcome":"refused"`) {
			t.Errorf("%s: %v", name, audit)
		}
	}
}
