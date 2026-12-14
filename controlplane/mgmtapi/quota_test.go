package mgmtapi

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

func quotaServer(t *testing.T, authz fakeAuthz) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
	}
	for i, ns := range []string{"shop", "shop", "shop", "other"} {
		objs = append(objs, &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "p" + string(rune('a'+i)), CreationTimestamp: metav1.NewTime(at.Add(time.Duration(i) * time.Hour))}})
	}
	return mustHandler(t, Config{
		Authn:  fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz:  authz,
		Reader: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(),
		Quota: &QuotaSource{Settings: controller.QuotaSettings{Namespaces: kube.Quotas{kube.QuotaWAFPolicies: 2}, MaxGateways: 32, MaxGatewaysPerNamespace: 4},
			AccessTotal: func() (int, int, int) { return 10, 100, 0 }},
		Log: logr.Discard(),
	})
}

func useOf(v quotaView, ns, kind string) (quotaUse, bool) {
	for _, n := range v.Namespaces {
		if n.Namespace != ns {
			continue
		}
		for _, q := range n.Quotas {
			if q.Kind == kind {
				return q, true
			}
		}
	}
	return quotaUse{}, false
}

// A tenant sees its own namespace alone; the whole control plane's,
// totals with it, is for global administrators.
func TestQuotaViews(t *testing.T) {
	h := quotaServer(t, fakeAuthz{"bob list wafpolicies shop ": true, "alice list wafpolicies  ": true})
	if w := call(h, "GET", "/api/v1/namespaces/other/quota", "bob-token"); w.Code != http.StatusForbidden {
		t.Errorf("another namespace: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/quota", "bob-token"); w.Code != http.StatusForbidden {
		t.Errorf("a tenant read the platform's: %d", w.Code)
	}
	w := call(h, "GET", "/api/v1/namespaces/shop/quota", "bob-token")
	var v quotaView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(v.Namespaces) != 1 || v.Total != nil {
		t.Errorf("a tenant's view holds %+v", v)
	}
	if q, _ := useOf(v, "shop", "wafpolicies"); q.Used != 3 || q.Limit != 2 || q.Over != 1 {
		t.Errorf("wafpolicies %+v", q)
	}
	if q, ok := useOf(v, "shop", "routes"); !ok || q.Used != 0 || q.Limit != 0 {
		t.Errorf("a quota the namespace holds nothing of: %+v %v", q, ok)
	}
	if w := call(h, "GET", "/api/v1/namespaces/shop/quota?x=1", "bob-token"); w.Code != http.StatusBadRequest {
		t.Errorf("a parameter: %d", w.Code)
	}

	w = call(h, "GET", "/api/v1/quota", "alice-token")
	v = quotaView{}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if q, _ := useOf(v, "other", "wafpolicies"); q.Used != 1 || q.Over != 0 {
		t.Errorf("other %+v", q)
	}
	if q, _ := useOf(v, "infra", "gateways"); q.Used != 1 || q.Limit != 4 {
		t.Errorf("gateways %+v", q)
	}
	if len(v.Total) != 2 || v.Total[0].Kind != "gateways_total" || v.Total[0].Used != 1 || v.Total[1].Used != 10 || v.Total[1].Limit != 100 {
		t.Errorf("totals %+v", v.Total)
	}
}
