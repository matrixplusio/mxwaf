package kube

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func quotaObj(ns, name string, at time.Duration) QuotaObject {
	return QuotaObject{Ref: policy.ObjectRef{Namespace: ns, Name: name}, Created: t0.Add(at), Name: name}
}

// The newest of each namespace go, by creation then name, whatever the
// order given; a namespace making more objects never moves another's.
func TestPastQuota(t *testing.T) {
	objs := []QuotaObject{
		quotaObj("victim", "v2", 2*time.Hour), quotaObj("victim", "v1", time.Hour),
		quotaObj("attacker", "b", time.Minute), quotaObj("attacker", "a", time.Minute), quotaObj("attacker", "old", 0),
	}
	for i := range 500 {
		// Older than every object of the victim's.
		objs = append(objs, quotaObj("attacker", "x"+strconv.Itoa(i), -time.Duration(i)*time.Hour))
	}
	past := PastQuota(QuotaWAFPolicies, objs, 2)
	if _, ok := past[policy.ObjectRef{Namespace: "victim", Name: "v1"}]; ok {
		t.Error("the victim's objects counted with the attacker's")
	}
	if _, ok := past[policy.ObjectRef{Namespace: "victim", Name: "v2"}]; ok {
		t.Error("the victim's objects counted with the attacker's")
	}
	// Of the attacker's, at a tie in time the later name goes.
	if _, ok := past[policy.ObjectRef{Namespace: "attacker", Name: "b"}]; !ok {
		t.Error("the newest by name was kept")
	}
	if n := len(past); n != len(objs)-2-2 {
		t.Errorf("%d left out, want %d", n, len(objs)-4)
	}
	if !strings.Contains(past[policy.ObjectRef{Namespace: "attacker", Name: "b"}], "quota.wafPolicies") {
		t.Errorf("reason %q", past[policy.ObjectRef{Namespace: "attacker", Name: "b"}])
	}
	if PastQuota(QuotaWAFPolicies, objs, 0) != nil {
		t.Error("no limit left objects out")
	}
	// Reordered, the same.
	rev := make([]QuotaObject, len(objs))
	for i := range objs {
		rev[len(objs)-1-i] = objs[i]
	}
	again := PastQuota(QuotaWAFPolicies, rev, 2)
	if len(again) != len(past) {
		t.Fatal("the order given changed the outcome")
	}
	for ref := range past {
		if _, ok := again[ref]; !ok {
			t.Fatalf("%v kept when reordered", ref)
		}
	}
	us := QuotaUsages(QuotaWAFPolicies, objs, 2, past)
	if len(us) != 2 || us[0].Namespace != "attacker" || us[0].Over != len(past) || us[1].Used != 2 || us[1].Over != 0 || us[1].Limit != 2 {
		t.Errorf("usage %+v", us)
	}
}

// Past their quota, an AuthPolicy closes its route rather than leave it
// without authentication, and a BackendTLSPolicy leaves its ports unserved
// rather than in plain text; neither is read.
func TestPoliciesPastQuotaFailClosed(t *testing.T) {
	in := authInput(t)
	p := authPolicy("late", 0, "cart", jwtFromConfigMap("keys"))
	ref := policy.ObjectRef{Namespace: "shop", Name: "late"}
	in.Auth = ResolveAuthPoliciesPast([]v1alpha1.AuthPolicy{p}, in, nil, map[policy.ObjectRef]string{ref: "past the quota"})
	if st := in.Auth.Status[ref]; st.Reason != ReasonOverQuota || !strings.Contains(st.Message, "503") {
		t.Errorf("status %+v", st)
	}
	res := Convert(in)
	if cart := routesByOwner(res, "shop/cart"); len(cart) != 1 || !cart[0].Unavailable {
		t.Errorf("the route is served without its authentication: %+v", cart)
	}

	tls := btlsPolicy("late", 0, "api", "", "ca")
	got, verdicts := ResolveBackendTLS([]*gatewayv1.BackendTLSPolicy{tls}, tlsServices(), caCerts(t), true, map[policy.ObjectRef]string{ref: "past the quota"})
	if v := verdicts[ref]; v.NotAccepted != ReasonOverQuota {
		t.Errorf("verdict %+v", v)
	}
	if bt := got[ServicePort{Namespace: "shop", Name: "api", Port: 443}]; bt.TLS != nil || bt.Problem == "" {
		t.Errorf("port 443 %+v", bt)
	}
}

// A policy past its quota keeps its identity and target, so that the
// routes it targets close, and nothing of its spec.
func TestPolicyPastKeepsTarget(t *testing.T) {
	w := &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "p", CreationTimestamp: metav1.NewTime(t0)},
		Spec: v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "cart"}, Mode: ptr(v1alpha1.ModeOff)}}
	got := WAFPolicyPast(w, "past")
	if got.Meta.Target.Name != "cart" || got.Spec.Mode != 0 || len(got.Problems) != 1 || got.Problems[0] != "past" {
		t.Errorf("%+v", got)
	}
}

// The cache drops what nothing here reads, of every kind tenants write:
// managedFields, labels, finalizers, owner references and every annotation
// but the trusted proxies' one (reviews H-2, 2 H-B); spec, status and
// whether it is being deleted stay.
func TestTransformCachedKeepsWhatIsRead(t *testing.T) {
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge", Labels: map[string]string{"team": "ops"},
		Finalizers: []string{"example.com/keep"}, OwnerReferences: []metav1.OwnerReference{{Name: "x"}}, DeletionTimestamp: &metav1.Time{Time: t0},
		Annotations:   map[string]string{lastApplied: "{...}", "mxwaf.matrixplus.io/trusted-proxies": "10.0.0.0/8", "example.com/big": strings.Repeat("x", 1<<16)},
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}}},
		Spec:   gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}},
		Status: gatewayv1.GatewayStatus{Conditions: []metav1.Condition{{Type: "Accepted"}}}}
	if _, err := TransformCached(gw); err != nil {
		t.Fatal(err)
	}
	if gw.ManagedFields != nil || len(gw.Annotations) != 1 || gw.Annotations["mxwaf.matrixplus.io/trusted-proxies"] != "10.0.0.0/8" ||
		gw.Labels != nil || gw.Finalizers != nil || gw.OwnerReferences != nil || gw.DeletionTimestamp == nil || len(gw.Spec.Listeners) != 1 || len(gw.Status.Conditions) != 1 {
		t.Errorf("%+v", gw)
	}
	for _, o := range []any{&gatewayv1.HTTPRoute{}, &v1alpha1.WAFPolicy{}, &v1alpha1.BackendPolicy{}, &gatewayv1.ReferenceGrant{}} {
		if _, err := TransformCached(o); err != nil {
			t.Errorf("%T: %v", o, err)
		}
	}
	// Not an object (a deletion the watch missed): as it is.
	if out, _ := TransformCached("x"); out != "x" {
		t.Error("a non-object changed")
	}
}

// Quota review H-2: what a namespace's access policies write themselves is
// bounded as group entries are; the newest past it are left out.
func TestAccessPoliciesPastInlineEntries(t *testing.T) {
	entries := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "10.0.0.1"
		}
		return out
	}
	var items []v1alpha1.AccessPolicy
	for i := range 20 {
		items = append(items, v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: fmt.Sprintf("p%02d", i), CreationTimestamp: metav1.NewTime(t0.Add(time.Duration(i) * time.Second))},
			Spec: v1alpha1.AccessPolicySpec{Allow: entries(4096), Deny: entries(4096)}})
	}
	items = append(items, v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "small"}, Spec: v1alpha1.AccessPolicySpec{Deny: entries(1)}})
	past := AccessPoliciesPast(items, 0)
	// 8 of 8192 fit 65,536; the 12 newest go; b is another namespace.
	if len(past) != 12 || past[policy.ObjectRef{Namespace: "a", Name: "p07"}] != "" || past[policy.ObjectRef{Namespace: "a", Name: "p08"}] == "" {
		t.Errorf("%d past: %v", len(past), past)
	}
	// Past the quota first: those count no entries.
	if past := AccessPoliciesPast(items, 2); len(past) != 18 {
		t.Errorf("with a quota of 2: %d past", len(past))
	}
}
