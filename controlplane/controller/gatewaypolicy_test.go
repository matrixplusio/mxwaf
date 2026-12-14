package controller

import (
	"context"
	"testing"
	"time"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

func gatewayPolicyObject(ns, name, target string, age time.Duration, streamIdle string) *v1alpha1.GatewayPolicy {
	d := v1alpha1.Duration(streamIdle)
	return &v1alpha1.GatewayPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 2,
			CreationTimestamp: metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(age))},
		Spec: v1alpha1.GatewayPolicySpec{
			TargetRef:    v1alpha1.GatewayPolicyTargetRef{Group: v1alpha1.GatewayGroup, Kind: v1alpha1.GatewayKind, Name: target},
			ListenerSpec: v1alpha1.ListenerSpec{StreamIdleTimeout: &d},
		},
	}
}

func snapshotHCM(t *testing.T, r *Reconciler) *hcmv3.HttpConnectionManager {
	t.Helper()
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

func gatewayPolicyReason(t *testing.T, r *Reconciler, ns, name string) string {
	t.Helper()
	var got v1alpha1.GatewayPolicy
	if err := r.Client.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, &got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, "Accepted")
	if cond == nil {
		return ""
	}
	if (cond.Status == metav1.ConditionTrue) != (cond.Reason == "Accepted") || cond.ObservedGeneration != 2 {
		t.Errorf("%s/%s: condition %+v", ns, name, cond)
	}
	return cond.Reason
}

// The policy's value reaches the Gateway's listener; status is written by the
// leader only. An invalid older policy takes no part, a newer one conflicts,
// and one in another namespace finds no Gateway there.
func TestGatewayPolicyReachesTheListener(t *testing.T) {
	broken := gatewayPolicyObject("infra", "broken", "edge", 0, "9h")
	tune := gatewayPolicyObject("infra", "tune", "edge", time.Hour, "20m")
	late := gatewayPolicyObject("infra", "late", "edge", 2*time.Hour, "30m")
	foreign := gatewayPolicyObject("shop", "foreign", "edge", 0, "20m")
	r, _, _ := setup(t, append(objects(), broken, tune, late, foreign)...)

	if reqs := r.gatewaysOfGatewayPolicy(context.Background(), tune); !containsRequest(reqs, "infra", "edge") || len(reqs) != 1 {
		t.Errorf("mapped to %v", reqs)
	}

	leader := false
	r.IsLeader = func() bool { return leader }
	reconcileGateway(t, r, "infra", "edge")
	if reason := gatewayPolicyReason(t, r, "infra", "tune"); reason != "" {
		t.Errorf("a follower wrote status: %s", reason)
	}

	leader = true
	reconcileGateway(t, r, "infra", "edge")
	if d := snapshotHCM(t, r).GetStreamIdleTimeout().AsDuration(); d != 20*time.Minute {
		t.Errorf("stream idle %v, want the policy's 20m", d)
	}
	for name, want := range map[string]string{"broken": "Invalid", "tune": "Accepted", "late": "Conflicted"} {
		if got := gatewayPolicyReason(t, r, "infra", name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if got := gatewayPolicyReason(t, r, "shop", "foreign"); got != "TargetNotFound" {
		t.Errorf("foreign: %s", got)
	}
}

// A policy on a Gateway another controller serves has nothing applying it:
// it is not accepted, whichever Gateway's reconcile writes its status.
func TestGatewayPolicyOnAnotherControllersGateway(t *testing.T) {
	p := gatewayPolicyObject("infra", "elsewhere", "foreign", 0, "20m")
	r, _, _ := setup(t, append(objects(), p)...)
	for _, gw := range []string{"edge", "foreign"} {
		reconcileGateway(t, r, "infra", gw)
		if got := gatewayPolicyReason(t, r, "infra", "elsewhere"); got != "TargetNotFound" {
			t.Errorf("after reconciling %s: %s, want TargetNotFound", gw, got)
		}
	}
}

// A policy whose Gateway goes is no longer accepted, even with no other
// Gateway left to reconcile.
func TestGatewayPolicyAfterItsGatewayGoes(t *testing.T) {
	p := gatewayPolicyObject("infra", "tune", "edge", 0, "20m")
	r, c, _ := setup(t, append(objects(), p)...)
	reconcileGateway(t, r, "infra", "edge")
	if got := gatewayPolicyReason(t, r, "infra", "tune"); got != "Accepted" {
		t.Fatalf("before: %s", got)
	}
	gw := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}}
	if err := c.Delete(context.Background(), gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if got := gatewayPolicyReason(t, r, "infra", "tune"); got != "TargetNotFound" {
		t.Errorf("after the Gateway went: %s", got)
	}
}

// Without the CRD, policies are neither listed nor reported on, and the
// listener keeps its default.
func TestGatewayPolicyKindAbsent(t *testing.T) {
	p := gatewayPolicyObject("infra", "tune", "edge", 0, "20m")
	r, _, published := setup(t, append(objects(), p)...)
	r.GatewayPolicies = false
	reconcileGateway(t, r, "infra", "edge")
	if reason := gatewayPolicyReason(t, r, "infra", "tune"); reason != "" || len(*published) != 1 {
		t.Errorf("status %q, published %d", reason, len(*published))
	}
	if d := snapshotHCM(t, r).GetStreamIdleTimeout().AsDuration(); d != 5*time.Minute {
		t.Errorf("stream idle %v, want the default", d)
	}
}
