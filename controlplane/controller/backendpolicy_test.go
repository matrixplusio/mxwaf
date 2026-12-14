package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

func backendPolicyObject(ns, name string, age time.Duration, targets ...string) *v1alpha1.BackendPolicy {
	p := &v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 2,
		CreationTimestamp: metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(age))}}
	for _, t := range targets {
		p.Spec.TargetRefs = append(p.Spec.TargetRefs, v1alpha1.BackendPolicyTargetRef{Kind: "Service", Name: t})
	}
	return p
}

// Status is written per target, by the leader: the older policy on a
// Service port is accepted, the newer is told it conflicts, and a target in
// another namespace is not found there.
func TestBackendPolicyStatus(t *testing.T) {
	older := backendPolicyObject("shop", "older", 0, "web")
	newer := backendPolicyObject("shop", "newer", time.Hour, "web", "missing")
	foreign := backendPolicyObject("blog", "foreign", 0, "web")
	r, c, _ := setup(t, append(objects(), older, newer, foreign)...)

	if reqs := r.gatewaysOfBackendPolicy(context.Background(), older); !containsRequest(reqs, "infra", "edge") || len(reqs) != 1 {
		t.Errorf("mapped to %v", reqs)
	}

	leader := false
	r.IsLeader = func() bool { return leader }
	reconcileGateway(t, r, "infra", "edge")
	var got v1alpha1.BackendPolicy
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "older"}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Targets) != 0 {
		t.Errorf("a follower wrote status: %+v", got.Status)
	}

	leader = true
	reconcileGateway(t, r, "infra", "edge")
	want := map[string][]string{"older": {"Accepted"}, "newer": {"Conflicted", "TargetNotFound"}}
	for name, reasons := range want {
		if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: name}, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Status.Targets) != len(reasons) {
			t.Fatalf("%s: %+v", name, got.Status)
		}
		for i, reason := range reasons {
			cond := meta.FindStatusCondition(got.Status.Targets[i].Conditions, "Accepted")
			if cond == nil || cond.Reason != reason || (cond.Status == metav1.ConditionTrue) != (reason == "Accepted") || cond.ObservedGeneration != 2 {
				t.Errorf("%s target %d: %+v", name, i, cond)
			}
		}
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "newer"}, &got); err != nil {
		t.Fatal(err)
	}
	if msg := got.Status.Targets[0].Conditions[0].Message; !strings.Contains(msg, "older") {
		t.Errorf("conflict message %q", msg)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "blog", Name: "foreign"}, &got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Targets[0].Conditions, "Accepted"); cond == nil || cond.Reason != "TargetNotFound" {
		t.Errorf("foreign: %+v", got.Status)
	}

	// The older one gone, the newer takes the port.
	if err := c.Delete(context.Background(), older); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "newer"}, &got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Targets[0].Conditions, "Accepted"); cond == nil || cond.Reason != "Accepted" {
		t.Errorf("after delete: %+v", got.Status)
	}
}

// Without the CRD, policies are neither listed nor reported on, and the
// Gateway is still served.
func TestBackendPolicyKindAbsent(t *testing.T) {
	p := backendPolicyObject("shop", "older", 0, "web")
	r, c, published := setup(t, append(objects(), p)...)
	r.BackendPolicies = false
	reconcileGateway(t, r, "infra", "edge")
	var got v1alpha1.BackendPolicy
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "older"}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Targets) != 0 || len(*published) != 1 {
		t.Errorf("status %+v, published %d", got.Status, len(*published))
	}
}
