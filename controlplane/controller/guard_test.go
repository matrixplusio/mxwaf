package controller

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func classCondition(t *testing.T, r *Reconciler, name, cond string) *metav1.Condition {
	t.Helper()
	var gc gatewayv1.GatewayClass
	if err := r.Client.Get(context.Background(), types.NamespacedName{Name: name}, &gc); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(gc.Status.Conditions, cond)
}

// Two control planes taking turns each see the other, even with clocks ten
// minutes apart, and both write the same words on the class; the error is
// logged once. Once one is gone, the other's report clears.
func TestGuardSeesASecondControlPlane(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	clock := time.Now()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	a := &Guard{Client: c, Namespace: "mxwaf-a", Now: func() time.Time { return clock }, Log: log}
	b := &Guard{Client: c, Namespace: "mxwaf-b", Now: func() time.Time { return clock.Add(-10 * time.Minute) }, Log: log}
	ctx := context.Background()

	if err := a.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if a.Other("mxwaf") != "" || !meta.IsStatusConditionTrue([]metav1.Condition{*classCondition(t, r, "mxwaf", conditionSingle)}, conditionSingle) {
		t.Error("alone, a reports another")
	}
	if !meta.IsStatusConditionTrue([]metav1.Condition{*classCondition(t, r, "mxwaf", "Accepted")}, "Accepted") {
		t.Error("the class is not accepted")
	}
	var other gatewayv1.GatewayClass
	_ = c.Get(ctx, types.NamespacedName{Name: "someone-else"}, &other)
	if len(other.Status.Conditions) != 0 {
		t.Errorf("another implementation's class got status: %+v", other.Status.Conditions)
	}

	for range 3 {
		clock = clock.Add(30 * time.Second)
		_ = b.Beat(ctx)
		written := classCondition(t, r, "mxwaf", conditionSingle).Message
		clock = clock.Add(30 * time.Second)
		_ = a.Beat(ctx)
		if a.Other("mxwaf") != "mxwaf-b" || b.Other("mxwaf") != "mxwaf-a" {
			t.Fatalf("a sees %q, b sees %q", a.Other("mxwaf"), b.Other("mxwaf"))
		}
		if got := classCondition(t, r, "mxwaf", conditionSingle); got.Status != metav1.ConditionFalse ||
			got.Message != written || !strings.Contains(got.Message, "mxwaf-a and mxwaf-b") {
			t.Errorf("the two write different words: %q then %q", written, got.Message)
		}
	}
	if n := strings.Count(logs.String(), "another control plane serves this GatewayClass"); n != 2 {
		t.Errorf("%d error logs, want one per control plane:\n%s", n, logs.String())
	}

	// a beating twice in a row, as when the two beat at nearly the same
	// time and a reads its own stamp, still reports b.
	clock = clock.Add(30 * time.Second)
	_ = a.Beat(ctx)
	if a.Other("mxwaf") != "mxwaf-b" || classCondition(t, r, "mxwaf", conditionSingle).Status != metav1.ConditionFalse {
		t.Error("a lost b on a beat without b's stamp")
	}
	if n := strings.Count(logs.String(), "another control plane serves this GatewayClass"); n != 2 {
		t.Errorf("the report flapped: %d error logs", n)
	}

	// b stops: reported until its stamp has not changed for three minutes.
	clock = clock.Add(time.Minute)
	_ = a.Beat(ctx)
	if a.Other("mxwaf") != "mxwaf-b" {
		t.Error("cleared before b's stamp went stale")
	}
	for range 2 {
		clock = clock.Add(time.Minute)
		_ = a.Beat(ctx)
	}
	if a.Other("mxwaf") != "" || classCondition(t, r, "mxwaf", conditionSingle).Status != metav1.ConditionTrue {
		t.Errorf("after b stopped, a sees %q", a.Other("mxwaf"))
	}
}

// The API fills a new class's status with Accepted Unknown ("Waiting for
// controller"); the guard turns it True, and leaves a False alone.
func TestGuardAcceptsAPendingClass(t *testing.T) {
	r, c, _ := setup(t, objects()...)
	ctx := context.Background()
	var gc gatewayv1.GatewayClass
	_ = c.Get(ctx, types.NamespacedName{Name: "mxwaf"}, &gc)
	gc.Status.Conditions = []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionUnknown, Reason: "Pending", Message: "Waiting for controller", LastTransitionTime: metav1.Now()}}
	if err := c.Status().Update(ctx, &gc); err != nil {
		t.Fatal(err)
	}
	g := &Guard{Client: c, Namespace: "mxwaf", Now: time.Now, Log: slog.New(slog.DiscardHandler)}
	if err := g.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if got := classCondition(t, r, "mxwaf", "Accepted"); got.Status != metav1.ConditionTrue {
		t.Errorf("pending class not accepted: %+v", got)
	}
	_ = c.Get(ctx, types.NamespacedName{Name: "mxwaf"}, &gc)
	meta.SetStatusCondition(&gc.Status.Conditions, metav1.Condition{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "InvalidParameters", ObservedGeneration: gc.Generation})
	_ = c.Status().Update(ctx, &gc)
	_ = g.Beat(ctx)
	if got := classCondition(t, r, "mxwaf", "Accepted"); got.Status != metav1.ConditionFalse {
		t.Errorf("a False was overruled: %+v", got)
	}
}
