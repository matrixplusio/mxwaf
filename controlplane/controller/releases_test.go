package controller

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/releases"
)

// releasesMap is the one ConfigMap, with each Gateway's value as given.
func releasesMap(values map[types.NamespacedName]string) *corev1.ConfigMap {
	data := map[string]string{}
	for gw, v := range values {
		data[releases.Key(gw)] = v
	}
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "rel"}, Data: data}
}

func TestReconcilerReadsReleases(t *testing.T) {
	gw := types.NamespacedName{Namespace: "edge", Name: "gw"}
	now := time.Unix(1_800_000_000, 0)
	day := int64(releases.Keep / time.Second)
	read := func(rel *Releases, objs ...client.Object) ([]string, []string, time.Duration) {
		t.Helper()
		r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build(), Releases: rel}
		send, notes, due, err := r.releases(context.Background(), gw.Namespace, gw.Name)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, x := range send {
			lines = append(lines, x.Network.String())
		}
		return lines, notes, due
	}
	on := &Releases{Namespace: "mxwaf-system", Name: "rel", Now: func() time.Time { return now }}
	stored := releasesMap(map[types.NamespacedName]string{gw: fmt.Sprintf("gateway edge/gw\n192.0.2.0/24 %d\n198.51.100.0/24 %d\n203.0.113.0/24 %d\n", now.Unix()-day, now.Unix()-60, now.Unix()+30)})

	// Off: nothing read, nothing sent.
	if send, notes, due := read(nil, stored); send != nil || notes != nil || due != 0 {
		t.Errorf("off: %v %v %v", send, notes, due)
	}
	if send, notes, due := read(on); send != nil || notes != nil || due != 0 {
		t.Errorf("no ConfigMap: %v %v %v", send, notes, due)
	}
	if send, notes, due := read(on, releasesMap(nil)); send != nil || notes != nil || due != 0 {
		t.Errorf("none stored: %v %v %v", send, notes, due)
	}
	// Expired still sent (no listener update for it), the one ahead of the
	// clock held back and said so, and looked at again when it comes due.
	send, notes, due := read(on, stored)
	if strings.Join(send, " ") != "192.0.2.0/24 198.51.100.0/24" || len(notes) != 1 || !strings.Contains(notes[0], "1 dated after") || due != 30*time.Second {
		t.Errorf("stored: %v %v %v", send, notes, due)
	}
	// Not this Gateway's, or not all readable: none of it, and said why.
	for name, v := range map[string]string{
		"foreign":    "gateway edge/other\n198.51.100.0/24 1\n",
		"unreadable": "gateway edge/gw\n198.51.100.0/24 1\n0.0.0.0/0 1\n10.0.0.0/8 1\n1.2.3.4/33 1\nx 1\nx 2\n",
	} {
		send, notes, _ := read(on, releasesMap(map[types.NamespacedName]string{gw: v}))
		if send != nil || len(notes) != 1 || !strings.Contains(notes[0], "none of it is sent") {
			t.Errorf("%s: %v %v", name, send, notes)
		}
		if name == "unreadable" && !strings.Contains(notes[0], "and 2 more") {
			t.Errorf("not bounded: %s", notes[0])
		}
	}
}

// A burst of changes to the ConfigMap reaches each Gateway once in the
// throttle's period, not once per change: each is a listener update.
func TestReleasesAreCoalesced(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	r := &Reconciler{Releases: &Releases{Namespace: "mxwaf-system", Name: "rel"}}
	r.Releases.throttle = newGatewayThrottle(time.Hour, func(key string) {
		mu.Lock()
		defer mu.Unlock()
		got[key]++
	})
	a, b := types.NamespacedName{Namespace: "edge", Name: "a"}, types.NamespacedName{Namespace: "edge", Name: "b"}
	cm := releasesMap(map[types.NamespacedName]string{a: "gateway edge/a\n", b: "gateway edge/b\n"})
	for range 50 {
		if reqs := r.gatewaysOfReleases(context.Background(), cm); reqs != nil {
			t.Fatalf("enqueued directly: %v", reqs)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if got["edge/a"] != 1 || got["edge/b"] != 1 || len(got) != 2 {
		t.Errorf("%v", got)
	}
	if ev := releaseEvent("edge/a"); ev.Object.GetNamespace() != "edge" || ev.Object.GetName() != "a" {
		t.Errorf("%v", ev.Object)
	}
	if reqs := gatewayRequest(context.Background(), releaseEvent("edge/a").Object); len(reqs) != 1 || reqs[0].NamespacedName != a {
		t.Errorf("%v", reqs)
	}
}

// Releases reach the snapshot, and a problem with them reaches the Gateway's
// status; one coming due brings the Gateway back without an event.
func TestReconcileSendsReleases(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	gw := types.NamespacedName{Namespace: "infra", Name: "edge"}
	stored := releasesMap(map[types.NamespacedName]string{gw: fmt.Sprintf("gateway infra/edge\n198.51.100.0/24 %d\n203.0.113.0/24 %d\n", now.Unix()-60, now.Unix()+10)})
	r, c, published := setup(t, append(objects(), stored)...)
	r.Releases = &Releases{Namespace: "mxwaf-system", Name: "rel", Now: func() time.Time { return now }}
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: gw})
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter != 10*time.Second {
		t.Errorf("requeue after %v", res.RequeueAfter)
	}
	if len(*published) != 1 {
		t.Fatalf("%d published", len(*published))
	}
	var g gatewayv1.Gateway
	_ = c.Get(context.Background(), gw, &g)
	if cond := meta.FindStatusCondition(g.Status.Conditions, "Accepted"); cond == nil || !strings.Contains(cond.Message, "held back until their time") {
		t.Errorf("%+v", cond)
	}
	// A day on, the expired one is still sent: no new version, no listener
	// update, and nothing to wait for.
	now = now.Add(releases.Keep + time.Hour)
	res, err = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: gw})
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter != 0 || len(*published) != 2 {
		t.Errorf("requeue after %v, %d published", res.RequeueAfter, len(*published))
	}
	again, _ := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: gw})
	if again.RequeueAfter != 0 || len(*published) != 2 {
		t.Errorf("expiry changed the configuration: %d published", len(*published))
	}
	// Off, the same ConfigMap sends nothing: another version.
	r.Releases = nil
	reconcileGateway(t, r, "infra", "edge")
	if len(*published) != 3 {
		t.Errorf("%d published", len(*published))
	}
}
