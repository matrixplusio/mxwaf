package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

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
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func holdsClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func holdsMap(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "holds"}, Data: data}
}

func gwObj(ns, name string) *gatewayv1.Gateway {
	return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
}

// owned is a stored value: the UID u1 and the holds.
func owned(hashes ...string) string { return "u1|" + strings.Join(hashes, ",") }

func readHolds(t *testing.T, c client.Client) map[string]string {
	t.Helper()
	var cm corev1.ConfigMap
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &cm); err != nil {
		t.Fatal(err)
	}
	return cm.Data
}

type unsyncedReader struct{ client.Reader }

func (unsyncedReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("cache not synced")
}

// Round 7 M-1, the user's condition a: a replica that has not read the holds
// in this process writes none, so that a restart does not store its own empty
// view over what is kept.
func TestRoomHoldsNotWrittenBeforeRead(t *testing.T) {
	ctx := context.Background()
	key := roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{key: owned(snapshot.RoomHash("shop/web"))}), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: unsyncedReader{c}}
	if _, ok, _ := h.held(ctx, "infra", "edge", "u1"); ok {
		t.Fatal("read through a failing reader")
	}
	if due := h.store(ctx, c, "infra", "edge", "u1", nil, false); due <= 0 {
		t.Errorf("not to come back: %v", due)
	}
	if got := readHolds(t, c)[key]; got != owned(snapshot.RoomHash("shop/web")) {
		t.Errorf("written before read: %q", got)
	}
	// Once read, what holds now is written.
	h.Reader = c
	held, ok, _ := h.held(ctx, "infra", "edge", "u1")
	if !ok || !held[snapshot.RoomHash("shop/web")] {
		t.Fatalf("%v %v", held, ok)
	}
	want := map[string]bool{snapshot.RoomHash("shop/api"): true}
	if due := h.store(ctx, c, "infra", "edge", "u1", want, false); due != 0 {
		t.Errorf("due %v", due)
	}
	if got := readHolds(t, c)[key]; got != owned(snapshot.RoomHash("shop/api")) {
		t.Errorf("stored %q", got)
	}
}

// Writes only what changed, no oftener than roomHoldsEvery per Gateway; drops
// the entries of Gateways gone; a growing write over the size bound is left
// out, a shrinking one is not.
func TestRoomHoldsWrites(t *testing.T) {
	ctx := context.Background()
	gone := roomHoldKey("old", "gw")
	c := holdsClient(t, holdsMap(map[string]string{gone: snapshot.RoomHash("x/y")}), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c}
	h.held(ctx, "infra", "edge", "u1")
	one := map[string]bool{snapshot.RoomHash("shop/a"): true}
	h.store(ctx, c, "infra", "edge", "u1", one, false)
	data := readHolds(t, c)
	if _, ok := data[gone]; ok {
		t.Error("a gone Gateway's entry was kept")
	}
	var before corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &before)
	// The same again: nothing written.
	h.store(ctx, c, "infra", "edge", "u1", one, false)
	var after corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &after)
	if before.ResourceVersion != after.ResourceVersion {
		t.Error("an unchanged entry was written")
	}
	// A change within the second is held back, and due later.
	two := map[string]bool{snapshot.RoomHash("shop/a"): true, snapshot.RoomHash("shop/b"): true}
	if due := h.store(ctx, c, "infra", "edge", "u1", two, false); due <= 0 || due > roomHoldsEvery {
		t.Errorf("due %v", due)
	}
	h.written[roomHoldKey("infra", "edge")] = time.Now().Add(-roomHoldsEvery)
	h.store(ctx, c, "infra", "edge", "u1", two, false)
	if got := readHolds(t, c)[roomHoldKey("infra", "edge")]; strings.Count(got, ",") != 1 {
		t.Errorf("stored %q", got)
	}
	// Over the bound: a growing entry is not stored, and the one there is
	// taken out (round 9 M-2), so that no replica builds from it while
	// others build from their own; a shrinking one is stored.
	filler := strings.Repeat("a", roomHoldsMaxBytes)
	var cm corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &cm)
	cm.Data[roomHoldKey("infra", "big")] = filler
	_ = c.Update(ctx, &cm)
	_ = c.Create(ctx, gwObj("infra", "big"))
	h.written = nil
	three := map[string]bool{snapshot.RoomHash("shop/c"): true}
	for k := range two {
		three[k] = true
	}
	h.store(ctx, c, "infra", "edge", "u1", three, false)
	if got, ok := readHolds(t, c)[roomHoldKey("infra", "edge")]; ok {
		t.Errorf("grew past the bound, or an old entry left: %q", got)
	}
	if _, ok, found := h.held(ctx, "infra", "edge", "u1"); !ok || found {
		t.Error("a follower would still build from an entry")
	}
	if got := mergeHolds(map[string]bool{"own": true}, nil, false, false); !got["own"] {
		t.Error("no entry, own snapshot")
	}
	// Taken out once, nothing more is written while it does not fit.
	var rv corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &rv)
	h.written = nil
	h.store(ctx, c, "infra", "edge", "u1", three, false)
	var rv2 corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &rv2)
	if rv.ResourceVersion != rv2.ResourceVersion {
		t.Error("written again with nothing to change")
	}
	// Room made: a smaller entry is stored again.
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &cm)
	delete(cm.Data, roomHoldKey("infra", "big"))
	_ = c.Update(ctx, &cm)
	h.written = nil
	h.store(ctx, c, "infra", "edge", "u1", one, false)
	if got := readHolds(t, c)[roomHoldKey("infra", "edge")]; got != owned(snapshot.RoomHash("shop/a")) {
		t.Errorf("not stored once it fits: %q", got)
	}
	// Parsing leaves out what is not a hash.
	if p := parseHolds("zz," + snapshot.RoomHash("a/b") + ",short"); len(p) != 1 {
		t.Errorf("%v", p)
	}
}

// After a restart (no snapshot in memory) the stored holds stand; without
// them, the snapshot served before does.
func TestHeldRoomsAfterRestart(t *testing.T) {
	ctx := context.Background()
	key := roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{key: owned(snapshot.RoomHash("shop/web"))}), gwObj("infra", "edge"))
	r := &Reconciler{Client: c, Store: snapshot.NewStore(), RoomHolds: &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c}}
	if held := r.heldRooms(ctx, "infra", "edge", "u1", "edge"); !held[snapshot.RoomHash("shop/web")] {
		t.Errorf("after a restart: %v", held)
	}
	r.RoomHolds.Reader = unsyncedReader{c}
	if held := r.heldRooms(ctx, "infra", "edge", "u1", "edge"); len(held) != 0 {
		t.Errorf("unreadable, nothing in memory: %v", held)
	}
}

// Round 8 M-1: with the Gateway's entry read, a follower builds from it
// alone, so that replicas do not part ways on their own snapshots; the
// leader adds its own; with no entry, the replica's own snapshot stands in.
func TestHeldRoomsFollowerTakesTheStoredAlone(t *testing.T) {
	own := map[string]bool{snapshot.RoomHash("shop/r00"): true}
	stored := map[string]bool{snapshot.RoomHash("shop/r64"): true}
	if got := mergeHolds(own, stored, true, false); len(got) != 1 || !got[snapshot.RoomHash("shop/r64")] {
		t.Errorf("follower: %v", got)
	}
	if got := mergeHolds(own, stored, true, true); len(got) != 2 {
		t.Errorf("leader: %v", got)
	}
	if got := mergeHolds(own, stored, false, false); len(got) != 1 || !got[snapshot.RoomHash("shop/r00")] {
		t.Errorf("no entry: %v", got)
	}
	// Two followers reading the same entry hold the same, whatever each served.
	other := map[string]bool{snapshot.RoomHash("shop/r01"): true}
	a, b := mergeHolds(own, stored, true, false), mergeHolds(other, stored, true, false)
	if formatHolds("u1", a) != formatHolds("u1", b) {
		t.Errorf("followers part ways: %v %v", a, b)
	}
}

// Round 8 M-2, round 9 L-1 and L-3: a change rebuilds the Gateways whose
// entries changed, found from what was built here without listing them; a
// replica's own write coming back, by its resource version, rebuilds none.
// Another write that puts back what this replica wrote (A, B, A) is seen.
func TestRoomHoldsChangedGateways(t *testing.T) {
	nn := func(name string) types.NamespacedName { return types.NamespacedName{Namespace: "infra", Name: name} }
	h := &RoomHolds{mine: []ownWrite{{base: "6", made: "7"}}, gateways: map[string]types.NamespacedName{"gw-a": nn("a"), "gw-c": nn("c"), "gw-d": nn("d")}}
	version := func(rv string, data map[string]string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{ResourceVersion: rv}, Data: data}
	}
	before := map[string]string{"gw-a": "w", "gw-b": "1", "gw-c": "2"}
	after := map[string]string{"gw-a": "x", "gw-b": "1", "gw-d": "3"}
	if got := h.changedGateways(version("6", before), version("7", after)); got != nil {
		t.Errorf("own write rebuilt %v", got)
	}
	got := h.changedGateways(version("8", after), version("9", before))
	names := map[string]bool{}
	for _, req := range got {
		names[req.Name] = true
	}
	// gw-b is unchanged, and gw-b's Gateway is not known here anyway.
	if len(names) != 3 || !names["a"] || !names["c"] || !names["d"] {
		t.Errorf("%v", got)
	}
	// ABA: a write by someone else bringing back what was there is seen.
	h.mine = []ownWrite{{base: "9", made: "10"}}
	if got := h.changedGateways(version("10", before), version("11", after)); len(got) == 0 {
		t.Error("another write restoring an earlier value went unseen")
	}
	// Round 10 L-4: a fresh list from an older version to this replica's
	// own write may hold others' writes in between: not skipped.
	h.mine = []ownWrite{{base: "12", made: "13"}}
	if got := h.changedGateways(version("11", before), version("13", after)); len(got) == 0 {
		t.Error("a fresh list ending at an own write was skipped whole")
	}
}

// Round 9 M-1: a Gateway deleted and made again under the same name, between
// two reconciles, inherits nothing from the one before: another UID.
func TestRoomHoldsNotInheritedByANewGateway(t *testing.T) {
	ctx := context.Background()
	key := roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{key: owned(snapshot.RoomHash("shop/old"))}), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c}
	if held, ok, found := h.held(ctx, "infra", "edge", "u2"); !ok || found || len(held) != 0 {
		t.Fatalf("inherited: %v %v %v", held, ok, found)
	}
	// The new one's leader writes its own over it.
	h.store(ctx, c, "infra", "edge", "u2", map[string]bool{snapshot.RoomHash("shop/new"): true}, false)
	if got := readHolds(t, c)[key]; got != "u2|"+snapshot.RoomHash("shop/new") {
		t.Errorf("stored %q", got)
	}
	// Holding none, the entry goes.
	h.written = nil
	h.store(ctx, c, "infra", "edge", "u2", nil, false)
	if _, ok := readHolds(t, c)[key]; ok {
		t.Error("an empty entry kept")
	}
	// A value without a UID is no entry.
	if held, _, found := (&RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: holdsClient(t, holdsMap(map[string]string{key: snapshot.RoomHash("a/b")}))}).held(ctx, "infra", "edge", ""); found || len(held) != 0 {
		t.Errorf("read without a UID: %v", held)
	}
}

// Round 9 M-1: a deletion whose write fails once (a conflict) is tried
// again: the reconcile comes back, and the entry goes.
func TestDeletedGatewayHoldsRetried(t *testing.T) {
	ctx := context.Background()
	objs := append(objects(), holdsMap(map[string]string{}))
	r, base, _ := setup(t, objs...)
	conflicts := 1
	c := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, obj.GetName(), errors.New("changed"))
			}
			return cl.Update(ctx, obj, opts...)
		},
	})
	r.Client = c
	r.RoomHolds = &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: base}
	var gw gatewayv1.Gateway
	_ = base.Get(ctx, types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	key := roomHoldKey("infra", "edge")
	var cm corev1.ConfigMap
	_ = base.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &cm)
	cm.Data = map[string]string{key: string(gw.UID) + "|" + snapshot.RoomHash("shop/site")}
	_ = base.Update(ctx, &cm)
	r.RoomHolds.held(ctx, "infra", "edge", gw.UID)
	if err := base.Delete(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}
	res, err := r.Reconcile(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("a failed deletion is not tried again: %+v", res)
	}
	if _, ok := readHolds(t, base)[key]; !ok {
		t.Fatal("the conflict did not happen")
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, ok := readHolds(t, base)[key]; ok {
		t.Error("the entry was left after the retry")
	}
	if _, ok := r.RoomHolds.gateways[key]; ok {
		t.Error("the deleted Gateway is still in the index")
	}
}

// Round 8 L-4: a Gateway deleted is cleared at once, not held back.
func TestRoomHoldsDeletionNotHeldBack(t *testing.T) {
	ctx := context.Background()
	key := roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{}), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c}
	h.held(ctx, "infra", "edge", "u1")
	h.store(ctx, c, "infra", "edge", "u1", map[string]bool{snapshot.RoomHash("a/b"): true}, false)
	if readHolds(t, c)[key] == "" {
		t.Fatal("not stored")
	}
	if due := h.store(ctx, c, "infra", "edge", "", nil, true); due != 0 {
		t.Errorf("held back: %v", due)
	}
	if _, ok := readHolds(t, c)[key]; ok {
		t.Error("a deleted Gateway's entry kept")
	}
	// Round 9 L-2: nothing of it is kept in memory.
	if _, ok := h.written[key]; ok {
		t.Error("written kept")
	}
}

// Round 10 M-1 (probe P1): a write that fails for any reason, with the
// Gateway still there, is tried again, later each time it fails again, and
// written once the API server takes it.
func TestRoomHoldsWriteRetried(t *testing.T) {
	ctx := context.Background()
	base := holdsClient(t, holdsMap(map[string]string{}), gwObj("infra", "edge"))
	failures := 2
	c := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failures > 0 {
				failures--
				return apierrors.NewInternalError(errors.New("etcd"))
			}
			return cl.Update(ctx, obj, opts...)
		},
	})
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: base}
	h.held(ctx, "infra", "edge", "u1")
	holds := map[string]bool{snapshot.RoomHash("shop/web"): true}
	first := h.store(ctx, c, "infra", "edge", "u1", holds, false)
	second := h.store(ctx, c, "infra", "edge", "u1", holds, false)
	if first <= 0 || second <= first {
		t.Fatalf("not tried again, or not backing off: %v %v", first, second)
	}
	if due := h.store(ctx, c, "infra", "edge", "u1", holds, false); due != 0 {
		t.Errorf("due %v once written", due)
	}
	if got := readHolds(t, base)[roomHoldKey("infra", "edge")]; got != owned(snapshot.RoomHash("shop/web")) {
		t.Errorf("stored %q", got)
	}
	if _, ok := h.failed[roomHoldKey("infra", "edge")]; ok {
		t.Error("failures kept after a write")
	}
	// A read that fails comes back too.
	h.Reader = unsyncedReader{base}
	if due := h.store(ctx, c, "infra", "edge", "u1", nil, false); due <= 0 {
		t.Error("a failed read is not tried again")
	}
}

// Round 10 L-1 (probe P2): a Gateway moved to another class has its entry
// removed, as one deleted; a follower forgets it from its index.
func TestRoomHoldsClearedWhenTheClassChanges(t *testing.T) {
	ctx := context.Background()
	r, c, _ := setup(t, append(objects(), holdsMap(map[string]string{}))...)
	r.RoomHolds = &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c}
	reconcileGateway(t, r, "infra", "edge")
	var gw gatewayv1.Gateway
	_ = c.Get(ctx, types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	key := roomHoldKey("infra", "edge")
	var cm corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf-system", Name: "holds"}, &cm)
	cm.Data = map[string]string{key: string(gw.UID) + "|" + snapshot.RoomHash("shop/site")}
	_ = c.Update(ctx, &cm)
	gw.Spec.GatewayClassName = "someone-else"
	if err := c.Update(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	reconcileGateway(t, r, "infra", "edge")
	if _, ok := readHolds(t, c)[key]; ok {
		t.Error("the entry of a Gateway moved to another class was kept")
	}
	// A follower: the Gateway gone, it is forgotten from the index.
	r.IsLeader = func() bool { return false }
	r.RoomHolds.gateways = map[string]types.NamespacedName{key: {Namespace: "infra", Name: "edge"}}
	_ = c.Delete(ctx, &gw)
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.RoomHolds.gateways[key]; ok {
		t.Error("a follower kept a gone Gateway in its index")
	}
}

// Round 10 L-2 (probe P3): a snapshot built for another Gateway of the same
// name (another UID) holds no rooms for this one.
func TestHeldRoomsNotFromAnotherGatewaysSnapshot(t *testing.T) {
	ctx := context.Background()
	r := &Reconciler{Store: snapshot.NewStore()}
	r.roomsBuiltFor.Store("infra.edge", types.UID("old"))
	if got := r.heldRooms(ctx, "infra", "edge", "new", "infra.edge"); len(got) != 0 {
		t.Errorf("%v", got)
	}
	r.forget("infra.edge")
	if _, ok := r.roomsBuiltFor.Load("infra.edge"); ok {
		t.Error("kept after forget")
	}
}

// Round 11 M-1 (the reviewer's two probes): a Gateway gone, or not this
// controller's, is not tried again every second for good: nothing at all
// before the ConfigMap was read, later each time a read fails.
func TestRoomHoldsGoneNotTriedEverySecond(t *testing.T) {
	ctx := context.Background()
	c := holdsClient(t, holdsMap(map[string]string{}), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: unsyncedReader{c}}
	for i := range 10 {
		if due := h.store(ctx, c, "istio", "gw", "", nil, true); due != 0 {
			t.Fatalf("unread, try %d: due %v", i, due)
		}
	}
	// Read once, then the reads fail: each time later.
	h.Reader = c
	h.held(ctx, "infra", "edge", "u1")
	h.Reader = unsyncedReader{c}
	var last time.Duration
	for i := range 5 {
		due := h.store(ctx, c, "istio", "gw", "", nil, true)
		if due <= last && due < roomHoldsBackoff {
			t.Fatalf("try %d: %v after %v", i, due, last)
		}
		last = due
	}
	// The ConfigMap gone: nothing on a timer, its creation rebuilds all.
	gone := holdsClient(t, gwObj("infra", "edge"))
	h2 := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: gone}
	h2.held(ctx, "infra", "edge", "u1")
	if due := h2.store(ctx, gone, "infra", "edge", "u1", map[string]bool{snapshot.RoomHash("a/b"): true}, false); due != 0 {
		t.Errorf("missing ConfigMap: due %v", due)
	}
}

// Round 11 M-1: a Gateway of another class (Istio's, say) reconciled with
// the holds never read comes back on no timer.
func TestForeignGatewayNotRequeuedEverySecond(t *testing.T) {
	ctx := context.Background()
	r, c, _ := setup(t, append(objects(), holdsMap(map[string]string{}))...)
	r.RoomHolds = &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: unsyncedReader{c}}
	for i := range 5 {
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "foreign"}})
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("try %d: %+v", i, res)
		}
	}
}

// Round 12 M-1 (the reviewer's probes): a name no Gateway of this controller
// had is not come back for on a follower, and on the leader lists no policy
// for its status, however many routes name such names.
func TestMadeUpGatewayNamesCostNothing(t *testing.T) {
	ctx := context.Background()
	r, base, _ := setup(t, objects()...)
	lists := 0
	r.Client = interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*v1alpha1.WAFPolicyList); ok {
				lists++
			}
			return cl.List(ctx, list, opts...)
		},
	})
	req := func(n int) reconcile.Request {
		return reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "shop", Name: fmt.Sprintf("made-up-%d", n)}}
	}
	r.IsLeader = func() bool { return false }
	for i := range 3 {
		res, err := r.Reconcile(ctx, req(1))
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("follower, try %d: %+v %v", i, res, err)
		}
	}
	r.IsLeader = func() bool { return true }
	for n := range 32 {
		if _, err := r.Reconcile(ctx, req(n)); err != nil {
			t.Fatal(err)
		}
	}
	if lists != 0 {
		t.Errorf("policies listed %d times for names never had", lists)
	}
}

// Round 12 L-1 (the reviewer's probe): a Gateway moved to another class
// before this replica read the holds has its entry taken out by the first
// write, and inherits nothing meanwhile.
func TestRoomHoldsMovedBeforeReadAreTakenOut(t *testing.T) {
	ctx := context.Background()
	moved, kept := roomHoldKey("infra", "moved"), roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{moved: "u9|" + snapshot.RoomHash("a/b")}), gwObj("infra", "moved"), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: unsyncedReader{c}}
	if due := h.store(ctx, c, "infra", "moved", "", nil, true); due != 0 {
		t.Fatalf("due %v", due)
	}
	h.Reader = c
	if _, _, found := h.held(ctx, "infra", "moved", "u9"); found {
		t.Error("an entry marked to go was read")
	}
	h.held(ctx, "infra", "edge", "u1")
	h.store(ctx, c, "infra", "edge", "u1", map[string]bool{snapshot.RoomHash("c/d"): true}, false)
	data := readHolds(t, c)
	if _, ok := data[moved]; ok {
		t.Errorf("the moved Gateway's entry was left: %v", data)
	}
	if data[kept] == "" {
		t.Errorf("not written: %v", data)
	}
}

// Round 13 L-1: the first write keeps the entries of this controller's
// Gateways alone: one moved to another class (Ours says no) loses its entry,
// whatever the table of keys to take out held.
func TestFirstWriteKeepsOurGatewaysAlone(t *testing.T) {
	ctx := context.Background()
	moved, kept := roomHoldKey("infra", "moved"), roomHoldKey("infra", "edge")
	c := holdsClient(t, holdsMap(map[string]string{moved: "u9|" + snapshot.RoomHash("a/b")}), gwObj("infra", "moved"), gwObj("infra", "edge"))
	h := &RoomHolds{Namespace: "mxwaf-system", Name: "holds", Reader: c,
		Ours: func(_ context.Context, gw *gatewayv1.Gateway) bool { return gw.Name != "moved" }}
	h.held(ctx, "infra", "edge", "u1")
	h.store(ctx, c, "infra", "edge", "u1", map[string]bool{snapshot.RoomHash("c/d"): true}, false)
	data := readHolds(t, c)
	if _, ok := data[moved]; ok {
		t.Errorf("another class's entry was kept: %v", data)
	}
	if data[kept] == "" {
		t.Errorf("not written: %v", data)
	}
}
