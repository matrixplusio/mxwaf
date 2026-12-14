package controller

import (
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// RoomHolds keeps which routes hold a waiting room, per Gateway, in one
// ConfigMap of the control plane's own namespace that the chart makes empty
// and the control plane may read and update by that name alone: tenants
// cannot write it. A route holding a room keeps it first (snapshot
// Input.HeldRooms) across restarts and a change of leader, and every replica
// reads the same holds, so all build the same snapshot. Only the leader
// writes, and only once it has read the ConfigMap in this process: a
// replica that never read it must not write its own, empty, view over what
// is kept. A failure to read or write takes no room away: the snapshot the
// replica served before stands in for it.
type RoomHolds struct {
	Namespace, Name string
	// Reader is the ConfigMap's own cache, and Source the same cache to
	// watch it with, so that every replica builds again when it changes.
	Reader client.Reader
	Source cache.Cache
	// Ours tells the Gateways this controller builds (its class, not being
	// deleted): the first write's sweep keeps only their entries. Nil keeps
	// every Gateway's.
	Ours func(context.Context, *gatewayv1.Gateway) bool

	mu      sync.Mutex
	read    bool
	swept   bool
	written map[string]time.Time
	// mine are this replica's own writes, by the resource version each was
	// made over and the one it produced: an event from the one to the other
	// changed nothing but what this replica wrote, and needs no rebuild (one
	// from an older version, as after a fresh list, may hold others' writes
	// too). Bounded by roomHoldsMine.
	mine []ownWrite
	// failed counts the writes of each key that failed in a row, for the
	// time to come back after; kept until one succeeds, a Gateway gone
	// included, so that no failure is tried again every second for good.
	failed map[string]int
	// missing: the ConfigMap was not there when last read. Nothing is tried
	// again on a timer then: its creation rebuilds every Gateway.
	missing bool
	// gone are keys of Gateways deleted or moved to another class before
	// this replica read the ConfigMap: taken out by its first write (the
	// sweep counts every Gateway there is, whatever its class), and no
	// entry of theirs is read meanwhile. Bounded by roomHoldsGone.
	gone map[string]bool
	// gateways maps each key to the Gateway it stands for, learnt as the
	// Gateways are built and forgotten as they go, so that an event finds
	// the Gateways to build again without listing them all.
	gateways map[string]types.NamespacedName
}

// roomHoldsMine bounds the resource versions of own writes kept: one comes
// back as an event at once, so only a few are ever waiting.
const roomHoldsMine = 64

type ownWrite struct{ base, made string }

// roomHoldsGone bounds the keys kept to take out at the first write: any
// route may name any Gateway, and names cost nothing.
const roomHoldsGone = 4096

// roomHoldsBackoff bounds the time to come back after failures in a row,
// doubled from roomHoldsEvery.
const roomHoldsBackoff = time.Minute

// forget drops what is kept of a Gateway that is gone, on any replica.
func (h *RoomHolds) forget(namespace, name string) {
	key := roomHoldKey(namespace, name)
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.written, key)
	delete(h.gateways, key)
}

// readFailed counts a failure to read the ConfigMap, and reports whether it
// is missing. Missing is counted once, as it goes missing: every build reads
// it, and counting each would only be noise while nothing changes.
func (h *RoomHolds) readFailed(err error) bool {
	missing := apierrors.IsNotFound(err)
	h.mu.Lock()
	was := h.missing
	h.missing = missing
	h.mu.Unlock()
	if !missing || !was {
		roomHoldErrors.WithLabelValues("read").Inc()
	}
	return missing
}

// backoff is the time to come back after a failure for key, longer for each
// one in a row.
func (h *RoomHolds) backoff(key string) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failed == nil {
		h.failed = map[string]int{}
	}
	n := min(h.failed[key], 6)
	h.failed[key]++
	return min(roomHoldsEvery<<n, roomHoldsBackoff)
}

// roomHoldsMaxBytes bounds the ConfigMap's data, well inside the API's 1 MiB:
// past it, a Gateway's holds are not stored, only kept in memory.
const roomHoldsMaxBytes = 512 << 10

// roomHoldsEvery is the least time between two writes of one Gateway's holds.
const roomHoldsEvery = time.Second

// roomHoldKey is a Gateway's key in the ConfigMap: gw- and its hash, as its
// proxies' objects are named, always a valid key. The value starts with the
// Gateway's UID and a bar: a Gateway made again under the same name, deleted
// and created between two reconciles, has another UID and inherits nothing.
func roomHoldKey(namespace, name string) string {
	return "gw-" + provision.GatewayHash(namespace, name)
}

var roomHoldErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_waiting_room_hold_errors_total",
	Help: "Failures to read or write the waiting rooms held, by what failed (read, write, size, parse; conflict: a write over a version since changed, tried again, which an own write the cache has not caught up with also gives; read counts a missing ConfigMap once, when it goes missing). Rooms are then kept from the control plane's memory, and lost to a restart.",
}, []string{"what"})

func init() { metrics.Registry.MustRegister(roomHoldErrors) }

// held reads a Gateway's holds, as RoomHash values. ok is false when the
// ConfigMap could not be read; found is false when it holds no entry for this
// Gateway: none, one of another Gateway of the same name (another UID), or
// none because it was too large to store. An entry that does not parse in
// part keeps what does, the rest counted.
func (h *RoomHolds) held(ctx context.Context, namespace, name string, uid types.UID) (holds map[string]bool, ok, found bool) {
	var cm corev1.ConfigMap
	if err := h.Reader.Get(ctx, client.ObjectKey{Namespace: h.Namespace, Name: h.Name}, &cm); err != nil {
		h.readFailed(err)
		return nil, false, false
	}
	key := roomHoldKey(namespace, name)
	h.mu.Lock()
	h.read = true
	h.missing = false
	pending := h.gone[key]
	if h.gateways == nil {
		h.gateways = map[string]types.NamespacedName{}
	}
	h.gateways[key] = types.NamespacedName{Namespace: namespace, Name: name}
	h.mu.Unlock()
	value, found := cm.Data[key]
	if !found || pending {
		return map[string]bool{}, true, false
	}
	owner, list, cut := strings.Cut(value, "|")
	if !cut || owner == "" {
		roomHoldErrors.WithLabelValues("parse").Inc()
		return map[string]bool{}, true, false
	}
	if owner != string(uid) {
		return map[string]bool{}, true, false
	}
	return parseHolds(list), true, true
}

// parseHolds reads a comma-separated list of RoomHash values; anything else
// in it is left out and counted.
func parseHolds(value string) map[string]bool {
	out := map[string]bool{}
	if value == "" {
		return out
	}
	for _, v := range strings.Split(value, ",") {
		if _, err := hex.DecodeString(v); err == nil && len(v) == 16 {
			out[v] = true
		} else {
			roomHoldErrors.WithLabelValues("parse").Inc()
		}
	}
	return out
}

// formatHolds is a Gateway's value: its UID, a bar and its holds; nothing
// when it holds none.
func formatHolds(uid types.UID, holds map[string]bool) string {
	if len(holds) == 0 {
		return ""
	}
	return string(uid) + "|" + strings.Join(slices.Sorted(maps.Keys(holds)), ",")
}

// store writes a Gateway's holds when they changed, on the leader only.
// Entries of Gateways that are gone are dropped when one is deleted
// (gone), and once by the first write after this replica has read the
// ConfigMap. Reports a write to come back for (held back by roomHoldsEvery,
// which a deletion is not, or anything that failed: until written the
// replicas may build apart); never an error that stops the reconcile.
func (h *RoomHolds) store(ctx context.Context, c client.Client, namespace, name string, uid types.UID, holds map[string]bool, gone bool) time.Duration {
	key := roomHoldKey(namespace, name)
	h.mu.Lock()
	read, swept := h.read, h.swept
	last := h.written[key]
	h.mu.Unlock()
	if gone {
		h.forget(namespace, name)
	}
	if !read {
		// Not read yet in this process. A Gateway gone (or not this
		// controller's) leaves its entry to the sweep of the first write;
		// with the ConfigMap missing its creation rebuilds all; otherwise
		// come back, later each time.
		h.mu.Lock()
		missing := h.missing
		h.mu.Unlock()
		if gone {
			h.mu.Lock()
			if h.gone == nil {
				h.gone = map[string]bool{}
			}
			if len(h.gone) < roomHoldsGone {
				h.gone[key] = true
			}
			h.mu.Unlock()
			return 0
		}
		if missing {
			return 0
		}
		return h.backoff(key)
	}
	var cm corev1.ConfigMap
	if err := h.Reader.Get(ctx, client.ObjectKey{Namespace: h.Namespace, Name: h.Name}, &cm); err != nil {
		if h.readFailed(err) {
			return 0
		}
		return h.backoff(key)
	}
	if gone {
		holds = nil
	}
	want := formatHolds(uid, holds)
	data := maps.Clone(cm.Data)
	if data == nil {
		data = map[string]string{}
	}
	changed := data[key] != want
	if want == "" {
		delete(data, key)
	} else {
		data[key] = want
	}
	h.mu.Lock()
	for k := range h.gone {
		if k == key && !gone {
			// Back under this controller: its entry is the one written now.
			continue
		}
		if _, ok := data[k]; ok {
			delete(data, k)
			changed = true
		}
	}
	h.mu.Unlock()
	if !swept {
		var gws gatewayv1.GatewayList
		if err := c.List(ctx, &gws); err == nil {
			live := map[string]bool{key: !gone}
			for i := range gws.Items {
				g := &gws.Items[i]
				// Another class's Gateway holds no room here: one moved to it
				// before this replica read the entries, and moved back later
				// with the same UID, must not find its old ones.
				if h.Ours == nil || h.Ours(ctx, g) {
					live[roomHoldKey(g.Namespace, g.Name)] = true
				}
			}
			for k := range data {
				if !live[k] {
					delete(data, k)
					changed = true
				}
			}
			swept = true
		}
	}
	if !changed {
		h.mu.Lock()
		h.swept = h.swept || swept
		delete(h.failed, key)
		h.mu.Unlock()
		return 0
	}
	if wait := roomHoldsEvery - time.Since(last); wait > 0 && !gone {
		return wait
	}
	size := 0
	for k, v := range data {
		size += len(k) + len(v)
	}
	if size > roomHoldsMaxBytes && len(want) > len(cm.Data[key]) {
		// Not stored, and its entry taken out: an old one left would be
		// read by followers alone and by the leader with its own, and the
		// replicas would build apart. Without one, each keeps its own.
		roomHoldErrors.WithLabelValues("size").Inc()
		delete(data, key)
		if maps.Equal(data, cm.Data) {
			return 0
		}
	}
	cm.Data = data
	base := cm.ResourceVersion
	if err := c.Update(ctx, &cm); err != nil {
		if apierrors.IsConflict(err) {
			// Mostly this replica's own last write, not yet in the cache:
			// tried again, not a failure to alert on.
			roomHoldErrors.WithLabelValues("conflict").Inc()
			return roomHoldsEvery
		}
		roomHoldErrors.WithLabelValues("write").Inc()
		logf.FromContext(ctx).Info("the waiting room holds could not be written; kept in memory for now", "gateway", namespace+"/"+name, "error", err.Error())
		return h.backoff(key)
	}
	h.mu.Lock()
	delete(h.failed, key)
	h.gone = nil
	if h.written == nil {
		h.written = map[string]time.Time{}
	}
	if !gone {
		h.written[key] = time.Now()
	}
	h.mine = append(h.mine, ownWrite{base: base, made: cm.ResourceVersion})
	if len(h.mine) > roomHoldsMine {
		h.mine = h.mine[len(h.mine)-roomHoldsMine:]
	}
	h.swept = h.swept || swept
	h.mu.Unlock()
	return 0
}

// heldRooms are the rooms a Gateway's build keeps first. With the Gateway's
// entry read, a follower takes it alone, so that every replica builds the
// same; the leader adds its own snapshot's, which it is about to store. With
// none (unread, no entry, too large to store), the snapshot this replica
// serves stands in.
func (r *Reconciler) heldRooms(ctx context.Context, namespace, name string, uid types.UID, store string) map[string]bool {
	own := map[string]bool{}
	if built, ok := r.roomsBuiltFor.Load(store); ok && built == uid {
		own = snapshot.HeldRooms(r.Store.Get(store))
	}
	if r.RoomHolds == nil {
		return own
	}
	stored, ok, found := r.RoomHolds.held(ctx, namespace, name, uid)
	return mergeHolds(own, stored, ok && found, r.leader())
}

// mergeHolds is heldRooms' choice: the stored entry alone on a follower, the
// stored and the replica's own on the leader, the own without an entry.
func mergeHolds(own, stored map[string]bool, have, leader bool) map[string]bool {
	if !have {
		return own
	}
	if !leader {
		return stored
	}
	out := maps.Clone(stored)
	maps.Copy(out, own)
	return out
}

// storeHeldRooms writes what the snapshot just served holds, on the leader.
func (r *Reconciler) storeHeldRooms(ctx context.Context, namespace, name string, uid types.UID, snap *snapshot.Snapshot) time.Duration {
	if r.RoomHolds == nil || snap == nil || !r.leader() {
		return 0
	}
	return r.RoomHolds.store(ctx, r.Client, namespace, name, uid, snapshot.HeldRooms(snap), false)
}

// roomHoldsEvents builds again only the Gateways whose entries changed, and
// not for a change this replica wrote itself.
func (r *Reconciler) roomHoldsEvents() handler.TypedEventHandler[*corev1.ConfigMap, reconcile.Request] {
	all := func(ctx context.Context, cm *corev1.ConfigMap, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		for _, req := range r.allGateways(ctx, cm) {
			q.Add(req)
		}
	}
	return handler.TypedFuncs[*corev1.ConfigMap, reconcile.Request]{
		CreateFunc: func(ctx context.Context, e event.TypedCreateEvent[*corev1.ConfigMap], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			all(ctx, e.Object, q)
		},
		DeleteFunc: func(ctx context.Context, e event.TypedDeleteEvent[*corev1.ConfigMap], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			all(ctx, e.Object, q)
		},
		UpdateFunc: func(_ context.Context, e event.TypedUpdateEvent[*corev1.ConfigMap], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			for _, req := range r.RoomHolds.changedGateways(e.ObjectOld, e.ObjectNew) {
				q.Add(req)
			}
		},
	}
}

// changedGateways are the Gateways whose entries differ between two versions
// of the ConfigMap, none when the newer is this replica's own write made
// over the older. A key
// of no Gateway built here yet is left out: that Gateway's first build reads
// the ConfigMap anyway.
func (h *RoomHolds) changedGateways(before, after *corev1.ConfigMap) []reconcile.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := slices.Index(h.mine, ownWrite{base: before.ResourceVersion, made: after.ResourceVersion}); i >= 0 && after.ResourceVersion != "" {
		h.mine = slices.Delete(h.mine, i, i+1)
		return nil
	}
	var out []reconcile.Request
	add := func(k string) {
		if nn, ok := h.gateways[k]; ok {
			out = append(out, reconcile.Request{NamespacedName: nn})
		}
	}
	for k, v := range before.Data {
		if w, ok := after.Data[k]; !ok || w != v {
			add(k)
		}
	}
	for k, v := range after.Data {
		if _, ok := before.Data[k]; !ok && v != "" {
			add(k)
		}
	}
	return out
}
