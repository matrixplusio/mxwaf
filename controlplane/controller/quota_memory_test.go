package controller

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// tenant is one namespace's objects: routes routes on infra/edge, each of
// the first wafs and accesses with a WAF and an access policy of its own
// (16 deny entries), and others of each of the tuning and authentication
// policies. Made in that order, a second apart.
func tenant(ns string, routes, wafs, accesses, others int) []client.Object {
	at := quotaT0
	next := func() metav1.Time { at = at.Add(time.Second); return metav1.NewTime(at) }
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", Selector: map[string]string{"app": "web"}, Ports: []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}}}},
	}
	for i := range routes {
		r := quotaRoute(ns, fmt.Sprintf("r%04d", i), 0)
		r.CreationTimestamp = next()
		// One host for all, a path each: the route table's bounds, not the
		// hostnames', are what a gateway then fills.
		r.Spec.Hostnames = []gatewayv1.Hostname{gatewayv1.Hostname(ns + ".example.com")}
		r.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr(gatewayv1.PathMatchPathPrefix), Value: ptr(fmt.Sprintf("/r%04d", i))}}}
		objs = append(objs, r)
	}
	for i := range wafs {
		objs = append(objs, &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("w%04d", i), CreationTimestamp: next()},
			Spec: v1alpha1.WAFPolicySpec{TargetRef: routeTarget(fmt.Sprintf("r%04d", i)), Mode: ptr(v1alpha1.ModeBlock)}})
	}
	for i := range accesses {
		deny := make([]string, 16)
		for j := range deny {
			deny[j] = netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), byte(j)}).String()
		}
		objs = append(objs, &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("a%04d", i), CreationTimestamp: next()},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: routeTarget(fmt.Sprintf("r%04d", i)), Deny: deny}})
	}
	for i := range others {
		objs = append(objs,
			&v1alpha1.BackendPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("b%04d", i), CreationTimestamp: next()},
				Spec: v1alpha1.BackendPolicySpec{TargetRefs: []v1alpha1.BackendPolicyTargetRef{{Kind: "Service", Name: "web"}}}},
			&v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("g%04d", i), CreationTimestamp: next()},
				Spec: v1alpha1.GatewayPolicySpec{TargetRef: v1alpha1.GatewayPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "Gateway", Name: "edge"}}},
			&v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("u%04d", i), CreationTimestamp: next()},
				Spec: v1alpha1.AuthPolicySpec{TargetRef: v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: fmt.Sprintf("r%04d", i)}}})
	}
	return objs
}

func heapNow() (uint64, uint32) {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc, m.NumGC
}

// cacheBytes is what the objects take as the control plane's cache holds
// them: decoded from JSON, each string its own, trimmed (TransformCached).
func cacheBytes(t *testing.T, objs []client.Object) uint64 {
	t.Helper()
	before, _ := heapNow()
	held := make([]client.Object, 0, len(objs))
	for _, o := range objs {
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		c := o.DeepCopyObject().(client.Object)
		if err := json.Unmarshal(b, c); err != nil {
			t.Fatal(err)
		}
		if _, err := kube.TransformCached(c); err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	after, _ := heapNow()
	runtime.KeepAlive(held)
	return after - min(after, before)
}

type buildMeasure struct {
	objects, held, peak uint64
	gcs                 uint32
	took                time.Duration
	snap                *snapshot.Snapshot
}

// measureBuild builds infra/edge over objs under the control plane's Go
// memory limit (85% of the chart's 384 MiB), with the default quotas.
func measureBuild(t *testing.T, objs []client.Object) buildMeasure {
	t.Helper()
	var m buildMeasure
	m.objects = cacheBytes(t, objs)
	r, _, _ := setup(t, append(objects(), objs...)...)
	r.Quotas = kube.DefaultQuotas()
	r.AccessTotal = snapshot.DefaultAccessTotal
	// A follower's build: the same configuration, without the status the
	// leader writes, which the fake client would copy whole (minutes).
	r.IsLeader = func() bool { return false }
	before, gcBefore := heapNow()
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(384 << 20 * 85 / 100))
	var peak atomic.Uint64
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		var ms runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peak.Load() {
					peak.Store(ms.HeapAlloc)
				}
			}
		}
	}()
	start := time.Now()
	reconcileGateway(t, r, "infra", "edge")
	m.took = time.Since(start)
	close(done)
	<-finished
	after, gcAfter := heapNow()
	m.held, m.peak, m.gcs = after-min(after, before), peak.Load()-min(peak.Load(), before), gcAfter-gcBefore
	m.snap = r.Store.Get("infra.edge")
	if m.snap == nil {
		t.Fatal("not built")
	}
	return m
}

// The quota batch's regression gates: what a build over many tenants at
// their quotas, or over one far past them, takes of the control plane,
// under its Go memory limit. The fake client's own copies of the objects
// count in neither held nor peak (they are there before); objects is what
// the cache holds of them, measured apart.
func TestQuotaMemoryGates(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("a memory gate: not under the race detector or -short")
	}
	d := kube.DefaultQuotas()
	t.Run("40 namespaces at their quotas", func(t *testing.T) {
		var objs []client.Object
		for k := range 40 {
			objs = append(objs, tenant(fmt.Sprintf("t%02d", k), d[kube.QuotaRoutes], d[kube.QuotaWAFPolicies], d[kube.QuotaAccessPolicies], d[kube.QuotaBackendPolicies])...)
		}
		m := measureBuild(t, objs)
		t.Logf("%d objects: cache %d MiB; a build held %d MiB, peaked at %d MiB with %d collections under a 326 MiB Go limit, %v; %d routes",
			len(objs), m.objects>>20, m.held>>20, m.peak>>20, m.gcs, m.took, len(m.snap.Routes))
		// Measured about 37 MiB of objects, 51 MiB held and 230 MiB at the
		// peak, most of it the lists' copies (docs/design/controlplane.md).
		if m.objects+m.held > 192<<20 || m.peak > 288<<20 {
			t.Errorf("objects %d MiB, held %d MiB, peak %d MiB; at most 192 together and 288", m.objects>>20, m.held>>20, m.peak>>20)
		}
	})
	t.Run("one namespace past them", func(t *testing.T) {
		at := measureBuild(t, tenant("big", d[kube.QuotaRoutes], d[kube.QuotaWAFPolicies], d[kube.QuotaAccessPolicies], d[kube.QuotaBackendPolicies]))
		objs := tenant("big", 4*d[kube.QuotaRoutes], 4*d[kube.QuotaWAFPolicies], 4*d[kube.QuotaAccessPolicies], 8*d[kube.QuotaBackendPolicies])
		past := measureBuild(t, objs)
		in := 0
		for _, rt := range past.snap.Routes {
			if rt.Owner.Namespace == "big" {
				in++
			}
		}
		t.Logf("%d objects of one namespace: cache %d MiB; the build held %d MiB, peaked at %d MiB with %d collections, %v; %d of its routes built. At its quotas: cache %d MiB, held %d MiB, peak %d MiB",
			len(objs), past.objects>>20, past.held>>20, past.peak>>20, past.gcs, past.took, in, at.objects>>20, at.held>>20, at.peak>>20)
		if in != d[kube.QuotaRoutes] {
			t.Errorf("%d routes of the namespace built, want its quota of %d", in, d[kube.QuotaRoutes])
		}
		// What is past the quotas is held by the cache, not by the build:
		// the build's own memory stays near that at the quotas.
		if past.held > at.held+8<<20 || past.peak > at.peak+64<<20 {
			t.Errorf("past the quotas the build held %d MiB and peaked at %d MiB; at them %d and %d", past.held>>20, past.peak>>20, at.held>>20, at.peak>>20)
		}
	})
}

// largest makes a namespace's objects as large as the schema lets them be,
// within the default quotas (quota reviews H-2, 2 H-B): 256 routes each with
// a 64 KiB annotation of no use here, and 256 access policies of 1024 allow
// and 1024 deny entries of the 64 characters the CRD allows (no valid
// spelling is that long, so the policies are refused: the cache holds them
// as written all the same).
func largest(ns string, k int) []client.Object {
	d := kube.DefaultQuotas()
	objs := tenant(ns, d[kube.QuotaAccessPolicies], 0, 0, 0)
	big := strings.Repeat("x", 64<<10)
	for _, o := range objs {
		if r, ok := o.(*gatewayv1.HTTPRoute); ok {
			r.Annotations = map[string]string{"example.com/notes": big}
		}
	}
	at := quotaT0
	for i := range d[kube.QuotaAccessPolicies] {
		allow, deny := make([]string, 1024), make([]string, 1024)
		for j := range allow {
			allow[j] = fmt.Sprintf("2001:0db8:%04x:0000:0000:0000:%04x:%04x/128-%020d", k, i, j, 0)
			deny[j] = fmt.Sprintf("2001:0db8:%04x:0000:0000:0001:%04x:%04x/128-%020d", k, i, j, 0)
		}
		at = at.Add(time.Second)
		objs = append(objs, &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("a%04d", i), CreationTimestamp: metav1.NewTime(at)},
			Spec: v1alpha1.AccessPolicySpec{TargetRef: routeTarget(fmt.Sprintf("r%04d", i)), Allow: allow, Deny: deny}})
	}
	return objs
}

// Quota reviews H-2 and 2 H-B, the gate in its worst shape: what the cache
// holds of such namespaces grows with them (the objects' specs, whole: only
// a ResourceQuota and the memory limit bound it), but what a build makes of
// them is bounded, and annotations are not kept. Four such namespaces take
// most of the default 384Mi: more need a ResourceQuota on their objects, or
// more memory.
func TestQuotaMemoryLargestObjects(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("a memory gate: not under the race detector or -short")
	}
	if n := len(fmt.Sprintf("2001:0db8:%04x:0000:0000:0000:%04x:%04x/128-%020d", 1, 2, 3, 0)); n != 64 {
		t.Fatalf("entries of %d characters", n)
	}
	var one, four buildMeasure
	for _, n := range []int{1, 4} {
		var objs []client.Object
		for k := range n {
			objs = append(objs, largest(fmt.Sprintf("t%02d", k), k+1)...)
		}
		m := measureBuild(t, objs)
		t.Logf("%d namespaces of the largest objects: cache %d MiB; a build held %d MiB, peaked at %d MiB with %d collections under a 326 MiB Go limit, %v",
			n, m.objects>>20, m.held>>20, m.peak>>20, m.gcs, m.took)
		if n == 1 {
			one = m
		} else {
			four = m
		}
	}
	// Measured about 41 MiB of cache a namespace, and about 21 MiB held by
	// the build (the refused entries' diagnostics among it), within the
	// inline budget (docs/design/controlplane.md).
	if four.held > 4*one.held+16<<20 || one.objects > 48<<20 || one.held > 32<<20 {
		t.Errorf("one namespace: cache %d MiB, held %d MiB; four held %d MiB", one.objects>>20, one.held>>20, four.held>>20)
	}
}

// labelled is a route with about 1 MiB of labels, each valid.
func labelled(t *testing.T, i int) *gatewayv1.HTTPRoute {
	r := quotaRoute("big", fmt.Sprintf("r%04d", i), 0)
	r.Labels = map[string]string{}
	value := strings.Repeat("v", 63)
	for j := range 12600 {
		r.Labels[fmt.Sprintf("l.example.com/k%05d", j)] = value
	}
	if i == 0 {
		if errs := metav1validation.ValidateLabels(r.Labels, field.NewPath("labels")); len(errs) > 0 {
			t.Fatalf("labels not valid: %v", errs[0])
		}
	}
	return r
}

// Quota review 2 H-B: labels have no total bound in the API server, and a
// route can carry a megabyte of them; the cache keeps none, so what it
// holds of a route does not grow with them.
func TestQuotaMemoryLabels(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("a memory gate: not under the race detector or -short")
	}
	const routes = 64
	cached := func(withLabels bool) uint64 {
		before, _ := heapNow()
		held := make([]client.Object, 0, routes)
		for i := range routes {
			var o client.Object = quotaRoute("big", fmt.Sprintf("r%04d", i), 0)
			if withLabels {
				o = labelled(t, i)
			}
			b, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			c := &gatewayv1.HTTPRoute{}
			if err := json.Unmarshal(b, c); err != nil {
				t.Fatal(err)
			}
			if _, err := kube.TransformCached(c); err != nil {
				t.Fatal(err)
			}
			held = append(held, c)
		}
		after, _ := heapNow()
		runtime.KeepAlive(held)
		return after - min(after, before)
	}
	plain, heavy := cached(false), cached(true)
	t.Logf("%d routes of about 1 MiB of labels each: cache %d KiB; without labels %d KiB", routes, heavy>>10, plain>>10)
	if heavy > plain+1<<20 {
		t.Errorf("the labels are cached: %d KiB against %d KiB", heavy>>10, plain>>10)
	}
}
