package kube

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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// reviewShape is review 2's H-1: a namespace of 64 groups of 1024 distinct
// entries each, and n policies naming 32 of them in allow and 32 in deny,
// all but 64 past the bound on policies.
func reviewShape(n int) ([]v1alpha1.IPGroup, []v1alpha1.AccessPolicy) {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var groups []v1alpha1.IPGroup
	for g := range MaxGroupsPerNamespace {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = netip.AddrFrom4([4]byte{10, byte(g), byte(i >> 8), byte(i)}).String()
		}
		item := ipGroup("shop", fmt.Sprintf("g%02d", g), entries...)
		item.UID, item.Generation = types.UID(fmt.Sprintf("g-%d", g)), 1
		item.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(g) * time.Second))
		groups = append(groups, item)
	}
	var policies []v1alpha1.AccessPolicy
	for p := range n {
		var allow, deny []v1alpha1.IPGroupRef
		for k := range 32 {
			allow = append(allow, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", k)})
			deny = append(deny, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", 32+k)})
		}
		item := groupPolicy("shop", allow, deny)
		item.Name = fmt.Sprintf("p%04d", p)
		item.UID, item.Generation = types.UID(fmt.Sprintf("p-%d", p)), 1
		item.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(p) * time.Second))
		policies = append(policies, *item)
	}
	return groups, policies
}

// One build of review 2's H-1 shape: groups read, policies converted, and
// each policy checked as policy.Resolve checks it.
func buildShape(c *AccessCache, groups []v1alpha1.IPGroup, policies []v1alpha1.AccessPolicy) []policy.Policy[policy.AccessSpec] {
	out := c.Policies(policies, c.Groups("mxwaf", groups))
	for _, p := range out {
		_ = p.Spec.Validate()
	}
	return out
}

// Review 2's H-1, the regression gate: 640 policies naming 32+32 groups of
// 1024 entries. Before the fix a build took about 4.6 s (the reviewer's
// probe), growing with the policies. Now a policy past the bound is not
// expanded, an expansion stops past 4096 entries, and a second build reads
// what the first expanded.
func TestAccessExpansionPastTheBoundsIsBounded(t *testing.T) {
	groups, policies := reviewShape(640)
	var c AccessCache
	start := time.Now()
	out := buildShape(&c, groups, policies)
	cold := time.Since(start)
	start = time.Now()
	again := buildShape(&c, groups, policies)
	warm := time.Since(start)
	t.Logf("640 policies of 32+32 groups: first build %v, next %v", cold, warm)

	for i, p := range out {
		want := "more than 4096 entries with the groups'"
		if i >= MaxGroupPoliciesPerNamespace {
			want = "not applied"
		}
		if !strings.Contains(strings.Join(p.Problems, "; "), want) {
			t.Fatalf("policy %d: %v", i, p.Problems)
		}
		if i >= MaxGroupPoliciesPerNamespace && (len(p.Spec.Allow) != 0 || len(p.Spec.Deny) != 0) {
			t.Fatalf("policy %d, past the bound, was expanded: %d+%d entries", i, len(p.Spec.Allow), len(p.Spec.Deny))
		}
		if len(p.Spec.Allow) > policy.MaxAccessEntries || len(p.Spec.Deny) > policy.MaxAccessEntries {
			t.Fatalf("policy %d: expansion went past the limit, %d+%d", i, len(p.Spec.Allow), len(p.Spec.Deny))
		}
	}
	if len(again) != len(out) {
		t.Fatal("the second build lost policies")
	}
	// Measured about 50 ms and 1 ms (Apple laptop, alone); the bounds
	// leave room for make test's parallel packages.
	if cold > timeScale*750*time.Millisecond {
		t.Errorf("first build %v; at most 750 ms", cold)
	}
	if warm > timeScale*400*time.Millisecond {
		t.Errorf("second build %v; at most 400 ms", warm)
	}
}

// The cache gives what a fresh conversion would, and reads a group again
// once it changes, a policy once it or a group it names does.
func TestAccessCacheFollowsChanges(t *testing.T) {
	g := ipGroup("shop", "office", "192.0.2.0/24")
	g.UID, g.Generation = "g1", 1
	p := groupPolicy("shop", []v1alpha1.IPGroupRef{{Name: "office"}}, nil)
	p.UID, p.Generation = "p1", 1
	var c AccessCache
	build := func() policy.Policy[policy.AccessSpec] {
		return c.Policies([]v1alpha1.AccessPolicy{*p}, c.Groups("mxwaf", []v1alpha1.IPGroup{g}))[0]
	}
	if got := build(); strings.Join(got.Spec.Allow, ",") != "192.0.2.0/24" {
		t.Fatalf("first: %v", got.Spec.Allow)
	}
	// Same generation (a label or annotation changed): the same reading,
	// even if the object were altered behind the cache's back (it never
	// is: its spec changes its generation).
	g.Spec.Entries, g.ResourceVersion = []string{"198.51.100.0/24"}, "2"
	if got := build(); strings.Join(got.Spec.Allow, ",") != "192.0.2.0/24" {
		t.Errorf("same generation: %v", got.Spec.Allow)
	}
	g.Generation = 2
	if got := build(); strings.Join(got.Spec.Allow, ",") != "198.51.100.0/24" {
		t.Errorf("new group generation: %v", got.Spec.Allow)
	}
	p.Spec.Allow, p.Generation = []string{"203.0.113.7"}, 2
	if got := build(); strings.Join(got.Spec.Allow, ",") != "198.51.100.0/24,203.0.113.7/32" {
		t.Errorf("new policy generation: %v", got.Spec.Allow)
	}
	// The group gone: the policy is refused, not served from the cache.
	got := c.Policies([]v1alpha1.AccessPolicy{*p}, c.Groups("mxwaf", nil))[0]
	if !strings.Contains(strings.Join(got.Problems, ";"), "does not exist") {
		t.Errorf("group gone: %v", got.Problems)
	}
	if len(c.groups) != 0 {
		t.Errorf("a group no longer listed is kept: %v", c.groups)
	}
}

// longIPv6 is a written form of 49 characters whose canonical form is
// shorter and different: the longest a group entry is likely to be, so
// that nothing is shared between what is written and what is held.
func longIPv6(k, g, i int) string {
	return fmt.Sprintf("2001:0db8:%04x:%04x:0003:0004:100.200.%d.%d/128", k, g, i>>8, i&255)
}

// longCanonical is the longest spelling that is canonical already, 43
// characters, which the cache cannot shorten (review 6 L-3).
func longCanonical(k, g, i int) string {
	return fmt.Sprintf("2001:db8:%x:%x:aaaa:bbbb:%x:%x/128", 0x8000|k, 0x8000|g, 0x8000|i>>8, 0x8000|i&255)
}

// roundTrip gives the objects as an informer holds them: decoded from the
// API server's JSON, every string its own, then trimmed as the control
// plane's cache does (TransformCached).
func roundTrip[T any](t *testing.T, in []T) []T {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	for i := range out {
		if _, err := TransformCached(any(&out[i])); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// fullNamespace is review 4's H-2 shape for one namespace: 64 groups of
// 1024 distinct entries in a 49-character IPv6 form, 64 policies naming 4
// in allow and 4 in deny, each 8192 entries expanded, all within the
// bounds on groups and policies.
func fullNamespace(ns string, k int, spell func(k, g, i int) string) ([]v1alpha1.IPGroup, []v1alpha1.AccessPolicy) {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var groups []v1alpha1.IPGroup
	for g := range MaxGroupsPerNamespace {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = spell(k, g, i)
		}
		item := ipGroup(ns, fmt.Sprintf("g%02d", g), entries...)
		item.UID, item.Generation = types.UID(fmt.Sprintf("%s-g%d", ns, g)), 1
		item.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(k*100+g) * time.Second))
		// As kubectl apply writes it: the whole object again (review 5 H-3).
		raw, _ := json.Marshal(item.Spec)
		item.Annotations = map[string]string{lastApplied: string(raw)}
		groups = append(groups, item)
	}
	var policies []v1alpha1.AccessPolicy
	for p := range MaxGroupPoliciesPerNamespace {
		var allow, deny []v1alpha1.IPGroupRef
		for j := range 4 {
			allow = append(allow, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", (p+j)%MaxGroupsPerNamespace)})
			deny = append(deny, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%02d", (p+j+4)%MaxGroupsPerNamespace)})
		}
		item := groupPolicy(ns, allow, deny)
		item.Name = fmt.Sprintf("p%02d", p)
		item.Spec.TargetRef.Name = fmt.Sprintf("r%02d", p)
		item.UID, item.Generation = types.UID(fmt.Sprintf("%s-p%d", ns, p)), 1
		item.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(p) * time.Second))
		policies = append(policies, *item)
	}
	return groups, policies
}

func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// Review 4 H-2, the regression gate: 40 namespaces each at every bound, in
// two spellings: the longest the cache shortens (49 characters, 26 kept)
// and the longest it cannot (43, review 6 L-3). What the control plane
// holds for them, the objects as its cache has them, the parsed groups and
// expanded policies, and every route's resolved rules, stays within the
// chart's 384Mi; built under the control plane's Go memory limit (85% of
// it), the peak and the collections are reported. A single namespace with
// no ResourceQuota is not bounded by this: past 64 groups the cache keeps
// their metadata only (GroupSlimmer), but access policies are whole.
func TestAccessCacheOfManyFullNamespaces(t *testing.T) {
	for _, c := range []struct {
		name  string
		spell func(k, g, i int) string
		most  uint64
	}{{"49-character", longIPv6, 300 << 20}, {"43-character canonical", longCanonical, 320 << 20}} {
		t.Run(c.name, func(t *testing.T) { fullNamespacesGate(t, c.name, c.spell, c.most) })
	}
}

func fullNamespacesGate(t *testing.T, name string, spell func(k, g, i int) string, most uint64) {
	before := heapInUse()
	var groups []v1alpha1.IPGroup
	var policies []v1alpha1.AccessPolicy
	for k := range 40 {
		g, p := fullNamespace(fmt.Sprintf("t%02d", k), k+1, spell)
		groups, policies = append(groups, roundTrip(t, g)...), append(policies, roundTrip(t, p)...)
	}
	objects := heapInUse() - before
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(384 << 20 * 85 / 100))
	var gcs runtime.MemStats
	runtime.ReadMemStats(&gcs)
	gcBefore := gcs.NumGC
	var peak atomic.Uint64
	done := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	var c AccessCache
	start := time.Now()
	out := buildShape(&c, groups, policies)
	cold := time.Since(start)
	start = time.Now()
	again := buildShape(&c, groups, policies)
	warm := time.Since(start)
	close(done)
	runtime.ReadMemStats(&gcs)
	collections := gcs.NumGC - gcBefore
	var atts []policy.Attachment
	for _, p := range again {
		atts = append(atts, policy.Attachment{Route: policy.ObjectRef{Namespace: p.Meta.Namespace, Name: p.Meta.Target.Name}, Gateway: policy.ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	effs, _ := policy.Resolve(again, atts)
	held := heapInUse() - before
	applied, budget := 0, 0
	for _, p := range again {
		switch {
		case len(p.Problems) == 0:
			applied++
		case strings.Contains(strings.Join(p.Problems, ";"), "more than 65536 entries"):
			budget++
		}
	}
	t.Logf("40 full namespaces, %s entries written by kubectl apply: objects %d MiB, all held %d MiB; under a 326 MiB Go limit the builds peaked at %d MiB with %d collections; first build %v, next %v; %d policies applied, %d past the budget",
		name, objects>>20, held>>20, (peak.Load()-min(peak.Load(), before))>>20, collections, cold, warm, applied, budget)
	if len(out) != len(again) || len(effs) != len(atts) || applied != 40*8 || budget != 40*56 {
		t.Errorf("%d applied, %d past the budget", applied, budget)
	}
	// Measured (Apple laptop, alone): 49 characters about 230 MiB held, 143
	// of it the objects; 43 about 275. With the last applied configuration
	// kept, review 5 measured 360 MiB.
	if held > most {
		t.Errorf("all held %d MiB; at most %d", held>>20, most>>20)
	}
	if cold > timeScale*5*time.Second || warm > timeScale*200*time.Millisecond {
		t.Errorf("builds took %v and %v; at most 5 s and 200 ms", cold, warm)
	}
	runtime.KeepAlive(&c)
	runtime.KeepAlive(effs)
	runtime.KeepAlive(groups)
}
