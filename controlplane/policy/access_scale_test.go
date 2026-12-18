package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// The prefix set answers as the plain definition does: some prefix of the
// list, no longer than p, contains p's address.
func TestPrefixSetMatchesTheDefinition(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	prefix := func(v6 bool) netip.Prefix {
		if v6 {
			var b [16]byte
			b[0], b[1], b[2] = 0x20, 0x01, byte(rng.IntN(4))
			b[3] = byte(rng.IntN(256))
			return netip.PrefixFrom(netip.AddrFrom16(b), 8+rng.IntN(121)).Masked()
		}
		var b [4]byte
		b[0], b[1], b[2], b[3] = 10, byte(rng.IntN(4)), byte(rng.IntN(256)), byte(rng.IntN(256))
		return netip.PrefixFrom(netip.AddrFrom4(b), 8+rng.IntN(25)).Masked()
	}
	for round := range 200 {
		var list []string
		for range rng.IntN(40) {
			list = append(list, prefix(rng.IntN(2) == 0).String())
		}
		set := newPrefixSet(list)
		for range 50 {
			p := prefix(rng.IntN(2) == 0)
			want := false
			for _, s := range list {
				q := netip.MustParsePrefix(s)
				if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
					want = true
				}
			}
			if got := set.covers(p); got != want {
				t.Fatalf("round %d: covers(%s) = %v, want %v; list %v", round, p, got, want, list)
			}
		}
	}
}

// Review H-1, the regression gate: a namespace allow list of 4096 entries
// and ten route policies of 4096 each, every child entry inside the parent's
// last, widest entry, so that a quadratic check scans to the end. Before the
// fix this took about 7 s; now about 20 ms. The bound leaves room for a slow
// machine and fails long before 7 s.
func TestAccessMergeAtTheLimitIsFast(t *testing.T) {
	addr := func(a, b, c byte, i int) string {
		return netip.AddrFrom4([4]byte{a, b + byte(i>>16), c + byte(i>>8), byte(i)}).String()
	}
	parent := make([]string, 0, MaxAccessEntries)
	for i := range MaxAccessEntries - 1 {
		parent = append(parent, addr(192, 0, 0, i))
	}
	parent = append(parent, "10.0.0.0/8")
	policies := []Policy[AccessSpec]{access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: parent})}
	var atts []Attachment
	for r := range 10 {
		child := make([]string, 0, MaxAccessEntries)
		for i := range MaxAccessEntries {
			child = append(child, addr(10, byte(r), 0, i))
		}
		name := fmt.Sprintf("r%d", r)
		policies = append(policies, access("shop", name, ScopeRoute, name, AccessSpec{Allow: child}))
		atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: name}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	start := time.Now()
	effs, _ := Resolve(policies, atts)
	took := time.Since(start)
	for _, e := range effs {
		if len(e.Invalid) != 0 || len(e.Spec.Allow) != MaxAccessEntries {
			t.Fatalf("%v: %d entries, invalid %v", e.Attachment, len(e.Spec.Allow), e.Invalid)
		}
	}
	t.Logf("10 routes, 4096 under 4096: %v", took)
	if took > timeScale*1500*time.Millisecond {
		t.Errorf("merging took %v; at most 1.5 s", took)
	}
}

func addr4(a, b byte, i int) string {
	return netip.AddrFrom4([4]byte{a, b + byte(i>>16), byte(i >> 8), byte(i)}).String()
}

// Review 2's M-1, the regression gate: a gateway and a namespace each with
// 4096 allow and 4096 deny entries, and 1000 routes of the namespace with no
// policy of their own. They share one chain, merged once: before, each was
// merged on its own, about 2.8 s in all.
func TestAccessMergeOfManyRoutesIsShared(t *testing.T) {
	list := func(a, b byte, last string) []string {
		out := make([]string, 0, MaxAccessEntries)
		for i := range MaxAccessEntries - 1 {
			out = append(out, addr4(a, b, i))
		}
		return append(out, last)
	}
	policies := []Policy[AccessSpec]{
		access("infra", "gw", ScopeGateway, "edge", AccessSpec{Allow: list(192, 0, "10.0.0.0/8"), Deny: list(198, 18, "198.51.100.0/24")}),
		access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: list(10, 1, "10.2.0.0/16"), Deny: list(100, 64, "203.0.113.0/24")}),
	}
	var atts []Attachment
	for r := range 1000 {
		atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: fmt.Sprintf("r%d", r)}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	start := time.Now()
	effs, _ := Resolve(policies, atts)
	took := time.Since(start)
	if len(effs) != 1000 {
		t.Fatalf("%d attachments resolved", len(effs))
	}
	// Deny counts each layer's list: 4096 + 4096 is past the limit.
	if e := effs[999]; len(e.Invalid) != 1 || e.Invalid[0] != "more than 4096 deny entries" {
		t.Fatalf("route 999: %v", e.Invalid)
	}
	t.Logf("1000 routes under 4096+4096 at two layers: %v", took)
	// Measured about 6 ms; was 2.8 s.
	if took > timeScale*500*time.Millisecond {
		t.Errorf("resolving took %v; at most 500 ms", took)
	}
}

// Review 2's M-1, the other shape: a namespace allow list of 128 IPv6
// prefixes of every length, and 100 routes each with its own 4096 /128
// entries inside it. Each route is its own chain; what bounds it is the
// prefix set, at most 128 steps an entry.
func TestAccessMergeOfManyPrefixLengths(t *testing.T) {
	var parent []string
	base := netip.MustParseAddr("2001:db8::")
	for bits := 1; bits <= 128; bits++ {
		p, _ := base.Prefix(bits)
		parent = append(parent, p.String())
	}
	policies := []Policy[AccessSpec]{access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: parent})}
	var atts []Attachment
	for r := range 100 {
		child := make([]string, 0, MaxAccessEntries)
		for i := range MaxAccessEntries {
			b := base.As16()
			b[13], b[14], b[15] = byte(r), byte(i>>8), byte(i)
			child = append(child, netip.AddrFrom16(b).String())
		}
		name := fmt.Sprintf("r%d", r)
		policies = append(policies, access("shop", name, ScopeRoute, name, AccessSpec{Allow: child}))
		atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: name}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	start := time.Now()
	effs, _ := Resolve(policies, atts)
	took := time.Since(start)
	for _, e := range effs {
		if len(e.Invalid) != 0 {
			t.Fatalf("%v: %v", e.Attachment, e.Invalid)
		}
	}
	t.Logf("100 routes of 4096 /128 under 128 prefix lengths: %v", took)
	// Measured about 140 ms; was 920 ms.
	if took > timeScale*1500*time.Millisecond {
		t.Errorf("resolving took %v; at most 1.5 s", took)
	}
}

// Review 2's M-2: a merged deny list counts every layer's entries, those it
// shares with another included, so that the limit says nothing of whether
// a hidden list holds an entry.
func TestAccessLimitIsNoMembershipTest(t *testing.T) {
	parent := make([]string, 0, MaxAccessEntries)
	for i := range MaxAccessEntries {
		parent = append(parent, addr4(198, 18, i))
	}
	for _, probe := range []string{parent[7], "203.0.113.9"} {
		effs, _ := Resolve([]Policy[AccessSpec]{
			access("infra", "gw", ScopeGateway, "edge", AccessSpec{Deny: parent}),
			access("shop", "pay", ScopeRoute, "pay", AccessSpec{Deny: []string{probe}}),
		}, routes)
		e := find2(t, effs, pay)
		if len(e.Invalid) != 1 || e.Invalid[0] != "more than 4096 deny entries" {
			t.Errorf("probe %s: %v", probe, e.Invalid)
		}
	}
}

// Review 3 H-1, the regression gate: a namespace allow list of 4096 and deny
// list of 4095, and each route its own policy of one deny entry, so that no
// two chains are alike. The namespace's layer is merged once and each
// route's onto it in one pass; before, each chain parsed and sorted the
// namespace's lists again (about 2.3 s at 1000 routes, 6.9 s at 3000).
func TestAccessMergeOfOnePolicyPerRoute(t *testing.T) {
	for _, n := range []int{1000, 3000} {
		allow := make([]string, 0, MaxAccessEntries)
		deny := make([]string, 0, MaxAccessEntries)
		for i := range MaxAccessEntries {
			allow = append(allow, addr4(10, 0, i))
			if i < MaxAccessEntries-1 {
				deny = append(deny, addr4(198, 18, i))
			}
		}
		policies := []Policy[AccessSpec]{access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: allow, Deny: deny})}
		var atts []Attachment
		for r := range n {
			name := fmt.Sprintf("r%d", r)
			policies = append(policies, access("shop", name, ScopeRoute, name, AccessSpec{Deny: []string{addr4(100, 64, r)}}))
			atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: name}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
		}
		start := time.Now()
		effs, _ := Resolve(policies, atts)
		took := time.Since(start)
		for _, e := range effs {
			if len(e.Invalid) != 0 || len(e.Spec.DenyList()) != MaxAccessEntries {
				t.Fatalf("%v: %d deny entries, invalid %v", e.Attachment, len(e.Spec.DenyList()), e.Invalid)
			}
		}
		t.Logf("%d routes, one policy each, under 4096+4095: %v", n, took)
		// Measured about 17 ms at 1000 routes and 90 ms at 3000.
		if limit := timeScale * time.Duration(n) * 150 * time.Microsecond; took > limit {
			t.Errorf("%d routes: resolving took %v; at most %v", n, took, limit)
		}
	}
}

// Review 3 L-4: the prefix set's worst case, 128 IPv6 prefix lengths at the
// namespace (all within ::/1) and 1000 routes of 1024 /128 entries in c000::/8,
// none of them covered, each
// entry looked up at every length.
func TestAccessMergeOfUncoveredPrefixLengths(t *testing.T) {
	var parent []string
	base := netip.MustParseAddr("2001:db8::")
	for bits := 1; bits <= 128; bits++ {
		p, _ := base.Prefix(bits)
		parent = append(parent, p.String())
	}
	policies := []Policy[AccessSpec]{access("shop", "ns", ScopeNamespace, "", AccessSpec{Allow: parent})}
	var atts []Attachment
	for r := range 1000 {
		child := make([]string, 0, 1024)
		for i := range 1024 {
			var b [16]byte
			b[0], b[1], b[13], b[14], b[15] = 0xc0, 0x00, byte(r>>8), byte(r), byte(i)
			b[12] = byte(i >> 8)
			child = append(child, netip.AddrFrom16(b).String())
		}
		name := fmt.Sprintf("r%d", r)
		policies = append(policies, access("shop", name, ScopeRoute, name, AccessSpec{Allow: child}))
		atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: name}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	start := time.Now()
	effs, _ := Resolve(policies, atts)
	took := time.Since(start)
	for _, e := range effs {
		if len(e.Invalid) != 1 || e.Invalid[0] != "1024 allow entries are outside what a less specific policy allows" {
			t.Fatalf("%v: %v", e.Attachment, e.Invalid)
		}
	}
	t.Logf("1000 routes of 1024 uncovered /128 under 128 prefix lengths: %v", took)
	// Measured about 320 ms; with a lookup per length, 2.4 s.
	if took > timeScale*2*time.Second {
		t.Errorf("resolving took %v; at most 2 s", took)
	}
}

func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// Review 4 H-1, the regression gate: a namespace denying 4095 entries and
// 3000 routes each denying one more. The routes' merged lists share the
// namespace's: before, each route held a copy of its own, 188 MiB in all.
func TestAccessMergeHoldsNoCopyPerRoute(t *testing.T) {
	deny := make([]string, 0, MaxAccessEntries)
	for i := range MaxAccessEntries - 1 {
		deny = append(deny, addr4(198, 18, i))
	}
	policies := []Policy[AccessSpec]{access("shop", "ns", ScopeNamespace, "", PrepareAccess(AccessSpec{Deny: deny}))}
	var atts []Attachment
	for r := range 3000 {
		name := fmt.Sprintf("r%d", r)
		policies = append(policies, access("shop", name, ScopeRoute, name, PrepareAccess(AccessSpec{Deny: []string{addr4(100, 64, r)}})))
		atts = append(atts, Attachment{Route: ObjectRef{Namespace: "shop", Name: name}, Gateway: ObjectRef{Namespace: "infra", Name: "edge"}})
	}
	before := heapInUse()
	effs, _ := Resolve(policies, atts)
	held := heapInUse() - before
	if e := effs[0]; e.Spec.Entries() != MaxAccessEntries || len(e.Spec.DenyList()) != MaxAccessEntries || len(e.Invalid) != 0 {
		t.Fatalf("%d entries, %v", e.Spec.Entries(), e.Invalid)
	}
	t.Logf("3000 routes of 1 under 4095: the results hold %d KiB", held>>10)
	// Measured about 1.5 MiB.
	if held > 20<<20 {
		t.Errorf("the results hold %d MiB; at most 20", held>>20)
	}
	runtime.KeepAlive(effs)
}
