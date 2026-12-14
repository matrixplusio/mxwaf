package snapshot

import (
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func accessPol(name string, scope policy.Scope, target string, spec policy.AccessSpec) policy.Policy[policy.AccessSpec] {
	return policy.Policy[policy.AccessSpec]{
		Meta: policy.Meta{Namespace: "default", Name: name, Target: policy.Target{Scope: scope, Name: target}},
		Spec: spec,
	}
}

func TestAccessReachesTheRoute(t *testing.T) {
	in := input(system)
	in.Access = []policy.Policy[policy.AccessSpec]{
		accessPol("office", policy.ScopeRoute, "pay", policy.AccessSpec{Allow: []string{"10.1.0.0/16"}, Deny: []string{"10.1.2.3"}}),
	}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Applied || !reflect.DeepEqual(pay.Access.Allow, []string{"10.1.0.0/16"}) || !reflect.DeepEqual(pay.Access.DenyList(), []string{"10.1.2.3/32"}) {
		t.Errorf("pay: %+v", pay)
	}
	if web := snap.Routes["web"]; web.Access.Restricts() {
		t.Errorf("web: %+v", web.Access)
	}
	got := toAccess(pay.Access)
	if got.Allow[0] != netip.MustParsePrefix("10.1.0.0/16") || got.Deny[0] != netip.MustParsePrefix("10.1.2.3/32") {
		t.Errorf("generated %+v", got)
	}
	// The rules change what the data plane receives.
	plain, _ := Build(input(system))
	if plain.Version == snap.Version {
		t.Error("access rules did not change the version")
	}
}

// A broken access policy does not fall back to the layers below it: that
// could drop a deny entry. The route is closed instead.
func TestBrokenAccessPolicyClosesTheRoute(t *testing.T) {
	in := input(system)
	in.Access = []policy.Policy[policy.AccessSpec]{
		accessPol("base", policy.ScopeGateway, "edge", policy.AccessSpec{Deny: []string{"192.0.2.0/24"}}),
		accessPol("office", policy.ScopeRoute, "pay", policy.AccessSpec{Deny: []string{"10.1.2.3/8"}}),
	}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pay := snap.Routes["pay"]
	if pay.State != Unavailable || pay.WAF != nil || len(pay.Reasons) == 0 || !strings.Contains(pay.Reasons[0], "access policy default/office") {
		t.Errorf("pay: %+v", pay)
	}
	if web := snap.Routes["web"]; web.State != Applied || len(web.Access.DenyList()) != 1 {
		t.Errorf("web: %+v", web)
	}
	if len(snap.AccessDiagnostics) == 0 {
		t.Error("no diagnostics")
	}
}

func TestEmptyAllowListIsGenerated(t *testing.T) {
	in := input(system)
	in.Access = []policy.Policy[policy.AccessSpec]{accessPol("shut", policy.ScopeRoute, "pay", policy.AccessSpec{Allow: []string{}})}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	a := toAccess(snap.Routes["pay"].Access)
	if a == nil || a.Allow == nil || len(a.Allow) != 0 {
		t.Errorf("%+v", a)
	}
}

// One owner's oversized lists close that owner's route, not the gateway.
func TestAccessOverBudgetClosesTheRoute(t *testing.T) {
	in := input(system)
	big := make([]string, 1024)
	for i := range big {
		big[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24).String()
	}
	routes := in.Gateway.Listeners[0].Routes
	for i := range 200 {
		name := "h" + strconv.Itoa(i)
		routes = append(routes, envoycfg.Route{Name: name, Hostnames: []string{name + ".example.com"}, PathPrefix: "/",
			Backend: envoycfg.Backend{Name: "web", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}})
		in.Attachments = append(in.Attachments, policy.Attachment{Route: ref(name), Gateway: ref("edge")})
		in.RouteOwner[name] = ref(name)
	}
	in.Gateway.Listeners[0].Routes = routes
	in.Access = []policy.Policy[policy.AccessSpec]{accessPol("huge", policy.ScopeRoute, "web", policy.AccessSpec{Deny: big})}
	snap, err := Build(in)
	if err != nil {
		t.Fatalf("the gateway failed as a whole: %v", err)
	}
	web := snap.Routes["web"]
	if web.State != Unavailable || !web.OverBudget || web.AccessSource == nil || *web.AccessSource != ref("huge") ||
		len(web.Reasons) == 0 || !strings.Contains(web.Reasons[len(web.Reasons)-1], "do not fit") {
		t.Errorf("web: %+v", web)
	}
	// Closed, it keeps no lists (review 4 H-1). The routes kept have theirs
	// made: one left deferred is refused when the configuration is written
	// (envoycfg accessProblems), and pay is served.
	if web.Access.Restricts() || web.Access.Entries() != 0 {
		t.Errorf("a closed route keeps its lists: %d entries", web.Access.Entries())
	}
	if pay := snap.Routes["pay"]; pay.State != Applied {
		t.Errorf("pay: %+v", pay)
	}
}

// Review 5 H-1 and L-4, the regression gate: a namespace allowing 4096
// and denying 4095 entries, 24 routes each denying one more, every route
// on all 64 ports of the gateway. Each route's rules are packed once for
// the gateway, and the gateway's budget keeps 400,000 entries over all its
// ports: before, 12.6 million entries were written, 262 MiB held and a
// build's peak 516 MiB.
// portsInput is the shape of manyPorts.
func portsInput(ports, routeCount int, spread bool) Input {
	in := input(system)
	allow := make([]string, 0, policy.MaxAccessEntries)
	deny := make([]string, 0, policy.MaxAccessEntries)
	for i := range policy.MaxAccessEntries {
		allow = append(allow, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String())
		if i < policy.MaxAccessEntries-1 {
			deny = append(deny, netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String())
		}
	}
	in.Gateway.Listeners = nil
	in.Attachments = nil
	in.RouteOwner = map[string]policy.ObjectRef{}
	in.Access = []policy.Policy[policy.AccessSpec]{{Meta: policy.Meta{Namespace: "shop", Name: "ns", Target: policy.Target{Scope: policy.ScopeNamespace}}, Spec: policy.AccessSpec{Allow: allow, Deny: deny}}}
	var routes []envoycfg.Route
	for r := range routeCount {
		name := "r" + strconv.Itoa(r)
		routes = append(routes, envoycfg.Route{Name: name, Hostnames: []string{name + ".example.com"}, PathPrefix: "/",
			Backend: envoycfg.Backend{Name: "web", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}})
		owner := policy.ObjectRef{Namespace: "shop", Name: name}
		in.Attachments = append(in.Attachments, policy.Attachment{Route: owner, Gateway: ref("edge")})
		in.RouteOwner[name] = owner
		in.Access = append(in.Access, policy.Policy[policy.AccessSpec]{Meta: policy.Meta{Namespace: "shop", Name: name, Target: policy.Target{Scope: policy.ScopeRoute, Name: name}},
			Spec: policy.AccessSpec{Deny: []string{netip.AddrFrom4([4]byte{100, 64, 0, byte(r)}).String()}}})
	}
	for p := range ports {
		on := routes
		if spread {
			// Each route on one port: route r on port r mod ports.
			on = nil
			for r := p; r < len(routes); r += ports {
				on = append(on, routes[r])
			}
		}
		in.Gateway.Listeners = append(in.Gateway.Listeners, envoycfg.Listener{Name: "p" + strconv.Itoa(p), Port: uint32(8000 + p), Routes: on})
	}
	return in
}

func manyPorts(t *testing.T, ports, routeCount int, spread bool) (kept int, held, peakBytes uint64) {
	t.Helper()
	in := portsInput(ports, routeCount, spread)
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
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	before := m.HeapAlloc
	snap, err := Build(in)
	close(done)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&m)
	held = m.HeapAlloc - before
	for name, r := range snap.Routes {
		if strings.HasPrefix(name, "r") && r.State != Unavailable {
			kept++
		}
	}
	runtime.KeepAlive(snap)
	return kept, held, peak.Load() - before
}

func TestAccessOnManyPortsIsBounded(t *testing.T) {
	// Every route on all 64 ports: 524,288 entries a route, past the
	// gateway's 400,000 alone; all are closed. On 8: 65,536 a route, 6 kept,
	// 393,216 written. 48 routes spread one a port over 64 ports: 8192 a
	// route, 393,216 in all, every one kept (review 6 L-3: a shape that
	// keeps routes on many ports).
	for _, c := range []struct {
		ports, routes, kept int
		spread              bool
	}{{64, 24, 0, false}, {8, 24, 6, false}, {64, 48, 48, true}} {
		kept, held, peak := manyPorts(t, c.ports, c.routes, c.spread)
		t.Logf("%d routes on %d ports (spread %v) under 4096+4095: %d kept, held %d MiB, peak %d MiB", c.routes, c.ports, c.spread, kept, held>>20, peak>>20)
		if kept != c.kept {
			t.Errorf("%d ports: %d routes kept, want %d", c.ports, kept, c.kept)
		}
		// Measured at most about 20 MiB held, 30 MiB at the peak.
		if held > 64<<20 || peak > 128<<20 {
			t.Errorf("%d ports: held %d MiB, peak %d MiB; at most 64 and 128", c.ports, held>>20, peak>>20)
		}
	}
}

// Review 6 L-3 (and H-1, which the installation-wide quotas bound): what
// holding the snapshots of several gateways takes, each at its own budget,
// grows with their number. The bound per gateway is what this gates; how
// many gateways there may be is the quotas' (docs/known-limits.md).
func TestAccessOverGatewaysGrowsByGateway(t *testing.T) {
	const gateways = 8
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	before := m.HeapAlloc
	var snaps []*Snapshot
	for g := range gateways {
		in := portsInput(64, 48, true)
		in.Gateway.Name = "edge" + strconv.Itoa(g)
		for i := range in.Attachments {
			in.Attachments[i].Gateway = ref(in.Gateway.Name)
		}
		snap, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, snap)
	}
	runtime.GC()
	runtime.ReadMemStats(&m)
	held := m.HeapAlloc - before
	t.Logf("%d gateways, each 48 routes kept over 64 ports at 393,216 entries: held %d MiB, %d MiB a gateway", gateways, held>>20, held>>20/gateways)
	// Measured about 8 MiB a gateway (review 6 measured 8.6).
	if held > gateways*12<<20 {
		t.Errorf("held %d MiB; at most %d", held>>20, gateways*12)
	}
	runtime.KeepAlive(snaps)
}
