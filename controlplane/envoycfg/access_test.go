package envoycfg

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	rbaccfgv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	rbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
)

func prefixes(s ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func routeNamed(t *testing.T, g Gateway, vhost int, name string) *routev3.Route {
	t.Helper()
	for _, r := range hcmOf(t, g).GetRouteConfig().VirtualHosts[vhost].Routes {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no route %s", name)
	return nil
}

func accessPolicyOf(t *testing.T, r *routev3.Route) *rbaccfgv3.Policy {
	t.Helper()
	cfg, ok := r.TypedPerFilterConfig[rbacFilterName]
	if !ok {
		t.Fatalf("route %s has no access rules", r.Name)
	}
	per := &rbacv3.RBACPerRoute{}
	if err := cfg.UnmarshalTo(per); err != nil {
		t.Fatal(err)
	}
	rules := per.GetRbac().GetRules()
	if rules.GetAction() != rbaccfgv3.RBAC_ALLOW || len(rules.GetPolicies()) != 1 {
		t.Fatalf("rules %v", rules)
	}
	return rules.GetPolicies()[accessPolicyName]
}

// The access filter comes before the WAF and the router, and refuses
// nothing by itself.
func TestAccessFilterOrder(t *testing.T) {
	g := sample()
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode observe\n"
	}
	fs := hcmOf(t, g).HttpFilters
	if len(fs) != 5 || fs[0].Name != rbacFilterName || fs[1].Name != wafFilterName || fs[2].Name != corsFilterName || fs[3].Name != grpcWebFilterName || fs[4].Name != routerFilterName {
		t.Fatalf("filters %v", fs)
	}
	global := &rbacv3.RBAC{}
	if err := fs[0].GetTypedConfig().UnmarshalTo(global); err != nil {
		t.Fatal(err)
	}
	if global.Rules != nil || global.Matcher != nil {
		t.Errorf("global rules %v", global)
	}
}

func TestAccessRulesPerRoute(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[2].Access = &Access{Allow: prefixes("10.0.0.0/8", "2001:db8::/32"), Deny: prefixes("10.6.6.6/32")}
	r := routeNamed(t, g, 1, "api-admin")
	p := accessPolicyOf(t, r)
	if len(p.Permissions) != 1 || !p.Permissions[0].GetAny() || len(p.Principals) != 1 {
		t.Fatalf("policy %v", p)
	}
	all := p.Principals[0].GetAndIds().GetIds()
	if len(all) != 2 {
		t.Fatalf("principals %v", all)
	}
	allow := all[0].GetOrIds().GetIds()
	if len(allow) != 2 || allow[0].GetRemoteIp().GetAddressPrefix() != "10.0.0.0" || allow[0].GetRemoteIp().GetPrefixLen().GetValue() != 8 ||
		allow[1].GetRemoteIp().GetAddressPrefix() != "2001:db8::" || allow[1].GetRemoteIp().GetPrefixLen().GetValue() != 32 {
		t.Errorf("allow %v", allow)
	}
	deny := all[1].GetNotId().GetOrIds().GetIds()
	if len(deny) != 1 || deny[0].GetRemoteIp().GetAddressPrefix() != "10.6.6.6" || deny[0].GetRemoteIp().GetPrefixLen().GetValue() != 32 {
		t.Errorf("deny %v", deny)
	}
	// The other routes are not restricted.
	if _, ok := routeNamed(t, g, 1, "api").TypedPerFilterConfig[rbacFilterName]; ok {
		t.Error("unrestricted route got access rules")
	}
}

func TestAccessEmptyAllowListLetsNobodyThrough(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[2].Access = &Access{Allow: []netip.Prefix{}}
	all := accessPolicyOf(t, routeNamed(t, g, 1, "api-admin")).Principals[0].GetAndIds().GetIds()
	if len(all) != 1 || !all[0].GetNotId().GetAny() {
		t.Errorf("principals %v", all)
	}
}

func TestAccessDenyOnly(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[0].Access = &Access{Deny: prefixes("192.0.2.0/24")}
	// The any-host route appears in both virtual hosts, each time restricted.
	for vh := range 2 {
		all := accessPolicyOf(t, routeNamed(t, g, vh, "root")).Principals[0].GetAndIds().GetIds()
		if len(all) != 1 || all[0].GetNotId().GetOrIds() == nil {
			t.Errorf("virtual host %d: %v", vh, all)
		}
	}
}

func TestAccessNotOnUnavailableRoute(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[2].Access = &Access{Deny: prefixes("192.0.2.0/24")}
	g.Listeners[0].Routes[2].Unavailable = true
	if _, ok := routeNamed(t, g, 1, "api-admin").TypedPerFilterConfig[rbacFilterName]; ok {
		t.Error("unavailable route got access rules")
	}
}

func TestAccessListsAreValidated(t *testing.T) {
	many := make([]netip.Prefix, maxAccessPrefixes+1)
	for i := range many {
		many[i] = netip.MustParsePrefix("10.0.0.1/32")
	}
	cases := map[string]*Access{
		"host bits":  {Deny: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}},
		"mapped":     {Deny: prefixes("::ffff:10.0.0.0/104")},
		"zero value": {Allow: []netip.Prefix{{}}},
		"too many":   {Allow: many},
	}
	for name, a := range cases {
		g := sample()
		g.Listeners[0].Routes[1].Access = a
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A broad route's list is repeated in every virtual host; the total is
// bounded, not only each list.
func TestAccessTableSizeIsBounded(t *testing.T) {
	list := make([]netip.Prefix, maxAccessPrefixes)
	for i := range list {
		list[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
	}
	g := sample()
	g.Listeners[0].Routes[0].Access = &Access{Deny: list}
	if _, err := Generate(g); err != nil {
		t.Fatalf("small table refused: %v", err)
	}
	for i := range MaxAccessEntries/maxAccessPrefixes + 1 {
		g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{
			Name: "r" + strconv.Itoa(i), Hostnames: []string{"h" + strconv.Itoa(i) + ".example.com"}, PathPrefix: "/",
			Backend: backend("web", "10.0.0.1", "10.0.0.2"),
		})
	}
	if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil || !strings.Contains(err.Error(), "access rules") {
		t.Errorf("oversized table: %v", err)
	}
}

// Over budget, the most expensive routes are named for closing, and closing
// them is enough for the gateway to be generated.
func TestOverAccessBudget(t *testing.T) {
	list := make([]netip.Prefix, maxAccessPrefixes)
	for i := range list {
		list[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
	}
	g := sample()
	g.Listeners[0].Routes[0].Access = &Access{Deny: list} // broad: repeated per hostname
	g.Listeners[0].Routes[1].Access = &Access{Deny: list[:10]}
	if got := OverAccessBudget(g, 0, nil); len(got) != 0 {
		t.Fatalf("within budget: %v", got)
	}
	for i := range MaxAccessEntries/maxAccessPrefixes + 1 {
		g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{
			Name: "r" + strconv.Itoa(i), Hostnames: []string{"h" + strconv.Itoa(i) + ".example.com"}, PathPrefix: "/",
			Backend: backend("web", "10.0.0.1", "10.0.0.2"),
		})
	}
	got := OverAccessBudget(g, 0, nil)
	if len(got) != 1 || got[0] != "root" {
		t.Fatalf("closed %v", got)
	}
	g.Listeners[0].Routes[0].Unavailable = true
	if _, err := Generate(g); err != nil {
		t.Errorf("still refused after closing: %v", err)
	}
}

// A wildcard route costs the virtual hosts it is listed in, not every
// hostname on the port: another owner's unrelated hostnames must not push
// it over the budget.
func TestAccessCostCountsCoveredHostsOnly(t *testing.T) {
	list := make([]netip.Prefix, 100)
	for i := range list {
		list[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24)
	}
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		{Name: "b", Hostnames: []string{"*.b.test"}, PathPrefix: "/", Backend: backend("b", "10.0.0.1"), Access: &Access{Deny: list}},
	}}}}
	for i := range 32 {
		hosts := make([]string, 64)
		for j := range hosts {
			hosts[j] = "h" + strconv.Itoa(i*64+j) + ".a.test"
		}
		g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{
			Name: "a" + strconv.Itoa(i), Hostnames: hosts, PathPrefix: "/", Backend: backend("a", "10.0.0.2"),
		})
	}
	costs, total, ok := accessCost(g.Listeners[0])
	if !ok || costs["b"] != 100 || total != 100 {
		t.Errorf("costs %v total %d", costs, total)
	}
	if got := OverAccessBudget(g, 0, nil); len(got) != 0 {
		t.Errorf("closed %v", got)
	}
}

// Lists never filled in are refused, not written as no restriction.
func TestDeferredAccessIsRefused(t *testing.T) {
	a := &Access{Deferred: true, Counted: 10}
	if !a.restricts() || a.entries() != 10 || len(accessProblems(a)) != 1 {
		t.Errorf("restricts %v, entries %d, problems %v", a.restricts(), a.entries(), accessProblems(a))
	}
}

// Review 5 H-1: each listener within its budget, the gateway over its own;
// the largest routes over all listeners are closed.
func TestGatewayAccessBudget(t *testing.T) {
	big := make([]netip.Prefix, 4096)
	for i := range big {
		big[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)
	}
	var g Gateway
	for p := range 8 {
		l := Listener{Name: fmt.Sprintf("p%d", p), Port: uint32(8000 + p)}
		for r := range 24 {
			l.Routes = append(l.Routes, Route{Name: fmt.Sprintf("r%02d", r), Hostnames: []string{fmt.Sprintf("r%02d.example.com", r)}, Access: &Access{Deny: big}})
		}
		g.Listeners = append(g.Listeners, l)
	}
	closed := OverAccessBudget(g, 0, nil)
	// 24 routes x 4096 on each of 8 listeners: 98,304 a listener, 786,432
	// in all, 32,768 a route; at most 400,000 stay, so 12 of the 24 go.
	if len(closed) != 12 {
		t.Errorf("%d closed: %v", len(closed), closed)
	}
}

// Review 6 M-1: the gateway's budget is shared by owner. A victim alone on
// one port with one large route keeps it when another owner fills two
// other ports to within each port's budget; the other owner's routes go.
func TestAccessBudgetIsSharedByOwner(t *testing.T) {
	cost := func(n int) *Access { return &Access{Deferred: true, Counted: n} }
	route := func(name string, n int) Route {
		return Route{Name: name, Hostnames: []string{name + ".example.com"}, PathPrefix: "/", Backend: backend("web", "10.0.0.1"), Access: cost(n)}
	}
	g := Gateway{Name: "edge"}
	g.Listeners = append(g.Listeners, Listener{Name: "a", Port: 8000, Routes: []Route{route("victim-app", 8191)}})
	for _, port := range []string{"b", "c"} {
		l := Listener{Name: port, Port: uint32(8001 + len(g.Listeners))}
		for i := range 24 {
			l.Routes = append(l.Routes, route(port+strconv.Itoa(i), 8190))
		}
		g.Listeners = append(g.Listeners, l)
	}
	owner := func(name string) string {
		if name == "victim-app" {
			return "victim"
		}
		return "other"
	}
	closed := OverAccessBudget(g, 0, owner)
	if slices.Contains(closed, "victim-app") || len(closed) == 0 {
		t.Fatalf("closed %v", closed)
	}
	// One owner for all, as before: the largest goes, the victim's.
	if got := OverAccessBudget(g, 0, nil); !slices.Contains(got, "victim-app") {
		t.Errorf("without owners closed %v", got)
	}
	// The other owner keeps as much as fits beside the victim.
	kept := 0
	for _, l := range g.Listeners[1:] {
		for _, r := range l.Routes {
			if !slices.Contains(closed, r.Name) {
				kept += r.Access.Counted
			}
		}
	}
	if kept+8191 > MaxGatewayAccessEntries || kept < MaxGatewayAccessEntries/2 {
		t.Errorf("the other owner keeps %d entries", kept)
	}
}

// Review 6 L-4: two routes of one name with other rules are refused, not
// given the first one's.
func TestSharedAccessNeedsOneRuleSet(t *testing.T) {
	g := sample()
	l2 := g.Listeners[0]
	l2.Name, l2.Port = "other", l2.Port+1
	l2.Routes = slices.Clone(l2.Routes)
	g.Listeners = append(g.Listeners, l2)
	a := &Access{Deny: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	b := &Access{Deny: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	g.Listeners[0].Routes[1].Access = a
	g.Listeners[1].Routes[1].Access = &Access{Deny: slices.Clone(a.Deny)}
	if _, err := Generate(g); err != nil {
		t.Fatalf("same rules refused: %v", err)
	}
	g.Listeners[1].Routes[1].Access = b
	if _, err := Generate(g); err == nil || !strings.Contains(err.Error(), "different access rules") {
		t.Errorf("different rules: %v", err)
	}
}
