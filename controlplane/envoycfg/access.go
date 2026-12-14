package envoycfg

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	rbaccfgv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	rbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	rbacFilterName = "envoy.filters.http.rbac"
	// accessPolicyName names the one policy of a route's access rules. It
	// shows up in Envoy's RBAC log and stats.
	accessPolicyName = "access"

	// maxAccessPrefixes is policy.MaxAccessEntries, the most a route's
	// merged lists may hold, IP groups expanded.
	maxAccessPrefixes = 4096
	// MaxAccessEntries bounds, per listener, the access-list entries in the
	// generated route table. A route's list is repeated in every virtual
	// host the route appears in, so like MaxRouteEntries this grows with a
	// product.
	MaxAccessEntries = 200000
	// MaxGatewayAccessEntries bounds the same across all of a gateway's
	// listeners: each listener has a route table of its own, so without it
	// a gateway of 64 ports holds 64 times the listener's budget (review 5
	// H-1). Past it, too, the largest routes are closed.
	MaxGatewayAccessEntries = 400000
)

// Access restricts which client addresses may use a route. The address is
// the one Envoy derives from the connection and Gateway.TrustedProxies.
type Access struct {
	// Allow, when non-nil, is the only set of addresses let through; an
	// empty, non-nil list lets nobody through.
	Allow []netip.Prefix
	// Deny addresses are refused, whatever Allow says.
	Deny []netip.Prefix
	// Deferred: the lists are not filled in yet, only Counted. The
	// snapshot fills them once the budget has kept the route (so that the
	// routes it closes never have theirs made); a route still deferred when
	// the configuration is written is refused.
	Deferred bool
	// Counted, when larger, is what the rules count against the route
	// table's budget: every layer's deny list in full, entries a less
	// specific layer shares included, as the policy's limit counts them.
	// Counted after merging, the budget would tell a tenant whether a
	// list hidden from them holds an entry (review 3 M-2).
	Counted int
}

// restricts reports whether the rules refuse anyone at all.
func (a *Access) restricts() bool {
	return a != nil && (a.Deferred || a.Allow != nil || len(a.Deny) > 0)
}

// entries is what the rules cost in the route table.
func (a *Access) entries() int {
	if a == nil {
		return 0
	}
	return max(len(a.Allow)+len(a.Deny), a.Counted)
}

// accessCost is what each restricted route's lists cost in a listener's
// route table, and the total: a route's lists are repeated in every virtual
// host it is listed in, counted the way routeConfig lists it. ok is false
// when the route table itself is over MaxRouteEntries; the gateway is then
// refused anyway, and counting would take time in proportion to that size.
func accessCost(l Listener) (costs map[string]int, total int, ok bool) {
	domains := map[string]bool{}
	broad := 0
	for _, r := range l.Routes {
		hosts := r.Hostnames
		if len(hosts) == 0 {
			hosts = []string{"*"}
		}
		for _, h := range hosts {
			domains[h] = true
		}
		for _, h := range r.ExcludeHostnames {
			domains[h] = true
		}
		if r.Unavailable || !r.Access.restricts() {
			continue
		}
		for _, h := range hosts {
			if h == "*" || strings.HasPrefix(h, "*.") {
				broad++
				break
			}
		}
	}
	if broad*len(domains) > MaxRouteEntries {
		return nil, 0, false
	}
	names := make([]string, 0, len(domains))
	for d := range domains {
		names = append(names, d)
	}
	costs = map[string]int{}
	for _, r := range l.Routes {
		if r.Unavailable || !r.Access.restricts() {
			continue
		}
		hosts := r.Hostnames
		if len(hosts) == 0 {
			hosts = []string{"*"}
		}
		isBroad := false
		for _, h := range hosts {
			isBroad = isBroad || h == "*" || strings.HasPrefix(h, "*.")
		}
		// An exact hostname is listed in its own virtual host only; a broad
		// route in every virtual host one of its patterns reaches.
		vhosts := len(slices.Compact(slices.Sorted(slices.Values(hosts))))
		if isBroad {
			vhosts = 0
			split := redirectMaySplit(r)
			for _, d := range names {
				for _, h := range hosts {
					if _, covers := hostCovers(h, d); covers && !reservedFrom(r, h, d) {
						vhosts++
						// The twin of a redirect carries the rules too
						// (portedRedirect), on wildcard and any-host
						// virtual hosts only.
						if split && (d == "*" || strings.HasPrefix(d, "*.")) {
							vhosts++
						}
						break
					}
				}
			}
		}
		c := r.Access.entries() * vhosts
		// A gRPC route carries its rules on its 415 entry too.
		if r.GRPC {
			c *= 2
		}
		costs[r.Name] += c
		total += c
	}
	return costs, total, true
}

// OverAccessBudget names the routes to close so that every listener's
// access rules fit in MaxAccessEntries, and the gateway's in budget (its
// share of the control plane's total; MaxGatewayAccessEntries when not
// above 0, never more). Closing them is the caller's: a route over budget
// is refused rather than served without its rules, and the others are not
// held hostage by it.
//
// Each budget is shared among the routes' owners (owner gives a route's,
// such as its namespace; nil makes them all one), max-min fair: an owner
// within its share loses nothing, whatever the others hold, and one past it
// loses its own largest routes first (review 6 M-1). Otherwise a tenant on
// another port could close a victim's route by filling the gateway's
// budget.
func OverAccessBudget(g Gateway, budget int, owner func(route string) string) []string {
	if budget <= 0 || budget > MaxGatewayAccessEntries {
		budget = MaxGatewayAccessEntries
	}
	if owner == nil {
		owner = func(string) string { return "" }
	}
	closed := map[string]bool{}
	// What each route costs over all listeners, for the gateway's budget.
	across := map[string]int{}
	for _, l := range g.Listeners {
		costs, _, ok := accessCost(l)
		if !ok {
			// The gateway is refused for its route table; closing routes
			// for their access rules would not change that.
			return nil
		}
		for name := range closed {
			delete(costs, name)
		}
		for _, name := range fairClose(costs, owner, MaxAccessEntries) {
			closed[name] = true
			delete(costs, name)
		}
		for name, c := range costs {
			across[name] += c
		}
	}
	for name := range closed {
		delete(across, name)
	}
	for _, name := range fairClose(across, owner, budget) {
		closed[name] = true
	}
	out := make([]string, 0, len(closed))
	for name := range closed {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// GatewayAccessEntries is what the gateway's restricted routes cost over
// all its listeners, as the gateway's budget counts it; 0 when a route
// table is over MaxRouteEntries (the gateway is refused anyway).
func GatewayAccessEntries(g Gateway) int {
	total := 0
	for _, l := range g.Listeners {
		_, t, ok := accessCost(l)
		if !ok {
			return 0
		}
		total += t
	}
	return total
}

// fairClose names the routes to close so that costs fit in budget. Each
// owner is allowed its max-min fair share: owners asking less than an equal
// split keep all of theirs, and what they leave is split equally among the
// rest. An owner past its share closes its own routes, the largest first
// (ties by name), until it is within it.
func fairClose(costs map[string]int, owner func(string) string, budget int) []string {
	total := 0
	for _, c := range costs {
		total += c
	}
	if total <= budget {
		return nil
	}
	type held struct {
		name   string
		sum    int
		routes []string
	}
	byOwner := map[string]*held{}
	for name, c := range costs {
		o := owner(name)
		h := byOwner[o]
		if h == nil {
			h = &held{name: o}
			byOwner[o] = h
		}
		h.sum += c
		h.routes = append(h.routes, name)
	}
	owners := make([]*held, 0, len(byOwner))
	for _, h := range byOwner {
		owners = append(owners, h)
	}
	slices.SortFunc(owners, func(a, b *held) int {
		if a.sum != b.sum {
			return a.sum - b.sum
		}
		return strings.Compare(a.name, b.name)
	})
	var out []string
	left := budget
	for i, h := range owners {
		share := left / (len(owners) - i)
		if h.sum <= share {
			left -= h.sum
			continue
		}
		// This owner and every larger one get share each.
		left -= share
		slices.SortFunc(h.routes, func(a, b string) int {
			if costs[a] != costs[b] {
				return costs[b] - costs[a]
			}
			return strings.Compare(a, b)
		})
		sum := h.sum
		for _, name := range h.routes {
			if sum <= share {
				break
			}
			out = append(out, name)
			sum -= costs[name]
		}
		// What its closing freed beyond its share is left unused: the
		// split is worked out once, not again with each route closed.
	}
	return out
}

func accessProblems(a *Access) []string {
	if a == nil {
		return nil
	}
	if a.Deferred {
		return []string{"the access lists were never filled in"}
	}
	var problems []string
	for _, l := range []struct {
		name string
		list []netip.Prefix
	}{{"allow", a.Allow}, {"deny", a.Deny}} {
		name, list := l.name, l.list
		if len(list) > maxAccessPrefixes {
			problems = append(problems, fmt.Sprintf("more than %d %s entries", maxAccessPrefixes, name))
			continue
		}
		for _, p := range list {
			// A mapped IPv4 prefix would never match: Envoy compares it as
			// IPv6 against an IPv4 client address.
			if !canonicalPrefix(p) {
				problems = append(problems, fmt.Sprintf("%s entry is not a canonical prefix: %s", name, quote(p.String())))
			}
		}
	}
	return problems
}

// canonicalPrefix accepts a valid prefix without host bits. A mapped IPv4
// prefix would never match: Envoy compares it as IPv6 against an IPv4
// address.
func canonicalPrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Masked() == p && !p.Addr().Is4In6() && p.Addr().Zone() == ""
}

// cidr converts a prefix for Envoy.
func cidr(p netip.Prefix) *corev3.CidrRange {
	return &corev3.CidrRange{AddressPrefix: p.Addr().String(), PrefixLen: wrapperspb.UInt32(uint32(p.Bits()))}
}

// rbacFilter is the filter in the chain. It has no rules of its own, so it
// does nothing on a route without access rules.
func rbacFilter() (*anypb.Any, error) { return packed(&rbacv3.RBAC{}) }

func remoteIPs(list []netip.Prefix) []*rbaccfgv3.Principal {
	out := make([]*rbaccfgv3.Principal, 0, len(list))
	for _, p := range list {
		out = append(out, &rbaccfgv3.Principal{Identifier: &rbaccfgv3.Principal_RemoteIp{RemoteIp: cidr(p)}})
	}
	return out
}

// rbacPerRoute expresses a route's rules as one allow policy: the client
// must match the allow list, if there is one, and must not match the deny
// list. remote_ip is used, not direct_remote_ip: behind trusted proxies the
// connection's peer is the proxy, not the client.
// packedAccess is a route's access rules made once for the gateway, with the
// rules they were made from.
type packedAccess struct {
	from  *Access
	rules *anypb.Any
}

// sameAccess says whether two routes' rules make the same filter
// configuration.
func sameAccess(a, b *Access) bool {
	return (a.Allow == nil) == (b.Allow == nil) && slices.Equal(a.Allow, b.Allow) && slices.Equal(a.Deny, b.Deny)
}

func rbacPerRoute(a *Access) (*anypb.Any, error) {
	var all []*rbaccfgv3.Principal
	switch {
	case a.Allow == nil:
	case len(a.Allow) == 0:
		// A set needs at least one member, so "nobody" is "not anyone".
		all = append(all, &rbaccfgv3.Principal{Identifier: &rbaccfgv3.Principal_NotId{NotId: &rbaccfgv3.Principal{
			Identifier: &rbaccfgv3.Principal_Any{Any: true},
		}}})
	default:
		all = append(all, &rbaccfgv3.Principal{Identifier: &rbaccfgv3.Principal_OrIds{OrIds: &rbaccfgv3.Principal_Set{Ids: remoteIPs(a.Allow)}}})
	}
	if len(a.Deny) > 0 {
		all = append(all, &rbaccfgv3.Principal{Identifier: &rbaccfgv3.Principal_NotId{NotId: &rbaccfgv3.Principal{
			Identifier: &rbaccfgv3.Principal_OrIds{OrIds: &rbaccfgv3.Principal_Set{Ids: remoteIPs(a.Deny)}},
		}}})
	}
	per := &rbacv3.RBACPerRoute{Rbac: &rbacv3.RBAC{Rules: &rbaccfgv3.RBAC{
		Action: rbaccfgv3.RBAC_ALLOW,
		Policies: map[string]*rbaccfgv3.Policy{accessPolicyName: {
			Permissions: []*rbaccfgv3.Permission{{Rule: &rbaccfgv3.Permission_Any{Any: true}}},
			Principals:  []*rbaccfgv3.Principal{{Identifier: &rbaccfgv3.Principal_AndIds{AndIds: &rbaccfgv3.Principal_Set{Ids: all}}}},
		}},
	}}}
	// The connection manager's own check stops at packed configuration.
	if err := per.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated access rules are not valid: %w", err)
	}
	return packed(per)
}
