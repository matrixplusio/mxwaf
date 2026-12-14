package kube

import (
	"net/netip"
	"strings"
	"testing"

	discoveryv1 "k8s.io/api/discovery/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func prefixes(ps ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func addrs(as ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range as {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// externalRoutes converts one route per ExternalName Service, by path.
func externalRoutes(t *testing.T, x ExternalBackends, hosts map[string]string) (map[string]envoycfg.Route, string) {
	t.Helper()
	svcs := map[policy.ObjectRef]Service{}
	var rules []gatewayv1.HTTPRouteRule
	for name, host := range hosts {
		svcs[policy.ObjectRef{Namespace: "shop", Name: name}] = Service{ExternalName: true, ExternalHost: host, Ports: []int32{443}}
		rules = append(rules, rule(name, 443, "/"+name))
	}
	res := Convert(Input{
		Services: svcs, Endpoints: Endpoints(nil, nil, false), External: x,
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:  []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rules...)},
	})
	out := map[string]envoycfg.Route{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		out[r.PathPrefix] = r
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}
	return out, messages(res)
}

// Nothing is reached outside the cluster unless the class allows it, and
// never an address no backend may have, whatever the class lists or a name
// resolves to.
func TestExternalNameBackends(t *testing.T) {
	answers := map[string][]netip.Addr{
		"api.example.com":  addrs("203.0.113.7", "203.0.113.8", "169.254.169.254", "10.0.0.1", "::ffff:203.0.113.9"),
		"meta.example.com": addrs("169.254.169.254", "127.0.0.1"),
	}
	x := ExternalBackends{
		Hosts: HostAllowlist{{Host: "api.example.com", Port: 443}, {Host: "meta.example.com", Port: 443}, {Host: "late.example.com", Port: 443}},
		CIDRs: prefixes("203.0.113.0/24", "198.51.100.0/24", "169.254.0.0/16"),
		Lookup: func(h string) ([]netip.Addr, string, bool) {
			a, ok := answers[h]
			return a, "", ok
		},
	}
	routes, msgs := externalRoutes(t, x, map[string]string{
		"api":      "api.example.com",
		"meta":     "meta.example.com",
		"late":     "late.example.com",
		"other":    "other.example.com",
		"literal":  "198.51.100.4",
		"private":  "10.0.0.3",
		"linklocl": "169.254.169.254",
		"cluster":  "kubernetes.default.svc.cluster.local",
	})
	if got := strings.Join(endpointsOf(routes["/api"].Backend), ","); got != "203.0.113.7:443,203.0.113.8:443,203.0.113.9:443" {
		t.Errorf("api: %s\n%s", got, msgs)
	}
	if !strings.Contains(msgs, "2 of the addresses it resolves to are not in the class's externalBackends.cidrs") {
		t.Errorf("left out silently:\n%s", msgs)
	}
	// Answered with nothing allowed, or not yet: no endpoints, 503.
	for _, p := range []string{"/meta", "/late"} {
		if r := routes[p]; r.NoBackend || len(r.Backend.Endpoints) != 0 || !r.Backend.Discovered {
			t.Errorf("%s: %+v", p, r)
		}
	}
	if got := strings.Join(endpointsOf(routes["/literal"].Backend), ","); got != "198.51.100.4:443" {
		t.Errorf("literal: %s\n%s", got, msgs)
	}
	for _, p := range []string{"/other", "/private", "/linklocl", "/cluster"} {
		if r := routes[p]; !r.NoBackend {
			t.Errorf("%s served: %+v", p, r)
		}
	}
	// No name ever reaches the proxies: their endpoints are addresses.
	for p, r := range routes {
		for _, e := range r.Backend.Endpoints {
			if _, err := netip.ParseAddr(e.Host); err != nil {
				t.Errorf("%s: a name handed to the proxies: %s", p, e.Host)
			}
		}
	}
}

// Without the class's allow-list an ExternalName Service is refused, as
// before; so is a port the list does not name.
func TestExternalNameDefaultsAndPorts(t *testing.T) {
	routes, msgs := externalRoutes(t, ExternalBackends{}, map[string]string{"api": "api.example.com", "ip": "203.0.113.7"})
	if !routes["/api"].NoBackend || !routes["/ip"].NoBackend {
		t.Errorf("served without a list:\n%s", msgs)
	}
	x := ExternalBackends{Hosts: HostAllowlist{{Host: "api.example.com", Port: 8443}}, Lookup: func(string) ([]netip.Addr, string, bool) { return addrs("203.0.113.7"), "", true }}
	if routes, msgs := externalRoutes(t, x, map[string]string{"api": "api.example.com"}); !routes["/api"].NoBackend || !strings.Contains(msgs, "port 443 is not in the class's externalBackends.hosts") {
		t.Errorf("another port served:\n%s", msgs)
	}
}

// The route's port must be one the Service lists, as for any Service: a
// BackendTLSPolicy attaches to the Service's ports, and a port not listed
// would be spoken to in plain text whatever the policy says.
func TestExternalNamePortListed(t *testing.T) {
	ref := policy.ObjectRef{Namespace: "shop", Name: "api"}
	x := ExternalBackends{Hosts: HostAllowlist{{Host: "api.example.com", Port: 443}}, Lookup: func(string) ([]netip.Addr, string, bool) { return addrs("203.0.113.7"), "", true }}
	res := Convert(Input{
		Services: map[policy.ObjectRef]Service{ref: {ExternalName: true, ExternalHost: "api.example.com"}}, External: x,
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:  []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("api", 443, "/"))},
	})
	if r := res.Gateway.Listeners[0].Routes[0]; !r.NoBackend || !strings.Contains(messages(res), "has no port 443") {
		t.Errorf("served on a port not listed: %+v\n%s", r, messages(res))
	}
}

// Hand-written slices of a Service without a selector keep private
// addresses, as the switch that takes them means; a public one must be
// listed.
func TestUnmanagedSlicePublicAddresses(t *testing.T) {
	ref := policy.ObjectRef{Namespace: "shop", Name: "hand"}
	items := []discoveryv1.EndpointSlice{
		slice("shop", "hand", "h", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.0.0.7"), ready("203.0.113.7"), ready("198.51.100.7"), ready("169.254.169.254")),
	}
	in := Input{
		Services:  map[policy.ObjectRef]Service{ref: {ClusterIP: "10.96.0.9", Ports: []int32{80}}},
		Endpoints: Endpoints(items, nil, true), UnmanagedEndpointSlices: true,
		External: ExternalBackends{EndpointCIDRs: prefixes("203.0.113.0/24", "169.254.0.0/16")},
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:   []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("hand", 80, "/"))},
	}
	res := Convert(in)
	if got := strings.Join(endpointsOf(res.Gateway.Listeners[0].Routes[0].Backend), ","); got != "10.0.0.7:80,203.0.113.7:80" {
		t.Errorf("got %s\n%s", got, messages(res))
	}
}

// Authentication never goes outside the cluster through an alias.
func TestExternalNameNotForAuthentication(t *testing.T) {
	in := Input{Services: map[policy.ObjectRef]Service{{Namespace: "shop", Name: "authz"}: {ExternalName: true, ExternalHost: "203.0.113.7", Ports: []int32{9000}}},
		External: ExternalBackends{CIDRs: prefixes("203.0.113.0/24")}}
	if _, _, problem := authService("shop", v1alpha1.AuthBackendRef{Name: "authz", Port: 9000}, in, false); !strings.Contains(problem, "ExternalName") {
		t.Errorf("problem %q", problem)
	}
}

// A BackendTLSPolicy on an ExternalName Service's port is honoured: TLS to
// the checked addresses, never plain text instead.
func TestExternalNameWithBackendTLS(t *testing.T) {
	ref := policy.ObjectRef{Namespace: "shop", Name: "api"}
	x := ExternalBackends{Hosts: HostAllowlist{{Host: "api.example.com", Port: 443}}, CIDRs: prefixes("203.0.113.0/24"),
		Lookup: func(string) ([]netip.Addr, string, bool) { return addrs("203.0.113.7"), "", true }}
	tls := &envoycfg.UpstreamTLS{ServerName: "api.example.com", CAPEM: testSecret(t).Cert}
	res := Convert(Input{
		Services: map[policy.ObjectRef]Service{ref: {ExternalName: true, ExternalHost: "api.example.com", Ports: []int32{443}}}, External: x,
		BackendTLS: map[ServicePort]BackendTLS{{Namespace: "shop", Name: "api", Port: 443}: {TLS: tls}},
		Gateway:    gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:     []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("api", 443, "/"))},
	})
	b := res.Gateway.Listeners[0].Routes[0].Backend
	if b.TLS != tls || strings.Join(endpointsOf(b), ",") != "203.0.113.7:443" {
		t.Errorf("%+v\n%s", b, messages(res))
	}
}

// A Service with a selector that matches no pod, and a slice written by
// hand with the controller's own labels: its public addresses are refused
// all the same, whether hand-written slices are taken or not.
func TestHandSliceOnSelectorService(t *testing.T) {
	ref := policy.ObjectRef{Namespace: "shop", Name: "front"}
	items := []discoveryv1.EndpointSlice{
		slice("shop", "front", "f", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.0.0.7"), ready("203.0.113.7"), ready("198.51.100.7")),
	}
	for _, unmanaged := range []bool{false, true} {
		in := Input{
			Services:  map[policy.ObjectRef]Service{ref: {Selector: true, ClusterIP: "10.96.0.9", Ports: []int32{80}}},
			Endpoints: Endpoints(items, nil, unmanaged), UnmanagedEndpointSlices: unmanaged,
			External: ExternalBackends{EndpointCIDRs: prefixes("203.0.113.0/24")},
			Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
			Routes:   []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("front", 80, "/"))},
		}
		res := Convert(in)
		if got := strings.Join(endpointsOf(res.Gateway.Listeners[0].Routes[0].Backend), ","); got != "10.0.0.7:80,203.0.113.7:80" {
			t.Errorf("unmanaged %v: got %s\n%s", unmanaged, got, messages(res))
		}
	}
}

// The two lists are kept apart: a Pod range listed for slices does not let
// an ExternalName Service reach those Pods, and an address listed for
// ExternalName does not let a slice have it.
func TestEndpointAndExternalListsApart(t *testing.T) {
	pods := prefixes("198.51.100.0/24")
	x := ExternalBackends{Hosts: HostAllowlist{{Host: "pod.example.com", Port: 443}}, EndpointCIDRs: pods,
		Lookup: func(string) ([]netip.Addr, string, bool) { return addrs("198.51.100.5"), "", true }}
	routes, msgs := externalRoutes(t, x, map[string]string{"ip": "198.51.100.5", "name": "pod.example.com"})
	if !routes["/ip"].NoBackend || len(routes["/name"].Backend.Endpoints) != 0 {
		t.Errorf("ExternalName reached a Pod through the slice list:\n%s", msgs)
	}

	ref := policy.ObjectRef{Namespace: "shop", Name: "front"}
	items := []discoveryv1.EndpointSlice{slice("shop", "front", "f", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("198.51.100.5"), ready("203.0.113.7"))}
	in := Input{
		Services:  map[policy.ObjectRef]Service{ref: {Selector: true, ClusterIP: "10.96.0.9", Ports: []int32{80}}},
		Endpoints: Endpoints(items, nil, false),
		External:  ExternalBackends{CIDRs: prefixes("203.0.113.0/24"), EndpointCIDRs: pods},
		Gateway:   gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:    []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("front", 80, "/"))},
	}
	res := Convert(in)
	if got := strings.Join(endpointsOf(res.Gateway.Listeners[0].Routes[0].Backend), ","); got != "198.51.100.5:80" {
		t.Errorf("slice: got %s\n%s", got, messages(res))
	}
}
