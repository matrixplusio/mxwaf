package kube

import (
	"net/netip"
	"slices"
	"strconv"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// ExternalBackends is what a Gateway's class lets its routes reach outside
// the cluster: Services of type ExternalName, and the hand-written
// EndpointSlices of Services without a selector. The zero value allows no
// ExternalName Service and no public address.
type ExternalBackends struct {
	// Hosts are the names an ExternalName Service may point at, with the
	// port the route uses.
	Hosts HostAllowlist
	// CIDRs are the addresses an ExternalName Service may point at, or its
	// names resolve to.
	CIDRs []netip.Prefix
	// EndpointCIDRs are the addresses other than private ones that
	// EndpointSlices may have: a Pod range that is not private, say. Apart
	// from CIDRs, so that listing the Pods for their slices does not let an
	// ExternalName Service reach any Pod without a ReferenceGrant.
	EndpointCIDRs []netip.Prefix
	// Lookup gives the addresses the control plane resolved a name to, or
	// why it has none; ok is false while it has not been resolved yet. The
	// proxies never resolve a backend's name themselves: what they connect
	// to is what was checked here, so a name cannot be rebound to an
	// address the checks refuse. Nil resolves nothing.
	Lookup func(host string) (addrs []netip.Addr, problem string, ok bool)
}

// privateAddr says whether an address is of the private ranges (RFC 1918
// and unique local IPv6). The shared address space of carrier-grade NAT is
// not among them: a cloud's metadata service sits there, so a cluster using
// it for pods lists it.
func privateAddr(a netip.Addr) bool {
	return a.IsPrivate()
}

// listed says whether one of the prefixes holds the address.
func listed(cidrs []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(cidrs, func(p netip.Prefix) bool { return p.Contains(a) })
}

// externalAddr says whether an ExternalName Service may lead to the
// address: never one the discovered endpoints may not have (loopback,
// link-local, metadata services and so on), whatever is listed; any other
// only when listed, private ones included.
func (x ExternalBackends) externalAddr(a netip.Addr) bool {
	a = a.Unmap()
	return envoycfg.DiscoveredEndpointAllowed(a.String()) && listed(x.CIDRs, a)
}

// sliceAddr says whether an EndpointSlice may have the address. Pods have
// private addresses; a slice holding another may be hand-written (taken
// with --unmanaged-endpointslices, or merged in under a forged label), and
// what leaves the cluster must be listed. A cluster whose pods are given
// other addresses lists their range.
func (x ExternalBackends) sliceAddr(a netip.Addr) bool {
	a = a.Unmap()
	return privateAddr(a) || listed(x.EndpointCIDRs, a)
}

// maxExternalAddrs bounds the addresses taken of one name.
const maxExternalAddrs = 16

// externalAddresses gives a backend the addresses of an ExternalName
// Service: its address, or those the control plane resolved its name to,
// each checked. A name not resolved yet, or resolving to nothing allowed,
// has no endpoints and answers 503, as a Service with no ready pods does.
func externalAddresses(in Input, b envoycfg.Backend, svc Service, name string, port int32) (envoycfg.Backend, string, []string) {
	x, host, p := in.External, svc.ExternalHost, uint32(port)
	where := "Service " + name + " (ExternalName " + quote(host) + ")"
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || !x.externalAddr(a) {
			return envoycfg.Backend{}, where + " points at an address not in the class's externalBackends.cidrs, or one never allowed", nil
		}
		b.Endpoints = []envoycfg.Endpoint{{Host: a.Unmap().String(), Port: p}}
		return b, "", nil
	}
	if !externalHostName(host) || !x.Hosts.Allows(host, p) {
		return envoycfg.Backend{}, where + " port " + strconv.Itoa(int(port)) + " is not in the class's externalBackends.hosts", nil
	}
	b.Discovered = true
	if x.Lookup == nil {
		return b, "", []string{where + " is not resolved; its share answers 503"}
	}
	addrs, problem, ok := x.Lookup(host)
	var notes []string
	switch {
	case !ok:
		return b, "", []string{where + " is not resolved yet; its share answers 503 until it is"}
	case problem != "":
		notes = append(notes, where+": "+problem)
	}
	refused := 0
	var eps []netip.Addr
	for _, a := range addrs {
		if a.Zone() != "" || !x.externalAddr(a) {
			refused++
			continue
		}
		eps = append(eps, a.Unmap())
	}
	slices.SortFunc(eps, netip.Addr.Compare)
	eps = slices.Compact(eps)
	if len(eps) > maxExternalAddrs {
		eps = eps[:maxExternalAddrs]
	}
	if refused > 0 {
		notes = append(notes, where+": "+strconv.Itoa(refused)+" of the addresses it resolves to are not in the class's externalBackends.cidrs, or never allowed, and are left out")
	}
	if len(eps) == 0 {
		notes = append(notes, where+" has no address allowed; its share answers 503")
	}
	for _, a := range eps {
		b.Endpoints = append(b.Endpoints, envoycfg.Endpoint{Host: a.String(), Port: p})
	}
	return b, "", notes
}
