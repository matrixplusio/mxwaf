package kube

import (
	"net/netip"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// EndpointSliceController is the managed-by label value of the EndpointSlices
// Kubernetes makes from a Service's selector: the addresses of the Pods it
// selects, which nobody writes by hand.
const EndpointSliceController = "endpointslice-controller.k8s.io"

// ServiceEndpoints are what the EndpointSlices of one Service say, as far as
// the conversion uses them.
type ServiceEndpoints struct {
	// Groups hold, slice by slice, the ready addresses of the Service's
	// primary address family and the ports they listen on, by port name.
	Groups []EndpointGroup
	// Ignored counts the slices left out for not being the endpointslice
	// controller's.
	Ignored int
}

// EndpointGroup is one EndpointSlice's ready addresses and its ports.
type EndpointGroup struct {
	Addresses []string
	// Ports maps a port name ("" for the unnamed one) to its number.
	Ports map[string]int32
}

// Endpoints sorts EndpointSlices by the Service they belong to, in the
// slice's own namespace: a slice cannot speak for another namespace's
// Service.
//
// Only slices the endpointslice controller manages count, unless
// allowUnmanaged: anyone who may write EndpointSlices in a namespace can write
// one for a Service without a selector that names any address, and the
// gateway would then connect wherever that slice points, past what a Service
// owner could otherwise reach (a server-side request forgery). The slices that
// controller makes hold the addresses of Pods, which a tenant does not choose.
//
// Of the endpoints, only those ready, and not terminating, are taken; a ready
// condition left out means ready, as Kubernetes defines it. An address family
// other than IPv4 and IPv6 (FQDN) is never taken. families gives each
// Service's primary family, whose slices alone are taken, so that a pod of a
// dual-stack Service is one endpoint and not two; a Service missing there
// takes both.
func Endpoints(items []discoveryv1.EndpointSlice, families map[policy.ObjectRef]corev1.IPFamily, allowUnmanaged bool) map[policy.ObjectRef]ServiceEndpoints {
	out := map[policy.ObjectRef]ServiceEndpoints{}
	for i := range items {
		s := &items[i]
		name := s.Labels[discoveryv1.LabelServiceName]
		if name == "" {
			continue
		}
		ref := policy.ObjectRef{Namespace: s.Namespace, Name: name}
		se := out[ref]
		if !allowUnmanaged && s.Labels[discoveryv1.LabelManagedBy] != EndpointSliceController {
			se.Ignored++
			out[ref] = se
			continue
		}
		switch s.AddressType {
		case discoveryv1.AddressTypeIPv4, discoveryv1.AddressTypeIPv6:
		default:
			continue
		}
		if f, ok := families[ref]; ok && f != "" && string(f) != string(s.AddressType) {
			continue
		}
		g := EndpointGroup{Ports: map[string]int32{}}
		for _, p := range s.Ports {
			if p.Port == nil || (p.Protocol != nil && *p.Protocol != corev1.ProtocolTCP) {
				continue
			}
			pn := ""
			if p.Name != nil {
				pn = *p.Name
			}
			g.Ports[pn] = *p.Port
		}
		for _, e := range s.Endpoints {
			c := e.Conditions
			if (c.Ready != nil && !*c.Ready) || (c.Terminating != nil && *c.Terminating) {
				continue
			}
			g.Addresses = append(g.Addresses, e.Addresses...)
		}
		se.Groups = append(se.Groups, g)
		out[ref] = se
	}
	return out
}

// shareEndpoints gives a route's backends the endpoints the quotas allow.
// A backend already charged, by an earlier route or port, gets what it was
// charged with, so that its one cluster has one set of endpoints. A new one
// is charged now, its endpoints counted once for the gateway and its
// namespace however many routes and ports use it; room is what both quotas
// have left. A discovered backend that does not fit is cut to the room, down
// to none (503), rather than the route being left out: Pods growing in number
// must not take an accepted route away, which would send its requests to a
// broader route with another owner's, possibly weaker, policy. A configured
// backend that does not fit (one cluster IP) leaves fits false, as before.
//
// It returns the route, the backends charged now, the endpoints they add, the
// names of those cut, and notes for the route's status.
func shareEndpoints(r envoycfg.Route, charged map[string][]envoycfg.Endpoint, room int) (envoycfg.Route, map[string][]envoycfg.Endpoint, int, []string, []string, bool) {
	added := map[string][]envoycfg.Endpoint{}
	var cut, notes []string
	n := 0
	give := func(b envoycfg.Backend) (envoycfg.Backend, bool) {
		if b.Name == "" {
			return b, true
		}
		if eps, ok := charged[b.Name]; ok {
			b.Endpoints = eps
			return b, true
		}
		if eps, ok := added[b.Name]; ok {
			b.Endpoints = eps
			return b, true
		}
		left := max(room-n, 0)
		if len(b.Endpoints) > left {
			if !b.Discovered {
				return b, false
			}
			notes = append(notes, "backend "+b.Name+" has "+strconv.Itoa(len(b.Endpoints))+" endpoints but the gateway's or the namespace's endpoint quota leaves "+
				strconv.Itoa(left)+"; those are used")
			cut = append(cut, b.Name)
			b.Endpoints = b.Endpoints[:left:left]
		}
		added[b.Name] = b.Endpoints
		n += len(b.Endpoints)
		return b, true
	}
	ok := true
	r.Backend, ok = give(r.Backend)
	if len(r.Split) > 0 {
		split := make([]envoycfg.WeightedBackend, len(r.Split))
		for i, wb := range r.Split {
			var fits bool
			wb.Backend, fits = give(wb.Backend)
			ok = ok && fits
			split[i] = wb
		}
		r.Split = split
	}
	// Mirrors are clusters like any other backend, charged the same way.
	if len(r.Mirrors) > 0 {
		mirrors := make([]envoycfg.Mirror, len(r.Mirrors))
		for i, m := range r.Mirrors {
			var fits bool
			m.Backend, fits = give(m.Backend)
			ok = ok && fits
			mirrors[i] = m
		}
		r.Mirrors = mirrors
	}
	// So are the services the route's authentication asks; a copy, since
	// the route's authentication may be shared with its other matches.
	if r.Auth != nil {
		r.Auth = r.Auth.Clone()
		fits := r.Auth.MapBackends(give)
		ok = ok && fits
	}
	return r, added, n, cut, notes, ok
}

// discoveredBackend is a Service's ready endpoints on one of its ports, with
// notes for the route's status: addresses that may not be backends, and
// endpoints past the limit, are left out and said so. The limit takes the
// first endpoints in address order, so every replica takes the same ones; a
// route is never taken down for having too many (more Pods are no fault).
func discoveredBackend(name string, svc Service, se ServiceEndpoints, port int32, x ExternalBackends) ([]envoycfg.Endpoint, []string) {
	portName := svc.PortNames[port]
	type ep struct {
		addr netip.Addr
		port uint32
	}
	var eps []ep
	refused := 0
	for _, g := range se.Groups {
		p, ok := g.Ports[portName]
		if !ok || p < 1 || p > 65535 {
			continue
		}
		for _, a := range g.Addresses {
			addr, err := netip.ParseAddr(a)
			// Any slice may be hand-written, whatever its Service's selector
			// or its labels say (both can be had by whoever may write them):
			// a public address in one leaves the cluster, and must be one
			// the class allows.
			if err != nil || !envoycfg.DiscoveredEndpointAllowed(a) || !x.sliceAddr(addr) {
				refused++
				continue
			}
			eps = append(eps, ep{addr.Unmap(), uint32(p)})
		}
	}
	slices.SortFunc(eps, func(a, b ep) int {
		if c := a.addr.Compare(b.addr); c != 0 {
			return c
		}
		return int(a.port) - int(b.port)
	})
	// One Pod can be in two slices for a moment while they are rebalanced.
	eps = slices.Compact(eps)
	var notes []string
	if se.Ignored > 0 {
		notes = append(notes, "Service "+name+": "+strconv.Itoa(se.Ignored)+" EndpointSlices not managed by "+EndpointSliceController+" are ignored")
	}
	if refused > 0 {
		notes = append(notes, "Service "+name+": "+strconv.Itoa(refused)+" endpoint addresses are not allowed as backends (never allowed, or not private and not in the class's externalBackends.cidrs) and are left out")
	}
	if len(eps) > envoycfg.MaxEndpointsPerBackend {
		notes = append(notes, "Service "+name+" has "+strconv.Itoa(len(eps))+" ready endpoints on port "+strconv.Itoa(int(port))+"; the first "+
			strconv.Itoa(envoycfg.MaxEndpointsPerBackend)+" by address are used")
		eps = eps[:envoycfg.MaxEndpointsPerBackend]
	}
	out := make([]envoycfg.Endpoint, len(eps))
	for i, e := range eps {
		out[i] = envoycfg.Endpoint{Host: e.addr.String(), Port: e.port}
	}
	return out, notes
}
