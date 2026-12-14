package kube

import (
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// RouteReasonHostnameConflict is this implementation's reason for a TLSRoute
// that names a server name an older route serves on the same port: Envoy
// can pick one route per name, and Gateway API has no reason for that.
const RouteReasonHostnameConflict gatewayv1.RouteConditionReason = "HostnameConflict"

// l4Note is said in the Accepted condition of every TLS and TCP listener, so
// that nobody takes traffic moved there to be protected.
const l4Note = "connections on this listener are forwarded without being read: the WAF, access policies and the behaviour layer do not apply"

// L4RouteRef names a TLSRoute or a TCPRoute as route status does, apart
// from an HTTPRoute of the same name (see GRPCRouteRef).
func L4RouteRef(kind, namespace, name string) policy.ObjectRef {
	return policy.ObjectRef{Namespace: namespace, Name: kind + "/" + name}
}

// kindFits says whether a listener of a protocol carries routes of a kind.
func kindFits(protocol gatewayv1.ProtocolType, kind string) bool {
	switch protocol {
	case gatewayv1.TLSProtocolType:
		return kind == "TLSRoute"
	case gatewayv1.TCPProtocolType:
		return kind == "TCPRoute"
	}
	return kind == "HTTPRoute" || kind == "GRPCRoute"
}

// l4ListenerProblem says why a TLS or TCP listener cannot be served, with
// the reason for its Accepted condition.
func l4ListenerProblem(l gatewayv1.Listener, in Input) (gatewayv1.ListenerConditionReason, string) {
	unsupported := gatewayv1.ListenerReasonUnsupportedValue
	if l.Protocol == gatewayv1.TCPProtocolType {
		switch {
		case !in.TCP:
			return gatewayv1.ListenerReasonUnsupportedProtocol, "the cluster has no TCPRoute resource (install it from Gateway API's standard channel and restart the control plane)"
		case l.TLS != nil:
			return unsupported, "TLS settings on a TCP listener"
		}
		return "", ""
	}
	t := l.TLS
	switch {
	case !in.TLS:
		return gatewayv1.ListenerReasonUnsupportedProtocol, "the cluster has no TLSRoute resource (install it from Gateway API's standard channel and restart the control plane)"
	// Gateway API's default mode is Terminate, which is not implemented for
	// TLS listeners: an unset one is no exception.
	case t == nil || t.Mode == nil || *t.Mode != gatewayv1.TLSModePassthrough:
		return unsupported, "only TLS mode Passthrough is supported on a TLS listener"
	case len(t.CertificateRefs) > 0 || len(t.Options) > 0:
		return unsupported, "a Passthrough listener takes neither certificateRefs nor options"
	}
	return "", ""
}

// l4Source is a TLSRoute or a TCPRoute in the form the conversion works on.
type l4Source struct {
	kind      string
	meta      metav1.ObjectMeta
	parents   []gatewayv1.ParentReference
	hostnames []gatewayv1.Hostname
	rules     [][]gatewayv1.BackendRef
}

func (s l4Source) tls() bool { return s.kind == "TLSRoute" }

// l4Pass is what the forwarding routes share with the rest of the
// conversion: its listeners, status and quotas.
type l4Pass struct {
	in       Input
	gw       *gatewayv1.Gateway
	slots    []slot
	statusOf map[string]*ListenerStatus
	res      *Result
	diag     func(o Object, format string, args ...any)
	verdict  func(o Object, format string, args ...any)

	totalRoutes, totalHostnames, totalEndpoints, totalClusters int
	routesIn, hostnamesIn, endpointsIn, clustersIn             map[string]int
	clusterUsers                                               map[string]int
	charged                                                    map[string][]envoycfg.Endpoint
	cut                                                        map[string]bool
}

// convertL4 serves the Gateway's TLSRoutes and TCPRoutes on its TLS and TCP
// listeners, oldest first, as convert does HTTP routes, and gives the
// forwarding listeners by port.
//
// A TLSRoute names server names; each one, on a port, belongs to the oldest
// route that names it, and a newer one naming it too is not served at all
// (Accepted false): Envoy picks one chain per name and refuses the whole
// listener over a repeat. A TCP listener forwards to one route, the oldest;
// the others stay accepted, as Gateway API counts them, and are told that
// they are not served.
func convertL4(p *l4Pass) map[int32]*envoycfg.L4Listener {
	in, gw := p.in, p.gw
	var routes []l4Source
	if in.TLS {
		for _, r := range in.TLSRoutes {
			if r != nil {
				src := l4Source{kind: "TLSRoute", meta: r.ObjectMeta, parents: r.Spec.ParentRefs, hostnames: r.Spec.Hostnames}
				for _, rule := range r.Spec.Rules {
					src.rules = append(src.rules, rule.BackendRefs)
				}
				routes = append(routes, src)
			}
		}
	}
	if in.TCP {
		for _, r := range in.TCPRoutes {
			if r != nil {
				src := l4Source{kind: "TCPRoute", meta: r.ObjectMeta, parents: r.Spec.ParentRefs}
				for _, rule := range r.Spec.Rules {
					src.rules = append(src.rules, rule.BackendRefs)
				}
				routes = append(routes, src)
			}
		}
	}
	slices.SortStableFunc(routes, func(a, b l4Source) int {
		at, bt := a.meta.CreationTimestamp.Time, b.meta.CreationTimestamp.Time
		if at.IsZero() != bt.IsZero() {
			if at.IsZero() {
				return 1
			}
			return -1
		}
		if c := at.Compare(bt); c != 0 {
			return c
		}
		if c := strings.Compare(a.meta.Namespace, b.meta.Namespace); c != 0 {
			return c
		}
		if c := strings.Compare(a.meta.Name, b.meta.Name); c != 0 {
			return c
		}
		return strings.Compare(a.kind, b.kind)
	})

	out := map[int32]*envoycfg.L4Listener{}
	// claimed: per port and server name, the route serving it; forwarding:
	// per TCP port, the route that has it.
	claimed := map[string]string{}
	forwarding := map[int32]string{}
	domains := map[int32]map[string]bool{}
	seen := map[policy.ObjectRef]bool{}
	// A TLS listener's own hostname may end up reserved (below), which the
	// generator counts as a name like any route's: charged up front, to the
	// Gateway, so that a route taking the last of the quota cannot make the
	// generator refuse the whole Gateway.
	for _, sl := range p.slots {
		port := sl.listener.Port
		if sl.protocol != gatewayv1.TLSProtocolType || sl.hostname == "" || domains[port][sl.hostname] {
			continue
		}
		if domains[port] == nil {
			domains[port] = map[string]bool{}
		}
		domains[port][sl.hostname] = true
		p.totalHostnames++
	}
	for _, src := range routes {
		ns, name := src.meta.Namespace, src.meta.Name
		obj := Object{Kind: src.kind, Namespace: safe(ns), Name: safe(name)}
		ref := L4RouteRef(src.kind, ns, name)
		var parents []ParentStatus
		for _, pr := range src.parents {
			if refersTo(pr, ns, gw) {
				parents = append(parents, ParentStatus{Ref: pr})
			}
		}
		if len(parents) == 0 {
			continue
		}
		if seen[ref] {
			p.diag(obj, "listed more than once; the repeat is ignored")
			continue
		}
		seen[ref] = true
		if p.res.Parents == nil {
			p.res.Parents = map[policy.ObjectRef][]ParentStatus{}
		}
		p.res.Parents[ref] = parents
		refuseRoute := func(reason gatewayv1.RouteConditionReason) {
			for i := range parents {
				if parents[i].Reason == "" {
					parents[i].Reason = string(reason)
				}
			}
		}
		if len(src.parents) > maxParentRefs || len(src.rules) != 1 || len(src.rules[0]) > envoycfg.MaxBackendsPerRoute || len(src.hostnames) > envoycfg.MaxHostnamesPerRoute {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			p.verdict(obj, "the route is not served: it needs exactly one rule, and at most %d parent references, %d backends and %d hostnames", maxParentRefs, envoycfg.MaxBackendsPerRoute, envoycfg.MaxHostnamesPerRoute)
			continue
		}
		refs := src.rules[0]
		if p.res.RefsJudged == nil {
			p.res.RefsJudged = map[policy.ObjectRef]bool{}
		}
		p.res.RefsJudged[ref] = true
		backends, invalidWeight, notes, unresolved := p.backends(src, refs)
		if unresolved != "" {
			if p.res.UnresolvedRefs == nil {
				p.res.UnresolvedRefs = map[policy.ObjectRef]string{}
			}
			p.res.UnresolvedRefs[ref] = unresolved
		}
		if !dnsLabel(ns) || !dnsName(name) {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			p.verdict(obj, "the route is not served: its namespace or name is not a valid name")
			continue
		}
		if src.tls() {
			bad := len(src.hostnames) == 0
			for _, h := range src.hostnames {
				bad = bad || !dnsName(strings.TrimPrefix(string(h), "*."))
			}
			if bad {
				refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
				p.verdict(obj, "the route is not served: a TLSRoute needs hostnames, each a DNS name or a \"*.\" wildcard")
				continue
			}
		}

		// The server names served per port; for a TCP route, the ports.
		hosts := map[int32][]string{}
		var ports []int32
		var acceptedOn []string
		const (
			unjudged = iota
			refused
			noHostname
			accepts
		)
		judged := map[string]int{}
		for pi, pr := range parents {
			named := func(l gatewayv1.Listener) bool {
				return (pr.Ref.SectionName == nil || *pr.Ref.SectionName == l.Name) && (pr.Ref.Port == nil || *pr.Ref.Port == l.Port)
			}
			if !slices.ContainsFunc(gw.Spec.Listeners, named) {
				parents[pi].Reason = string(gatewayv1.RouteReasonNoMatchingParent)
				p.diag(obj, "parent reference %d names no listener of this Gateway", pi)
				continue
			}
			allowed, hostOK := false, false
			for _, sl := range p.slots {
				l := sl.listener
				lname := string(l.Name)
				if !named(l) || !p.statusOf[lname].Accepted() {
					continue
				}
				if judged[lname] == unjudged {
					var mine []string
					ok := true
					if src.tls() {
						mine, ok = intersectHostnames(l.Hostname, src.hostnames)
					}
					switch {
					case !admits(l, src.kind, gw.Namespace, ns, in.NamespaceLabels):
						judged[lname] = refused
						p.diag(obj, "listener %s does not admit this route", quote(lname))
					case !ok:
						judged[lname] = noHostname
						p.diag(obj, "no hostname in common with listener %s", quote(lname))
					default:
						judged[lname] = accepts
						acceptedOn = append(acceptedOn, lname)
						if !sl.served {
							break
						}
						if !src.tls() {
							if !slices.Contains(ports, l.Port) {
								ports = append(ports, l.Port)
							}
							break
						}
						// A server name belongs to the most specific listener on
						// the port that covers it, as a hostname does for HTTP.
						for _, h := range mine {
							owner := sl.hostname
							for _, o := range p.slots {
								if o.listener.Port == l.Port && under(o.hostname, h) && specificity(o.hostname) > specificity(owner) {
									owner = o.hostname
								}
							}
							if owner != sl.hostname {
								p.diag(obj, "hostname %s on port %d belongs to the listener for %s, not to listener %s", quote(h), l.Port, quote(owner), quote(lname))
								continue
							}
							if !slices.Contains(hosts[l.Port], h) {
								hosts[l.Port] = append(hosts[l.Port], h)
							}
						}
					}
				}
				allowed = allowed || judged[lname] != refused
				hostOK = hostOK || judged[lname] == accepts
			}
			switch {
			case !allowed:
				parents[pi].Reason = string(gatewayv1.RouteReasonNotAllowedByListeners)
			case !hostOK:
				parents[pi].Reason = string(gatewayv1.RouteReasonNoMatchingListenerHostname)
			}
		}
		if len(acceptedOn) == 0 {
			p.verdict(obj, "the route is not served: no listener of this Gateway accepts it")
			continue
		}
		if src.tls() {
			for port := range hosts {
				ports = append(ports, port)
			}
		}
		slices.Sort(ports)

		// A server name an older route serves on a port is not taken from it,
		// and a route that cannot have all it names has none of it.
		conflict := ""
		for _, port := range ports {
			for _, h := range hosts[port] {
				if _, taken := claimed[strconv.Itoa(int(port))+"\x00"+h]; taken && conflict == "" {
					conflict = "server name " + quote(h) + " on port " + strconv.Itoa(int(port)) + " already belongs to an older route"
				}
			}
		}
		if conflict != "" {
			refuseRoute(RouteReasonHostnameConflict)
			p.verdict(obj, "the route is not served: %s", conflict)
			continue
		}
		if !src.tls() {
			var free []int32
			for _, port := range ports {
				if _, taken := forwarding[port]; taken {
					p.diag(obj, "port %d already forwards to an older route; this one is not served there", port)
					continue
				}
				free = append(free, port)
			}
			ports = free
		}

		// Quotas, as for HTTP routes: one route per port, its new clusters,
		// endpoints and server names, charged to the route's namespace.
		over := ""
		names := map[string]bool{}
		fresh := 0
		for _, wb := range backends {
			if p.clusterUsers[wb.Backend.Name] == 0 && !names[wb.Backend.Name] {
				fresh++
			}
			names[wb.Backend.Name] = true
		}
		newHosts := 0
		for _, port := range ports {
			for _, h := range hosts[port] {
				if !domains[port][h] {
					newHosts++
				}
			}
		}
		var shared envoycfg.Route
		var added map[string][]envoycfg.Endpoint
		var eps int
		var cut []string
		if len(ports) > 0 {
			room := min(envoycfg.MaxTotalEndpoints-p.totalEndpoints, maxEndpointsPerNamespace-p.endpointsIn[ns])
			var more []string
			var fits bool
			shared, added, eps, cut, more, fits = shareEndpoints(envoycfg.Route{Split: backends}, p.charged, room)
			notes = append(notes, more...)
			switch {
			case p.totalRoutes+len(ports) > envoycfg.MaxRoutes || p.routesIn[ns]+len(ports) > maxRoutesPerNamespace:
				over = "the gateway's or the namespace's route quota is used up"
			case p.totalClusters+fresh > envoycfg.MaxTotalClusters || p.clustersIn[ns]+fresh > maxClustersPerNamespace, !fits:
				over = "the gateway's or the namespace's backend quota is used up"
			case p.totalHostnames+newHosts > envoycfg.MaxTotalHostnames || p.hostnamesIn[ns]+newHosts > maxHostnamesPerNamespace:
				over = "the gateway's or the namespace's hostname quota is used up"
			}
		}
		if over != "" {
			refuseRoute(RouteReasonQuotaExceeded)
			p.verdict(obj, "the route is not served: %s", over)
			continue
		}
		for _, n := range notes {
			p.diag(obj, "%s", n)
		}
		for _, lname := range acceptedOn {
			p.statusOf[lname].AttachedRoutes++
		}
		if len(ports) == 0 {
			p.diag(obj, "nothing of the route is served by this Gateway: the listeners that accept it are not served, or other listeners or older routes hold everything it asks for")
			continue
		}
		p.totalRoutes += len(ports)
		p.routesIn[ns] += len(ports)
		p.totalClusters += fresh
		p.clustersIn[ns] += fresh
		p.totalEndpoints += eps
		p.endpointsIn[ns] += eps
		p.totalHostnames += newHosts
		p.hostnamesIn[ns] += newHosts
		for n, e := range added {
			p.charged[n] = e
		}
		for _, n := range cut {
			p.cut[n] = true
		}
		for n := range names {
			p.clusterUsers[n]++
		}
		suffix := ".tcp"
		if src.tls() {
			suffix = ".tls"
		}
		routeName := joinName(ns, name, suffix)
		for _, port := range ports {
			if out[port] == nil {
				out[port] = &envoycfg.L4Listener{SNI: src.tls()}
			}
			if domains[port] == nil {
				domains[port] = map[string]bool{}
			}
			for _, h := range hosts[port] {
				claimed[strconv.Itoa(int(port))+"\x00"+h] = routeName
				domains[port][h] = true
			}
			if !src.tls() {
				forwarding[port] = routeName
			}
			out[port].Routes = append(out[port].Routes, envoycfg.L4Route{Name: routeName, ServerNames: hosts[port], Backends: shared.Split, InvalidWeight: invalidWeight})
		}
	}

	// A listener's own hostname that no route serves stays its own:
	// otherwise a broader name of a route another listener admitted would
	// take its connections (see Route.ExcludeHostnames for HTTP).
	for _, sl := range p.slots {
		port := sl.listener.Port
		if sl.protocol != gatewayv1.TLSProtocolType || sl.hostname == "" || out[port] == nil {
			continue
		}
		if _, ok := claimed[strconv.Itoa(int(port))+"\x00"+sl.hostname]; ok || slices.Contains(out[port].Reserved, sl.hostname) {
			continue
		}
		out[port].Reserved = append(out[port].Reserved, sl.hostname)
	}
	for _, l := range out {
		slices.Sort(l.Reserved)
	}
	return out
}

// backends resolves a forwarding route's backends: the valid ones by weight,
// the invalid ones' share to be refused, notes for the route's status, and
// the worst ResolvedRefs reason. A port a BackendTLSPolicy targets is
// refused: the gateway cannot verify the backend of a connection it does
// not read, and forwarding it anyway would drop what the policy asks.
func (p *l4Pass) backends(src l4Source, refs []gatewayv1.BackendRef) ([]envoycfg.WeightedBackend, uint32, []string, string) {
	ns := src.meta.Namespace
	var out []envoycfg.WeightedBackend
	var invalidWeight uint32
	var notes []string
	unresolved := ""
	for bi, ref := range refs {
		w := uint32(1)
		if ref.Weight != nil && *ref.Weight >= 0 && *ref.Weight <= envoycfg.MaxBackendWeight {
			w = uint32(*ref.Weight)
		}
		why, code := refProblems(p.in, src.kind, ns, ref)
		var b envoycfg.Backend
		if len(why) == 0 {
			svc, sref, svcName, problem := lookupService(p.in, ns, backendNamespace(ns, gatewayv1.HTTPBackendRef{BackendRef: ref}), string(ref.Name), *ref.Port)
			if bt, withTLS := p.in.BackendTLS[ServicePort{Namespace: sref.Namespace, Name: sref.Name, Port: *ref.Port}]; problem == "" && withTLS {
				// The policy asks the gateway to verify the backend, which a
				// forwarded connection cannot do: refused, not forwarded as is.
				problem = "Service " + svcName + " port " + strconv.Itoa(int(*ref.Port)) + " is targeted by BackendTLSPolicy " + safe(bt.Policy.Name) + ", which forwarded connections cannot honour"
			}
			if problem == "" {
				b.Name = sref.Namespace + "." + sref.Name + "." + strconv.Itoa(int(*ref.Port)) + l4BackendSuffix
				var more []string
				b, problem, _, more = serviceEndpoints(p.in, b, svc, sref, svcName, *ref.Port)
				notes = append(notes, more...)
			}
			if problem == "" {
				probe := envoycfg.Route{Name: "probe", PathPrefix: "/", Backend: b}
				why = envoycfg.ValidateRoute(probe, false)
			} else {
				why = []string{problem}
			}
		}
		if len(why) > 0 {
			unresolved = worseRefReason(unresolved, code)
			msg := "backend " + strconv.Itoa(bi) + ": " + strings.Join(why, "; ")
			if w == 0 {
				notes = append(notes, msg+"; it has weight 0 and is left out")
				continue
			}
			invalidWeight += w
			notes = append(notes, msg+"; its share of the connections is refused")
			continue
		}
		if k := slices.IndexFunc(out, func(x envoycfg.WeightedBackend) bool { return x.Backend.Name == b.Name }); k >= 0 {
			// Within bounds: each is at most MaxBackendWeight, and the route
			// at most MaxBackendsPerRoute of them.
			out[k].Weight = min(out[k].Weight+w, envoycfg.MaxBackendWeight)
			continue
		}
		out = append(out, envoycfg.WeightedBackend{Backend: b, Weight: w})
	}
	if !slices.ContainsFunc(out, func(wb envoycfg.WeightedBackend) bool { return wb.Weight > 0 }) {
		notes = append(notes, "no backend can take connections, so every connection is refused")
	}
	notes = append(notes, hashConflictNote(out)...)
	return out, invalidWeight, notes, unresolved
}
