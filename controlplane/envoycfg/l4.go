package envoycfg

import (
	"fmt"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	tcpProxyName = "envoy.filters.network.tcp_proxy"
	// l4IdleTimeout is Envoy's own default, written out so that a change of
	// it in a later release cannot pass unnoticed.
	l4IdleTimeout = time.Hour
)

// L4Listener forwards connections as they are: TLS passthrough, picked by
// the server name the client sends (SNI), or plain TCP. Nothing reads what
// they carry, so neither the WAF nor access rules apply.
type L4Listener struct {
	// SNI picks a route by the client's server name. A connection without
	// one, or with one no route or reservation names, is closed: there is
	// no default.
	SNI bool
	// Routes: with SNI any number, each with its server names; without,
	// exactly one, which takes every connection.
	Routes []L4Route
	// Reserved are server names held by a listener that serves none of
	// them: connections for them are closed rather than taken by a broader
	// name of another route.
	Reserved []string
}

// L4Route forwards connections to its backends by weight. The share of
// InvalidWeight, and everything when no backend has a weight, is closed, as
// Gateway API asks of backends that are invalid.
type L4Route struct {
	// Name names the route's filter chain and its statistics.
	Name string
	// ServerNames are exact or "*." wildcard names, with SNI only.
	ServerNames []string
	Backends    []WeightedBackend
	// InvalidWeight is the share of connections refused.
	InvalidWeight uint32
}

// l4Problems checks a listener's L4 routes on their own.
func l4Problems(l Listener, allowLoopback bool) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	t := l.L4
	if !t.SNI && (len(t.Routes) != 1 || len(t.Reserved) > 0) {
		add("a TCP listener has exactly one route and no reserved names")
	}
	names := map[string]bool{}
	seen := map[string]string{}
	claim := func(sn, who string) {
		if sn == "*" || !validHostname(sn) {
			add("%s: server name is not valid: %s", who, quote(sn))
			return
		}
		if other, dup := seen[sn]; dup {
			// Envoy refuses the whole listener over a repeated match.
			add("%s: server name %s is also %s's", who, quote(sn), other)
		}
		seen[sn] = who
	}
	if len(t.Reserved) > maxHostnames*maxListeners {
		add("more than %d reserved server names", maxHostnames*maxListeners)
		return problems
	}
	for _, sn := range t.Reserved {
		claim(sn, "reserved")
	}
	for _, r := range t.Routes {
		where := "route " + quote(r.Name)
		if !validName(r.Name) {
			add("route name is not a valid name: %s", quote(r.Name))
			continue
		}
		if names[r.Name] {
			add("%s is defined twice", where)
		}
		names[r.Name] = true
		switch {
		case t.SNI && (len(r.ServerNames) == 0 || len(r.ServerNames) > maxHostnames):
			add("%s: needs 1 to %d server names", where, maxHostnames)
		case !t.SNI && len(r.ServerNames) > 0:
			add("%s: a TCP route has no server names", where)
		default:
			for _, sn := range r.ServerNames {
				claim(sn, where)
			}
		}
		if len(r.Backends) > MaxBackendsPerRoute {
			add("%s: more than %d backends", where, MaxBackendsPerRoute)
			continue
		}
		if uint64(r.InvalidWeight) > MaxBackendsPerRoute*MaxBackendWeight {
			add("%s: the invalid backends' share is above %d", where, MaxBackendsPerRoute*MaxBackendWeight)
		}
		listed := map[string]bool{}
		for _, wb := range r.Backends {
			b := wb.Backend
			if wb.Weight > MaxBackendWeight {
				add("%s: backend %s: weight is above %d", where, quote(b.Name), MaxBackendWeight)
			}
			if !validName(b.Name) {
				add("%s: backend name is not a valid name: %s", where, quote(b.Name))
				continue
			}
			if listed[b.Name] {
				add("%s: backend %s is listed twice", where, b.Name)
			}
			listed[b.Name] = true
			// What a connection carries is not read: there is no protocol to
			// speak to the backend, and TLS would be the client's own.
			if b.HTTP2 || b.TLS != nil {
				add("%s: backend %s: forwarded connections take neither HTTP/2 nor TLS settings", where, b.Name)
			}
			for _, p := range policyProblems(b.Policy, true) {
				add("%s: backend %s: %s", where, b.Name, p)
			}
			if len(b.Endpoints) == 0 && !b.Discovered {
				add("%s: backend %s has no endpoints", where, b.Name)
			}
			if len(b.Endpoints) > maxEndpoints {
				add("%s: backend %s has more than %d endpoints", where, b.Name, maxEndpoints)
				continue
			}
			for _, e := range b.Endpoints {
				_, isIP, ok := endpointHost(e.Host, allowLoopback)
				if !ok {
					add("%s: backend %s: endpoint host is not allowed: %s", where, b.Name, quote(e.Host))
				} else if b.Discovered && !isIP {
					add("%s: backend %s: a discovered endpoint is not an address: %s", where, b.Name, quote(e.Host))
				}
				if !validPort(e.Port) {
					add("%s: backend %s: endpoint port %d is out of range", where, b.Name, e.Port)
				}
			}
		}
	}
	return problems
}

// rejectClusterName is a cluster without endpoints: connections sent there
// are closed. A backend name cannot start with a dot.
func rejectClusterName(g Gateway) string { return g.Name + "/.mxwaf-reject" }

// rejectCluster is that cluster. Static and empty, rather than a name that
// refers to nothing: tcp_proxy's handling of the latter is not something to
// rely on.
func rejectCluster(g Gateway) *clusterv3.Cluster {
	name := rejectClusterName(g)
	return &clusterv3.Cluster{
		Name:                 name,
		ConnectTimeout:       durationpb.New(connectTimeout),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC},
		LoadAssignment:       &endpointv3.ClusterLoadAssignment{ClusterName: name},
	}
}

// l4StatPrefix names a route's statistics: tcp.<prefix>.downstream_cx_total,
// the bytes each way and the rest of tcp_proxy's. They are all there is to
// see of forwarded connections.
func l4StatPrefix(g Gateway, r L4Route) string { return "l4." + g.Name + "." + r.Name }

// tcpProxy is one route's filter: to its backends by weight, the invalid
// share and anything without a weight to the reject cluster.
func tcpProxy(g Gateway, r L4Route) ([]*listenerv3.Filter, bool, error) {
	var weighted []*tcpproxyv3.TcpProxy_WeightedCluster_ClusterWeight
	for _, wb := range r.Backends {
		if wb.Weight > 0 {
			weighted = append(weighted, &tcpproxyv3.TcpProxy_WeightedCluster_ClusterWeight{Name: clusterName(g, wb.Backend), Weight: wb.Weight})
		}
	}
	rejects := len(weighted) == 0 || r.InvalidWeight > 0
	if r.InvalidWeight > 0 && len(weighted) > 0 {
		weighted = append(weighted, &tcpproxyv3.TcpProxy_WeightedCluster_ClusterWeight{Name: rejectClusterName(g), Weight: r.InvalidWeight})
	}
	tp := &tcpproxyv3.TcpProxy{StatPrefix: l4StatPrefix(g, r), IdleTimeout: durationpb.New(l4IdleTimeout), MaxConnectAttempts: wrapperspb.UInt32(1),
		HashPolicy: l4HashPolicy(r.Backends)}
	switch {
	case len(weighted) == 0:
		tp.ClusterSpecifier = &tcpproxyv3.TcpProxy_Cluster{Cluster: rejectClusterName(g)}
	case len(weighted) == 1:
		tp.ClusterSpecifier = &tcpproxyv3.TcpProxy_Cluster{Cluster: weighted[0].Name}
	default:
		tp.ClusterSpecifier = &tcpproxyv3.TcpProxy_WeightedClusters{WeightedClusters: &tcpproxyv3.TcpProxy_WeightedCluster{Clusters: weighted}}
	}
	if err := tp.ValidateAll(); err != nil {
		return nil, false, fmt.Errorf("generated TCP proxy for %s is not valid: %w", r.Name, err)
	}
	typed, err := packed(tp)
	if err != nil {
		return nil, false, err
	}
	return []*listenerv3.Filter{{Name: tcpProxyName, ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: typed}}}, rejects, nil
}

// l4Listener builds a forwarding listener: one filter chain per route, with
// no connection manager and no transport socket, so nothing is decrypted or
// read. needsReject says whether a chain sends anything to the reject
// cluster.
func l4Listener(g Gateway, l Listener) (lis *listenerv3.Listener, needsReject bool, err error) {
	lis = &listenerv3.Listener{
		Name: g.Name + "/" + l.Name,
		Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address:       "0.0.0.0",
			PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: l.Port},
		}}},
	}
	for _, r := range l.L4.Routes {
		filters, rejects, err := tcpProxy(g, r)
		if err != nil {
			return nil, false, err
		}
		needsReject = needsReject || rejects
		fc := &listenerv3.FilterChain{Name: "l4:" + r.Name, Filters: filters}
		if l.L4.SNI {
			fc.FilterChainMatch = &listenerv3.FilterChainMatch{ServerNames: r.ServerNames}
		}
		lis.FilterChains = append(lis.FilterChains, fc)
	}
	for _, sn := range l.L4.Reserved {
		filters, _, err := tcpProxy(g, L4Route{Name: "reserved"})
		if err != nil {
			return nil, false, err
		}
		needsReject = true
		lis.FilterChains = append(lis.FilterChains, &listenerv3.FilterChain{
			Name: "reserved:" + sn, FilterChainMatch: &listenerv3.FilterChainMatch{ServerNames: []string{sn}}, Filters: filters,
		})
	}
	if l.L4.SNI {
		inspector, err := packed(&tlsinspectorv3.TlsInspector{})
		if err != nil {
			return nil, false, err
		}
		lis.ListenerFilters = []*listenerv3.ListenerFilter{{
			Name:       tlsInspectorName,
			ConfigType: &listenerv3.ListenerFilter_TypedConfig{TypedConfig: inspector},
		}}
	}
	if err := lis.ValidateAll(); err != nil {
		return nil, false, fmt.Errorf("generated listener %s is not valid: %w", lis.Name, err)
	}
	return lis, needsReject, nil
}
