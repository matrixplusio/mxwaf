package render

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	metricsv3 "github.com/envoyproxy/go-control-plane/envoy/config/metrics/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	connlimitv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/connection_limit/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Stats exposes the proxy's statistics in Prometheus format.
//
// Envoy serves them only on its admin interface, which can also dump the
// configuration, private keys included, change log levels and shut the
// proxy down. So the admin interface listens on a unix socket that only the
// proxy's own user can open, and a listener of its own passes exactly one
// request through to it: GET or HEAD of /stats/prometheus with no query
// string. Everything else on that listener is answered 404 by Envoy itself.
// The listener has no WAF filter, so scrapes are not counted as traffic.
type Stats struct {
	// Port is the stats listener's port, on every address. It must not be
	// one of the Gateway's listener ports.
	Port uint32
	// AdminSocket is the admin interface's socket path inside the proxy's
	// container, in a directory no other container shares.
	AdminSocket string
}

const (
	StatsPath         = "/stats/prometheus"
	statsListenerName = "mxwaf-stats"
	adminClusterName  = "mxwaf-admin"
	// The longest unix socket path the kernel takes is 107 bytes on Linux.
	maxSocketPath = 100
	// maxStatsConnections bounds the stats listener's own connections. A
	// scraper needs one or two.
	maxStatsConnections = 16
)

// trimmedStats are the expressions of the statistics a proxy does not keep,
// matched against the full name (tags not yet taken out). Each is detail
// that nothing in this project reads and that is also counted elsewhere:
//
//   - vhost.*: per virtual host and virtual cluster; the clusters and the
//     connection manager count the same requests.
//   - listener.<address>.http.<prefix>.*: each listener's copy of its
//     connection manager's request counts, which are http.<prefix>.*, one
//     prefix per Gateway listener already.
//   - listener.<address>.worker_<n>.*: per worker thread; the listener's
//     own counts are their sum.
//
// Everything else is kept: http.*, cluster.* (health checks, outlier
// ejection, lb_healthy_panic), tcp.*, the per-listener connection and
// ssl.* counts (failed client certificates show only there), server.*,
// RBAC and connection limits, and the module's dynamicmodulescustom.*.
var trimmedStats = []string{
	`^vhost\.`,
	`^listener\..+\.http\.`,
	`^listener\..+\.worker_[0-9]+\.`,
}

// statsConfig leaves out trimmedStats. Every proxy has it, whether its
// statistics are exposed or not: what is left out is never made.
func statsConfig() *metricsv3.StatsConfig {
	var out []*matcherv3.StringMatcher
	for _, re := range trimmedStats {
		out = append(out, &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{
			SafeRegex: &matcherv3.RegexMatcher{Regex: re},
		}})
	}
	return &metricsv3.StatsConfig{StatsMatcher: &metricsv3.StatsMatcher{
		StatsMatcher: &metricsv3.StatsMatcher_ExclusionList{ExclusionList: &matcherv3.ListStringMatcher{Patterns: out}},
	}}
}

func (st *Stats) validate() error {
	if st.Port == 0 || st.Port > 65535 {
		return fmt.Errorf("stats port %d", st.Port)
	}
	return validSocket(st.AdminSocket)
}

func validSocket(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > maxSocketPath || strings.ContainsAny(p, " \t\r\n") {
		return fmt.Errorf("the admin socket must be a clean absolute path of at most %d bytes without blanks", maxSocketPath)
	}
	return nil
}

// apply adds the admin interface, the stats listener and the cluster that
// joins them to b.
func (st *Stats) apply(b *bootstrapv3.Bootstrap) error {
	if err := st.validate(); err != nil {
		return err
	}
	if err := setAdmin(b, st.AdminSocket); err != nil {
		return err
	}
	// Prometheus may also ask with HEAD.
	return addAdminPassthrough(b, passthrough{
		listener: statsListenerName, cluster: adminClusterName, port: st.Port, path: StatsPath,
		methods: []string{"GET", "HEAD"}, socket: st.AdminSocket, statPrefix: "mxwaf_stats",
		maxConnections: maxStatsConnections, idle: 15 * time.Second, headers: 5 * time.Second,
	})
}

// setAdmin puts the admin interface on the socket, or checks that it is
// there already: the readiness probe (mxwaf-probe) and the stats share it.
func setAdmin(b *bootstrapv3.Bootstrap, socket string) error {
	if b.Admin != nil {
		if b.Admin.GetAddress().GetPipe().GetPath() != socket {
			return fmt.Errorf("the stats listener and the admin interface name different sockets")
		}
		return nil
	}
	b.Admin = &bootstrapv3.Admin{Address: adminPipe(socket)}
	return nil
}

// adminPipe is the admin socket, 0600: the proxy's user only. Pipe modes are
// applied by Envoy when it creates the socket.
func adminPipe(socket string) *corev3.Address {
	return &corev3.Address{Address: &corev3.Address_Pipe{Pipe: &corev3.Pipe{Path: socket, Mode: 0o600}}}
}

// passthrough is a listener of its own that passes one path of the admin
// interface through, unchanged, and answers everything else 404.
type passthrough struct {
	listener, cluster string
	port              uint32
	path              string
	methods           []string
	socket            string
	statPrefix        string
	// maxConnections bounds the listener's connections; idle and headers
	// are how long one may sit without a request, and take to send one.
	maxConnections uint64
	idle, headers  time.Duration
}

func addAdminPassthrough(b *bootstrapv3.Bootstrap, p passthrough) error {
	for _, l := range b.StaticResources.Listeners {
		if l.GetName() == p.listener || l.GetAddress().GetSocketAddress().GetPortValue() == p.port {
			return fmt.Errorf("listener %s: port %d or its name is taken", p.listener, p.port)
		}
	}
	router, err := anypb.New(&routerv3.Router{})
	if err != nil {
		return err
	}
	// The path match ignores the query string; the :path header match does
	// not, so "?filter=..." is refused too. Admin query parameters are
	// harmless on these endpoints today, but nothing needs them.
	exact := func(name, value string) *routev3.HeaderMatcher {
		return &routev3.HeaderMatcher{Name: name, HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
			StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: value}},
		}}
	}
	var routes []*routev3.Route
	for _, method := range p.methods {
		routes = append(routes, &routev3.Route{
			Match: &routev3.RouteMatch{
				PathSpecifier: &routev3.RouteMatch_Path{Path: p.path},
				Headers:       []*routev3.HeaderMatcher{exact(":path", p.path), exact(":method", method)},
			},
			Action: &routev3.Route_Route{Route: &routev3.RouteAction{
				ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: p.cluster},
				Timeout:          durationpb.New(10e9),
			}},
		})
	}
	routes = append(routes, &routev3.Route{
		Match:  &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
		Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: 404}},
	})
	hcm, err := anypb.New(&hcmv3.HttpConnectionManager{
		StatPrefix: p.statPrefix,
		// Scrapers and probes speak HTTP/1.1; HTTP/2 would let one
		// connection carry any number of concurrent requests.
		CodecType: hcmv3.HttpConnectionManager_HTTP1,
		RouteSpecifier: &hcmv3.HttpConnectionManager_RouteConfig{RouteConfig: &routev3.RouteConfiguration{
			Name: p.listener,
			VirtualHosts: []*routev3.VirtualHost{{
				Name:    p.listener,
				Domains: []string{"*"},
				Routes:  routes,
			}},
		}},
		HttpFilters: []*hcmv3.HttpFilter{{Name: "envoy.filters.http.router", ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: router}}},
		// One small request; anything larger or slower is not one.
		MaxRequestHeadersKb:       wrapperspb.UInt32(8),
		RequestHeadersTimeout:     durationpb.New(p.headers),
		RequestTimeout:            durationpb.New(30e9),
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(p.idle)},
	})
	if err != nil {
		return err
	}
	chain := func(max uint64, prefix string) (*listenerv3.FilterChain, error) {
		limit, err := anypb.New(&connlimitv3.ConnectionLimit{
			StatPrefix:     prefix,
			MaxConnections: wrapperspb.UInt64(max),
		})
		if err != nil {
			return nil, err
		}
		return &listenerv3.FilterChain{Filters: []*listenerv3.Filter{{
			Name:       "envoy.filters.network.connection_limit",
			ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: limit},
		}, {
			Name:       "envoy.filters.network.http_connection_manager",
			ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: hcm},
		}}}, nil
	}
	shared, err := chain(p.maxConnections, p.statPrefix)
	if err != nil {
		return err
	}
	chains := []*listenerv3.FilterChain{shared}
	b.StaticResources.Listeners = append(b.StaticResources.Listeners, &listenerv3.Listener{
		// Under memory pressure is when the metrics are needed.
		BypassOverloadManager: true,
		Name:                  p.listener,
		// Outside the proxy's global connection limit and under one of its
		// own: connections to this port must not take the gateway's from
		// clients, nor the other way round.
		IgnoreGlobalConnLimit: true,
		Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address: "0.0.0.0", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: p.port},
		}}},
		FilterChains: chains,
	})
	b.StaticResources.Clusters = append(b.StaticResources.Clusters, &clusterv3.Cluster{
		Name:                 p.cluster,
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC},
		ConnectTimeout:       durationpb.New(1e9),
		// The admin interface runs on Envoy's main thread, which also
		// applies configuration: one request at a time, a few waiting.
		CircuitBreakers: &clusterv3.CircuitBreakers{Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{
			MaxConnections:     wrapperspb.UInt32(1),
			MaxPendingRequests: wrapperspb.UInt32(4),
			MaxRequests:        wrapperspb.UInt32(1),
			MaxRetries:         wrapperspb.UInt32(0),
		}}},
		LoadAssignment: &endpointv3.ClusterLoadAssignment{
			ClusterName: p.cluster,
			Endpoints: []*endpointv3.LocalityLbEndpoints{{LbEndpoints: []*endpointv3.LbEndpoint{{
				HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{Address: adminPipe(p.socket)}},
			}}}},
		},
	})
	return nil
}
