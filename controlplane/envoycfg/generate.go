package envoycfg

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	mutationv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	dynmodcorev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/dynamic_modules/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	dynmodv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	grpcwebv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_web/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	earlyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	xffv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/original_ip_detection/xff/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

const (
	// Envoy's own limits, written out so that a change of its defaults in a
	// later release cannot widen them unnoticed.
	maxRequestHeadersKB = 60
	maxRequestHeaders   = 100
	// Envoy accepts 1024 concurrent streams per HTTP/2 connection unless
	// told otherwise, which lets one connection hold that many requests
	// open at once.
	maxConcurrentStreams = 100

	connectTimeout = 5 * time.Second

	idleConnectionTimeout = 60 * time.Second
	requestHeadersTimeout = 10 * time.Second
	streamIdleTimeout     = 5 * time.Minute

	http2StreamWindow     = 64 << 10
	http2ConnectionWindow = 1 << 20

	unavailableStatus = 503

	// connectionBufferBytes caps what a client connection makes the proxy
	// hold before it stops reading from it: Envoy's edge recommendation, in
	// place of its default of 1 MiB. Routes the WAF module inspects keep it
	// for requests and raise it for responses up to what the module reads
	// (wafBufferBytes); the module raises a stream's own limit while it
	// holds that stream's request body.
	connectionBufferBytes = 32 << 10

	hcmFilterName     = "envoy.filters.network.http_connection_manager"
	xffDetectionName  = "envoy.http.original_ip_detection.xff"
	earlyMutationName = "envoy.http.early_header_mutation.header_mutation"
	routerFilterName  = "envoy.filters.http.router"
	grpcWebFilterName = "envoy.filters.http.grpc_web"

	// webSocketUpgrade is the only upgrade the listeners take. CONNECT stays
	// off (and with it WebSocket over HTTP/2, RFC 8441): a CONNECT tunnel
	// reaches any port of a backend in one request.
	webSocketUpgrade = "websocket"

	// The WAF module: the name of the shared object Envoy loads, the filter
	// inside it, and the name of the filter in the chain, which is also the
	// key of each route's configuration for it.
	wafModuleName = "mxwaf"
	wafFilterName = "mxwaf"
)

// Resources is the Envoy configuration of one gateway.
//
// The route tables are resources of their own (RDS), apart from the
// listeners that name them, and so are the endpoints of clusters whose
// addresses are all IP addresses (EDS). Envoy replaces a listener whose bytes
// change by draining the old one, which closes every connection on it, the
// upgraded ones (WebSocket) included; a route or an endpoint changing must not
// do that. Static gives the same configuration with both inlined, for a
// bootstrap that has no control plane to ask.
type Resources struct {
	Listeners []*listenerv3.Listener
	// Routes holds one route table per listener, named as the listener.
	Routes   []*routev3.RouteConfiguration
	Clusters []*clusterv3.Cluster
	// Endpoints holds the endpoints of each EDS cluster, named as the
	// cluster.
	Endpoints []*endpointv3.ClusterLoadAssignment
	// Secrets hold private keys. They go to the proxies of this gateway
	// and nowhere else; nothing may log them.
	Secrets []*tlsv3.Secret
	// Extensions are filter configurations delivered on their own (ECDS):
	// the JWT filter's, when a route asks for a token (auth.go).
	Extensions []*corev3.TypedExtensionConfig
}

// String names what the resources hold without their content: printed with
// %v, the secrets' generated String would include private keys.
func (r *Resources) String() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%d listeners, %d route tables, %d clusters, %d endpoint sets, %d secrets", len(r.Listeners), len(r.Routes), len(r.Clusters), len(r.Endpoints), len(r.Secrets))
}

// GoString does the same for %#v.
func (r *Resources) GoString() string { return r.String() }

// ErrInvalid is returned when the gateway fails validation.
var ErrInvalid = errors.New("invalid gateway")

// Generate builds the Envoy configuration for a gateway.
//
// It returns nothing on any problem, so that the caller keeps serving the
// previous configuration instead of a partial one. The output is
// deterministic: the same gateway always yields the same bytes.
func Generate(g Gateway) (*Resources, error) {
	if problems := g.Validate(); len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(problems, "; "))
	}
	if benchErr != nil {
		return nil, benchErr
	}
	settings := g.Settings.WithDefaults()

	out := &Resources{}
	clusters := map[string]*clusterv3.Cluster{}
	statNames := map[string]bool{}
	addCluster := func(c *clusterv3.Cluster, cla *endpointv3.ClusterLoadAssignment) error {
		// Every cluster passes here: its statistics get a name Prometheus
		// tags whole (statName).
		c.AltStatName = statName(c.Name, statNames)
		if err := c.ValidateAll(); err != nil {
			return fmt.Errorf("generated cluster %s is not valid: %w", c.Name, err)
		}
		out.Clusters = append(out.Clusters, c)
		if cla != nil {
			if err := cla.ValidateAll(); err != nil {
				return fmt.Errorf("generated endpoints of %s are not valid: %w", c.Name, err)
			}
			out.Endpoints = append(out.Endpoints, cla)
		}
		return nil
	}
	// The authorization filter's own service is the reject cluster.
	_, needsReject, oidc := authUse(g)
	if oidc && g.StaticSecrets {
		// Its keys come over SDS from the control plane alone.
		return nil, fmt.Errorf("an OIDC sign-in needs a control plane")
	}
	challenge := challengeIssued(g)
	access := map[string]packedAccess{}
	for _, l := range g.Listeners {
		if l.L4 != nil {
			lis, rejects, err := l4Listener(g, l)
			if err != nil {
				return nil, err
			}
			edgeListener(lis)
			needsReject = needsReject || rejects
			out.Listeners = append(out.Listeners, lis)
			for _, r := range l.L4.Routes {
				for _, wb := range r.Backends {
					if _, ok := clusters[wb.Backend.Name]; ok {
						continue
					}
					c, cla, err := cluster(g, wb.Backend, false)
					if err != nil {
						return nil, err
					}
					if err := addCluster(c, cla); err != nil {
						return nil, err
					}
					clusters[wb.Backend.Name] = c
				}
			}
			continue
		}
		rc, err := routeConfig(g, l, challenge, access)
		if err != nil {
			return nil, err
		}
		trim := trimFor(bench, g, rc)
		if trim.waf {
			withoutWAF(rc)
		}
		if err := rc.ValidateAll(); err != nil {
			return nil, fmt.Errorf("generated route table %s is not valid: %w", rc.Name, err)
		}
		out.Routes = append(out.Routes, rc)
		// Connections from the trusted proxies get a connection manager that
		// takes the client address from what they wrote; every other
		// connection, including one that bypassed them, is treated as a
		// client of its own. See earlyHeaderSanitizer.
		typed, err := packedConnectionManager(g, l, settings, false, trim)
		if err != nil {
			return nil, err
		}
		var viaProxy *anypb.Any
		if len(g.TrustedProxies) > 0 {
			if viaProxy, err = packedConnectionManager(g, l, settings, true, trim); err != nil {
				return nil, err
			}
		}
		lis := &listenerv3.Listener{
			Name: g.Name + "/" + l.Name,
			Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
				Address:       "0.0.0.0",
				PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: l.Port},
			}}},
		}
		if l.TLS != nil {
			chains, err := tlsFilterChains(g, l, typed, viaProxy)
			if err != nil {
				return nil, err
			}
			lis.FilterChains = chains
			// The server name is read by this filter; written out rather
			// than left to Envoy inserting it on its own.
			inspector, err := packed(httpInspector(g))
			if err != nil {
				return nil, err
			}
			lis.ListenerFilters = []*listenerv3.ListenerFilter{{
				Name:       tlsInspectorName,
				ConfigType: &listenerv3.ListenerFilter_TypedConfig{TypedConfig: inspector},
			}}
		} else {
			lis.FilterChains = plainFilterChains(g, typed, viaProxy)
		}
		edgeListener(lis)
		httpListenerSockets(lis)
		if err := lis.ValidateAll(); err != nil {
			return nil, fmt.Errorf("generated listener %s is not valid: %w", lis.Name, err)
		}
		out.Listeners = append(out.Listeners, lis)

		for _, r := range l.Routes {
			for _, wb := range r.clusterBackends() {
				if _, ok := clusters[wb.Backend.Name]; ok {
					continue
				}
				c, cla, err := cluster(g, wb.Backend, true)
				if err != nil {
					return nil, err
				}
				if err := addCluster(c, cla); err != nil {
					return nil, err
				}
				clusters[wb.Backend.Name] = c
			}
		}
	}
	if needsReject {
		if err := addCluster(rejectCluster(g), nil); err != nil {
			return nil, err
		}
	}
	if challenge {
		c, cla, err := cluster(g, challengeBackend(g.Challenge), false)
		if err != nil {
			return nil, err
		}
		if g.Challenge.TLS != nil {
			if c.TransportSocket, err = challengeTLS(g.Challenge.TLS); err != nil {
				return nil, err
			}
		}
		if err := addCluster(c, cla); err != nil {
			return nil, err
		}
	}
	if o := g.Operations; o != nil {
		if o.Tracing != nil {
			c, err := tracingCluster(g, o.Tracing)
			if err != nil {
				return nil, err
			}
			if err := addCluster(c, nil); err != nil {
				return nil, err
			}
		}
		if o.ProxyProtocol {
			for _, lis := range out.Listeners {
				if err := withProxyProtocol(lis, o.ProxyProtocolFrom); err != nil {
					return nil, err
				}
			}
		}
	}
	slices.SortFunc(out.Listeners, func(a, b *listenerv3.Listener) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.Routes, func(a, b *routev3.RouteConfiguration) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.Clusters, func(a, b *clusterv3.Cluster) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.Endpoints, func(a, b *endpointv3.ClusterLoadAssignment) int {
		return strings.Compare(a.ClusterName, b.ClusterName)
	})
	// Only secrets a listener uses are sent: a key nothing needs stays off
	// the proxy.
	byName := map[string]Secret{}
	for _, s := range g.Secrets {
		byName[s.Name] = s
	}
	for _, l := range g.Listeners {
		if l.TLS == nil {
			continue
		}
		for _, c := range l.TLS.Chains {
			for i, name := range c.Certificates {
				out.Secrets = append(out.Secrets, secretResource(sdsName(l, c, i), byName[name]))
			}
		}
	}
	for _, l := range g.Listeners {
		if l.TLS != nil && l.TLS.ClientCA != nil {
			out.Secrets = append(out.Secrets, clientCAResource(l))
		}
	}
	signIn, err := oidcSecrets(g)
	if err != nil {
		return nil, err
	}
	out.Secrets = append(out.Secrets, signIn...)
	slices.SortFunc(out.Secrets, func(a, b *tlsv3.Secret) int { return strings.Compare(a.Name, b.Name) })
	// Two secrets under one name would leave one chain with the other's
	// certificate; that is a defect here, not a configuration mistake.
	for i := 1; i < len(out.Secrets); i++ {
		if out.Secrets[i].Name == out.Secrets[i-1].Name {
			return nil, fmt.Errorf("generated secret name %s is used twice", out.Secrets[i].Name)
		}
	}
	jwt, err := jwtConfig(g)
	if err != nil {
		return nil, err
	}
	if jwt != nil {
		out.Extensions = append(out.Extensions, jwt)
	}
	return out, nil
}

// packedConnectionManager builds, checks and packs a listener's connection
// manager, for connections from trusted proxies when viaProxy is set.
func packedConnectionManager(g Gateway, l Listener, s policy.GatewaySettings, viaProxy bool, trim chainTrim) (*anypb.Any, error) {
	hcm, err := connectionManager(g, l, s, viaProxy, trim)
	if err != nil {
		return nil, err
	}
	// Envoy's own schema rules: a mistake here is ours, and must not reach a
	// proxy. The listener's check stops at the opaque filter configuration,
	// so this part is checked before it is packed.
	if err := hcm.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated connection manager for %s/%s is not valid: %w", g.Name, l.Name, err)
	}
	// Deterministic, so that equal configuration always serialises equally
	// and snapshot versions do not change by themselves.
	typed := &anypb.Any{}
	if err := anypb.MarshalFrom(typed, hcm, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, err
	}
	return typed, nil
}

// proxyMatch matches connections whose peer, as seen on the socket, is one
// of the trusted proxies. The direct address is used on purpose: it is the
// one a client cannot choose.
func proxyMatch(g Gateway) []*corev3.CidrRange {
	ranges := make([]*corev3.CidrRange, 0, len(g.TrustedProxies))
	for _, p := range g.TrustedProxies {
		ranges = append(ranges, cidr(p))
	}
	return ranges
}

// httpInspector reads the server name; on a host keeping an access log it
// also hashes the client hello into the JA3 fingerprint the entries carry.
func httpInspector(g Gateway) *tlsinspectorv3.TlsInspector {
	if g.Operations != nil && g.Operations.AccessLogService {
		return &tlsinspectorv3.TlsInspector{EnableJa3Fingerprinting: wrapperspb.Bool(true)}
	}
	return &tlsinspectorv3.TlsInspector{}
}

func hcmFilter(typed *anypb.Any) []*listenerv3.Filter {
	return []*listenerv3.Filter{{Name: hcmFilterName, ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: typed}}}
}

// plainFilterChains are the chains of a listener without TLS: one, or with
// trusted proxies one for them and the default for everyone else.
func plainFilterChains(g Gateway, direct, viaProxy *anypb.Any) []*listenerv3.FilterChain {
	chains := []*listenerv3.FilterChain{{Name: "direct", Filters: hcmFilter(direct)}}
	if viaProxy != nil {
		chains = append([]*listenerv3.FilterChain{{
			Name:             "via-proxy",
			FilterChainMatch: &listenerv3.FilterChainMatch{DirectSourcePrefixRanges: proxyMatch(g)},
			Filters:          hcmFilter(viaProxy),
		}}, chains...)
	}
	return chains
}

// trim is what the load-test switches leave out (BenchOnlyEnv); the zero
// value leaves out nothing.
// durOr and u32Or give a GatewaySettings value or, when it is unset, the
// listener default (the constant Envoy ran with before these were
// configurable). Validation has already bounded any set value.
func durOr(p *time.Duration, def time.Duration) time.Duration {
	if p != nil {
		return *p
	}
	return def
}

func u32Or(p *uint32, def uint32) uint32 {
	if p != nil {
		return *p
	}
	return def
}

func connectionManager(g Gateway, l Listener, s policy.GatewaySettings, viaProxy bool, trim chainTrim) (*hcmv3.HttpConnectionManager, error) {
	router := &anypb.Any{}
	// The router's own x-envoy-* headers would tell backends and clients
	// about the proxy (timeouts, attempts, upstream time); nothing here
	// reads them.
	if err := anypb.MarshalFrom(router, &routerv3.Router{SuppressEnvoyHeaders: true}, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, err
	}

	// Access rules come first: a client refused by address is refused
	// before the WAF spends anything on its request.
	rbac, err := rbacFilter()
	if err != nil {
		return nil, err
	}
	var filters []*hcmv3.HttpFilter
	if !trim.rbac {
		filters = append(filters, &hcmv3.HttpFilter{Name: rbacFilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: rbac}})
	}
	// Before the WAF, so that responses reach it uncompressed (see
	// compressorFilter).
	compressor, err := compressorFilter(g)
	if err != nil {
		return nil, err
	}
	if compressor != nil {
		filters = append(filters, compressor)
	}
	if g.WAF != nil && !trim.waf {
		cfg, err := packed(wrapperspb.String(g.WAF.Config))
		if err != nil {
			return nil, err
		}
		waf, err := packed(&dynmodv3.DynamicModuleFilter{
			DynamicModuleConfig: &dynmodcorev3.DynamicModuleConfig{Name: wafModuleName, DoNotClose: true},
			FilterName:          wafFilterName,
			FilterConfig:        cfg,
		})
		if err != nil {
			return nil, err
		}
		// Before the router, so that it sees every request that is routed.
		// Off by default and turned on by the route table where it has
		// something to do (wafmodule.go): always in the chain, so that
		// turning inspection on or off changes the route table and not the
		// listener, which would drain its connections and lose the module's
		// ban and rate tables. A request that matches no route goes without.
		filters = append(filters, &hcmv3.HttpFilter{Name: wafFilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: waf}, Disabled: true})
	}
	// CORS after the WAF, so that preflights are inspected like any request;
	// a request the WAF blocks gets no CORS headers, which the browser
	// reports as a CORS failure. It does nothing on a route without a policy
	// of its own, which the WAF's own routes and the guards never have.
	// Always in the chain, for the reason given for gRPC-Web below.
	cors, err := packed(&corsv3.Cors{})
	if err != nil {
		return nil, err
	}
	if !trim.cors {
		filters = append(filters, &hcmv3.HttpFilter{Name: corsFilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: cors}})
	}
	// Authentication after the WAF: requests without credentials are
	// inspected, counted and blocked like any other, and the authorization
	// service only hears of what the WAF let through. After CORS, so that a
	// preflight needs no token and a 401 carries CORS headers. Before
	// gRPC-Web, which only gRPC routes turn on and which no route with
	// authentication is: it sees the request's headers as the client sent
	// them.
	auth, err := authFilters(g)
	if err != nil {
		return nil, err
	}
	filters = append(filters, auth...)
	// gRPC-Web, after the WAF: this filter rewrites the content type to
	// application/grpc and decodes grpc-web-text, and a WAF behind it would
	// take the request for plain gRPC, whose messages a route with
	// grpc_body headers_only does not inspect at all. In front of it, the WAF
	// sees the request as the browser sent it. Off by default and turned on
	// by gRPC routes alone (routeConfig): an HTTPRoute's grpc-web request goes
	// to its backend untouched. Always in the chain, so that the first gRPC
	// route on a listener changes the route table, not the listener, which
	// would drain its connections.
	grpcWeb, err := packed(&grpcwebv3.GrpcWeb{})
	if err != nil {
		return nil, err
	}
	if !trim.grpcWeb {
		filters = append(filters, &hcmv3.HttpFilter{
			Name:       grpcWebFilterName,
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: grpcWeb},
			Disabled:   true,
		})
	}
	filters = append(filters, &hcmv3.HttpFilter{
		Name:       routerFilterName,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: router},
	})

	hcm := &hcmv3.HttpConnectionManager{
		StatPrefix: g.Name + "_" + l.Name,
		CodecType:  hcmv3.HttpConnectionManager_AUTO,

		MaxRequestHeadersKb: wrapperspb.UInt32(maxRequestHeadersKB),
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{
			MaxHeadersCount: wrapperspb.UInt32(u32Or(s.MaxRequestHeaders, maxRequestHeaders)),
			// A connection with no request in flight is closed after this.
			// With a cap on connections per proxy, Envoy's default of an
			// hour would let anyone hold every slot with silent
			// connections. An upgraded connection (WebSocket) has a stream
			// open and is not idle.
			IdleTimeout: durationpb.New(durOr(s.IdleConnectionTimeout, idleConnectionTimeout)),
		},
		// Headers sent slowly hold a connection too; the timer starts with
		// the first byte.
		RequestHeadersTimeout: durationpb.New(durOr(s.RequestHeadersTimeout, requestHeadersTimeout)),

		// Messages carrying both Content-Length and Transfer-Encoding stay
		// refused; the model has no way to turn that on, because a backend
		// that disagrees with the proxy about where a request ends is a way
		// around inspection. Absolute request
		// targets ("GET http://host/") are refused too: Envoy would route by
		// the URL's host and rewrite the Host header to it, which only a
		// forward proxy needs and which confuses which host a request is for.
		// HTTP/1.0 only where the platform opened it (HTTPOptions): Envoy
		// frames the request again for the backend, as HTTP/1.1 or 2, so
		// the two cannot disagree on where it ends. No default host is set:
		// a request without Host is refused rather than given a guessed
		// virtual host.
		HttpProtocolOptions: &corev3.Http1ProtocolOptions{AllowAbsoluteUrl: wrapperspb.Bool(false), AcceptHttp_10: g.HTTP.HTTP10},
		Http2ProtocolOptions: &corev3.Http2ProtocolOptions{
			MaxConcurrentStreams: wrapperspb.UInt32(u32Or(s.MaxConcurrentStreams, maxConcurrentStreams)),
			// Envoy's defaults are 256 MiB each, which lets one peer make
			// the proxy hold that much per stream; these are Envoy's edge
			// recommendations.
			InitialStreamWindowSize:     wrapperspb.UInt32(http2StreamWindow),
			InitialConnectionWindowSize: wrapperspb.UInt32(u32Or(s.ConnectionWindowBytes, http2ConnectionWindow)),
		},
		// A stream that carries nothing for this long is reset. Written out
		// rather than left to Envoy's default: long gRPC calls rely on it.
		StreamIdleTimeout: durationpb.New(durOr(s.StreamIdleTimeout, streamIdleTimeout)),

		// Gateway API wants the port in Host ignored for matching (the route
		// table's ignore_port_in_host_matching) and the Host passed to the
		// backend as sent, so no port is removed here, the listener's own
		// included; redirects account for it (see redirectAction). Without
		// the trailing-dot strip, "shop.example.com." matches no named virtual
		// host and lands on the catch-all route, with that route's backend
		// and policy.
		StripTrailingHostDot: true,

		// By name, over the same stream: a route table changing is then not
		// a listener changing (see Resources).
		RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{Rds: &hcmv3.Rds{ConfigSource: adsSource(), RouteConfigName: routeConfigName(g, l)}},
		HttpFilters:    filters,
	}
	// WebSocket upgrades take the same filter chain as any request (no
	// Filters of their own), so the handshake is inspected, refused and
	// banned like any other; the WAF lets what follows the 101 through
	// uninspected and counts it as `tunnel`. Routes to HTTP/2 backends turn it
	// off for themselves (routeAction).
	if !g.WebSocketOff {
		hcm.UpgradeConfigs = []*hcmv3.HttpConnectionManager_UpgradeConfig{{UpgradeType: webSocketUpgrade}}
	}

	// X-Forwarded-Client-Cert from a client is never passed on. Where client
	// certificates are verified, the gateway writes its own: the verified
	// certificate's subject, URI and DNS names and its hash, not the whole
	// certificate, which would crowd the request's headers.
	hcm.ForwardClientCertDetails = hcmv3.HttpConnectionManager_SANITIZE
	if l.TLS != nil && l.TLS.ClientCA != nil {
		hcm.ForwardClientCertDetails = hcmv3.HttpConnectionManager_SANITIZE_SET
		hcm.SetCurrentClientCertDetails = &hcmv3.HttpConnectionManager_SetCurrentClientCertDetails{
			Subject: wrapperspb.Bool(true), Uri: true, Dns: true,
		}
	}

	if hcm.LocalReplyConfig, err = localReplyConfig(g); err != nil {
		return nil, err
	}

	// The client address comes from the connection, or, on a connection
	// from a trusted proxy, from what the proxies wrote. A client-supplied
	// X-Forwarded-For is never taken at face value, since allow lists and
	// rate limits key on this address.
	if !viaProxy {
		hcm.UseRemoteAddress = wrapperspb.Bool(true)
	} else {
		xff, err := packed(&xffv3.XffConfig{
			XffTrustedCidrs: &xffv3.XffTrustedCidrs{Cidrs: proxyMatch(g)},
			// Envoy skips appending by default in this mode; the backend
			// should still see the address the gateway took.
			SkipXffAppend: wrapperspb.Bool(false),
		})
		if err != nil {
			return nil, err
		}
		// Envoy refuses this together with use_remote_address.
		hcm.OriginalIpDetectionExtensions = []*corev3.TypedExtensionConfig{{Name: xffDetectionName, TypedConfig: xff}}
	}

	if trim.requestID {
		// A client's own id is still removed, by the sanitizer below.
		hcm.GenerateRequestId = wrapperspb.Bool(false)
	}

	early, err := earlyHeaderSanitizer(viaProxy, !checksPasses(g, trim))
	if err != nil {
		return nil, err
	}
	hcm.EarlyHeaderMutationExtensions = []*corev3.TypedExtensionConfig{early}
	if err := applyOperations(g, hcm); err != nil {
		return nil, err
	}

	// Every case is spelled out and an unknown value is an error: falling
	// through would leave Envoy's permissive default in place.
	switch s.NormalizePath {
	case policy.On:
		hcm.NormalizePath = wrapperspb.Bool(true)
	case policy.Off:
		hcm.NormalizePath = wrapperspb.Bool(false)
	default:
		return nil, fmt.Errorf("%w: path normalisation", ErrInvalid)
	}
	switch s.MergeSlashes {
	case policy.On:
		hcm.MergeSlashes = true
	case policy.Off:
		hcm.MergeSlashes = false
	default:
		return nil, fmt.Errorf("%w: merge slashes", ErrInvalid)
	}
	switch s.EscapedSlashes {
	case policy.EscapedSlashReject:
		hcm.PathWithEscapedSlashesAction = hcmv3.HttpConnectionManager_REJECT_REQUEST
	case policy.EscapedSlashKeep:
		hcm.PathWithEscapedSlashesAction = hcmv3.HttpConnectionManager_KEEP_UNCHANGED
	default:
		return nil, fmt.Errorf("%w: escaped slashes", ErrInvalid)
	}
	switch s.UnderscoreHeaders {
	case policy.UnderscoreRejectRequest:
		hcm.CommonHttpProtocolOptions.HeadersWithUnderscoresAction = corev3.HttpProtocolOptions_REJECT_REQUEST
	case policy.UnderscoreDropHeader:
		hcm.CommonHttpProtocolOptions.HeadersWithUnderscoresAction = corev3.HttpProtocolOptions_DROP_HEADER
	case policy.UnderscoreAllow:
		hcm.CommonHttpProtocolOptions.HeadersWithUnderscoresAction = corev3.HttpProtocolOptions_ALLOW
	default:
		return nil, fmt.Errorf("%w: underscore headers", ErrInvalid)
	}
	return hcm, nil
}

// hostCovers reports whether a route's host pattern applies to a virtual
// host's domain, and how specific the pattern is (larger is more specific).
func hostCovers(pattern, domain string) (specificity int, ok bool) {
	switch {
	case pattern == domain:
		return len(pattern) + 2, true
	case pattern == "*":
		return 0, true
	case strings.HasPrefix(pattern, "*."):
		// "*.example.com" covers "a.example.com" and "*.a.example.com",
		// not "example.com" itself.
		if strings.HasSuffix(domain, pattern[1:]) && len(domain) > len(pattern)-1 {
			return len(pattern), true
		}
	}
	return 0, false
}

// reservedFrom reports whether one of the route's patterns must stay out of a
// domain. A reservation only binds a pattern that is strictly broader than
// the reserved hostname: "*" and "*.example.com" are kept out of
// "admin.example.com", while the route's own "*.example.com" still serves
// "*.example.com" itself and everything under it that is not reserved.
func reservedFrom(r Route, pattern, domain string) bool {
	for _, e := range r.ExcludeHostnames {
		if pattern == e {
			continue
		}
		if _, broader := hostCovers(pattern, e); !broader {
			continue
		}
		if _, within := hostCovers(e, domain); within {
			return true
		}
	}
	return false
}

// patternsCovering lists the hostname patterns that cover a domain, the
// domain itself first: "x.a.example.com" is covered by itself,
// "*.a.example.com", "*.example.com", "*.com" and "*". Looking these up
// directly keeps building the route table proportional to its size; testing
// every route against every domain would be quadratic.
func patternsCovering(domain string) []string {
	if domain == "*" {
		return []string{"*"}
	}
	out := []string{domain}
	// The wildcards above a name are "*." plus each of its proper suffixes;
	// above a wildcard, those of the name it stands over.
	base := strings.TrimPrefix(domain, "*.")
	for {
		i := strings.IndexByte(base, '.')
		if i < 0 {
			break
		}
		base = base[i+1:]
		out = append(out, "*."+base)
	}
	return append(out, "*")
}

// forwardingHeaders are written by proxies, never by clients. Backends use
// them for the client address, the public host and the original URL: a
// forged one is Host header injection or a way around path-based access
// control. On a direct connection every one of them is forged.
var forwardingHeaders = []string{
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-port", "x-forwarded-prefix",
	"forwarded", "x-real-ip", "true-client-ip", "x-original-forwarded-for",
	"x-original-url", "x-rewrite-url",
}

// earlyHeaderSanitizer drops headers a client must not be able to set,
// before anything else reads the request.
//
// x-envoy-* headers are Envoy's own, and none arriving is legitimate.
//
// On a direct connection, which includes one from a client that bypassed
// the trusted proxies, the forwarding headers can only be forged and all go
// (directOnlyHeaders); Envoy, with use_remote_address on, then writes
// X-Forwarded-For, X-Forwarded-Proto and the request id itself. This was
// tested on Envoy 1.39.4 for the case that mattered: without it, a client
// could forge the scheme and the external address.
//
// On a connection from a trusted proxy only X-Forwarded-For and
// X-Forwarded-Proto are kept: the first is where the client address comes
// from, the second how a load balancer that terminates TLS says so. Common
// load balancers append to the one and overwrite the other, but pass the
// rest of the forwarding headers through as their client sent them, so
// those are removed here too, and the request id is generated afresh: the
// WAF's events carry it, and a client must not choose it.
//
// dropPass removes the challenge pass header, on a gateway whose module does
// not check passes (checksPasses): on routes without the module nothing else
// would keep it from the backend. Where passes are checked the module reads
// and removes it, on every route (wafIdle). A pass in a cookie is left: the
// proxy can only remove the whole Cookie header.
func earlyHeaderSanitizer(viaProxy, dropPass bool) (*corev3.TypedExtensionConfig, error) {
	m := &earlyv3.HeaderMutation{Mutations: []*mutationv3.HeaderMutation{
		{Action: &mutationv3.HeaderMutation_RemoveOnMatch_{RemoveOnMatch: &mutationv3.HeaderMutation_RemoveOnMatch{
			KeyMatcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Prefix{Prefix: "x-envoy-"}},
		}}},
		// Verified token claims arrive at the backend under this prefix
		// (auth.go); on every route, so that one without a token check
		// cannot be sent claims a client made up either.
		{Action: &mutationv3.HeaderMutation_RemoveOnMatch_{RemoveOnMatch: &mutationv3.HeaderMutation_RemoveOnMatch{
			KeyMatcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Prefix{Prefix: ClaimHeaderPrefix}},
		}}},
	}}
	drop := []string{"x-request-id"}
	for _, h := range forwardingHeaders {
		if !viaProxy || h != "x-forwarded-for" {
			drop = append(drop, h)
		}
	}
	if !viaProxy {
		drop = append(drop, "x-forwarded-proto")
	}
	if dropPass {
		drop = append(drop, passHeader)
	}
	for _, h := range drop {
		m.Mutations = append(m.Mutations, &mutationv3.HeaderMutation{Action: &mutationv3.HeaderMutation_Remove{Remove: h}})
	}
	if err := m.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated header sanitizer is not valid: %w", err)
	}
	typed, err := packed(m)
	if err != nil {
		return nil, err
	}
	return &corev3.TypedExtensionConfig{Name: earlyMutationName, TypedConfig: typed}, nil
}

// packed wraps a message for a typed configuration field, deterministically.
func packed(m proto.Message) (*anypb.Any, error) {
	a := &anypb.Any{}
	if err := anypb.MarshalFrom(a, m, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, err
	}
	return a, nil
}

// passHeader is where a client that is not a browser sends its challenge
// pass (crates/envoy-module/src/challenge.rs).
const passHeader = "mxwaf-pass"

// wafPerRoute packs a route's configuration for the WAF module, in the
// FilterConfig that turns the filter, off by default, on for the route: the
// form the authentication filters are turned on with (authPerRoute).
func wafPerRoute(config string) (*anypb.Any, error) {
	cfg, err := packed(wrapperspb.String(config))
	if err != nil {
		return nil, err
	}
	per, err := packed(&dynmodv3.DynamicModuleFilterPerRoute{
		DynamicModuleConfig: &dynmodcorev3.DynamicModuleConfig{Name: wafModuleName, DoNotClose: true},
		FilterName:          wafFilterName,
		// Deprecated in favour of FilterName, and ignored by Envoy when both
		// are set; filled in because the module checks both.
		PerRouteConfigName: wafFilterName,
		FilterConfig:       cfg,
	})
	if err != nil {
		return nil, err
	}
	return packed(&routev3.FilterConfig{Config: per})
}

// edgeListener sets what every listener has, HTTP or not.
func edgeListener(lis *listenerv3.Listener) {
	lis.PerConnectionBufferLimitBytes = wrapperspb.UInt32(connectionBufferBytes)
	// One accept per wake-up spreads a burst of new connections over the
	// workers instead of piling it onto whichever woke first.
	lis.MaxConnectionsToAcceptPerSocketEvent = wrapperspb.UInt32(1)
}

// challenge says whether the challenge service's route goes in
// (challengeIssued).
// access holds each route's packed access rules, made once for the whole
// gateway: a route on many ports shares one (review 5 H-1).
func routeConfig(g Gateway, l Listener, challenge bool, access map[string]packedAccess) (*routev3.RouteConfiguration, error) {
	byPattern := map[string][]Route{}
	domains := map[string]bool{}
	for _, r := range l.Routes {
		hosts := r.Hostnames
		if len(hosts) == 0 {
			hosts = []string{"*"}
		}
		for _, h := range hosts {
			byPattern[h] = append(byPattern[h], r)
			domains[h] = true
		}
		// A reserved hostname gets a virtual host even when no route serves
		// it; without one, a request for it would be answered by the broader
		// virtual host it was reserved from.
		for _, h := range r.ExcludeHostnames {
			domains[h] = true
		}
	}
	// One virtual host per hostname: Envoy rejects a domain that appears in
	// two virtual hosts.
	names := make([]string, 0, len(domains))
	for d := range domains {
		names = append(names, d)
	}
	slices.Sort(names)

	// The port left in Host (see connectionManager) must not change which
	// virtual host is picked, or "Host: shop.example.com:1" would fall to the
	// catch-all route with its backend and policy. Gateway API says the port
	// is not matched on.
	rc := &routev3.RouteConfiguration{Name: routeConfigName(g, l), IgnorePortInHostMatching: true}
	// The guards answer by themselves; the WAF filter is off on them, as it
	// is on unavailable routes, for want of a configuration of its own.
	var guardOff *anypb.Any
	if g.WAF != nil {
		off, err := packed(&routev3.FilterConfig{Disabled: true})
		if err != nil {
			return nil, err
		}
		guardOff = off
	}
	// Turns the gRPC-Web filter on for a route; see connectionManager.
	var grpcWebOn *anypb.Any
	idle := wafIdler(g)
	for _, d := range names {
		// Envoy picks one virtual host by domain and looks no further, so
		// each one also carries the routes of every less specific pattern
		// that covers it. Otherwise a path that the specific host's routes
		// miss would get 404 instead of the any-host route.
		type candidate struct {
			specificity int
			route       Route
		}
		// A route can cover a domain through several of its patterns; it
		// is listed once, at its most specific.
		best := map[string]candidate{}
		for _, pattern := range patternsCovering(d) {
			sp, ok := hostCovers(pattern, d)
			if !ok {
				continue
			}
			for _, r := range byPattern[pattern] {
				if reservedFrom(r, pattern, d) {
					continue
				}
				if prev, seen := best[r.Name]; !seen || sp > prev.specificity {
					best[r.Name] = candidate{sp, r}
				}
			}
		}
		cands := make([]candidate, 0, len(best))
		for _, c := range best {
			cands = append(cands, c)
		}
		// Envoy takes the first route that matches: the more specific host
		// first, then the longer prefix. Validation guarantees that host
		// and prefix together are unique, the name only makes it total.
		slices.SortFunc(cands, func(a, b candidate) int {
			if c := b.specificity - a.specificity; c != 0 {
				return c
			}
			return precedence(a.route, b.route)
		})
		vh := &routev3.VirtualHost{Name: d, Domains: []string{d}, Routes: guardRoutes(g.HTTP.ExtraMethods, guardOff)}
		if challenge {
			cr, err := challengeRoute(g)
			if err != nil {
				return nil, err
			}
			// The waiting room's page, served by the same service under the
			// same restrictions; only the exact path: the page polls the
			// address the client came for, on that address's own route.
			qr := proto.Clone(cr).(*routev3.Route)
			qr.Name = ".mxwaf-queue"
			qr.Match = &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Path{Path: QueuePath}}
			vh.Routes = append(vh.Routes, cr, qr)
		}
		for _, c := range cands {
			r := c.route
			// Every route that forwards counts its slow bodies per backend
			// (bulkhead.go), the WAF on or off.
			// The snapshot measured this very text against MaxWAFText and gave
			// up on a route over it; should the two ever disagree, the route
			// keeps its text without the lines rather than one the module
			// refuses, which would refuse the whole route table.
			if text := withBulkhead(g, r); len(text) <= MaxWAFText {
				r.WAFConfig = text
			}
			out := &routev3.Route{Name: r.Name, Match: routeMatch(r)}
			switch {
			case r.Unavailable || r.AuthPending:
				out.Action = &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: unavailableStatus}}
			case r.Redirect != nil:
				// Answered by the router, after the WAF has inspected the
				// request: a request it blocks gets no redirect.
				out.Action = &routev3.Route_Redirect{Redirect: redirectAction(r.Redirect, r, l, d)}
			case r.DirectResponse != nil:
				// Like a redirect: answered after the WAF has inspected it.
				out.Action = &routev3.Route_DirectResponse{DirectResponse: directResponse(r.DirectResponse)}
			case r.totalWeight() == 0:
				out.Action = &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: noBackendStatus}}
			default:
				out.Action = routeAction(g, r, l.TLS != nil)
			}
			if !r.Unavailable {
				applyHeaderMods(out, r)
				if r.DirectResponse != nil && !r.AuthPending {
					out.ResponseHeadersToAdd = append(out.ResponseHeadersToAdd, fixedHeaders(r.DirectResponse.ContentType, false)...)
				}
			}
			switch {
			case (r.Unavailable || r.AuthPending || r.Redirect == nil && r.DirectResponse == nil && r.totalWeight() == 0) && g.WAF != nil:
				// The direct response is produced by the router, after the
				// WAF filter; left in the chain, the filter would find no
				// configuration for the route and answer 500 itself. Taking
				// it off this route keeps the 503 that says "unavailable".
				// A route whose weights are all 0 reaches no backend either,
				// so inspection protects nothing there, and the response
				// rules would turn its 500 into a block. Said explicitly
				// although the filter is off by default: should that default
				// change, this must still hold.
				off, err := packed(&routev3.FilterConfig{Disabled: true})
				if err != nil {
					return nil, err
				}
				out.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: off}
			case r.WAFConfig != "" && idle(r):
				// Set plainly to mode Off: the module, off by default, stays
				// off. What it would have done here is count the request as
				// route-off, which is no doubt about any request.
			case r.WAFConfig != "":
				per, err := wafPerRoute(r.WAFConfig)
				if err != nil {
					return nil, err
				}
				out.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: per}
				// The module holds the body it inspects; under the connection's
				// limit Envoy would answer 413 before it had read enough.
				out.RequestBodyBufferLimit = wrapperspb.UInt64(wafBufferBytes(r.WAFConfig))
			}
			if !r.Unavailable && r.Access.restricts() {
				// Built once per route in the gateway: a broad route is
				// repeated in every virtual host and on every port it is on,
				// with lists of up to thousands of entries.
				done, ok := access[r.Name]
				per := done.rules
				switch {
				case !ok:
					var err error
					if per, err = rbacPerRoute(r.Access); err != nil {
						return nil, err
					}
					access[r.Name] = packedAccess{from: r.Access, rules: per}
				case done.from != r.Access && !sameAccess(done.from, r.Access):
					// Sharing goes by name: two routes of one name with other
					// rules would get the first one's (review 6 L-4).
					return nil, fmt.Errorf("route %s is on more than one listener with different access rules", quote(r.Name))
				}
				if out.TypedPerFilterConfig == nil {
					out.TypedPerFilterConfig = map[string]*anypb.Any{}
				}
				out.TypedPerFilterConfig[rbacFilterName] = per
			}
			if r.CORS != nil && !r.Unavailable {
				per, err := packed(corsPolicy(r.CORS))
				if err != nil {
					return nil, err
				}
				if out.TypedPerFilterConfig == nil {
					out.TypedPerFilterConfig = map[string]*anypb.Any{}
				}
				out.TypedPerFilterConfig[corsFilterName] = per
			}
			if err := authPerRoute(g, r, out); err != nil {
				return nil, err
			}
			if r.GRPC && !r.Unavailable && r.totalWeight() > 0 {
				if grpcWebOn == nil {
					// An empty Any, not a missing config: Envoy refuses the
					// route table over the latter, and grpc_web takes no
					// per-route config of its own.
					on, err := packed(&routev3.FilterConfig{Config: &anypb.Any{}})
					if err != nil {
						return nil, err
					}
					grpcWebOn = on
				}
				if out.TypedPerFilterConfig == nil {
					out.TypedPerFilterConfig = map[string]*anypb.Any{}
				}
				out.TypedPerFilterConfig[grpcWebFilterName] = grpcWebOn
			}
			if r.InvalidWeight > 0 && r.totalWeight() > 0 {
				// Its share goes to a cluster that does not exist (see
				// invalidClusterName). Off is the default for a table that
				// comes over RDS, but not for one inlined (Static).
				rc.ValidateClusters = wrapperspb.Bool(false)
			}
			// Right before the entry it narrows, so that the order against
			// every other route stays the entry's own.
			if twin := portedRedirect(out); twin != nil {
				vh.Routes = append(vh.Routes, twin)
			}
			vh.Routes = append(vh.Routes, out)
			if r.GRPC {
				// Same match without the content type, so that the path
				// stays this route's. Nothing is forwarded, so the WAF is
				// off; access control still applies.
				other := &routev3.Route{
					Name:   r.Name + notGRPCNameSuffix,
					Match:  routeMatch(Route{PathPrefix: r.PathPrefix, PathExact: r.PathExact, Method: r.Method, Headers: r.Headers, Query: r.Query}),
					Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: notGRPCStatus}},
				}
				if g.WAF != nil {
					off, err := packed(&routev3.FilterConfig{Disabled: true})
					if err != nil {
						return nil, err
					}
					other.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: off}
				}
				if per, ok := out.TypedPerFilterConfig[rbacFilterName]; ok {
					if other.TypedPerFilterConfig == nil {
						other.TypedPerFilterConfig = map[string]*anypb.Any{}
					}
					other.TypedPerFilterConfig[rbacFilterName] = per
				}
				vh.Routes = append(vh.Routes, other)
			}
		}
		rc.VirtualHosts = append(rc.VirtualHosts, vh)
	}
	if name, status, ok := catchAllRoute(g, l); ok {
		rc.VirtualHosts = append(rc.VirtualHosts, catchAll(g, name, status, guardOff))
	}
	return rc, nil
}

// catchAll answers a host no route serves: the welcome page on a listener
// with no route yet, where the gateway runs with nothing set up (it shows
// the install works), and the missing-site page otherwise. Envoy would
// answer both with a bare 404. Its status is the same 404 a client got
// before, except the welcome on a gateway that asks for it (Welcome). The
// WAF is off on it, as on the guards: there is nothing behind it to
// protect, and it answers by itself.
func catchAll(g Gateway, name string, status uint32, wafOff *anypb.Any) *routev3.VirtualHost {
	r := &routev3.Route{
		Name:   name,
		Match:  &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
		Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: status}},
	}
	if wafOff != nil {
		r.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: wafOff}
	}
	return &routev3.VirtualHost{
		Name:    name,
		Domains: []string{"*"},
		// No guards: whatever the request, the answer is this page, and
		// nothing behind it reads the authority or the method.
		Routes: []*routev3.Route{r},
	}
}

// pathMatch matches whole segments. Envoy's plain prefix match would let
// "/admin" also match "/administrator", which then gets the policy and the
// backend of a route its owner never meant it for.
func pathMatch(prefix string) *routev3.RouteMatch {
	if prefix == "/" {
		return &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}}
	}
	return &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_PathSeparatedPrefix{PathSeparatedPrefix: prefix}}
}

// canonicalEndpoints rewrites addresses to one spelling, sorts and removes
// repeats, so that the same backend always compares and serialises the same.
// It is only called on validated input, or to compare; hosts that fail the
// check are kept as written.
func canonicalEndpoints(eps []Endpoint) []Endpoint {
	out := slices.Clone(eps)
	for i := range out {
		if canon, _, ok := endpointHost(out[i].Host, true); ok {
			out[i].Host = canon
		}
	}
	slices.SortFunc(out, func(a, b Endpoint) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return int(a.Port) - int(b.Port)
	})
	return slices.Compact(out)
}

func endpointsSignature(eps []Endpoint) string {
	var b strings.Builder
	for _, e := range eps {
		b.WriteString(e.Host)
		b.WriteByte('|')
		b.WriteString(strconv.FormatUint(uint64(e.Port), 10))
		b.WriteByte(',')
	}
	return b.String()
}

// clusterName carries the gateway name: clusters of several gateways can end
// up in one proxy, and equal backend names must not merge their endpoints.
func clusterName(g Gateway, b Backend) string { return g.Name + "/" + b.Name }

// routeConfigName names a listener's route table, as the listener is named.
func routeConfigName(g Gateway, l Listener) string { return g.Name + "/" + l.Name }

// adsSource is where a listener's route table comes from: the stream the
// listeners came over. Envoy waits for it without a time limit, as for
// listeners and clusters (render.ADSBootstrap): given up on, a route table
// would leave the listener answering 404 to everything. Endpoints differ
// (edsSource).
func adsSource() *corev3.ConfigSource {
	return &corev3.ConfigSource{
		ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}},
		ResourceApiVersion:    corev3.ApiVersion_V3,
		InitialFetchTimeout:   durationpb.New(0),
	}
}

// edsFetchTimeout bounds how long a new cluster waits for its endpoints.
// Unbounded, the wait can deadlock: while a cluster warms, Envoy holds back
// its CDS acknowledgement, so it never learns of a cluster added in the next
// snapshot; and the cache, in ADS mode, does not answer an EDS request that
// leaves out an assignment the snapshot has. Each side then waits on the
// other until the proxy restarts, and no endpoints update meanwhile. Envoy's
// default lets the cluster warm empty (an updated one keeps its endpoints),
// which acknowledges CDS and lets the newer clusters through; Envoy then asks
// for endpoints with every name. It does not close every case: if CDS has
// meanwhile returned to the version acknowledged, nothing new is sent, and
// endpoints wait for the next CDS change. It also fires whenever endpoints take over 15 s, such as a
// control plane out of reach or a cluster Envoy rejected, and a proxy then
// starting reports ready with empty clusters. Routes do not need this:
// listeners warming do not hold back LDS.
const edsFetchTimeout = 15 * time.Second

// edsSource is where a cluster's endpoints come from.
func edsSource() *corev3.ConfigSource {
	s := adsSource()
	s.InitialFetchTimeout = durationpb.New(edsFetchTimeout)
	return s
}

// cluster builds a backend's cluster, and its endpoints when they are
// delivered apart from it (EDS): when every endpoint is an IP address, which
// includes a discovered backend that has none right now. A DNS name needs the
// proxy's resolver (STRICT_DNS), which takes its endpoints inline. routed is
// set for the backends of HTTP routes, which get the socket options and
// default limits of sockets.go; forwarded connections and the platform's own
// services keep the kernel's and Envoy's defaults.
func cluster(g Gateway, b Backend, routed bool) (*clusterv3.Cluster, *endpointv3.ClusterLoadAssignment, error) {
	eds := true
	var lb []*endpointv3.LbEndpoint
	for _, e := range canonicalEndpoints(b.Endpoints) {
		if _, isIP, _ := endpointHost(e.Host, true); !isIP {
			eds = false
		}
		lb = append(lb, &endpointv3.LbEndpoint{HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
			Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
				Address:       e.Host,
				PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: e.Port},
			}}},
		}}})
	}
	name := clusterName(g, b)
	// No locality when there is nothing in it: Envoy takes an empty
	// assignment as a cluster with no hosts, and answers 503.
	cla := &endpointv3.ClusterLoadAssignment{ClusterName: name}
	if len(lb) > 0 {
		cla.Endpoints = []*endpointv3.LocalityLbEndpoints{{LbEndpoints: lb}}
	}
	c := &clusterv3.Cluster{
		Name:            name,
		ConnectTimeout:  durationpb.New(durOr(g.Settings.ConnectTimeout, connectTimeout)),
		CircuitBreakers: retryBudget(),
		// As on listeners (Envoy's edge recommendation). With the default of
		// 1 MiB, each stream to a backend that stops reading held about that
		// much in the connection's write buffer, measured: a dozen HTTP/2
		// clients took a 512 MiB proxy to 90%.
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(connectionBufferBytes),
	}
	if eds {
		c.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_EDS}
		c.EdsClusterConfig = &clusterv3.Cluster_EdsClusterConfig{EdsConfig: edsSource(), ServiceName: name}
	} else {
		c.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STRICT_DNS}
		c.LoadAssignment, cla = cla, nil
	}
	if b.HTTP2 {
		if err := http2Upstream(c); err != nil {
			return nil, nil, err
		}
	}
	if b.TLS != nil {
		if err := upstreamTLS(c, b.TLS, b.HTTP2); err != nil {
			return nil, nil, err
		}
	}
	if routed {
		var timeout time.Duration
		if b.Policy != nil {
			timeout = b.Policy.SendTimeout
		}
		backendSockets(c, timeout)
		backendLimits(c, g.BackendConnections)
		if err := backendIdle(c); err != nil {
			return nil, nil, err
		}
	}
	applyBackendPolicy(c, b)
	if routed {
		capConnections(c, g.BackendConnections)
	}
	if routed && b.mirror {
		mirrorLimits(c, g.BackendConnections)
	}
	return c, cla, nil
}

// challengeTLS is the challenge cluster's mutual TLS. The service's name is
// matched here, on top of a CA that carries no name: with the control
// plane's name in the same context, either could pass for the other.
func challengeTLS(t *ChallengeTLS) (*corev3.TransportSocket, error) {
	for _, v := range []string{t.ServerName, t.CertSDSPath, t.CertSecret, t.TrustSDSPath, t.TrustSecret} {
		if v == "" {
			return nil, fmt.Errorf("%w: the challenge service's TLS settings are incomplete", ErrInvalid)
		}
	}
	fromFile := func(path string) *corev3.ConfigSource {
		return &corev3.ConfigSource{
			ConfigSourceSpecifier: &corev3.ConfigSource_PathConfigSource{PathConfigSource: &corev3.PathConfigSource{Path: path}},
			ResourceApiVersion:    corev3.ApiVersion_V3,
		}
	}
	ctx, err := anypb.New(&tlsv3.UpstreamTlsContext{
		Sni: t.ServerName,
		CommonTlsContext: &tlsv3.CommonTlsContext{
			// Both ends: Envoy's client default maximum is 1.2.
			TlsParams: &tlsv3.TlsParameters{
				TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
				TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
			},
			TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{Name: t.CertSecret, SdsConfig: fromFile(t.CertSDSPath)}},
			ValidationContextType: &tlsv3.CommonTlsContext_CombinedValidationContext{CombinedValidationContext: &tlsv3.CommonTlsContext_CombinedCertificateValidationContext{
				DefaultValidationContext: &tlsv3.CertificateValidationContext{MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{{
					SanType: tlsv3.SubjectAltNameMatcher_DNS,
					// Anchored, not exact: an exact match lets a wildcard in
					// the certificate stand for this name.
					Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: sanRegex(t.ServerName)}}},
				}}},
				ValidationContextSdsSecretConfig: &tlsv3.SdsSecretConfig{Name: t.TrustSecret, SdsConfig: fromFile(t.TrustSDSPath)},
			}},
		},
	})
	if err != nil {
		return nil, err
	}
	return &corev3.TransportSocket{Name: "envoy.transport_sockets.tls", ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: ctx}}, nil
}

// ChallengePath is the challenge service's reserved prefix.
const ChallengePath = "/.mxwaf/challenge"

// QueuePath is the waiting room's page, served by the challenge service.
const QueuePath = "/.mxwaf/queue"

// challengeBackend is the challenge service as a backend. Its name starts
// with a dot, which no Kubernetes object name can, so it cannot meet a
// Gateway's own backends.
func challengeBackend(c *Challenge) Backend {
	return Backend{Name: ".mxwaf-challenge", Endpoints: []Endpoint{{Host: c.Host, Port: c.Port}}}
}

// challengeRoute sends the reserved prefix to the challenge service with
// the client's address as the gateway determined it: after the trusted
// proxy handling, and overwriting a header of that name the client sent.
// The service believes nothing else about where a request came from.
func challengeRoute(g Gateway) (*routev3.Route, error) {
	b := challengeBackend(g.Challenge)
	r := &routev3.Route{
		Name:  ".mxwaf-challenge",
		Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_PathSeparatedPrefix{PathSeparatedPrefix: ChallengePath}},
		Action: &routev3.Route_Route{Route: &routev3.RouteAction{
			ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: clusterName(g, b)},
			Timeout:          durationpb.New(10 * time.Second),
		}},
		RequestHeadersToAdd: []*corev3.HeaderValueOption{{
			Header:       &corev3.HeaderValue{Key: "x-mxwaf-client-address", Value: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}},
		// The service needs none of the site's credentials, and is reached
		// in plain HTTP inside the cluster. Removed by the router, after
		// the WAF has seen them.
		RequestHeadersToRemove: []string{"cookie", "authorization", "proxy-authorization"},
	}
	if g.WAF != nil {
		if g.Challenge.WAFConfig == "" {
			return nil, fmt.Errorf("%w: the challenge routes have no WAF configuration", ErrInvalid)
		}
		per, err := wafPerRoute(g.Challenge.WAFConfig)
		if err != nil {
			return nil, err
		}
		r.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: per}
		r.RequestBodyBufferLimit = wrapperspb.UInt64(wafBufferBytes(g.Challenge.WAFConfig))
	}
	return r, nil
}

// ListenerDefaults are the listener parameters a gateway runs with when
// none is set, every one filled in: what a setting is compared with.
func ListenerDefaults() policy.GatewaySettings {
	d := func(v time.Duration) *time.Duration { return &v }
	u := func(v uint32) *uint32 { return &v }
	return policy.GatewaySettings{
		ConnectTimeout: d(connectTimeout), IdleConnectionTimeout: d(idleConnectionTimeout),
		RequestHeadersTimeout: d(requestHeadersTimeout), StreamIdleTimeout: d(streamIdleTimeout),
		ConnectionWindowBytes: u(http2ConnectionWindow), MaxConcurrentStreams: u(maxConcurrentStreams),
		MaxRequestHeaders: u(maxRequestHeaders),
	}
}
