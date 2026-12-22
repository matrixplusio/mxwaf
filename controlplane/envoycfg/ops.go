package envoycfg

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	rbaccfgv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	tracev3 "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	grpcalsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	gzipv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/compression/gzip/compressor/v3"
	compressorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/compressor/v3"
	proxyprotocolv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/proxy_protocol/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	rbacnetv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/rbac/v3"
	reqwithoutqueryv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/formatter/req_without_query/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Operations are the installation's operational settings, the same for every
// Gateway and set by the platform alone (provision.Defaults); nil, or a zero
// value, changes nothing in what is generated.
type Operations struct {
	// AccessLog writes one JSON line per request to the proxy's stdout,
	// with the fixed fields of accessLogFields.
	AccessLog bool
	// AccessLogService, on a host only, also sends every request's entry to
	// the control plane's access log service over the proxy's xDS
	// connection (XDSClusterName): the gateway runs as another user than the
	// control plane, so it writes no file the control plane would read. The
	// control plane keeps chosen fields alone (package accesslog); what Envoy
	// sends beyond them is dropped on receipt. With it the TLS listeners
	// also take each client's JA3 fingerprint, which the entries carry.
	AccessLogService bool
	// AccessLogHeaders are request headers, lower case, the service is also
	// sent (the host's access log settings); the control plane keeps the
	// values of those not sensitive.
	AccessLogHeaders []string
	// Tracing, when set, sends spans to an OpenTelemetry collector.
	Tracing *Tracing
	// Compression, when set, gzips responses (see compressorFilter).
	Compression *Compression
	// ProxyProtocol makes every listener take a PROXY protocol header (v1 or
	// v2) and refuse connections without one. Envoy believes the header from
	// any peer, so every filter chain then starts with a network RBAC filter
	// that closes connections whose direct peer is outside
	// ProxyProtocolFrom; the provisioner's NetworkPolicy, which only some
	// CNIs enforce, is the second layer.
	ProxyProtocol bool
	// ProxyProtocolFrom are the load balancers' ranges, as the proxies see
	// the connections' peers.
	ProxyProtocolFrom []netip.Prefix
}

// Tracing is where spans go: a collector's Service inside the cluster,
// never an address from a Gateway or a route.
type Tracing struct {
	// Host is the Service's name.namespace.svc; Port its OTLP/gRPC port.
	Host string
	Port uint32
	// CAPEM is the CA the collector's certificate must chain to, for the
	// name Host, inlined into the cluster like a backend's (UpstreamTLS):
	// nothing on the proxy's file system has to be there first, so a
	// snapshot can never name a file an older pod lacks. Plaintext instead
	// speaks plain gRPC. Exactly one is set: there is no silent fallback to
	// plain text.
	CAPEM     []byte
	Plaintext bool
	// SamplingPercent of requests are traced, 0 to 100.
	SamplingPercent float64
}

// Compression is the response compression of every listener.
type Compression struct {
	// MinBytes is the smallest response compressed.
	MinBytes uint32
	// ContentTypes are the media types compressed, none other.
	ContentTypes []string
}

const (
	compressorFilterName = "envoy.filters.http.compressor"
	gzipCompressorName   = "envoy.compression.gzip.compressor"
	proxyProtocolName    = "envoy.filters.listener.proxy_protocol"
	networkRBACName      = "envoy.filters.network.rbac"
	// proxyPeersStatPrefix: refusals count in
	// mxwaf_proxy_protocol.rbac.denied, across the proxy's listeners.
	proxyPeersStatPrefix = "mxwaf_proxy_protocol"
	stdoutAccessLogName  = "envoy.access_loggers.stdout"
	grpcAccessLogName    = "envoy.access_loggers.http_grpc"
	// AccessLogName is the log name the proxies' entries are sent under.
	AccessLogName = "mxwaf"
	// XDSClusterName is the bootstrap's cluster to the control plane (see
	// render.ADSBootstrap): the access log service is reached through it,
	// over the same mutual TLS as xDS.
	XDSClusterName = "mxwaf-xds"
	// accessLogFlush and accessLogBuffer bound what a proxy holds before
	// sending: about a second's entries, or this many bytes.
	accessLogFlush        = time.Second
	accessLogBuffer       = 32 << 10
	reqWithoutQueryName   = "envoy.formatter.req_without_query"
	openTelemetryName     = "envoy.tracers.opentelemetry"
	tracingBackendName    = ".mxwaf-otlp"
	tracingServiceName    = "mxwaf-gateway"
	maxCompressionTypes   = 32
	maxCompressionMinimum = 16 << 20
)

// accessLogFields are the access log's fields, fixed: no request or
// response header (beyond the method, authority and path), no cookie, no
// query string, no body, no user agent. A query string often carries
// tokens; the WAF's events leave it out by default for the same reason.
// The client address is the one the WAF and access rules use: after the
// trusted proxies and the PROXY protocol. The request id is the proxy's own
// (the sanitizer drops a client's). Requests refused by a guard have a route
// whose name starts with mxwaf-guard-. Lengths are cut so that one line
// stays bounded whatever a client sends.
var accessLogFields = map[string]string{
	"time":                 "%START_TIME%",
	"request_id":           "%REQ(X-REQUEST-ID):64%",
	"client_address":       "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%",
	"method":               "%REQ(:METHOD):32%",
	"authority":            "%REQ(:AUTHORITY):256%",
	"path":                 "%REQ_WITHOUT_QUERY(X-ENVOY-ORIGINAL-PATH?:PATH):1024%",
	"protocol":             "%PROTOCOL%",
	"status":               "%RESPONSE_CODE%",
	"response_flags":       "%RESPONSE_FLAGS%",
	"bytes_received":       "%BYTES_RECEIVED%",
	"bytes_sent":           "%BYTES_SENT%",
	"duration_ms":          "%DURATION%",
	"upstream_duration_ms": "%RESPONSE_DURATION%",
	"route":                "%ROUTE_NAME%",
	"upstream_cluster":     "%UPSTREAM_CLUSTER%",
	"upstream_host":        "%UPSTREAM_HOST%",
}

// mediaTypePattern is a bare type/subtype, without parameters.
var mediaTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$`)

// CheckOperations checks the installation's settings: a mistake would
// fail every listener of every Gateway.
func CheckOperations(o *Operations) []string {
	if o == nil {
		return nil
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if t := o.Tracing; t != nil {
		labels := strings.Split(t.Host, ".")
		if !validName(t.Host) || len(labels) != 3 || labels[2] != "svc" {
			add("the tracing collector must be a Service as name.namespace.svc: %s", quote(t.Host))
		} else if !regexFits(sanRegex(t.Host)) {
			add("the tracing collector's name is too long to verify its certificate by: %s", quote(t.Host))
		}
		if t.Port == 0 || t.Port > 65535 {
			add("the tracing collector's port is not a port: %d", t.Port)
		}
		if (len(t.CAPEM) == 0) == !t.Plaintext {
			add("tracing needs either a CA or plain text, not both or neither")
		}
		if len(t.CAPEM) > 0 {
			if err := CheckCABundle(t.CAPEM); err != nil {
				add("the tracing CA: %v", err)
			}
		}
		if !(t.SamplingPercent >= 0 && t.SamplingPercent <= 100) {
			add("the tracing sampling is not from 0 to 100 percent")
		}
	}
	if o.ProxyProtocol {
		if len(o.ProxyProtocolFrom) == 0 || len(o.ProxyProtocolFrom) > MaxTrustedProxies {
			add("the PROXY protocol needs 1 to %d load balancer ranges", MaxTrustedProxies)
		}
		for _, p := range o.ProxyProtocolFrom {
			if a := p.Addr(); !canonicalPrefix(p) || p.Bits() == 0 || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
				add("PROXY protocol range is not a canonical prefix short of every address: %s", quote(p.String()))
			}
		}
	} else if len(o.ProxyProtocolFrom) > 0 {
		add("PROXY protocol ranges without the PROXY protocol")
	}
	if c := o.Compression; c != nil {
		if c.MinBytes < 1 || c.MinBytes > maxCompressionMinimum {
			add("the compression minimum is not from 1 to %d bytes", maxCompressionMinimum)
		}
		if len(c.ContentTypes) == 0 || len(c.ContentTypes) > maxCompressionTypes {
			add("compression needs 1 to %d content types", maxCompressionTypes)
		}
		for _, ct := range c.ContentTypes {
			if !mediaTypePattern.MatchString(ct) {
				add("compression content type is not a media type: %s", quote(ct))
			}
		}
	}
	return problems
}

// compressorFilter is the response compression, or nil. Placed right after
// access control and before the WAF: the response passes the filters in the
// reverse order, so the WAF inspects what the backend sent and the
// compressor then compresses what the WAF let through. Behind the WAF it
// would hand the WAF compressed bytes. Envoy compresses only when the client
// accepts gzip and the response has no Content-Encoding of its own (a
// response a backend compressed already is passed as it is), no
// Cache-Control: no-transform, and a listed content type; none of that can
// be configured, so none of it can be turned off here. Request bodies are
// never compressed or decompressed (no request direction): the WAF sees them
// as sent.
func compressorFilter(g Gateway) (*hcmv3.HttpFilter, error) {
	if g.Operations == nil || g.Operations.Compression == nil {
		return nil, nil
	}
	c := g.Operations.Compression
	lib, err := packed(&gzipv3.Gzip{})
	if err != nil {
		return nil, err
	}
	cfg, err := packed(&compressorv3.Compressor{
		ResponseDirectionConfig: &compressorv3.Compressor_ResponseDirectionConfig{
			CommonConfig: &compressorv3.Compressor_CommonDirectionConfig{
				MinContentLength: wrapperspb.UInt32(c.MinBytes),
				ContentType:      append([]string(nil), c.ContentTypes...),
			},
		},
		CompressorLibrary: &corev3.TypedExtensionConfig{Name: gzipCompressorName, TypedConfig: lib},
	})
	if err != nil {
		return nil, err
	}
	return &hcmv3.HttpFilter{Name: compressorFilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: cfg}}, nil
}

// applyOperations adds the access log and tracing to a connection manager.
func applyOperations(g Gateway, hcm *hcmv3.HttpConnectionManager) error {
	o := g.Operations
	if o == nil {
		return nil
	}
	if o.AccessLog {
		log, err := accessLog()
		if err != nil {
			return err
		}
		hcm.AccessLog = append(hcm.AccessLog, log)
	}
	if o.AccessLogService {
		log, err := accessLogService(o.AccessLogHeaders)
		if err != nil {
			return err
		}
		hcm.AccessLog = append(hcm.AccessLog, log)
	}
	if t := o.Tracing; t != nil {
		otel, err := packed(&tracev3.OpenTelemetryConfig{
			GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{
				ClusterName: tracingClusterName(g), Authority: t.Host,
			}}},
			ServiceName: tracingServiceName,
		})
		if err != nil {
			return err
		}
		hcm.Tracing = &hcmv3.HttpConnectionManager_Tracing{
			Provider:       &tracev3.Tracing_Http{Name: openTelemetryName, ConfigType: &tracev3.Tracing_Http_TypedConfig{TypedConfig: otel}},
			RandomSampling: &typev3.Percent{Value: t.SamplingPercent},
			// x-client-trace-id would let a client force its request into
			// the sample.
			ClientSampling:  &typev3.Percent{Value: 0},
			OverallSampling: &typev3.Percent{Value: 100},
			// Envoy tags every span with http.url, the path and its query
			// string cut to this length: 0 leaves scheme and host. No custom
			// tag adds a header or the query string.
			MaxPathTagLength: wrapperspb.UInt32(0),
			// The route's name, never the request's path.
			Operation: "%ROUTE_NAME%",
		}
	}
	return nil
}

func accessLog() (*accesslogv3.AccessLog, error) {
	fields := map[string]any{}
	for k, v := range accessLogFields {
		fields[k] = v
	}
	format, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	rwq, err := packed(&reqwithoutqueryv3.ReqWithoutQuery{})
	if err != nil {
		return nil, err
	}
	stdout, err := packed(&streamv3.StdoutAccessLog{AccessLogFormat: &streamv3.StdoutAccessLog_LogFormat{LogFormat: &corev3.SubstitutionFormatString{
		Format:     &corev3.SubstitutionFormatString_JsonFormat{JsonFormat: format},
		Formatters: []*corev3.TypedExtensionConfig{{Name: reqWithoutQueryName, TypedConfig: rwq}},
	}}})
	if err != nil {
		return nil, err
	}
	return &accesslogv3.AccessLog{Name: stdoutAccessLogName, ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: stdout}}, nil
}

// accessLogService sends the entries to the control plane, with the
// headers the settings list; the receiver keeps fewer fields still.
func accessLogService(headers []string) (*accesslogv3.AccessLog, error) {
	cfg := &grpcalsv3.HttpGrpcAccessLogConfig{CommonConfig: &grpcalsv3.CommonGrpcAccessLogConfig{
		LogName: AccessLogName,
		GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{
			ClusterName: XDSClusterName,
		}}},
		TransportApiVersion: corev3.ApiVersion_V3,
		BufferFlushInterval: durationpb.New(accessLogFlush),
		BufferSizeBytes:     wrapperspb.UInt32(accessLogBuffer),
	}, AdditionalRequestHeadersToLog: slices.Clone(headers)}
	if err := cfg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated access log service is not valid: %w", err)
	}
	typed, err := packed(cfg)
	if err != nil {
		return nil, err
	}
	return &accesslogv3.AccessLog{Name: grpcAccessLogName, ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: typed}}, nil
}

func tracingClusterName(g Gateway) string { return clusterName(g, Backend{Name: tracingBackendName}) }

// tracingCluster reaches the collector by its Service name over HTTP/2.
// Through CDS like every other cluster, not the bootstrap: the bootstrap is
// written once when a pod starts, and the cluster belongs with the listeners
// that name it.
func tracingCluster(g Gateway, t *Tracing) (*clusterv3.Cluster, error) {
	c, _, err := cluster(g, Backend{Name: tracingBackendName, Endpoints: []Endpoint{{Host: t.Host, Port: t.Port}}, HTTP2: true}, false)
	if err != nil {
		return nil, err
	}
	if t.Plaintext {
		return c, nil
	}
	tls, err := anypb.New(&tlsv3.UpstreamTlsContext{
		Sni: t.Host,
		CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsParams:     &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2},
			AlpnProtocols: []string{"h2"},
			ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
				TrustedCa: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: t.CAPEM}},
				// Anchored, not exact, as for the challenge service: an exact
				// match lets a wildcard certificate stand for the name.
				MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{{
					SanType: tlsv3.SubjectAltNameMatcher_DNS,
					Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: sanRegex(t.Host)}}},
				}},
			}},
		},
	})
	if err != nil {
		return nil, err
	}
	c.TransportSocket = &corev3.TransportSocket{Name: "envoy.transport_sockets.tls", ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tls}}
	return c, nil
}

// withProxyProtocol puts the PROXY protocol filter first on a listener, ahead
// of the TLS inspector: the header comes before anything else on the
// connection. A connection without one is closed (Envoy's default, written
// out). The client address then is the one the header gives, and the rest
// (trusted proxies, access rules, the WAF) works from it.
//
// That address is whatever the peer wrote, so every filter chain, whatever
// the listener's kind, starts with a network RBAC filter allowing only
// connections whose direct peer is one of the load balancers. It matches
// direct_remote_ip, the socket's peer, which the PROXY protocol filter
// leaves alone; remote_ip is the address restored from the header and
// would believe the very thing being checked.
func withProxyProtocol(lis *listenerv3.Listener, from []netip.Prefix) error {
	typed, err := packed(&proxyprotocolv3.ProxyProtocol{AllowRequestsWithoutProxyProtocol: false})
	if err != nil {
		return err
	}
	lis.ListenerFilters = append([]*listenerv3.ListenerFilter{{
		Name: proxyProtocolName, ConfigType: &listenerv3.ListenerFilter_TypedConfig{TypedConfig: typed},
	}}, lis.ListenerFilters...)
	peers, err := proxyPeersFilter(from)
	if err != nil {
		return err
	}
	for _, fc := range lis.FilterChains {
		fc.Filters = append([]*listenerv3.Filter{peers}, fc.Filters...)
	}
	if err := lis.ValidateAll(); err != nil {
		return fmt.Errorf("generated listener %s is not valid: %w", lis.Name, err)
	}
	return nil
}

// proxyPeersFilter allows connections from the load balancers alone; the
// rest are closed and counted.
func proxyPeersFilter(from []netip.Prefix) (*listenerv3.Filter, error) {
	ids := make([]*rbaccfgv3.Principal, 0, len(from))
	for _, p := range from {
		ids = append(ids, &rbaccfgv3.Principal{Identifier: &rbaccfgv3.Principal_DirectRemoteIp{DirectRemoteIp: cidr(p)}})
	}
	cfg := &rbacnetv3.RBAC{
		StatPrefix: proxyPeersStatPrefix,
		Rules: &rbaccfgv3.RBAC{Action: rbaccfgv3.RBAC_ALLOW, Policies: map[string]*rbaccfgv3.Policy{
			"load-balancers": {
				Permissions: []*rbaccfgv3.Permission{{Rule: &rbaccfgv3.Permission_Any{Any: true}}},
				Principals:  []*rbaccfgv3.Principal{{Identifier: &rbaccfgv3.Principal_OrIds{OrIds: &rbaccfgv3.Principal_Set{Ids: ids}}}},
			},
		}},
	}
	if err := cfg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated PROXY peer filter is not valid: %w", err)
	}
	typed, err := packed(cfg)
	if err != nil {
		return nil, err
	}
	return &listenerv3.Filter{Name: networkRBACName, ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: typed}}, nil
}
