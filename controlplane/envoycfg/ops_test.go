package envoycfg

import (
	"crypto/elliptic"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	rbaccfgv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	tracev3 "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	grpcalsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	compressorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/compressor/v3"
	proxyprotocolv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/proxy_protocol/v3"
	rbacnetv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/rbac/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

// opsFilterNames are the HTTP filters of the gateway's first listener, by
// the helper of auth_test.go.
func opsFilterNames(t *testing.T, g Gateway) []string {
	t.Helper()
	return filterNames(hcmOf(t, g))
}

func compressed(g Gateway) Gateway {
	g.Operations = &Operations{Compression: &Compression{MinBytes: 1024, ContentTypes: []string{"text/css", "application/javascript"}}}
	return g
}

// The one order of the HTTP filters: rbac, compressor, mxwaf, cors,
// grpc_web, router (jwt_authn and ext_authz go between cors and grpc_web).
// Requests pass them in this order and responses in the reverse one, so a
// response leaves the router, passes cors and the WAF (which inspects the
// body the backend sent, uncompressed), and only then the compressor. The
// compressor behind the WAF would hand the WAF compressed bytes; in front
// of access control it would spend work on clients refused anyway.
func TestFilterOrderWithCompression(t *testing.T) {
	want := []string{rbacFilterName, compressorFilterName, wafFilterName, corsFilterName, grpcWebFilterName, routerFilterName}
	if got := opsFilterNames(t, compressed(wafSample())); !slices.Equal(got, want) {
		t.Fatalf("filters %v, want %v", got, want)
	}
	// Without the WAF the compressor still follows access control.
	want = slices.DeleteFunc(slices.Clone(want), func(s string) bool { return s == wafFilterName })
	if got := opsFilterNames(t, compressed(sample())); !slices.Equal(got, want) {
		t.Fatalf("filters without WAF %v, want %v", got, want)
	}
	// With authentication as well: the whole agreed order, the compressor
	// right after access control.
	g := compressed(wafSample())
	r := jwtRoute(t, "secure")
	r.WAFConfig = "version 1\nmode observe\n"
	e := extAuthRoute("checked", false)
	e.WAFConfig = "version 1\nmode observe\n"
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, r, e)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{rbacFilterName, compressorFilterName, wafFilterName, corsFilterName, jwtFilterName, extAuthzFilterName, grpcWebFilterName, routerFilterName}
	if got := filterNames(chainHCM(t, res.Listeners[0].FilterChains[0])); !slices.Equal(got, want) {
		t.Fatalf("filters with authentication %v, want %v", got, want)
	}
	// Off: not in the chain at all.
	for _, n := range opsFilterNames(t, wafSample()) {
		if n == compressorFilterName {
			t.Fatal("compressor present while off")
		}
	}
}

func TestCompressorSettings(t *testing.T) {
	fs := hcmOf(t, compressed(sample())).HttpFilters
	c := &compressorv3.Compressor{}
	if err := fs[1].GetTypedConfig().UnmarshalTo(c); err != nil {
		t.Fatal(err)
	}
	rd := c.GetResponseDirectionConfig().GetCommonConfig()
	if rd.GetMinContentLength().GetValue() != 1024 || !slices.Equal(rd.GetContentType(), []string{"text/css", "application/javascript"}) {
		t.Errorf("response direction %v", rd)
	}
	if c.GetCompressorLibrary().GetName() != gzipCompressorName {
		t.Errorf("library %v", c.GetCompressorLibrary())
	}
	// Requests are never compressed: the WAF sees them as sent.
	if c.GetRequestDirectionConfig() != nil {
		t.Errorf("request direction %v", c.GetRequestDirectionConfig())
	}
}

func TestAccessLogFieldsAreFixed(t *testing.T) {
	g := sample()
	g.Operations = &Operations{AccessLog: true}
	hcm := hcmOf(t, g)
	if len(hcm.AccessLog) != 1 || hcm.AccessLog[0].Name != stdoutAccessLogName {
		t.Fatalf("access log %v", hcm.AccessLog)
	}
	out := &streamv3.StdoutAccessLog{}
	if err := hcm.AccessLog[0].GetTypedConfig().UnmarshalTo(out); err != nil {
		t.Fatal(err)
	}
	f := out.GetLogFormat()
	if len(f.GetFormatters()) != 1 || f.GetFormatters()[0].GetName() != reqWithoutQueryName {
		t.Errorf("formatters %v", f.GetFormatters())
	}
	fields := f.GetJsonFormat().AsMap()
	var keys []string
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"authority", "bytes_received", "bytes_sent", "client_address", "duration_ms", "method", "path", "protocol",
		"request_id", "response_flags", "route", "status", "time", "upstream_cluster", "upstream_duration_ms", "upstream_host"}
	if !slices.Equal(keys, want) {
		t.Fatalf("fields %v, want %v", keys, want)
	}
	if fields["route"] != "%ROUTE_NAME%" || fields["client_address"] != "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%" {
		t.Errorf("route %v, client %v", fields["route"], fields["client_address"])
	}
	// Nothing that could carry a query string, a cookie or a credential:
	// the path is the one without its query, and the only request headers
	// read are the method, the authority and the proxy's own request id.
	allowedHeaders := map[string]bool{"%REQ(X-REQUEST-ID):64%": true, "%REQ(:METHOD):32%": true, "%REQ(:AUTHORITY):256%": true}
	for k, v := range fields {
		s := v.(string)
		up := strings.ToUpper(s)
		for _, bad := range []string{"QUERY_STRING", "COOKIE", "AUTHORIZATION", "USER-AGENT", "%RESP(", "%TRAILER(", "DYNAMIC_METADATA", "%REQ(:PATH)", "%PATH"} {
			if strings.Contains(up, bad) {
				t.Errorf("%s = %s reads %s", k, s, bad)
			}
		}
		if strings.Contains(s, "%REQ(") && !allowedHeaders[s] {
			t.Errorf("%s = %s reads a request header", k, s)
		}
	}
	if !strings.HasPrefix(fields["path"].(string), "%REQ_WITHOUT_QUERY(") {
		t.Errorf("path %v", fields["path"])
	}
	// The guards are routes of their own, so refused requests are told
	// apart by the route name.
	vhs := hcm.GetRouteConfig().GetVirtualHosts()
	if len(vhs) == 0 {
		t.Fatal("no virtual hosts")
	}
	// hcmOf took the guards off; they are there and named in the route table.
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	full := chainHCM(t, res.Listeners[0].FilterChains[0])
	for _, vh := range full.GetRouteConfig().GetVirtualHosts() {
		for _, r := range vh.Routes[:4] {
			if !strings.HasPrefix(r.Name, guardPrefix) || r.GetDirectResponse() == nil {
				t.Errorf("guard route %q %v", r.Name, r.Action)
			}
		}
	}
	// Off: no access log.
	if l := hcmOf(t, sample()).AccessLog; l != nil {
		t.Errorf("access log while off: %v", l)
	}
}

func traced(tt *testing.T, g Gateway, plaintext bool) Gateway {
	t := &Tracing{Host: "otel-collector.observability.svc", Port: 4317, SamplingPercent: 2.5}
	if plaintext {
		t.Plaintext = true
	} else {
		t.CAPEM, _ = keyPair(tt, ecKey(tt, elliptic.P256()))
	}
	g.Operations = &Operations{Tracing: t}
	return g
}

func clusterNamed(t *testing.T, res *Resources, name string) *clusterv3.Cluster {
	t.Helper()
	for _, c := range res.Clusters {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no cluster %s", name)
	return nil
}

func TestTracing(t *testing.T) {
	g := traced(t, sample(), false)
	hcm := hcmOf(t, g)
	tr := hcm.GetTracing()
	if tr == nil || tr.GetRandomSampling().GetValue() != 2.5 || tr.GetClientSampling() == nil || tr.GetClientSampling().GetValue() != 0 ||
		tr.GetMaxPathTagLength() == nil || tr.GetMaxPathTagLength().GetValue() != 0 || len(tr.GetCustomTags()) != 0 || tr.GetVerbose() {
		t.Fatalf("tracing %v", tr)
	}
	if tr.GetOperation() != "%ROUTE_NAME%" {
		t.Errorf("operation %q", tr.GetOperation())
	}
	otel := &tracev3.OpenTelemetryConfig{}
	if tr.GetProvider().GetName() != openTelemetryName || tr.GetProvider().GetTypedConfig().UnmarshalTo(otel) != nil {
		t.Fatalf("provider %v", tr.GetProvider())
	}
	if otel.GetGrpcService().GetEnvoyGrpc().GetClusterName() != "edge/.mxwaf-otlp" {
		t.Errorf("collector %v", otel.GetGrpcService())
	}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	c := clusterNamed(t, res, "edge/.mxwaf-otlp")
	if c.GetType() != clusterv3.Cluster_STRICT_DNS {
		t.Errorf("type %v", c.GetType())
	}
	ep := c.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress()
	if ep.GetAddress() != "otel-collector.observability.svc" || ep.GetPortValue() != 4317 {
		t.Errorf("endpoint %v", ep)
	}
	tls := &tlsv3.UpstreamTlsContext{}
	if c.GetTransportSocket().GetTypedConfig().UnmarshalTo(tls) != nil {
		t.Fatalf("transport %v", c.GetTransportSocket())
	}
	vc := tls.GetCommonTlsContext().GetValidationContext()
	// Inline: no file the proxy must have first.
	if tls.GetSni() != "otel-collector.observability.svc" || len(vc.GetTrustedCa().GetInlineBytes()) == 0 || vc.GetTrustedCa().GetFilename() != "" ||
		len(vc.GetMatchTypedSubjectAltNames()) != 1 {
		t.Errorf("TLS %v", tls)
	}
	// Plain text only when asked for, and then no TLS at all.
	res, err = Generate(traced(t, sample(), true))
	if err != nil {
		t.Fatal(err)
	}
	if c := clusterNamed(t, res, "edge/.mxwaf-otlp"); c.GetTransportSocket() != nil {
		t.Errorf("plain text cluster has TLS")
	}
	// Off: no tracing, no cluster.
	if hcmOf(t, sample()).GetTracing() != nil {
		t.Error("tracing while off")
	}
}

func TestOperationsAreValidated(t *testing.T) {
	caPEM, _ := keyPair(t, ecKey(t, elliptic.P256()))
	for name, o := range map[string]*Operations{
		"neither TLS nor plain": {Tracing: &Tracing{Host: "c.ns.svc", Port: 4317}},
		"both":                  {Tracing: &Tracing{Host: "c.ns.svc", Port: 4317, Plaintext: true, CAPEM: caPEM}},
		"external host":         {Tracing: &Tracing{Host: "collector.example.com", Port: 4317, Plaintext: true}},
		"address":               {Tracing: &Tracing{Host: "169.254.169.254", Port: 4317, Plaintext: true}},
		"no port":               {Tracing: &Tracing{Host: "c.ns.svc", Plaintext: true}},
		"sampling":              {Tracing: &Tracing{Host: "c.ns.svc", Port: 1, Plaintext: true, SamplingPercent: 100.5}},
		"not a CA":              {Tracing: &Tracing{Host: "c.ns.svc", Port: 1, CAPEM: []byte("junk")}},
		"no types":              {Compression: &Compression{MinBytes: 10}},
		"bad type":              {Compression: &Compression{MinBytes: 10, ContentTypes: []string{"text/html; charset=utf-8"}}},
		"no minimum":            {Compression: &Compression{ContentTypes: []string{"text/css"}}},
	} {
		g := sample()
		g.Operations = o
		if _, err := Generate(g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func proxyProtocolFirst(t *testing.T, res *Resources) {
	t.Helper()
	for _, lis := range res.Listeners {
		if len(lis.ListenerFilters) == 0 || lis.ListenerFilters[0].Name != proxyProtocolName {
			t.Fatalf("listener %s filters %v", lis.Name, lis.ListenerFilters)
		}
		pp := &proxyprotocolv3.ProxyProtocol{}
		if err := lis.ListenerFilters[0].GetTypedConfig().UnmarshalTo(pp); err != nil || pp.AllowRequestsWithoutProxyProtocol {
			t.Errorf("listener %s takes connections without a header: %v", lis.Name, pp)
		}
	}
}

func TestProxyProtocol(t *testing.T) {
	g := sample()
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	g.Listeners = append(g.Listeners, Listener{Name: "tcp", Port: 9000, L4: &L4Listener{Routes: []L4Route{{Name: "db", Backends: []WeightedBackend{{Backend: backend("db", "10.0.0.5"), Weight: 1}}}}}})
	g.Operations = &Operations{ProxyProtocol: true, ProxyProtocolFrom: lbRanges}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	proxyProtocolFirst(t, res)
	// Ahead of the TLS inspector on a TLS listener.
	tg := tlsSample(t)
	tg.Operations = &Operations{ProxyProtocol: true, ProxyProtocolFrom: lbRanges}
	res, err = Generate(tg)
	if err != nil {
		t.Fatal(err)
	}
	proxyProtocolFirst(t, res)
	if fs := res.Listeners[0].ListenerFilters; len(fs) != 2 || fs[1].Name != tlsInspectorName {
		t.Errorf("filters %v", fs)
	}
	// Off: no PROXY protocol filter anywhere.
	res, err = Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, lis := range res.Listeners {
		for _, f := range lis.ListenerFilters {
			if f.Name == proxyProtocolName {
				t.Errorf("listener %s takes PROXY headers while off", lis.Name)
			}
		}
	}
}

// On a listener validating client certificates, with trusted proxies too,
// every filter chain gets the access log and the compressor, and the PROXY
// header is read before the TLS inspector: it comes ahead of the ClientHello,
// and the client certificate is checked in the TLS handshake after both.
func TestOperationsOnClientCertificateListener(t *testing.T) {
	g := tlsSample(t)
	ca, _ := keyPair(t, ecKey(t, elliptic.P256()))
	g.Listeners[0].TLS.ClientCA = ca
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	g.Operations = &Operations{AccessLog: true, ProxyProtocol: true, ProxyProtocolFrom: lbRanges, Compression: &Compression{MinBytes: 1024, ContentTypes: []string{"text/css"}}}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	lis := res.Listeners[0]
	if fs := lis.ListenerFilters; len(fs) != 2 || fs[0].Name != proxyProtocolName || fs[1].Name != tlsInspectorName {
		t.Fatalf("listener filters %v", fs)
	}
	if len(lis.FilterChains) < 2 {
		t.Fatalf("%d chains", len(lis.FilterChains))
	}
	for _, fc := range lis.FilterChains {
		ctx := &tlsv3.DownstreamTlsContext{}
		if err := fc.TransportSocket.GetTypedConfig().UnmarshalTo(ctx); err != nil || !ctx.GetRequireClientCertificate().GetValue() {
			t.Errorf("chain %s: client certificate not required", fc.Name)
		}
		// The peer check first, then the connection manager.
		if !slices.Equal(peerRanges(t, fc), lbRanges) {
			t.Errorf("chain %s: peer ranges", fc.Name)
		}
		hcm := chainHCM(t, &listenerv3.FilterChain{Filters: fc.Filters[1:]})
		if len(hcm.AccessLog) != 1 {
			t.Errorf("chain %s: access log %v", fc.Name, hcm.AccessLog)
		}
		if names := filterNames(hcm); len(names) < 2 || names[0] != rbacFilterName || names[1] != compressorFilterName {
			t.Errorf("chain %s: filters %v", fc.Name, names)
		}
	}
}

var lbRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25"), netip.MustParsePrefix("2001:db8:1::/48")}

// peerRanges reads a chain's first network filter as the PROXY peer check:
// an allow list of one policy, any permission, the direct peer's address in
// one of the ranges. Anything else fails the test.
func peerRanges(t *testing.T, fc *listenerv3.FilterChain) []netip.Prefix {
	t.Helper()
	if len(fc.Filters) < 2 || fc.Filters[0].Name != networkRBACName {
		t.Fatalf("chain %s: filters %v", fc.Name, fc.Filters)
	}
	cfg := &rbacnetv3.RBAC{}
	if err := fc.Filters[0].GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.StatPrefix != proxyPeersStatPrefix || cfg.ShadowRules != nil || cfg.Matcher != nil || cfg.Rules.GetAction() != rbaccfgv3.RBAC_ALLOW || len(cfg.Rules.GetPolicies()) != 1 {
		t.Fatalf("chain %s: %v", fc.Name, cfg)
	}
	pol := cfg.Rules.GetPolicies()["load-balancers"]
	if len(pol.GetPermissions()) != 1 || !pol.GetPermissions()[0].GetAny() || len(pol.GetPrincipals()) != 1 {
		t.Fatalf("chain %s: policy %v", fc.Name, pol)
	}
	var out []netip.Prefix
	for _, id := range pol.GetPrincipals()[0].GetOrIds().GetIds() {
		// The socket's peer, never the address the PROXY header restores.
		r := id.GetDirectRemoteIp()
		if r == nil || id.GetRemoteIp() != nil || id.GetSourceIp() != nil {
			t.Fatalf("chain %s: principal %v", fc.Name, id)
		}
		out = append(out, netip.PrefixFrom(netip.MustParseAddr(r.GetAddressPrefix()), int(r.GetPrefixLen().GetValue())))
	}
	return out
}

// allowed says what the check would decide for a peer: the ALLOW policy
// matches when the peer is in one of its ranges, and the rest are closed.
func allowed(ranges []netip.Prefix, peer string) bool {
	a := netip.MustParseAddr(peer)
	return slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) })
}

// With the PROXY protocol on, every chain of every listener kind starts with
// the peer check: plain HTTP with its via-proxy chain, TLS with client
// certificates, TLS passthrough with a reserved name, and TCP.
func TestProxyPeersChecked(t *testing.T) {
	g := tlsSample(t)
	ca, _ := keyPair(t, ecKey(t, elliptic.P256()))
	g.Listeners[0].TLS.ClientCA = ca
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}
	g.Listeners = append(g.Listeners,
		Listener{Name: "plain", Port: 8081, Routes: []Route{{Name: "p", PathPrefix: "/", Backend: backend("p", "10.0.0.8")}}},
		Listener{Name: "tcp", Port: 9000, L4: &L4Listener{Routes: []L4Route{{Name: "db", Backends: []WeightedBackend{{Backend: backend("db", "10.0.0.5"), Weight: 1}}}}}},
		Listener{Name: "pass", Port: 9443, L4: &L4Listener{SNI: true, Reserved: []string{"held.example.com"},
			Routes: []L4Route{{Name: "tls", ServerNames: []string{"a.example.com"}, Backends: []WeightedBackend{{Backend: backend("t", "10.0.0.6"), Weight: 1}}}}}},
	)
	g.Operations = &Operations{ProxyProtocol: true, ProxyProtocolFrom: lbRanges}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	chains := 0
	for _, lis := range res.Listeners {
		// The PROXY header is read before any network filter runs, and the
		// check takes the socket's peer (direct_remote_ip, see peerRanges),
		// which that filter leaves alone, not the address it restores.
		if len(lis.ListenerFilters) == 0 || lis.ListenerFilters[0].Name != proxyProtocolName {
			t.Fatalf("%s: listener filters %v", lis.Name, lis.ListenerFilters)
		}
		for _, fc := range lis.FilterChains {
			chains++
			got := peerRanges(t, fc)
			if !slices.Equal(got, lbRanges) {
				t.Errorf("%s/%s: ranges %v", lis.Name, fc.Name, got)
			}
			// From a load balancer: allowed; from anywhere else, the PROXY
			// header claiming whatever it likes: closed.
			for peer, want := range map[string]bool{"203.0.113.4": true, "2001:db8:1::7": true, "203.0.113.200": false, "192.0.2.1": false, "2001:db8:2::1": false} {
				if allowed(got, peer) != want {
					t.Errorf("%s/%s: peer %s allowed %v", lis.Name, fc.Name, peer, !want)
				}
			}
		}
	}
	// TLS listener: SNI chains times direct and via-proxy; plain: two; TCP:
	// one; passthrough: a route and a reservation.
	if chains < 9 {
		t.Errorf("only %d chains looked at", chains)
	}
	// Off: no chain has it.
	g.Operations = nil
	res, err = Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, lis := range res.Listeners {
		for _, fc := range lis.FilterChains {
			for _, f := range fc.Filters {
				if f.Name == networkRBACName {
					t.Errorf("%s/%s: peer check while off", lis.Name, fc.Name)
				}
			}
		}
	}
	// Ranges are required, canonical and never every address.
	for name, from := range map[string][]netip.Prefix{
		"none": nil,
		"all":  {netip.MustParsePrefix("0.0.0.0/0")},
		"bits": {netip.MustParsePrefix("203.0.113.1/25")},
	} {
		g.Operations = &Operations{ProxyProtocol: true, ProxyProtocolFrom: from}
		if _, err := Generate(g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	g.Operations = &Operations{ProxyProtocolFrom: lbRanges}
	if _, err := Generate(g); err == nil {
		t.Error("ranges without the PROXY protocol accepted")
	}
}

// A host's proxies send their entries to the control plane over the xDS
// cluster, next to the stdout log when both are on, and only when asked.
func TestAccessLogService(t *testing.T) {
	if n := len(hcmOf(t, sample()).AccessLog); n != 0 {
		t.Fatalf("access logs without the option: %d", n)
	}
	g := sample()
	g.Operations = &Operations{AccessLog: true, AccessLogService: true}
	hcm := hcmOf(t, g)
	if len(hcm.AccessLog) != 2 || hcm.AccessLog[0].Name != stdoutAccessLogName || hcm.AccessLog[1].Name != grpcAccessLogName {
		t.Fatalf("access logs %v", hcm.AccessLog)
	}
	cfg := &grpcalsv3.HttpGrpcAccessLogConfig{}
	if err := hcm.AccessLog[1].GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	c := cfg.GetCommonConfig()
	if c.GetGrpcService().GetEnvoyGrpc().GetClusterName() != "mxwaf-xds" || XDSClusterName != "mxwaf-xds" || c.GetLogName() != AccessLogName ||
		c.GetTransportApiVersion() != corev3.ApiVersion_V3 || c.GetBufferFlushInterval().AsDuration() != time.Second || c.GetBufferSizeBytes().GetValue() == 0 {
		t.Errorf("common config %v", c)
	}
	// Nothing beyond what Envoy sends by default: no header, no state.
	if len(cfg.GetAdditionalRequestHeadersToLog())+len(cfg.GetAdditionalResponseHeadersToLog())+len(cfg.GetAdditionalResponseTrailersToLog())+
		len(c.GetFilterStateObjectsToLog())+len(c.GetCustomTags()) != 0 {
		t.Errorf("more is logged: %v", cfg)
	}
	// Alone, without stdout.
	g.Operations = &Operations{AccessLogService: true}
	if l := hcmOf(t, g).AccessLog; len(l) != 1 || l[0].Name != grpcAccessLogName {
		t.Errorf("alone: %v", l)
	}
	// The headers the host's settings list, and nothing else.
	g.Operations = &Operations{AccessLogService: true, AccessLogHeaders: []string{"x-tenant", "authorization"}}
	cfg = &grpcalsv3.HttpGrpcAccessLogConfig{}
	if err := hcmOf(t, g).AccessLog[0].GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	if h := cfg.GetAdditionalRequestHeadersToLog(); len(h) != 2 || h[0] != "x-tenant" || h[1] != "authorization" ||
		len(cfg.GetAdditionalResponseHeadersToLog()) != 0 {
		t.Errorf("headers %v", cfg)
	}
}

// JA3 is hashed on TLS listeners only with the host's access log service.
func TestJA3WithTheAccessLogService(t *testing.T) {
	g := tlsSample(t)
	inspector := func(g Gateway) *tlsinspectorv3.TlsInspector {
		t.Helper()
		snap, err := Generate(g)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range snap.Listeners {
			for _, f := range l.GetListenerFilters() {
				if f.GetName() == tlsInspectorName {
					var ti tlsinspectorv3.TlsInspector
					if err := f.GetTypedConfig().UnmarshalTo(&ti); err != nil {
						t.Fatal(err)
					}
					return &ti
				}
			}
		}
		t.Fatal("no TLS inspector")
		return nil
	}
	if inspector(g).GetEnableJa3Fingerprinting().GetValue() {
		t.Error("JA3 without the access log service")
	}
	g.Operations = &Operations{AccessLogService: true}
	if !inspector(g).GetEnableJa3Fingerprinting().GetValue() {
		t.Error("no JA3 with the access log service")
	}
}
