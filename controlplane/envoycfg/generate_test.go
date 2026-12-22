package envoycfg

import (
	"errors"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	earlyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	xffv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/original_ip_detection/xff/v3"
	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func backend(name string, hosts ...string) Backend {
	b := Backend{Name: name}
	for _, h := range hosts {
		b.Endpoints = append(b.Endpoints, Endpoint{Host: h, Port: 8080})
	}
	return b
}

func sample() Gateway {
	return Gateway{
		Name: "edge",
		Listeners: []Listener{{
			Name: "http",
			Port: 8080,
			Routes: []Route{
				{Name: "root", PathPrefix: "/", Backend: backend("web", "10.0.0.1", "10.0.0.2")},
				{Name: "api", Hostnames: []string{"shop.example.com"}, PathPrefix: "/api", Backend: backend("api", "api.internal")},
				{Name: "api-admin", Hostnames: []string{"shop.example.com"}, PathPrefix: "/api/admin", Backend: backend("admin", "10.0.0.9")},
			},
		}},
	}
}

func hcmOf(t *testing.T, g Gateway) *hcmv3.HttpConnectionManager {
	t.Helper()
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Listeners) != 1 {
		t.Fatalf("%d listeners", len(res.Listeners))
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := res.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	// Every virtual host starts with the protocol guards; the tests below
	// look at the routes after them.
	for _, vh := range hcm.GetRouteConfig().GetVirtualHosts() {
		// The catch-all answers alone, without guards (catchAll).
		if vh.Name == welcomeRoute || vh.Name == noSiteRoute {
			continue
		}
		if len(vh.Routes) < 4 || vh.Routes[0].Name != "mxwaf-guard-bad-authority" || vh.Routes[1].Name != "mxwaf-guard-method" ||
			vh.Routes[2].Name != "mxwaf-guard-repeated-host" || vh.Routes[3].Name != "mxwaf-guard-repeated-content-type" {
			t.Fatalf("virtual host %s does not start with the guards", vh.Name)
		}
		vh.Routes = vh.Routes[4:]
	}
	return hcm
}

// One test per protection: each of these is off or permissive in Envoy
// unless configured, and each has to hold for a gateway that sets nothing.

func TestDefaultNormalizesPath(t *testing.T) {
	if v := hcmOf(t, sample()).NormalizePath; v == nil || !v.Value {
		t.Errorf("normalize_path = %v, want explicitly true", v)
	}
}

func TestDefaultMergesSlashes(t *testing.T) {
	if !hcmOf(t, sample()).MergeSlashes {
		t.Error("merge_slashes is off")
	}
}

func TestDefaultRejectsEscapedSlashes(t *testing.T) {
	if a := hcmOf(t, sample()).PathWithEscapedSlashesAction; a != hcmv3.HttpConnectionManager_REJECT_REQUEST {
		t.Errorf("path_with_escaped_slashes_action = %v", a)
	}
}

func TestDefaultRejectsUnderscoreHeaders(t *testing.T) {
	if a := hcmOf(t, sample()).CommonHttpProtocolOptions.HeadersWithUnderscoresAction; a != corev3.HttpProtocolOptions_REJECT_REQUEST {
		t.Errorf("headers_with_underscores_action = %v", a)
	}
}

func TestClientAddressComesFromTheConnection(t *testing.T) {
	hcm := hcmOf(t, sample())
	if v := hcm.UseRemoteAddress; v == nil || !v.Value {
		t.Errorf("use_remote_address = %v, want explicitly true", v)
	}
	if hcm.XffNumTrustedHops != 0 {
		t.Errorf("xff_num_trusted_hops = %d, want 0", hcm.XffNumTrustedHops)
	}

	if len(hcm.OriginalIpDetectionExtensions) != 0 {
		t.Errorf("original_ip_detection_extensions = %v", hcm.OriginalIpDetectionExtensions)
	}

	// Behind proxies the header is believed only from their addresses, and
	// use_remote_address must be unset: Envoy refuses both together.
	g := sample()
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}
	hcm = hcmOf(t, g)
	if hcm.UseRemoteAddress != nil || hcm.XffNumTrustedHops != 0 || len(hcm.OriginalIpDetectionExtensions) != 1 {
		t.Fatalf("hcm %v %d %v", hcm.UseRemoteAddress, hcm.XffNumTrustedHops, hcm.OriginalIpDetectionExtensions)
	}
	xff := &xffv3.XffConfig{}
	if err := hcm.OriginalIpDetectionExtensions[0].TypedConfig.UnmarshalTo(xff); err != nil {
		t.Fatal(err)
	}
	cidrs := xff.GetXffTrustedCidrs().GetCidrs()
	if xff.XffNumTrustedHops != 0 || len(cidrs) != 2 || cidrs[0].AddressPrefix != "10.0.0.0" || cidrs[0].PrefixLen.GetValue() != 8 ||
		cidrs[1].AddressPrefix != "2001:db8::" || xff.SkipXffAppend == nil || xff.SkipXffAppend.Value {
		t.Errorf("xff %v", xff)
	}
}

func TestHeaderLimitsAreExplicit(t *testing.T) {
	hcm := hcmOf(t, sample())
	if v := hcm.MaxRequestHeadersKb; v == nil || v.Value != 60 {
		t.Errorf("max_request_headers_kb = %v", v)
	}
	if v := hcm.CommonHttpProtocolOptions.MaxHeadersCount; v == nil || v.Value != 100 {
		t.Errorf("max_headers_count = %v", v)
	}
}

// Request smuggling: nothing in the model can turn these on, whatever the
// settings.
func TestAmbiguousFramingCannotBeEnabled(t *testing.T) {
	loose := sample()
	loose.Settings = policy.GatewaySettings{
		NormalizePath: policy.Off, MergeSlashes: policy.Off,
		EscapedSlashes: policy.EscapedSlashKeep, UnderscoreHeaders: policy.UnderscoreAllow,
	}
	for name, g := range map[string]Gateway{"default": sample(), "everything relaxed": loose} {
		h1 := hcmOf(t, g).HttpProtocolOptions
		if h1 == nil {
			t.Fatalf("%s: http_protocol_options missing", name)
		}
		if h1.AllowChunkedLength || h1.AcceptHttp_10 || h1.GetAllowAbsoluteUrl() == nil || h1.GetAllowAbsoluteUrl().Value {
			t.Errorf("%s: %v", name, h1)
		}
	}
}

func TestRelaxationsAreHonouredExactly(t *testing.T) {
	g := sample()
	g.Settings = policy.GatewaySettings{
		NormalizePath: policy.Off, MergeSlashes: policy.Off,
		EscapedSlashes: policy.EscapedSlashKeep, UnderscoreHeaders: policy.UnderscoreDropHeader,
	}
	hcm := hcmOf(t, g)
	if v := hcm.NormalizePath; v == nil || v.Value {
		t.Errorf("normalize_path = %v, want explicitly false", v)
	}
	if hcm.MergeSlashes {
		t.Error("merge_slashes on")
	}
	if hcm.PathWithEscapedSlashesAction != hcmv3.HttpConnectionManager_KEEP_UNCHANGED {
		t.Errorf("escaped slashes %v", hcm.PathWithEscapedSlashesAction)
	}
	if a := hcm.CommonHttpProtocolOptions.HeadersWithUnderscoresAction; a != corev3.HttpProtocolOptions_DROP_HEADER {
		t.Errorf("underscore headers %v", a)
	}
	if len(g.Settings.Relaxations()) != 3 {
		t.Errorf("relaxations %v, want the three weakened fields", g.Settings.Relaxations())
	}
}

func TestSettingsOutOfRangeAreRefused(t *testing.T) {
	for _, s := range []policy.GatewaySettings{{NormalizePath: 7}, {MergeSlashes: 7}, {EscapedSlashes: 7}, {UnderscoreHeaders: 7}} {
		g := sample()
		g.Settings = s
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%+v: %v, %v", s, res, err)
		}
	}
}

// "/api" must not capture "/apix", and the longer prefix must be tried first.
func TestRoutesMatchWholeSegmentsLongestFirst(t *testing.T) {
	rc := hcmOf(t, sample()).GetRouteConfig()
	if len(rc.VirtualHosts) != 2 || rc.VirtualHosts[0].Name != "*" || rc.VirtualHosts[1].Name != "shop.example.com" {
		t.Fatalf("virtual hosts %v", rc.VirtualHosts)
	}
	any := rc.VirtualHosts[0].Routes
	if len(any) != 1 || any[0].Match.GetPrefix() != "/" || any[0].GetRoute().GetCluster() != "edge/web" {
		t.Errorf("catch-all host: %v", any)
	}
	shop := rc.VirtualHosts[1].Routes
	if len(shop) != 3 {
		t.Fatalf("shop routes %v", shop)
	}
	if shop[0].Match.GetPathSeparatedPrefix() != "/api/admin" || shop[0].GetRoute().GetCluster() != "edge/admin" {
		t.Errorf("first route %v", shop[0])
	}
	if shop[1].Match.GetPathSeparatedPrefix() != "/api" || shop[1].GetRoute().GetCluster() != "edge/api" {
		t.Errorf("second route %v", shop[1])
	}
	// The any-host route comes last, so "/other" on this host is served
	// instead of answered with 404.
	if shop[2].Name != "root" || shop[2].Match.GetPrefix() != "/" {
		t.Errorf("third route %v", shop[2])
	}
	for _, r := range shop[:2] {
		if r.Match.GetPrefix() != "" {
			t.Errorf("route %s uses a plain prefix match", r.Name)
		}
	}
}

// A more specific host outranks a longer path on a less specific one, and a
// wildcard covers subdomains only.
func TestHostSpecificityOutranksPathLength(t *testing.T) {
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		{Name: "any-deep", PathPrefix: "/a/b/c", Backend: backend("any", "10.0.0.1")},
		{Name: "wild", Hostnames: []string{"*.example.com"}, PathPrefix: "/a/b", Backend: backend("wild", "10.0.0.2")},
		{Name: "exact", Hostnames: []string{"shop.example.com"}, PathPrefix: "/a", Backend: backend("exact", "10.0.0.3")},
		{Name: "apex", Hostnames: []string{"example.com"}, PathPrefix: "/", Backend: backend("apex", "10.0.0.4")},
	}}}}
	got := map[string][]string{}
	for _, vh := range hcmOf(t, g).GetRouteConfig().VirtualHosts {
		for _, r := range vh.Routes {
			got[vh.Name] = append(got[vh.Name], r.Name)
		}
	}
	want := map[string][]string{
		"*":                {"any-deep"},
		"*.example.com":    {"wild", "any-deep"},
		"shop.example.com": {"exact", "wild", "any-deep"},
		"example.com":      {"apex", "any-deep"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes per host %v, want %v", got, want)
	}
}

// "Host: shop.example.com:1" and "shop.example.com." must still be the shop.
// A route that covers a domain through two of its patterns appears once.
func TestRouteIsListedOncePerVirtualHost(t *testing.T) {
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		{Name: "both", Hostnames: []string{"*", "shop.example.com", "*.example.com"}, PathPrefix: "/", Backend: backend("b", "10.0.0.1")},
	}}}}
	for _, vh := range hcmOf(t, g).GetRouteConfig().VirtualHosts {
		if len(vh.Routes) != 1 {
			t.Errorf("%s: %d routes", vh.Name, len(vh.Routes))
		}
	}
}

// A reserved hostname is out of reach of the route's broader patterns, has a
// virtual host of its own, and can still be served by a route that names it.
func TestExcludedHostnames(t *testing.T) {
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		{Name: "any", PathPrefix: "/", Backend: backend("any", "10.0.0.1"), ExcludeHostnames: []string{"admin.example.com", "*.internal.example.com"}},
		{Name: "wild", Hostnames: []string{"*.example.com"}, PathPrefix: "/w", Backend: backend("wild", "10.0.0.2"), ExcludeHostnames: []string{"admin.example.com"}},
		{Name: "admin", Hostnames: []string{"admin.example.com"}, PathPrefix: "/", Backend: backend("admin", "10.0.0.3")},
		{Name: "db", Hostnames: []string{"db.internal.example.com"}, PathPrefix: "/", Backend: backend("db", "10.0.0.4")},
	}}}}
	got := map[string][]string{}
	for _, vh := range hcmOf(t, g).GetRouteConfig().VirtualHosts {
		got[vh.Name] = []string{}
		for _, r := range vh.Routes {
			got[vh.Name] = append(got[vh.Name], r.Name)
		}
	}
	want := map[string][]string{
		"*":                       {"any"},
		"*.example.com":           {"wild", "any"},
		"admin.example.com":       {"admin"},
		"*.internal.example.com":  {"wild"},
		"db.internal.example.com": {"db", "wild"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes per host %v, want %v", got, want)
	}
}

// Gateway API: the port in Host is not matched on and reaches the backend as
// sent, the listener's own included (the conformance test
// HTTPRouteListenerPortMatching expects it); redirects account for it, see
// redirectAction. Every route table ignores it.
func TestHostHeaderPortIsIgnoredForMatching(t *testing.T) {
	g := sample()
	second := g.Listeners[0]
	second.Name, second.Port = "alt", 8081
	g.Listeners = append(g.Listeners, second)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Listeners) != 2 || len(res.Routes) != 2 {
		t.Fatalf("%d listeners, %d route tables", len(res.Listeners), len(res.Routes))
	}
	for _, l := range res.Listeners {
		for _, fc := range l.FilterChains {
			hcm := chainHCM(t, fc)
			if hcm.StripMatchingHostPort {
				t.Errorf("%s: strip_matching_host_port is on", l.Name)
			}
			if hcm.GetStripAnyHostPort() {
				t.Errorf("%s: strip_any_host_port is on", l.Name)
			}
			if !hcm.StripTrailingHostDot {
				t.Errorf("%s: strip_trailing_host_dot is off", l.Name)
			}
		}
	}
	for _, rc := range res.Routes {
		if !rc.IgnorePortInHostMatching {
			t.Errorf("route table %s: ignore_port_in_host_matching is off", rc.Name)
		}
	}
	// The static form inlines the same table.
	if !hcmOf(t, sample()).GetRouteConfig().GetIgnorePortInHostMatching() {
		t.Error("static route table: ignore_port_in_host_matching is off")
	}
}

func TestHTTP2StreamsAreLimited(t *testing.T) {
	if v := hcmOf(t, sample()).Http2ProtocolOptions.GetMaxConcurrentStreams(); v == nil || v.Value != 100 {
		t.Errorf("max_concurrent_streams = %v", v)
	}
}

// Envoy ignores the path and header settings above when a header validator
// is configured, so none may ever be.
func TestNoHeaderValidatorOverride(t *testing.T) {
	if c := hcmOf(t, sample()).TypedHeaderValidationConfig; c != nil {
		t.Errorf("typed_header_validation_config is set: %v", c)
	}
}

func TestLoopbackBackendNeedsExplicitPermission(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "localhost", "admin.localhost"} {
		g := sample()
		g.Listeners[0].Routes[0].Backend = backend("web", host)
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s accepted without permission: %v", host, err)
		}
		g.AllowLoopbackBackends = true
		if _, err := Generate(g); err != nil {
			t.Errorf("%s refused with permission: %v", host, err)
		}
	}
	// The permission covers loopback only.
	g := sample()
	g.AllowLoopbackBackends = true
	g.Listeners[0].Routes[0].Backend = backend("web", "169.254.169.254")
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("metadata address accepted: %v", err)
	}
}

func TestSameAddressInTwoSpellingsIsOneEndpoint(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[0].Backend = backend("web", "::ffff:10.0.0.1", "10.0.0.1", "2001:DB8::1", "2001:db8:0::1")
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		if c.Name == "edge/web" {
			if n := len(c.LoadAssignment.Endpoints[0].LbEndpoints); n != 2 {
				t.Errorf("%d endpoints, want 2", n)
			}
		}
	}
}

// Backends of two gateways may share a name without sharing a cluster.
func TestClusterNamesCarryTheGateway(t *testing.T) {
	a, b := sample(), sample()
	b.Name = "internal"
	ra, _ := Generate(a)
	rb, _ := Generate(b)
	for i := range ra.Clusters {
		if ra.Clusters[i].Name == rb.Clusters[i].Name {
			t.Errorf("cluster name %s shared by two gateways", ra.Clusters[i].Name)
		}
	}
}

// A hostile configuration must not be able to produce an error report of
// unbounded size.
func TestProblemReportIsBounded(t *testing.T) {
	g := sample()
	for i := range 5000 {
		g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{
			Name:       "r" + strconv.Itoa(i),
			PathPrefix: "bad\npath" + strings.Repeat("x", 500),
			Hostnames:  []string{"BAD" + strings.Repeat("y", 500)},
			Backend:    Backend{Name: "b" + strconv.Itoa(i), Endpoints: []Endpoint{{Host: "0.0.0.0", Port: 0}}},
		})
	}
	problems := g.Validate()
	if len(problems) != maxProblems+1 || problems[maxProblems] != "further problems omitted" {
		t.Errorf("%d problems reported", len(problems))
	}
	_, err := Generate(g)
	if !errors.Is(err, ErrInvalid) || len(err.Error()) > 32<<10 {
		t.Errorf("error of %d bytes", len(err.Error()))
	}
}

func TestClusters(t *testing.T) {
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Clusters) != 3 {
		t.Fatalf("%d clusters", len(res.Clusters))
	}
	byName := map[string]*clusterv3.Cluster{}
	for _, c := range res.Clusters {
		byName[c.Name] = c
	}
	web, api := byName["edge/web"], byName["edge/api"]
	if web == nil || api == nil {
		t.Fatalf("clusters %v", byName)
	}
	// Addresses come over EDS, apart from the cluster; names stay inline,
	// for the proxy's resolver.
	if web.GetType() != clusterv3.Cluster_EDS || web.LoadAssignment != nil || web.GetEdsClusterConfig().GetServiceName() != "edge/web" {
		t.Errorf("web: %v", web)
	}
	if len(res.Endpoints) != 2 || res.Endpoints[1].ClusterName != "edge/web" || len(res.Endpoints[1].Endpoints[0].LbEndpoints) != 2 {
		t.Errorf("endpoints: %v", res.Endpoints)
	}
	if api.GetType() != clusterv3.Cluster_STRICT_DNS || api.LoadAssignment == nil || api.EdsClusterConfig != nil {
		t.Errorf("api: %v", api.GetType())
	}
	for _, c := range res.Clusters {
		if c.ConnectTimeout.AsDuration() != connectTimeout {
			t.Errorf("%s: connect timeout %v", c.Name, c.ConnectTimeout)
		}
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	a := sample()
	b := sample()
	r := b.Listeners[0].Routes
	r[0], r[2] = r[2], r[0]
	e := r[2].Backend.Endpoints
	e[0], e[1] = e[1], e[0]

	ra, err := Generate(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := Generate(b)
	if err != nil {
		t.Fatal(err)
	}
	opts := proto.MarshalOptions{Deterministic: true}
	for i := range ra.Listeners {
		x, _ := opts.Marshal(ra.Listeners[i])
		y, _ := opts.Marshal(rb.Listeners[i])
		if string(x) != string(y) {
			t.Errorf("listener %d differs with input order", i)
		}
	}
	for i := range ra.Clusters {
		x, _ := opts.Marshal(ra.Clusters[i])
		y, _ := opts.Marshal(rb.Clusters[i])
		if string(x) != string(y) {
			t.Errorf("cluster %s differs with input order", ra.Clusters[i].Name)
		}
	}
}

// A Gateway whose TLS or TCP listeners have no routes yet has nothing to
// listen on; it is served all the same, with no listeners, so that its
// status can say Programmed.
func TestGatewayWithoutListeners(t *testing.T) {
	g := sample()
	g.Listeners = nil
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Listeners) != 0 || len(res.Routes) != 0 {
		t.Errorf("%d listeners, %d route tables", len(res.Listeners), len(res.Routes))
	}
	if _, err := res.Static(); err != nil {
		t.Error(err)
	}
}

func TestInvalidGatewayYieldsNothing(t *testing.T) {
	mutate := func(f func(*Gateway)) Gateway {
		g := sample()
		f(&g)
		return g
	}
	route := func(g *Gateway) *Route { return &g.Listeners[0].Routes[1] }
	long := strings.Repeat("a", 2000)
	cases := map[string]Gateway{
		"gateway name":              mutate(func(g *Gateway) { g.Name = "Edge\n" }),
		"port zero":                 mutate(func(g *Gateway) { g.Listeners[0].Port = 0 }),
		"port too large":            mutate(func(g *Gateway) { g.Listeners[0].Port = 70000 }),
		"duplicate port":            mutate(func(g *Gateway) { g.Listeners = append(g.Listeners, Listener{Name: "other", Port: 8080}) }),
		"duplicate listener":        mutate(func(g *Gateway) { g.Listeners = append(g.Listeners, Listener{Name: "http", Port: 8081}) }),
		"host bits in proxy range":  mutate(func(g *Gateway) { g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")} }),
		"proxy range of everything": mutate(func(g *Gateway) { g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("::/0")} }),
		"relative path":             mutate(func(g *Gateway) { route(g).PathPrefix = "api" }),
		"empty path":                mutate(func(g *Gateway) { route(g).PathPrefix = "" }),
		"dot segment":               mutate(func(g *Gateway) { route(g).PathPrefix = "/a/../admin" }),
		"double slash":              mutate(func(g *Gateway) { route(g).PathPrefix = "/a//b" }),
		"trailing slash":            mutate(func(g *Gateway) { route(g).PathPrefix = "/api/" }),
		"escaped path":              mutate(func(g *Gateway) { route(g).PathPrefix = "/a%2Fb" }),
		"query in path":             mutate(func(g *Gateway) { route(g).PathPrefix = "/a?b" }),
		"control char in path":      mutate(func(g *Gateway) { route(g).PathPrefix = "/a\nb" }),
		"long path":                 mutate(func(g *Gateway) { route(g).PathPrefix = "/" + long }),
		"hostname with scheme":      mutate(func(g *Gateway) { route(g).Hostnames = []string{"http://x"} }),
		"bare wildcard label":       mutate(func(g *Gateway) { route(g).Hostnames = []string{"*."} }),
		"wildcard in the middle":    mutate(func(g *Gateway) { route(g).Hostnames = []string{"a.*.com"} }),
		"same host and prefix":      mutate(func(g *Gateway) { g.Listeners[0].Routes[2].PathPrefix = "/api" }),
		"duplicate route name":      mutate(func(g *Gateway) { g.Listeners[0].Routes[2].Name = "api" }),
		"no endpoints":              mutate(func(g *Gateway) { route(g).Backend.Endpoints = nil }),
		"endpoint port":             mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Port = 0 }),
		"metadata address":          mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "169.254.169.254" }),
		"mapped metadata address":   mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "::ffff:169.254.169.254" }),
		"ipv6 link-local":           mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "fe80::1" }),
		"unspecified address":       mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "0.0.0.0" }),
		"zoned address":             mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "fe80::1%eth0" }),
		"hex dotted address":        mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "0xa9.0xfe.0xa9.0xfe" }),
		"short loopback":            mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "127.1" }),
		"numeric last label":        mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "api.internal.7" }),
		"ipv4-compatible ipv6":      mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "::a9fe:a9fe" }),
		"nat64 address":             mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "64:ff9b::a9fe:a9fe" }),
		"too many hostnames":        mutate(func(g *Gateway) { route(g).Hostnames = make([]string, maxHostnames+1) }),
		"decimal address":           mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "2852039166" }),
		"short dotted address":      mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "169.254.43518" }),
		"host with port":            mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "api.internal:80" }),
		"host with path":            mutate(func(g *Gateway) { route(g).Backend.Endpoints[0].Host = "api.internal/x" }),
		"backend redefined": mutate(func(g *Gateway) {
			g.Listeners[0].Routes[2].Backend = backend("api", "10.9.9.9")
		}),
	}
	for name, g := range cases {
		res, err := Generate(g)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
		if res != nil {
			t.Errorf("%s: configuration returned alongside the error", name)
		}
		if err != nil && (len(err.Error()) > 4096 || strings.Contains(err.Error(), "\n")) {
			t.Errorf("%s: error message unbounded or unescaped (%d bytes)", name, len(err.Error()))
		}
	}
}

func TestSharedBackendBecomesOneCluster(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[2].Backend = backend("api", "api.internal")
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Clusters) != 2 {
		t.Errorf("%d clusters, want 2", len(res.Clusters))
	}
}

func TestPatternsCovering(t *testing.T) {
	cases := map[string][]string{
		"*":               {"*"},
		"com":             {"com", "*"},
		"example.com":     {"example.com", "*.com", "*"},
		"x.a.example.com": {"x.a.example.com", "*.a.example.com", "*.example.com", "*.com", "*"},
		"*.example.com":   {"*.example.com", "*.com", "*"},
		"*.a.example.com": {"*.a.example.com", "*.example.com", "*.com", "*"},
		"*.com":           {"*.com", "*"},
	}
	for d, want := range cases {
		if got := patternsCovering(d); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", d, got, want)
		}
		// The list must agree with hostCovers, which defines coverage.
		for _, p := range []string{"*", "*.com", "*.example.com", "*.a.example.com", "*.x.a.example.com", "example.com", "x.a.example.com", "com", "*.org"} {
			_, covers := hostCovers(p, d)
			if covers != slices.Contains(want, p) {
				t.Errorf("%s: pattern %s: hostCovers=%v, listed=%v", d, p, covers, slices.Contains(want, p))
			}
		}
	}
}

// The route table is bounded however it is filled: by exact hostnames as
// much as by wildcard routes.
func TestRouteTableSizeIsBounded(t *testing.T) {
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080}}}
	for i := range 4000 {
		var hosts []string
		for j := range 64 {
			hosts = append(hosts, "h"+strconv.Itoa((i*64+j)%2000)+".example.com")
		}
		g.Listeners[0].Routes = append(g.Listeners[0].Routes, Route{
			Name: "r" + strconv.Itoa(i), Hostnames: hosts, PathPrefix: "/p" + strconv.Itoa(i), Backend: backend("b", "10.0.0.1"),
		})
	}
	if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
		t.Errorf("a route table of 256000 entries was accepted: %v", err)
	}
	g.Listeners[0].Routes = g.Listeners[0].Routes[:3000]
	if _, err := Generate(g); err != nil {
		t.Errorf("192000 entries refused: %v", err)
	}
}

// An unavailable route answers by itself and keeps its place in the order,
// so its requests neither reach a backend nor fall through to "/".
func TestUnavailableRouteAnswers503InPlace(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[2].Unavailable = true // api-admin, "/api/admin"
	rc := hcmOf(t, g).GetRouteConfig()
	shop := rc.VirtualHosts[1].Routes
	if shop[0].Name != "api-admin" || shop[0].GetDirectResponse().GetStatus() != 503 || shop[0].GetRoute() != nil {
		t.Errorf("first route %v", shop[0])
	}
	if shop[1].GetRoute().GetCluster() != "edge/api" || shop[2].GetRoute().GetCluster() != "edge/web" {
		t.Errorf("the other routes changed: %v", shop[1:])
	}
}

// With the WAF filter on, a route without its own configuration would have
// every request refused by the module; the generator refuses it first.
func TestWAFConfigurationIsAllOrNothing(t *testing.T) {
	route := "version 1\nmode observe\n"
	withWAF := func() Gateway {
		g := sample()
		g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
		for i := range g.Listeners[0].Routes {
			g.Listeners[0].Routes[i].WAFConfig = route
		}
		return g
	}
	if _, err := Generate(withWAF()); err != nil {
		t.Fatalf("complete configuration refused: %v", err)
	}
	cases := map[string]func(*Gateway){
		"route without configuration":       func(g *Gateway) { g.Listeners[0].Routes[1].WAFConfig = "" },
		"route configuration but no filter": func(g *Gateway) { g.WAF = nil },
		"no version line":                   func(g *Gateway) { g.WAF.Config = "rules /etc/x\n" },
		"control character":                 func(g *Gateway) { g.Listeners[0].Routes[0].WAFConfig = "version 1\nmode\tblock\n" },
		"non-ASCII":                         func(g *Gateway) { g.Listeners[0].Routes[0].WAFConfig = "version 1\nmode blöck\n" },
		"oversized":                         func(g *Gateway) { g.WAF.Config = "version 1\n" + strings.Repeat("x", 70000) },
	}
	for name, mutate := range cases {
		g := withWAF()
		mutate(&g)
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unavailable route answers before the filter and needs none.
	g := withWAF()
	g.Listeners[0].Routes[1].WAFConfig, g.Listeners[0].Routes[1].Unavailable = "", true
	if _, err := Generate(g); err != nil {
		t.Errorf("unavailable route without configuration: %v", err)
	}
}

// The guards answer before any route, whatever the WAF mode.
func TestProtocolGuards(t *testing.T) {
	listenerHCM := func(t *testing.T, g Gateway) *hcmv3.HttpConnectionManager {
		t.Helper()
		res, err := generateStatic(g)
		if err != nil {
			t.Fatal(err)
		}
		hcm := &hcmv3.HttpConnectionManager{}
		if err := res.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		return hcm
	}
	g := sample()
	for _, vh := range listenerHCM(t, g).GetRouteConfig().VirtualHosts {
		authority, method, host, ct := vh.Routes[0], vh.Routes[1], vh.Routes[2], vh.Routes[3]
		if a := authority.Match.Headers[0]; a.Name != ":authority" || !a.InvertMatch || a.GetStringMatch().GetSafeRegex().GetRegex() != authorityPattern ||
			authority.GetDirectResponse().GetStatus() != 400 || authority.GetDirectResponse().GetBody().GetInlineString() == "" ||
			authority.Match.GetPrefix() != "/" {
			t.Errorf("%s: authority guard %v", vh.Name, authority)
		}
		m := method.Match.Headers[0]
		if m.Name != ":method" || !m.InvertMatch || m.GetStringMatch().GetSafeRegex().GetRegex() != "^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$" ||
			method.GetDirectResponse().GetStatus() != 405 {
			t.Errorf("%s: method guard %v", vh.Name, method)
		}
		if len(method.ResponseHeadersToAdd) != 1 || method.ResponseHeadersToAdd[0].Header.Key != "allow" ||
			method.ResponseHeadersToAdd[0].Header.Value != "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS" {
			t.Errorf("%s: 405 without the Allow header: %v", vh.Name, method.ResponseHeadersToAdd)
		}
		if h := host.Match.Headers[0]; h.Name != ":authority" || h.GetStringMatch().GetContains() != "," || host.GetDirectResponse().GetStatus() != 400 {
			t.Errorf("%s: host guard %v", vh.Name, host)
		}
		if h := ct.Match.Headers[0]; h.Name != "content-type" || h.GetStringMatch().GetContains() != "," || ct.GetDirectResponse().GetStatus() != 400 {
			t.Errorf("%s: content-type guard %v", vh.Name, ct)
		}
		// No guard may match on "host": Envoy reads it as the authority, so
		// it would match every request (measured: all traffic refused).
		for _, r := range vh.Routes[:4] {
			for _, h := range r.Match.Headers {
				if strings.EqualFold(h.Name, "host") {
					t.Errorf("%s: guard %s matches on host", vh.Name, r.Name)
				}
			}
		}
		if len(method.TypedPerFilterConfig) != 0 {
			t.Errorf("%s: without the WAF filter the guards carry no filter configuration", vh.Name)
		}
	}
	// With the WAF filter on, it is switched off on the guards of every
	// virtual host, reserved and wildcard ones included.
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode observe\n"
	}
	g.Listeners[0].Routes[0].ExcludeHostnames = []string{"admin.example.com"}
	vhs := listenerHCM(t, g).GetRouteConfig().VirtualHosts
	if len(vhs) < 3 {
		t.Fatalf("%d virtual hosts", len(vhs))
	}
	for _, vh := range vhs {
		for _, r := range vh.Routes[:4] {
			off := &routev3.FilterConfig{}
			if err := r.TypedPerFilterConfig["mxwaf"].UnmarshalTo(off); err != nil || !off.Disabled {
				t.Errorf("%s/%s: the WAF filter is not off: %v", vh.Name, r.Name, err)
			}
		}
	}
}

// The authority guard is the first route of every virtual host: the
// any-host one, reserved ones and named ones, ahead of the challenge route.
func TestAuthorityGuardComesFirst(t *testing.T) {
	g := wafSample()
	g.Listeners[0].Routes[0].ExcludeHostnames = []string{"admin.example.com"}
	g = challenging(g)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			seen[vh.Name] = true
			if len(vh.Routes) < 5 || vh.Routes[0].Name != "mxwaf-guard-bad-authority" {
				t.Fatalf("%s: first route is not the authority guard", vh.Name)
			}
			if vh.Routes[4].Name != ".mxwaf-challenge" {
				t.Errorf("%s: the challenge route is not right after the guards: %s", vh.Name, vh.Routes[4].Name)
			}
		}
	}
	for _, want := range []string{"*", "admin.example.com", "shop.example.com"} {
		if !seen[want] {
			t.Errorf("no virtual host %s", want)
		}
	}
}

// The pattern under Go's regexp, which has RE2's semantics; what Envoy does
// with these authorities when unguarded was measured on Envoy 1.39.4 (they
// select the named virtual host and are forwarded as sent) and is recorded
// in the design notes.
func TestAuthorityPattern(t *testing.T) {
	re := regexp.MustCompile(authorityPattern)
	for _, bad := range []string{
		"a.example:@evil.example", "a.example:443@evil.example", "a.example:abc",
		"a.example:18080@evil.example", "a.example,evil.example",
		"a.example:", "a.example:123456", "a.example/x", `a.example\x`, "user@a.example",
		"[::1]x", "[::1]:", "::1", "[a.example]:80",
		// Through to a wildcard virtual host under a forbidden-character list.
		"evil.com?.example.com", "evil.com#.example.com", "evil.com;.example.com",
		"a b.example.com", "\tx.example.com", "é.example.com", "a%40b.example.com",
		":8080", "", "[fe80::1%25eth0]:80",
		// Empty labels, and a dot left after Envoy's strip of one
		// (TestAuthorityGuardAfterTrailingDot).
		"a.example.", "a.example..", ".a.example", "a..example", "a.example.:8080", "a.example..:8080", ".", ".:80",
	} {
		if re.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	// 99999 passes: only the shape of the port is checked.
	for _, good := range []string{"a.example", "a.example:8080", "[::1]:8080", "[::1]", "10.0.0.1:80", "a_b-c.example", "a.example:99999", "a-.b_", "localhost"} {
		if !re.MatchString(good) {
			t.Errorf("%q refused", good)
		}
	}
}

// The guard only matches bad authorities: for good ones the user's routes
// keep their order and are picked as before.
func TestAuthorityGuardLeavesPrecedenceAlone(t *testing.T) {
	re := regexp.MustCompile(authorityPattern)
	without := func(vhs []*routev3.VirtualHost) map[string][]string {
		out := map[string][]string{}
		for _, vh := range vhs {
			for _, r := range vh.Routes {
				if !strings.HasPrefix(r.Name, guardPrefix) {
					out[vh.Name] = append(out[vh.Name], r.Name)
				}
			}
		}
		return out
	}
	vhs := hcmOf(t, sample()).GetRouteConfig().GetVirtualHosts()
	want := map[string][]string{"*": {"root"}, "shop.example.com": {"api-admin", "api", "root"}}
	if got := without(vhs); !reflect.DeepEqual(got, want) {
		t.Errorf("user routes %v, want %v", got, want)
	}
	for _, host := range []string{"shop.example.com", "shop.example.com:8080", "shop.example.com:1", "10.0.0.1:80", "[::1]:8080"} {
		if !re.MatchString(host) {
			t.Errorf("the guard would answer %q", host)
		}
	}
}

// Envoy removes one trailing dot from Host before routing
// (strip_trailing_host_dot), so the guard sees what is left: a client's
// single trailing dot passes, two or more, an empty label or a leading dot
// are refused rather than fall to the any-host virtual host (measured on
// Envoy 1.39.4: they did, unguarded). Envoy's strip is modelled here.
func TestAuthorityGuardAfterTrailingDot(t *testing.T) {
	re := regexp.MustCompile(authorityPattern)
	strip := func(host string) string {
		if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") && host[i-1] == '.' {
			return host[:i-1] + host[i:]
		}
		return strings.TrimSuffix(host, ".")
	}
	for host, want := range map[string]bool{
		"shop.example.com":        true,
		"shop.example.com.":       true,
		"shop.example.com.:8080":  true,
		"shop.example.com..":      false,
		"shop.example.com...":     false,
		"shop.example.com..:8080": false,
		"shop..example.com":       false,
		".shop.example.com":       false,
		"a.example..:8080":        false,
		".":                       false,
		"..":                      false,
	} {
		if got := re.MatchString(strip(host)); got != want {
			t.Errorf("client Host %q (guard sees %q): accepted %v, want %v", host, strip(host), got, want)
		}
	}
}

// On wildcard and any-host virtual hosts a redirect with neither a hostname
// nor a port to write gets a twin for authorities with a port, just before
// it: the same entry and name, its matchers and per-filter configuration,
// plus the :authority matcher, and the target's default port written out.
// Nowhere else: exact virtual hosts write the hostname, and a written port
// or hostname leaves nothing of the client's in Location.
func TestRedirectTwinForHostPort(t *testing.T) {
	https := func() *Redirect { return &Redirect{Scheme: "https", Status: 301} }
	waf := "version 1\nmode observe\n"
	access := &Access{Allow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	g := Gateway{Name: "edge", WAF: &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}, Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		{Name: "wild", Hostnames: []string{"*.example.com"}, PathPrefix: "/w", Method: "GET", Headers: []ValueMatch{{"x-a", "1"}}, Query: []ValueMatch{{"q", "1"}},
			Redirect: https(), WAFConfig: waf, Access: access},
		{Name: "any", PathExact: "/any", Redirect: https(), WAFConfig: waf},
		{Name: "plain", PathPrefix: "/plain", Redirect: &Redirect{Scheme: "http", Status: 302}, WAFConfig: waf},
		{Name: "exact", Hostnames: []string{"a.example.com"}, PathPrefix: "/e", Redirect: https(), WAFConfig: waf},
		{Name: "named", Hostnames: []string{"*.example.com"}, PathPrefix: "/n", Redirect: &Redirect{Scheme: "https", Hostname: "h.example.org", Status: 301}, WAFConfig: waf},
		{Name: "port", Hostnames: []string{"*.example.com"}, PathPrefix: "/p", Redirect: &Redirect{Scheme: "https", Port: 8443, Status: 301}, WAFConfig: waf},
		{Name: "listener", PathPrefix: "/l", Redirect: &Redirect{Status: 301}, WAFConfig: waf},
	}}}}
	twins := map[string]uint32{}
	order := map[string][]string{}
	for _, vh := range hcmOf(t, g).GetRouteConfig().GetVirtualHosts() {
		for i, e := range vh.Routes {
			order[vh.Name] = append(order[vh.Name], e.Name)
			last := len(e.Match.Headers) - 1
			if last < 0 || e.Match.Headers[last].Name != ":authority" {
				continue
			}
			a := e.Match.Headers[last]
			if a.InvertMatch || a.GetStringMatch().GetSafeRegex().GetRegex() != hostPortPattern {
				t.Errorf("%s %s: authority matcher %v", vh.Name, e.Name, a)
			}
			if i+1 >= len(vh.Routes) || vh.Routes[i+1].Name != e.Name {
				t.Fatalf("%s %s: the twin is not right before its entry", vh.Name, e.Name)
			}
			twins[vh.Name+" "+e.Name] = e.GetRedirect().GetPortRedirect()
			// Apart from the matcher and the port, the twin is the entry.
			c := proto.Clone(e).(*routev3.Route)
			c.Match.Headers = c.Match.Headers[:last]
			c.GetRedirect().PortRedirect = 0
			if !proto.Equal(c, vh.Routes[i+1]) {
				t.Errorf("%s %s: twin differs\n twin %v\nentry %v", vh.Name, e.Name, e, vh.Routes[i+1])
			}
			if e.TypedPerFilterConfig[wafFilterName] == nil {
				t.Errorf("%s %s: the WAF is off on the twin", vh.Name, e.Name)
			}
			if e.Name == "wild" && (len(e.Match.Headers) != 3 || len(e.Match.QueryParameters) != 1 || e.TypedPerFilterConfig[rbacFilterName] == nil) {
				t.Errorf("wild twin lost a matcher or its access rules: %v", e)
			}
		}
	}
	want := map[string]uint32{
		"*.example.com wild": 443, "*.example.com any": 443, "*.example.com plain": 80,
		"* any": 443, "* plain": 80,
	}
	if !reflect.DeepEqual(twins, want) {
		t.Errorf("twins %v\nwant %v", twins, want)
	}
	// Exact hosts: one entry per route, no twin (host_redirect is written).
	for _, name := range order["a.example.com"] {
		if n := strings.Count(strings.Join(order["a.example.com"], " ")+" ", name+" "); n != 1 {
			t.Errorf("a.example.com lists %s %d times: %v", name, n, order["a.example.com"])
		}
	}
	if len(order["a.example.com"]) != 7 {
		t.Errorf("a.example.com entries %v", order["a.example.com"])
	}

	// On a default listener port the derived port is the default too.
	g.Listeners[0].Port = 80
	n := 0
	for _, vh := range hcmOf(t, g).GetRouteConfig().GetVirtualHosts() {
		for _, e := range vh.Routes {
			if e.Name == "listener" && e.GetRedirect().GetPortRedirect() == 80 && len(e.Match.Headers) == 1 {
				n++
			}
		}
	}
	if n != 2 {
		t.Errorf("listener on 80: %d twins of the listener-port redirect, want 2", n)
	}

	// The twin is counted: the matchers again (path, method, header, query),
	// the authority matcher and the redirect.
	r := g.Listeners[0].Routes[0]
	named := r
	named.Redirect = &Redirect{Scheme: "https", Hostname: "h.example.org", Status: 301}
	if d := MatchWeight(r) - MatchWeight(named); d != 1+1+1+1+1+1 {
		t.Errorf("twin weighs %d", d)
	}
	for _, d := range []*Redirect{{Scheme: "https", Port: 8443}, {Scheme: "http", Port: 443}, {Hostname: "h.example.org"}} {
		if redirectMaySplit(Route{Redirect: d}) {
			t.Errorf("%+v counted as split", d)
		}
	}
	for _, d := range []*Redirect{{}, {Scheme: "http"}, {Scheme: "https", Port: 443}, {Port: 80}, {Port: 443}} {
		if !redirectMaySplit(Route{Redirect: d}) {
			t.Errorf("%+v not counted as split", d)
		}
	}
	// Its access rules are counted twice on wildcard and any-host virtual
	// hosts: "wild" is listed in *.example.com, twinned, and a.example.com.
	if costs, _, ok := accessCost(g.Listeners[0]); !ok || costs["wild"] != 3 {
		t.Errorf("access cost %v", costs)
	}
}

func TestGuardNamesAreReserved(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes[0].Name = "mxwaf-guard-method"
	if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
		t.Errorf("a route named like a guard was accepted: %v", err)
	}
	if p := ValidateRoute(Route{Name: "mxwaf-guard-x", PathPrefix: "/", Backend: backend("b", "10.0.0.1")}, false); len(p) == 0 {
		t.Error("ValidateRoute accepted a guard name")
	}
}

// Headers a client must not set are dropped before anything reads them. With
// trusted proxies, connections from them keep X-Forwarded-For and
// X-Forwarded-Proto, and every other connection is cleaned as a direct one.
func TestForgedHeadersAreDropped(t *testing.T) {
	removed := func(t *testing.T, hcm *hcmv3.HttpConnectionManager) string {
		t.Helper()
		ext := hcm.EarlyHeaderMutationExtensions
		if len(ext) != 1 || ext[0].Name != earlyMutationName {
			t.Fatalf("%v", ext)
		}
		m := &earlyv3.HeaderMutation{}
		if err := ext[0].TypedConfig.UnmarshalTo(m); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, mu := range m.Mutations {
			if p := mu.GetRemoveOnMatch().GetKeyMatcher().GetPrefix(); p != "" {
				got = append(got, p+"*")
			}
			if r := mu.GetRemove(); r != "" {
				got = append(got, r)
			}
		}
		return strings.Join(got, ",")
	}
	// Without the module, or with one that checks no passes, the pass header
	// goes too (earlyHeaderSanitizer).
	full := "x-envoy-*,x-mxwaf-claim-*,x-request-id," + strings.Join(forwardingHeaders, ",") + ",x-forwarded-proto,mxwaf-pass"
	var proxyKept []string
	for _, h := range forwardingHeaders {
		if h != "x-forwarded-for" {
			proxyKept = append(proxyKept, h)
		}
	}
	viaProxy := "x-envoy-*,x-mxwaf-claim-*,x-request-id," + strings.Join(proxyKept, ",") + ",mxwaf-pass"

	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	chains := res.Listeners[0].FilterChains
	if len(chains) != 1 {
		t.Fatalf("%d chains", len(chains))
	}
	if got := removed(t, chainHCM(t, chains[0])); got != full {
		t.Errorf("direct: %s", got)
	}

	g := sample()
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	res, err = Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	chains = res.Listeners[0].FilterChains
	if len(chains) != 2 {
		t.Fatalf("%d chains", len(chains))
	}
	proxy, other := chains[0], chains[1]
	if r := proxy.GetFilterChainMatch().GetDirectSourcePrefixRanges(); len(r) != 1 || r[0].AddressPrefix != "10.0.0.0" || other.FilterChainMatch != nil {
		t.Errorf("matches %v / %v", proxy.FilterChainMatch, other.FilterChainMatch)
	}
	ph, oh := chainHCM(t, proxy), chainHCM(t, other)
	if got := removed(t, ph); got != viaProxy {
		t.Errorf("via proxy: %s", got)
	}
	if ph.UseRemoteAddress != nil || len(ph.OriginalIpDetectionExtensions) != 1 {
		t.Errorf("via proxy: address from %v %v", ph.UseRemoteAddress, ph.OriginalIpDetectionExtensions)
	}
	if got := removed(t, oh); got != full {
		t.Errorf("bypassing the proxies: %s", got)
	}
	if !oh.GetUseRemoteAddress().GetValue() || len(oh.OriginalIpDetectionExtensions) != 0 {
		t.Errorf("bypassing the proxies: address from %v %v", oh.UseRemoteAddress, oh.OriginalIpDetectionExtensions)
	}
	// The routes are the same on both.
	if ph.GetRds().GetRouteConfigName() == "" || !proto.Equal(ph.GetRds(), oh.GetRds()) {
		t.Error("the chains route differently")
	}
}

func chainHCM(t *testing.T, fc *listenerv3.FilterChain) *hcmv3.HttpConnectionManager {
	t.Helper()
	hcm := &hcmv3.HttpConnectionManager{}
	if err := fc.Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	return hcm
}

// Silent and slow connections cannot hold the proxy's connection slots for
// long.
func TestConnectionTimeouts(t *testing.T) {
	hcm := hcmOf(t, sample())
	if d := hcm.CommonHttpProtocolOptions.GetIdleTimeout().AsDuration(); d != idleConnectionTimeout {
		t.Errorf("idle timeout %v", d)
	}
	if d := hcm.GetRequestHeadersTimeout().AsDuration(); d != requestHeadersTimeout {
		t.Errorf("request headers timeout %v", d)
	}
}

// Every listener, HTTP or not, takes Envoy's edge limits, and every
// connection manager's router keeps x-envoy-* headers to itself.
func TestEdgeBaseline(t *testing.T) {
	g := wafSample()
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	g.Listeners = append(g.Listeners, Listener{Name: "tcp", Port: 9000, L4: &L4Listener{Routes: []L4Route{{
		Name: "db", Backends: []WeightedBackend{{Backend: backend("db", "10.0.0.5"), Weight: 1}},
	}}}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Listeners) != 2 {
		t.Fatalf("%d listeners", len(res.Listeners))
	}
	// So does every connection to a backend, HTTP and TCP; the empty reject
	// cluster has no connections to bound.
	backends := 0
	for _, c := range res.Clusters {
		if c.Name == rejectClusterName(g) {
			continue
		}
		backends++
		if c.GetPerConnectionBufferLimitBytes().GetValue() != 32768 {
			t.Errorf("%s: buffer %v", c.Name, c.PerConnectionBufferLimitBytes)
		}
	}
	if backends < 2 {
		t.Errorf("%d backend clusters", backends)
	}
	routers := 0
	for _, lis := range res.Listeners {
		if lis.GetPerConnectionBufferLimitBytes().GetValue() != 32768 || lis.GetMaxConnectionsToAcceptPerSocketEvent().GetValue() != 1 {
			t.Errorf("%s: buffer %v, accept %v", lis.Name, lis.PerConnectionBufferLimitBytes, lis.MaxConnectionsToAcceptPerSocketEvent)
		}
		for _, fc := range lis.FilterChains {
			hcm := &hcmv3.HttpConnectionManager{}
			if fc.Filters[0].GetTypedConfig().UnmarshalTo(hcm) != nil {
				continue
			}
			for _, f := range hcm.HttpFilters {
				if f.Name != routerFilterName {
					continue
				}
				router := &routerv3.Router{}
				if err := f.GetTypedConfig().UnmarshalTo(router); err != nil || !router.SuppressEnvoyHeaders {
					t.Errorf("%s/%s: router %v %v", lis.Name, fc.Name, router, err)
				}
				routers++
			}
		}
	}
	// The direct chain and the trusted proxies'.
	if routers != 2 {
		t.Errorf("%d routers", routers)
	}
}

// Routes the module runs on let a request hold what the module reads of it;
// the others, and the guards, keep the connection's limit, under which a
// body streams.
func TestWAFRouteBufferLimit(t *testing.T) {
	g := residentSample(quietText)
	// A request inspection limit leaves the route at the connection's: the
	// module raises a held stream's own limit. A response one raises it.
	g.Listeners[0].Routes[0].WAFConfig = "version 1\nmode block\ninspect_body_bytes 2097152\ninspect_response_bytes 131072\nmax_body_bytes 8388608\n"
	g.Listeners[0].Routes[1].WAFConfig = "version 1\nmode off\nmax_body_bytes 4096\n"
	want := map[string]uint64{"root": 128 << 10, "api": connectionBufferBytes}
	check := func(g Gateway) {
		t.Helper()
		res, err := Generate(g)
		if err != nil {
			t.Fatal(err)
		}
		for _, rc := range res.Routes {
			for _, vh := range rc.VirtualHosts {
				for _, r := range vh.Routes {
					if got := r.GetRequestBodyBufferLimit().GetValue(); got != want[r.Name] {
						t.Errorf("%s/%s: buffer limit %d, want %d", vh.Name, r.Name, got, want[r.Name])
					}
					if r.PerRequestBufferLimitBytes != nil {
						t.Errorf("%s/%s: the deprecated limit is set", vh.Name, r.Name)
					}
				}
			}
		}
	}
	check(g)
	// The challenge route is inspected too; with keys every route is.
	want[".mxwaf-challenge"] = connectionBufferBytes
	want[".mxwaf-queue"] = connectionBufferBytes
	want["api-admin"] = connectionBufferBytes
	check(challenging(g))
}

// Turning inspection on or off, the challenge route that may come with
// it included, changes route tables and clusters, never a listener: that
// would drain its connections.
func TestWAFToggleKeepsListeners(t *testing.T) {
	keys := "version 1\nchallenge_key_file /k\nevent_log stdout\nrules /etc/mxwaf/rules.conf\n"
	off := residentSample(keys)
	off.Challenge = &Challenge{Host: "10.0.0.50", Port: 8080, WAFConfig: "version 1\nmode observe\n"}
	on := off
	on.Listeners = slices.Clone(off.Listeners)
	on.Listeners[0].Routes = slices.Clone(off.Listeners[0].Routes)
	on.Listeners[0].Routes[0].WAFConfig = "version 1\nmode block\nbehavior on\ninspect_body_bytes 1048576\n"
	a, err := Generate(off)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(on)
	if err != nil {
		t.Fatal(err)
	}
	if !hasChallenge(t, on) || hasChallenge(t, off) {
		t.Fatal("the samples do not toggle the challenge route")
	}
	if len(a.Listeners) != len(b.Listeners) {
		t.Fatal("listeners differ in number")
	}
	for i := range a.Listeners {
		if marshal(t, a.Listeners[i]) != marshal(t, b.Listeners[i]) {
			t.Errorf("listener %s changed", a.Listeners[i].Name)
		}
	}
	if marshal(t, a.Routes[0]) == marshal(t, b.Routes[0]) {
		t.Error("route table did not change")
	}
}

// A waiting room needs the service's page even where no route can demand a
// pass.
func TestWaitingRoomBringsTheQueuePage(t *testing.T) {
	g := challenging(sample())
	for i := range g.Listeners {
		for j := range g.Listeners[i].Routes {
			g.Listeners[i].Routes[j].WAFConfig = "version 1\nmode off\nwaiting_room 10 300\n"
		}
	}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == ".mxwaf-queue" {
					found = r.GetMatch().GetPath() == QueuePath
				}
			}
		}
	}
	if !found {
		t.Error("no queue page route")
	}
}
