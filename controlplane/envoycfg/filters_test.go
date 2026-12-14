package envoycfg

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	earlyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

func strp(s string) *string { return &s }

// filterSample is a gateway with one route of the given shape, on a plain
// listener of the given port, with the WAF on.
func filterSample(port uint32, r Route) Gateway {
	if r.Name == "" {
		r.Name = "r"
	}
	if r.PathPrefix == "" && r.PathExact == "" {
		r.PathPrefix = "/"
	}
	if r.Redirect == nil && !r.NoBackend && r.Backend.Name == "" && len(r.Split) == 0 {
		r.Backend = backend("web", "10.0.0.1")
	}
	r.WAFConfig = "version 1\nmode observe\n"
	return Gateway{
		Name:      "edge",
		WAF:       &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"},
		Listeners: []Listener{{Name: "http", Port: port, Routes: []Route{r}}},
	}
}

// entry is the generated entry of the route named "r" in the first virtual
// host.
func entry(t *testing.T, g Gateway) *routev3.Route {
	t.Helper()
	for _, vh := range hcmOf(t, g).GetRouteConfig().GetVirtualHosts() {
		for _, r := range vh.Routes {
			if r.Name == "r" {
				return r
			}
		}
	}
	t.Fatal("route r not generated")
	return nil
}

// The WAF inspects the request as the client sent it: header, path and host
// changes are the router's, and the router is the last filter, after the
// WAF and gRPC-Web. They are written on the route entry and nowhere in the filter chain.
func TestFiltersAreAppliedAfterTheWAF(t *testing.T) {
	g := filterSample(80, Route{
		RequestHeaders: HeaderMods{Set: []Header{{"x-a", "1"}}},
		Rewrite:        &Rewrite{Hostname: "internal.example.com", Path: &PathRewrite{Full: "/v2"}},
	})
	hcm := hcmOf(t, g)
	var names []string
	for _, f := range hcm.HttpFilters {
		names = append(names, f.Name)
	}
	// CORS answers preflights and adds response headers, and gRPC-Web
	// changes only gRPC routes' requests, both after the WAF (see
	// connectionManager).
	if strings.Join(names, ",") != rbacFilterName+","+wafFilterName+","+corsFilterName+","+grpcWebFilterName+","+routerFilterName {
		t.Fatalf("filter chain %v: nothing that changes requests may come before the WAF", names)
	}
	r := entry(t, g)
	if len(r.RequestHeadersToAdd) != 1 || r.GetRoute().GetHostRewriteLiteral() != "internal.example.com" || r.GetRoute().GetRegexRewrite() == nil {
		t.Errorf("filters not on the route entry: %v", r)
	}
	if r.TypedPerFilterConfig[wafFilterName] == nil {
		t.Error("the WAF has no configuration on a filtered route")
	}
}

func TestHeaderMods(t *testing.T) {
	g := filterSample(80, Route{
		RequestHeaders:  HeaderMods{Set: []Header{{"x-set", "a%b"}}, Add: []Header{{"x-add", "%REQ(cookie)%"}}, Remove: []string{"x-remove"}},
		ResponseHeaders: HeaderMods{Set: []Header{{"x-r", "1"}}, Remove: []string{"server"}},
	})
	r := entry(t, g)
	req := r.RequestHeadersToAdd
	if len(req) != 2 || req[0].Header.Key != "x-set" || req[0].AppendAction != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD ||
		req[1].Header.Key != "x-add" || req[1].AppendAction != corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
		t.Fatalf("request headers %v", req)
	}
	// Values are literal: Envoy's %...% commands would let a route copy the
	// client's cookies or the proxy's own values into a header.
	if req[0].Header.Value != "a%%b" || req[1].Header.Value != "%%REQ(cookie)%%" {
		t.Errorf("values not escaped: %q %q", req[0].Header.Value, req[1].Header.Value)
	}
	if strings.Join(r.RequestHeadersToRemove, ",") != "x-remove" || strings.Join(r.ResponseHeadersToRemove, ",") != "server" ||
		len(r.ResponseHeadersToAdd) != 1 {
		t.Errorf("entry %v", r)
	}
}

func TestReservedHeadersCannotBeChanged(t *testing.T) {
	names := []string{":path", ":authority", "host", "connection", "keep-alive", "proxy-connection",
		"transfer-encoding", "te", "upgrade", "trailer", "content-length", "x-envoy-original-path",
		"x-forwarded-for", "x-forwarded-proto", "x-request-id", "mxwaf-pass", "x-mxwaf-client-address"}
	// Whatever the gateway removes from clients, in either kind of
	// connection, a route may not write back either.
	for _, viaProxy := range []bool{false, true} {
		early, err := earlyHeaderSanitizer(viaProxy, true)
		if err != nil {
			t.Fatal(err)
		}
		m := &earlyv3.HeaderMutation{}
		if err := early.TypedConfig.UnmarshalTo(m); err != nil {
			t.Fatal(err)
		}
		for _, mu := range m.Mutations {
			if r := mu.GetRemove(); r != "" {
				names = append(names, r)
			}
		}
	}
	names = append(names, forwardingHeaders...)
	for _, name := range names {
		for _, m := range []HeaderMods{
			{Set: []Header{{name, "v"}}}, {Add: []Header{{name, "v"}}}, {Remove: []string{name}},
		} {
			for _, r := range []Route{{RequestHeaders: m}, {ResponseHeaders: m}} {
				if len(ValidateRoute(filterSample(80, r).Listeners[0].Routes[0], false)) == 0 {
					t.Errorf("%s accepted in %+v", name, m)
				}
			}
		}
	}
}

func TestHeaderValuesAndNames(t *testing.T) {
	bad := []string{"", "a\rb", "a\nb", "a\x00b", "a\x01b", "caf\xc3\xa9", " lead", "trail ", strings.Repeat("v", MaxHeaderValueLen+1)}
	for _, v := range bad {
		r := filterSample(80, Route{RequestHeaders: HeaderMods{Set: []Header{{"x-a", v}}}}).Listeners[0].Routes[0]
		if len(ValidateRoute(r, false)) == 0 {
			t.Errorf("value %q accepted", v)
		}
	}
	for _, n := range []string{"X-Upper", "a b", "a:b", ""} {
		r := filterSample(80, Route{RequestHeaders: HeaderMods{Remove: []string{n}}}).Listeners[0].Routes[0]
		if len(ValidateRoute(r, false)) == 0 {
			t.Errorf("name %q accepted", n)
		}
	}
	ok := filterSample(80, Route{RequestHeaders: HeaderMods{Set: []Header{{"x-a", "a\tb c"}}}})
	if _, err := Generate(ok); err != nil {
		t.Error(err)
	}
}

func TestHeaderConflictsAndLimits(t *testing.T) {
	many := HeaderMods{}
	for i := 0; i <= MaxHeadersPerList; i++ {
		many.Remove = append(many.Remove, "x-"+strings.Repeat("a", i+1))
	}
	big := HeaderMods{}
	for i := 0; i < 3; i++ {
		big.Set = append(big.Set, Header{"x-" + strings.Repeat("b", i+1), strings.Repeat("v", MaxHeaderValueLen)})
	}
	cases := map[string]Route{
		"set and remove": {RequestHeaders: HeaderMods{Set: []Header{{"x-a", "1"}}, Remove: []string{"x-a"}}},
		"set twice":      {RequestHeaders: HeaderMods{Set: []Header{{"x-a", "1"}, {"x-a", "2"}}}},
		"add and set":    {ResponseHeaders: HeaderMods{Set: []Header{{"x-a", "1"}}, Add: []Header{{"x-a", "2"}}}},
		"too many":       {RequestHeaders: many},
		"too big":        {RequestHeaders: big},
		"route and backend": {RequestHeaders: HeaderMods{Set: []Header{{"x-a", "1"}}},
			Split: []WeightedBackend{{Backend: backend("web", "10.0.0.1"), Weight: 1, RequestHeaders: HeaderMods{Remove: []string{"x-a"}}}}},
	}
	for name, r := range cases {
		if len(ValidateRoute(filterSample(80, r).Listeners[0].Routes[0], false)) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	// Header changes cost route table entries, as matchers do.
	plain := Route{PathPrefix: "/"}
	withHeaders := Route{PathPrefix: "/", RequestHeaders: HeaderMods{Set: []Header{{"x-a", strings.Repeat("v", 2048)}}}}
	if MatchWeight(withHeaders) <= MatchWeight(plain)+1 {
		t.Errorf("weight %d against %d", MatchWeight(withHeaders), MatchWeight(plain))
	}
}

func TestBackendHeaderMods(t *testing.T) {
	g := filterSample(80, Route{Split: []WeightedBackend{
		{Backend: backend("a", "10.0.0.1"), Weight: 1, RequestHeaders: HeaderMods{Set: []Header{{"x-to", "a"}}}},
		{Backend: backend("b", "10.0.0.2"), Weight: 1, ResponseHeaders: HeaderMods{Remove: []string{"x-from"}}},
	}})
	wc := entry(t, g).GetRoute().GetWeightedClusters().GetClusters()
	if len(wc) != 2 || len(wc[0].RequestHeadersToAdd) != 1 || wc[0].RequestHeadersToAdd[0].Header.Value != "a" ||
		strings.Join(wc[1].ResponseHeadersToRemove, ",") != "x-from" {
		t.Errorf("%v", wc)
	}
}

// Gateway API's port rules: the scheme's well-known port when the scheme is
// set, else the listener's; the port left out of Location when it is the
// scheme's default.
func TestRedirectPort(t *testing.T) {
	cases := []struct {
		port   uint32
		tls    bool
		scheme string
		given  uint32
		want   string
		wantPt uint32
	}{
		{80, false, "", 0, "http", 0},
		{8080, false, "", 0, "http", 8080},
		{8080, false, "https", 0, "https", 0},
		{80, false, "https", 0, "https", 0},
		{8080, false, "http", 0, "http", 0},
		{80, false, "https", 8443, "https", 8443},
		{80, false, "https", 443, "https", 0},
		{80, false, "", 443, "http", 443},
		{80, false, "http", 80, "http", 0},
		{443, true, "", 0, "https", 0},
		{8443, true, "", 0, "https", 8443},
		{8443, true, "http", 0, "http", 0},
	}
	for _, c := range cases {
		l := Listener{Name: "l", Port: c.port}
		if c.tls {
			l.TLS = &ListenerTLS{}
		}
		a := redirectAction(&Redirect{Scheme: c.scheme, Port: c.given, Status: 301}, Route{PathPrefix: "/"}, l, "*")
		if a.GetSchemeRedirect() != c.want || a.PortRedirect != c.wantPt || a.GetHttpsRedirect() {
			t.Errorf("listener %d tls %v scheme %q port %d: got %s:%d", c.port, c.tls, c.scheme, c.given, a.GetSchemeRedirect(), a.PortRedirect)
		}
	}
}

// The Location Envoy 1.39.4 sends for each Host, from local experiments
// against static configurations on a plain listener (2026-11-03 and -04;
// tables one to four of the internal host-port design note). No Envoy runs
// here: the model below replays the rules those runs showed, with no port
// removed from Host (strip_trailing_host_dot on), and the test holds the
// generated entries to it:
//   - port_redirect, when set, is written into Location even when it is the
//     scheme's default (table one, /https-443 and /http-80);
//   - unset, the request's port is kept unless the scheme changes and it is
//     the old scheme's default (table one, /https-noport; table four);
//   - host_redirect, when set, drops the request's port altogether (table
//     three, /host-https-noport and /host-http-noport).
//
// Envoy takes the first entry that matches, so an authority with a port
// gets the portedRedirect twin where there is one. That the twin's
// :authority matcher sees the port as sent is how the authority guard works
// too (measured); the twin itself has not been run on Envoy.
func TestRedirectLocationWithHostPort(t *testing.T) {
	const listenerPort = 18080
	l := Listener{Name: "l", Port: listenerPort}
	hostPort := regexp.MustCompile(hostPortPattern)
	location := func(entries []*routev3.Route, host, path string) string {
		// strip_trailing_host_dot runs before routing.
		if name, port, ok := strings.Cut(host, ":"); ok {
			host = strings.TrimSuffix(name, ".") + ":" + port
		} else {
			host = strings.TrimSuffix(host, ".")
		}
		var a *routev3.RedirectAction
		for _, e := range entries {
			if len(e.Match.Headers) == 0 || hostPort.MatchString(host) {
				a = e.GetRedirect()
				break
			}
		}
		name, port, _ := strings.Cut(host, ":")
		if a.HostRedirect != "" {
			name, port = a.HostRedirect, ""
		}
		switch {
		case a.PortRedirect != 0:
			port = strconv.Itoa(int(a.PortRedirect))
		// Envoy drops the old scheme's default port only when the scheme
		// changes; the request's scheme is http here (plain listener, no
		// x-forwarded-proto from a trusted proxy).
		case port == "80" && a.GetSchemeRedirect() != "http":
			port = ""
		}
		if port != "" {
			name += ":" + port
		}
		return a.GetSchemeRedirect() + "://" + name + path
	}
	const (
		exact   = "a.example"
		wild    = "*.example"
		anyHost = "*"
	)
	hosts := []string{"a.example", "a.example:8080", "a.example:18080", "a.example:80", "a.example.:8080", "a.example:443", "a.example."}
	type row struct {
		redirect Redirect
		vhosts   []string
		// Location per entry of hosts.
		want []string
	}
	same := func(loc string) []string {
		out := make([]string, len(hosts))
		for i := range out {
			out[i] = loc
		}
		return out
	}
	// No port sent: none written; any port sent: the default written out.
	defaultOut := func(scheme string) []string {
		port := ":443"
		if scheme == "http" {
			port = ":80"
		}
		return []string{
			scheme + "://a.example/p", scheme + "://a.example" + port + "/p", scheme + "://a.example" + port + "/p", scheme + "://a.example" + port + "/p",
			scheme + "://a.example" + port + "/p", scheme + "://a.example" + port + "/p", scheme + "://a.example/p",
		}
	}
	cases := []row{
		// http to https, no port: the exact host drops whatever port came.
		{Redirect{Scheme: "https", Status: 301}, []string{exact}, same("https://a.example/p")},
		// No hostname to write: never the client's port (the twin).
		{Redirect{Scheme: "https", Status: 301}, []string{wild, anyHost}, defaultOut("https")},
		// The default port named: still left unset on the entry itself, as
		// Gateway API wants it out of Location.
		{Redirect{Scheme: "https", Port: 443, Status: 301}, []string{exact}, same("https://a.example/p")},
		{Redirect{Scheme: "https", Port: 443, Status: 301}, []string{wild, anyHost}, defaultOut("https")},
		// A non-default port is written, on every kind of virtual host.
		{Redirect{Scheme: "https", Port: 8443, Status: 301}, []string{exact, wild, anyHost}, same("https://a.example:8443/p")},
		{Redirect{Scheme: "http", Port: 8080, Status: 301}, []string{exact, wild, anyHost}, same("http://a.example:8080/p")},
		// Same scheme, no port: the listener's, non-default, written.
		{Redirect{Status: 301, Path: &PathRewrite{Full: "/p"}}, []string{exact, wild, anyHost}, same("http://a.example:18080/p")},
		// Same scheme, default port named: the exact host drops the client's
		// port; elsewhere the twin writes the default out.
		{Redirect{Scheme: "http", Status: 301}, []string{exact}, same("http://a.example/p")},
		{Redirect{Scheme: "http", Status: 301}, []string{wild, anyHost}, defaultOut("http")},
		// A hostname in the rule: the request's port dropped everywhere.
		{Redirect{Scheme: "https", Hostname: "h.example", Status: 301}, []string{exact, wild, anyHost}, same("https://h.example/p")},
		{Redirect{Scheme: "http", Hostname: "h.example", Status: 301}, []string{exact, wild, anyHost}, same("http://h.example/p")},
		{Redirect{Scheme: "https", Hostname: "h.example", Port: 8443, Status: 301}, []string{exact, wild, anyHost}, same("https://h.example:8443/p")},
	}
	for _, c := range cases {
		for _, vh := range c.vhosts {
			out := &routev3.Route{Match: routeMatch(Route{PathPrefix: "/"}), Action: &routev3.Route_Redirect{Redirect: redirectAction(&c.redirect, Route{PathPrefix: "/"}, l, vh)}}
			entries := []*routev3.Route{out}
			if twin := portedRedirect(out); twin != nil {
				entries = []*routev3.Route{twin, out}
			}
			for i, host := range hosts {
				if got := location(entries, host, "/p"); got != c.want[i] {
					t.Errorf("%+v on %s, Host %s: Location %s, want %s", c.redirect, vh, host, got, c.want[i])
				}
			}
		}
	}
	// The listener on a default port: a redirect naming neither scheme nor
	// port keeps the scheme and takes that port, so the twin is needed there
	// too.
	for _, port := range []uint32{80, 443} {
		pl := Listener{Name: "l", Port: port}
		if port == 443 {
			pl.TLS = &ListenerTLS{}
		}
		out := &routev3.Route{Match: routeMatch(Route{PathPrefix: "/"}), Action: &routev3.Route_Redirect{Redirect: redirectAction(&Redirect{Status: 301, Path: &PathRewrite{Full: "/p"}}, Route{PathPrefix: "/"}, pl, "*")}}
		if twin := portedRedirect(out); twin == nil || twin.GetRedirect().PortRedirect != port {
			t.Errorf("listener %d: twin %v", port, twin)
		}
	}
}

// The hostname a redirect falls back to is the virtual host's being
// generated, not the route's first: a route listed under two hostnames
// redirects to each one on its own, and a broader route folded into an exact
// virtual host takes that host's name. Wildcard and any-host virtual hosts
// get none, so nothing is taken from the request.
func TestRedirectHostPerVirtualHost(t *testing.T) {
	r := func(name string, hosts ...string) Route {
		return Route{Name: name, Hostnames: hosts, PathPrefix: "/" + name, Redirect: &Redirect{Scheme: "https", Status: 301}}
	}
	named := Route{Name: "named", Hostnames: []string{"a.example.com"}, PathPrefix: "/named", Redirect: &Redirect{Scheme: "https", Hostname: "h.example.org", Status: 301}}
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 8080, Routes: []Route{
		r("two", "a.example.com", "b.example.com"), r("wild", "*.example.com"), r("any"), named,
	}}}}
	got := map[string]string{}
	for _, vh := range hcmOf(t, g).GetRouteConfig().GetVirtualHosts() {
		for _, e := range vh.Routes {
			if d := e.GetRedirect(); d != nil {
				got[vh.Name+" "+e.Name] = d.HostRedirect
				// A twin for authorities with a port writes the default
				// port out (TestRedirectTwinForHostPort).
				if d.PortRedirect != 0 && len(e.Match.Headers) == 0 {
					t.Errorf("%s %s: port %d", vh.Name, e.Name, d.PortRedirect)
				}
			}
		}
	}
	want := map[string]string{
		"a.example.com two": "a.example.com", "b.example.com two": "b.example.com",
		"a.example.com wild": "a.example.com", "b.example.com wild": "b.example.com", "*.example.com wild": "",
		"a.example.com any": "a.example.com", "b.example.com any": "b.example.com", "*.example.com any": "", "* any": "",
		"a.example.com named": "h.example.org",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("host_redirect per virtual host and route\n got %v\nwant %v", got, want)
	}
}

func TestRedirect(t *testing.T) {
	g := filterSample(8080, Route{PathPrefix: "/old", Redirect: &Redirect{Hostname: "example.org", Status: 308, Path: &PathRewrite{Prefix: strp("/new")}}})
	r := entry(t, g)
	d := r.GetRedirect()
	if d == nil || d.HostRedirect != "example.org" || d.ResponseCode != routev3.RedirectAction_PERMANENT_REDIRECT ||
		d.PortRedirect != 8080 || d.GetRegexRewrite() == nil {
		t.Fatalf("redirect %v", r)
	}
	// Inspected first: a request the WAF blocks gets no redirect.
	if r.TypedPerFilterConfig[wafFilterName] == nil {
		t.Error("the WAF is off on a redirect")
	}
	for status, code := range redirectStatus {
		g := filterSample(80, Route{Redirect: &Redirect{Status: status}})
		if entry(t, g).GetRedirect().ResponseCode != code {
			t.Errorf("status %d", status)
		}
	}
	full := entry(t, filterSample(80, Route{Redirect: &Redirect{Status: 302, Path: &PathRewrite{Full: "/x/y"}}}))
	if full.GetRedirect().GetPathRedirect() != "/x/y" {
		t.Errorf("full path %v", full)
	}
}

func TestRedirectCombinations(t *testing.T) {
	d := func() *Redirect { return &Redirect{Status: 302} }
	cases := map[string]Route{
		"with backend":     {Redirect: d(), Backend: backend("web", "10.0.0.1")},
		"with split":       {Redirect: d(), Split: []WeightedBackend{{Backend: backend("web", "10.0.0.1"), Weight: 1}}},
		"with rewrite":     {Redirect: d(), Rewrite: &Rewrite{Hostname: "a.example.com"}},
		"with mirror":      {Redirect: d(), Mirrors: []Mirror{{Backend: backend("m", "10.0.0.3"), PerMillion: 1}}},
		"with timeout":     {Redirect: d(), RequestTimeout: 1},
		"status 300":       {Redirect: &Redirect{Status: 300}},
		"status 0":         {Redirect: &Redirect{}},
		"scheme ftp":       {Redirect: &Redirect{Status: 302, Scheme: "ftp"}},
		"port":             {Redirect: &Redirect{Status: 302, Port: 70000}},
		"hostname":         {Redirect: &Redirect{Status: 302, Hostname: "Example.org"}},
		"wildcard host":    {Redirect: &Redirect{Status: 302, Hostname: "*.example.org"}},
		"path with query":  {Redirect: &Redirect{Status: 302, Path: &PathRewrite{Full: "/a?b"}}},
		"dot segment":      {Redirect: &Redirect{Status: 302, Path: &PathRewrite{Full: "/a/../b"}}},
		"both paths":       {Redirect: &Redirect{Status: 302, Path: &PathRewrite{Full: "/a", Prefix: strp("/b")}}},
		"no path":          {Redirect: &Redirect{Status: 302, Path: &PathRewrite{}}},
		"prefix on exact":  {PathExact: "/a", Redirect: &Redirect{Status: 302, Path: &PathRewrite{Prefix: strp("/b")}}},
		"rewrite nothing":  {Rewrite: &Rewrite{}},
		"rewrite exact":    {PathExact: "/a", Rewrite: &Rewrite{Path: &PathRewrite{Prefix: strp("/b")}}},
		"rewrite no back":  {NoBackend: true, Rewrite: &Rewrite{Hostname: "a.example.com"}},
		"mirror no back":   {NoBackend: true, Mirrors: []Mirror{{Backend: backend("m", "10.0.0.3")}}},
		"backslash":        {Rewrite: &Rewrite{Path: &PathRewrite{Full: `/a\1`}}},
		"bad escape":       {Rewrite: &Rewrite{Path: &PathRewrite{Full: "/a%zz"}}},
		"long prefix":      {PathPrefix: "/" + strings.Repeat("a", MaxPrefixRewriteLen), Rewrite: &Rewrite{Path: &PathRewrite{Prefix: strp("/b")}}},
		"grpc rewrite":     {GRPC: true, Backend: Backend{Name: "g", Endpoints: []Endpoint{{"10.0.0.1", 80}}, HTTP2: true}, Rewrite: &Rewrite{Hostname: "a.example.com"}},
		"mirror twice":     {Mirrors: []Mirror{{Backend: backend("m", "10.0.0.3")}, {Backend: backend("m", "10.0.0.3")}}},
		"mirror share":     {Mirrors: []Mirror{{Backend: backend("m", "10.0.0.3"), PerMillion: 1_000_001}}},
		"mirror not h2":    {GRPC: true, Backend: Backend{Name: "g", Endpoints: []Endpoint{{"10.0.0.1", 80}}, HTTP2: true}, Mirrors: []Mirror{{Backend: backend("m", "10.0.0.3")}}},
		"too many mirrors": {Mirrors: []Mirror{{Backend: backend("m1", "10.0.0.3")}, {Backend: backend("m2", "10.0.0.3")}, {Backend: backend("m3", "10.0.0.3")}, {Backend: backend("m4", "10.0.0.3")}, {Backend: backend("m5", "10.0.0.3")}}},
		"mirror metadata":  {Mirrors: []Mirror{{Backend: backend("m", "169.254.169.254")}}},
	}
	for name, r := range cases {
		g := filterSample(80, r)
		if len(ValidateRoute(g.Listeners[0].Routes[0], false)) == 0 {
			t.Errorf("%s accepted", name)
		}
		if _, err := Generate(g); err == nil {
			t.Errorf("%s generated", name)
		}
	}
}

// Gateway API's table for ReplacePrefixMatch, with the edge cases Envoy's
// prefix_rewrite gets wrong ("/" leaving "//bar"). Go's regexp stands in for
// RE2 here: the patterns are literals and anchors, which both read alike, and
// the substitution is taken literally, as RE2 takes one without backslashes.
func TestPrefixReplacement(t *testing.T) {
	cases := []struct{ prefix, replace, path, want string }{
		{"/foo", "/xyz", "/foo/bar", "/xyz/bar"},
		{"/foo", "/xyz/", "/foo/bar", "/xyz/bar"},
		{"/foo", "/xyz", "/foo", "/xyz"},
		{"/foo", "/xyz", "/foo/", "/xyz/"},
		{"/foo", "", "/foo/bar", "/bar"},
		{"/foo", "", "/foo/", "/"},
		{"/foo", "", "/foo", "/"},
		{"/foo", "/", "/foo/", "/"},
		{"/foo", "/", "/foo", "/"},
		{"/foo", "/", "/foo/bar/baz", "/bar/baz"},
		{"/", "/xyz", "/foo", "/xyz/foo"},
		{"/", "/", "/foo", "/foo"},
		// The prefix is literal: its dots and pluses are not patterns.
		{"/a.b+c", "/x", "/a.b+c/d", "/x/d"},
		{"/a.b", "/x", "/aXb/d", "/aXb/d"},
		// Encoded characters stay as they are, in the rest and in the
		// replacement.
		{"/foo", "/x%2Fy", "/foo/a%20b", "/x%2Fy/a%20b"},
		{"/foo", "/$1", "/foo/bar", "/$1/bar"},
	}
	for _, c := range cases {
		rw := prefixRewrite(c.prefix, c.replace)
		if got := regexp.MustCompile(rw.GetPattern().GetRegex()).ReplaceAllLiteralString(c.path, rw.GetSubstitution()); got != c.want {
			t.Errorf("prefix %q replaced by %q: %q became %q, want %q (pattern %q)", c.prefix, c.replace, c.path, got, c.want, rw.GetPattern().GetRegex())
		}
	}
	full := fullPathRewrite("/one")
	if got := regexp.MustCompile(full.GetPattern().GetRegex()).ReplaceAllLiteralString("/a/b/c", full.GetSubstitution()); got != "/one" {
		t.Errorf("full path: %q", got)
	}
	// Through the generator, and Envoy's schema, too.
	g := filterSample(80, Route{PathPrefix: "/strip", Rewrite: &Rewrite{Path: &PathRewrite{Prefix: strp("")}}})
	rw := entry(t, g).GetRoute().GetRegexRewrite()
	if got := regexp.MustCompile(rw.GetPattern().GetRegex()).ReplaceAllLiteralString("/strip/x", rw.GetSubstitution()); got != "/x" {
		t.Errorf("generated: %q", got)
	}
}

func TestHostRewriteIsLiteral(t *testing.T) {
	a := entry(t, filterSample(80, Route{Rewrite: &Rewrite{Hostname: "internal.example.com"}})).GetRoute()
	if a.GetHostRewriteLiteral() != "internal.example.com" || a.GetAutoHostRewrite() != nil || a.GetRegexRewrite() != nil {
		t.Errorf("%v", a)
	}
}

func TestMirrors(t *testing.T) {
	g := filterSample(80, Route{Mirrors: []Mirror{
		{Backend: backend("m1", "10.0.0.5"), PerMillion: 1_000_000},
		{Backend: backend("m2", "10.0.0.6"), PerMillion: 200_000},
		// A mirror may be the route's own backend: the copies still go to a
		// cluster of their own, so a slow body cannot take its connections.
		{Backend: backend("web", "10.0.0.1"), PerMillion: 0},
	}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	var clusters []string
	for _, c := range res.Clusters {
		clusters = append(clusters, c.Name)
	}
	if strings.Join(clusters, ",") != "edge/m1.mirror,edge/m2.mirror,edge/web,edge/web.mirror" {
		t.Errorf("clusters %v", clusters)
	}
	ps := entry(t, g).GetRoute().GetRequestMirrorPolicies()
	if len(ps) != 3 || ps[0].Cluster != "edge/m1.mirror" || ps[1].Cluster != "edge/m2.mirror" || ps[2].Cluster != "edge/web.mirror" {
		t.Fatalf("%v", ps)
	}
	for i, want := range []uint32{1_000_000, 200_000, 0} {
		f := ps[i].RuntimeFraction
		if f.GetRuntimeKey() != "" || f.GetDefaultValue().GetNumerator() != want || f.GetDefaultValue().GetDenominator() != typev3.FractionalPercent_MILLION {
			t.Errorf("mirror %d: %v", i, f)
		}
	}
	if got := BackendNames(g.Listeners[0].Routes[0]); strings.Join(got, ",") != "web,m1.mirror,m2.mirror,web.mirror" {
		t.Errorf("names %v: mirrors must be charged as clusters of their own", got)
	}
	// One name, two sets of endpoints, is still refused.
	clash := filterSample(80, Route{Mirrors: []Mirror{{Backend: backend("web", "10.0.0.9")}}})
	if _, err := Generate(clash); err == nil {
		t.Error("a mirror redefined a backend")
	}
}

// A GRPC route keeps header changes and mirrors.
func TestGRPCFilters(t *testing.T) {
	h2 := func(name, host string) Backend {
		return Backend{Name: name, Endpoints: []Endpoint{{host, 80}}, HTTP2: true}
	}
	g := filterSample(80, Route{GRPC: true, Backend: h2("g", "10.0.0.1"),
		RequestHeaders: HeaderMods{Set: []Header{{"x-a", "1"}}}, Mirrors: []Mirror{{Backend: h2("gm", "10.0.0.2"), PerMillion: 1}}})
	r := entry(t, g)
	if len(r.RequestHeadersToAdd) != 1 || len(r.GetRoute().GetRequestMirrorPolicies()) != 1 {
		t.Errorf("%v", r)
	}
}

// The body's type and encoding are what the WAF parsed the body by; changed
// on the way to the backend, the two would read it differently. On a
// response they may be changed.
func TestBodyHeadersOnRequestsOnly(t *testing.T) {
	for _, name := range []string{"content-type", "content-encoding"} {
		req := filterSample(80, Route{RequestHeaders: HeaderMods{Set: []Header{{name, "text/plain"}}}}).Listeners[0].Routes[0]
		if len(ValidateRoute(req, false)) == 0 {
			t.Errorf("%s accepted on requests", name)
		}
		backendReq := filterSample(80, Route{Split: []WeightedBackend{{Backend: backend("web", "10.0.0.1"), Weight: 1, RequestHeaders: HeaderMods{Remove: []string{name}}}}}).Listeners[0].Routes[0]
		if len(ValidateRoute(backendReq, false)) == 0 {
			t.Errorf("%s accepted on a backend's requests", name)
		}
		resp := filterSample(80, Route{ResponseHeaders: HeaderMods{Set: []Header{{name, "text/plain"}}}})
		if _, err := Generate(resp); err != nil {
			t.Errorf("%s refused on responses: %v", name, err)
		}
	}
}

// The size bound counts what the proxy is sent, "%" written twice.
func TestHeaderBytesCountEscapes(t *testing.T) {
	m := HeaderMods{Set: []Header{{"x-a", "%%%"}}}
	if got := m.bytes(); got != len("x-a")+6 {
		t.Errorf("%d bytes", got)
	}
	// Within the bound as written, past it as sent.
	v := strings.Repeat("%", MaxHeaderBytes/4+100)
	r := filterSample(80, Route{RequestHeaders: HeaderMods{Set: []Header{{"x-a", v}, {"x-b", v}}}}).Listeners[0].Routes[0]
	if problems := ValidateRoute(r, false); len(problems) != 1 || !strings.Contains(problems[0], "header changes take") {
		t.Errorf("escaped values past the bound: %v", problems)
	}
}
