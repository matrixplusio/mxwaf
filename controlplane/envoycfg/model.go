// Package envoycfg generates Envoy configuration for a gateway. The
// protocol-level protections are fixed here and not left to Envoy's defaults,
// several of which are permissive.
package envoycfg

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// EnvoyVersion is the Envoy release this generator is written and tested
// against. The generated types come from the API module of the same minor
// release (1.39); the two must be upgraded together.
const EnvoyVersion = "1.39.4"

// Gateway is one gateway as the generator sees it, whether it came from
// Kubernetes resources or from a file.
type Gateway struct {
	Name     string
	Settings policy.GatewaySettings
	// Look is the installation's block page look, already checked. The
	// page shown to a browser an access list refuses wears it too.
	Look appearance.Settings
	// Welcome answers a listener with no route with the welcome page and
	// 200, so that a fresh install shows it works. Off, it is a 404 with
	// the missing-site page, as Gateway API expects of a host nothing
	// serves.
	Welcome bool
	// TrustedProxies are the addresses of the proxies in front of the
	// gateway, such as a cloud load balancer. X-Forwarded-For is believed
	// only as far as it was written by them: Envoy walks it from the right,
	// past entries in these ranges, and takes the first one outside. A
	// connection from anywhere else is its own client, whatever it sends,
	// so a client that reaches the gateway directly cannot choose its
	// address. Empty means the client address is the connection's peer.
	//
	// A hop count would trust the header from any peer, which is why there
	// is none.
	TrustedProxies []netip.Prefix
	// AllowLoopbackBackends lets a backend be an address on the gateway's
	// own host. Off by default: the proxy's admin interface usually listens
	// there, and a route to it would publish it. Meant for a gateway that
	// runs next to its application outside Kubernetes.
	AllowLoopbackBackends bool
	// WAF attaches the WAF module to every listener. When set, every route
	// that is not Unavailable must carry its own WAFConfig: the module passes
	// a request on a route without one, so a missing one must never be an
	// accident. The module is off by default in the chain and turned on per
	// route (wafmodule.go).
	WAF       *WAFFilter
	Listeners []Listener
	// Secrets are the certificates the listeners' TLS settings name.
	Secrets []Secret
	// StaticSecrets makes listeners refer to secrets in the bootstrap
	// instead of asking the control plane for them.
	StaticSecrets bool
	// Challenge, when set, routes /.mxwaf/challenge on every virtual host,
	// ahead of the Gateway's own routes, to the challenge service, where a
	// route can demand a pass (challengeIssued).
	Challenge *Challenge
	// WebSocketOff stops the listeners from taking WebSocket upgrades, which
	// they otherwise do on every route whose backends speak HTTP/1. Only the
	// handshake of an upgraded connection is inspected; what follows it
	// passes uninspected, counted by the WAF as `tunnel`.
	WebSocketOff bool
	// Operations are the installation's access log, tracing, compression
	// and PROXY protocol (ops.go); nil turns all of them off.
	Operations *Operations
	// HTTP is what the platform opened beyond the protocol guards and its
	// error pages (http.go); the zero value is strict.
	HTTP HTTPOptions
	// BackendConnections is the default connection cap of each HTTP
	// backend's cluster: the proxies' own client connection cap, which the
	// model's caller knows from provisioning. 0 leaves it unbounded, as with
	// a proxy whose cap is set outside the control plane (file mode).
	BackendConnections uint32
}

// Challenge is where the challenge service is and the WAF configuration of
// its routes: the Gateway's system policy, without behaviour lines, so the
// routes are inspected but never challenged themselves (docs/design/
// challenge.md, section 6).
type Challenge struct {
	Host      string
	Port      uint32
	WAFConfig string
	// TLS, when set, has the gateway reach the service over mutual TLS.
	TLS *ChallengeTLS
}

// ChallengeTLS is how a gateway authenticates to the challenge service and
// it to the gateway: the gateway presents its xDS client certificate and
// trusts the xDS CA for the service's name alone. Both come from secret
// files the gateway's bootstrap wrote (render.ADSFiles), which Envoy
// reloads when they are renewed.
type ChallengeTLS struct {
	// ServerName is the name the service's certificate must carry.
	ServerName string
	// CertSDSPath and CertSecret name the gateway's client certificate;
	// TrustSDSPath and TrustSecret the CA, without any name of its own.
	CertSDSPath, CertSecret   string
	TrustSDSPath, TrustSecret string
}

// WAFFilter is the WAF module's configuration shared by a whole gateway, in
// the module's own text format.
type WAFFilter struct {
	Config string
}

// MaxWAFText bounds one configuration text, as the WAF module does.
const MaxWAFText = 64 << 10

// ProblemWAFText is what a gateway whose own WAF text the module would
// refuse is refused with.
const ProblemWAFText = "the WAF configuration is not valid"

// textKeys are the module's TEXT_KEYS (crates/envoy-module/src/config.rs),
// with the characters each value may hold (block_page.rs): the only items
// whose values may be text other than ASCII, in a gateway's own
// configuration and nowhere else.
var textKeys = map[string]int{"block_page_title": appearance.MaxTitle, "block_page_message": appearance.MaxDescription, "block_page_brand": appearance.MaxSiteName}

// validWAFText accepts the module's text format as far as this side can
// tell: lines starting with the version line, printable ASCII. In a
// gateway's configuration (text true) the values of textKeys are read as the
// module reads them, the same lines taken and refused (a differential test
// holds the two together): any UTF-8 but controls and bidirectional
// formatting, not empty, not repeated, within its characters, and for the
// message only the escapes \n and \\. Other lines are held stricter than
// the module needs (no tab between a name and its value): nothing here
// writes them otherwise.
func validWAFText(s string, text bool) bool {
	if len(s) == 0 || len(s) > MaxWAFText || !strings.HasPrefix(s, "version 1\n") || !utf8.ValidString(s) {
		return false
	}
	// As the module: no control byte anywhere but tab and line feed.
	for k := 0; k < len(s); k++ {
		if c := s[k]; c != '\n' && c != '\t' && (c < ' ' || c == 0x7f) {
			return false
		}
	}
	seen := map[string]bool{}
	for _, raw := range strings.Split(s, "\n") {
		line := strings.Trim(raw, " \t")
		name, value := line, ""
		if j := strings.IndexAny(line, " \t"); j >= 0 {
			name, value = line[:j], strings.Trim(line[j+1:], " \t")
		}
		if most, ok := textKeys[name]; ok && text {
			if seen[name] || !textValue(value, most, name == "block_page_message") {
				return false
			}
			seen[name] = true
			continue
		}
		for k := 0; k < len(raw); k++ {
			if c := raw[k]; c < ' ' || c >= 0x7f {
				return false
			}
		}
	}
	return true
}

// textValue is block_page::text: plain text of at most most characters,
// with escapes the two the message has.
func textValue(v string, most int, escapes bool) bool {
	if v == "" {
		return false
	}
	n := 0
	rs := []rune(v)
	for k := 0; k < len(rs); k++ {
		if appearance.Refused(rs[k]) {
			return false
		}
		if escapes && rs[k] == '\\' {
			if k+1 >= len(rs) || rs[k+1] != 'n' && rs[k+1] != '\\' {
				return false
			}
			k++
		}
		n++
	}
	return n <= most
}

// Listener is one port.
type Listener struct {
	Name   string
	Port   uint32
	Routes []Route
	// TLS, when set, makes the listener terminate TLS.
	TLS *ListenerTLS
	// L4, when set, makes the listener forward connections without reading
	// them (l4.go); it then has neither Routes nor TLS.
	L4 *L4Listener
}

// Route sends requests for a host and path prefix to a backend.
type Route struct {
	Name string
	// Hostnames may start with "*." for a wildcard. Empty means any host;
	// such a route also serves the paths that the routes of a specific host
	// do not cover.
	Hostnames []string
	// PathPrefix matches whole path segments: "/api" matches "/api" and
	// "/api/x" but not "/apix".
	PathPrefix string
	Backend    Backend
	// ExcludeHostnames are hostnames, exact or wildcard, that this route's
	// wildcard and any-host patterns must not serve even though they would
	// cover them. A hostname the route names itself is not affected. Each
	// gets a virtual host of its own, so a request for it can never fall
	// through to a broader one. This is how a hostname reserved for some
	// routes is kept from others on the same port.
	ExcludeHostnames []string
	// Unavailable makes the route answer 503 itself instead of forwarding.
	// It is how a route whose policy could not be worked out is kept from
	// being served without one: the path stays claimed, so the request does
	// not fall through to a broader route either.
	Unavailable bool
	// WAFConfig is this route's configuration for the WAF module, in the
	// module's text format. See Gateway.WAF.
	WAFConfig string
	// KeepWAF runs the WAF module on the route even where WAFConfig asks
	// nothing of it (see wafIdle): the route did not get the policy aimed at
	// it, and the module's view of it should not depend on what it fell
	// back to.
	KeepWAF bool
	// PathExact replaces PathPrefix: exactly one of the two is set.
	PathExact string
	// Method, Headers and Query narrow the match further; empty matches
	// anything.
	Method  string
	Headers []ValueMatch
	Query   []ValueMatch
	// Split, when set, replaces Backend: the route's traffic is shared
	// among these by weight.
	Split []WeightedBackend
	// InvalidWeight, with Split, is the share of the route's traffic that
	// belonged to backends that are invalid: it answers 500, as Gateway API
	// asks, while the valid backends in Split serve the rest.
	InvalidWeight uint32
	// NoBackend makes the route answer 500 itself, with neither Backend
	// nor Split set: what Gateway API asks for when a rule's backends are
	// invalid. Like Unavailable, it keeps the path, so the request does not
	// fall through to a broader route, possibly another owner's.
	NoBackend bool
	// RequestTimeout bounds the whole exchange with the backends, retries
	// included; 0 leaves Envoy's default. BackendRequestTimeout bounds each
	// try; 0 sets none apart from the whole.
	RequestTimeout        time.Duration
	BackendRequestTimeout time.Duration
	// Retry is the route owner's retry policy; nil retries only what
	// cannot have reached the backend (see safeRetryOn).
	Retry *Retry
	// GRPC serves gRPC: only gRPC requests are forwarded (anything else on
	// the same match answers 415), the backends are HTTP/2, and a call may
	// last up to its grpc-timeout header or MaxRequestTimeout.
	GRPC bool
	// Order breaks ties between routes that match equally specifically:
	// lower first. Gateway API gives the older route precedence.
	Order int
	// Owner and Index break the ties Order leaves, as Gateway API asks:
	// the owner ("namespace/name") alphabetically, then the match's place
	// in its route, rules and their matches in list order.
	Owner string
	Index int
	// Access restricts which clients may use the route; nil restricts
	// nobody. It is not applied to an Unavailable route, which refuses
	// everyone anyway.
	Access *Access
	// RequestHeaders and ResponseHeaders change headers on the way to the
	// backends and back (filters.go).
	RequestHeaders, ResponseHeaders HeaderMods
	// Redirect, when set, makes the route answer with a redirect; it then
	// has no backends.
	Redirect *Redirect
	// DirectResponse, when set, makes the route answer with it (http.go);
	// it then has no backends.
	DirectResponse *Response
	// Rewrite changes the host and path requests are forwarded with.
	Rewrite *Rewrite
	// Mirrors get copies of the route's requests.
	Mirrors []Mirror
	// CORS, when set, is the route's cross-origin policy (cors.go).
	CORS *CORS
	// Auth, when set, is the authentication the route asks for (auth.go).
	// It is not applied to an Unavailable route.
	Auth *RouteAuth
	// AuthPending makes a route with Auth answer 503 while its
	// authentication filters are in the chain but not yet known to be in
	// effect on the proxies: the route table goes to the listener a proxy
	// runs, which may still be one without them.
	AuthPending bool
}

// Backend is a set of endpoints that serve a route.
type Backend struct {
	Name      string
	Endpoints []Endpoint
	// HTTP2 makes the proxy speak HTTP/2 without TLS to the backend, as
	// gRPC servers expect.
	HTTP2 bool
	// Discovered: the endpoints are what endpoint discovery found ready
	// just now, and may be none; the proxy then answers 503, as it would to
	// a backend whose pods are all down. They must be IP addresses.
	Discovered bool
	// TLS, when set, makes the proxy speak TLS to the backend and verify
	// its certificate (upstreamtls.go).
	TLS *UpstreamTLS
	// Policy, when set, is the Service owner's BackendPolicy for it
	// (backendpolicy.go).
	Policy *BackendPolicy
	// mirror: the cluster only a route's mirrors send to (mirrorOf).
	mirror bool
}

// Endpoint is an IP address or DNS name and a port.
type Endpoint struct {
	Host string
	Port uint32
}

// Limits a caller that assembles a gateway from many owners has to stay
// within, or the gateway as a whole is refused.
const (
	MaxRoutes            = 10000
	MaxHostnamesPerRoute = 64
	// MaxTotalHostnames bounds the distinct hostnames of a gateway, counted
	// per listener; each becomes a virtual host. It deliberately does not
	// count how many routes name a hostname: a route attached under three
	// hostnames is still one route, and charging it three times would make
	// the route limit unreachable on any gateway with several hostnames.
	MaxTotalHostnames = 20000
	// MaxTotalEndpoints bounds the endpoints of a gateway, each backend's
	// counted once: a backend is one cluster, whatever uses it.
	MaxTotalEndpoints = 100000
	// MaxTotalClusters bounds the distinct backends of a gateway, each of
	// which becomes a cluster with its own pools and stats in every proxy.
	// It equals MaxRoutes, the bound when a route had one backend.
	MaxTotalClusters = MaxRoutes
	// MaxRouteEntries bounds, per listener, the size of the generated route
	// table: one entry for each hostname a route names, plus the number of
	// wildcard or any-host routes times the number of distinct hostnames.
	// Every hostname gets a virtual host that repeats the broader routes
	// covering it, so the table grows with that product, not with the sum;
	// a thousand of each would otherwise mean a million entries. Entries are
	// weighted by their matchers (see matchWeight), as each method, header or
	// query matcher is repeated with the entry.
	MaxRouteEntries = 200000
	// MaxListeners bounds a gateway's listeners.
	MaxListeners = 64
	// MaxTrustedProxies bounds Gateway.TrustedProxies.
	MaxTrustedProxies = 64
)

const (
	maxNameLen        = 253
	maxPathLen        = 1024
	maxListeners      = MaxListeners
	maxRoutes         = MaxRoutes
	maxHostnames      = MaxHostnamesPerRoute
	maxEndpoints      = 1024
	maxTotalHostnames = MaxTotalHostnames
	// Enough to fix a broken file without letting a hostile one produce an
	// error report of unbounded size.
	maxProblems = 50
)

// validName accepts DNS names: dot-separated labels of lower-case letters,
// digits and inner hyphens. They become Envoy resource names and metric
// labels, so the character set is an allow-list. Runs of hyphens are legal
// in a label (internationalised names use them) and must stay accepted, or a
// name Kubernetes allows would be refused here.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(label)-1
			if !ok {
				return false
			}
		}
	}
	return true
}

func validHostname(h string) bool {
	return validName(strings.TrimPrefix(h, "*."))
}

// validPathPrefix accepts an absolute path of plain characters. Escapes and
// dot segments are refused instead of interpreted: the listener normalises
// request paths, so a prefix written in a non-normal form would never match
// what the operator meant.
func validPathPrefix(p string) bool {
	if p == "" || len(p) > maxPathLen || p[0] != '/' {
		return false
	}
	if p != "/" && strings.HasSuffix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if p != "/" && (seg == "" || seg == "." || seg == "..") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				strings.IndexByte("-._~!$&'()*+,=:@", c) >= 0
			if !ok {
				return false
			}
		}
	}
	return true
}

func validPort(p uint32) bool { return p >= 1 && p <= 65535 }

var (
	// Ranges that embed an IPv4 address: an address here can reach the same
	// place as the embedded one.
	ipv4Compatible = netip.MustParsePrefix("::/96")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
	// metadataAddresses are cloud instance metadata services outside the
	// link-local range, which endpointHost refuses anyway (169.254.169.254
	// and its kind). A small explicit list, not a complete defence against
	// request forgery: anything else a cluster can reach stays reachable.
	metadataAddresses = []netip.Addr{
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud ECS
		netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
		netip.MustParseAddr("fd20:ce::254"),    // Google Compute Engine over IPv6
	}
)

// endpointHost checks a backend address and returns its canonical spelling.
//
// A backend is a place the gateway connects to on a tenant's say-so, so some
// destinations are refused: link-local (cloud metadata services), the
// unspecified address, multicast, and loopback unless the gateway allows it.
// A DNS name that resolves to such an address cannot be caught here.
func endpointHost(h string, allowLoopback bool) (canon string, isIP bool, ok bool) {
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", true, false
		}
		if addr.Is6() && !addr.Is4In6() && (ipv4Compatible.Contains(addr) || nat64.Contains(addr)) && !addr.IsLoopback() {
			return "", true, false
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || slices.Contains(metadataAddresses, addr) {
			return "", true, false
		}
		if addr.IsLoopback() && !allowLoopback {
			return "", true, false
		}
		return addr.String(), true, true
	}
	// A fully qualified name (a trailing dot) is looked up as it is, past
	// the resolver's search domains; judged without the dot.
	name := strings.TrimSuffix(h, ".")
	if !validName(name) {
		return "", false, false
	}
	// Resolvers may read "2852039166", "0xa9.0xfe.0xa9.0xfe" or "127.1" as
	// an address. No real top-level domain is numeric, so a name whose last
	// label looks like a number is never a legitimate host.
	last := name[strings.LastIndexByte(name, '.')+1:]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "", false, false
	}
	if (name == "localhost" || strings.HasSuffix(name, ".localhost")) && !allowLoopback {
		return "", false, false
	}
	return h, false, true
}

// MaxEndpointsPerBackend bounds the endpoints of one backend.
const MaxEndpointsPerBackend = maxEndpoints

// DiscoveredEndpointAllowed says whether an address endpoint discovery found
// may be a backend: an IP address, and none that a configured backend may not
// have either, loopback included.
func DiscoveredEndpointAllowed(addr string) bool {
	_, isIP, ok := endpointHost(addr, false)
	return ok && isIP
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Sprintf("%q", s)
}

// routeFieldProblems checks one route on its own: everything except the
// rules that involve other routes.
func routeFieldProblems(r Route, allowLoopback bool, cas *caMemo) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	problems = append(problems, matchProblems(r)...)
	problems = append(problems, retryProblems(r)...)
	problems = append(problems, grpcProblems(r)...)
	if len(r.Hostnames) > maxHostnames || len(r.ExcludeHostnames) > maxHostnames {
		add("more than %d hostnames", maxHostnames)
	} else {
		for _, h := range r.Hostnames {
			if h != "*" && !validHostname(h) {
				add("hostname is not valid: %s", quote(h))
			}
		}
		for _, h := range r.ExcludeHostnames {
			if !validHostname(h) {
				add("excluded hostname is not valid: %s", quote(h))
			}
		}
	}
	problems = append(problems, accessProblems(r.Access)...)
	problems = append(problems, filterProblems(r)...)
	problems = append(problems, authProblems(r)...)
	if len(r.Split) > 0 && (r.Backend.Name != "" || len(r.Backend.Endpoints) > 0) {
		add("a route has either one backend or a split, not both")
		return problems
	}
	if r.NoBackend && (len(r.Split) > 0 || r.Backend.Name != "" || len(r.Backend.Endpoints) > 0) {
		add("a route without backends names a backend")
		return problems
	}
	if len(r.Split) > MaxBackendsPerRoute {
		add("more than %d backends", MaxBackendsPerRoute)
		return problems
	}
	switch {
	case r.InvalidWeight > 0 && len(r.Split) == 0:
		add("an invalid backends' share needs a split")
	case uint64(r.InvalidWeight) > MaxBackendsPerRoute*MaxBackendWeight:
		add("the invalid backends' share is above %d", MaxBackendsPerRoute*MaxBackendWeight)
	}
	if len(r.Mirrors) > MaxMirrorsPerRoute {
		return problems
	}
	seen, seenMirror := map[string]bool{}, map[string]bool{}
	type listed struct {
		b      Backend
		weight uint32
		mirror bool
		aux    bool
	}
	var all []listed
	for _, wb := range r.backends() {
		all = append(all, listed{b: wb.Backend, weight: wb.Weight})
	}
	for _, m := range r.Mirrors {
		all = append(all, listed{b: m.Backend, mirror: true})
	}
	// The authentication's services are checked like backends; one of
	// them may be a backend of the route as well, as a mirror may.
	for _, b := range r.authBackends() {
		all = append(all, listed{b: b, aux: true})
	}
	for _, x := range all {
		b := x.b
		if x.weight > MaxBackendWeight {
			add("backend %s: weight is above %d", quote(b.Name), MaxBackendWeight)
		}
		if !validName(b.Name) {
			add("backend name is not a valid name: %s", quote(b.Name))
			continue
		}
		// A mirror may be one of the route's own backends, which is then one
		// cluster with the same endpoints; see Validate.
		if !x.aux && (x.mirror && seenMirror[b.Name] || !x.mirror && seen[b.Name]) {
			add("backend %s is listed twice", b.Name)
		}
		switch {
		case x.aux:
		case x.mirror:
			seenMirror[b.Name] = true
		default:
			seen[b.Name] = true
		}
		if len(b.Endpoints) == 0 && !b.Discovered {
			add("backend %s has no endpoints", b.Name)
		}
		if b.TLS != nil {
			for _, p := range upstreamTLSProblems(b.TLS, cas) {
				add("backend %s: %s", b.Name, p)
			}
		}
		for _, p := range policyProblems(b.Policy, false) {
			add("backend %s: %s", b.Name, p)
		}
		if len(b.Endpoints) > maxEndpoints {
			add("backend %s has more than %d endpoints", b.Name, maxEndpoints)
			continue
		}
		for _, e := range b.Endpoints {
			_, isIP, ok := endpointHost(e.Host, allowLoopback)
			if !ok {
				add("backend %s: endpoint host is not allowed: %s", b.Name, quote(e.Host))
			} else if b.Discovered && !isIP {
				add("backend %s: a discovered endpoint is not an address: %s", b.Name, quote(e.Host))
			}
			if !validPort(e.Port) {
				add("backend %s: endpoint port %d is out of range", b.Name, e.Port)
			}
		}
	}
	return problems
}

// ValidateRoute returns the problems of one route taken on its own. A caller
// that assembles a gateway from many owners uses it to leave out a bad route
// instead of losing the whole gateway to it.
func ValidateRoute(r Route, allowLoopback bool) []string {
	var problems []string
	if !validName(r.Name) {
		problems = append(problems, "route name is not a valid name: "+quote(r.Name))
	}
	// The guards' names are reserved, so that logs and tests can tell them
	// apart from routes someone configured.
	if strings.HasPrefix(r.Name, guardPrefix) {
		problems = append(problems, "route names starting with "+guardPrefix+" are reserved")
	}
	return append(problems, routeFieldProblems(r, allowLoopback, nil)...)
}

// Validate returns one message per problem, or nil. Generate refuses a
// gateway that has any.
func (g Gateway) Validate() []string { return g.validate(nil) }

// Usage is what a gateway holds of the limits Validate enforces, counted
// the way Validate counts them. A count stops where Validate gave up: it is
// then already past its limit.
type Usage struct {
	Listeners, Routes, Hostnames, Backends, Endpoints, AccessEntries int
}

// Usage counts g against the limits of Validate (MaxListeners, MaxRoutes,
// MaxTotalHostnames, MaxTotalClusters, MaxTotalEndpoints) and its
// access-list entries (GatewayAccessEntries).
func (g Gateway) Usage() Usage {
	var u Usage
	g.validate(&u)
	u.Listeners = len(g.Listeners)
	u.AccessEntries = GatewayAccessEntries(g)
	return u
}

func (g Gateway) validate(u *Usage) []string {
	var problems []string
	// Backends sharing one CA are checked once (review6 H-3).
	cas := &caMemo{}
	add := func(format string, args ...any) {
		switch {
		case len(problems) < maxProblems:
			problems = append(problems, fmt.Sprintf(format, args...))
		case len(problems) == maxProblems:
			problems = append(problems, "further problems omitted")
		}
	}

	if c := g.Challenge; c != nil {
		// The control plane's own setting, checked all the same: a bad one
		// would fail every listener's routes.
		if _, _, ok := endpointHost(c.Host, g.AllowLoopbackBackends); !ok || c.Port == 0 || c.Port > 65535 {
			add("challenge service address is not usable: %s:%d", quote(c.Host), c.Port)
		}
		if c.TLS != nil && !regexFits(sanRegex(c.TLS.ServerName)) {
			add("the challenge service's name is too long to verify its certificate by")
		}
		if g.WAF != nil && c.WAFConfig == "" {
			add("the challenge routes have no WAF configuration")
		}
	}
	problems = append(problems, CheckOperations(g.Operations)...)
	problems = append(problems, HTTPOptionsProblems(g.HTTP)...)
	if !validName(g.Name) {
		add("gateway name is not a valid name: %s", quote(g.Name))
	}
	problems = append(problems, g.Settings.Validate()...)
	if g.WAF != nil && !validWAFText(g.WAF.Config, true) {
		add(ProblemWAFText)
	}
	if len(g.TrustedProxies) > MaxTrustedProxies {
		add("more than %d trusted proxy ranges", MaxTrustedProxies)
	} else {
		for _, p := range g.TrustedProxies {
			switch {
			case !canonicalPrefix(p):
				add("trusted proxy range is not a canonical prefix: %s", quote(p.String()))
			case p.Bits() == 0:
				// Every address would be a trusted proxy, so any client
				// could name its own address in X-Forwarded-For.
				add("trusted proxy range %s covers every address", p)
			}
		}
	}
	// No listeners is valid: a Gateway whose only listeners are TLS or TCP
	// ports without routes has nothing to listen on (see kube), and is
	// still served. A file that names none is refused where it is read.
	secrets := map[string]bool{}
	if len(g.Secrets) > maxSecrets {
		add("more than %d secrets", maxSecrets)
	} else {
		for _, s := range g.Secrets {
			if secrets[s.Name] {
				add("secret %s is defined twice", quote(s.Name))
			}
			secrets[s.Name] = true
			for _, msg := range secretProblems(s) {
				add("%s", msg)
			}
		}
	}
	refs := 0
	for _, l := range g.Listeners {
		for _, msg := range tlsProblems(g, l, secrets) {
			add("%s", msg)
		}
		if l.TLS != nil {
			for _, c := range l.TLS.Chains {
				refs += len(c.Certificates)
			}
		}
	}
	if refs > maxCertRefs {
		add("more than %d certificate references in total", maxCertRefs)
	}
	if len(g.Listeners) > maxListeners {
		add("more than %d listeners", maxListeners)
		return problems
	}

	listenerNames := map[string]bool{}
	ports := map[uint32]bool{}
	// A backend name identifies one cluster for the whole gateway, so two
	// routes may share a name only if they mean the same endpoints.
	backends := map[string]string{}
	routes, hostnames, endpoints := 0, 0, 0
	clusterNames := map[string]bool{}
	endpointsCounted := map[string]bool{}
	if u != nil {
		defer func() {
			u.Routes, u.Hostnames, u.Backends, u.Endpoints = routes, hostnames, len(clusterNames), endpoints
		}()
	}
	for _, l := range g.Listeners {
		if !validName(l.Name) {
			add("listener name is not a valid name: %s", quote(l.Name))
			continue
		}
		if listenerNames[l.Name] {
			add("listener %s is defined twice", l.Name)
		}
		listenerNames[l.Name] = true
		if !validPort(l.Port) {
			add("listener %s: port %d is out of range", l.Name, l.Port)
		} else if ports[l.Port] {
			add("listener %s: port %d is already in use by another listener", l.Name, l.Port)
		}
		ports[l.Port] = true

		if l.L4 != nil {
			if len(l.Routes) > 0 || l.TLS != nil {
				add("listener %s: a listener that forwards connections has no HTTP routes or TLS of its own", l.Name)
			}
			routes += len(l.L4.Routes)
			if routes > maxRoutes {
				add("more than %d routes", maxRoutes)
				return problems
			}
			for _, msg := range l4Problems(l, g.AllowLoopbackBackends) {
				add("listener %s: %s", l.Name, msg)
			}
			// Counted as HTTP routes' backends are: one cluster and one set of
			// endpoints per name for the whole gateway.
			for _, r := range l.L4.Routes {
				hostnames += len(r.ServerNames)
				if len(r.Backends) > MaxBackendsPerRoute {
					continue
				}
				for _, wb := range r.Backends {
					b := wb.Backend
					if len(b.Endpoints) > maxEndpoints || !validName(b.Name) {
						continue
					}
					if !endpointsCounted[b.Name] {
						endpointsCounted[b.Name] = true
						endpoints += len(b.Endpoints)
					}
					clusterNames[b.Name] = true
					sig := endpointsSignature(canonicalEndpoints(b.Endpoints)) + "\x00l4"
					if b.Discovered {
						sig += "\x00discovered"
					}
					sig += b.Policy.signature()
					if prev, seen := backends[b.Name]; seen && prev != sig {
						add("listener %s route %s: backend %s is defined with different endpoints elsewhere", l.Name, r.Name, b.Name)
					}
					backends[b.Name] = sig
				}
			}
			hostnames += len(l.L4.Reserved)
			switch {
			case endpoints > MaxTotalEndpoints:
				add("more than %d endpoints in total", MaxTotalEndpoints)
				return problems
			case len(clusterNames) > MaxTotalClusters:
				add("more than %d distinct backends in total", MaxTotalClusters)
				return problems
			case hostnames > maxTotalHostnames:
				add("more than %d distinct hostnames in total", maxTotalHostnames)
				return problems
			}
			continue
		}

		routes += len(l.Routes)
		if routes > maxRoutes {
			add("more than %d routes", maxRoutes)
			return problems
		}
		routeNames := map[string]bool{}
		matches := map[string]string{}
		domains := map[string]bool{}
		broad, pairs := 0, 0
		for _, r := range l.Routes {
			if !validName(r.Name) {
				add("listener %s: route name is not a valid name: %s", l.Name, quote(r.Name))
				continue
			}
			if strings.HasPrefix(r.Name, guardPrefix) {
				add("listener %s: route name %s: names starting with %s are reserved", l.Name, quote(r.Name), guardPrefix)
				continue
			}
			where := "listener " + l.Name + " route " + r.Name
			if routeNames[r.Name] {
				add("%s is defined twice", where)
			}
			routeNames[r.Name] = true
			for _, msg := range routeFieldProblems(r, g.AllowLoopbackBackends, cas) {
				add("%s: %s", where, msg)
			}
			switch {
			case g.WAF != nil && !r.Unavailable && r.WAFConfig == "":
				add("%s: has no WAF configuration", where)
			case r.WAFConfig != "" && g.WAF == nil:
				add("%s: has a WAF configuration but the gateway has no WAF filter", where)
			case r.WAFConfig != "" && !validWAFText(r.WAFConfig, false):
				add("%s: the WAF configuration is not valid", where)
			}
			if len(r.Hostnames) > maxHostnames || len(r.ExcludeHostnames) > maxHostnames || len(r.Split) > MaxBackendsPerRoute || len(r.Mirrors) > MaxMirrorsPerRoute {
				continue
			}
			bad := false
			for _, wb := range r.clusterBackends() {
				bad = bad || len(wb.Backend.Endpoints) > maxEndpoints || !validName(wb.Backend.Name)
			}
			if bad {
				continue
			}
			// Once per backend: a backend is one cluster with one set of
			// endpoints, however many routes and listeners use it.
			for _, wb := range r.clusterBackends() {
				if !endpointsCounted[wb.Backend.Name] {
					endpointsCounted[wb.Backend.Name] = true
					endpoints += len(wb.Backend.Endpoints)
				}
			}
			if endpoints > MaxTotalEndpoints {
				add("more than %d endpoints in total", MaxTotalEndpoints)
				return problems
			}
			for _, wb := range r.clusterBackends() {
				clusterNames[wb.Backend.Name] = true
			}
			if len(clusterNames) > MaxTotalClusters {
				add("more than %d distinct backends in total", MaxTotalClusters)
				return problems
			}
			hosts := r.Hostnames
			if len(hosts) == 0 {
				hosts = []string{"*"}
			}
			isBroad := false
			for _, h := range hosts {
				isBroad = isBroad || h == "*" || strings.HasPrefix(h, "*.")
			}
			for _, h := range append(slices.Clone(hosts), r.ExcludeHostnames...) {
				if !domains[h] {
					domains[h] = true
					hostnames++
				}
			}
			if hostnames > maxTotalHostnames {
				add("more than %d distinct hostnames in total", maxTotalHostnames)
				return problems
			}
			// Entries are weighted by their matchers; see MaxRouteEntries.
			w := matchWeight(r)
			if isBroad {
				broad += w
			}
			pairs += len(hosts) * w
			if pairs+broad*len(domains) > MaxRouteEntries {
				add("listener %s: the route table would exceed %d entries", l.Name, MaxRouteEntries)
				return problems
			}
			for _, h := range hosts {
				// Two routes with the same host and prefix would make the
				// winner depend on ordering.
				key := h + "\x00" + MatchKey(r)
				if other, dup := matches[key]; dup {
					add("%s: same host and match as route %s", where, other)
				}
				matches[key] = r.Name
			}
			for _, wb := range r.clusterBackends() {
				b := wb.Backend
				sig := endpointsSignature(canonicalEndpoints(b.Endpoints))
				if b.HTTP2 {
					sig += "\x00h2"
				}
				if b.Discovered {
					sig += "\x00discovered"
				}
				sig += b.TLS.signatureWith(cas) + b.Policy.signature()
				// A mirror's cluster is a copy of its backend's: one
				// backend still has one definition.
				name := strings.TrimSuffix(b.Name, mirrorSuffix)
				if !b.mirror {
					name = b.Name
				}
				if prev, seen := backends[name]; seen && prev != sig {
					add("%s: backend %s is defined with different endpoints elsewhere", where, name)
				}
				backends[name] = sig
			}
		}
		if _, total, ok := accessCost(l); ok && total > MaxAccessEntries {
			add("listener %s: the access rules in the route table would exceed %d entries", l.Name, MaxAccessEntries)
		}
	}
	for _, msg := range authConsistency(g) {
		add("%s", msg)
	}
	return problems
}
