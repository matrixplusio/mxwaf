package envoycfg

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/proto"
)

// Route filters: header changes, redirects, rewrites and mirrors, as Gateway
// API's HTTPRoute filters ask for them (docs/design/gateway-api.md).
//
// All of them are carried out by the router, which is the last filter of the
// chain (see connectionManager): the WAF module sits before it and inspects
// the request as the client sent it, original path, host and headers; a
// redirect is answered only once the WAF has let the request through. A
// request blocked while its headers, or its buffered body, are inspected is
// not mirrored. One blocked later, in the response phase or in the body
// phase after its headers were let through (a body found over its limit
// midway, say), may already have been mirrored, in part or whole.

const (
	// MaxHeadersPerList is Gateway API's bound on each of a header filter's
	// set, add and remove lists.
	MaxHeadersPerList = 16
	// MaxHeaderValueLen is Gateway API's bound on one header value.
	MaxHeaderValueLen = 4096
	// MaxHeaderBytes bounds the names and values of all header changes of a
	// route together. A broad route is repeated in every virtual host of its
	// port, so its header changes are too.
	MaxHeaderBytes = 8 << 10
	// MaxMirrorsPerRoute bounds a route's mirrors; each is another copy of
	// every request, body included, sent to another backend.
	MaxMirrorsPerRoute = 4
	// MaxPrefixRewriteLen bounds a path prefix that a rewrite or redirect
	// replaces: the prefix becomes a regular expression, and Envoy refuses
	// the whole route table over one whose program is too large. An anchored
	// 131-character literal passed --mode validate on Envoy 1.39.4
	// (docs/design/challenge.md); this stays below it.
	MaxPrefixRewriteLen = 100
	// headerBytesPerEntry is how many bytes of header changes cost as much as
	// one more route table entry (see MatchWeight).
	headerBytesPerEntry = 512
)

// Header is one header a route sets or adds.
type Header struct {
	Name, Value string
}

// HeaderMods changes headers on the way to the backend or on the way back.
// Names are lower case.
type HeaderMods struct {
	// Set replaces a header, Add appends another value to it, Remove takes
	// it off.
	Set, Add []Header
	Remove   []string
}

func (m HeaderMods) empty() bool { return len(m.Set) == 0 && len(m.Add) == 0 && len(m.Remove) == 0 }

func (m HeaderMods) count() int { return len(m.Set) + len(m.Add) + len(m.Remove) }

func (m HeaderMods) bytes() int {
	n := 0
	// As sent to the proxy: every "%" is written twice (escapeHeaderValue).
	for _, h := range append(slices.Clone(m.Set), m.Add...) {
		n += len(h.Name) + len(escapeHeaderValue(h.Value))
	}
	for _, name := range m.Remove {
		n += len(name)
	}
	return n
}

// names lists every header name the changes touch.
func (m HeaderMods) names() []string {
	var out []string
	for _, h := range m.Set {
		out = append(out, h.Name)
	}
	for _, h := range m.Add {
		out = append(out, h.Name)
	}
	return append(out, m.Remove...)
}

// PathRewrite replaces a request's path: Full replaces all of it; otherwise
// Prefix replaces the part the route's PathPrefix matched, "" and "/" taking
// it off. Exactly one is set.
type PathRewrite struct {
	Full   string
	Prefix *string
}

// Redirect makes a route answer with a redirect instead of forwarding.
// Every part not set keeps the request's.
type Redirect struct {
	// Scheme is "http" or "https".
	Scheme   string
	Hostname string
	// Port 0 is derived as Gateway API says: the scheme's well-known port
	// when the scheme is set, else the listener's.
	Port   uint32
	Path   *PathRewrite
	Status uint32
}

// Rewrite changes the host and path a request is forwarded with.
type Rewrite struct {
	Hostname string
	Path     *PathRewrite
}

// Mirror sends a copy of a share of a route's requests to another backend,
// whose answers are dropped.
type Mirror struct {
	Backend Backend
	// PerMillion is the share mirrored, 0 to 1,000,000.
	PerMillion uint32
}

// redirectStatus maps the statuses Gateway API allows to Envoy's.
var redirectStatus = map[uint32]routev3.RedirectAction_RedirectResponseCode{
	301: routev3.RedirectAction_MOVED_PERMANENTLY,
	302: routev3.RedirectAction_FOUND,
	303: routev3.RedirectAction_SEE_OTHER,
	307: routev3.RedirectAction_TEMPORARY_REDIRECT,
	308: routev3.RedirectAction_PERMANENT_REDIRECT,
}

// gatewayWritten are the headers earlyHeaderSanitizer removes from what the
// client sent and Envoy writes afresh, or a trusted proxy did: the same list,
// so that the two cannot drift apart.
func gatewayWritten(name string) bool {
	return slices.Contains(forwardingHeaders, name) || name == "x-forwarded-proto" || name == "x-request-id"
}

// reservedHeader says why a route may not change a header, or "".
//
// Pseudo-headers, host and the framing headers would make the proxy and the
// backend read the request differently; so would the body's type and
// encoding on a request, which the WAF has parsed the body by. The
// forwarding headers and the request id are written by the gateway
// (earlyHeaderSanitizer): the client address, host and URL are believed from
// them, and WAF events carry the id. x-envoy-* are Envoy's own. mxwaf-pass
// carries challenge passes, which the WAF module consumes and takes off
// before forwarding; mxwaf's own names stay reserved as a whole.
func reservedHeader(name string, request bool) string {
	switch {
	case strings.HasPrefix(name, ":"):
		return "pseudo-headers cannot be changed"
	case name == "host":
		return "the host is changed by a URL rewrite, not as a header"
	case slices.Contains([]string{"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "upgrade", "trailer", "content-length"}, name):
		return "it frames the message"
	case strings.HasPrefix(name, "x-envoy-"):
		return "x-envoy- headers are the proxy's own"
	case request && (name == "content-type" || name == "content-encoding"):
		return "the WAF has read the body by it"
	case gatewayWritten(name):
		return "it is written by the gateway"
	case name == "mxwaf-pass", strings.HasPrefix(name, "mxwaf-"), strings.HasPrefix(name, "x-mxwaf-"):
		return "mxwaf- headers are reserved"
	}
	return ""
}

// validHeaderValue refuses what Gateway API's header value syntax does (CR,
// LF, NUL) and, more strictly, every other control character and anything
// outside ASCII: Envoy passes such bytes on, and two parsers may then read
// the header differently. Surrounding blanks are refused too, as Envoy trims
// them.
func validHeaderValue(v string) bool {
	if v == "" || len(v) > MaxHeaderValueLen || strings.TrimSpace(v) != v {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c != '\t' && (c < ' ' || c >= 0x7f) {
			return false
		}
	}
	return true
}

// HeaderModProblems checks one set of header changes on its own, for a caller
// that reports them before the route exists; request says which way they go.
func HeaderModProblems(what string, m HeaderMods, request bool) []string {
	return headerModProblems(what, m, request)
}

// headerModProblems checks one list of header changes on its own.
func headerModProblems(what string, m HeaderMods, request bool) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, what+": "+fmt.Sprintf(format, args...)) }
	if len(m.Set) > MaxHeadersPerList || len(m.Add) > MaxHeadersPerList || len(m.Remove) > MaxHeadersPerList {
		add("more than %d headers in one list", MaxHeadersPerList)
		return problems
	}
	// A name in two lists, or twice in one, leaves the outcome to the order
	// Envoy applies them in; refused instead.
	seen := map[string]bool{}
	for _, name := range m.names() {
		switch {
		case !validHeaderName(name):
			add("header name is not valid: %s", quote(name))
			continue
		case reservedHeader(name, request) != "":
			add("header %s cannot be changed: %s", name, reservedHeader(name, request))
		}
		if seen[name] {
			add("header %s is changed more than once", name)
		}
		seen[name] = true
	}
	for _, h := range append(slices.Clone(m.Set), m.Add...) {
		if !validHeaderValue(h.Value) {
			add("header %s: value is not valid", quote(h.Name))
		}
	}
	return problems
}

// validRewritePath accepts an absolute path of RFC 3986 path characters and
// percent escapes, without dot segments, empty segments, a query or a
// fragment. A trailing "/" is allowed. It is written into the request as is.
func validRewritePath(p string) bool {
	if p == "" || len(p) > maxPathLen || p[0] != '/' {
		return false
	}
	if p == "/" {
		return true
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p[1:], "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~!$&'()*+,;=:@", c) >= 0:
			case c == '%' && i+2 < len(seg) && isHex(seg[i+1]) && isHex(seg[i+2]):
				i += 2
			default:
				return false
			}
		}
	}
	return true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func pathRewriteProblems(what string, p *PathRewrite, r Route) []string {
	switch {
	case p == nil:
		return nil
	case (p.Full != "") == (p.Prefix != nil):
		return []string{what + ": exactly one of a full path and a prefix replacement must be set"}
	case p.Full != "" && !validRewritePath(p.Full):
		return []string{what + ": the path is not valid: " + quote(p.Full)}
	case p.Prefix == nil:
		return nil
	case *p.Prefix != "" && !validRewritePath(*p.Prefix):
		return []string{what + ": the prefix replacement is not valid: " + quote(*p.Prefix)}
	case r.PathPrefix == "":
		return []string{what + ": a prefix replacement needs a path prefix match"}
	case len(r.PathPrefix) > MaxPrefixRewriteLen:
		return []string{fmt.Sprintf("%s: a prefix replacement needs a matched prefix of at most %d characters", what, MaxPrefixRewriteLen)}
	}
	return nil
}

// filterProblems checks a route's filters on their own.
func filterProblems(r Route) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	problems = append(problems, headerModProblems("request headers", r.RequestHeaders, true)...)
	problems = append(problems, headerModProblems("response headers", r.ResponseHeaders, false)...)
	problems = append(problems, corsProblems(r.CORS)...)
	// A prefix replacement is an expression built from the route's path;
	// one too big for Envoy would take every owner's route table down.
	for _, p := range []*PathRewrite{redirectPath(r.Redirect), rewritePath(r.Rewrite)} {
		if p != nil && p.Prefix != nil && !regexFits(prefixRewrite(r.PathPrefix, *p.Prefix).Pattern.Regex) {
			add("the path prefix is too long to replace (at most about %d characters)", MaxRegexProgram-10)
		}
	}
	if r.CORS != nil && r.GRPC {
		add("a gRPC route takes no CORS policy")
	}
	for _, wb := range r.Split {
		problems = append(problems, headerModProblems("backend "+quote(wb.Backend.Name)+" request headers", wb.RequestHeaders, true)...)
		problems = append(problems, headerModProblems("backend "+quote(wb.Backend.Name)+" response headers", wb.ResponseHeaders, false)...)
		// Envoy applies the backend's and the route's changes in an order of
		// its own; one name in both is refused rather than left to it.
		for _, pair := range [][2]HeaderMods{{r.RequestHeaders, wb.RequestHeaders}, {r.ResponseHeaders, wb.ResponseHeaders}} {
			for _, name := range pair[1].names() {
				if slices.Contains(pair[0].names(), name) {
					add("header %s is changed both by the route and by backend %s", quote(name), quote(wb.Backend.Name))
				}
			}
		}
	}
	if n := headerBytes(r); n > MaxHeaderBytes {
		add("the header changes take %d bytes, more than %d", n, MaxHeaderBytes)
	}

	forwards := !r.NoBackend && r.Redirect == nil && r.DirectResponse == nil
	if d := r.DirectResponse; d != nil {
		switch {
		case r.Redirect != nil:
			add("a route cannot both answer directly and redirect")
		case r.Rewrite != nil:
			add("a route that answers directly has nothing to rewrite")
		case len(r.Mirrors) > 0:
			add("a route that answers directly has nothing to mirror")
		case r.NoBackend || len(r.Split) > 0 || r.Backend.Name != "" || len(r.Backend.Endpoints) > 0:
			add("a route that answers directly has no backends")
		case r.GRPC:
			add("a gRPC route cannot answer directly")
		case r.RequestTimeout != 0 || r.BackendRequestTimeout != 0 || r.Retry != nil:
			add("a route that answers directly has no timeouts or retries")
		}
		for _, p := range DirectResponseProblems(*d) {
			add("direct response: %s", p)
		}
		// Its own type wins over a header change that names one.
		for _, name := range r.ResponseHeaders.names() {
			if n := strings.ToLower(name); n == "content-type" || n == "x-content-type-options" {
				add("a route that answers directly sets %s itself", name)
			}
		}
	}
	if d := r.Redirect; d != nil {
		switch {
		case r.Rewrite != nil:
			add("a route cannot both redirect and rewrite")
		case len(r.Mirrors) > 0:
			add("a route that redirects has nothing to mirror")
		case r.NoBackend || len(r.Split) > 0 || r.Backend.Name != "" || len(r.Backend.Endpoints) > 0:
			add("a route that redirects has no backends")
		case r.GRPC:
			add("a gRPC route cannot redirect")
		case r.RequestTimeout != 0 || r.BackendRequestTimeout != 0 || r.Retry != nil:
			add("a route that redirects has no timeouts or retries")
		}
		if d.Scheme != "" && d.Scheme != "http" && d.Scheme != "https" {
			add("redirect scheme %s is not supported", quote(d.Scheme))
		}
		if d.Hostname != "" && !validName(d.Hostname) {
			add("redirect hostname is not valid: %s", quote(d.Hostname))
		}
		if d.Port > 65535 {
			add("redirect port %d is out of range", d.Port)
		}
		if _, ok := redirectStatus[d.Status]; !ok {
			add("redirect status %d is not supported", d.Status)
		}
		problems = append(problems, pathRewriteProblems("redirect", d.Path, r)...)
	}
	if w := r.Rewrite; w != nil {
		switch {
		case w.Hostname == "" && w.Path == nil:
			add("a rewrite changes nothing")
		case w.Hostname != "" && !validName(w.Hostname):
			add("rewrite hostname is not valid: %s", quote(w.Hostname))
		case r.GRPC:
			add("a gRPC route cannot rewrite")
		case !forwards && !r.Unavailable:
			add("a route without backends has nothing to rewrite")
		}
		problems = append(problems, pathRewriteProblems("rewrite", w.Path, r)...)
	}
	if len(r.Mirrors) > MaxMirrorsPerRoute {
		add("more than %d mirrors", MaxMirrorsPerRoute)
		return problems
	}
	if len(r.Mirrors) > 0 && !forwards && !r.Unavailable {
		add("a route without backends has nothing to mirror")
	}
	for _, m := range r.Mirrors {
		if m.PerMillion > 1_000_000 {
			add("mirror %s: the share is above all requests", quote(m.Backend.Name))
		}
	}
	return problems
}

// headerBytes is what a route's header changes take, its backends' included.
func headerBytes(r Route) int {
	n := r.RequestHeaders.bytes() + r.ResponseHeaders.bytes()
	for _, wb := range r.Split {
		n += wb.RequestHeaders.bytes() + wb.ResponseHeaders.bytes()
	}
	return n
}

// filterWeight is what a route's filters add to its route table entry; see
// MatchWeight.
func filterWeight(r Route) int {
	w := r.RequestHeaders.count() + r.ResponseHeaders.count() + len(r.Mirrors)
	for _, wb := range r.Split {
		w += wb.RequestHeaders.count() + wb.ResponseHeaders.count()
	}
	if r.Redirect != nil {
		w++
	}
	if r.Rewrite != nil {
		w++
	}
	if d := r.DirectResponse; d != nil {
		// The body is repeated with the entry in every virtual host.
		w += 1 + len(d.Body)/headerBytesPerEntry
	}
	if r.CORS != nil {
		w += 1 + corsBytes(r.CORS)/headerBytesPerEntry
	}
	return w + headerBytes(r)/headerBytesPerEntry
}

// escapeHeaderValue makes a value literal: Envoy reads "%...%" in a header
// value as a command (%REQ(cookie)%, %DOWNSTREAM_REMOTE_ADDRESS%), which a
// route owner must not be able to write.
func escapeHeaderValue(v string) string { return strings.ReplaceAll(v, "%", "%%") }

// headerOptions are a list of changes in Envoy's terms, and the names to
// remove.
func headerOptions(m HeaderMods) ([]*corev3.HeaderValueOption, []string) {
	var out []*corev3.HeaderValueOption
	for _, h := range m.Set {
		out = append(out, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: h.Name, Value: escapeHeaderValue(h.Value)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	for _, h := range m.Add {
		out = append(out, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: h.Name, Value: escapeHeaderValue(h.Value)},
			AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD,
		})
	}
	return out, slices.Clone(m.Remove)
}

// applyHeaderMods writes a route's own header changes onto its entry.
func applyHeaderMods(out *routev3.Route, r Route) {
	out.RequestHeadersToAdd, out.RequestHeadersToRemove = headerOptions(r.RequestHeaders)
	out.ResponseHeadersToAdd, out.ResponseHeadersToRemove = headerOptions(r.ResponseHeaders)
}

// prefixRewrite replaces a matched path prefix, for a rewrite and a redirect
// alike. Envoy's prefix_rewrite turns "/foo/bar" into "//bar" when "/foo" is
// replaced by "/", which Gateway API does not want, so a regular expression
// does it: Gateway API asks that "/foo", "/foo/" and "/foo/bar" under prefix
// "/foo" become "/xyz", "/xyz/" and "/xyz/bar", and with "" or "/" for a
// replacement "/", "/" and "/bar". The prefix is the route's, validated to
// path characters and quoted, so it is a literal; the replacement holds no
// backslash, so it holds no group reference. Only the path is matched, the
// query stays as it was.
func prefixRewrite(prefix, replacement string) *matcherv3.RegexMatchAndSubstitute {
	with := strings.TrimSuffix(replacement, "/")
	var pattern, sub string
	switch {
	case prefix == "/":
		// Every path starts with "/"; the replacement goes in front of it.
		pattern, sub = "^/", with+"/"
	case with == "":
		pattern, sub = "^"+regexp.QuoteMeta(prefix)+"(?:/|$)", "/"
	default:
		pattern, sub = "^"+regexp.QuoteMeta(prefix), with
	}
	return &matcherv3.RegexMatchAndSubstitute{Pattern: &matcherv3.RegexMatcher{Regex: pattern}, Substitution: sub}
}

func redirectPath(r *Redirect) *PathRewrite {
	if r == nil {
		return nil
	}
	return r.Path
}

func rewritePath(r *Rewrite) *PathRewrite {
	if r == nil {
		return nil
	}
	return r.Path
}

// fullPathRewrite replaces the whole path, the query left as it was.
func fullPathRewrite(path string) *matcherv3.RegexMatchAndSubstitute {
	return &matcherv3.RegexMatchAndSubstitute{Pattern: &matcherv3.RegexMatcher{Regex: "^/.*$"}, Substitution: path}
}

// defaultPort is a scheme's well-known port.
func defaultPort(scheme string) uint32 {
	if scheme == "https" {
		return 443
	}
	return 80
}

// redirectAction is a route's redirect in Envoy's terms, for the virtual host
// vhost it is generated into (a route appears in one per hostname). Gateway
// API asks for the port to be derived when it is not given: the well-known
// port of the scheme when the scheme is set, else the listener's; and for the
// port to be left out of Location when it is the scheme's well-known one.
// Envoy's https_redirect would apply its own rule, so the scheme is always
// written out, and the port only when it is not the scheme's default.
//
// Host reaches the router with the client's port (Gateway API wants it passed
// on), and Envoy 1.39.4 treats that port as follows (local experiments,
// 2026-11-03): port_redirect, once set, is written into Location even when it
// is the scheme's default (":443"), so it cannot be used for the default;
// unset, the request's port is kept, except the old scheme's default when the
// scheme changes; host_redirect drops the request's port altogether. So on an
// exact hostname the redirect names that hostname when it names none itself,
// which drops whatever port the client sent. On a wildcard or any-host
// virtual host there is no hostname to write without copying it from the
// request, so the request's Host stays, and with the default target port left
// unset the client's port would be copied into Location
// ("https://a.example:8080/", TLS to a plain port). That case is generated as
// two entries instead, see portedRedirect.
func redirectAction(d *Redirect, r Route, l Listener, vhost string) *routev3.RedirectAction {
	scheme := d.Scheme
	listenerScheme := "http"
	if l.TLS != nil {
		listenerScheme = "https"
	}
	port := d.Port
	if port == 0 {
		port = l.Port
		if scheme != "" {
			port = defaultPort(scheme)
		}
	}
	if scheme == "" {
		scheme = listenerScheme
	}
	// Only ever a configured name: the virtual host's own, never the
	// request's Host, so the target cannot be steered by the client.
	host := d.Hostname
	if host == "" && vhost != "*" && !strings.HasPrefix(vhost, "*.") {
		host = vhost
	}
	a := &routev3.RedirectAction{
		SchemeRewriteSpecifier: &routev3.RedirectAction_SchemeRedirect{SchemeRedirect: scheme},
		HostRedirect:           host,
		ResponseCode:           redirectStatus[d.Status],
	}
	if port != defaultPort(scheme) {
		a.PortRedirect = port
	}
	if p := d.Path; p != nil {
		if p.Prefix != nil {
			a.PathRewriteSpecifier = &routev3.RedirectAction_RegexRewrite{RegexRewrite: prefixRewrite(r.PathPrefix, *p.Prefix)}
		} else {
			a.PathRewriteSpecifier = &routev3.RedirectAction_PathRedirect{PathRedirect: p.Full}
		}
	}
	return a
}

// hostPortPattern matches an authority that carries a port. Envoy's
// safe_regex must match the whole value. Requests reaching it have passed
// the authority guard, so the host part is a name, an IPv4 address or a
// bracketed IPv6 address, and "[::1]" (no port) does not end in ":digits".
const hostPortPattern = `^.*:[0-9]+$`

// portedRedirect is the entry generated just before a redirect entry whose
// Location would otherwise copy the client's port: no host_redirect (a
// wildcard or any-host virtual host, no hostname in the rule) and no
// port_redirect (the target port is the target scheme's default). It is the
// same entry, same name, matchers and per-filter configuration, matching
// only an authority with a port, and with port_redirect set to the default
// port. Envoy then writes that port out ("https://a.example:443/", measured
// on Envoy 1.39.4) where it would have copied the client's; without a port
// in Host the original entry answers and Envoy writes none.
//
// It is not limited to a change of scheme: with the scheme kept Envoy keeps
// every client port (measured, ":8080" and ":80" alike), while Gateway API
// derives the target port from the rule and the listener, not from Host. The
// result is what an exact-hostname virtual host gives through host_redirect,
// and what Location was when every port was removed from Host. A client
// that came through a port mapping (NodePort, a load balancer changing
// ports) is sent to the default port, as everywhere else.
//
// nil when the entry needs no such twin.
func portedRedirect(out *routev3.Route) *routev3.Route {
	a := out.GetRedirect()
	if a == nil || a.HostRedirect != "" || a.PortRedirect != 0 {
		return nil
	}
	twin := proto.Clone(out).(*routev3.Route)
	twin.Match.Headers = append(twin.Match.Headers, &routev3.HeaderMatcher{
		Name: ":authority",
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: hostPortPattern}},
		}},
	})
	twin.GetRedirect().PortRedirect = defaultPort(a.GetSchemeRedirect())
	return twin
}

// redirectMaySplit reports whether a route's redirect may be generated with a
// portedRedirect twin. Without the listener and the virtual host the answer
// can only err on the side of yes: a redirect naming no scheme takes the
// listener's, so 80 and 443 both count, and so does a port of 0, which is
// the listener's port then. Only wildcard and any-host virtual hosts get the
// twin; the hostnames are not looked at either.
func redirectMaySplit(r Route) bool {
	d := r.Redirect
	if d == nil || r.Unavailable || d.Hostname != "" {
		return false
	}
	switch {
	case d.Port == 0:
		return true
	case d.Scheme != "":
		return d.Port == defaultPort(d.Scheme)
	default:
		return d.Port == 80 || d.Port == 443
	}
}

// applyRewrite writes a route's host and path rewrite onto its action. The
// host is a literal; auto_host_rewrite would take it from the backend's
// address instead.
func applyRewrite(a *routev3.RouteAction, r Route) {
	w := r.Rewrite
	if w == nil {
		return
	}
	if w.Hostname != "" {
		a.HostRewriteSpecifier = &routev3.RouteAction_HostRewriteLiteral{HostRewriteLiteral: w.Hostname}
	}
	if p := w.Path; p != nil {
		if p.Prefix != nil {
			a.RegexRewrite = prefixRewrite(r.PathPrefix, *p.Prefix)
		} else {
			a.RegexRewrite = fullPathRewrite(p.Full)
		}
	}
}

// applyMirrors writes a route's mirrors onto its action. The share is a
// fixed value: no runtime key, so nothing on the proxy can change it. Envoy
// appends "-shadow" to the mirrored request's host, which is left as it is.
func applyMirrors(a *routev3.RouteAction, g Gateway, r Route) {
	for _, m := range r.Mirrors {
		a.RequestMirrorPolicies = append(a.RequestMirrorPolicies, &routev3.RouteAction_RequestMirrorPolicy{
			Cluster: clusterName(g, mirrorOf(m.Backend)),
			RuntimeFraction: &corev3.RuntimeFractionalPercent{DefaultValue: &typev3.FractionalPercent{
				Numerator: m.PerMillion, Denominator: typev3.FractionalPercent_MILLION,
			}},
		})
	}
}
