package envoycfg

import (
	"fmt"
	"slices"
	"unicode/utf8"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	celv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// HTTPOptions are what a platform opens beyond the protocol guards, and the
// pages it puts on the gateway's own errors. The zero value is the strict
// default. They belong to the whole gateway: the method guard leads every
// virtual host, and HTTP/1.0 is decided by the connection's codec, before
// any route is known.
type HTTPOptions struct {
	// ExtraMethods are let through the method guard besides AllowedMethods;
	// each must be one of OpenableMethods.
	ExtraMethods []string
	// HTTP10 accepts HTTP/1.0 requests. A request without Host is still
	// refused: no default host is guessed for it.
	HTTP10 bool
	// ErrorPages replace the body of the gateway's own 404, 502, 503 and
	// 504 (see localReplyConfig); at most one per status.
	ErrorPages []Response
}

// Response is a fixed answer: a route's direct response or an error page.
type Response struct {
	Status uint32
	// ContentType is a key of ResponseContentTypes.
	ContentType string
	Body        string
}

// OpenableMethods are the methods a platform may open: registered with IANA
// and known to Envoy's HTTP/1 parser without allow_custom_methods (WebDAV,
// CalDAV, DeltaV). TRACE and TRACK echo the request, credentials included;
// CONNECT opens a tunnel nothing inspects; PRI is the HTTP/2 preface. None
// of them is here, nor is any method of the parser's own invention.
var OpenableMethods = []string{
	"ACL", "BIND", "CHECKOUT", "COPY", "LINK", "LOCK", "MERGE", "MKACTIVITY", "MKCALENDAR", "MKCOL",
	"MOVE", "PROPFIND", "PROPPATCH", "REBIND", "REPORT", "SEARCH", "UNBIND", "UNLINK", "UNLOCK",
}

// ResponseContentTypes are the types a fixed answer may have, and the
// header each is sent with. Text names its charset, so that a browser does
// not guess one.
var ResponseContentTypes = map[string]string{
	"text/plain":       "text/plain; charset=utf-8",
	"text/html":        "text/html; charset=utf-8",
	"application/json": "application/json",
}

const (
	// MaxDirectResponseBody is Envoy's own default bound on a route table's
	// direct response bodies; staying within it keeps every owner's table
	// loadable.
	MaxDirectResponseBody = 4096
	// MaxErrorPageBody bounds an error page; it is in every HTTP listener.
	// The gateway's own page for one status (ErrorPageDefault) is some
	// 18 KB, and is where an administrator starts from.
	MaxErrorPageBody = 32 << 10
)

// ErrorPageStatuses are the gateway's own errors a page may replace. 401
// and 403 are not among them: authentication and access control answer
// those, and their meaning must not be dressed over.
var ErrorPageStatuses = []uint32{404, 502, 503, 504}

// gatewayErrorFlags are the response flags of the errors a page replaces:
// no route or cluster, and the upstream failures. A local reply without one
// of them came from a filter (the WAF's block and challenge pages,
// authentication, access control) or from a route's own direct response,
// and is left as it is by these pages; an access list's refusal gets the
// block page instead (accessDeniedMappers).
var gatewayErrorFlags = []string{"NR", "NC", "UH", "UF", "UO", "URX", "UT", "UC", "UR", "UPE"}

// HTTPOptionsProblems checks a gateway's HTTP options alone, for a caller
// that reads them from elsewhere than the rest of the gateway.
func HTTPOptionsProblems(o HTTPOptions) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if len(o.ExtraMethods) > len(OpenableMethods) {
		add("more than %d extra methods", len(OpenableMethods))
	} else {
		seen := map[string]bool{}
		for _, m := range o.ExtraMethods {
			switch {
			case seen[m]:
				add("method %s is opened twice", quote(m))
			case slices.Contains(AllowedMethods, m):
				add("method %s is always allowed", quote(m))
			case !slices.Contains(OpenableMethods, m):
				add("method %s cannot be opened", quote(m))
			}
			seen[m] = true
		}
	}
	if len(o.ErrorPages) > len(ErrorPageStatuses) {
		add("more than %d error pages", len(ErrorPageStatuses))
		return problems
	}
	statuses := map[uint32]bool{}
	for _, p := range o.ErrorPages {
		if !slices.Contains(ErrorPageStatuses, p.Status) {
			add("an error page for status %d is not supported", p.Status)
			continue
		}
		if statuses[p.Status] {
			add("two error pages for status %d", p.Status)
		}
		statuses[p.Status] = true
		for _, msg := range responseProblems(p, MaxErrorPageBody) {
			add("error page %d: %s", p.Status, msg)
		}
		if p.Body == "" {
			add("error page %d is empty", p.Status)
		}
	}
	return problems
}

// DirectResponseProblems checks a route's fixed answer.
func DirectResponseProblems(r Response) []string {
	var problems []string
	if !(r.Status >= 200 && r.Status <= 299 || r.Status >= 400 && r.Status <= 599) {
		// 1xx is not a final answer and 3xx belongs to RequestRedirect.
		problems = append(problems, fmt.Sprintf("status %d is not 200-299 or 400-599", r.Status))
	}
	if (r.Status == 204 || r.Status == 205) && r.Body != "" {
		problems = append(problems, fmt.Sprintf("status %d has no body", r.Status))
	}
	return append(problems, responseProblems(r, MaxDirectResponseBody)...)
}

func responseProblems(r Response, maxBody int) []string {
	var problems []string
	if _, ok := ResponseContentTypes[r.ContentType]; !ok {
		problems = append(problems, "content type "+quote(r.ContentType)+" is not text/plain, text/html or application/json")
	}
	switch {
	case len(r.Body) > maxBody:
		problems = append(problems, fmt.Sprintf("the body is larger than %d bytes", maxBody))
	case !utf8.ValidString(r.Body):
		problems = append(problems, "the body is not UTF-8")
	}
	return problems
}

// fixedHeaders go with every fixed answer: the type is the one named, never
// sniffed from a body.
func fixedHeaders(contentType string, noStore bool) []*corev3.HeaderValueOption {
	set := func(k, v string) *corev3.HeaderValueOption {
		return &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: k, Value: v},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}
	}
	out := []*corev3.HeaderValueOption{set("x-content-type-options", "nosniff")}
	if contentType != "" {
		out = append(out, set("content-type", ResponseContentTypes[contentType]))
	}
	if noStore {
		// An error is not the resource: a cache in front must not keep it.
		out = append(out, set("cache-control", "no-store"))
	}
	return out
}

// directResponse is a route's fixed answer. The body is a plain data source
// and body_format is never set: Envoy would read "%REQ(...)%" in a format
// as a command and could echo the request into the page.
func directResponse(r *Response) *routev3.DirectResponseAction {
	a := &routev3.DirectResponseAction{Status: r.Status}
	if r.Body != "" {
		a.Body = &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: r.Body}}
	}
	return a
}

// localReplyConfig puts the pages on the gateway's own answers. A page set
// for a status (HTTPOptions.ErrorPages) needs the status, a flag of
// gatewayErrorFlags, and a request that is not gRPC, whose client reads
// grpc-status, not a page; it is the mapper's body, and the format only
// names it (%LOCAL_REPLY_BODY%), so a "%" in it is text: nothing of the
// request is put into it. The installation's page (visitorPage) is one per
// listener, some 14 KB, whatever the listener's routes.
func localReplyConfig(g Gateway) (*hcmv3.LocalReplyConfig, error) {
	o, look := g.HTTP, g.Look
	notGRPC := &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_HeaderFilter{HeaderFilter: &accesslogv3.HeaderFilter{
		Header: &routev3.HeaderMatcher{
			Name: "content-type",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
				MatchPattern: &matcherv3.StringMatcher_Prefix{Prefix: "application/grpc"},
			}},
			InvertMatch: true,
			// Without it a request with no content type matches nothing,
			// inverted or not (measured on Envoy 1.39.4: no page at all).
			TreatMissingHeaderAsEmpty: true,
		},
	}}}
	flags := &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_ResponseFlagFilter{
		ResponseFlagFilter: &accesslogv3.ResponseFlagFilter{Flags: slices.Clone(gatewayErrorFlags)},
	}}
	out := &hcmv3.LocalReplyConfig{}
	pages := slices.Clone(o.ErrorPages)
	slices.SortFunc(pages, func(a, b Response) int { return int(a.Status) - int(b.Status) })
	custom := map[uint32]bool{}
	// A page a GatewayClass or the file sets for a status wins over the
	// installation's, being the more particular: it comes first.
	for _, p := range pages {
		custom[p.Status] = true
		out.Mappers = append(out.Mappers, &hcmv3.ResponseMapper{
			Filter:     and(statusIs(p.Status, fmt.Sprintf("mxwaf.error_page.%d", p.Status)), flags, notGRPC),
			StatusCode: wrapperspb.UInt32(p.Status),
			Body:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: p.Body}},
			BodyFormatOverride: &corev3.SubstitutionFormatString{
				Format:      &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "%LOCAL_REPLY_BODY%"}}},
				ContentType: ResponseContentTypes[p.ContentType],
			},
			HeadersToAdd: fixedHeaders("", true),
		})
	}

	// The installation's page, for a browser navigating: the refusal of an
	// access list (told by its details, see below), the catch-all's answer,
	// and the gateway's own errors without a page of their own. An API
	// client keeps the short answer it always had, but for the refusal and
	// the catch-all, whose lines follow.
	refused, err := celIs("response.code_details.startsWith('rbac_access_denied')")
	if err != nil {
		return nil, err
	}
	// The cheap tests first: CEL is evaluated only on a 403 that is not
	// gRPC, the AND stopping at the first that fails.
	forbidden := and(statusIs(403, "mxwaf.access_denied_page"), refused)
	// Everything the gateway may answer with, whatever routes the listener
	// has: a route appearing or going changes the route table alone, and
	// the proxies drain no connection for it.
	shown := []appearance.Page{appearance.PageDenied, appearance.PageNoSite}
	answers := []*accesslogv3.AccessLogFilter{forbidden}
	noSite, err := celIs("xds.route_name == '" + noSiteRoute + "'")
	if err != nil {
		return nil, err
	}
	caught := []*accesslogv3.AccessLogFilter{and(statusIs(404, "mxwaf.default_site.no-site"), noSite)}
	lines := []string{"No site is set up for this host.\n"}
	if g.Welcome {
		welcome, err := celIs("xds.route_name == '" + welcomeRoute + "'")
		if err != nil {
			return nil, err
		}
		shown = append(shown, appearance.PageWelcome)
		caught = append(caught, and(statusIs(welcomeStatus, "mxwaf.default_site.welcome"), welcome))
		lines = append(lines, "MXWAF is running; no site is set up yet.\n")
	}
	answers = append(answers, caught...)
	for _, d := range defaultErrorPages {
		if custom[d.status] {
			continue
		}
		shown = append(shown, d.page)
		answers = append(answers, and(statusIs(d.status, fmt.Sprintf("mxwaf.default_page.%d", d.status)), flags))
	}
	out.Mappers = append(out.Mappers, pageMapper(look, shown, and(notGRPC, navigation(), or(answers...))))
	out.Mappers = append(out.Mappers, plainMapper(and(notGRPC, forbidden), "Request blocked.\n"))
	for i, c := range caught {
		out.Mappers = append(out.Mappers, plainMapper(and(notGRPC, c), lines[i]))
	}
	// An API client is told in a line, not in the proxy's own words: those
	// name why the backend could not be reached (connection refused, reset,
	// TLS failure), which is the gateway's business, not the client's. gRPC
	// included: for a request Envoy takes for gRPC it puts the body into
	// grpc-message, and any content type may be sent to ask for that.
	for _, d := range defaultErrorPages {
		if custom[d.status] || d.line == "" {
			continue
		}
		out.Mappers = append(out.Mappers, plainMapper(and(statusIs(d.status, fmt.Sprintf("mxwaf.default_line.%d", d.status)), flags), d.line))
	}
	return out, nil
}

// defaultErrorPages are the gateway's own errors that get the installation's
// page by default.
// line is what an API client gets instead; a 404 of the gateway's own has
// no body to replace.
var defaultErrorPages = []struct {
	status uint32
	page   appearance.Page
	line   string
}{
	{404, appearance.PageNotFound, ""},
	{502, appearance.PageBadGateway, "Bad gateway.\n"},
	{503, appearance.PageUnavailable, "Service unavailable.\n"},
	{504, appearance.PageTimeout, "Gateway timeout.\n"},
}

func and(fs ...*accesslogv3.AccessLogFilter) *accesslogv3.AccessLogFilter {
	return &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_AndFilter{AndFilter: &accesslogv3.AndFilter{Filters: fs}}}
}

func or(fs ...*accesslogv3.AccessLogFilter) *accesslogv3.AccessLogFilter {
	if len(fs) == 1 {
		return fs[0]
	}
	return &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_OrFilter{OrFilter: &accesslogv3.OrFilter{Filters: fs}}}
}

// statusIs matches one status. The runtime key is required; no runtime
// layer sets it.
func statusIs(status uint32, key string) *accesslogv3.AccessLogFilter {
	return &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_StatusCodeFilter{StatusCodeFilter: &accesslogv3.StatusCodeFilter{
		Comparison: &accesslogv3.ComparisonFilter{
			Op:    accesslogv3.ComparisonFilter_EQ,
			Value: &corev3.RuntimeUInt32{DefaultValue: status, RuntimeKey: key},
		},
	}}}
}

// celIs matches what a CEL expression holds true. An expression that fails
// to evaluate is false: the reply keeps Envoy's own body.
func celIs(expr string) (*accesslogv3.AccessLogFilter, error) {
	cel, err := packed(&celv3.ExpressionFilter{Expression: expr})
	if err != nil {
		return nil, err
	}
	return &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_ExtensionFilter{
		ExtensionFilter: &accesslogv3.ExtensionFilter{
			Name:       "envoy.access_loggers.extension_filters.cel",
			ConfigType: &accesslogv3.ExtensionFilter_TypedConfig{TypedConfig: cel},
		},
	}}, nil
}

// pageMapper answers what filter matches with the visitor page holding the
// texts of pages, in the installation's look, keeping the reply's status.
func pageMapper(look appearance.Settings, pages []appearance.Page, filter *accesslogv3.AccessLogFilter) *hcmv3.ResponseMapper {
	format, csp := visitorPage(look, pages)
	return &hcmv3.ResponseMapper{
		Filter: filter,
		BodyFormatOverride: &corev3.SubstitutionFormatString{
			Format:      &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: format}}},
			ContentType: "text/html; charset=utf-8",
		},
		HeadersToAdd: append(fixedHeaders("", true),
			&corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: "referrer-policy", Value: "no-referrer"}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
			&corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: "content-security-policy", Value: csp}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
		),
	}
}

// plainMapper answers what filter matches with a line of text.
func plainMapper(filter *accesslogv3.AccessLogFilter, line string) *hcmv3.ResponseMapper {
	return &hcmv3.ResponseMapper{
		Filter: filter,
		Body:   &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: line}},
		BodyFormatOverride: &corev3.SubstitutionFormatString{
			Format:      &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "%LOCAL_REPLY_BODY%"}}},
			ContentType: "text/plain; charset=utf-8",
		},
		HeadersToAdd: fixedHeaders("", true),
	}
}

// The refusal of an access list is told by its response code details,
// which the RBAC filter sets and no other filter does; it sets no response
// flag. The WAF module's own answers carry "mxwaf_*" details and are never
// matched. Without the page the client reads Envoy's own "RBAC: access
// denied".

// The catch-all route of a listener's route table (see routeConfig), by
// whether the listener has any route: told apart by name, which no route
// of a user's can take (route names never start with a dot).
const (
	welcomeStatus = 200
	welcomeRoute  = ".mxwaf-welcome"
	noSiteRoute   = ".mxwaf-no-site"
)

// catchAllRoute is the catch-all route a listener gets (see catchAll), if
// any: none when a route serves any host, which leaves nothing to catch.
func catchAllRoute(g Gateway, l Listener) (name string, status uint32, ok bool) {
	for _, r := range l.Routes {
		if len(r.Hostnames) == 0 || slices.Contains(r.Hostnames, "*") {
			return "", 0, false
		}
	}
	if len(l.Routes) == 0 && g.Welcome {
		return welcomeRoute, welcomeStatus, true
	}
	return noSiteRoute, 404, true
}

// navigation is the module's test for a browser navigating
// (challenge::is_navigation): GET or HEAD, and Sec-Fetch-Mode navigate with
// Sec-Fetch-Dest document, or, from a browser that sends no Sec-Fetch-Mode,
// an Accept naming text/html and no X-Requested-With. Guessing wrong costs
// a reader the page or a client the plain text, never the refusal.
func navigation() *accesslogv3.AccessLogFilter {
	header := func(name string, m *routev3.HeaderMatcher) *accesslogv3.AccessLogFilter {
		m.Name = name
		return &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_HeaderFilter{HeaderFilter: &accesslogv3.HeaderFilter{Header: m}}}
	}
	str := func(m *matcherv3.StringMatcher) *routev3.HeaderMatcher {
		return &routev3.HeaderMatcher{HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: m}}
	}
	exact := func(v string) *routev3.HeaderMatcher {
		return str(&matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: v}, IgnoreCase: true})
	}
	absent := func() *routev3.HeaderMatcher {
		return &routev3.HeaderMatcher{HeaderMatchSpecifier: &routev3.HeaderMatcher_PresentMatch{PresentMatch: true}, InvertMatch: true}
	}
	method := func(v string) *routev3.HeaderMatcher {
		return str(&matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: v}})
	}
	return and(
		or(header(":method", method("GET")), header(":method", method("HEAD"))),
		or(
			and(header("sec-fetch-mode", exact("navigate")), header("sec-fetch-dest", exact("document"))),
			and(
				header("sec-fetch-mode", absent()),
				header("accept", str(&matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Contains{Contains: "text/html"}, IgnoreCase: true})),
				header("x-requested-with", absent()),
			),
		),
	)
}
