package envoycfg

import (
	"fmt"
	"slices"
	"unicode/utf8"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"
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
	MaxErrorPageBody = 16 << 10
)

// ErrorPageStatuses are the gateway's own errors a page may replace. 401
// and 403 are not among them: authentication and access control answer
// those, and their meaning must not be dressed over.
var ErrorPageStatuses = []uint32{404, 502, 503, 504}

// gatewayErrorFlags are the response flags of the errors a page replaces:
// no route or cluster, and the upstream failures. A local reply without one
// of them came from a filter (the WAF's block and challenge pages,
// authentication, access control) or from a route's own direct response,
// and is left as it is.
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

// localReplyConfig puts the error pages on the gateway's own errors. Each
// mapper needs the status, a flag of gatewayErrorFlags, and a request that
// is not gRPC, whose client reads grpc-status, not a page. The page is the
// mapper's body, and the format only names it (%LOCAL_REPLY_BODY%), so a
// "%" in the page is text: nothing of the request is put into it.
func localReplyConfig(o HTTPOptions) *hcmv3.LocalReplyConfig {
	if len(o.ErrorPages) == 0 {
		return nil
	}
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
	pages := slices.Clone(o.ErrorPages)
	slices.SortFunc(pages, func(a, b Response) int { return int(a.Status) - int(b.Status) })
	out := &hcmv3.LocalReplyConfig{}
	for _, p := range pages {
		status := &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_StatusCodeFilter{StatusCodeFilter: &accesslogv3.StatusCodeFilter{
			Comparison: &accesslogv3.ComparisonFilter{
				Op: accesslogv3.ComparisonFilter_EQ,
				// The runtime key is required; no runtime layer sets it.
				Value: &corev3.RuntimeUInt32{DefaultValue: p.Status, RuntimeKey: fmt.Sprintf("mxwaf.error_page.%d", p.Status)},
			},
		}}}
		out.Mappers = append(out.Mappers, &hcmv3.ResponseMapper{
			Filter: &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_AndFilter{AndFilter: &accesslogv3.AndFilter{
				Filters: []*accesslogv3.AccessLogFilter{status, flags, notGRPC},
			}}},
			StatusCode: wrapperspb.UInt32(p.Status),
			Body:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: p.Body}},
			BodyFormatOverride: &corev3.SubstitutionFormatString{
				Format:      &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "%LOCAL_REPLY_BODY%"}}},
				ContentType: ResponseContentTypes[p.ContentType],
			},
			HeadersToAdd: fixedHeaders("", true),
		})
	}
	return out
}
