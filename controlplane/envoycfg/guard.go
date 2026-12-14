package envoycfg

import (
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
)

// Protocol guards: requests refused before routing, whatever the WAF mode.
// Each is a request that two HTTP parsers could read differently, the proxy
// and the backend, so there is nothing for the WAF to judge; it is refused
// at the door. Whether a value is an attack is the WAF's question, not these.

// AllowedMethods are the methods a route can be reached with, unless the
// platform opens more (HTTPOptions.ExtraMethods). Anything else, TRACE
// included, is answered 405. CONNECT never matches a path and gets 404
// from the router, as there is no CONNECT route.
var AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

const guardPrefix = "mxwaf-guard-"

// authorityPattern is what an authority may look like: a host name or IPv4
// address of dot-separated, non-empty labels of letters, digits, '-' and
// '_', or a bracketed IPv6 address, then an optional numeric port of up to
// five digits (99999 passes; only the shape is checked). A list of what is
// allowed rather than of what is not: a forbidden-character list let
// "evil.com;.example.com" or "a%40b" through to a wildcard virtual host.
// RE2, as Envoy's safe_regex. IPv6 zone ids are refused.
//
// No empty label and no trailing dot. The guard sees Host after
// strip_trailing_host_dot, which removes one dot only: a client's
// "shop.example.com." arrives as "shop.example.com" and passes, while
// "shop.example.com..", "shop..example.com" or ".shop.example.com" match no
// named virtual host and fell to "*" (measured on Envoy 1.39.4), whose WAF
// level and authentication may differ, though a backend that normalises the
// name would serve shop.
//
// It must stay. With ignore_port_in_host_matching Envoy takes everything
// after the last ':' as the port without checking it is numeric, so
// "a.example:@evil.example" or "a.example:abc" selects the a.example virtual
// host; no port is removed from Host, so the value would be forwarded as sent
// and a redirect on a wildcard or any-host virtual host would copy it into
// Location ("https://a.example:@evil.example/"). Measured on Envoy 1.39.4.
const authorityPattern = `^(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`

// guardRoutes come first in every virtual host.
//
// Envoy joins repeated request headers with a comma before routing. Two Host
// headers become one authority with a comma, which matches no named virtual
// host and falls to a broader one, while the backend receives the joined
// value; two Content-Type headers leave the body's type ambiguous. A host
// name never contains a comma, so there a comma means repetition. A media
// type almost never does: a quoted multipart boundary or parameter may, and
// such a request is refused as well (a known false positive, accepted for
// the ambiguity it removes).
//
// A literal "host" header next to the authority (possible in HTTP/2) cannot
// be guarded here: in route matching Envoy treats "host" as another name for
// the authority, so a guard on it matches every request (measured on 1.39.4:
// it refused all traffic). Such a request relies on Envoy dropping the host
// header when an authority is present, which is not verified.
//
// extra are the methods the platform opened (HTTPOptions). Each is one more
// inverted exact matcher on the method guard, which Envoy ANDs with the
// expression: a single expression of every openable method is over the RE2
// program limit (MaxRegexProgram), and the default guard stays as it was.
func guardRoutes(extra []string, disabled *anypb.Any) []*routev3.Route {
	methods := strings.Join(AllowedMethods, "|")
	allowed := append(slices.Clone(AllowedMethods), extra...)
	guard := func(name string, status uint32, header *routev3.HeaderMatcher) *routev3.Route {
		r := &routev3.Route{
			Name: guardPrefix + name,
			Match: &routev3.RouteMatch{
				PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
				Headers:       []*routev3.HeaderMatcher{header},
			},
			Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: status}},
		}
		if status == 405 {
			// Required with a 405: the methods that would be accepted.
			r.ResponseHeadersToAdd = []*corev3.HeaderValueOption{{
				Header:       &corev3.HeaderValue{Key: "allow", Value: strings.Join(allowed, ", ")},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}}
		}
		if disabled != nil {
			r.TypedPerFilterConfig = map[string]*anypb.Any{wafFilterName: disabled}
		}
		return r
	}
	contains := func(s string) *matcherv3.StringMatcher {
		return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Contains{Contains: s}}
	}
	// First of all: no other route, the challenge's included, may see an
	// authority that would select a virtual host it does not name. There is
	// no counter of its own (Envoy's route and virtual cluster statistics do
	// not count direct responses, measured); downstream_rq_4xx,
	// rq_direct_response and the access log are what record it.
	badAuthority := guard("bad-authority", 400, &routev3.HeaderMatcher{
		Name: ":authority",
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: authorityPattern}},
		}},
		InvertMatch: true,
	})
	badAuthority.GetDirectResponse().Body = &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "bad request\n"}}
	method := guard("method", 405, &routev3.HeaderMatcher{
		Name: ":method",
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: "^(" + methods + ")$"}},
		}},
		InvertMatch: true,
	})
	for _, m := range extra {
		method.Match.Headers = append(method.Match.Headers, &routev3.HeaderMatcher{
			Name:                 ":method",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: m}}},
			InvertMatch:          true,
		})
	}
	return []*routev3.Route{
		badAuthority,
		method,
		guard("repeated-host", 400, &routev3.HeaderMatcher{
			Name: ":authority", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: contains(",")},
		}),
		guard("repeated-content-type", 400, &routev3.HeaderMatcher{
			Name: "content-type", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: contains(",")},
		}),
	}
}
