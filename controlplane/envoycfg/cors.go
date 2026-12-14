package envoycfg

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const corsFilterName = "envoy.filters.http.cors"

// CORS is a route's cross-origin policy. Header names are lower case.
type CORS struct {
	AllowOrigins []CORSOrigin
	// AllowMethods is ["*"] or methods of CORSMethods.
	AllowMethods []string
	// AllowHeaders and ExposeHeaders are ["*"] or header names.
	AllowHeaders, ExposeHeaders []string
	// MaxAgeSeconds is 1 to MaxCORSMaxAge.
	MaxAgeSeconds    uint32
	AllowCredentials bool
}

// CORSOrigin is one allowed origin.
type CORSOrigin struct {
	// Any is "*", every origin; the other fields are then empty.
	Any bool
	// Scheme is "http" or "https".
	Scheme string
	// Host is lower case. With Subdomains it is a suffix the origin's host
	// must be strictly below ("*.example.com" gives "example.com"); empty
	// with Subdomains is any host ("https://*").
	Host       string
	Subdomains bool
	// Port is 0 when the origin has none.
	Port uint32
}

// Bounds of a CORS policy: Gateway API's, and a day for maxAge, past which
// no browser keeps a preflight.
const (
	MaxCORSOrigins     = 64
	MaxCORSMethods     = 9
	MaxCORSHeaders     = 64
	MaxCORSHeaderBytes = 256
	MaxCORSMaxAge      = 86400
)

// CORSMethods are the methods a CORS policy may name.
var CORSMethods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}

// corsProblems checks a policy again on the generator's side.
func corsProblems(c *CORS) []string {
	if c == nil {
		return nil
	}
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if len(c.AllowOrigins) > MaxCORSOrigins || len(c.AllowMethods) > MaxCORSMethods || len(c.AllowHeaders) > MaxCORSHeaders || len(c.ExposeHeaders) > MaxCORSHeaders {
		add("CORS lists are over their bounds")
		return out
	}
	for _, o := range c.AllowOrigins {
		switch {
		case o.Any && (o.Scheme != "" || o.Host != "" || o.Subdomains || o.Port != 0):
			add("CORS origin \"*\" has other fields set")
		case o.Any:
		case o.Scheme != "http" && o.Scheme != "https":
			add("CORS origin scheme %s is not http or https", quote(o.Scheme))
		case o.Host == "" && !o.Subdomains || o.Host != "" && (!validName(o.Host) || strings.ToLower(o.Host) != o.Host):
			add("CORS origin host %s is not valid", quote(o.Host))
		case o.Port > 65535:
			add("CORS origin port is out of range")
		case !originFits(o):
			// Envoy would refuse the expression, and with it the route
			// table of every route on the listener.
			add("CORS wildcard origin %s is too long to match; use a shorter domain or list the origins", quote(o.Host))
		}
	}
	if c.AllowCredentials && slices.ContainsFunc(c.AllowOrigins, func(o CORSOrigin) bool { return o.Any }) {
		add("CORS credentials cannot go with the \"*\" origin")
	}
	for _, m := range c.AllowMethods {
		if m != "*" && !slices.Contains(CORSMethods, m) {
			add("CORS method %s is not allowed", quote(m))
		}
	}
	for _, list := range [][]string{c.AllowMethods, c.AllowHeaders, c.ExposeHeaders} {
		if len(list) > 1 && slices.Contains(list, "*") {
			add("CORS \"*\" must be alone in its list")
		}
		// Browsers read "*" literally on a request with credentials, and
		// Envoy's filter writes the configured value as is, so it cannot do
		// what the specification asks there (echo the request's).
		if c.AllowCredentials && slices.Contains(list, "*") {
			add("CORS \"*\" in methods or headers cannot go with credentials")
		}
	}
	for _, h := range append(slices.Clone(c.AllowHeaders), c.ExposeHeaders...) {
		if h != "*" && (!HashKeyName(h, MaxCORSHeaderBytes) || strings.ToLower(h) != h) {
			add("CORS header %s is not a lower-case header name", quote(h))
		}
	}
	if c.MaxAgeSeconds < 1 || c.MaxAgeSeconds > MaxCORSMaxAge {
		add("CORS max age must be 1 to %d", MaxCORSMaxAge)
	}
	return out
}

// corsBytes is what a policy adds to a route table entry.
func corsBytes(c *CORS) int {
	if c == nil {
		return 0
	}
	n := 0
	for _, o := range c.AllowOrigins {
		n += len(o.Scheme) + len(o.Host) + 16
	}
	for _, list := range [][]string{c.AllowMethods, c.AllowHeaders, c.ExposeHeaders} {
		for _, s := range list {
			n += len(s) + 1
		}
	}
	return n
}

// originMatcher matches a browser's Origin header. Exact origins compare
// exactly (case aside); wildcards are anchored expressions over quoted
// literals, so that "https://*.example.com" cannot take
// "https://example.com.evil.test" or "https://evilexample.com".
func originMatcher(o CORSOrigin) *matcherv3.StringMatcher {
	if o.Any {
		return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: ".*"}}}
	}
	port := ""
	if o.Port != 0 {
		port = ":" + strconv.FormatUint(uint64(o.Port), 10)
	}
	if !o.Subdomains {
		return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: o.Scheme + "://" + o.Host + port}, IgnoreCase: true}
	}
	return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{
		Regex: originRegex(o, port),
	}}}
}

// originRegex is a wildcard origin's expression.
func originRegex(o CORSOrigin, port string) string {
	label := `[a-z0-9]([a-z0-9-]*[a-z0-9])?`
	host := label + `(\.` + label + `)*`
	if o.Host != "" {
		host += `\.` + regexp.QuoteMeta(o.Host)
	}
	return `(?i)^` + regexp.QuoteMeta(o.Scheme) + `://` + host + regexp.QuoteMeta(port) + `$`
}

// originFits says whether a wildcard origin's expression is small enough
// for Envoy (see MaxRegexProgram); a long domain makes it too big.
func originFits(o CORSOrigin) bool {
	if o.Any || !o.Subdomains {
		return true
	}
	port := ""
	if o.Port != 0 {
		port = ":" + strconv.FormatUint(uint64(o.Port), 10)
	}
	return regexFits(originRegex(o, port))
}

// corsPolicy is a route's policy in Envoy's terms.
func corsPolicy(c *CORS) *corsv3.CorsPolicy {
	p := &corsv3.CorsPolicy{
		AllowMethods:     strings.Join(c.AllowMethods, ","),
		AllowHeaders:     strings.Join(c.AllowHeaders, ","),
		ExposeHeaders:    strings.Join(c.ExposeHeaders, ","),
		MaxAge:           strconv.FormatUint(uint64(c.MaxAgeSeconds), 10),
		AllowCredentials: wrapperspb.Bool(c.AllowCredentials),
		// Written out: no runtime key on the proxy can turn it off.
		FilterEnabled: &corev3.RuntimeFractionalPercent{DefaultValue: &typev3.FractionalPercent{Numerator: 100, Denominator: typev3.FractionalPercent_HUNDRED}},
		// A preflight the policy does not allow is answered here, not
		// passed on: forwarded, it would reach the backend past the
		// authentication filters behind this one, which do not skip
		// preflights either (auth.go).
		ForwardNotMatchingPreflights: wrapperspb.Bool(false),
	}
	for _, o := range c.AllowOrigins {
		p.AllowOriginStringMatch = append(p.AllowOriginStringMatch, originMatcher(o))
	}
	return p
}
