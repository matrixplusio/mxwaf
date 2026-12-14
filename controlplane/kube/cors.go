package kube

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// The model's types.
type (
	CORS       = envoycfg.CORS
	CORSOrigin = envoycfg.CORSOrigin
)

// Gateway API's own bounds, repeated because objects are not trusted to have
// been through the API server. maxCORSMaxAge is this implementation's: no
// browser keeps a preflight longer than a day.
const (
	maxCORSOrigins     = envoycfg.MaxCORSOrigins
	maxCORSMethods     = envoycfg.MaxCORSMethods
	maxCORSHeaders     = envoycfg.MaxCORSHeaders
	maxCORSHeaderBytes = envoycfg.MaxCORSHeaderBytes
	maxCORSOriginBytes = 300
	maxCORSMaxAge      = envoycfg.MaxCORSMaxAge
	defaultCORSMaxAge  = 5
)

var corsMethods = envoycfg.CORSMethods

// parseCORS checks a CORS filter, or says what is wrong with it.
func parseCORS(f *gatewayv1.HTTPCORSFilter) (*CORS, []string) {
	out := &CORS{MaxAgeSeconds: defaultCORSMaxAge, AllowCredentials: f.AllowCredentials != nil && *f.AllowCredentials}
	var why []string
	if len(f.AllowOrigins) > maxCORSOrigins {
		why = append(why, fmt.Sprintf("at most %d allowOrigins", maxCORSOrigins))
	} else {
		for _, o := range f.AllowOrigins {
			origin, problem := parseOrigin(string(o))
			if problem != "" {
				why = append(why, "allowOrigins: "+quote(string(o))+" "+problem)
				continue
			}
			out.AllowOrigins = append(out.AllowOrigins, origin)
		}
	}
	// Browsers refuse credentials with a literal "*", and echoing any origin
	// instead would hand every site the user's session.
	if out.AllowCredentials && slices.ContainsFunc(out.AllowOrigins, func(o CORSOrigin) bool { return o.Any }) {
		why = append(why, `allowCredentials cannot be combined with the "*" origin`)
	}
	if len(f.AllowMethods) > maxCORSMethods {
		why = append(why, fmt.Sprintf("at most %d allowMethods", maxCORSMethods))
	} else {
		for _, m := range f.AllowMethods {
			s := string(m)
			switch {
			case s != "*" && !slices.Contains(corsMethods, s):
				why = append(why, "allowMethods: "+quote(s)+" is not a method this filter takes")
			case slices.Contains(out.AllowMethods, s):
				why = append(why, "allowMethods: "+quote(s)+" is listed twice")
			default:
				out.AllowMethods = append(out.AllowMethods, s)
			}
		}
		if len(out.AllowMethods) > 1 && slices.Contains(out.AllowMethods, "*") {
			why = append(why, `allowMethods: "*" must be the only entry`)
		}
	}
	var problems []string
	out.AllowHeaders, problems = corsHeaders("allowHeaders", f.AllowHeaders)
	why = append(why, problems...)
	out.ExposeHeaders, problems = corsHeaders("exposeHeaders", f.ExposeHeaders)
	why = append(why, problems...)
	// Gateway API asks that "*" be answered with the request's own methods
	// or headers when credentials are allowed, as browsers read "*"
	// literally then; Envoy's filter writes the configured value as is, so
	// the combination is refused rather than served as something else.
	if out.AllowCredentials && (slices.Contains(out.AllowMethods, "*") || slices.Contains(out.AllowHeaders, "*") || slices.Contains(out.ExposeHeaders, "*")) {
		why = append(why, `allowCredentials cannot be combined with "*" in allowMethods, allowHeaders or exposeHeaders: this gateway cannot answer with the request's own values`)
	}
	switch {
	case f.MaxAge < 0 || f.MaxAge > maxCORSMaxAge:
		why = append(why, fmt.Sprintf("maxAge must be from 1 to %d", maxCORSMaxAge))
	case f.MaxAge > 0:
		out.MaxAgeSeconds = uint32(f.MaxAge)
	}
	if len(why) > 0 {
		return nil, why
	}
	return out, nil
}

func corsHeaders(field string, in []gatewayv1.HTTPHeaderName) ([]string, []string) {
	if len(in) > maxCORSHeaders {
		return nil, []string{fmt.Sprintf("at most %d %s", maxCORSHeaders, field)}
	}
	var out, why []string
	for _, h := range in {
		s := strings.ToLower(string(h))
		switch {
		case s != "*" && !headerToken(s, maxCORSHeaderBytes):
			why = append(why, field+": "+quote(string(h))+" is not a header name")
		case slices.Contains(out, s):
			why = append(why, field+": "+quote(string(h))+" is listed twice")
		default:
			out = append(out, s)
		}
	}
	if len(out) > 1 && slices.Contains(out, "*") {
		why = append(why, field+`: "*" must be the only entry`)
	}
	return out, why
}

// parseOrigin reads "*" or scheme://host[:port], where the host may be "*"
// or start with "*.". Nothing else: no path, user info, query or IPv6
// literal, which a browser never sends in Origin anyway.
func parseOrigin(s string) (CORSOrigin, string) {
	if s == "*" {
		return CORSOrigin{Any: true}, ""
	}
	if len(s) > maxCORSOriginBytes {
		return CORSOrigin{}, "is too long"
	}
	scheme, rest, ok := strings.Cut(s, "://")
	scheme = strings.ToLower(scheme)
	if !ok || scheme != "http" && scheme != "https" {
		return CORSOrigin{}, "must start with http:// or https://"
	}
	o := CORSOrigin{Scheme: scheme}
	host := rest
	if i := strings.LastIndexByte(rest, ':'); i >= 0 {
		host = rest[:i]
		p := rest[i+1:]
		// Digits only: Atoi alone takes a sign.
		n, err := strconv.Atoi(p)
		if err != nil || p == "" || strings.Trim(p, "0123456789") != "" || p[0] == '0' || len(p) > 5 || n < 1 || n > 65535 {
			return CORSOrigin{}, "has an invalid port"
		}
		o.Port = uint32(n)
		// Browsers leave a scheme's own port out of Origin.
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			o.Port = 0
		}
	}
	host = strings.ToLower(host)
	switch {
	case host == "*":
		o.Subdomains = true
	case strings.HasPrefix(host, "*."):
		o.Subdomains, o.Host = true, host[2:]
	default:
		o.Host = host
	}
	if o.Host != "" && !dnsName(o.Host) || o.Host == "" && !o.Subdomains {
		return CORSOrigin{}, "must be scheme://host[:port] with a DNS name or IPv4 address as host"
	}
	return o, ""
}
