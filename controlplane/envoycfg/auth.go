package envoycfg

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	mutationv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	jwtv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	// The filters' names in the chain, which key the routes' settings for
	// them. The JWT filter's name is also the name of its configuration
	// resource (ECDS), one per gateway.
	jwtFilterName      = "envoy.filters.http.jwt_authn"
	extAuthzFilterName = "envoy.filters.http.ext_authz"

	// ClaimHeaderPrefix starts every header a verified claim is copied
	// into. Headers with it are removed from every request as it arrives
	// (earlyHeaderSanitizer), so a backend can trust them.
	ClaimHeaderPrefix = "x-mxwaf-claim-"

	// Bounds of one route's authentication.
	MaxJWTProviders    = 4
	MaxJWTAudiences    = 8
	MaxClaimHeaders    = 8
	MaxJWKSBytes       = 64 << 10
	MaxJWKSKeys        = 16
	maxIssuerLen       = 512
	MaxAuthRespHeaders = 16

	// MinExtAuthTimeout and MaxExtAuthTimeout bound a check.
	MinExtAuthTimeout = 100 * time.Millisecond
	MaxExtAuthTimeout = 10 * time.Second

	// jwtClockSkew is fixed rather than configurable: a few clocks off by a
	// minute is normal, a token that keeps working long past its expiry is
	// not.
	jwtClockSkew = 60
	// jwksCacheDuration bounds how long fetched keys are kept: a key the
	// issuer withdraws stops working within it.
	jwksCacheDuration = 5 * time.Minute
	jwksFetchTimeout  = 5 * time.Second
)

// RouteAuth is the authentication a route asks for: a JWT or an OIDC
// sign-in, then an authorization service, either or both. A request that
// fails either is refused (401 for the token, a redirect to sign in, the
// service's answer or 503 for the service); nothing fails open.
type RouteAuth struct {
	JWT     *JWTAuth
	ExtAuth *ExtAuth
	OIDC    *OIDCAuth
}

// JWTAuth accepts a token from any of the providers.
type JWTAuth struct {
	// Policy names where the providers come from ("namespace.name"); it
	// keys them in the gateway's JWT configuration, so routes of one policy
	// share them, and must be a valid name.
	Policy    string
	Providers []JWTProvider
}

// JWTProvider is one issuer and its keys: LocalJWKS, the keys themselves,
// or RemoteJWKS, where to fetch them. Exactly one is set.
type JWTProvider struct {
	Name       string
	Issuer     string
	Audiences  []string
	LocalJWKS  string
	RemoteJWKS *RemoteJWKS
	// ForwardToken keeps the Authorization header for the backend.
	ForwardToken bool
	ClaimHeaders []ClaimHeader
	// FromHeader, when set, is the one header the token is read from, as it
	// is (no scheme); the Authorization header otherwise.
	FromHeader string
}

// RemoteJWKS fetches keys at URI through Backend, whose TLS settings say
// how the connection is verified.
type RemoteJWKS struct {
	URI     string
	Backend Backend
}

// ClaimHeader copies a top-level claim into ClaimHeaderPrefix+Header.
type ClaimHeader struct {
	Claim, Header string
}

// ExtAuth asks an authorization service about each request.
type ExtAuth struct {
	// GRPC: Envoy's gRPC authorization API; otherwise plain HTTP.
	GRPC bool
	// Backend is the service; HTTP2 for gRPC.
	Backend Backend
	// Authority is the service's name (svc.namespace.svc), sent as the
	// check request's host.
	Authority string
	// PathPrefix, for HTTP, goes in front of the request's path.
	PathPrefix string
	Timeout    time.Duration
	// ResponseHeaders, for HTTP, are the answer's headers passed on to the
	// backend when the request is allowed.
	ResponseHeaders []string
}

// authBackends are the clusters a route's authentication needs.
func (r Route) authBackends() []Backend {
	var out []Backend
	if r.Auth == nil {
		return nil
	}
	if j := r.Auth.JWT; j != nil {
		for _, p := range j.Providers {
			if p.RemoteJWKS != nil {
				out = append(out, p.RemoteJWKS.Backend)
			}
		}
	}
	if e := r.Auth.ExtAuth; e != nil {
		out = append(out, e.Backend)
	}
	if o := r.Auth.OIDC; o != nil {
		out = append(out, o.IdP)
		if o.IDToken.RemoteJWKS != nil {
			out = append(out, o.IDToken.RemoteJWKS.Backend)
		}
	}
	return out
}

// Clone copies the authentication deeply enough that its backends can be
// changed without touching another route's.
func (a *RouteAuth) Clone() *RouteAuth {
	if a == nil {
		return nil
	}
	out := &RouteAuth{}
	if a.JWT != nil {
		j := *a.JWT
		j.Providers = slices.Clone(j.Providers)
		for i := range j.Providers {
			if rj := j.Providers[i].RemoteJWKS; rj != nil {
				c := *rj
				j.Providers[i].RemoteJWKS = &c
			}
		}
		out.JWT = &j
	}
	if a.ExtAuth != nil {
		e := *a.ExtAuth
		out.ExtAuth = &e
	}
	if a.OIDC != nil {
		o := *a.OIDC
		o.Scopes, o.Domains = slices.Clone(o.Scopes), slices.Clone(o.Domains)
		if rj := o.IDToken.RemoteJWKS; rj != nil {
			c := *rj
			o.IDToken.RemoteJWKS = &c
		}
		out.OIDC = &o
	}
	return out
}

// MapBackends replaces each backend of the authentication with what f
// gives for it, stopping at the first that f refuses.
func (a *RouteAuth) MapBackends(f func(Backend) (Backend, bool)) bool {
	if a == nil {
		return true
	}
	if a.JWT != nil {
		for i := range a.JWT.Providers {
			if rj := a.JWT.Providers[i].RemoteJWKS; rj != nil {
				b, ok := f(rj.Backend)
				if !ok {
					return false
				}
				rj.Backend = b
			}
		}
	}
	if a.ExtAuth != nil {
		b, ok := f(a.ExtAuth.Backend)
		if !ok {
			return false
		}
		a.ExtAuth.Backend = b
	}
	if o := a.OIDC; o != nil {
		b, ok := f(o.IdP)
		if !ok {
			return false
		}
		o.IdP = b
		if rj := o.IDToken.RemoteJWKS; rj != nil {
			b, ok := f(rj.Backend)
			if !ok {
				return false
			}
			rj.Backend = b
		}
	}
	return true
}

var (
	claimNameRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	headerSuffix = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$`)
	// headerNameRE is a lower-case header name of letters, digits and
	// hyphens.
	headerNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,62}[a-z0-9])?$`)
)

// reservedAuthHeader says whether an authorization service may not set a
// header on the way to the backend: the gateway's own, Envoy's, and those
// the backend takes the client's address, host or certificate from.
func reservedAuthHeader(h string) bool {
	return h == "host" || h == "x-forwarded-proto" || h == "x-request-id" || h == "x-forwarded-client-cert" ||
		strings.HasPrefix(h, "x-envoy-") || strings.HasPrefix(h, "x-mxwaf-") || slices.Contains(forwardingHeaders, h)
}

// authProblems checks a route's authentication on its own.
func authProblems(r Route) []string {
	a := r.Auth
	if a == nil {
		if r.AuthPending {
			return []string{"a route waiting for its authentication has none"}
		}
		return nil
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if a.JWT == nil && a.ExtAuth == nil && a.OIDC == nil {
		add("authentication asks for neither a token, a sign-in nor an authorization service")
	}
	if a.JWT != nil && a.OIDC != nil {
		add("a token and a sign-in exclude each other")
	}
	if a.OIDC != nil {
		problems = append(problems, oidcProblems(a.OIDC, r.GRPC)...)
	}
	if r.GRPC {
		add("a gRPC route takes no authentication")
	}
	if j := a.JWT; j != nil {
		if !validName(j.Policy) {
			add("JWT: policy name is not valid: %s", quote(j.Policy))
		}
		if len(j.Providers) == 0 || len(j.Providers) > MaxJWTProviders {
			add("JWT: 1 to %d providers", MaxJWTProviders)
		}
		names := map[string]bool{}
		for _, p := range j.Providers {
			if !dnsLabelName(p.Name) || names[p.Name] {
				add("JWT: provider name is not valid or repeated: %s", quote(p.Name))
			}
			names[p.Name] = true
			if p.Issuer == "" || len(p.Issuer) > maxIssuerLen || !printable(p.Issuer) {
				add("JWT provider %s: the issuer is not valid", p.Name)
			}
			if len(p.Audiences) == 0 || len(p.Audiences) > MaxJWTAudiences {
				add("JWT provider %s: 1 to %d audiences", p.Name, MaxJWTAudiences)
			}
			for _, aud := range p.Audiences {
				if aud == "" || len(aud) > maxIssuerLen || !printable(aud) {
					add("JWT provider %s: an audience is not valid", p.Name)
				}
			}
			switch {
			case (p.LocalJWKS == "") == (p.RemoteJWKS == nil):
				add("JWT provider %s: give either the keys or where to fetch them", p.Name)
			case p.RemoteJWKS == nil:
				if err := CheckJWKS([]byte(p.LocalJWKS)); err != nil {
					add("JWT provider %s: %s", p.Name, err)
				}
			default:
				if !validJWKSURI(p.RemoteJWKS.URI) {
					add("JWT provider %s: the keys' URI is not valid", p.Name)
				}
			}
			if len(p.ClaimHeaders) > MaxClaimHeaders {
				add("JWT provider %s: more than %d claim headers", p.Name, MaxClaimHeaders)
			}
			for _, c := range p.ClaimHeaders {
				if !claimNameRE.MatchString(c.Claim) || !headerSuffix.MatchString(c.Header) {
					add("JWT provider %s: claim header %s is not valid", p.Name, quote(c.Claim))
				}
			}
		}
	}
	if e := a.ExtAuth; e != nil {
		if e.Timeout < MinExtAuthTimeout || e.Timeout > MaxExtAuthTimeout {
			add("authorization service: the timeout must be from %s to %s", MinExtAuthTimeout, MaxExtAuthTimeout)
		}
		if !validName(e.Authority) {
			add("authorization service: the authority is not valid: %s", quote(e.Authority))
		}
		if e.GRPC && !e.Backend.HTTP2 {
			add("authorization service: gRPC needs an HTTP/2 backend")
		}
		if e.GRPC && (e.PathPrefix != "" || len(e.ResponseHeaders) > 0) {
			add("authorization service: a path and response headers are for HTTP only")
		}
		if e.PathPrefix != "" && !validPathPrefix(e.PathPrefix) {
			add("authorization service: the path is not valid: %s", quote(e.PathPrefix))
		}
		if len(e.ResponseHeaders) > MaxAuthRespHeaders {
			add("authorization service: more than %d response headers", MaxAuthRespHeaders)
		}
		for _, h := range e.ResponseHeaders {
			if !headerNameRE.MatchString(h) || reservedAuthHeader(h) {
				add("authorization service: response header %s may not be passed on", quote(h))
			}
		}
	}
	return problems
}

func dnsLabelName(s string) bool { return validName(s) && !strings.Contains(s, ".") }

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// validJWKSURI accepts what the proxy fetches keys from: http (in the
// cluster) or https, a host name, no credentials, query or fragment.
func validJWKSURI(s string) bool {
	if len(s) > maxURILen || !URLChars(s) {
		return false
	}
	u, err := url.Parse(s)
	// Envoy parses the URI when it loads the filter and refuses the
	// gateway's whole JWT configuration over one it cannot parse.
	if err != nil || strings.HasSuffix(u.Host, ":") || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if _, _, ok := endpointHost(u.Hostname(), false); !ok || u.Path == "" || u.Path[0] != '/' {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

// jwkAlgs are the algorithms a key may name, by key type: asymmetric only.
// HS* (key type oct) is refused: a shared secret in a key set anyone may
// read is no secret, and with it a client could sign its own tokens.
var jwkAlgs = map[string][]string{
	"RSA": {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"},
	"EC":  {"ES256", "ES384"},
	"OKP": {"EdDSA"},
}

// CheckJWKS verifies a key set before it reaches a proxy. Every key must
// name its algorithm, from jwkAlgs: the proxy's verifier then refuses a
// token whose algorithm is another, so a token cannot choose a weaker one
// or "none". The error never quotes the content.
func CheckJWKS(b []byte) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return fmt.Errorf("the key set is empty")
	}
	if len(b) > MaxJWKSBytes {
		return fmt.Errorf("the key set is above %d bytes", MaxJWKSBytes)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&set); err != nil || dec.More() {
		return fmt.Errorf("the key set is not a JSON Web Key Set")
	}
	if len(set.Keys) == 0 || len(set.Keys) > MaxJWKSKeys {
		return fmt.Errorf("the key set must hold 1 to %d keys", MaxJWKSKeys)
	}
	str := func(k map[string]any, f string) string {
		s, _ := k[f].(string)
		return s
	}
	for i, k := range set.Keys {
		kty, alg := str(k, "kty"), str(k, "alg")
		allowed, known := jwkAlgs[kty]
		switch {
		case !known:
			return fmt.Errorf("key %d: key type %s is not accepted; only RSA, EC and OKP keys", i, quote(kty))
		case alg == "":
			return fmt.Errorf("key %d: it does not name its algorithm (alg)", i)
		case !slices.Contains(allowed, alg):
			return fmt.Errorf("key %d: algorithm %s is not accepted for a %s key", i, quote(alg), kty)
		}
		if use, ok := k["use"]; ok && use != "sig" {
			return fmt.Errorf("key %d: use must be sig", i)
		}
		if _, ok := k["d"]; ok {
			return fmt.Errorf("key %d: it holds a private key", i)
		}
		raw := func(f string) []byte {
			v, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(str(k, f), "="))
			if err != nil {
				return nil
			}
			return v
		}
		switch kty {
		case "RSA":
			n := new(big.Int).SetBytes(raw("n"))
			if n.BitLen() < 2048 || n.BitLen() > 8192 || len(raw("e")) == 0 {
				return fmt.Errorf("key %d: RSA keys must have 2048 to 8192 bits", i)
			}
		case "EC":
			want := map[string]string{"ES256": "P-256", "ES384": "P-384"}[alg]
			size := map[string]int{"P-256": 32, "P-384": 48}[want]
			if str(k, "crv") != want || len(raw("x")) != size || len(raw("y")) != size {
				return fmt.Errorf("key %d: %s needs a %s key", i, alg, want)
			}
		case "OKP":
			if str(k, "crv") != "Ed25519" || len(raw("x")) != 32 {
				return fmt.Errorf("key %d: EdDSA needs an Ed25519 key", i)
			}
		}
	}
	return nil
}

// authUse says which of the authentication filters a gateway's listeners
// need. A filter is in the chain only when some route uses it: the first
// such route changes the listeners once (draining their connections),
// later changes go by route and by the JWT configuration alone. A sign-in
// needs the JWT filter too, which verifies its ID token.
func authUse(g Gateway) (jwt, extAuth, oidc bool) {
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			if r.Unavailable || r.Auth == nil {
				continue
			}
			jwt = jwt || r.Auth.JWT != nil || r.Auth.OIDC != nil
			extAuth = extAuth || r.Auth.ExtAuth != nil
			oidc = oidc || r.Auth.OIDC != nil
		}
	}
	return jwt, extAuth, oidc
}

// authMutationDenied are the headers, besides Envoy's and the system ones,
// a gRPC authorization service may not change: the gateway's own, and those
// a backend takes the client's address, host, URL or certificate from
// (x-forwarded-client-cert is among x-forwarded-*).
const authMutationDenied = `x-(mxwaf|forwarded|original)-.*|x-real-ip|x-rewrite-url|x-request-id|forwarded|true-client-ip`

// authRequestHeaders are the request headers sent to an authorization
// service, besides those Envoy always sends (host, method, path and, for
// HTTP, content-length and authorization). Fixed for the whole gateway:
// Envoy has no per-route setting for them.
var authRequestHeaders = []string{"authorization", "cookie", "x-forwarded-for", "x-forwarded-proto", "x-request-id"}

// authFilters are the authentication filters of the chain, off unless a
// route turns them on: the sign-in, which hands the ID token on, then the
// token, then the authorization service.
func authFilters(g Gateway) ([]*hcmv3.HttpFilter, error) {
	jwt, extAuth, oidc := authUse(g)
	var out []*hcmv3.HttpFilter
	if oidc {
		f, err := oidcFilter()
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if jwt {
		// The providers and each route's requirement are a resource of
		// their own (ECDS), so that a policy changing does not change the
		// listener. Envoy keeps the listener warming until it has it.
		out = append(out, &hcmv3.HttpFilter{
			Name: jwtFilterName,
			ConfigType: &hcmv3.HttpFilter_ConfigDiscovery{ConfigDiscovery: &corev3.ExtensionConfigSource{
				ConfigSource: adsSource(),
				TypeUrls:     []string{"type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication"},
			}},
			Disabled: true,
		})
	}
	if extAuth {
		var allowed []*matcherv3.StringMatcher
		for _, h := range authRequestHeaders {
			allowed = append(allowed, &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: h}})
		}
		cfg := &extauthzv3.ExtAuthz{
			// Each route names its own service; this one, a cluster without
			// endpoints, is never asked, and refuses if it were.
			Services: &extauthzv3.ExtAuthz_HttpService{HttpService: &extauthzv3.HttpService{ServerUri: &corev3.HttpUri{
				Uri:              "http://reject.invalid",
				HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: rejectClusterName(g)},
				Timeout:          durationpb.New(time.Second),
			}}},
			TransportApiVersion: corev3.ApiVersion_V3,
			// Fixed: an authorization service that fails or is not there
			// refuses the request.
			FailureModeAllow: false,
			StatusOnError:    &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
			AllowedHeaders:   &matcherv3.ListStringMatcher{Patterns: allowed},
			// What a gRPC service may change on the request: nothing of
			// Envoy's, the gateway's, or what the backend trusts for the
			// client's address and certificate.
			ValidateMutations: true,
			DecoderHeaderMutationRules: &mutationv3.HeaderMutationRules{
				// Host and pseudo-headers; x-envoy-* stay refused as allow_envoy
				// is left unset.
				DisallowSystem: wrapperspb.Bool(true),
				// Envoy matches the whole (lower-case) name and refuses an
				// expression whose RE2 program is over 100 instructions, and
				// with it the whole listener: kept short, and checked
				// (TestGeneratedRegexesFitRE2).
				DisallowExpression: &matcherv3.RegexMatcher{Regex: authMutationDenied},
			},
		}
		if err := cfg.ValidateAll(); err != nil {
			return nil, fmt.Errorf("generated authorization filter is not valid: %w", err)
		}
		typed, err := packed(cfg)
		if err != nil {
			return nil, err
		}
		out = append(out, &hcmv3.HttpFilter{Name: extAuthzFilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typed}, Disabled: true})
	}
	return out, nil
}

// jwtProviderName keys a provider in the gateway's JWT configuration.
func jwtProviderName(j *JWTAuth, p JWTProvider) string { return j.Policy + "/" + p.Name }

// jwtConfig is the gateway's JWT configuration resource: every provider of
// the routes that ask for a token, and each route's requirement under its
// name. Nil when no route asks for one.
func jwtConfig(g Gateway) (*corev3.TypedExtensionConfig, error) {
	cfg := &jwtv3.JwtAuthentication{
		Providers:      map[string]*jwtv3.JwtProvider{},
		RequirementMap: map[string]*jwtv3.JwtRequirement{},
		// Not bypassed: anything shaped like a preflight would otherwise
		// reach the backend without a token on a route with no CORS
		// policy. The CORS filter, ahead of this one, answers the preflights
		// a route's policy covers, and refuses the rest (cors.go).
		BypassCorsPreflight: false,
	}
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			if r.Unavailable || r.Auth == nil {
				continue
			}
			if o := r.Auth.OIDC; o != nil {
				name := oidcProviderName(o)
				if _, done := cfg.Providers[name]; !done {
					p := o.IDToken
					p.FromHeader = OIDCIDTokenHeader
					cfg.Providers[name] = jwtProvider(g, p)
				}
				cfg.RequirementMap[r.Name] = &jwtv3.JwtRequirement{RequiresType: &jwtv3.JwtRequirement_ProviderName{ProviderName: name}}
				continue
			}
			if r.Auth.JWT == nil {
				continue
			}
			j := r.Auth.JWT
			var any []*jwtv3.JwtRequirement
			for _, p := range j.Providers {
				name := jwtProviderName(j, p)
				if _, done := cfg.Providers[name]; !done {
					cfg.Providers[name] = jwtProvider(g, p)
				}
				any = append(any, &jwtv3.JwtRequirement{RequiresType: &jwtv3.JwtRequirement_ProviderName{ProviderName: name}})
			}
			req := any[0]
			if len(any) > 1 {
				req = &jwtv3.JwtRequirement{RequiresType: &jwtv3.JwtRequirement_RequiresAny{RequiresAny: &jwtv3.JwtRequirementOrList{Requirements: any}}}
			}
			cfg.RequirementMap[r.Name] = req
		}
	}
	if len(cfg.RequirementMap) == 0 {
		return nil, nil
	}
	if err := cfg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated JWT configuration is not valid: %w", err)
	}
	typed, err := packed(cfg)
	if err != nil {
		return nil, err
	}
	return &corev3.TypedExtensionConfig{Name: jwtFilterName, TypedConfig: typed}, nil
}

func jwtProvider(g Gateway, p JWTProvider) *jwtv3.JwtProvider {
	out := &jwtv3.JwtProvider{
		Issuer:    p.Issuer,
		Audiences: slices.Clone(p.Audiences),
		// From this header alone: not Envoy's default of also reading the
		// access_token query parameter, which puts tokens into logs.
		// The scheme is case-insensitive (RFC 7235), and Envoy compares
		// the prefix as written: the two spellings clients use.
		FromHeaders:       []*jwtv3.JwtHeader{{Name: "Authorization", ValuePrefix: "Bearer "}, {Name: "Authorization", ValuePrefix: "bearer "}},
		Forward:           p.ForwardToken,
		RequireExpiration: true,
		ClockSkewSeconds:  jwtClockSkew,
	}
	if p.FromHeader != "" {
		// Not forwarded: the header is removed once the token is verified.
		out.FromHeaders, out.Forward = []*jwtv3.JwtHeader{{Name: p.FromHeader}}, false
	}
	for _, c := range p.ClaimHeaders {
		out.ClaimToHeaders = append(out.ClaimToHeaders, &jwtv3.JwtClaimToHeader{HeaderName: ClaimHeaderPrefix + c.Header, ClaimName: c.Claim})
	}
	if p.RemoteJWKS == nil {
		out.JwksSourceSpecifier = &jwtv3.JwtProvider_LocalJwks{LocalJwks: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: p.LocalJWKS}}}
		return out
	}
	out.JwksSourceSpecifier = &jwtv3.JwtProvider_RemoteJwks{RemoteJwks: &jwtv3.RemoteJwks{
		HttpUri: &corev3.HttpUri{
			Uri:              p.RemoteJWKS.URI,
			HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: clusterName(g, p.RemoteJWKS.Backend)},
			Timeout:          durationpb.New(jwksFetchTimeout),
		},
		CacheDuration: durationpb.New(jwksCacheDuration),
		// Fetched when the configuration arrives, without holding the
		// listener back: keys that cannot be had make tokens fail (401),
		// not the gateway's other routes wait.
		AsyncFetch: &jwtv3.JwksAsyncFetch{FastListener: true, FailedRefetchDuration: durationpb.New(10 * time.Second)},
	}}
	return out
}

// authPerRoute adds a route's settings for the authentication filters,
// which turn them on for it.
func authPerRoute(g Gateway, r Route, out *routev3.Route) error {
	if r.Unavailable || r.AuthPending || r.Auth == nil {
		return nil
	}
	on := func(name string, cfg *anypb.Any) error {
		wrapped, err := packed(&routev3.FilterConfig{Config: cfg})
		if err != nil {
			return err
		}
		if out.TypedPerFilterConfig == nil {
			out.TypedPerFilterConfig = map[string]*anypb.Any{}
		}
		out.TypedPerFilterConfig[name] = wrapped
		return nil
	}
	if o := r.Auth.OIDC; o != nil {
		per, err := oidcPerRoute(g, o)
		if err != nil {
			return err
		}
		typed, err := packed(per)
		if err != nil {
			return err
		}
		if err := on(oauth2FilterName, typed); err != nil {
			return err
		}
	}
	if r.Auth.JWT != nil || r.Auth.OIDC != nil {
		per, err := packed(&jwtv3.PerRouteConfig{RequirementSpecifier: &jwtv3.PerRouteConfig_RequirementName{RequirementName: r.Name}})
		if err != nil {
			return err
		}
		if err := on(jwtFilterName, per); err != nil {
			return err
		}
	}
	if e := r.Auth.ExtAuth; e != nil {
		settings := &extauthzv3.CheckSettings{}
		cluster := clusterName(g, e.Backend)
		if e.GRPC {
			settings.ServiceOverride = &extauthzv3.CheckSettings_GrpcService{GrpcService: &corev3.GrpcService{
				TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: cluster, Authority: e.Authority}},
				Timeout:         durationpb.New(e.Timeout),
			}}
		} else {
			scheme := "http"
			if e.Backend.TLS != nil {
				scheme = "https"
			}
			svc := &extauthzv3.HttpService{
				ServerUri: &corev3.HttpUri{
					Uri:              scheme + "://" + e.Authority,
					HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: cluster},
					Timeout:          durationpb.New(e.Timeout),
				},
				PathPrefix: e.PathPrefix,
			}
			if len(e.ResponseHeaders) > 0 {
				var ms []*matcherv3.StringMatcher
				for _, h := range e.ResponseHeaders {
					ms = append(ms, &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: h}})
				}
				svc.AuthorizationResponse = &extauthzv3.AuthorizationResponse{AllowedUpstreamHeaders: &matcherv3.ListStringMatcher{Patterns: ms}}
			}
			settings.ServiceOverride = &extauthzv3.CheckSettings_HttpService{HttpService: svc}
		}
		per := &extauthzv3.ExtAuthzPerRoute{Override: &extauthzv3.ExtAuthzPerRoute_CheckSettings{CheckSettings: settings}}
		if err := per.ValidateAll(); err != nil {
			return fmt.Errorf("generated authorization settings of %s are not valid: %w", r.Name, err)
		}
		typed, err := packed(per)
		if err != nil {
			return err
		}
		if err := on(extAuthzFilterName, typed); err != nil {
			return err
		}
	}
	return nil
}

// AuthFilters says which authentication filters every HTTP listener of the
// configuration has in its chain: what a proxy that accepted these
// listeners enforces, whatever its route table says.
type AuthFilters struct {
	JWT, ExtAuth, OIDC bool
}

// AuthFiltersIn reads that from generated listeners. A listener without a
// connection manager (forwarded connections) does not count; with none at
// all, neither filter is there.
func AuthFiltersIn(r *Resources) AuthFilters {
	out := AuthFilters{JWT: true, ExtAuth: true, OIDC: true}
	seen := false
	for _, l := range r.Listeners {
		for _, fc := range l.FilterChains {
			for _, f := range fc.Filters {
				if f.Name != hcmFilterName {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				if err := f.GetTypedConfig().UnmarshalTo(hcm); err != nil {
					return AuthFilters{}
				}
				seen = true
				var jwt, ext, oidc bool
				for _, h := range hcm.HttpFilters {
					jwt = jwt || h.Name == jwtFilterName
					ext = ext || h.Name == extAuthzFilterName
					oidc = oidc || h.Name == oauth2FilterName
				}
				out.JWT, out.ExtAuth, out.OIDC = out.JWT && jwt, out.ExtAuth && ext, out.OIDC && oidc
			}
		}
	}
	if !seen {
		return AuthFilters{}
	}
	return out
}

// authConsistency checks what ties routes together: one provider name
// stands for one provider in the gateway's JWT configuration, and a route
// on several listeners has one requirement under its name.
func authConsistency(g Gateway) []string {
	var problems []string
	providers, routes := map[string]string{}, map[string]string{}
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			if r.Unavailable || r.Auth == nil {
				continue
			}
			sig, _ := json.Marshal(r.Auth)
			if prev, seen := routes[r.Name]; seen && prev != string(sig) {
				problems = append(problems, fmt.Sprintf("route %s has different authentication on different listeners", r.Name))
			}
			routes[r.Name] = string(sig)
			if o := r.Auth.OIDC; o != nil {
				name := oidcProviderName(o)
				psig, _ := json.Marshal(o)
				if prev, seen := providers[name]; seen && prev != string(psig) {
					problems = append(problems, fmt.Sprintf("sign-in of policy %s is defined differently elsewhere", quote(o.Policy)))
				}
				providers[name] = string(psig)
			}
			if r.Auth.JWT == nil {
				continue
			}
			for _, p := range r.Auth.JWT.Providers {
				name := jwtProviderName(r.Auth.JWT, p)
				psig, _ := json.Marshal(p)
				if prev, seen := providers[name]; seen && prev != string(psig) {
					problems = append(problems, fmt.Sprintf("JWT provider %s is defined differently elsewhere", quote(name)))
				}
				providers[name] = string(psig)
			}
		}
	}
	return problems
}
