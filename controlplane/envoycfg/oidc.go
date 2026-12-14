package envoycfg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	oauth2v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	oauth2FilterName = "envoy.filters.http.oauth2"

	// OIDCIDTokenHeader carries the ID token from the sign-in filter to the
	// JWT filter, which verifies it and removes it. The sign-in filter drops
	// any the client sends before setting its own. The early sanitizer does
	// not remove it (it takes x-envoy- and x-mxwaf-claim- only).
	OIDCIDTokenHeader = "x-mxwaf-oidc-id-token"

	// OIDCCookiePrefix starts every sign-in cookie's name.
	OIDCCookiePrefix = "__Host-mxwaf-oidc-"

	DefaultOIDCRedirectPath = "/.mxwaf/oidc/callback"
	DefaultOIDCSignoutPath  = "/.mxwaf/oidc/signout"

	MaxOIDCScopes       = 16
	MaxOIDCDomains      = 16
	maxOIDCClientSecret = 4096
	// OIDCHMACKeyBytes is the size of a policy's cookie key.
	OIDCHMACKeyBytes = 32

	oidcTokenTimeout = 5 * time.Second
)

// OIDCAuth signs browsers in with an OpenID Connect provider before the
// route is served: Envoy's OAuth2 filter (authorization code with PKCE, the
// CSRF nonce in state, HMAC-signed and encrypted cookies), then the JWT
// filter, which verifies the ID token's signature, issuer, audience and
// expiry on every request; the OAuth2 filter alone reads only its expiry.
type OIDCAuth struct {
	// Policy ("namespace.name") keys the secrets and names the cookies.
	Policy                string
	ClientID              string
	AuthorizationEndpoint string
	TokenEndpoint         string
	EndSessionEndpoint    string
	// IdP is the cluster the token endpoint is reached through.
	IdP    Backend
	Scopes []string
	// RedirectPath and SignoutPath are handled by the filter on every host
	// of the route.
	RedirectPath, SignoutPath string
	// Domains are the route's host names: the only hosts a redirect URI,
	// or the address returned to after signing in, may name.
	Domains []string
	// The secrets are kept out of anything marshalled (comparisons, logs);
	// SecretSum stands for them.
	ClientSecret []byte `json:"-"`
	HMACKey      []byte `json:"-"`
	SecretSum    string
	// IDToken verifies the token: Issuer, Audiences (the client ID), keys
	// and claim headers.
	IDToken JWTProvider
}

// OIDCSecretSum digests a policy's secrets, for telling two apart without
// holding them.
func OIDCSecretSum(clientSecret, hmacKey []byte) string {
	h := sha256.New()
	h.Write([]byte(strconv.Itoa(len(clientSecret))))
	h.Write([]byte{0})
	h.Write(clientSecret)
	h.Write(hmacKey)
	return hex.EncodeToString(h.Sum(nil))[:32]
}

var (
	oidcScopeRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	oidcPathRE  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,255}$`)
)

// URLChars reports whether s holds only characters RFC 3986 allows in a URL
// without a query, with every % starting a valid escape. Envoy parses the
// authorization endpoint when it loads the routes and refuses the whole route
// table over one it cannot parse (a space, say), which would take every
// tenant on the listener down; Go's url.Parse lets such characters through.
func URLChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-._~:/@!$&'()*+,;=", c) >= 0:
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		default:
			return false
		}
	}
	return true
}

// validHTTPSURL accepts https://host[:port]/path without credentials,
// query or fragment.
func validHTTPSURL(s string) bool {
	if s == "" || len(s) > maxURILen || !URLChars(s) {
		return false
	}
	u, err := url.Parse(s)
	// A URL Go would write out otherwise ("host:" without a port, for one)
	// is one Envoy may not parse.
	if err != nil || u.String() != s || strings.HasSuffix(u.Host, ":") || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Path == "" || u.Path[0] != '/' {
		return false
	}
	if _, _, ok := endpointHost(u.Hostname(), false); !ok {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

// oidcDomain accepts a route host name, or *.name.
func oidcDomain(d string) bool {
	return validName(strings.TrimPrefix(d, "*.")) && !strings.Contains(strings.TrimPrefix(d, "*."), "*")
}

func oidcProblems(o *OIDCAuth, grpc bool) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf("OIDC: "+format, args...)) }
	if grpc {
		add("a gRPC route takes no sign-in")
	}
	if !validName(o.Policy) {
		add("policy name is not valid: %s", quote(o.Policy))
	}
	if o.ClientID == "" || len(o.ClientID) > 256 || !printable(o.ClientID) || strings.ContainsAny(o.ClientID, " ") {
		add("the client ID is not valid")
	}
	if !validHTTPSURL(o.AuthorizationEndpoint) || !validHTTPSURL(o.TokenEndpoint) {
		add("the authorization and token endpoints must be https://host[:port]/path")
	}
	if o.EndSessionEndpoint != "" && !validHTTPSURL(o.EndSessionEndpoint) {
		add("the end session endpoint must be https://host[:port]/path")
	}
	if o.IdP.TLS == nil || len(o.IdP.Endpoints) != 1 {
		add("the token endpoint is reached over verified TLS only")
	}
	if len(o.Scopes) == 0 || len(o.Scopes) > MaxOIDCScopes || !slices.Contains(o.Scopes, "openid") {
		add("1 to %d scopes, openid among them", MaxOIDCScopes)
	}
	for _, s := range o.Scopes {
		if !oidcScopeRE.MatchString(s) {
			add("scope %s is not valid", quote(s))
		}
	}
	if !oidcPathRE.MatchString(o.RedirectPath) || !oidcPathRE.MatchString(o.SignoutPath) || o.RedirectPath == o.SignoutPath {
		add("the redirect and sign-out paths must be distinct paths")
	}
	if len(o.Domains) == 0 || len(o.Domains) > MaxOIDCDomains {
		add("the route needs 1 to %d host names: a redirect may name no other", MaxOIDCDomains)
	}
	for _, d := range o.Domains {
		if !oidcDomain(d) {
			add("host name %s is not valid", quote(d))
		}
	}
	if len(o.ClientSecret) == 0 || len(o.ClientSecret) > maxOIDCClientSecret {
		add("the client secret must be 1 to %d bytes", maxOIDCClientSecret)
	}
	if len(o.HMACKey) != OIDCHMACKeyBytes {
		add("the cookie key must be %d bytes", OIDCHMACKeyBytes)
	}
	p := o.IDToken
	if p.Issuer == "" || len(p.Issuer) > maxIssuerLen || !printable(p.Issuer) {
		add("the issuer is not valid")
	}
	if len(p.Audiences) != 1 || p.Audiences[0] != o.ClientID {
		add("the ID token's audience is the client ID")
	}
	switch {
	case (p.LocalJWKS == "") == (p.RemoteJWKS == nil):
		add("give either the keys or where to fetch them")
	case p.RemoteJWKS == nil:
		if err := CheckJWKS([]byte(p.LocalJWKS)); err != nil {
			add("%s", err)
		}
	default:
		if !validJWKSURI(p.RemoteJWKS.URI) {
			add("the keys' URI is not valid")
		}
	}
	if len(p.ClaimHeaders) > MaxClaimHeaders {
		add("more than %d claim headers", MaxClaimHeaders)
	}
	for _, c := range p.ClaimHeaders {
		if !claimNameRE.MatchString(c.Claim) || !headerSuffix.MatchString(c.Header) {
			add("claim header %s is not valid", quote(c.Claim))
		}
	}
	return problems
}

// oidcProviderName keys the ID token's provider in the JWT configuration.
func oidcProviderName(o *OIDCAuth) string { return o.Policy + "/oidc" }

func oidcClientSecretName(o *OIDCAuth) string { return "oidc/" + o.Policy + "/client" }
func oidcHMACSecretName(o *OIDCAuth) string   { return "oidc/" + o.Policy + "/hmac" }

// oidcCookieSuffix tells the cookies of one policy from another's on the
// same host: one route's sign-in must not be read with another's key.
func oidcCookieSuffix(o *OIDCAuth) string {
	sum := sha256.Sum256([]byte(o.Policy))
	return hex.EncodeToString(sum[:])[:12]
}

// oidcSecrets are the generic secrets the sign-ins of a gateway's routes
// need, one pair per policy.
func oidcSecrets(g Gateway) ([]*tlsv3.Secret, error) {
	seen := map[string]string{}
	var out []*tlsv3.Secret
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			if r.Unavailable || r.Auth == nil || r.Auth.OIDC == nil {
				continue
			}
			o := r.Auth.OIDC
			if prev, ok := seen[o.Policy]; ok {
				if prev != o.SecretSum {
					return nil, fmt.Errorf("OIDC policy %s has different secrets on different routes", o.Policy)
				}
				continue
			}
			seen[o.Policy] = o.SecretSum
			for name, value := range map[string][]byte{oidcClientSecretName(o): o.ClientSecret, oidcHMACSecretName(o): o.HMACKey} {
				out = append(out, &tlsv3.Secret{Name: name, Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
					Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: value}},
				}}})
			}
		}
	}
	return out, nil
}

// oidcFilter is the sign-in filter of the chain: without a configuration of
// its own, so that only routes that carry one sign in.
func oidcFilter() (*hcmv3.HttpFilter, error) {
	typed, err := packed(&oauth2v3.OAuth2{})
	if err != nil {
		return nil, err
	}
	return &hcmv3.HttpFilter{Name: oauth2FilterName, ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: typed}, Disabled: true}, nil
}

// oidcConfig is a route's sign-in.
func oidcConfig(g Gateway, o *OIDCAuth) (*oauth2v3.OAuth2Config, error) {
	exact := func(p string) *matcherv3.PathMatcher {
		return &matcherv3.PathMatcher{Rule: &matcherv3.PathMatcher_Path{Path: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: p}}}}
	}
	lax := func() *oauth2v3.CookieConfig { return &oauth2v3.CookieConfig{SameSite: oauth2v3.CookieConfig_LAX} }
	sfx := oidcCookieSuffix(o)
	// Requests a script makes get 401 rather than a redirect it cannot
	// follow across origins: an XMLHttpRequest, or one that asks for JSON.
	deny := []*routev3.HeaderMatcher{
		{Name: "x-requested-with", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: "XMLHttpRequest"}, IgnoreCase: true}}},
		{Name: "accept", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Contains{Contains: "application/json"}, IgnoreCase: true}}},
	}
	cfg := &oauth2v3.OAuth2Config{
		TokenEndpoint: &corev3.HttpUri{
			Uri:              o.TokenEndpoint,
			HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: clusterName(g, o.IdP)},
			Timeout:          durationpb.New(oidcTokenTimeout),
		},
		AuthorizationEndpoint: o.AuthorizationEndpoint,
		EndSessionEndpoint:    o.EndSessionEndpoint,
		Credentials: &oauth2v3.OAuth2Credentials{
			ClientId:       o.ClientID,
			TokenSecret:    sdsRef(g, oidcClientSecretName(o)),
			TokenFormation: &oauth2v3.OAuth2Credentials_HmacSecret{HmacSecret: sdsRef(g, oidcHMACSecretName(o))},
			// __Host- keeps a sibling subdomain from planting these
			// cookies (session fixation, sign-in CSRF): browsers take such a
			// cookie only from the host itself, Secure, path=/ and without a
			// Domain, which is how Envoy sets them.
			CookieNames: &oauth2v3.OAuth2Credentials_CookieNames{
				BearerToken:  OIDCCookiePrefix + "at-" + sfx,
				OauthHmac:    OIDCCookiePrefix + "hmac-" + sfx,
				OauthExpires: OIDCCookiePrefix + "exp-" + sfx,
				IdToken:      OIDCCookiePrefix + "id-" + sfx,
				RefreshToken: OIDCCookiePrefix + "rt-" + sfx,
				OauthNonce:   OIDCCookiePrefix + "nonce-" + sfx,
				CodeVerifier: OIDCCookiePrefix + "cv-" + sfx,
			},
		},
		// The host is the request's, and must be one of Domains: Envoy checks
		// the formatted URI against them (allowed_redirect_domains), so a
		// forged Host cannot send the code elsewhere.
		RedirectUri:         "https://%REQ(:authority)%" + o.RedirectPath,
		RedirectPathMatcher: exact(o.RedirectPath),
		SignoutPath:         exact(o.SignoutPath),
		// The ID token goes to the JWT filter on a header of its own, which
		// that filter removes once verified. A client's Authorization header
		// is dropped. The sign-in filter still passes the decrypted access
		// and ID tokens on in the Cookie header (docs/known-limits.md).
		ForwardIdToken: &oauth2v3.OAuth2TokenForwarding{Header: OIDCIDTokenHeader},
		AuthScopes:     slices.Clone(o.Scopes),
		// No refresh token is kept: the session ends with the access token
		// and the browser signs in again, which a cached sign-in at the
		// provider makes a redirect.
		UseRefreshToken:              wrapperspb.Bool(false),
		DisableRefreshTokenSetCookie: true,
		DenyRedirectMatcher:          deny,
		CookieConfigs: &oauth2v3.CookieConfigs{
			BearerTokenCookieConfig: lax(), OauthHmacCookieConfig: lax(), OauthExpiresCookieConfig: lax(),
			IdTokenCookieConfig: lax(), RefreshTokenCookieConfig: lax(), OauthNonceCookieConfig: lax(),
			CodeVerifierCookieConfig: lax(),
		},
		AllowedRedirectDomains: slices.Clone(o.Domains),
		StatPrefix:             "mxwaf_oidc_" + sfx,
		// Not set, on purpose: pass_through_matcher and allow_failed_matcher
		// (headers a client controls would skip the sign-in), and
		// disable_token_encryption.
	}
	if err := cfg.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated sign-in of policy %s is not valid: %w", o.Policy, err)
	}
	return cfg, nil
}

// oidcPerRoute turns the sign-in on for a route.
func oidcPerRoute(g Gateway, o *OIDCAuth) (*oauth2v3.OAuth2PerRoute, error) {
	cfg, err := oidcConfig(g, o)
	if err != nil {
		return nil, err
	}
	per := &oauth2v3.OAuth2PerRoute{Config: cfg}
	if err := per.ValidateAll(); err != nil {
		return nil, err
	}
	return per, nil
}
