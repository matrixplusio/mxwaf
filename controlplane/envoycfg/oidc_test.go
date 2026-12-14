package envoycfg

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	jwtv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	oauth2v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

func oidcAuth(t *testing.T) *OIDCAuth {
	secret, key := []byte("client-secret-value"), bytes.Repeat([]byte{7}, OIDCHMACKeyBytes)
	idp := Backend{Name: "idp.example.com.443.xabc.oidc", Endpoints: []Endpoint{{Host: "idp.example.com", Port: 443}},
		TLS: &UpstreamTLS{ServerName: "idp.example.com", CAPEM: caPEM(t)}}
	return &OIDCAuth{
		Policy:                "shop.login",
		ClientID:              "shop-web",
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
		IdP:                   idp,
		Scopes:                []string{"openid", "email"},
		RedirectPath:          DefaultOIDCRedirectPath,
		SignoutPath:           DefaultOIDCSignoutPath,
		Domains:               []string{"shop.example.com"},
		ClientSecret:          secret,
		HMACKey:               key,
		SecretSum:             OIDCSecretSum(secret, key),
		IDToken: JWTProvider{Name: "oidc", Issuer: "https://idp.example.com", Audiences: []string{"shop-web"},
			LocalJWKS: jwks(rsaJWK(t, 2048, "RS256")), ClaimHeaders: []ClaimHeader{{Claim: "email", Header: "email"}}},
	}
}

func oidcRoute(t *testing.T, name string) Route {
	return Route{Name: name, PathPrefix: "/" + name, Backend: backend(name, "10.0.0.8"), Auth: &RouteAuth{OIDC: oidcAuth(t)}}
}

func oidcGateway(t *testing.T) Gateway {
	g := sample()
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, oidcRoute(t, "app"))
	return g
}

func TestOIDCGenerated(t *testing.T) {
	g := oidcGateway(t)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	hcm := chainHCM(t, res.Listeners[0].FilterChains[0])
	names := filterNames(hcm)
	oi, ji := slices.Index(names, oauth2FilterName), slices.Index(names, jwtFilterName)
	if oi < 0 || ji < 0 || oi > ji || slices.Index(names, corsFilterName) > oi {
		t.Fatalf("filter order %v", names)
	}
	for _, f := range hcm.HttpFilters {
		if f.Name == oauth2FilterName {
			cfg := &oauth2v3.OAuth2{}
			if !f.Disabled || f.GetTypedConfig().UnmarshalTo(cfg) != nil || cfg.Config != nil {
				t.Errorf("the sign-in filter must be off and without a configuration of its own: %v", f)
			}
		}
	}

	r := findRoute(t, res, "app")
	wrapped := &routev3.FilterConfig{}
	if err := r.TypedPerFilterConfig[oauth2FilterName].UnmarshalTo(wrapped); err != nil {
		t.Fatal(err)
	}
	per := &oauth2v3.OAuth2PerRoute{}
	if err := wrapped.Config.UnmarshalTo(per); err != nil {
		t.Fatal(err)
	}
	c := per.Config
	if len(c.PassThroughMatcher) != 0 || len(c.AllowFailedMatcher) != 0 || c.DisableTokenEncryption || c.PreserveAuthorizationHeader || c.ForwardBearerToken {
		t.Errorf("a bypass or weakening is set: %v", c)
	}
	if c.RedirectUri != "https://%REQ(:authority)%"+DefaultOIDCRedirectPath || !slices.Equal(c.AllowedRedirectDomains, []string{"shop.example.com"}) {
		t.Errorf("redirect %q %v", c.RedirectUri, c.AllowedRedirectDomains)
	}
	if c.GetForwardIdToken().GetHeader() != OIDCIDTokenHeader || c.GetUseRefreshToken().GetValue() || !c.DisableRefreshTokenSetCookie {
		t.Errorf("tokens: %v", c)
	}
	if !slices.Equal(c.AuthScopes, []string{"openid", "email"}) || len(c.DenyRedirectMatcher) != 2 {
		t.Errorf("scopes %v deny %v", c.AuthScopes, c.DenyRedirectMatcher)
	}
	cc := c.CookieConfigs
	for _, k := range []*oauth2v3.CookieConfig{cc.BearerTokenCookieConfig, cc.OauthHmacCookieConfig, cc.OauthExpiresCookieConfig, cc.IdTokenCookieConfig, cc.RefreshTokenCookieConfig, cc.OauthNonceCookieConfig, cc.CodeVerifierCookieConfig} {
		if k.GetSameSite() != oauth2v3.CookieConfig_LAX {
			t.Errorf("cookie SameSite %v", k)
		}
	}
	// Envoy sets these cookies without a Domain or path, so a cookie path
	// here would break the __Host- prefix the names rely on.
	n := c.GetCredentials().GetCookieNames()
	for _, name := range []string{n.BearerToken, n.OauthHmac, n.OauthExpires, n.IdToken, n.RefreshToken, n.OauthNonce, n.CodeVerifier} {
		if !strings.HasPrefix(name, "__Host-") {
			t.Errorf("cookie %q has no __Host- prefix", name)
		}
	}
	if c.GetCredentials().GetCookieDomain() != "" {
		t.Errorf("cookie domain %q", c.GetCredentials().GetCookieDomain())
	}
	for _, k := range []*oauth2v3.CookieConfig{cc.BearerTokenCookieConfig, cc.OauthHmacCookieConfig, cc.OauthExpiresCookieConfig, cc.IdTokenCookieConfig, cc.RefreshTokenCookieConfig, cc.OauthNonceCookieConfig, cc.CodeVerifierCookieConfig} {
		if p := k.GetPath(); p != "" && p != "/" {
			t.Errorf("cookie path %q", p)
		}
	}
	if c.GetTokenEndpoint().GetCluster() != clusterName(g, oidcAuth(t).IdP) {
		t.Errorf("token endpoint cluster %s", c.GetTokenEndpoint().GetCluster())
	}
	if _, ok := r.TypedPerFilterConfig[jwtFilterName]; !ok {
		t.Error("the ID token is not checked on the route")
	}

	// The ID token's provider reads the header the sign-in sets, removes
	// it, and wants the client ID as audience.
	if len(res.Extensions) != 1 {
		t.Fatalf("%d extensions", len(res.Extensions))
	}
	jc := &jwtv3.JwtAuthentication{}
	if err := res.Extensions[0].TypedConfig.UnmarshalTo(jc); err != nil {
		t.Fatal(err)
	}
	p := jc.Providers["shop.login/oidc"]
	if p == nil || len(p.FromHeaders) != 1 || p.FromHeaders[0].Name != OIDCIDTokenHeader || p.FromHeaders[0].ValuePrefix != "" || p.Forward ||
		!slices.Equal(p.Audiences, []string{"shop-web"}) || !p.RequireExpiration {
		t.Errorf("ID token provider %v", p)
	}
	if jc.RequirementMap["app"].GetProviderName() != "shop.login/oidc" {
		t.Errorf("requirement %v", jc.RequirementMap["app"])
	}

	// The two secrets, generic, in this gateway's resources.
	var got []string
	for _, s := range res.Secrets {
		if strings.HasPrefix(s.Name, "oidc/") {
			if _, ok := s.Type.(*tlsv3.Secret_GenericSecret); !ok {
				t.Errorf("%s is not a generic secret", s.Name)
			}
			got = append(got, s.Name)
		}
	}
	if !slices.Equal(got, []string{"oidc/shop.login/client", "oidc/shop.login/hmac"}) {
		t.Errorf("secrets %v", got)
	}
	if AuthFiltersIn(res).OIDC != true {
		t.Error("the listeners' sign-in filter is not reported")
	}
}

// The secrets never show in anything marshalled, such as the comparisons
// between routes.
func TestOIDCSecretsNotMarshalled(t *testing.T) {
	r := oidcRoute(t, "app")
	g := sample()
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, r)
	for _, p := range authConsistency(g) {
		t.Error(p)
	}
	b, _ := jsonMarshal(r.Auth)
	if bytes.Contains(b, r.Auth.OIDC.ClientSecret) || bytes.Contains(b, []byte(`"HMACKey"`)) {
		t.Errorf("secrets marshalled: %s", b)
	}
}

func TestOIDCValidation(t *testing.T) {
	for name, change := range map[string]func(r *Route){
		"gRPC":             func(r *Route) { r.GRPC = true },
		"no openid":        func(r *Route) { r.Auth.OIDC.Scopes = []string{"email"} },
		"no host names":    func(r *Route) { r.Auth.OIDC.Domains = nil },
		"plain endpoint":   func(r *Route) { r.Auth.OIDC.TokenEndpoint = "http://idp.example.com/token" },
		"query":            func(r *Route) { r.Auth.OIDC.AuthorizationEndpoint = "https://idp.example.com/a?x=1" },
		"space":            func(r *Route) { r.Auth.OIDC.AuthorizationEndpoint = "https://idp.example.com/a x" },
		"bad escape":       func(r *Route) { r.Auth.OIDC.AuthorizationEndpoint = "https://idp.example.com/a%2" },
		"empty port":       func(r *Route) { r.Auth.OIDC.AuthorizationEndpoint = "https://idp.example.com:/a" },
		"end session tab":  func(r *Route) { r.Auth.OIDC.EndSessionEndpoint = "https://idp.example.com/a\tb" },
		"no TLS to IdP":    func(r *Route) { r.Auth.OIDC.IdP.TLS = nil },
		"short key":        func(r *Route) { r.Auth.OIDC.HMACKey = []byte("k") },
		"no client secret": func(r *Route) { r.Auth.OIDC.ClientSecret = nil },
		"same paths":       func(r *Route) { r.Auth.OIDC.SignoutPath = r.Auth.OIDC.RedirectPath },
		"audience":         func(r *Route) { r.Auth.OIDC.IDToken.Audiences = []string{"other"} },
		"with a token": func(r *Route) {
			r.Auth.JWT = jwtRoute(t, "x").Auth.JWT
		},
	} {
		r := oidcRoute(t, "app")
		change(&r)
		if len(ValidateRoute(r, false)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if p := ValidateRoute(oidcRoute(t, "app"), false); len(p) != 0 {
		t.Errorf("refused: %v", p)
	}
}

// A sign-in's keys come from the control plane alone.
func TestOIDCNeedsAControlPlane(t *testing.T) {
	g := oidcGateway(t)
	g.StaticSecrets = true
	if _, err := Generate(g); err == nil {
		t.Error("generated with static secrets")
	}
}

// Without a route that signs in, the listeners do not change.
func TestNoOIDCFilter(t *testing.T) {
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(filterNames(chainHCM(t, res.Listeners[0].FilterChains[0])), oauth2FilterName) || AuthFiltersIn(res).OIDC {
		t.Error("sign-in filter without a sign-in")
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// Envoy parses a remote key set's URI when it loads the filter.
func TestJWKSURIParsable(t *testing.T) {
	for _, s := range []string{"https://idp.example.com/jw ks", "https://idp.example.com:/jwks", "https://idp.example.com/a%zz"} {
		if validJWKSURI(s) {
			t.Errorf("%q accepted", s)
		}
	}
	if !validJWKSURI("https://idp.example.com:8443/jwks") {
		t.Error("a sound URI refused")
	}
}
