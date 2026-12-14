package envoycfg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	jwtv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var b64 = base64.RawURLEncoding.EncodeToString

func jwks(keys ...map[string]any) string {
	out, _ := json.Marshal(map[string]any{"keys": keys})
	return string(out)
}

func rsaJWK(t *testing.T, bits int, alg string) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64([]byte{1, 0, 1})}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func TestCheckJWKS(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecRaw, _ := ec.PublicKey.Bytes() // 0x04 || X || Y
	ecJWK := map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "x": b64(ecRaw[1:33]), "y": b64(ecRaw[33:])}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edJWK := map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64(edPub)}
	good := rsaJWK(t, 2048, "RS256")
	for _, ok := range []string{jwks(good), jwks(ecJWK), jwks(edJWK), jwks(rsaJWK(t, 2048, "PS384"), ecJWK)} {
		if err := CheckJWKS([]byte(ok)); err != nil {
			t.Errorf("refused: %v", err)
		}
	}
	with := func(k map[string]any, f string, v any) map[string]any {
		c := map[string]any{}
		for a, b := range k {
			c[a] = b
		}
		if v == nil {
			delete(c, f)
		} else {
			c[f] = v
		}
		return c
	}
	for name, bad := range map[string]string{
		"symmetric":     jwks(map[string]any{"kty": "oct", "alg": "HS256", "k": b64([]byte("secret"))}),
		"no alg":        jwks(with(good, "alg", nil)),
		"none":          jwks(with(good, "alg", "none")),
		"HS256 on RSA":  jwks(with(good, "alg", "HS256")),
		"ES256 on RSA":  jwks(with(good, "alg", "ES256")),
		"wrong curve":   jwks(with(ecJWK, "alg", "ES384")),
		"private":       jwks(with(good, "d", "AAAA")),
		"encryption":    jwks(with(good, "use", "enc")),
		"small RSA":     jwks(rsaJWK(t, 1024, "RS256")),
		"empty set":     `{"keys":[]}`,
		"not JSON":      `keys`,
		"trailing data": jwks(good) + `{}`,
		"unknown type":  jwks(map[string]any{"kty": "XYZ", "alg": "RS256"}),
	} {
		if err := CheckJWKS([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []map[string]any
	for range MaxJWKSKeys + 1 {
		many = append(many, edJWK)
	}
	if err := CheckJWKS([]byte(jwks(many...))); err == nil {
		t.Error("too many keys accepted")
	}
}

func jwtRoute(t *testing.T, name string) Route {
	return Route{Name: name, PathPrefix: "/" + name, Backend: backend(name, "10.0.0.5"), Auth: &RouteAuth{JWT: &JWTAuth{
		Policy: "shop.p",
		Providers: []JWTProvider{{Name: "idp", Issuer: "https://idp.example.com", Audiences: []string{"shop"},
			LocalJWKS: jwks(rsaJWK(t, 2048, "RS256")), ClaimHeaders: []ClaimHeader{{Claim: "sub", Header: "user"}}}},
	}}}
}

func extAuthRoute(name string, grpc bool) Route {
	b := backend("authz", "10.0.0.7")
	b.HTTP2 = grpc
	e := &ExtAuth{GRPC: grpc, Backend: b, Authority: "authz.shop.svc", Timeout: time.Second}
	if !grpc {
		e.PathPrefix, e.ResponseHeaders = "/check", []string{"x-auth-user"}
	}
	return Route{Name: name, PathPrefix: "/" + name, Backend: backend(name, "10.0.0.6"), Auth: &RouteAuth{ExtAuth: e}}
}

func filterNames(hcm *hcmv3.HttpConnectionManager) []string {
	var out []string
	for _, f := range hcm.HttpFilters {
		out = append(out, f.Name)
	}
	return out
}

func findRoute(t *testing.T, res *Resources, name string) *routev3.Route {
	t.Helper()
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == name {
					return r
				}
			}
		}
	}
	t.Fatalf("no route %s", name)
	return nil
}

// Without a route that asks for them the filters are not in the chain, so
// existing gateways' listeners do not change.
func TestNoAuthFilters(t *testing.T) {
	res, err := Generate(sample())
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Join(filterNames(chainHCM(t, res.Listeners[0].FilterChains[0])), ",")
	if strings.Contains(names, "jwt") || strings.Contains(names, "ext_authz") || len(res.Extensions) != 0 {
		t.Errorf("%s %d", names, len(res.Extensions))
	}
}

func TestJWTGenerated(t *testing.T) {
	g := sample()
	g.WAF = &WAFFilter{Config: "version 1\n"}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\n"
	}
	r := jwtRoute(t, "secure")
	r.WAFConfig = "version 1\n"
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, r, extAuthRoute("checked", false))
	g.Listeners[0].Routes[len(g.Listeners[0].Routes)-1].WAFConfig = "version 1\n"
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	hcm := chainHCM(t, res.Listeners[0].FilterChains[0])
	// The WAF before authentication, CORS before it too.
	if got := strings.Join(filterNames(hcm), ","); got != "envoy.filters.http.rbac,mxwaf,envoy.filters.http.cors,envoy.filters.http.jwt_authn,envoy.filters.http.ext_authz,envoy.filters.http.grpc_web,envoy.filters.http.router" {
		t.Fatalf("order %s", got)
	}
	jf := hcm.HttpFilters[3]
	if !jf.Disabled || jf.GetConfigDiscovery() == nil || jf.GetTypedConfig() != nil {
		t.Errorf("jwt filter %v", jf)
	}
	if len(res.Extensions) != 1 || res.Extensions[0].Name != jwtFilterName {
		t.Fatalf("%v", res.Extensions)
	}
	cfg := &jwtv3.JwtAuthentication{}
	if err := res.Extensions[0].TypedConfig.UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	p := cfg.Providers["shop.p/idp"]
	if p == nil || !p.RequireExpiration || p.ClockSkewSeconds != 60 || p.Forward || len(p.FromHeaders) != 2 || p.FromHeaders[0].ValuePrefix != "Bearer " || p.FromHeaders[1].ValuePrefix != "bearer " ||
		len(p.FromParams) != 0 || p.ClaimToHeaders[0].HeaderName != "x-mxwaf-claim-user" || p.GetLocalJwks() == nil || cfg.BypassCorsPreflight {
		t.Errorf("%v", p)
	}
	if req := cfg.RequirementMap["secure"]; req.GetProviderName() != "shop.p/idp" || len(cfg.RequirementMap) != 1 {
		t.Errorf("%v", cfg.RequirementMap)
	}
	sr := findRoute(t, res, "secure")
	fc := &routev3.FilterConfig{}
	if err := sr.TypedPerFilterConfig[jwtFilterName].UnmarshalTo(fc); err != nil {
		t.Fatal(err)
	}
	per := &jwtv3.PerRouteConfig{}
	if err := fc.Config.UnmarshalTo(per); err != nil || per.GetRequirementName() != "secure" || fc.Disabled {
		t.Errorf("%v %v", per, err)
	}
	if _, ok := findRoute(t, res, "root").TypedPerFilterConfig[jwtFilterName]; ok {
		t.Error("a route without a policy asks for a token")
	}

	// The authorization filter fails closed; each route names its service.
	az := &extauthzv3.ExtAuthz{}
	if err := hcm.HttpFilters[4].GetTypedConfig().UnmarshalTo(az); err != nil || !hcm.HttpFilters[4].Disabled {
		t.Fatal(err)
	}
	if az.FailureModeAllow || az.StatusOnError.GetCode() != typev3.StatusCode_ServiceUnavailable || az.WithRequestBody != nil || !az.ValidateMutations ||
		az.GetHttpService().GetServerUri().GetCluster() != rejectClusterName(g) {
		t.Errorf("%v", az)
	}
	found := false
	for _, c := range res.Clusters {
		found = found || c.Name == rejectClusterName(g)
	}
	if !found {
		t.Error("no reject cluster")
	}
	cr := findRoute(t, res, "checked")
	if err := cr.TypedPerFilterConfig[extAuthzFilterName].UnmarshalTo(fc); err != nil {
		t.Fatal(err)
	}
	azr := &extauthzv3.ExtAuthzPerRoute{}
	if err := fc.Config.UnmarshalTo(azr); err != nil {
		t.Fatal(err)
	}
	hs := azr.GetCheckSettings().GetHttpService()
	if hs.GetServerUri().GetCluster() != "edge/authz" || hs.GetServerUri().GetTimeout().AsDuration() != time.Second || hs.PathPrefix != "/check" ||
		hs.GetAuthorizationResponse().GetAllowedUpstreamHeaders().GetPatterns()[0].GetExact() != "x-auth-user" {
		t.Errorf("%v", hs)
	}
}

func TestExtAuthGRPC(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, extAuthRoute("checked", true))
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	fc := &routev3.FilterConfig{}
	if err := findRoute(t, res, "checked").TypedPerFilterConfig[extAuthzFilterName].UnmarshalTo(fc); err != nil {
		t.Fatal(err)
	}
	azr := &extauthzv3.ExtAuthzPerRoute{}
	if err := fc.Config.UnmarshalTo(azr); err != nil {
		t.Fatal(err)
	}
	gs := azr.GetCheckSettings().GetGrpcService()
	if gs.GetEnvoyGrpc().GetClusterName() != "edge/authz" || gs.GetEnvoyGrpc().GetAuthority() != "authz.shop.svc" || gs.GetTimeout().AsDuration() != time.Second {
		t.Errorf("%v", gs)
	}
	if len(res.Extensions) != 0 {
		t.Error("JWT configuration without a JWT route")
	}
}

// A route that is closed takes none of it, and does not bring the filters
// in by itself.
func TestUnavailableRouteNoAuth(t *testing.T) {
	g := sample()
	r := jwtRoute(t, "secure")
	r.Unavailable = true
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, r)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Extensions) != 0 || findRoute(t, res, "secure").TypedPerFilterConfig[jwtFilterName] != nil {
		t.Error("closed route has authentication")
	}
}

func TestAuthValidation(t *testing.T) {
	cases := map[string]func(*Route){
		"grpc route": func(r *Route) { r.GRPC = true; r.Backend.HTTP2 = true },
		"reserved header": func(r *Route) {
			r.Auth.ExtAuth = extAuthRoute("x", false).Auth.ExtAuth
			r.Auth.ExtAuth.ResponseHeaders = []string{"x-mxwaf-claim-user"}
		},
		"timeout": func(r *Route) {
			r.Auth.ExtAuth = extAuthRoute("x", false).Auth.ExtAuth
			r.Auth.ExtAuth.Timeout = time.Minute
		},
		"grpc over http1": func(r *Route) {
			r.Auth.ExtAuth = extAuthRoute("x", true).Auth.ExtAuth
			r.Auth.ExtAuth.Backend.HTTP2 = false
		},
		"no audience":      func(r *Route) { r.Auth.JWT.Providers[0].Audiences = nil },
		"both key sources": func(r *Route) { r.Auth.JWT.Providers[0].RemoteJWKS = &RemoteJWKS{URI: "https://a.example.com/k"} },
		"bad claim header": func(r *Route) { r.Auth.JWT.Providers[0].ClaimHeaders[0].Header = "X-User" },
		"bad uri": func(r *Route) {
			r.Auth.JWT.Providers[0].LocalJWKS, r.Auth.JWT.Providers[0].RemoteJWKS = "", &RemoteJWKS{URI: "https://u@a.example.com/k"}
		},
		"nothing asked for": func(r *Route) { r.Auth.JWT = nil },
	}
	for name, mutate := range cases {
		r := jwtRoute(t, "secure")
		mutate(&r)
		if len(ValidateRoute(r, false)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// One provider name, two definitions.
	g := sample()
	a, b := jwtRoute(t, "a"), jwtRoute(t, "b")
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, a, b)
	if p := g.Validate(); len(p) == 0 || !strings.Contains(strings.Join(p, ";"), "defined differently") {
		t.Errorf("%v", p)
	}
}

// Strict client certificate validation, through a secret of its own, and
// X-Forwarded-Client-Cert written by the gateway alone.
func TestClientCA(t *testing.T) {
	g := tlsSample(t)
	ca, _ := keyPair(t, ecKey(t, elliptic.P256()))
	g.Listeners[0].TLS.ClientCA = ca
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, fc := range res.Listeners[0].FilterChains {
		ctx := &tlsv3.DownstreamTlsContext{}
		if err := fc.TransportSocket.GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		if !ctx.GetRequireClientCertificate().GetValue() || ctx.CommonTlsContext.GetValidationContextSdsSecretConfig().GetName() != "client-ca/http" {
			t.Errorf("%v", ctx)
		}
		hcm := chainHCM(t, fc)
		if hcm.ForwardClientCertDetails != hcmv3.HttpConnectionManager_SANITIZE_SET || !hcm.SetCurrentClientCertDetails.GetSubject().GetValue() ||
			!hcm.SetCurrentClientCertDetails.Uri || !hcm.SetCurrentClientCertDetails.Dns || hcm.SetCurrentClientCertDetails.Cert {
			t.Errorf("%v %v", hcm.ForwardClientCertDetails, hcm.SetCurrentClientCertDetails)
		}
	}
	found := false
	for _, s := range res.Secrets {
		if s.Name == "client-ca/http" {
			found = s.GetValidationContext().GetTrustedCa().GetInlineBytes() != nil
		}
	}
	if !found {
		t.Error("no CA secret")
	}
	// Without a CA nothing is required, and a client's header is dropped.
	res, err = Generate(tlsSample(t))
	if err != nil {
		t.Fatal(err)
	}
	if hcm := chainHCM(t, res.Listeners[0].FilterChains[0]); hcm.ForwardClientCertDetails != hcmv3.HttpConnectionManager_SANITIZE || hcm.SetCurrentClientCertDetails != nil {
		t.Errorf("%v", hcm.ForwardClientCertDetails)
	}
	g.Listeners[0].TLS.ClientCA = []byte("junk")
	if _, err := Generate(g); err == nil {
		t.Error("broken CA accepted")
	}
}

func TestStaticRefusesExtensions(t *testing.T) {
	g := sample()
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, jwtRoute(t, "secure"))
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := res.Static(); err == nil {
		t.Error("inlined")
	}
}

// A preflight-shaped request is not let past the token check: without a
// CORS policy it needs a token like any other request (401), and with one
// the CORS filter, ahead of the JWT filter, answers it, refusing what the
// policy does not cover instead of passing it on. Checked in the generated
// configuration; Envoy's answers themselves are untested here.
func TestPreflightNeedsAToken(t *testing.T) {
	g := sample()
	plain := jwtRoute(t, "secure")
	withCORS := jwtRoute(t, "app")
	withCORS.Auth = plain.Auth
	withCORS.CORS = &CORS{AllowOrigins: []CORSOrigin{{Scheme: "https", Host: "app.example.com"}}, AllowMethods: []string{"GET"}, MaxAgeSeconds: 5}
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, plain, withCORS)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &jwtv3.JwtAuthentication{}
	if err := res.Extensions[0].TypedConfig.UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.BypassCorsPreflight {
		t.Error("preflights bypass the token check")
	}
	if findRoute(t, res, "secure").TypedPerFilterConfig[jwtFilterName] == nil {
		t.Error("route without CORS does not check tokens")
	}
	names := filterNames(chainHCM(t, res.Listeners[0].FilterChains[0]))
	cors, jwt := -1, -1
	for i, n := range names {
		switch n {
		case corsFilterName:
			cors = i
		case jwtFilterName:
			jwt = i
		}
	}
	if cors < 0 || jwt < 0 || cors > jwt {
		t.Errorf("order %v", names)
	}
	pol := &corsv3.CorsPolicy{}
	if err := findRoute(t, res, "app").TypedPerFilterConfig[corsFilterName].UnmarshalTo(pol); err != nil {
		t.Fatal(err)
	}
	if v := pol.GetForwardNotMatchingPreflights(); v == nil || v.GetValue() {
		t.Errorf("non-matching preflights forwarded: %v", v)
	}
}
