package kube

import (
	"bytes"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func oidcSpec() v1alpha1.AuthPolicySpec {
	return v1alpha1.AuthPolicySpec{OIDC: &v1alpha1.OIDCAuth{
		Issuer:                "https://idp.example.com",
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
		CACertificateRefs:     []v1alpha1.LocalConfigMapRef{{Name: "idp-ca"}},
		ClientID:              "shop-web",
		ClientSecretRef:       v1alpha1.LocalSecretRef{Name: "shop-oidc"},
		Scopes:                []string{"openid", "email"},
		JWKS:                  v1alpha1.JWKSSource{ConfigMapRef: &v1alpha1.LocalConfigMapRef{Name: "keys"}},
	}}
}

func oidcInput(t *testing.T) Input {
	in := authInput(t)
	in.OIDC = OIDCInput{
		Allowed:       HostAllowlist{{Host: "idp.example.com", Port: 443}},
		Key:           bytes.Repeat([]byte{1}, 32),
		ClientSecrets: map[policy.ObjectRef][]byte{{Namespace: "shop", Name: "shop-oidc"}: []byte("s3cret")},
	}
	return in
}

func oidcPolicy(spec v1alpha1.AuthPolicySpec) v1alpha1.AuthPolicy {
	p := authPolicy("login", 0, "cart", spec)
	p.UID = types.UID("uid-1")
	return p
}

func TestAuthPolicyOIDC(t *testing.T) {
	in := oidcInput(t)
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{oidcPolicy(oidcSpec())}, in, nil)
	o, ok := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
	if !ok || o.Problem != "" {
		t.Fatalf("%+v", o)
	}
	a := o.Auth.OIDC
	if a.ClientID != "shop-web" || string(a.ClientSecret) != "s3cret" || len(a.HMACKey) != envoycfg.OIDCHMACKeyBytes ||
		a.RedirectPath != envoycfg.DefaultOIDCRedirectPath || a.IdP.TLS == nil || !strings.HasSuffix(a.IdP.Name, ".oidc") ||
		// Dialled fully qualified, named as written (alerting review M-3).
		!strings.HasSuffix(a.IdP.Endpoints[0].Host, ".") || strings.HasSuffix(a.IdP.TLS.ServerName, ".") ||
		len(a.Domains) != 1 || a.Domains[0] != "shop.example.com" || a.IDToken.Audiences[0] != "shop-web" {
		t.Errorf("%+v", a)
	}
	res := Convert(in)
	gen, err := envoycfg.Generate(res.Gateway)
	if err != nil {
		t.Fatalf("%v\n%s", err, messages(res))
	}
	// The redirect and sign-out paths are served on the route's hosts.
	paths := map[string]bool{}
	for _, r := range routesByOwner(res, "shop/cart") {
		if r.PathExact != "" && r.Auth != nil && r.Auth.OIDC != nil && r.DirectResponse != nil {
			paths[r.PathExact] = true
		}
	}
	if !paths[envoycfg.DefaultOIDCRedirectPath] || !paths[envoycfg.DefaultOIDCSignoutPath] {
		t.Errorf("sign-in paths %v", paths)
	}
	// The secrets go to this gateway only, and nowhere for a route
	// without the sign-in.
	n := 0
	for _, s := range gen.Secrets {
		if strings.HasPrefix(s.Name, "oidc/shop.login/") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d sign-in secrets", n)
	}
}

func TestAuthPolicyOIDCRefused(t *testing.T) {
	for name, c := range map[string]struct {
		spec func(*v1alpha1.AuthPolicySpec)
		in   func(*Input)
	}{
		"host not allowed": {in: func(in *Input) { in.OIDC.Allowed = nil }},
		"no master key":    {in: func(in *Input) { in.OIDC.Key = nil }},
		"no client secret": {in: func(in *Input) { in.OIDC.ClientSecrets = nil }},
		"no CA":            {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.CACertificateRefs = nil }},
		"CA missing":       {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.CACertificateRefs[0].Name = "nope" }},
		"plain token":      {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.TokenEndpoint = "http://idp.example.com/token" }},
		"address":          {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.TokenEndpoint = "https://10.0.0.1/token" }},
		"other host":       {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = "https://evil.example.net/a" }},
		"end session host": {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.EndSessionEndpoint = "https://evil.example.net/logout" }},
		// Envoy refuses the whole route table over an authorization endpoint
		// it cannot parse, so each must be stopped here.
		"space":              {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = "https://idp.example.com/authorize x" }},
		"bad escape":         {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = "https://idp.example.com/a%zz" }},
		"non-ASCII":          {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = "https://idp.example.com/ä" }},
		"quote":              {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = `https://idp.example.com/a"b` }},
		"empty port":         {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.AuthorizationEndpoint = "https://idp.example.com:/authorize" }},
		"token space":        {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.TokenEndpoint = "https://idp.example.com/to ken" }},
		"end session space":  {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.EndSessionEndpoint = "https://idp.example.com/log out" }},
		"no openid":          {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.Scopes = []string{"email"} }},
		"symmetric ID keys":  {spec: func(s *v1alpha1.AuthPolicySpec) { s.OIDC.JWKS.ConfigMapRef.Name = "symmetric" }},
		"with a JWT":         {spec: func(s *v1alpha1.AuthPolicySpec) { s.JWT = jwtFromConfigMap("keys").JWT }},
		"route without host": {in: func(in *Input) { in.Routes[0].Spec.Hostnames = nil }},
		"no ConfigMaps":      {in: func(in *Input) { in.ConfigMapsReadable = false }},
	} {
		in := oidcInput(t)
		spec := oidcSpec()
		if c.spec != nil {
			c.spec(&spec)
		}
		if c.in != nil {
			c.in(&in)
		}
		in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{oidcPolicy(spec)}, in, nil)
		o, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
		if o.Problem == "" {
			t.Errorf("%s: accepted", name)
			continue
		}
		// Refused means closed: the route answers 503, never without a
		// sign-in.
		for _, r := range routesByOwner(Convert(in), "shop/cart") {
			if !r.Unavailable {
				t.Errorf("%s: route %s served", name, r.Name)
			}
		}
	}
}

// A gRPC route takes no sign-in: a policy reaches HTTPRoutes only.
func TestOIDCCookieKey(t *testing.T) {
	master := bytes.Repeat([]byte{9}, 32)
	a, err := OIDCCookieKey(master, "uid-1")
	if err != nil || len(a) != envoycfg.OIDCHMACKeyBytes {
		t.Fatal(err, len(a))
	}
	b, _ := OIDCCookieKey(master, "uid-1")
	c, _ := OIDCCookieKey(master, "uid-2")
	d, _ := OIDCCookieKey(bytes.Repeat([]byte{8}, 32), "uid-1")
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || bytes.Equal(a, d) {
		t.Error("the key is not stable per policy, or not distinct across policies and masters")
	}
}

var _ = gatewayv1.GroupName

// The proxy gets each endpoint written out again from its parts, never the
// string as the tenant wrote it.
func TestOIDCEndpointsWrittenOut(t *testing.T) {
	in := oidcInput(t)
	spec := oidcSpec()
	spec.OIDC.AuthorizationEndpoint = "https://idp.example.com:443/auth/x%41"
	spec.OIDC.EndSessionEndpoint = "https://idp.example.com:443/logout"
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{oidcPolicy(spec)}, in, nil)
	o, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
	if o.Problem != "" {
		t.Fatal(o.Problem)
	}
	a := o.Auth.OIDC
	if a.AuthorizationEndpoint != "https://idp.example.com/auth/x%41" || a.EndSessionEndpoint != "https://idp.example.com/logout" || a.TokenEndpoint != "https://idp.example.com/token" {
		t.Errorf("%q %q %q", a.AuthorizationEndpoint, a.EndSessionEndpoint, a.TokenEndpoint)
	}
}
