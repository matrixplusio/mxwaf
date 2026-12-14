package kube

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func testJWKS(t *testing.T, alg string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	key := map[string]string{"kty": "RSA", "kid": "k1", "n": b64(k.N.Bytes()), "e": b64([]byte{1, 0, 1})}
	if alg != "" {
		key["alg"] = alg
	}
	out, _ := json.Marshal(map[string]any{"keys": []any{key}})
	return string(out)
}

func authPolicy(name string, age time.Duration, target string, spec v1alpha1.AuthPolicySpec) v1alpha1.AuthPolicy {
	spec.TargetRef = v1alpha1.AuthPolicyTargetRef{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: target}
	return v1alpha1.AuthPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))}, Spec: spec}
}

func jwtFromConfigMap(cm string) v1alpha1.AuthPolicySpec {
	return v1alpha1.AuthPolicySpec{JWT: &v1alpha1.JWTAuth{Providers: []v1alpha1.JWTProvider{{
		Name: "idp", Issuer: "https://idp.example.com", Audiences: []string{"shop"},
		JWKS:           v1alpha1.JWKSSource{ConfigMapRef: &v1alpha1.LocalConfigMapRef{Name: cm}},
		ClaimToHeaders: []v1alpha1.ClaimToHeader{{Claim: "sub", Header: "user"}},
	}}}}
}

func authInput(t *testing.T) Input {
	in := Input{
		Services: services,
		Gateway:  gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{
			route("shop", "cart", 0, []string{"shop.example.com"}, rule("cart", 8080, "/cart")),
			route("shop", "open", 0, []string{"shop.example.com"}, rule("cart", 8080, "/open")),
		},
		ConfigMapsReadable: true,
		ConfigMaps: map[policy.ObjectRef]map[string]string{
			{Namespace: "shop", Name: "keys"}:      {JWKSKey: testJWKS(t, "RS256")},
			{Namespace: "shop", Name: "no-alg"}:    {JWKSKey: testJWKS(t, "")},
			{Namespace: "shop", Name: "symmetric"}: {JWKSKey: `{"keys":[{"kty":"oct","alg":"HS256","k":"c2VjcmV0"}]}`},
			{Namespace: "shop", Name: "idp-ca"}:    {CAKey: string(testSecret(t).Cert)},
		},
	}
	return in
}

func routesByOwner(res Result, owner string) []envoycfg.Route {
	var out []envoycfg.Route
	for _, l := range res.Gateway.Listeners {
		for _, r := range l.Routes {
			if r.Owner == owner {
				out = append(out, r)
			}
		}
	}
	return out
}

func TestAuthPolicyJWTFromConfigMap(t *testing.T) {
	in := authInput(t)
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", jwtFromConfigMap("keys"))}, in, nil)
	if st := in.Auth.Status[policy.ObjectRef{Namespace: "shop", Name: "p"}]; st.Reason != AuthPolicyAccepted {
		t.Fatalf("%+v", st)
	}
	res := Convert(in)
	cart := routesByOwner(res, "shop/cart")
	if len(cart) != 1 || cart[0].Unavailable || cart[0].Auth == nil || cart[0].Auth.JWT == nil || cart[0].Auth.JWT.Providers[0].LocalJWKS == "" {
		t.Fatalf("%+v\n%s", cart, messages(res))
	}
	// The policy's own route only.
	if open := routesByOwner(res, "shop/open"); len(open) != 1 || open[0].Auth != nil {
		t.Errorf("%+v", open)
	}
	out, err := envoycfg.Generate(res.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Extensions) != 1 {
		t.Errorf("%d extensions", len(out.Extensions))
	}
}

// A policy that cannot be applied closes its route rather than leave it
// open; the reason is in the policy's status and the route's.
func TestAuthPolicyInvalidClosesRoute(t *testing.T) {
	for name, spec := range map[string]v1alpha1.AuthPolicySpec{
		"missing":   jwtFromConfigMap("nothing"),
		"no alg":    jwtFromConfigMap("no-alg"),
		"symmetric": jwtFromConfigMap("symmetric"),
		"empty":     {},
		"ext auth Service missing": {ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolHTTP,
			BackendRef: v1alpha1.AuthBackendRef{Name: "nothing", Port: 80}}},
		"ext auth other namespace": {ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolHTTP,
			BackendRef: v1alpha1.AuthBackendRef{Name: "posts", Namespace: ptr("blog"), Port: 80}}},
		"ext auth reserved header": {ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolHTTP,
			BackendRef: v1alpha1.AuthBackendRef{Name: "svc", Port: 80}, HTTP: &v1alpha1.ExtAuthHTTP{AllowedResponseHeaders: []string{"x-forwarded-for"}}}},
		"ext auth timeout": {ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolGRPC,
			BackendRef: v1alpha1.AuthBackendRef{Name: "svc", Port: 80}, Timeout: ptr(v1alpha1.Duration("30s"))}},
	} {
		in := authInput(t)
		in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", spec)}, in, nil)
		if st := in.Auth.Status[policy.ObjectRef{Namespace: "shop", Name: "p"}]; st.Reason != AuthPolicyInvalid {
			t.Errorf("%s: %+v", name, st)
		}
		res := Convert(in)
		cart := routesByOwner(res, "shop/cart")
		if len(cart) != 1 || !cart[0].Unavailable || cart[0].Auth != nil || !strings.Contains(messages(res), "the route answers 503") {
			t.Errorf("%s: %+v\n%s", name, cart, messages(res))
		}
	}
	in := authInput(t)
	in.ConfigMapsReadable = false
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", jwtFromConfigMap("keys"))}, in, nil)
	if o, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"}); !strings.Contains(o.Problem, "does not read ConfigMaps") {
		t.Errorf("%+v", o)
	}
}

func TestAuthPolicyConflictAndTarget(t *testing.T) {
	in := authInput(t)
	older := authPolicy("older", 0, "cart", jwtFromConfigMap("nothing"))
	newer := authPolicy("newer", time.Hour, "cart", jwtFromConfigMap("keys"))
	lost := authPolicy("lost", 0, "gone", jwtFromConfigMap("keys"))
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{newer, lost, older}, in, nil)
	reasons := map[string]string{}
	for ref, st := range in.Auth.Status {
		reasons[ref.Name] = st.Reason
	}
	// The older one holds the route even though invalid: a newer one does
	// not open it.
	if reasons["older"] != AuthPolicyInvalid || reasons["newer"] != AuthPolicyConflicted || reasons["lost"] != AuthPolicyTargetNotFound {
		t.Errorf("%v", reasons)
	}
	if o, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"}); o.Problem == "" {
		t.Errorf("%+v", o)
	}
	bad := authPolicy("bad", 0, "cart", jwtFromConfigMap("keys"))
	bad.Spec.TargetRef.Kind = "GRPCRoute"
	if st := ResolveAuthPolicies([]v1alpha1.AuthPolicy{bad}, in, nil).Status[policy.ObjectRef{Namespace: "shop", Name: "bad"}]; st.Reason != AuthPolicyInvalid {
		t.Errorf("%+v", st)
	}
}

func uriSpec(uri string, cas ...string) v1alpha1.AuthPolicySpec {
	s := jwtFromConfigMap("")
	s.JWT.Providers[0].JWKS = v1alpha1.JWKSSource{URI: uri}
	for _, c := range cas {
		s.JWT.Providers[0].JWKS.CACertificateRefs = append(s.JWT.Providers[0].JWKS.CACertificateRefs, v1alpha1.LocalConfigMapRef{Name: c})
	}
	return s
}

// Keys from outside the cluster: HTTPS to an allowed host only, verified
// with the policy's CA certificates.
func TestAuthPolicyExternalJWKS(t *testing.T) {
	allow, err := ParseHostAllowlist("idp.example.com, *.auth.example.org:8443")
	if err != nil {
		t.Fatal(err)
	}
	in := authInput(t)
	for uri, ok := range map[string]bool{
		"https://idp.example.com/.well-known/jwks.json": true,
		"https://a.auth.example.org:8443/keys":          true,
		"https://idp.example.com:8443/keys":             false,
		"https://auth.example.org:8443/keys":            false,
		"https://other.example.com/keys":                false,
		"http://idp.example.com/keys":                   false,
		"https://user@idp.example.com/keys":             false,
		"https://idp.example.com/keys?x=1":              false,
		"https://10.0.0.1/keys":                         false,
		"https://[::1]/keys":                            false,
		"https://IDP.example.com/keys":                  false,
		"https://idp.example.com.evil.example.net/keys": false,
	} {
		auth := ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", uriSpec(uri, "idp-ca"))}, in, allow)
		o, _ := auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
		if (o.Problem == "") != ok {
			t.Errorf("%s: %+v", uri, o.Problem)
			continue
		}
		if !ok {
			continue
		}
		rj := o.Auth.JWT.Providers[0].RemoteJWKS
		if rj == nil || rj.Backend.TLS == nil || len(rj.Backend.TLS.CAPEM) == 0 || !strings.HasSuffix(rj.Backend.Name, ".jwks") ||
			!strings.HasSuffix(rj.Backend.Endpoints[0].Host, ".") || rj.Backend.TLS.ServerName != strings.Split(strings.TrimPrefix(uri, "https://"), ":")[0][:len(rj.Backend.TLS.ServerName)] {
			t.Errorf("%s: %+v", uri, rj)
		}
	}
	// No CA, no allow-list: refused.
	for _, a := range []HostAllowlist{allow, nil} {
		cas := []string{}
		if a == nil {
			cas = []string{"idp-ca"}
		}
		auth := ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", uriSpec("https://idp.example.com/k", cas...))}, in, a)
		if o, _ := auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"}); o.Problem == "" {
			t.Errorf("allowed with %v %v", a, cas)
		}
	}
	// The whole gateway generates.
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", uriSpec("https://idp.example.com/k", "idp-ca"))}, in, allow)
	res := Convert(in)
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatalf("%v\n%s", err, messages(res))
	}
}

// Two namespaces naming the same key URL with different CAs get a cluster
// each, each with its own CA: the first policy does not decide what the
// other trusts.
func TestExternalJWKSClusterPerCA(t *testing.T) {
	allow, _ := ParseHostAllowlist("idp.example.com")
	in := authInput(t)
	in.Routes = append(in.Routes, route("blog", "posts", 0, []string{"blog.example.com"}, rule("posts", 80, "/")))
	caShop, caBlog := in.ConfigMaps[policy.ObjectRef{Namespace: "shop", Name: "idp-ca"}][CAKey], string(testSecret(t).Cert)
	in.ConfigMaps[policy.ObjectRef{Namespace: "blog", Name: "idp-ca"}] = map[string]string{CAKey: caBlog}
	shop := authPolicy("p", 0, "cart", uriSpec("https://idp.example.com/k", "idp-ca"))
	blog := authPolicy("p", time.Hour, "posts", uriSpec("https://idp.example.com/k", "idp-ca"))
	blog.Namespace = "blog"
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{shop, blog}, in, allow)
	res := Convert(in)
	out, err := envoycfg.Generate(res.Gateway)
	if err != nil {
		t.Fatalf("%v\n%s", err, messages(res))
	}
	cas := map[string]string{}
	for _, c := range out.Clusters {
		if !strings.HasSuffix(c.Name, ".jwks") {
			continue
		}
		ctx := &tlsv3.UpstreamTlsContext{}
		if err := c.TransportSocket.GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		cas[c.Name] = string(ctx.CommonTlsContext.GetValidationContext().GetTrustedCa().GetInlineBytes())
	}
	if len(cas) != 2 {
		t.Fatalf("%d key clusters: %v", len(cas), cas)
	}
	for owner, want := range map[string]string{"shop/cart": caShop, "blog/posts": caBlog} {
		rs := routesByOwner(res, owner)
		if len(rs) == 0 || rs[0].Auth == nil {
			t.Fatalf("%s: %+v", owner, rs)
		}
		name := res.Gateway.Name + "/" + rs[0].Auth.JWT.Providers[0].RemoteJWKS.Backend.Name
		got, ok := cas[name]
		if !ok || strings.TrimSpace(got) != strings.TrimSpace(want) {
			t.Errorf("%s: cluster %s has another CA", owner, name)
		}
	}
}

func TestParseHostAllowlist(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "localhost", "svc", "idp.example.com:0", "idp.example.com:x", "*.com.1", "[::1]", "Idp.example.com"} {
		if _, err := ParseHostAllowlist(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	a, err := ParseHostAllowlist("")
	if err != nil || len(a) != 0 {
		t.Errorf("%v %v", a, err)
	}
}

func TestAuthPolicyJWKSFromService(t *testing.T) {
	in := authInput(t)
	spec := jwtFromConfigMap("")
	spec.JWT.Providers[0].JWKS = v1alpha1.JWKSSource{BackendRef: &v1alpha1.AuthBackendRef{Name: "svc", Port: 80}, Path: "/jwks.json"}
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", spec)}, in, nil)
	o, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
	if o.Problem != "" || o.Auth.JWT.Providers[0].RemoteJWKS.URI != "http://svc.shop.svc:80/jwks.json" {
		t.Fatalf("%+v", o)
	}
	res := Convert(in)
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatalf("%v\n%s", err, messages(res))
	}
}

func TestAuthPolicyExtAuth(t *testing.T) {
	in := authInput(t)
	grpc := v1alpha1.AuthPolicySpec{ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolGRPC, BackendRef: v1alpha1.AuthBackendRef{Name: "svc", Port: 80}}}
	httpSpec := v1alpha1.AuthPolicySpec{ExtAuth: &v1alpha1.ExtAuth{Protocol: v1alpha1.ExtAuthProtocolHTTP,
		BackendRef: v1alpha1.AuthBackendRef{Name: "posts", Namespace: ptr("blog"), Port: 80}, Timeout: ptr(v1alpha1.Duration("250ms")),
		HTTP: &v1alpha1.ExtAuthHTTP{Path: "/check", AllowedResponseHeaders: []string{"x-auth-user"}}}}
	open := authPolicy("q", 0, "open", httpSpec)
	open.Namespace = "shop"
	in.Grants = []Grant{{Namespace: "blog", FromKind: "HTTPRoute", FromNamespace: "shop", ToKind: "Service"}}
	in.Auth = ResolveAuthPolicies([]v1alpha1.AuthPolicy{authPolicy("p", 0, "cart", grpc), open}, in, nil)
	c, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "cart"})
	h, _ := in.Auth.For(policy.ObjectRef{Namespace: "shop", Name: "open"})
	if c.Problem != "" || !c.Auth.ExtAuth.GRPC || !c.Auth.ExtAuth.Backend.HTTP2 || c.Auth.ExtAuth.Timeout != time.Second {
		t.Errorf("grpc %+v", c)
	}
	if h.Problem != "" || h.Auth.ExtAuth.Authority != "posts.blog.svc" || h.Auth.ExtAuth.Timeout != 250*time.Millisecond {
		t.Errorf("http %+v", h)
	}
	res := Convert(in)
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatalf("%v\n%s", err, messages(res))
	}
}
