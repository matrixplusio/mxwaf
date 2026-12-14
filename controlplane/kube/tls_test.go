package kube

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func testSecret(t *testing.T) TLSSecret {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	return TLSSecret{
		Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
	}
}

func httpsListener(name, hostname string, refs ...gatewayv1.SecretObjectReference) gatewayv1.Listener {
	l := listener(name, 443, gatewayv1.NamespacesFromAll, hostname)
	l.Protocol = gatewayv1.HTTPSProtocolType
	l.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: refs}
	return l
}

func secretRef(ns, name string) gatewayv1.SecretObjectReference {
	r := gatewayv1.SecretObjectReference{Name: gatewayv1.ObjectName(name)}
	if ns != "" {
		r.Namespace = ptr(gatewayv1.Namespace(ns))
	}
	return r
}

func tlsInput(t *testing.T, listeners ...gatewayv1.Listener) Input {
	s := testSecret(t)
	return Input{
		Gateway:  gateway(listeners...),
		Routes:   []*gatewayv1.HTTPRoute{route("shop", "cart", 0, nil, rule("cart", 8080, "/"))},
		Services: services,
		Secrets: map[policy.ObjectRef]TLSSecret{
			{Namespace: "infra", Name: "default-cert"}: s,
			{Namespace: "infra", Name: "shop-cert"}:    s,
			{Namespace: "certs", Name: "shared"}:       s,
			{Namespace: "infra", Name: "broken"}:       {Cert: s.Cert, Key: testSecret(t).Key},
		},
	}
}

func TestHTTPSListener(t *testing.T) {
	res := Convert(tlsInput(t,
		httpsListener("default", "", secretRef("", "default-cert")),
		httpsListener("shop", "shop.example.com", secretRef("", "shop-cert")),
	))
	if len(res.Gateway.Listeners) != 1 {
		t.Fatalf("listeners %+v\n%s", res.Gateway.Listeners, messages(res))
	}
	tls := res.Gateway.Listeners[0].TLS
	if tls == nil || len(tls.Chains) != 2 {
		t.Fatalf("tls %+v", tls)
	}
	byName := map[string][]string{}
	for _, c := range tls.Chains {
		byName[c.ServerName] = c.Certificates
	}
	if byName[""][0] != "infra/default-cert" || byName["shop.example.com"][0] != "infra/shop-cert" || len(res.Gateway.Secrets) != 2 {
		t.Errorf("chains %v, secrets %v", byName, res.Gateway.Secrets)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generator refused: %v", err)
	}
}

func TestHTTPSListenerRefusals(t *testing.T) {
	passthrough := httpsListener("l", "", secretRef("", "default-cert"))
	passthrough.TLS.Mode = ptr(gatewayv1.TLSModePassthrough)
	options := httpsListener("l", "", secretRef("", "default-cert"))
	options.TLS.Options = map[gatewayv1.AnnotationKey]gatewayv1.AnnotationValue{"x": "y"}
	notSecret := secretRef("", "default-cert")
	notSecret.Kind = ptr(gatewayv1.Kind("ConfigMap"))
	cases := map[string]struct {
		l    gatewayv1.Listener
		want string
	}{
		"no refs":            {httpsListener("l", ""), "needs certificateRefs"},
		"missing":            {httpsListener("l", "", secretRef("", "nope")), "does not exist"},
		"broken pair":        {httpsListener("l", "", secretRef("", "broken")), "valid pair"},
		"other ns, no grant": {httpsListener("l", "", secretRef("certs", "shared")), "no ReferenceGrant"},
		// Without a grant, a missing Secret elsewhere reads the same as one
		// that exists: the Gateway learns nothing about that namespace.
		"other ns, missing": {httpsListener("l", "", secretRef("certs", "nope")), "no ReferenceGrant"},
		"passthrough":       {passthrough, "Terminate"},
		"options":           {options, "options"},
		"not a Secret":      {httpsListener("l", "", notSecret), "must refer to Secrets"},
	}
	for name, c := range cases {
		res := Convert(tlsInput(t, c.l))
		if len(res.Gateway.Listeners) != 0 || !strings.Contains(messages(res), c.want) {
			t.Errorf("%s: %+v\n%s", name, res.Gateway.Listeners, messages(res))
		}
		if strings.Contains(messages(res), "PRIVATE KEY") || strings.Contains(messages(res), "CERTIFICATE") {
			t.Errorf("%s: material in a message", name)
		}
	}
}

func TestReferenceGrant(t *testing.T) {
	in := tlsInput(t, httpsListener("l", "", secretRef("certs", "shared")))
	in.Grants = []Grant{secretGrant("certs", "infra", "shared")}
	if res := Convert(in); len(res.Gateway.Listeners) != 1 || res.Gateway.Secrets[0].Name != "certs/shared" {
		t.Errorf("named grant: %s", messages(res))
	}
	in.Grants = []Grant{secretGrant("certs", "infra", "")}
	if res := Convert(in); len(res.Gateway.Listeners) != 1 {
		t.Errorf("namespace-wide grant: %s", messages(res))
	}
	for _, g := range []Grant{
		secretGrant("certs", "infra", "other"),
		secretGrant("certs", "shop", ""),
		secretGrant("elsewhere", "infra", ""),
		{Namespace: "certs", FromKind: "HTTPRoute", FromNamespace: "infra", ToKind: "Secret"},
		{Namespace: "certs", FromKind: "Gateway", FromNamespace: "infra", ToKind: "Service"},
	} {
		in.Grants = []Grant{g}
		if res := Convert(in); len(res.Gateway.Listeners) != 0 {
			t.Errorf("grant %+v let it through", g)
		}
	}
}

func TestPortSpeaksOneProtocol(t *testing.T) {
	plain := listener("plain", 443, gatewayv1.NamespacesFromAll, "plain.example.com")
	res := Convert(tlsInput(t, httpsListener("l", "", secretRef("", "default-cert")), plain))
	if len(res.Gateway.Listeners) != 0 || !strings.Contains(messages(res), "more than one protocol (HTTP, HTTPS)") {
		t.Errorf("%+v\n%s", res.Gateway.Listeners, messages(res))
	}
}

// A client certificate for backends is not implemented; asked for, the
// Gateway is not updated rather than served without it.
func TestGatewayBackendTLSIsRefused(t *testing.T) {
	in := tlsInput(t, httpsListener("l", "", secretRef("", "default-cert")))
	in.Gateway.Spec.TLS = &gatewayv1.GatewayTLSConfig{Backend: &gatewayv1.GatewayBackendTLS{}}
	if res := Convert(in); len(res.Gateway.Listeners) != 0 || !strings.Contains(messages(res), "spec.tls.backend") {
		t.Errorf("%s", messages(res))
	}
	// An empty spec.tls asks for nothing.
	in.Gateway.Spec.TLS = &gatewayv1.GatewayTLSConfig{}
	if res := Convert(in); len(res.Gateway.Listeners) != 1 {
		t.Errorf("%s", messages(res))
	}
}

func secretGrant(ns, from, name string) Grant {
	return Grant{Namespace: ns, FromKind: "Gateway", FromNamespace: from, ToKind: "Secret", Name: name}
}

// Each from-kind pairs with its own to-kind only: a grant to Services is
// not one to Secrets, and the reverse.
func TestGrantsOf(t *testing.T) {
	name := gatewayv1.ObjectName("shared")
	g := &gatewayv1.ReferenceGrant{}
	g.Namespace = "certs"
	g.Spec.From = []gatewayv1.ReferenceGrantFrom{
		{Group: gatewayv1.GroupName, Kind: "Gateway", Namespace: "infra"},
		{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Namespace: "shop"},
		{Group: gatewayv1.GroupName, Kind: "GRPCRoute", Namespace: "shop"},
		{Group: "example.com", Kind: "HTTPRoute", Namespace: "shop"},
		{Group: gatewayv1.GroupName, Kind: "UDPRoute", Namespace: "shop"},
	}
	g.Spec.To = []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Secret", Name: &name}, {Group: "", Kind: "Service"}}
	got := GrantsOf(g)
	if len(got) != 3 || got[0] != secretGrant("certs", "infra", "shared") ||
		got[1] != (Grant{Namespace: "certs", FromKind: "HTTPRoute", FromNamespace: "shop", ToKind: "Service"}) ||
		got[2] != (Grant{Namespace: "certs", FromKind: "GRPCRoute", FromNamespace: "shop", ToKind: "Service"}) {
		t.Errorf("%+v", got)
	}
}

// Only Secrets the conversion would use are fetched: none of a listener it
// refuses, none elsewhere without a grant.
func TestSecretRefs(t *testing.T) {
	passthrough := httpsListener("pt", "pt.example.com", secretRef("", "pt"))
	passthrough.TLS.Mode = ptr(gatewayv1.TLSModePassthrough)
	plain := listener("plain", 80, gatewayv1.NamespacesFromAll, "")
	plain.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{secretRef("", "plain")}}
	gw := gateway(
		httpsListener("own", "own.example.com", secretRef("", "own")),
		httpsListener("other", "other.example.com", secretRef("certs", "shared"), secretRef("nogrant", "x")),
		passthrough, plain,
	)
	got := SecretRefs(gw, []Grant{secretGrant("certs", "infra", "")})
	want := []policy.ObjectRef{{Namespace: "infra", Name: "own"}, {Namespace: "certs", Name: "shared"}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("%v", got)
	}
	// Any reference still triggers a rebuild when its Secret changes.
	if !RefersToSecret(gw, "nogrant", "x") || !RefersToSecret(gw, "infra", "pt") {
		t.Error("mapper misses a reference")
	}
}

// The generator refuses a whole gateway over its certificate bounds; the
// conversion's own limits must keep any Gateway within them, so that one
// listener's excess is refused alone.
func TestCertificateLimitsFitTheGenerator(t *testing.T) {
	if maxListeners*maxCertsPerListener > envoycfg.MaxCertRefs {
		t.Errorf("%d listeners x %d certificates exceed the generator's %d", maxListeners, maxCertsPerListener, envoycfg.MaxCertRefs)
	}
}
