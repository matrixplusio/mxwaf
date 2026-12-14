package envoycfg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/proto"
)

// keyPair makes a self-signed certificate for tests.
func keyPair(t testing.TB, key crypto.Signer) (certPEM, keyPEM []byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example.com"},
		DNSNames: []string{"shop.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

func ecKey(t testing.TB, c elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func tlsSample(t *testing.T) Gateway {
	cert, key := keyPair(t, ecKey(t, elliptic.P256()))
	g := sample()
	g.Listeners[0].TLS = &ListenerTLS{Chains: []TLSChain{
		{ServerName: "shop.example.com", Certificates: []string{"shop/cert"}},
		{Certificates: []string{"infra/default"}},
	}}
	g.Secrets = []Secret{
		{Name: "shop/cert", CertPEM: cert, KeyPEM: key},
		{Name: "infra/default", CertPEM: cert, KeyPEM: key},
		{Name: "infra/unused", CertPEM: cert, KeyPEM: key},
	}
	return g
}

func TestTLSListener(t *testing.T) {
	res, err := Generate(tlsSample(t))
	if err != nil {
		t.Fatal(err)
	}
	lis := res.Listeners[0]
	if len(lis.ListenerFilters) != 1 || lis.ListenerFilters[0].Name != tlsInspectorName {
		t.Errorf("listener filters %v", lis.ListenerFilters)
	}
	if len(lis.FilterChains) != 2 {
		t.Fatalf("%d chains", len(lis.FilterChains))
	}
	sni, def := lis.FilterChains[0], lis.FilterChains[1]
	if got := sni.GetFilterChainMatch().GetServerNames(); len(got) != 1 || got[0] != "shop.example.com" || def.FilterChainMatch != nil {
		t.Errorf("matches %v / %v", sni.FilterChainMatch, def.FilterChainMatch)
	}
	// Both chains carry the same connection manager.
	if !proto.Equal(sni.Filters[0], def.Filters[0]) {
		t.Error("the chains have different connection managers")
	}
	ctx := &tlsv3.DownstreamTlsContext{}
	if err := sni.TransportSocket.GetTypedConfig().UnmarshalTo(ctx); err != nil {
		t.Fatal(err)
	}
	p := ctx.CommonTlsContext.TlsParams
	if p.TlsMinimumProtocolVersion != tlsv3.TlsParameters_TLSv1_2 || p.TlsMaximumProtocolVersion != tlsv3.TlsParameters_TLSv1_3 || len(p.CipherSuites) != len(tlsCipherSuites) {
		t.Errorf("params %v", p)
	}
	for _, c := range p.CipherSuites {
		if strings.Contains(c, "CBC") || !strings.HasPrefix(c, "ECDHE-") {
			t.Errorf("weak suite %s", c)
		}
	}
	refs := ctx.CommonTlsContext.TlsCertificateSdsSecretConfigs
	if len(refs) != 1 || refs[0].Name != "tls/http/shop.example.com/0" || refs[0].SdsConfig.GetAds() == nil || len(ctx.CommonTlsContext.TlsCertificates) != 0 {
		t.Errorf("certificates %v", ctx.CommonTlsContext)
	}
	if to := refs[0].SdsConfig.GetInitialFetchTimeout(); to == nil || to.AsDuration() != 0 {
		t.Errorf("a listener would go active without its certificate: initial fetch timeout %v", to)
	}
	// Only the secrets in use are sent.
	if len(res.Secrets) != 2 || res.Secrets[0].Name != "tls/http/_default/0" || res.Secrets[1].Name != "tls/http/shop.example.com/0" {
		t.Errorf("secrets %v", names(res.Secrets))
	}
}

func names(ss []*tlsv3.Secret) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Name)
	}
	return out
}

func TestStaticSecretsAreReferredToByName(t *testing.T) {
	g := tlsSample(t)
	g.StaticSecrets = true
	g.Secrets = []Secret{
		{Name: "shop/cert", CertFile: "/etc/mxwaf/tls/shop.crt", KeyFile: "/etc/mxwaf/tls/shop.key"},
		{Name: "infra/default", CertFile: "/etc/mxwaf/tls/default.crt", KeyFile: "/etc/mxwaf/tls/default.key"},
	}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &tlsv3.DownstreamTlsContext{}
	_ = res.Listeners[0].FilterChains[0].TransportSocket.GetTypedConfig().UnmarshalTo(ctx)
	if ref := ctx.CommonTlsContext.TlsCertificateSdsSecretConfigs[0]; ref.SdsConfig != nil {
		t.Errorf("ref %v", ref)
	}
	if f := res.Secrets[1].GetTlsCertificate().GetPrivateKey().GetFilename(); f != "/etc/mxwaf/tls/shop.key" {
		t.Errorf("key file %q", f)
	}
}

func TestKeyPairs(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	smallRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	good := map[string]crypto.Signer{"P-256": ecKey(t, elliptic.P256()), "P-384": ecKey(t, elliptic.P384()), "RSA-2048": rsaKey}
	for name, k := range good {
		c, key := keyPair(t, k)
		if err := CheckKeyPair(c, key); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]crypto.Signer{"P-521": ecKey(t, elliptic.P521()), "RSA-1024": smallRSA, "Ed25519": edKey}
	for name, k := range bad {
		c, key := keyPair(t, k)
		if err := CheckKeyPair(c, key); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c1, _ := keyPair(t, ecKey(t, elliptic.P256()))
	_, k2 := keyPair(t, ecKey(t, elliptic.P256()))
	if err := CheckKeyPair(c1, k2); err == nil {
		t.Error("mismatched pair accepted")
	}
	// The error never carries the material.
	if err := CheckKeyPair(c1, k2); strings.Contains(err.Error(), "PRIVATE") || strings.Contains(fmt.Sprint(Secret{Name: "x", KeyPEM: k2}), "PRIVATE") {
		t.Error("key material in a message")
	}
}

func TestTLSIsValidated(t *testing.T) {
	cases := map[string]func(*Gateway){
		"unknown secret":   func(g *Gateway) { g.Listeners[0].TLS.Chains[0].Certificates = []string{"shop/missing"} },
		"no chains":        func(g *Gateway) { g.Listeners[0].TLS.Chains = nil },
		"no certificates":  func(g *Gateway) { g.Listeners[0].TLS.Chains[0].Certificates = nil },
		"two defaults":     func(g *Gateway) { g.Listeners[0].TLS.Chains[0].ServerName = "" },
		"bad server name":  func(g *Gateway) { g.Listeners[0].TLS.Chains[0].ServerName = "Shop..example" },
		"broken pair":      func(g *Gateway) { g.Secrets[0].KeyPEM = []byte("x") },
		"both forms":       func(g *Gateway) { g.Secrets[0].CertFile, g.Secrets[0].KeyFile = "/a", "/b" },
		"relative file":    func(g *Gateway) { g.Secrets[0] = Secret{Name: "shop/cert", CertFile: "a.crt", KeyFile: "/b"} },
		"duplicate secret": func(g *Gateway) { g.Secrets = append(g.Secrets, g.Secrets[0]) },
		"bad secret name":  func(g *Gateway) { g.Secrets[2].Name = "a/b/c" },
	}
	for name, mutate := range cases {
		g := tlsSample(t)
		mutate(&g)
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Changing a certificate changes the secret alone; the listener stays the
// same bytes, so Envoy does not drain its connections.
func TestCertificateChangeLeavesTheListener(t *testing.T) {
	a := tlsSample(t)
	b := tlsSample(t)
	b.Secrets[0].CertPEM, b.Secrets[0].KeyPEM = keyPair(t, ecKey(t, elliptic.P256()))
	ra, _ := Generate(a)
	rb, _ := Generate(b)
	opts := proto.MarshalOptions{Deterministic: true}
	la, _ := opts.Marshal(ra.Listeners[0])
	lb, _ := opts.Marshal(rb.Listeners[0])
	if string(la) != string(lb) {
		t.Error("the listener changed")
	}
	if proto.Equal(ra.Secrets[1], rb.Secrets[1]) {
		t.Error("the secret did not change")
	}
}

// Pointing a listener at another Secret changes content only: the names the
// proxy asks for stay the same, so a request for them can always be answered.
func TestSecretNamesFollowTheListener(t *testing.T) {
	a := tlsSample(t)
	b := tlsSample(t)
	b.Listeners[0].TLS.Chains[0].Certificates = []string{"infra/unused"}
	ra, _ := Generate(a)
	rb, err := Generate(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names(ra.Secrets), ",") != strings.Join(names(rb.Secrets), ",") {
		t.Errorf("%v -> %v", names(ra.Secrets), names(rb.Secrets))
	}
	opts := proto.MarshalOptions{Deterministic: true}
	la, _ := opts.Marshal(ra.Listeners[0])
	lb, _ := opts.Marshal(rb.Listeners[0])
	if string(la) != string(lb) {
		t.Error("the listener changed")
	}
}

// A host named "default" and the default chain get different names.
func TestDefaultChainNameCannotCollide(t *testing.T) {
	g := tlsSample(t)
	g.Listeners[0].TLS.Chains[0].ServerName = "default"
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if n := names(res.Secrets); len(n) != 2 || n[0] == n[1] {
		t.Errorf("%v", n)
	}
}

// Every certificate reference becomes a secret of its own, so their total
// is bounded, not only the distinct Secrets.
func TestCertificateReferencesAreBounded(t *testing.T) {
	g := tlsSample(t)
	g.Listeners[0].TLS.Chains = nil
	for i := range maxChains {
		g.Listeners[0].TLS.Chains = append(g.Listeners[0].TLS.Chains, TLSChain{
			ServerName:   "h" + strconv.Itoa(i) + ".example.com",
			Certificates: []string{"shop/cert", "shop/cert", "shop/cert", "shop/cert"},
		})
	}
	if _, err := Generate(g); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	// One more, on another listener, is over the gateway's total.
	l2 := g.Listeners[0]
	l2.Name, l2.Port = "https2", 9443
	l2.Routes = []Route{{Name: "other", PathPrefix: "/", Backend: backend("web", "10.0.0.1", "10.0.0.2")}}
	l2.TLS = &ListenerTLS{Chains: []TLSChain{{Certificates: []string{"shop/cert"}}}}
	g.Listeners = append(g.Listeners, l2)
	if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
		t.Errorf("%v", err)
	}
}

// With trusted proxies every server name has a chain for them and one for
// everyone else, with the same certificate.
func TestTLSChainsSplitByPeer(t *testing.T) {
	g := tlsSample(t)
	g.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	chains := res.Listeners[0].FilterChains
	for i, fc := range chains {
		names = append(names, fc.Name)
		viaProxy := strings.HasSuffix(fc.Name, "/via-proxy")
		if got := len(fc.GetFilterChainMatch().GetDirectSourcePrefixRanges()) > 0; got != viaProxy {
			t.Errorf("%s: source match %v", fc.Name, fc.FilterChainMatch)
		}
		// Each via-proxy chain is followed by its direct twin: same server
		// names and certificate, the other connection manager.
		hcm := chainHCM(t, fc)
		if viaProxy {
			twin := chains[i+1]
			if !slices.Equal(fc.GetFilterChainMatch().GetServerNames(), twin.GetFilterChainMatch().GetServerNames()) ||
				!proto.Equal(fc.TransportSocket, twin.TransportSocket) {
				t.Errorf("%s and %s differ in name or certificate", fc.Name, twin.Name)
			}
			if hcm.UseRemoteAddress != nil || len(hcm.OriginalIpDetectionExtensions) != 1 {
				t.Errorf("%s: address not from the proxies", fc.Name)
			}
		} else if !hcm.GetUseRemoteAddress().GetValue() || len(hcm.OriginalIpDetectionExtensions) != 0 {
			t.Errorf("%s: address not from the connection", fc.Name)
		}
	}
	if strings.Join(names, ",") != "sni:shop.example.com/via-proxy,sni:shop.example.com,sni:default/via-proxy,sni:default" {
		t.Errorf("chains %v", names)
	}
}
