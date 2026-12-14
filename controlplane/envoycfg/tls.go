package envoycfg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	tlsSocketName    = "envoy.transport_sockets.tls"
	tlsInspectorName = "envoy.filters.listener.tls_inspector"

	maxCertsPerChain = 4
	maxChains        = 64
	maxSecrets       = 256
	// maxCertRefs bounds the certificates the chains refer to in all: each
	// reference is sent as a secret of its own. See MaxCertRefs.
	maxCertRefs = MaxCertRefs
	// Bounds on certificate material: a chain of a few certificates and one
	// key, with room to spare.
	maxCertPEM = 64 << 10
	maxKeyPEM  = 16 << 10
)

// MaxCertRefs bounds the certificate references of a gateway, and of each
// listener. A conversion that keeps within it has a listener's excess
// refused alone rather than the whole gateway.
const MaxCertRefs = 256

// tlsCipherSuites are the TLS 1.2 suites offered: forward secrecy and AEAD
// only. Written out because Envoy's default list also has CBC suites. TLS 1.3
// suites are not configurable in Envoy and are all strong.
var tlsCipherSuites = []string{
	"ECDHE-ECDSA-AES128-GCM-SHA256",
	"ECDHE-RSA-AES128-GCM-SHA256",
	"ECDHE-ECDSA-AES256-GCM-SHA384",
	"ECDHE-RSA-AES256-GCM-SHA384",
	"ECDHE-ECDSA-CHACHA20-POLY1305",
	"ECDHE-RSA-CHACHA20-POLY1305",
}

// ListenerTLS makes a listener terminate TLS.
type ListenerTLS struct {
	// Chains are picked by the server name the client asks for. One with no
	// ServerName is the default, for clients that ask for none or for a name
	// no other chain has; without one such clients are refused.
	Chains []TLSChain
	// ClientCA, when set, makes every connection present a client
	// certificate that chains to these CA certificates (PEM); there is no
	// mode that lets one without through. Verified details of it are passed
	// to the backends in X-Forwarded-Client-Cert, which is otherwise removed.
	ClientCA []byte
}

// TLSChain is the certificates served for one server name.
type TLSChain struct {
	// ServerName is exact or a "*." wildcard, or empty for the default.
	ServerName string
	// Certificates name Gateway.Secrets, e.g. an RSA and an ECDSA one.
	Certificates []string
}

// Secret is a certificate and its private key, either as content or as
// files the proxy reads itself. Exactly one form is set.
type Secret struct {
	Name     string
	CertPEM  []byte
	KeyPEM   []byte
	CertFile string
	KeyFile  string
}

// String keeps the key out of logs and error messages.
func (s Secret) String() string { return "secret " + s.Name }

// GoString does the same for %#v.
func (s Secret) GoString() string { return s.String() }

// CheckKeyPair verifies certificate material before it reaches a proxy: a
// pair Envoy refuses would make it refuse the whole listener update. Only
// key types Envoy serves are accepted. The returned error never contains
// the material.
func CheckKeyPair(certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 || len(certPEM) > maxCertPEM || len(keyPEM) == 0 || len(keyPEM) > maxKeyPEM {
		return fmt.Errorf("certificate or key is empty or too large")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// The standard library's messages describe the problem, not the
		// content; still, only a fixed text is passed on.
		return fmt.Errorf("certificate and key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("the certificate cannot be parsed")
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 || k.N.BitLen() > 4096 {
			return fmt.Errorf("RSA keys must have 2048 to 4096 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return fmt.Errorf("ECDSA keys must be on P-256 or P-384")
		}
	default:
		return fmt.Errorf("the key type is not supported; use RSA or ECDSA")
	}
	return nil
}

func secretProblems(s Secret) []string {
	var problems []string
	if !validSecretName(s.Name) {
		return []string{"secret name is not valid: " + quote(s.Name)}
	}
	inline := len(s.CertPEM) > 0 || len(s.KeyPEM) > 0
	files := s.CertFile != "" || s.KeyFile != ""
	switch {
	case inline == files:
		problems = append(problems, "secret "+s.Name+": give either content or files")
	case inline:
		if err := CheckKeyPair(s.CertPEM, s.KeyPEM); err != nil {
			problems = append(problems, "secret "+s.Name+": "+err.Error())
		}
	default:
		for _, f := range []string{s.CertFile, s.KeyFile} {
			if !validFilePath(f) {
				problems = append(problems, "secret "+s.Name+": file path is not valid: "+quote(f))
			}
		}
	}
	return problems
}

// validSecretName allows the "namespace/name" form used for Kubernetes
// Secrets: names of dot-separated labels joined by one slash.
func validSecretName(s string) bool {
	ns, name, ok := strings.Cut(s, "/")
	if !ok {
		return validName(s)
	}
	return validName(ns) && validName(name)
}

// ValidFilePath accepts absolute, clean paths of printable characters. A
// relative path would depend on the working directory of whoever reads it.
func ValidFilePath(p string) bool { return validFilePath(p) }

func validFilePath(p string) bool {
	if p == "" || len(p) > maxPathLen || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < ' ' || p[i] >= 0x7f {
			return false
		}
	}
	return true
}

func tlsProblems(g Gateway, l Listener, secrets map[string]bool) []string {
	t := l.TLS
	if t == nil {
		return nil
	}
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf("listener %s: ", l.Name)+fmt.Sprintf(format, args...))
	}
	if len(t.Chains) == 0 || len(t.Chains) > maxChains {
		add("TLS needs 1 to %d certificate chains", maxChains)
		return problems
	}
	names := map[string]bool{}
	refs := 0
	for _, c := range t.Chains {
		refs += len(c.Certificates)
		if c.ServerName != "" && !validHostname(c.ServerName) {
			add("server name is not valid: %s", quote(c.ServerName))
		}
		if names[c.ServerName] {
			add("server name %s has two chains", quote(c.ServerName))
		}
		names[c.ServerName] = true
		if len(c.Certificates) == 0 || len(c.Certificates) > maxCertsPerChain {
			add("each chain needs 1 to %d certificates", maxCertsPerChain)
		}
		for _, s := range c.Certificates {
			if !secrets[s] {
				add("certificate %s is not among the gateway's secrets", quote(s))
			}
		}
	}
	if refs > maxCertRefs {
		add("more than %d certificate references", maxCertRefs)
	}
	if t.ClientCA != nil {
		if err := CheckCABundle(t.ClientCA); err != nil {
			add("client certificate CA: %s", err)
		}
	}
	return problems
}

// clientCASDSName names a listener's client certificate CA on the proxy.
// Sent as a secret of its own, so that a new CA bundle changes the secret
// and not the listener.
func clientCASDSName(l Listener) string { return "client-ca/" + l.Name }

// clientCAResource is that secret.
func clientCAResource(l Listener) *tlsv3.Secret {
	return &tlsv3.Secret{Name: clientCASDSName(l), Type: &tlsv3.Secret_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
		TrustedCa: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: l.TLS.ClientCA}},
	}}}
}

// sdsRef refers to a secret: over ADS, or to a static secret in the
// bootstrap when the gateway is rendered for a proxy without a control plane.
func sdsRef(g Gateway, name string) *tlsv3.SdsSecretConfig {
	ref := &tlsv3.SdsSecretConfig{Name: name}
	if !g.StaticSecrets {
		ref.SdsConfig = &corev3.ConfigSource{
			ResourceApiVersion:    corev3.ApiVersion_V3,
			ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}},
			// Zero keeps a listener warming until its certificate is in, the
			// previous version serving meanwhile. Envoy's default of 15
			// seconds would make it active without one, failing every
			// handshake while the proxy reports ready. The snapshot carries
			// every secret its listeners name, so the wait is for delivery.
			InitialFetchTimeout: durationpb.New(0),
		}
	}
	return ref
}

// tlsSocket is one chain's transport socket. The certificates are referred
// to by name, never inlined: a renewed certificate then replaces the secret
// alone, and the listener and its connections are left alone.
func tlsSocket(g Gateway, l Listener, c TLSChain) (*corev3.TransportSocket, error) {
	ctx := &tlsv3.DownstreamTlsContext{CommonTlsContext: &tlsv3.CommonTlsContext{
		TlsParams: &tlsv3.TlsParameters{
			TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2,
			TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
			CipherSuites:              tlsCipherSuites,
		},
		AlpnProtocols: []string{"h2", "http/1.1"},
	}}
	for i := range c.Certificates {
		ctx.CommonTlsContext.TlsCertificateSdsSecretConfigs = append(ctx.CommonTlsContext.TlsCertificateSdsSecretConfigs, sdsRef(g, sdsName(l, c, i)))
	}
	if l.TLS.ClientCA != nil {
		// Strict: a connection without a certificate that verifies fails
		// in the handshake, before any request is read.
		ctx.RequireClientCertificate = wrapperspb.Bool(true)
		ctx.CommonTlsContext.ValidationContextType = &tlsv3.CommonTlsContext_ValidationContextSdsSecretConfig{
			ValidationContextSdsSecretConfig: sdsRef(g, clientCASDSName(l)),
		}
	}
	if err := ctx.ValidateAll(); err != nil {
		return nil, fmt.Errorf("generated TLS settings are not valid: %w", err)
	}
	typed, err := packed(ctx)
	if err != nil {
		return nil, err
	}
	return &corev3.TransportSocket{Name: tlsSocketName, ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: typed}}, nil
}

// tlsFilterChains gives one filter chain per server name, all with the same
// connection manager. The routes are shared: the server name picks the
// certificate, the Host header picks the route, as on a plain listener.
//
// With trusted proxies each server name gets two chains: one for
// connections from the proxies and one for everyone else; see
// plainFilterChains.
func tlsFilterChains(g Gateway, l Listener, direct, viaProxy *anypb.Any) ([]*listenerv3.FilterChain, error) {
	var out []*listenerv3.FilterChain
	for _, c := range l.TLS.Chains {
		sock, err := tlsSocket(g, l, c)
		if err != nil {
			return nil, err
		}
		name := "sni:default"
		var names []string
		if c.ServerName != "" {
			name, names = "sni:"+c.ServerName, []string{c.ServerName}
		}
		if viaProxy != nil {
			out = append(out, &listenerv3.FilterChain{
				Name:             name + "/via-proxy",
				FilterChainMatch: &listenerv3.FilterChainMatch{ServerNames: names, DirectSourcePrefixRanges: proxyMatch(g)},
				Filters:          hcmFilter(viaProxy),
				TransportSocket:  sock,
			})
		}
		fc := &listenerv3.FilterChain{Name: name, Filters: hcmFilter(direct), TransportSocket: sock}
		if names != nil {
			fc.FilterChainMatch = &listenerv3.FilterChainMatch{ServerNames: names}
		}
		out = append(out, fc)
	}
	return out, nil
}

// sdsName is what a chain's i-th certificate is called on the proxy: by
// where it is served, not by the Secret it comes from.
//
// Over ADS the cache answers a secrets request only when every secret in
// the snapshot is among the names asked for. A name the proxy has not yet
// asked for, because it has not applied the listener that uses it (or has
// rejected it), therefore holds back every secret update of the gateway,
// renewals of other hostnames included. Positional names change only when
// chains do; pointing a listener at another Secret, or renewing one, changes
// content alone.
//
// "_default" cannot be a hostname, so the default chain cannot share a name
// with a chain for a host called "default".
func sdsName(l Listener, c TLSChain, i int) string {
	sn := c.ServerName
	if sn == "" {
		sn = "_default"
	}
	return "tls/" + l.Name + "/" + sn + "/" + strconv.Itoa(i)
}

// secretResource is one secret as Envoy receives it, under name.
func secretResource(name string, s Secret) *tlsv3.Secret {
	cert := &tlsv3.TlsCertificate{}
	if s.CertFile != "" {
		cert.CertificateChain = &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: s.CertFile}}
		cert.PrivateKey = &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: s.KeyFile}}
	} else {
		cert.CertificateChain = &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: s.CertPEM}}
		cert.PrivateKey = &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: s.KeyPEM}}
	}
	return &tlsv3.Secret{Name: name, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: cert}}
}
