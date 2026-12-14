package envoycfg

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
)

const (
	// MaxCABundle bounds the trusted CA certificates of one backend, in PEM:
	// they are inlined into the cluster sent to every proxy.
	MaxCABundle = 256 << 10
	// maxCACerts bounds the certificates in one bundle.
	maxCACerts = 64
	// maxSubjectAltNames is Gateway API's own bound.
	maxSubjectAltNames = 5
	maxURILen          = 2048
)

// UpstreamTLS makes the proxy speak TLS to a backend and verify it: the
// certificate must chain to CAPEM and carry one of SubjectAltNames, or
// ServerName when there are none. There is no way to relax either check;
// a backend whose TLS settings cannot be worked out is not served at all
// rather than spoken to in plain text.
type UpstreamTLS struct {
	// ServerName is sent as SNI.
	ServerName string
	// CAPEM holds the trusted CA certificates.
	CAPEM []byte
	// SubjectAltNames, when set, replace ServerName as the names accepted.
	SubjectAltNames []SubjectAltName
}

// SubjectAltName is one name a backend's certificate may carry.
type SubjectAltName struct {
	// URI: Value is a URI; otherwise a DNS name.
	URI   bool
	Value string
}

// CheckCABundle verifies trusted CA certificates before they reach a proxy:
// PEM certificates only, each parseable, within the bounds. The error never
// quotes the content.
func CheckCABundle(b []byte) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return fmt.Errorf("no CA certificate")
	}
	if len(b) > MaxCABundle {
		return fmt.Errorf("the CA certificates are above %d bytes", MaxCABundle)
	}
	n := 0
	rest := b
	for {
		// Nothing but whitespace around the blocks: pem.Decode would skip
		// any text, and a bundle with some is not what its owner meant.
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return fmt.Errorf("the CA certificates are not valid PEM")
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return fmt.Errorf("the CA certificates are not valid PEM")
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("a PEM block is not a certificate")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("a CA certificate cannot be parsed")
		}
		if n++; n > maxCACerts {
			return fmt.Errorf("more than %d CA certificates", maxCACerts)
		}
	}
	if n == 0 {
		return fmt.Errorf("the CA certificates are not valid PEM")
	}
	return nil
}

func upstreamTLSProblems(t *UpstreamTLS) []string {
	var problems []string
	if strings.HasPrefix(t.ServerName, "*.") || !validName(t.ServerName) {
		problems = append(problems, "TLS server name is not valid: "+quote(t.ServerName))
	}
	if err := CheckCABundle(t.CAPEM); err != nil {
		problems = append(problems, "TLS: "+err.Error())
	}
	if len(t.SubjectAltNames) > maxSubjectAltNames {
		return append(problems, fmt.Sprintf("more than %d subject alternative names", maxSubjectAltNames))
	}
	for _, s := range t.SubjectAltNames {
		if !s.URI && !validHostname(s.Value) || s.URI && !ValidURISAN(s.Value) {
			problems = append(problems, "subject alternative name is not valid: "+quote(s.Value))
		}
	}
	return problems
}

// ValidURISAN accepts an absolute URI of printable characters, such as a
// SPIFFE id.
func ValidURISAN(s string) bool {
	if s == "" || len(s) > maxURILen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != ""
}

// signature identifies the TLS settings, for telling apart two backends of
// one name that would be one cluster.
func (t *UpstreamTLS) signature() string {
	if t == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(t.ServerName))
	h.Write([]byte{0})
	h.Write(t.CAPEM)
	for _, s := range t.SubjectAltNames {
		h.Write([]byte{0})
		if s.URI {
			h.Write([]byte("uri:"))
		}
		h.Write([]byte(s.Value))
	}
	return "\x00tls:" + hex.EncodeToString(h.Sum(nil))
}

// upstreamTLS sets a cluster's TLS to the backend. The CA is inlined: it
// changes rarely, and the cluster changing with it costs less than naming
// and tracking one more kind of secret.
func upstreamTLS(c *clusterv3.Cluster, t *UpstreamTLS, http2 bool) error {
	var sans []*tlsv3.SubjectAltNameMatcher
	names := t.SubjectAltNames
	if len(names) == 0 {
		names = []SubjectAltName{{Value: t.ServerName}}
	}
	for _, s := range names {
		m := &tlsv3.SubjectAltNameMatcher{
			SanType: tlsv3.SubjectAltNameMatcher_DNS,
			// Exact: for DNS names Envoy then lets a wildcard in the
			// certificate match, as RFC 6125 has it and Gateway API asks.
			Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: strings.ToLower(s.Value)}},
		}
		if s.URI {
			m.SanType = tlsv3.SubjectAltNameMatcher_URI
			m.Matcher = &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: s.Value}}
		}
		sans = append(sans, m)
	}
	common := &tlsv3.CommonTlsContext{
		// Envoy's client default maximum is 1.2.
		TlsParams: &tlsv3.TlsParameters{
			TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2,
			TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
			CipherSuites:              tlsCipherSuites,
		},
		ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
			TrustedCa:                 &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: t.CAPEM}},
			MatchTypedSubjectAltNames: sans,
		}},
	}
	if http2 {
		common.AlpnProtocols = []string{"h2"}
	}
	ctx := &tlsv3.UpstreamTlsContext{Sni: t.ServerName, CommonTlsContext: common}
	if err := ctx.ValidateAll(); err != nil {
		return fmt.Errorf("generated backend TLS settings are not valid: %w", err)
	}
	typed, err := packed(ctx)
	if err != nil {
		return err
	}
	c.TransportSocket = &corev3.TransportSocket{Name: tlsSocketName, ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: typed}}
	return nil
}
