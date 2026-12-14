package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// tlsFiles serves TLS from a certificate, its key and the CA whose client
// certificates are accepted: the xDS CA, so that only gateways get in. The
// files are reread at most every recheck, on a handshake, and taken up when
// their contents changed: a renewal replaces them in place. A set that
// cannot be read or does not hang together is not taken; the previous one
// stays and the problem is logged.
type tlsFiles struct {
	cert, key, ca string
	// name is the service's own name, the only one its certificate may
	// carry: another, such as the control plane's, would let this
	// service pass for it with the gateways.
	name    string
	recheck time.Duration
	log     *slog.Logger

	mu      sync.Mutex
	stamp   [sha256.Size]byte
	checked time.Time
	config  *tls.Config
}

func (t *tlsFiles) digest() ([sha256.Size]byte, error) {
	h := sha256.New()
	for _, p := range []string{t.cert, t.key, t.ca} {
		b, err := os.ReadFile(p)
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		s := sha256.Sum256(b)
		h.Write(s[:])
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

func (t *tlsFiles) load() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(t.cert, t.key)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	if err := serverOnly(cert.Leaf, t.name); err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(t.ca)
	if err != nil {
		return nil, fmt.Errorf("client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA: no certificate found")
	}
	// The default verification requires the client-auth usage, so that a
	// server certificate from the same CA (this service's own, or the
	// control plane's) is not taken for a gateway.
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		VerifyConnection: requireClientAuth,
	}, nil
}

// serverOnly refuses a certificate for this service that could be used for
// anything else. The xDS CA signs it, and the control plane takes the CA's
// client certificates for gateways: one without extended key usages, or
// with client authentication or "any", would make this service's key a
// gateway's credentials; a wildcard name could pass for the control plane.
func serverOnly(c *x509.Certificate, name string) error {
	if c == nil {
		return errors.New("certificate: none")
	}
	if c.IsCA || len(c.UnknownExtKeyUsage) != 0 || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return errors.New("certificate: it must be for server authentication only (extended key usage serverAuth and nothing else, not a CA)")
	}
	if len(c.DNSNames) != 1 || !strings.EqualFold(c.DNSNames[0], name) || len(c.IPAddresses) != 0 || len(c.URIs) != 0 || len(c.EmailAddresses) != 0 {
		return fmt.Errorf("certificate: it must name %q and nothing else", name)
	}
	return nil
}

// requireClientAuth accepts a client only with a certificate marked for
// client authentication: Go's own check also takes one without any
// extended key usage, or with "any".
func requireClientAuth(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no client certificate")
	}
	for _, u := range cs.PeerCertificates[0].ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return nil
		}
	}
	return errors.New("the client certificate is not for client authentication")
}

// start reads the files once; without them the service does not start.
func (t *tlsFiles) start() error {
	stamp, err := t.digest()
	if err != nil {
		return err
	}
	cfg, err := t.load()
	if err != nil {
		return err
	}
	t.stamp, t.config, t.checked = stamp, cfg, time.Now()
	return nil
}

func (t *tlsFiles) current(*tls.ClientHelloInfo) (*tls.Config, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.checked) < t.recheck {
		return t.config, nil
	}
	t.checked = time.Now()
	stamp, err := t.digest()
	if err != nil {
		t.log.Error("checking the TLS files, keeping the ones in use", "error", err)
		return t.config, nil
	}
	if stamp == t.stamp {
		return t.config, nil
	}
	cfg, err := t.load()
	if err != nil {
		// Possibly caught half-written; tried again at the next recheck.
		t.log.Error("reloading the TLS files, keeping the ones in use", "error", err)
		return t.config, nil
	}
	t.config, t.stamp = cfg, stamp
	t.log.Info("TLS files reloaded")
	return t.config, nil
}
