package xds

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// certFiles serves the TLS settings from three files and picks up their
// renewal without a restart: a certificate manager replaces them in place
// (Kubernetes swaps a Secret's whole directory at once), and a server that
// kept the first ones would fail every connection once they expired.
//
// The files are looked at no more than once per recheck, on a handshake. A
// set that cannot be read or does not hang together is not taken: the
// previous one stays, which is never weaker, and the problem is logged.
type certFiles struct {
	certFile, keyFile, caFile string
	recheck                   time.Duration
	now                       func() time.Time
	log                       func(error)

	mu      sync.Mutex
	stamp   string
	checked time.Time
	config  *tls.Config
}

const certRecheck = 10 * time.Second

// stampOf identifies the files' present contents by their digest. Size and
// time of change would miss a renewal copied in with its times kept
// (cp -p, rsync -t, an unpacked archive), which commonly has the same size;
// the files are small enough to read at every recheck.
func (c *certFiles) stampOf() (string, error) {
	h := sha256.New()
	for _, p := range []string{c.certFile, c.keyFile, c.caFile} {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		h.Write(sum[:])
	}
	return string(h.Sum(nil)), nil
}

func (c *certFiles) load() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	pem, err := os.ReadFile(c.caFile)
	if err != nil {
		return nil, fmt.Errorf("client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA: no certificate found")
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		VerifyConnection: requireClientAuth,
	}, nil
}

// requireClientAuth accepts a proxy's certificate only when it says it is
// for client authentication. Go's own check also accepts a certificate
// without any extended key usage, or with "any": the same CA signs the
// control plane's and the challenge service's server certificates, and a
// server certificate issued without usages must not pass for a gateway.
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

// current returns the settings for a new connection, reloading them when
// the files changed since they were last read.
func (c *certFiles) current() *tls.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Sub(c.checked) < c.recheck {
		return c.config
	}
	c.checked = now
	stamp, err := c.stampOf()
	if err != nil {
		c.log(fmt.Errorf("checking the xDS certificate files, keeping the ones in use: %w", err))
		return c.config
	}
	if stamp == c.stamp {
		return c.config
	}
	// A renewal may be caught half-written; it is read again at the next
	// recheck, and until then the old set serves.
	cfg, err := c.load()
	if err != nil {
		c.log(fmt.Errorf("reloading the xDS certificate files, keeping the ones in use: %w", err))
		return c.config
	}
	c.config, c.stamp = cfg, stamp
	return c.config
}
