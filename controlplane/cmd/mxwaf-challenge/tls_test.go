package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	file string
}

func newCA(t *testing.T, dir, name string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	file := filepath.Join(dir, name+".crt")
	_ = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return &testCA{cert: c, key: key, file: file}
}

func (ca *testCA) issue(t *testing.T, dir, name string, usage x509.ExtKeyUsage) (string, string) {
	return ca.issueWith(t, dir, name, []x509.ExtKeyUsage{usage})
}

func (ca *testCA) issueWith(t *testing.T, dir, name string, usages []x509.ExtKeyUsage) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames:  []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	cf, kf := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	_ = os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return cf, kf
}

// Only gateways get in: a client certificate from the xDS CA with the
// client-auth usage. A server certificate from the same CA (the control
// plane's, this service's own), one from another CA, or none are refused.
func TestOnlyGatewayCertificates(t *testing.T) {
	dir := t.TempDir()
	xds := newCA(t, dir, "xds-ca")
	other := newCA(t, dir, "other-ca")
	srvCert, srvKey := xds.issue(t, dir, "challenge", x509.ExtKeyUsageServerAuth)
	certs := &tlsFiles{cert: srvCert, key: srvKey, ca: xds.file, name: "challenge", recheck: time.Hour, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := certs.start(); err != nil {
		t.Fatal(err)
	}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: certs.current,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, _ := certs.current(h)
			return &c.Certificates[0], nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() { _ = srv.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(xds.cert)
	get := func(certFile, keyFile string) error {
		cfg := &tls.Config{RootCAs: roots, ServerName: "challenge", MinVersion: tls.VersionTLS13}
		if certFile != "" {
			c, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Certificates = []tls.Certificate{c}
		}
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
		resp, err := cl.Get("https://" + lis.Addr().String() + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	gwCert, gwKey := xds.issue(t, dir, "infra.edge", x509.ExtKeyUsageClientAuth)
	if err := get(gwCert, gwKey); err != nil {
		t.Fatalf("a gateway was refused: %v", err)
	}
	cpCert, cpKey := xds.issue(t, dir, "controlplane", x509.ExtKeyUsageServerAuth)
	foreignCert, foreignKey := other.issue(t, dir, "intruder", x509.ExtKeyUsageClientAuth)
	// Go's own check takes these for client certificates.
	bareCert, bareKey := xds.issueWith(t, dir, "bare", nil)
	anyCert, anyKey := xds.issue(t, dir, "any", x509.ExtKeyUsageAny)
	for name, files := range map[string][2]string{"server certificate": {cpCert, cpKey}, "another CA": {foreignCert, foreignKey}, "none": {"", ""},
		"no extended key usage": {bareCert, bareKey}, "any usage": {anyCert, anyKey}} {
		if err := get(files[0], files[1]); err == nil {
			t.Errorf("%s let in", name)
		}
	}
}

// The service's own certificate must be for server authentication alone:
// from the xDS CA, one usable as a client would be a gateway's credentials.
func TestOwnCertificateServerOnly(t *testing.T) {
	dir := t.TempDir()
	xds := newCA(t, dir, "xds-ca")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, usages := range map[string][]x509.ExtKeyUsage{
		"none": nil, "client too": {x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, "any": {x509.ExtKeyUsageAny},
	} {
		c, k := xds.issueWith(t, dir, "svc-"+strings.ReplaceAll(name, " ", "-"), usages)
		f := &tlsFiles{cert: c, key: k, ca: xds.file, name: "svc-" + strings.ReplaceAll(name, " ", "-"), recheck: time.Hour, log: log}
		if err := f.start(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The certificate must name this service and nothing else: one also
// carrying the control plane's name would let the service pass for it.
func TestOwnCertificateNameOnly(t *testing.T) {
	dir := t.TempDir()
	xds := newCA(t, dir, "xds-ca")
	c, k := xds.issue(t, dir, "challenge.mxwaf.svc", x509.ExtKeyUsageServerAuth)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := (&tlsFiles{cert: c, key: k, ca: xds.file, name: "challenge.mxwaf.svc", recheck: time.Hour, log: log}).start(); err != nil {
		t.Fatalf("its own name: %v", err)
	}
	if err := (&tlsFiles{cert: c, key: k, ca: xds.file, name: "controlplane.mxwaf.svc", recheck: time.Hour, log: log}).start(); err == nil {
		t.Error("a certificate for another name accepted")
	}
}
