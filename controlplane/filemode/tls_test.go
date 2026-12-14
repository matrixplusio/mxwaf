package filemode

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func writePair(t *testing.T, dir string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	write(t, filepath.Join(dir, "tls.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	write(t, filepath.Join(dir, "tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})))
}

func tlsGateway(dir string) string {
	return `{"name":"edge","listeners":[{"name":"https","port":8443,
		"tls":{"certificates":[{"certFile":"` + filepath.Join(dir, "tls.crt") + `","keyFile":"` + filepath.Join(dir, "tls.key") + `"}]},
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}`
}

// A renewed certificate is delivered though the configuration file is the
// same; a broken one keeps the certificate in effect.
func TestCertificateRenewal(t *testing.T) {
	r, rec, path := newRunner(t)
	dir := t.TempDir()
	writePair(t, dir)
	write(t, path, file(tlsGateway(dir)))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := rec.published["edge"]
	applied, _ := r.Effect()
	if first == "" || len(applied) != 1 || len(applied[0].Snapshot.Resources.Secrets) != 1 {
		t.Fatalf("not applied: %v", rec.published)
	}
	if err := r.Sync(context.Background()); !errors.Is(err, ErrUnchanged) {
		t.Errorf("unchanged: %v", err)
	}

	writePair(t, dir)
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	renewed := rec.published["edge"]
	if renewed == first {
		t.Error("the renewed certificate was not delivered")
	}

	write(t, filepath.Join(dir, "tls.key"), "not a key")
	if err := r.Sync(context.Background()); err == nil {
		t.Error("a broken key was accepted")
	}
	if rec.published["edge"] != renewed {
		t.Error("the certificate in effect changed")
	}
	// Reported once, not at every check.
	if err := r.Sync(context.Background()); !errors.Is(err, ErrUnchanged) {
		t.Errorf("second check: %v", err)
	}
}
