package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// A listener's certificate in effect is held, not named by its file: it
// is listed with its expiry, not as missing (found in acceptance).
func TestCertificateSourceListsListenerCertificates(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"site.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	crt, k := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600)
	path := filepath.Join(dir, "mxwaf.json")
	doc := `{"gateways":[{"name":"edge","listeners":[{"name":"https","port":8443,
		"tls":{"certificates":[{"certFile":"` + crt + `","keyFile":"` + k + `"}]},
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &filemode.Runner{Path: path, Rules: []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}},
		Publish: func(context.Context, *snapshot.Snapshot) error { return nil }}
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	l, err := certificateSource("", "", r).List(context.Background(), time.Now())
	if err != nil || len(l.Items) != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	c := l.Items[0]
	if c.Problem != "" || !c.NotAfter.Equal(notAfter) {
		t.Errorf("%+v", c)
	}
}
