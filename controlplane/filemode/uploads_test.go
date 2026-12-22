package filemode

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pemPair(t *testing.T, notAfter time.Time, signer any) (cert, key []byte) {
	t.Helper()
	k := signer
	if k == nil {
		k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	var pub any
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		pub = v.Public()
	case *rsa.PrivateKey:
		pub = v.Public()
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"waf.example.test"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, k)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

func uploader(t *testing.T) (*Runner, string) {
	t.Helper()
	r, _, path := writer(t)
	r.UploadDir = t.TempDir()
	return r, path
}

func TestPutCertificate(t *testing.T) {
	ctx := context.Background()
	r, _ := uploader(t)
	now := time.Now()
	cert, key := pemPair(t, now.Add(24*time.Hour), nil)
	u, err := r.PutCertificate(ctx, "edge", cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if u.File != filepath.Join(r.UploadDir, "edge.crt") || u.KeyFile != filepath.Join(r.UploadDir, "edge.key") || len(u.DNSNames) != 1 || u.Fingerprint == "" {
		t.Fatalf("%+v", u)
	}
	for _, p := range []string{u.File, u.KeyFile} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	other, _ := pemPair(t, now.Add(time.Hour), nil)
	expired, ekey := pemPair(t, now.Add(-time.Hour), nil)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	wcert, wkey := pemPair(t, now.Add(time.Hour), weak)
	for name, c := range map[string]struct{ cert, key []byte }{
		"mismatch": {other, key},
		"expired":  {expired, ekey},
		"rsa1024":  {wcert, wkey},
		"no cert":  {key, key},
		"junk":     {append([]byte("hello\n"), cert...), key},
	} {
		var inv *InvalidUploadError
		if _, err := r.PutCertificate(ctx, "bad", c.cert, c.key, now); !errors.As(err, &inv) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("%s: error quotes the key", name)
		}
	}
	if _, err := os.Stat(filepath.Join(r.UploadDir, "bad.key")); !errors.Is(err, os.ErrNotExist) {
		t.Error("refused key kept")
	}
	for _, name := range []string{"../x", "Edge", "a/b", "", "-a"} {
		if _, err := r.PutCertificate(ctx, name, cert, key, now); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	list, err := r.Uploads(Certificates)
	if err != nil || len(list) != 1 || list[0].Name != "edge" {
		t.Fatalf("%+v %v", list, err)
	}
}

func TestUploadInUse(t *testing.T) {
	ctx := context.Background()
	r, _ := uploader(t)
	now := time.Now()
	cert, key := pemPair(t, now.Add(24*time.Hour), nil)
	u, err := r.PutCertificate(ctx, "edge", cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	doc := `{"gateways":[{"name":"edge","listeners":[{"name":"https","port":8443,
		"tls":{"certificates":[{"certFile":"` + u.File + `","keyFile":"` + u.KeyFile + `"}]},
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	_, base, _ := r.Read()
	if _, err := r.Write(ctx, []byte(doc), base, true); err != nil {
		t.Fatal(err)
	}
	list, _ := r.Uploads(Certificates)
	if len(list) != 1 || len(list[0].UsedBy) != 1 || list[0].UsedBy[0] != "edge/https" {
		t.Fatalf("%+v", list)
	}
	if err := r.DeleteUpload(Certificates, "edge"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete in use: %v", err)
	}
	// A renewal through the API is put into effect at once.
	before, _ := r.Effect()
	cert2, key2 := pemPair(t, now.Add(48*time.Hour), nil)
	if _, err := r.PutCertificate(ctx, "edge", cert2, key2, now); err != nil {
		t.Fatal(err)
	}
	after, _ := r.Effect()
	if before[0].Snapshot == after[0].Snapshot {
		t.Error("renewal not delivered")
	}
	// Once the file no longer names it, it may go.
	_, base, _ = r.Read()
	if _, err := r.Write(ctx, []byte(file(gateway("edge", "Observe"))), base, true); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteUpload(Certificates, "edge"); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteUpload(Certificates, "edge"); !errors.Is(err, ErrNotFound) {
		t.Errorf("again: %v", err)
	}
}

func TestPutCA(t *testing.T) {
	ctx := context.Background()
	r, _ := uploader(t)
	cert, key := pemPair(t, time.Now().Add(time.Hour), nil)
	if _, err := r.PutCA(ctx, "internal", append(cert, cert...), false); err != nil {
		t.Fatal(err)
	}
	var inv *InvalidUploadError
	for name, data := range map[string][]byte{"key inside": append(cert, key...), "empty": nil, "text": []byte("x")} {
		if _, err := r.PutCA(ctx, "bad", data, false); !errors.As(err, &inv) {
			t.Errorf("%s: %v", name, err)
		}
	}
	list, err := r.Uploads(CAs)
	if err != nil || len(list) != 1 || len(list[0].Subjects) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
}

func TestPutCAInUseNeedsConfirming(t *testing.T) {
	ctx := context.Background()
	r, _ := uploader(t)
	cert, _ := pemPair(t, time.Now().Add(time.Hour), nil)
	u, err := r.PutCA(ctx, "internal", cert, false)
	if err != nil {
		t.Fatal(err)
	}
	doc := `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"api.internal","port":443}],"tls":{"serverName":"api.internal","caFile":"` + u.File + `"}}}]}]}]}`
	_, base, _ := r.Read()
	if _, err := r.Write(ctx, []byte(doc), base, true); err != nil {
		t.Fatal(err)
	}
	other, _ := pemPair(t, time.Now().Add(time.Hour), nil)
	var relax *RelaxError
	if _, err := r.PutCA(ctx, "internal", other, false); !errors.As(err, &relax) || len(relax.Relaxations) != 1 || relax.Relaxations[0].Where != "edge/web/web" {
		t.Fatalf("replaced unconfirmed: %v", err)
	}
	if got, _ := os.ReadFile(u.File); !bytes.Equal(got, cert) {
		t.Error("the refused replacement was written")
	}
	if u, err = r.PutCA(ctx, "internal", other, true); err != nil || len(u.Relaxations) != 1 {
		t.Fatalf("confirmed: %+v %v", u, err)
	}
	// A CA no route names is replaced without asking.
	if _, err := r.PutCA(ctx, "spare", cert, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PutCA(ctx, "spare", other, false); err != nil {
		t.Errorf("unused: %v", err)
	}
}

// What is in effect has its CA inline; the same document again relaxes
// nothing, another CA does.
func TestRelaxationsCompareCAContent(t *testing.T) {
	ctx := context.Background()
	r, _ := uploader(t)
	cert, _ := pemPair(t, time.Now().Add(time.Hour), nil)
	other, _ := pemPair(t, time.Now().Add(time.Hour), nil)
	a, err := r.PutCA(ctx, "a", cert, false)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := r.PutCA(ctx, "same", cert, false)
	diff, _ := r.PutCA(ctx, "diff", other, false)
	doc := func(ca string) []byte {
		return []byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"api.internal","port":443}],"tls":{"serverName":"api.internal","caFile":"` + ca + `"}}}]}]}]}`)
	}
	_, base, _ := r.Read()
	if _, err := r.Write(ctx, doc(a.File), base, true); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file string
		want int
	}{"unchanged": {a.File, 0}, "same content": {same.File, 0}, "another CA": {diff.File, 1}} {
		rs, err := r.CheckFile(ctx, doc(c.file))
		if err != nil || len(rs) != c.want {
			t.Errorf("%s: %v %v", name, rs, err)
		}
	}
}
