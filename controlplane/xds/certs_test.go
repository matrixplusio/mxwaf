package xds

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// files lays out a certificate, key and CA the way Kubernetes mounts a
// Secret: the names are links into a directory that is swapped as a whole.
type files struct {
	dir string
	n   int
}

func (f *files) put(t *testing.T, cert, key, ca string) {
	t.Helper()
	f.n++
	data := filepath.Join(f.dir, "..v"+string(rune('0'+f.n)))
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{"tls.crt": cert, "tls.key": key, "ca.crt": ca} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tmp := filepath.Join(f.dir, "..data_tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Base(data), tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(f.dir, "..data")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		link := filepath.Join(f.dir, name)
		if _, err := os.Lstat(link); err != nil {
			if err := os.Symlink(filepath.Join("..data", name), link); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func leaf(t *testing.T, cfg *tls.Config) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A renewed certificate and CA are taken up without a restart, once the
// recheck interval has passed; a broken set is not, and the one in use stays.
func TestCertificatesReload(t *testing.T) {
	p1, p2 := newPKI(t), newPKI(t)
	c1, k1 := p1.issue(t, "control-plane-1", true)
	c2, k2 := p2.issue(t, "control-plane-2", true)
	f := &files{dir: t.TempDir()}
	f.put(t, c1, k1, p1.caFile)

	clock := time.Now()
	var logged []error
	c := &certFiles{
		certFile: filepath.Join(f.dir, "tls.crt"), keyFile: filepath.Join(f.dir, "tls.key"), caFile: filepath.Join(f.dir, "ca.crt"),
		recheck: 10 * time.Second, now: func() time.Time { return clock }, log: func(err error) { logged = append(logged, err) },
	}
	if got := c.current(); got == nil || leaf(t, got).Subject.CommonName != "control-plane-1" {
		t.Fatalf("first load: %v", got)
	}

	f.put(t, c2, k2, p2.caFile)
	if got := c.current(); leaf(t, got).Subject.CommonName != "control-plane-1" {
		t.Error("reloaded before the recheck interval")
	}
	clock = clock.Add(11 * time.Second)
	got := c.current()
	if leaf(t, got).Subject.CommonName != "control-plane-2" {
		t.Fatal("renewal not taken up")
	}
	// The new CA is the one client certificates are checked against.
	caPEM, _ := os.ReadFile(p2.caFile)
	block, _ := pem.Decode(caPEM)
	if !got.ClientCAs.Equal(poolOf(t, block.Bytes)) {
		t.Error("client CA not reloaded")
	}

	// A key that does not match its certificate is refused, the set in use
	// stays, and the problem is logged.
	f.put(t, c1, k2, p2.caFile)
	clock = clock.Add(11 * time.Second)
	if got := c.current(); leaf(t, got).Subject.CommonName != "control-plane-2" || len(logged) != 1 {
		t.Errorf("broken set: %v, logged %v", leaf(t, got).Subject.CommonName, logged)
	}
	// Fixed, it is taken up.
	f.put(t, c1, k1, p1.caFile)
	clock = clock.Add(11 * time.Second)
	if got := c.current(); leaf(t, got).Subject.CommonName != "control-plane-1" {
		t.Error("fixed set not taken up")
	}
	if !bytes.Contains([]byte(logged[0].Error()), []byte("keeping the ones in use")) {
		t.Errorf("%v", logged[0])
	}
}

func poolOf(t *testing.T, der []byte) *x509.CertPool {
	t.Helper()
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

// A renewal copied over the files with their times kept (cp -p and the
// like) is noticed: the content decides, not the time of change.
func TestCertificatesReloadWithTimesKept(t *testing.T) {
	p := newPKI(t)
	c1, k1 := p.issue(t, "control-plane-1", true)
	c2, k2 := p.issue(t, "control-plane-2", true)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	cp := func(src, dst string) {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp(c1, cert)
	cp(k1, key)
	old := time.Now().Add(-time.Hour)
	for _, f := range []string{cert, key} {
		_ = os.Chtimes(f, old, old)
	}
	clock := time.Now()
	c := &certFiles{certFile: cert, keyFile: key, caFile: p.caFile, recheck: time.Second,
		now: func() time.Time { return clock }, log: func(err error) { t.Error(err) }}
	if got := c.current(); leaf(t, got).Subject.CommonName != "control-plane-1" {
		t.Fatal("first load")
	}
	cp(c2, cert)
	cp(k2, key)
	for _, f := range []string{cert, key} {
		_ = os.Chtimes(f, old, old)
	}
	clock = clock.Add(2 * time.Second)
	if got := c.current(); leaf(t, got).Subject.CommonName != "control-plane-2" {
		t.Error("renewal with times kept not noticed")
	}
}
