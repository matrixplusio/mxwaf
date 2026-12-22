package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/traffic/mmdbtest"
)

func country(t string, epoch uint64) []byte {
	return mmdbtest.Build(t, epoch, map[string]string{"1.1.1.0/24": "AU", "8.8.8.0/24": "US"})
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Store{Dir: dir, Now: func() time.Time { return time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC) }}
}

func TestUploadPutsInPlace(t *testing.T) {
	s := newStore(t)
	if st := s.Status(); st.Available || st.Source != SourceNone {
		t.Fatalf("empty store: %+v", st)
	}
	db := country("DBIP-Country-Lite", 1766000000)
	st, err := s.Upload(context.Background(), bytes.NewReader(db), "../../my.mmdb", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.Source != SourceUpload || st.DatabaseType != "DBIP-Country-Lite" || st.Size != int64(len(db)) ||
		st.UpdatedBy != "admin" || st.FileName != "my.mmdb" || st.Attribution != "IP Geolocation by DB-IP" || len(st.SHA256) != 64 {
		t.Fatalf("status: %+v", st)
	}
	if st.BuildTime.Unix() != 1766000000 || st.LastAttempt == nil || !st.LastAttempt.OK {
		t.Fatalf("status: %+v", st)
	}
	fi, err := os.Stat(filepath.Join(s.Dir, DBFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	// No temporary file is left beside it.
	ents, _ := os.ReadDir(s.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("left behind: %s", e.Name())
		}
	}
	// A database of another vendor carries no DB-IP credit.
	st, err = s.Upload(context.Background(), bytes.NewReader(gz(t, country("GeoLite2-City", 5))), "c.mmdb.gz", "admin")
	if err != nil || st.DatabaseType != "GeoLite2-City" || st.Attribution != "" {
		t.Fatalf("gzip upload: %+v %v", st, err)
	}
}

func TestUploadRefusesWhatIsNotADatabase(t *testing.T) {
	for name, body := range map[string][]byte{
		"not mmdb":        []byte("hello, world"),
		"broken gzip":     {0x1f, 0x8b, 0, 1, 2, 3},
		"other type":      country("mxwaf-test", 1),
		"places nothing":  mmdbtest.Build("DBIP-Country-Lite", 1, map[string]string{"10.0.0.0/8": "ZZ"}),
		"gzipped garbage": gz(t, []byte("not a database")),
	} {
		s := newStore(t)
		_, err := s.Upload(context.Background(), bytes.NewReader(body), "x", "admin")
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if st := s.Status(); st.Available || st.LastAttempt == nil || st.LastAttempt.OK || st.LastAttempt.Error == "" {
			t.Errorf("%s: status %+v", name, st)
		}
	}
}

func TestUploadLimits(t *testing.T) {
	s := newStore(t)
	_, err := s.Upload(context.Background(), io.LimitReader(zeros{}, MaxSent+1), "x", "admin")
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over MaxSent: %v", err)
	}
	// A small gzip that unpacks past MaxUnpacked is refused, not unpacked.
	var bomb bytes.Buffer
	w, _ := gzip.NewWriterLevel(&bomb, gzip.BestSpeed)
	if _, err := io.Copy(w, io.LimitReader(zeros{}, MaxUnpacked+1)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	// It is refused as it unpacks, without the file or the database held
	// in memory.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := s.Upload(context.Background(), &bomb, "x", "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("over the ratio: %v", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 16<<20 {
		t.Errorf("refusing it allocated %d MiB", d>>20)
	}
	// Nothing is left beside the database.
	ents, _ := os.ReadDir(s.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestOneAtATime(t *testing.T) {
	s := newStore(t)
	s.run.Lock()
	if _, err := s.Upload(context.Background(), bytes.NewReader(country("DBIP-Country-Lite", 1)), "x", "a"); !errors.Is(err, ErrBusy) {
		t.Fatalf("upload: %v", err)
	}
	if _, err := s.Download(context.Background(), false, "a"); !errors.Is(err, ErrBusy) {
		t.Fatalf("download: %v", err)
	}
	s.run.Unlock()
}

func TestReplaceDoesNotFollowALink(t *testing.T) {
	s := newStore(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(s.Dir, DBFile)); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.Available {
		t.Fatal("a link is not a database in place")
	}
	if _, err := s.Upload(context.Background(), bytes.NewReader(country("DBIP-Country-Lite", 1)), "x", "a"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link's target was written")
	}
	if fi, _ := os.Lstat(filepath.Join(s.Dir, DBFile)); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("still a link")
	}
}

func TestDirectoryOthersMayWriteIsRefused(t *testing.T) {
	s := newStore(t)
	if err := os.Chmod(s.Dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Upload(context.Background(), bytes.NewReader(country("DBIP-Country-Lite", 1)), "x", "a"); err == nil {
		t.Fatal("written into a directory anyone may write")
	}
}

// dbip serves months over TLS as example.com; the dialer sends every
// connection to it.
type dbip struct {
	srv    *httptest.Server
	mu     sync.Mutex
	months map[string][]byte
	paths  []string
}

func newDBIP(t *testing.T, handler func(w http.ResponseWriter, r *http.Request) bool) *dbip {
	d := &dbip{months: map[string][]byte{}}
	d.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.paths = append(d.paths, r.Host+r.URL.Path)
		b, ok := d.months[r.URL.Path]
		d.mu.Unlock()
		if handler != nil && handler(w, r) {
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *dbip) store(t *testing.T) *Store {
	s := newStore(t)
	s.Host = "example.com"
	pool := x509.NewCertPool()
	pool.AddCert(d.srv.Certificate())
	s.Roots = pool
	addr := d.srv.Listener.Addr().String()
	s.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dl net.Dialer
		return dl.DialContext(ctx, network, addr)
	}
	return s
}

func TestDownloadTakesLastMonthWhenThisIsNotOut(t *testing.T) {
	d := newDBIP(t, nil)
	d.months["/free/dbip-country-lite-2026-11.mmdb.gz"] = gz(t, country("DBIP-Country-Lite", 100))
	s := d.store(t)
	st, err := s.Download(context.Background(), false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.Source != SourceDownload || st.FileName != "dbip-country-lite-2026-11.mmdb.gz" || st.Unchanged || st.UpdatedBy != "admin" {
		t.Fatalf("status: %+v", st)
	}
	if len(d.paths) != 2 || d.paths[0] != "example.com/free/dbip-country-lite-2026-12.mmdb.gz" {
		t.Fatalf("asked for %v", d.paths)
	}
	// Not newer: left as it is, unless forced.
	st, err = s.Download(context.Background(), false, "admin")
	if err != nil || !st.Unchanged || st.LastAttempt == nil || !st.LastAttempt.OK {
		t.Fatalf("again: %+v %v", st, err)
	}
	d.months["/free/dbip-country-lite-2026-12.mmdb.gz"] = gz(t, country("DBIP-Country-Lite", 50))
	if st, err = s.Download(context.Background(), false, "admin"); err != nil || !st.Unchanged || st.BuildTime.Unix() != 100 {
		t.Fatalf("older: %+v %v", st, err)
	}
	if st, err = s.Download(context.Background(), true, "admin"); err != nil || st.Unchanged || st.BuildTime.Unix() != 50 {
		t.Fatalf("forced: %+v %v", st, err)
	}
}

func TestDownloadFollowsNoOtherHost(t *testing.T) {
	d := newDBIP(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/free/dbip-country-lite-2026-12.mmdb.gz" {
			http.Redirect(w, r, "https://elsewhere.example/x.mmdb.gz", http.StatusFound)
			return true
		}
		if r.URL.Path == "/free/dbip-country-lite-2026-11.mmdb.gz" {
			http.Redirect(w, r, "http://example.com/plain.mmdb.gz", http.StatusFound)
			return true
		}
		return false
	})
	s := d.store(t)
	_, err := s.Download(context.Background(), false, "admin")
	if !errors.Is(err, ErrFetch) || !strings.Contains(err.Error(), "redirected") {
		t.Fatalf("redirect: %v", err)
	}
	for _, p := range d.paths {
		if !strings.HasPrefix(p, "example.com/") {
			t.Fatalf("followed to %s", p)
		}
	}
	if st := s.Status(); st.Available || st.LastAttempt == nil || st.LastAttempt.OK || st.LastAttempt.Kind != SourceDownload {
		t.Fatalf("status: %+v", st)
	}
}

func TestDownloadSameHostRedirectIsFollowed(t *testing.T) {
	d := newDBIP(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/free/dbip-country-lite-2026-12.mmdb.gz" {
			http.Redirect(w, r, "https://example.com/files/db.mmdb.gz", http.StatusFound)
			return true
		}
		return false
	})
	d.months["/files/db.mmdb.gz"] = gz(t, country("DBIP-Country-Lite", 7))
	s := d.store(t)
	if st, err := s.Download(context.Background(), false, "admin"); err != nil || !st.Available {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestDownloadRefusesAPrivateAddress(t *testing.T) {
	d := newDBIP(t, nil)
	d.months["/free/dbip-country-lite-2026-12.mmdb.gz"] = gz(t, country("DBIP-Country-Lite", 1))
	// The guarded dialer, as in production: localhost is loopback.
	s := newStore(t)
	s.Host = "localhost"
	_, err := s.Download(context.Background(), false, "admin")
	if !errors.Is(err, ErrFetch) || !strings.Contains(err.Error(), "not a public one") {
		t.Fatalf("loopback: %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Fatalf("the error names an address: %v", err)
	}
}

func TestDownloadErrorsSayNoAddress(t *testing.T) {
	d := newDBIP(t, func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	})
	s := d.store(t)
	_, err := s.Download(context.Background(), false, "admin")
	if !errors.Is(err, ErrFetch) || !strings.Contains(err.Error(), "answered 503") {
		t.Fatalf("%v", err)
	}
	// A certificate not trusted.
	s.Roots = x509.NewCertPool()
	_, err = s.Download(context.Background(), false, "admin")
	if !errors.Is(err, ErrFetch) || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), d.srv.Listener.Addr().String()) {
		t.Fatalf("the error names an address: %v", err)
	}
}

func TestBundle(t *testing.T) {
	s := newStore(t)
	pkg := filepath.Join(t.TempDir(), "dbip-country-lite.mmdb")
	put := func(epoch uint64) {
		t.Helper()
		if err := os.WriteFile(pkg, country("DBIP-Country-Lite", epoch), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put(1766000000)
	if changed, err := s.Bundle(pkg, "install.sh"); err != nil || !changed {
		t.Fatalf("first: %v %v", changed, err)
	}
	if st := s.Status(); st.Source != SourceBundled || st.FileName != "dbip-country-lite.mmdb" || st.BuildTime.Unix() != 1766000000 {
		t.Fatalf("status: %+v", st)
	}
	// The same, or an older one, is left; a newer one replaces a bundled one.
	if changed, err := s.Bundle(pkg, "install.sh"); err != nil || changed {
		t.Fatalf("same: %v %v", changed, err)
	}
	put(1768000000)
	if changed, err := s.Bundle(pkg, "install.sh"); err != nil || !changed {
		t.Fatalf("newer: %v %v", changed, err)
	}
	// One the user uploaded is kept, however old.
	if _, err := s.Upload(context.Background(), bytes.NewReader(country("GeoLite2-Country", 1700000000)), "mine.mmdb", "admin"); err != nil {
		t.Fatal(err)
	}
	put(1769000000)
	if changed, err := s.Bundle(pkg, "install.sh"); err != nil || changed {
		t.Fatalf("over an upload: %v %v", changed, err)
	}
	if st := s.Status(); st.Source != SourceUpload {
		t.Fatalf("status: %+v", st)
	}
	// A package file that is not a database is refused.
	if err := os.WriteFile(pkg, []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newStore(t).Bundle(pkg, "install.sh"); err == nil {
		t.Fatal("a bad file was put in place")
	}
}
