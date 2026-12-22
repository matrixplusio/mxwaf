package filemode

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
)

// Uploads are certificates with their keys, and CA files, kept in
// UploadDir for the configuration to name: <name>.crt with <name>.key, and
// <name>.pem. The directory is the control plane's own; it alone reads
// them, so every file is 0600.

// UploadKind is what an upload holds.
type UploadKind string

const (
	Certificates UploadKind = "certificates"
	CAs          UploadKind = "cas"
)

// MaxUploads bounds each kind.
const MaxUploads = 256

var (
	// ErrInUse refuses to delete an upload the file names.
	ErrInUse = errors.New("the configuration file names it")
	// ErrTooMany refuses a new upload past MaxUploads.
	ErrTooMany = errors.New("too many files of this kind")
	// ErrNoUploads is returned when UploadDir is not set.
	ErrNoUploads = errors.New("uploads are not configured")
)

var uploadName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidUploadName says whether name may name an upload.
func ValidUploadName(name string) bool { return uploadName.MatchString(name) }

// Upload describes a kept file; a key is never read back out.
type Upload struct {
	Name, File, KeyFile string
	Kind                UploadKind
	DNSNames, Subjects  []string
	NotAfter            time.Time
	Fingerprint         string
	// UsedBy lists where the file as it is now names it.
	UsedBy []string
	// Relaxations, of a write that replaced a CA in use, are what it
	// loosened, as confirmed.
	Relaxations []fileconfig.Relaxation
}

func (r *Runner) uploadPaths(kind UploadKind, name string) (file, key string) {
	if kind == Certificates {
		return filepath.Join(r.UploadDir, name+".crt"), filepath.Join(r.UploadDir, name+".key")
	}
	return filepath.Join(r.UploadDir, name+".pem"), ""
}

// Uploads lists the kept files of a kind, by name.
func (r *Runner) Uploads(kind UploadKind) ([]Upload, error) {
	if r.UploadDir == "" {
		return nil, ErrNoUploads
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	uses := r.pathUses()
	ext := ".pem"
	if kind == Certificates {
		ext = ".crt"
	}
	entries, err := os.ReadDir(r.UploadDir)
	if err != nil {
		return nil, err
	}
	var out []Upload
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ext)
		if !ok || !ValidUploadName(name) || !e.Type().IsRegular() {
			continue
		}
		u, err := r.describe(kind, name, uses)
		if err != nil {
			// Shown, so that it can be replaced or deleted.
			file, key := r.uploadPaths(kind, name)
			u = Upload{Name: name, Kind: kind, File: file, KeyFile: key, UsedBy: usedBy(uses, file, key)}
		}
		out = append(out, u)
		if len(out) == MaxUploads {
			break
		}
	}
	return out, nil
}

// pathUses maps each path the file on disk names to where; an unreadable
// or unparsable file names nothing.
func (r *Runner) pathUses() map[string][]string {
	out := map[string][]string{}
	data, err := r.readFile()
	if err != nil {
		return out
	}
	uses, err := fileconfig.PathUses(data)
	if err != nil {
		return out
	}
	for _, u := range uses {
		if !slices.Contains(out[u.Path], u.Where) {
			out[u.Path] = append(out[u.Path], u.Where)
		}
	}
	return out
}

func usedBy(uses map[string][]string, paths ...string) []string {
	var out []string
	for _, p := range paths {
		for _, w := range uses[p] {
			if !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (r *Runner) describe(kind UploadKind, name string, uses map[string][]string) (Upload, error) {
	file, key := r.uploadPaths(kind, name)
	data, err := readUpload(file)
	if err != nil {
		return Upload{}, err
	}
	certs := parseCerts(data)
	if len(certs) == 0 {
		return Upload{}, fmt.Errorf("no certificate")
	}
	u := Upload{Name: name, Kind: kind, File: file, KeyFile: key, UsedBy: usedBy(uses, file, key)}
	sum := sha256.Sum256(certs[0].Raw)
	u.Fingerprint = hex.EncodeToString(sum[:])
	u.NotAfter = certs[0].NotAfter
	for _, c := range certs {
		if c.NotAfter.Before(u.NotAfter) {
			u.NotAfter = c.NotAfter
		}
	}
	if kind == Certificates {
		u.DNSNames = clipList(certs[0].DNSNames, 100)
	} else {
		for _, c := range certs {
			u.Subjects = append(u.Subjects, clipString(c.Subject.String(), 256))
		}
	}
	return u, nil
}

func clipList(l []string, n int) []string {
	if len(l) > n {
		l = l[:n]
	}
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = clipString(s, 256)
	}
	return out
}

func clipString(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

const maxUploadBytes = 256 << 10

func readUpload(p string) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxUploadBytes {
		return nil, fmt.Errorf("not a regular file of at most %d bytes", maxUploadBytes)
	}
	return os.ReadFile(p)
}

func parseCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil
		}
		out = append(out, c)
	}
}

// InvalidUploadError is an upload refused for what it holds.
type InvalidUploadError struct{ Reason string }

func (e *InvalidUploadError) Error() string { return e.Reason }

func invalid(format string, a ...any) error {
	return &InvalidUploadError{Reason: fmt.Sprintf(format, a...)}
}

// PutCertificate keeps a certificate chain with its key: the chain must
// parse, its first certificate must match the key and be valid now, and the
// key must be RSA of at least 2048 bits or ECDSA P-256 or P-384. One the file
// names is put into effect at once, as a renewal.
func (r *Runner) PutCertificate(ctx context.Context, name string, certPEM, keyPEM []byte, now time.Time) (Upload, error) {
	certs := parseCerts(certPEM)
	if len(certs) == 0 || !onlyBlocks(certPEM, "CERTIFICATE") {
		return Upload{}, invalid("the certificate must be PEM CERTIFICATE blocks only")
	}
	if len(certs) > 10 {
		return Upload{}, invalid("at most 10 certificates in the chain")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// Not the library's message: it may quote the key.
		return Upload{}, invalid("the key does not parse or does not match the certificate")
	}
	switch k := pair.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return Upload{}, invalid("an RSA key must be at least 2048 bits")
		}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return Upload{}, invalid("an ECDSA key must be P-256 or P-384")
		}
	default:
		return Upload{}, invalid("the key must be RSA or ECDSA")
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return Upload{}, invalid("the certificate is not valid now (%s to %s)", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return r.put(ctx, Certificates, name, certPEM, keyPEM, false)
}

// PutCA keeps 1 to 64 CA certificates. Replacing one the file names
// changes which backends are trusted: refused with a RelaxError unless
// relax confirms it (review M-2).
func (r *Runner) PutCA(ctx context.Context, name string, data []byte, relax bool) (Upload, error) {
	certs := parseCerts(data)
	if len(certs) == 0 || len(certs) > 64 || !onlyBlocks(data, "CERTIFICATE") {
		return Upload{}, invalid("a CA file must be 1 to 64 PEM CERTIFICATE blocks and nothing else")
	}
	if err := envoycfg.CheckCABundle(data); err != nil {
		return Upload{}, invalid("%s", err.Error())
	}
	return r.put(ctx, CAs, name, data, nil, relax)
}

// onlyBlocks wants nothing but blocks of that type and whitespace.
func onlyBlocks(data []byte, typ string) bool {
	rest := data
	for {
		rest = []byte(strings.TrimLeft(string(rest), " \t\r\n"))
		if len(rest) == 0 {
			return true
		}
		// pem.Decode skips text before a block: refuse it here.
		if !strings.HasPrefix(string(rest), "-----BEGIN ") {
			return false
		}
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil || b.Type != typ || len(b.Headers) > 0 {
			return false
		}
	}
}

func (r *Runner) put(ctx context.Context, kind UploadKind, name string, data, key []byte, relax bool) (Upload, error) {
	if r.UploadDir == "" {
		return Upload{}, ErrNoUploads
	}
	if !ValidUploadName(name) {
		return Upload{}, invalid("the name must be lower-case letters, digits and dashes")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	file, keyFile := r.uploadPaths(kind, name)
	var relaxes []fileconfig.Relaxation
	if kind == CAs {
		for _, where := range usedBy(r.pathUses(), file) {
			relaxes = append(relaxes, fileconfig.Relaxation{Where: where, What: fmt.Sprintf("CA file %s replaced: the backends it checks are trusted by what it holds now", name)})
		}
		if len(relaxes) > 0 && !relax {
			return Upload{}, &RelaxError{Relaxations: relaxes}
		}
	}
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		list, err := os.ReadDir(r.UploadDir)
		if err != nil {
			return Upload{}, err
		}
		ext := filepath.Ext(file)
		n := 0
		for _, e := range list {
			if strings.HasSuffix(e.Name(), ext) {
				n++
			}
		}
		if n >= MaxUploads {
			return Upload{}, ErrTooMany
		}
	}
	// The key first: under the lock no poll sees the pair half written,
	// and a failure between the two leaves the old certificate with a key
	// it no longer matches only until the retry.
	if key != nil {
		if err := writePrivate(keyFile, key); err != nil {
			return Upload{}, err
		}
	}
	if err := writePrivate(file, data); err != nil {
		return Upload{}, err
	}
	uses := r.pathUses()
	u, err := r.describe(kind, name, uses)
	if err != nil {
		return Upload{}, err
	}
	u.Relaxations = relaxes
	if len(u.UsedBy) > 0 {
		if err := r.syncLocked(ctx); err != nil && !errors.Is(err, ErrUnchanged) {
			r.log().Warn("an uploaded file the configuration names was not put into effect", "file", file, "error", err)
		}
	}
	return u, nil
}

// writePrivate replaces p with data, 0600, so that a reader sees the old
// file or the new one.
func writePrivate(p string, data []byte) error {
	dir := filepath.Dir(p)
	f, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(dir)
}

// DeleteUpload removes an upload the file on disk does not name.
func (r *Runner) DeleteUpload(kind UploadKind, name string) error {
	if r.UploadDir == "" {
		return ErrNoUploads
	}
	if !ValidUploadName(name) {
		return ErrNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	file, key := r.uploadPaths(kind, name)
	if _, err := os.Lstat(file); err != nil {
		return ErrNotFound
	}
	if len(usedBy(r.pathUses(), file, key)) > 0 {
		return ErrInUse
	}
	// Named by the file in effect, though no longer by the one on disk (a
	// write refused or not yet delivered): still in use.
	if r.namedInEffect(file, key) {
		return ErrInUse
	}
	if err := os.Remove(file); err != nil {
		return err
	}
	if key != "" {
		if err := os.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDir(r.UploadDir)
}

func (r *Runner) namedInEffect(paths ...string) bool {
	r.effectMu.Lock()
	files := r.effectFiles
	r.effectMu.Unlock()
	for _, data := range files {
		uses, err := fileconfig.PathUses(data)
		if err != nil {
			continue
		}
		for _, u := range uses {
			if slices.Contains(paths, u.Path) {
				return true
			}
		}
	}
	return false
}
