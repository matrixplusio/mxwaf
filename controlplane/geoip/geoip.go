// Package geoip keeps, on a host, the region database the event store places
// addresses with (docs/design/host.md): the one the package carries, the
// latest from DB-IP, or a file of the user's own. Every database put in
// place is checked as the event store checks one, and replaces the one in
// place in one rename, so that the store, which reads the file again when
// it changes, never sees half of one.
package geoip

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

const (
	// DefaultDir is where a host keeps the database; the event store's
	// -mmdb names DBFile in it.
	DefaultDir = "/var/lib/mxwaf/geoip"
	DBFile     = "current.mmdb"
	MetaFile   = "current.json"

	// MaxSent bounds what is fetched or uploaded, MaxUnpacked the database
	// itself: a city database is some hundred MiB, a country one about ten.
	MaxSent     = 64 << 20
	MaxUnpacked = 256 << 20

	// DBIPHost is the one host a download goes to.
	DBIPHost        = "download.db-ip.com"
	DownloadTimeout = 2 * time.Minute

	// Sources, as current.json and the API name them.
	SourceBundled  = "bundled"
	SourceDownload = "download"
	SourceUpload   = "upload"
	SourceNone     = "none"

	// maxRatio refuses a gzip file that unpacks to more than this many
	// times its size: a real database packs to a half or a third, and a
	// file that packs better is mostly nothing, sent to take memory.
	maxRatio     = 20
	maxMeta      = 64 << 10
	maxRedirects = 3
	maxFileName  = 128
)

var (
	// ErrBusy is a download or upload while another runs.
	ErrBusy = errors.New("another download or upload of the region database is running")
	// ErrTooLarge is a file over MaxSent or a database over MaxUnpacked.
	ErrTooLarge = fmt.Errorf("larger than %d MiB sent or %d MiB unpacked", MaxSent>>20, MaxUnpacked>>20)
	// ErrInvalid is a file that is not a usable database; the message
	// wrapping it says why, never what the file holds.
	ErrInvalid = errors.New("not a usable region database")
	// errWrite is the database not written beside the one in place; the
	// system's own words name the directory, and the status is read by
	// more than administrators.
	errWrite    = errors.New("the region database could not be written to its directory")
	errGzip     = fmt.Errorf("%w: not a readable gzip file", ErrInvalid)
	errReceived = fmt.Errorf("%w: the file was not received in full", ErrInvalid)
	// ErrFetch is a download that did not come through; the message
	// wrapping it says why, without the network's own addresses.
	ErrFetch = errors.New("the region database could not be fetched")
)

// Attempt is the last download or upload, failed or not.
type Attempt struct {
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// Meta is what current.json keeps beside the database: where it came from.
// What the database is (type, build, size, digest) is read from the file
// itself, so that a file put there by install.sh needs no more than this.
type Meta struct {
	Source      string    `json:"source"`
	FileName    string    `json:"fileName,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt,omitzero"`
	UpdatedBy   string    `json:"updatedBy,omitempty"`
	LastAttempt *Attempt  `json:"lastAttempt,omitempty"`
}

// Status is the database in place, as GET /settings/geoip gives it.
type Status struct {
	Available      bool      `json:"available"`
	Source         string    `json:"source"`
	DatabaseType   string    `json:"databaseType,omitempty"`
	BuildTime      time.Time `json:"buildTime,omitzero"`
	Size           int64     `json:"size,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt,omitzero"`
	UpdatedBy      string    `json:"updatedBy,omitempty"`
	FileName       string    `json:"fileName,omitempty"`
	Attribution    string    `json:"attribution,omitempty"`
	AttributionURL string    `json:"attributionURL,omitempty"`
	Unchanged      bool      `json:"unchanged,omitempty"`
	LastAttempt    *Attempt  `json:"lastAttempt,omitempty"`
}

// description is what a database says of itself.
type description struct {
	databaseType string
	buildTime    time.Time
	size         int64
	sha256       string
}

type stamp struct {
	size int64
	mod  time.Time
}

// Store keeps the database in Dir. The zero value of the hooks downloads
// from DB-IP through the alerting guard's dialer, which connects only to
// public addresses.
type Store struct {
	Dir string
	// Host is the host a download goes to and the only one a redirect may
	// name; empty is DBIPHost. Tests set it.
	Host string
	// Dial, if set, replaces the guarded dialer; Roots, if set, the
	// system's certificate roots. Tests set them.
	Dial  func(ctx context.Context, network, address string) (net.Conn, error)
	Roots *x509.CertPool
	Now   func() time.Time

	// run is held by a download or upload; mu is held while the database
	// in place is described, and guards what was found, a failure too, so
	// that readers of the status read a changed file once between them.
	run       sync.Mutex
	mu        sync.Mutex
	cached    *description
	cachedErr error
	at        stamp
}

func (s *Store) host() string {
	if s.Host == "" {
		return DBIPHost
	}
	return s.Host
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) path(name string) string { return filepath.Join(s.Dir, name) }

// checkDir refuses a directory others may write: anyone who could would
// choose what the event store reads, and the console says it put it there.
func (s *Store) checkDir() error {
	fi, err := os.Lstat(s.Dir)
	if err != nil {
		return errors.New("the region database's directory cannot be read")
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return errors.New("the region database's directory must be a directory no one else may write")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return errors.New("the region database's directory must belong to the control plane's user")
	}
	return nil
}

// openRegular opens a file of the directory without following a link and
// without waiting on a FIFO, as the event store does.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return f, fi, nil
}

func (s *Store) readMeta() Meta {
	var m Meta
	f, _, err := openRegular(s.path(MetaFile))
	if err != nil {
		return m
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxMeta+1))
	if err != nil || len(b) > maxMeta || json.Unmarshal(b, &m) != nil {
		return Meta{}
	}
	switch m.Source {
	case SourceBundled, SourceDownload, SourceUpload:
	default:
		m.Source = ""
	}
	return m
}

// describeCurrent reads what the database in place says of itself, once
// per change of the file, however many ask at once.
func (s *Store) describeCurrent() (*description, error) {
	f, fi, err := openRegular(s.path(DBFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	at := stamp{fi.Size(), fi.ModTime()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at == at && (s.cached != nil || s.cachedErr != nil) {
		return s.cached, s.cachedErr
	}
	d, err := describeOpen(f, s.path(DBFile), fi.Size())
	s.cached, s.cachedErr, s.at = d, err, at
	return d, err
}

// describeOpen reads what an open database says of itself. The one in
// place was checked when it was put there: only its metadata is read, not
// its tree walked again.
func describeOpen(f *os.File, path string, size int64) (*description, error) {
	if size > MaxUnpacked {
		return nil, ErrTooLarge
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, size+1)); err != nil || n != size {
		return nil, errors.New("the region database changed while it was read")
	}
	d := &description{size: size, sha256: hex.EncodeToString(h.Sum(nil))}
	r, err := openNoVerify(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	d.databaseType, d.buildTime = metaOf(r.Metadata.DatabaseType, r.Metadata.BuildEpoch)
	return d, nil
}

// Status gives the database in place.
func (s *Store) Status() Status {
	m := s.readMeta()
	st := Status{Source: SourceNone, LastAttempt: m.LastAttempt}
	d, err := s.describeCurrent()
	if err != nil {
		return st
	}
	st.Available = true
	st.Source = m.Source
	if st.Source == "" {
		// Put there by hand: it is someone's own file.
		st.Source = SourceUpload
	}
	st.FileName, st.UpdatedAt, st.UpdatedBy = m.FileName, m.UpdatedAt, m.UpdatedBy
	st.DatabaseType, st.BuildTime, st.Size, st.SHA256 = d.databaseType, d.buildTime, d.size, d.sha256
	// DB-IP's Lite databases are CC BY 4.0: where they are used, the
	// licence asks that they be credited.
	if strings.HasPrefix(strings.ToUpper(d.databaseType), "DBIP") {
		st.Attribution, st.AttributionURL = "IP Geolocation by DB-IP", "https://db-ip.com"
	}
	return st
}

// probes are public addresses every country or city database places; one
// of them placed is what tells a database of addresses from any other
// sound mmdb.
var probes = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("9.9.9.9"),
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// check checks a staged database as the event store will
// (traffic.OpenMMDB: the whole tree and data), and that it is a country or
// city database that places a known public address. The file is read
// through a mapping, not copied into memory.
func check(path string, d *description) error {
	r, err := traffic.OpenMMDBFile(path)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, err.Error())
	}
	defer r.Close()
	d.databaseType, d.buildTime = metaOf(r.Metadata.DatabaseType, r.Metadata.BuildEpoch)
	t := strings.ToLower(d.databaseType)
	if !strings.Contains(t, "country") && !strings.Contains(t, "city") {
		return fmt.Errorf("%w: not a country or city database", ErrInvalid)
	}
	placed := false
	func() {
		// Checked already, but a reader bug on odd data must refuse the
		// file, not stop the control plane.
		defer func() {
			if recover() != nil {
				placed = false
			}
		}()
		for _, a := range probes {
			res := r.Lookup(a)
			var rec countryRecord
			if res.Err() == nil && res.Found() && res.Decode(&rec) == nil && len(rec.Country.ISOCode) == 2 {
				placed = true
				return
			}
		}
	}()
	if !placed {
		return fmt.Errorf("%w: it places none of the public addresses it was tried with in a country", ErrInvalid)
	}
	return nil
}

// metaOf keeps what the file says of itself printable and bounded: it is
// shown in the console and written to the audit log.
func metaOf(databaseType string, epoch uint) (string, time.Time) {
	if !utf8.ValidString(databaseType) || len(databaseType) > 128 || strings.ContainsFunc(databaseType, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		databaseType = ""
	}
	var built time.Time
	if epoch > 0 && epoch < 1<<40 {
		built = time.Unix(int64(epoch), 0).UTC()
	}
	return databaseType, built
}

// counter counts what is read through it.
type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// staleAfter is how old a staged file left by a process that was stopped
// mid-way must be before it is removed: longer than any upload may take.
const staleAfter = 15 * time.Minute

// clearStale removes staged files a stopped process left behind.
func (s *Store) clearStale() {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "."+DBFile+".") || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && s.now().Sub(fi.ModTime()) > staleAfter {
			os.Remove(s.path(e.Name()))
		}
	}
}

// staged is a database written beside the one in place, not yet checked.
type staged struct {
	name string
	d    description
}

func (st *staged) drop() { os.Remove(st.name) }

// stage writes the database a file holds (gunzipped when it starts as gzip
// does) to a temporary file of the directory, counting its digest on the
// way: neither the file nor the database is held in memory. At most
// MaxSent is read, at most MaxUnpacked written, and a gzip file that
// unpacks to more than maxRatio times what was read of it is refused as it
// unpacks.
func (s *Store) stage(r io.Reader, limit int64) (*staged, error) {
	s.clearStale()
	sent := &counter{r: io.LimitReader(r, limit+1)}
	br := bufio.NewReader(sent)
	var src io.Reader = br
	gz := false
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, received(err, true)
		}
		src, gz = zr, true
	}
	tmp, err := os.CreateTemp(s.Dir, "."+DBFile+".*")
	if err != nil {
		return nil, errWrite
	}
	st := &staged{name: tmp.Name()}
	fail := func(err error) (*staged, error) {
		tmp.Close()
		st.drop()
		return nil, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(errWrite)
	}
	h := sha256.New()
	buf := make([]byte, 256<<10)
	var n int64
	for {
		k, rerr := src.Read(buf)
		if k > 0 {
			n += int64(k)
			switch {
			case sent.n > limit || n > MaxUnpacked:
				return fail(ErrTooLarge)
			case gz && n > maxRatio*sent.n+(1<<20):
				return fail(fmt.Errorf("%w: it unpacks to far more than a database packs from", ErrInvalid))
			}
			h.Write(buf[:k])
			if _, err := tmp.Write(buf[:k]); err != nil {
				return fail(errWrite)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fail(received(rerr, gz))
		}
	}
	if sent.n > limit {
		return fail(ErrTooLarge)
	}
	if err := tmp.Sync(); err != nil {
		return fail(errWrite)
	}
	if err := tmp.Close(); err != nil {
		st.drop()
		return nil, errWrite
	}
	st.d = description{size: n, sha256: hex.EncodeToString(h.Sum(nil))}
	return st, nil
}

// received says why reading what was sent failed: too large, not a gzip
// file after all, or not sent in full; never the reader's own words.
func received(err error, gz bool) error {
	var mb *http.MaxBytesError
	switch {
	case errors.As(err, &mb):
		return ErrTooLarge
	case gz && (errors.Is(err, gzip.ErrChecksum) || errors.Is(err, gzip.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF)):
		return errGzip
	}
	return errReceived
}

// stageChecked stages a database and checks it.
func (s *Store) stageChecked(r io.Reader, limit int64) (*staged, error) {
	st, err := s.stage(r, limit)
	if err != nil {
		return nil, err
	}
	if err := check(st.name, &st.d); err != nil {
		st.drop()
		return nil, err
	}
	return st, nil
}

// write replaces a file of the directory: a temporary file of mode 0600
// beside it, synced, renamed over it. A link where the file was is replaced,
// not followed.
func (s *Store) write(name string, data []byte) error {
	tmp, err := os.CreateTemp(s.Dir, "."+name+".*")
	if err != nil {
		return err
	}
	tname := tmp.Name()
	defer os.Remove(tname)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tname, s.path(name))
}

func (s *Store) syncDir() {
	if d, err := os.Open(s.Dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// install puts a checked database in place, then what it came from, and
// remembers what it is, so that the status does not read it again.
func (s *Store) install(st *staged, m Meta) error {
	defer st.drop()
	// The stamp is the staged file's own (a rename keeps size and time), so
	// a file another process puts there meanwhile is not taken for it.
	fi, err := os.Lstat(st.name)
	if err != nil {
		return errWrite
	}
	if err := os.Rename(st.name, s.path(DBFile)); err != nil {
		return errWrite
	}
	s.syncDir()
	d := st.d
	s.mu.Lock()
	s.cached, s.cachedErr, s.at = &d, nil, stamp{fi.Size(), fi.ModTime()}
	s.mu.Unlock()
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := s.write(MetaFile, append(b, '\n')); err != nil {
		return errWrite
	}
	s.syncDir()
	return nil
}

// record writes down an attempt, keeping what is said of the database in
// place.
func (s *Store) record(a Attempt) {
	m := s.readMeta()
	m.LastAttempt = &a
	b, _ := json.MarshalIndent(m, "", "  ")
	if s.write(MetaFile, append(b, '\n')) == nil {
		s.syncDir()
	}
}

// fileName keeps the name an upload gave printable and short; it is only
// written down.
func fileName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "." || name == "/" || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	if utf8.RuneCountInString(name) > maxFileName {
		name = string([]rune(name)[:maxFileName])
	}
	return name
}

// Upload puts a database of the user's own in place: an mmdb, or one
// gzipped. Its age is not compared: the user chose it.
func (s *Store) Upload(_ context.Context, r io.Reader, name, by string) (Status, error) {
	if !s.run.TryLock() {
		return Status{}, ErrBusy
	}
	defer s.run.Unlock()
	err := s.upload(r, name, by)
	a := Attempt{Time: s.now().UTC(), Kind: SourceUpload, OK: err == nil}
	if err != nil {
		a.Error = err.Error()
		s.record(a)
		return Status{}, err
	}
	return s.Status(), nil
}

func (s *Store) upload(r io.Reader, name, by string) error {
	if err := s.checkDir(); err != nil {
		return err
	}
	st, err := s.stageChecked(r, MaxSent)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	return s.install(st, Meta{Source: SourceUpload, FileName: fileName(name), UpdatedAt: now, UpdatedBy: by,
		LastAttempt: &Attempt{Time: now, Kind: SourceUpload, OK: true}})
}

// Bundle puts the database a package carries in place, at install: when
// there is none, or when the one in place came from a package and this one
// is newer. One downloaded or uploaded is kept: the user chose it.
func (s *Store) Bundle(path, by string) (bool, error) {
	if !s.run.TryLock() {
		return false, ErrBusy
	}
	defer s.run.Unlock()
	if err := s.checkDir(); err != nil {
		return false, err
	}
	f, fi, err := openRegular(path)
	if err != nil {
		return false, fmt.Errorf("the packaged region database: %w", err)
	}
	defer f.Close()
	if fi.Size() > MaxUnpacked {
		return false, ErrTooLarge
	}
	// The package's own file is read whole, up to the database's limit.
	st, err := s.stageChecked(f, MaxUnpacked)
	if err != nil {
		return false, fmt.Errorf("the packaged region database: %w", err)
	}
	cur, curErr := s.describeCurrent()
	switch {
	case errors.Is(curErr, os.ErrNotExist):
	case s.readMeta().Source != SourceBundled, curErr == nil && !st.d.buildTime.After(cur.buildTime):
		st.drop()
		return false, nil
	}
	now := s.now().UTC()
	return true, s.install(st, Meta{Source: SourceBundled, FileName: fileName(path), UpdatedAt: now, UpdatedBy: by})
}

// Download fetches DB-IP's latest Lite country database: this month's, or
// last month's when this month's is not out yet. One no newer than the one
// in place is not put in place unless force is set; the status then says
// unchanged.
func (s *Store) Download(ctx context.Context, force bool, by string) (Status, error) {
	if !s.run.TryLock() {
		return Status{}, ErrBusy
	}
	defer s.run.Unlock()
	unchanged, err := s.download(ctx, force, by)
	if err != nil {
		s.record(Attempt{Time: s.now().UTC(), Kind: SourceDownload, Error: err.Error()})
		return Status{}, err
	}
	if unchanged {
		s.record(Attempt{Time: s.now().UTC(), Kind: SourceDownload, OK: true})
	}
	st := s.Status()
	st.Unchanged = unchanged
	return st, nil
}

// URL is where a month's database is fetched from.
func URL(host string, month time.Time) string {
	return "https://" + host + "/free/dbip-country-lite-" + month.Format("2006-01") + ".mmdb.gz"
}

func (s *Store) download(ctx context.Context, force bool, by string) (bool, error) {
	if err := s.checkDir(); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	client := s.client()
	now := s.now().UTC()
	this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var st *staged
	var got time.Time
	for _, month := range []time.Time{this, this.AddDate(0, -1, 0)} {
		staged, found, err := s.fetch(ctx, client, URL(s.host(), month))
		if err != nil {
			return false, err
		}
		if found {
			st, got = staged, month
			break
		}
	}
	if st == nil {
		return false, fmt.Errorf("%w: DB-IP has no database for this month or the last", ErrFetch)
	}
	if !force {
		if cur, err := s.describeCurrent(); err == nil && !cur.buildTime.IsZero() && !st.d.buildTime.After(cur.buildTime) {
			st.drop()
			return true, nil
		}
	}
	at := s.now().UTC()
	return false, s.install(st, Meta{Source: SourceDownload, FileName: "dbip-country-lite-" + got.Format("2006-01") + ".mmdb.gz",
		UpdatedAt: at, UpdatedBy: by, LastAttempt: &Attempt{Time: at, Kind: SourceDownload, OK: true}})
}

// fetch gets one URL and stages and checks what it gives: found is false
// for a 404, the month not being out.
func (s *Store) fetch(ctx context.Context, client *http.Client, u string) (*staged, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "mxwaf")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fetchError(ctx, err, s.host())
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, nil
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("%w: %s answered %d", ErrFetch, s.host(), resp.StatusCode)
	}
	if resp.ContentLength > MaxSent {
		return nil, false, ErrTooLarge
	}
	st, err := s.stage(resp.Body, MaxSent)
	switch {
	case err == nil:
	case errors.Is(err, ErrTooLarge), errors.Is(err, errWrite):
		return nil, false, err
	case ctx.Err() != nil:
		return nil, false, fetchError(ctx, err, s.host())
	default:
		// A transfer cut short reads as a gzip file that ends early.
		return nil, false, fmt.Errorf("%w: the download from %s did not come through in full", ErrFetch, s.host())
	}
	if err := check(st.name, &st.d); err != nil {
		st.drop()
		return nil, false, err
	}
	return st, true, nil
}

var errRedirect = errors.New("a redirect to another host")

// fetchError says why a fetch failed without the transport's own words,
// which name the addresses connected to.
func fetchError(ctx context.Context, err error, host string) error {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	switch {
	case errors.Is(err, errRedirect):
		return fmt.Errorf("%w: %s redirected to another host, which is not followed", ErrFetch, host)
	case errors.Is(err, alerting.ErrNotAllowed):
		return fmt.Errorf("%w: %s resolved to an address that is not a public one", ErrFetch, host)
	case errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &hostname):
		return fmt.Errorf("%w: the certificate of %s did not verify", ErrFetch, host)
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil:
		return fmt.Errorf("%w: %s did not answer in time", ErrFetch, host)
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return fmt.Errorf("%w: %s could not be resolved", ErrFetch, host)
	}
	return fmt.Errorf("%w: could not connect to %s", ErrFetch, host)
}

// client goes to Host alone: no proxy from the environment, certificates
// checked, a redirect followed only to Host over https.
func (s *Store) client() *http.Client {
	dial := s.Dial
	if dial == nil {
		dial = (&alerting.Guard{}).DialContext
	}
	host := s.host()
	t := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.Roots},
		TLSHandshakeTimeout:    30 * time.Second,
		ResponseHeaderTimeout:  60 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
	}
	return &http.Client{
		Transport: t,
		Timeout:   DownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects || !sameHost(req.URL, host) {
				return errRedirect
			}
			return nil
		},
	}
}

func sameHost(u *url.URL, host string) bool {
	return u.Scheme == "https" && u.User == nil && u.Hostname() == host && (u.Port() == "" || u.Port() == "443")
}

// openNoVerify reads a database's metadata through a mapping, a reader
// bug refusing the file. The path is in a directory only this process's
// user writes (checkDir).
func openNoVerify(path string) (r *maxminddb.Reader, err error) {
	defer func() {
		if recover() != nil {
			r, err = nil, fmt.Errorf("%w: its data is damaged", ErrInvalid)
		}
	}()
	r, err = maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: it is not a MaxMind DB (.mmdb) file", ErrInvalid)
	}
	return r, nil
}
