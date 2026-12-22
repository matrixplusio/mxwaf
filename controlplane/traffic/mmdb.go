package traffic

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// MaxMMDBBytes is the largest region database read
// (docs/design/traffic-stats.md, section 6).
const MaxMMDBBytes = 1 << 30

// mmdbMemoryShare is the part of the Go memory limit a database may take on
// disk. Reading and checking one held, measured, up to about seven times its
// size on top of the one in use (a crafted tree of one-byte records; a
// city-sized database about twice): a tenth leaves that room.
const mmdbMemoryShare = 10

// maxMMDBBytes is the largest database read in a process: a share of its
// memory limit (GOMEMLIMIT, which the chart sets), at most MaxMMDBBytes.
func maxMMDBBytes() int64 {
	limit := debug.SetMemoryLimit(-1)
	if limit <= 0 || limit == math.MaxInt64 {
		return MaxMMDBBytes
	}
	return min(limit/mmdbMemoryShare, MaxMMDBBytes)
}

// MMDB is a Resolver over a region database of the user's own. The file is
// read whole into memory rather than mapped: a mapped file truncated in place
// by whoever manages the volume would kill the process, where a copy only
// goes stale until the next Reload.
type MMDB struct {
	path string
	max  int64

	mu     sync.Mutex // serialises Reload
	failed stamp      // the file last refused, not read again until it changes
	db     atomic.Pointer[loadedMMDB]
}

type stamp struct {
	size int64
	mod  time.Time
}

type loadedMMDB struct {
	r  *maxminddb.Reader
	at stamp
}

// NewMMDB returns a resolver for the file at path, with nothing loaded:
// Reload reads it.
func NewMMDB(path string) *MMDB { return &MMDB{path: path, max: maxMMDBBytes()} }

// Reload reads the file when its size or modification time differ from those
// of the database in use, and swaps it in. A file that cannot be read, or is
// not a sound database, leaves the one in use in place (or none) and is not
// read again until it changes. The error says what is wrong, never what the
// file holds.
func (m *MMDB) Reload() (changed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Not following a link, and not waiting on a FIFO or device someone put
	// on the volume: either would read what the database is not, or hang.
	f, err := os.OpenFile(m.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return false, fmt.Errorf("opening the region database: %w", pe.Err)
		}
		return false, errors.New("opening the region database failed")
	}
	defer f.Close()
	// Stat the open file, not the path: what is read is what was measured.
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, errors.New("the region database is not a regular file")
	}
	at := stamp{fi.Size(), fi.ModTime()}
	if cur := m.db.Load(); cur != nil && cur.at == at {
		return false, nil
	}
	if m.failed == at {
		return false, nil
	}
	r, err := m.read(f, fi.Size())
	if err != nil {
		m.failed = at
		return false, err
	}
	m.db.Store(&loadedMMDB{r: r, at: at})
	m.failed = stamp{}
	return true, nil
}

func (m *MMDB) read(f *os.File, size int64) (r *maxminddb.Reader, err error) {
	if size > m.max {
		return nil, fmt.Errorf("the region database is %d bytes, over the %d this memory limit allows", size, m.max)
	}
	// One allocation of the size measured, and the file must end there: one
	// growing between Stat and the read is refused, not read in part.
	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, errors.New("the region database changed while it was read")
	}
	if n, _ := f.Read(make([]byte, 1)); n != 0 {
		return nil, errors.New("the region database changed while it was read")
	}
	return OpenMMDB(buf)
}

// OpenMMDB opens a region database held in memory and checks the whole of
// it, as the store does before it uses one: the console checks a database it
// is given the same way, so that what it puts in place the store takes.
func OpenMMDB(buf []byte) (r *maxminddb.Reader, err error) {
	// A reader bug on odd data must refuse the file, not stop the store.
	defer func() {
		if recover() != nil {
			r, err = nil, errors.New("its data is damaged")
		}
	}()
	r, err = maxminddb.OpenBytes(buf)
	if err != nil {
		return nil, errors.New("it is not a MaxMind DB (.mmdb) file")
	}
	return checkMMDB(r)
}

// OpenMMDBFile checks a database file as OpenMMDB checks one held in
// memory, reading it through a mapping rather than a copy. The path must
// be one no one else may replace (a file of a directory only this process
// writes).
func OpenMMDBFile(path string) (r *maxminddb.Reader, err error) {
	defer func() {
		if recover() != nil {
			r, err = nil, errors.New("its data is damaged")
		}
	}()
	r, err = maxminddb.Open(path)
	if err != nil {
		return nil, errors.New("it is not a MaxMind DB (.mmdb) file")
	}
	return checkMMDB(r)
}

// checkMMDB checks an opened database, closing it when it fails.
func checkMMDB(r *maxminddb.Reader) (*maxminddb.Reader, error) {
	// The file is the user's and parsed as untrusted: the whole tree and data
	// section are checked once here rather than trusted at each lookup. The
	// library's own message may quote the file, so it is not passed on.
	if r.Verify() != nil {
		_ = r.Close()
		return nil, errors.New("its data is damaged")
	}
	if v := r.Metadata.IPVersion; v != 4 && v != 6 {
		_ = r.Close()
		return nil, fmt.Errorf("its IP version is %d, not 4 or 6", v)
	}
	return r, nil
}

// Available implements Resolver.
func (m *MMDB) Available() bool { return m.db.Load() != nil }

// mmdbRecord is the part of a record read: the GeoIP2 and GeoLite2 layout,
// which other vendors' country and city databases follow.
type mmdbRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"subdivisions"`
}

// Lookup implements Resolver: the network's first address decides.
func (m *MMDB) Lookup(p netip.Prefix) (country, subdivision string, ok bool) {
	l := m.db.Load()
	if l == nil || !p.IsValid() {
		return "", "", false
	}
	// Verify has checked the file, but a reader bug on odd data must cost one
	// lookup, not the store.
	defer func() {
		if recover() != nil {
			country, subdivision, ok = "", "", false
		}
	}()
	// IPv4 as itself, whether the network came mapped or not, as events do.
	addr := p.Masked().Addr().Unmap()
	if l.r.Metadata.IPVersion == 4 && !addr.Is4() {
		return "", "", false
	}
	res := l.r.Lookup(addr)
	if res.Err() != nil || !res.Found() {
		return "", "", false
	}
	var rec mmdbRecord
	if res.Decode(&rec) != nil || rec.Country.ISOCode == "" {
		return "", "", false
	}
	country = rec.Country.ISOCode
	// GeoIP2 gives the subdivision's own part of the ISO 3166-2 code ("BJ");
	// RegionCode wants the whole ("CN-BJ") and checks it.
	if len(rec.Subdivisions) > 0 && rec.Subdivisions[0].ISOCode != "" {
		subdivision = country + "-" + rec.Subdivisions[0].ISOCode
	}
	return country, subdivision, true
}
