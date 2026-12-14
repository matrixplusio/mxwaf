package traffic

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The module ships no test databases, so the tests build their own in the
// MaxMind DB format (https://maxmind.github.io/MaxMind-DB/): IPv4, 24-bit
// records.

type mmdbNode struct {
	child [2]*mmdbNode
	data  int // 1 + index into the records, on a leaf
}

func mmdbString(s string) []byte {
	if len(s) >= 29 {
		panic("long string")
	}
	return append([]byte{2<<5 | byte(len(s))}, s...)
}

func mmdbMap(n int) []byte   { return []byte{7<<5 | byte(n)} }
func mmdbArray(n int) []byte { return []byte{byte(n), 11 - 7} }
func mmdbUint16(v uint16) []byte {
	return []byte{5<<5 | 2, byte(v >> 8), byte(v)}
}
func mmdbUint32(v uint32) []byte {
	b := []byte{6<<5 | 4, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], v)
	return b
}
func mmdbUint64(v uint64) []byte {
	b := []byte{8, 9 - 7, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(b[2:], v)
	return b
}

// geoRecord is a record with a country and, when sub is set, one subdivision.
func geoRecord(country, sub string) []byte {
	n := 1
	if sub != "" {
		n = 2
	}
	b := append(mmdbMap(n), mmdbString("country")...)
	b = append(b, mmdbMap(1)...)
	b = append(b, mmdbString("iso_code")...)
	b = append(b, mmdbString(country)...)
	if sub != "" {
		b = append(b, mmdbString("subdivisions")...)
		b = append(b, mmdbArray(1)...)
		b = append(b, mmdbMap(1)...)
		b = append(b, mmdbString("iso_code")...)
		b = append(b, mmdbString(sub)...)
	}
	return b
}

// buildMMDB makes an IPv4 database placing each prefix on its record.
func buildMMDB(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	root := &mmdbNode{}
	var records [][]byte
	for p, rec := range entries {
		pf := netip.MustParsePrefix(p)
		a := pf.Addr().As4()
		n := root
		for i := 0; i < pf.Bits(); i++ {
			bit := a[i/8] >> (7 - i%8) & 1
			if n.child[bit] == nil {
				n.child[bit] = &mmdbNode{}
			}
			n = n.child[bit]
		}
		records = append(records, rec)
		n.data = len(records)
	}
	// Number the inner nodes breadth first, the root being 0.
	var inner []*mmdbNode
	index := map[*mmdbNode]int{}
	for q := []*mmdbNode{root}; len(q) > 0; q = q[1:] {
		n := q[0]
		index[n] = len(inner)
		inner = append(inner, n)
		for _, c := range n.child {
			if c != nil && c.data == 0 {
				q = append(q, c)
			}
		}
	}
	var data []byte
	offsets := make([]int, len(records))
	for i, r := range records {
		offsets[i] = len(data)
		data = append(data, r...)
	}
	count := len(inner)
	var tree []byte
	for _, n := range inner {
		for _, c := range n.child {
			v := count // not found
			switch {
			case c == nil:
			case c.data != 0:
				v = count + 16 + offsets[c.data-1]
			default:
				v = index[c]
			}
			tree = append(tree, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	var out bytes.Buffer
	out.Write(tree)
	out.Write(make([]byte, 16))
	out.Write(data)
	out.WriteString("\xab\xcd\xefMaxMind.com")
	meta := mmdbMap(9)
	for _, kv := range [][2][]byte{
		{mmdbString("node_count"), mmdbUint32(uint32(count))},
		{mmdbString("record_size"), mmdbUint16(24)},
		{mmdbString("ip_version"), mmdbUint16(4)},
		{mmdbString("database_type"), mmdbString("mxwaf-test")},
		{mmdbString("languages"), append(mmdbArray(1), mmdbString("en")...)},
		{mmdbString("binary_format_major_version"), mmdbUint16(2)},
		{mmdbString("binary_format_minor_version"), mmdbUint16(0)},
		{mmdbString("build_epoch"), mmdbUint64(1)},
		{mmdbString("description"), append(mmdbMap(1), append(mmdbString("en"), mmdbString("test")...)...)},
	} {
		meta = append(meta, kv[0]...)
		meta = append(meta, kv[1]...)
	}
	out.Write(meta)
	return out.Bytes()
}

func testDB(t *testing.T) []byte {
	return buildMMDB(t, map[string][]byte{
		"1.2.3.0/24": geoRecord("CN", "BJ"),
		"5.6.0.0/16": geoRecord("US", ""),
	})
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMMDBLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "regions.mmdb")
	writeFile(t, path, testDB(t))
	m := NewMMDB(path)
	if m.Available() {
		t.Fatal("available before a reload")
	}
	if changed, err := m.Reload(); err != nil || !changed {
		t.Fatalf("reload: %v %v", changed, err)
	}
	for _, c := range []struct {
		prefix, code string
	}{
		{"1.2.3.0/24", "CN-BJ"},
		{"1.2.3.77/32", "CN-BJ"},
		{"5.6.7.0/24", "US"},
		{"::ffff:5.6.7.0/120", "US"},
		{"9.9.9.0/24", ""},
		{"2001:db8::/48", ""},
	} {
		country, sub, ok := m.Lookup(netip.MustParsePrefix(c.prefix))
		got := ""
		if ok {
			got = RegionCode(country, sub)
		}
		if got != c.code {
			t.Errorf("%s: %q %q %v, want %q", c.prefix, country, sub, ok, c.code)
		}
	}
	if _, _, ok := m.Lookup(netip.Prefix{}); ok {
		t.Error("an invalid prefix was found")
	}
	if changed, err := m.Reload(); err != nil || changed {
		t.Errorf("unchanged file reloaded: %v %v", changed, err)
	}
}

// A file that is not a sound database never replaces the one in use, and is
// not read again until it changes.
func TestMMDBRefusesBadFiles(t *testing.T) {
	good := testDB(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "regions.mmdb")

	writeFile(t, path, []byte("not a database"))
	m := NewMMDB(path)
	if _, err := m.Reload(); err == nil || m.Available() {
		t.Fatalf("garbage loaded: %v", err)
	}
	if changed, err := m.Reload(); err != nil || changed {
		t.Errorf("refused file read again: %v %v", changed, err)
	}

	writeFile(t, path, good)
	if changed, err := m.Reload(); err != nil || !changed {
		t.Fatalf("good file: %v %v", changed, err)
	}
	for name, bad := range map[string][]byte{
		"truncated":       good[:len(good)/2],
		"no metadata":     good[:bytes.LastIndex(good, []byte("\xab\xcd\xefMaxMind.com"))],
		"corrupted tree":  append([]byte{0xff, 0xff, 0xff}, good[3:]...),
		"trailing growth": append(append([]byte{}, good...), make([]byte, 64)...),
	} {
		writeFile(t, path, bad)
		if _, err := m.Reload(); err == nil {
			t.Errorf("%s: loaded", name)
		}
		if c, _, ok := m.Lookup(netip.MustParsePrefix("5.6.7.0/24")); !ok || c != "US" {
			t.Errorf("%s: database in use lost: %q %v", name, c, ok)
		}
	}
}

func TestMMDBLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regions.mmdb")
	db := testDB(t)
	writeFile(t, path, db)
	m := NewMMDB(path)
	m.max = int64(len(db)) - 1
	if _, err := m.Reload(); err == nil || m.Available() {
		t.Errorf("over the limit loaded: %v", err)
	}
	if _, err := NewMMDB(dir).Reload(); err == nil {
		t.Error("a directory loaded")
	}
	if _, err := NewMMDB(filepath.Join(dir, "missing")).Reload(); err == nil {
		t.Error("a missing file loaded")
	}
}

// A FIFO or a link on the volume is refused at once: neither is waited on nor
// followed.
func TestMMDBRefusesSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.mmdb")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := NewMMDB(fifo).Reload(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO loaded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO hung")
	}

	real := filepath.Join(dir, "real.mmdb")
	writeFile(t, real, testDB(t))
	link := filepath.Join(dir, "link.mmdb")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMMDB(link).Reload(); err == nil {
		t.Error("a link was followed")
	}
}

// What the library says about a bad file may quote it; none of that is passed on.
func TestMMDBErrorsDoNotQuoteTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "regions.mmdb")
	db := buildMMDB(t, map[string][]byte{"1.2.3.0/24": geoRecord("CN", "")})
	// A string in the data section nothing points at: the check names it.
	at := bytes.Index(db, []byte("\xab\xcd\xefMaxMind.com"))
	bad := append(append(append([]byte{}, db[:at]...), mmdbString("SECRET-in-the-file")...), db[at:]...)
	writeFile(t, path, bad)
	_, err := NewMMDB(path).Reload()
	if err == nil {
		t.Fatal("loaded")
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Errorf("the error quotes the file: %v", err)
	}
}

// The limit follows the Go memory limit, so a database too big to read and
// check within it is refused rather than run out of memory.
func TestMMDBLimitFollowsMemory(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(old)
	debug.SetMemoryLimit(400 << 20)
	if got := maxMMDBBytes(); got != 40<<20 {
		t.Errorf("400 MiB limit: %d", got)
	}
	debug.SetMemoryLimit(math.MaxInt64)
	if got := maxMMDBBytes(); got != MaxMMDBBytes {
		t.Errorf("no limit: %d", got)
	}
	debug.SetMemoryLimit(1 << 40)
	if got := maxMMDBBytes(); got != MaxMMDBBytes {
		t.Errorf("1 TiB limit: %d", got)
	}
}
