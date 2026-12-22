// Package mmdbtest builds small region databases for tests in the MaxMind DB
// format (https://maxmind.github.io/MaxMind-DB/): IPv4, 24-bit records, a
// country per prefix. The module ships no test databases, and the real ones
// are not to be put in the repository. Only tests import it.
package mmdbtest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
)

type node struct {
	child [2]*node
	data  int // 1 + index into the records, on a leaf
}

func str(s string) []byte {
	if len(s) >= 29 {
		panic("mmdbtest: long string")
	}
	return append([]byte{2<<5 | byte(len(s))}, s...)
}

func mapOf(n int) []byte   { return []byte{7<<5 | byte(n)} }
func arrayOf(n int) []byte { return []byte{byte(n), 11 - 7} }
func uint16Of(v uint16) []byte {
	return []byte{5<<5 | 2, byte(v >> 8), byte(v)}
}
func uint32Of(v uint32) []byte {
	b := []byte{6<<5 | 4, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], v)
	return b
}
func uint64Of(v uint64) []byte {
	b := []byte{8, 9 - 7, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(b[2:], v)
	return b
}

func country(iso string) []byte {
	b := append(mapOf(1), str("country")...)
	b = append(b, mapOf(1)...)
	b = append(b, str("iso_code")...)
	return append(b, str(iso)...)
}

// Build makes a database of the type given, built at the epoch given,
// placing each IPv4 prefix in its country.
func Build(databaseType string, buildEpoch uint64, countries map[string]string) []byte {
	root := &node{}
	var records [][]byte
	prefixes := make([]string, 0, len(countries))
	for p := range countries {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	for _, p := range prefixes {
		pf := netip.MustParsePrefix(p)
		a := pf.Addr().As4()
		n := root
		for i := 0; i < pf.Bits(); i++ {
			bit := a[i/8] >> (7 - i%8) & 1
			if n.child[bit] == nil {
				n.child[bit] = &node{}
			}
			n = n.child[bit]
		}
		records = append(records, country(countries[p]))
		n.data = len(records)
	}
	var inner []*node
	index := map[*node]int{}
	for q := []*node{root}; len(q) > 0; q = q[1:] {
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
			v := count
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
	meta := mapOf(9)
	for _, kv := range [][2][]byte{
		{str("node_count"), uint32Of(uint32(count))},
		{str("record_size"), uint16Of(24)},
		{str("ip_version"), uint16Of(4)},
		{str("database_type"), str(databaseType)},
		{str("languages"), append(arrayOf(1), str("en")...)},
		{str("binary_format_major_version"), uint16Of(2)},
		{str("binary_format_minor_version"), uint16Of(0)},
		{str("build_epoch"), uint64Of(buildEpoch)},
		{str("description"), append(mapOf(1), append(str("en"), str("test")...)...)},
	} {
		meta = append(meta, kv[0]...)
		meta = append(meta, kv[1]...)
	}
	out.Write(meta)
	return out.Bytes()
}
