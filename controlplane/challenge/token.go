// Package challenge is the challenge service of docs/design/challenge.md:
// it hands out proof-of-work challenges and, for a solved one, a pass the
// WAF module accepts in place of a challenge.
package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Key is one signing key.
type Key struct {
	ID     string
	Secret []byte
}

var b64Strict = base64.RawURLEncoding.Strict()

// decodeB64 refuses what the module's decoder refuses: stray trailing bits, and
// line breaks, which Go's strict mode still skips. Otherwise one MAC would
// stand for several spellings of a token, here and not there.
func decodeB64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("line break in base64")
	}
	return b64Strict.DecodeString(s)
}

var kidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// ParseKeys reads the key file: one "kid base64url(32 bytes)" per line,
// one or two lines, the current key first. Anything else is an error: a
// key file read wrongly would issue passes no gateway accepts.
func ParseKeys(data []byte) ([]Key, error) {
	var keys []Key
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		kid, enc, ok := strings.Cut(line, " ")
		// Strict decoding and no CR: the module reads the same file and must
		// not see other keys than this service.
		if !ok || strings.ContainsRune(line, '\r') || !kidPattern.MatchString(kid) || strings.Contains(enc, " ") {
			return nil, fmt.Errorf("key file line %d: expected \"kid base64url-key\"", i+1)
		}
		secret, err := decodeB64(enc)
		if err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("key file line %d: the key is not 32 bytes of unpadded base64url", i+1)
		}
		for _, k := range keys {
			if k.ID == kid {
				return nil, fmt.Errorf("key file line %d: kid %s is given twice", i+1, kid)
			}
		}
		keys = append(keys, Key{ID: kid, Secret: secret})
	}
	if len(keys) == 0 || len(keys) > 2 {
		return nil, errors.New("the key file holds one or two keys")
	}
	return keys, nil
}

// Binding is what a pass and a challenge are bound to.
type Binding struct {
	// Host is lower case without a port.
	Host string
	// Net is the client's network: IPv4 /24, IPv6 /48.
	Net netip.Prefix
}

// nat64 is the well-known NAT64 prefix (RFC 6052); an address in it is
// an IPv4 client seen through a translator.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// ClientNetwork groups a client address as the module does: IPv4 by /24,
// IPv6 by /48, with IPv4-mapped and NAT64 addresses taken as IPv4.
func ClientNetwork(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

// CanonicalHost is a Host header as passes carry it: lower case, without a
// port. It returns false for a value that is not a host name or address.
func CanonicalHost(h string) (string, bool) {
	h = strings.ToLower(h)
	if strings.HasPrefix(h, "[") {
		// Brackets hold an IPv6 address, followed by nothing or a port.
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return "", false
		}
		if rest := h[end+1:]; rest != "" && (rest[0] != ':' || len(rest) == 1 || strings.Trim(rest[1:], "0123456789") != "") {
			return "", false
		}
		a, err := netip.ParseAddr(h[1:end])
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return "", false
		}
		return a.String(), true
	}
	if host, port, ok := strings.Cut(h, ":"); ok {
		if port == "" || strings.Trim(port, "0123456789") != "" {
			return "", false
		}
		h = host
	}
	if h == "" || len(h) > 253 || strings.Trim(h, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return "", false
	}
	return h, true
}

const (
	passVersion      = "v1"
	challengeVersion = "c1"
	// MaxPass is the longest pass the module accepts.
	MaxPass = 512
)

// passPayload is exactly the five fields the module accepts.
type passPayload struct {
	V    int    `json:"v"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Host string `json:"host"`
	Net  string `json:"net"`
}

func mac(key []byte, signed string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signed))
	return m.Sum(nil)
}

// IssuePass makes a pass for b, valid for ttl from now.
func IssuePass(k Key, b Binding, now time.Time, ttl time.Duration) (string, error) {
	payload, err := json.Marshal(passPayload{V: 1, Iat: now.Unix(), Exp: now.Add(ttl).Unix(), Host: b.Host, Net: b.Net.String()})
	if err != nil {
		return "", err
	}
	signed := passVersion + "." + k.ID + "." + base64.RawURLEncoding.EncodeToString(payload)
	pass := signed + "." + base64.RawURLEncoding.EncodeToString(mac(k.Secret, signed))
	if len(pass) > MaxPass {
		return "", errors.New("the pass would be too long")
	}
	return pass, nil
}

// VerifyPass checks a pass as the module does, for tests and tools: the
// MAC first, then exactly the five payload fields, then the binding and
// the times. maxLifetime bounds exp - iat; skew is the clock skew allowed.
func VerifyPass(pass string, keys []Key, b Binding, now time.Time, maxLifetime, skew time.Duration) error {
	if len(pass) > MaxPass {
		return errors.New("too long")
	}
	parts := strings.Split(pass, ".")
	if len(parts) != 4 || parts[0] != passVersion {
		return errors.New("not a pass")
	}
	key, ok := findKey(keys, parts[1])
	if !ok {
		return errors.New("unknown key")
	}
	sig, err := decodeB64(parts[3])
	if err != nil || !hmac.Equal(sig, mac(key.Secret, strings.Join(parts[:3], "."))) {
		return errors.New("bad MAC")
	}
	raw, err := decodeB64(parts[2])
	if err != nil {
		return errors.New("bad payload")
	}
	var p passPayload
	if err := strictFields(raw, []string{"v", "iat", "exp", "host", "net"}, &p); err != nil || p.V != 1 {
		return errors.New("bad payload")
	}
	switch {
	case p.Exp-p.Iat > int64(maxLifetime/time.Second) || p.Exp < p.Iat:
		return errors.New("lifetime too long")
	case now.Unix() > p.Exp+int64(skew/time.Second):
		return errors.New("expired")
	case p.Iat > now.Unix()+int64(skew/time.Second):
		return errors.New("issued in the future")
	case p.Host != b.Host || p.Net != b.Net.String():
		return errors.New("bound to another host or network")
	}
	return nil
}

func findKey(keys []Key, kid string) (Key, bool) {
	for _, k := range keys {
		if k.ID == kid {
			return k, true
		}
	}
	return Key{}, false
}

// strictFields decodes a JSON object whose fields are exactly names,
// spelt exactly (Go's decoder would take "HOST" for "host"), none repeated.
func strictFields(raw []byte, names []string, into any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != len(names) {
		return errors.New("fields")
	}
	for _, n := range names {
		// null would decode to the zero value: a field of the wrong type.
		if v, ok := m[n]; !ok || string(bytes.TrimSpace(v)) == "null" {
			return errors.New("fields")
		}
	}
	n := len(names)
	// A repeated key collapses in the map; counting keys in the text
	// catches it.
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return err
	}
	seen := 0
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		seen++
	}
	if seen != n {
		return errors.New("repeated field")
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	return strict.Decode(into)
}
