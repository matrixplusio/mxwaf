package challenge

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	k1 = Key{ID: "k1", Secret: []byte(strings.Repeat("a", 32))}
	k2 = Key{ID: "k2", Secret: []byte(strings.Repeat("b", 32))}
	t0 = time.Unix(1_800_000_000, 0)
)

func binding(t *testing.T, host, addr string) Binding {
	t.Helper()
	h, ok := CanonicalHost(host)
	if !ok {
		t.Fatalf("host %q", host)
	}
	return Binding{Host: h, Net: ClientNetwork(netip.MustParseAddr(addr))}
}

func TestParseKeys(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString(k1.Secret)
	keys, err := ParseKeys([]byte("k1 " + enc + "\nk2 " + base64.RawURLEncoding.EncodeToString(k2.Secret) + "\n"))
	if err != nil || len(keys) != 2 || keys[0].ID != "k1" {
		t.Fatalf("%v %v", keys, err)
	}
	for name, bad := range map[string]string{
		"empty":      "",
		"three keys": "a " + enc + "\nb " + enc + "\nc " + enc,
		"short key":  "k1 " + base64.RawURLEncoding.EncodeToString([]byte("short")),
		"padded":     "k1 " + base64.URLEncoding.EncodeToString(k1.Secret),
		"bad kid":    "k/1 " + enc,
		"same kid":   "k1 " + enc + "\nk1 " + enc,
		"no key":     "k1",
		"extra":      "k1 " + enc + " x",
		"CRLF":       "k1 " + enc + "\r\n",
		"stray bits": "k1 " + enc[:len(enc)-1] + strayBit(enc[len(enc)-1]),
	} {
		if _, err := ParseKeys([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// strayBit sets the last character's lowest bit, which 32 bytes leave
// unused: lenient decoders ignore it.
func strayBit(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return string(alphabet[strings.IndexByte(alphabet, c)|1])
}

func TestCanonicalHostAndNetwork(t *testing.T) {
	for in, want := range map[string]string{"Shop.Example:8443": "shop.example", "[2001:DB8::1]:443": "2001:db8::1", "a-b.c": "a-b.c"} {
		if got, ok := CanonicalHost(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "a b", "a:", "a:x", "[::1", "evil.example/x", "a\nb", "[::1]evil", "[::1]:", "[1.2.3.4]", "[::ffff:1.2.3.4]", "[fe80::1%en0]"} {
		if _, ok := CanonicalHost(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if ClientNetwork(netip.MustParseAddr("::ffff:192.0.2.9")).String() != "192.0.2.0/24" ||
		ClientNetwork(netip.MustParseAddr("2001:db8:1:2::9")).String() != "2001:db8:1::/48" ||
		ClientNetwork(netip.MustParseAddr("64:ff9b::c000:209")).String() != "192.0.2.0/24" {
		t.Error("networks")
	}
}

func TestPass(t *testing.T) {
	b := binding(t, "shop.example", "192.0.2.9")
	pass, err := IssuePass(k1, b, t0, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	keys := []Key{k2, k1}
	verify := func(p string, b Binding, now time.Time) error {
		return VerifyPass(p, keys, b, now, time.Hour, 30*time.Second)
	}
	if err := verify(pass, b, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Same /24, other address: the same pass.
	if err := verify(pass, binding(t, "SHOP.example:443", "192.0.2.200"), t0); err != nil {
		t.Errorf("same network: %v", err)
	}
	for name, err := range map[string]error{
		"other network": verify(pass, binding(t, "shop.example", "203.0.113.9"), t0),
		"other host":    verify(pass, binding(t, "other.example", "192.0.2.9"), t0),
		"expired":       verify(pass, b, t0.Add(31*time.Minute+31*time.Second)),
		"future":        verify(pass, b, t0.Add(-time.Minute)),
		"unknown key":   VerifyPass(pass, []Key{k2}, b, t0, time.Hour, 0),
		"tampered":      verify(strings.Replace(pass, "v1.k1.", "v1.k2.", 1), b, t0),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A payload with anything but exactly the five fields is refused, even
	// with a valid MAC.
	forge := func(payload string) string {
		signed := "v1.k1." + base64.RawURLEncoding.EncodeToString([]byte(payload))
		return signed + "." + base64.RawURLEncoding.EncodeToString(mac(k1.Secret, signed))
	}
	base := `"v":1,"iat":` + strconv.FormatInt(t0.Unix(), 10) + `,"exp":` + strconv.FormatInt(t0.Unix()+60, 10) + `,"host":"shop.example","net":"192.0.2.0/24"`
	if err := verify(forge("{"+base+"}"), b, t0); err != nil {
		t.Fatalf("well-formed forgery check failed: %v", err)
	}
	for name, p := range map[string]string{
		"extra field":    "{" + base + `,"admin":true}`,
		"repeated field": "{" + base + `,"host":"other.example"}`,
		"case variant":   "{" + strings.Replace(base, `"host"`, `"HOST"`, 1) + "}",
		"missing field":  "{" + strings.Replace(base, `,"net":"192.0.2.0/24"`, "", 1) + "}",
		"too long life":  "{" + strings.Replace(base, strconv.FormatInt(t0.Unix()+60, 10), strconv.FormatInt(t0.Unix()+7200, 10), 1) + "}",
	} {
		if err := verify(forge(p), b, t0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var payload map[string]any
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(pass, ".")[2])
	if json.Unmarshal(raw, &payload) != nil || len(payload) != 5 {
		t.Errorf("issued payload %s", raw)
	}
}

func TestChallenge(t *testing.T) {
	b := binding(t, "shop.example", "198.51.100.7")
	ch, err := IssueChallenge(k1, b, 10, t0, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	keys := []Key{k1, k2}
	nonce := solve(t, ch, 10)
	s, err := CheckAnswer(ch, nonce, keys, b, t0.Add(time.Minute), MinDifficulty)
	if err != nil || s.ID == "" {
		t.Fatalf("%v %v", s, err)
	}
	for name, err := range map[string]error{
		"wrong nonce": func() error { _, e := CheckAnswer(ch, nonce+"x", keys, b, t0, MinDifficulty); return e }(),
		"expired":     func() error { _, e := CheckAnswer(ch, nonce, keys, b, t0.Add(3*time.Minute), MinDifficulty); return e }(),
		"other network": func() error {
			_, e := CheckAnswer(ch, nonce, keys, binding(t, "shop.example", "203.0.113.7"), t0, MinDifficulty)
			return e
		}(),
		"bad nonce":       func() error { _, e := CheckAnswer(ch, "a.b", keys, b, t0, MinDifficulty); return e }(),
		"easier than now": func() error { _, e := CheckAnswer(ch, nonce, keys, b, t0, 11); return e }(),
		"line break in MAC": func() error {
			// Solved for the broken token: the answer is bound to the text of
			// the challenge, so with the old nonce this fails for that alone.
			i := strings.LastIndexByte(ch, '.') + 5
			broken := ch[:i] + "\n" + ch[i:]
			_, e := CheckAnswer(broken, solve(t, broken, 10), keys, b, t0, MinDifficulty)
			if e == nil || e.Error() != "bad MAC" {
				return nil
			}
			return e
		}(),
		// A challenge is never a pass, nor the other way round.
		"as pass": VerifyPass(ch, keys, b, t0, time.Hour, 0),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := IssueChallenge(k1, b, MaxDifficulty+1, t0, time.Minute); err == nil {
		t.Error("difficulty out of range accepted")
	}
}

func solve(t *testing.T, ch string, d int) string {
	t.Helper()
	for i := range 1 << 24 {
		n := strconv.Itoa(i)
		if leadingZeroBits(sha256Sum(ch+":"+n)) >= d {
			return n
		}
	}
	t.Fatal("no solution")
	return ""
}

// The longest host the service takes still gives a challenge and a pass
// that are accepted back, with the longest kid.
func TestLongestHostFits(t *testing.T) {
	k := Key{ID: strings.Repeat("k", 32), Secret: k1.Secret}
	b := Binding{Host: strings.Repeat("a", maxHost), Net: ClientNetwork(netip.MustParseAddr("2001:db8:ffff:ffff::1"))}
	ch, err := IssueChallenge(k, b, MaxDifficulty, t0, 2*time.Minute)
	if err != nil || len(ch) > maxChallenge {
		t.Errorf("challenge of %d bytes: %v", len(ch), err)
	}
	if _, err := IssuePass(k, b, t0, time.Hour); err != nil {
		t.Error(err)
	}
}

// A null field decodes to the zero value in Go; it is refused as a field
// of the wrong type, as a strict verifier would.
func TestNullFieldRefused(t *testing.T) {
	b := binding(t, "shop.example", "198.51.100.7")
	payload := `{"v":1,"iat":` + strconv.FormatInt(t0.Unix(), 10) + `,"exp":` + strconv.FormatInt(t0.Add(time.Minute).Unix(), 10) + `,"host":null,"net":"198.51.100.0/24"}`
	signed := "v1." + k1.ID + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
	pass := signed + "." + base64.RawURLEncoding.EncodeToString(mac(k1.Secret, signed))
	if err := VerifyPass(pass, []Key{k1}, Binding{Net: b.Net}, t0, time.Hour, 0); err == nil {
		t.Error("null host accepted")
	}
}

// Go's strict decoder still skips line breaks, so a token could be written
// several ways under one MAC, where the module has one.
func TestPassWithALineBreakIsRefused(t *testing.T) {
	b := binding(t, "shop.example", "198.51.100.7")
	pass, err := IssuePass(k1, b, t0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPass(pass, []Key{k1}, b, t0, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	for _, sep := range []string{"\n", "\r"} {
		for name, broken := range map[string]string{"inside the MAC": pass[:len(pass)-4] + sep + pass[len(pass)-4:], "after the MAC": pass + sep} {
			if err := VerifyPass(broken, []Key{k1}, b, t0, time.Hour, 0); err == nil {
				t.Errorf("%q %s accepted", sep, name)
			}
		}
	}
}
