package accounts

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 6238, appendix B, SHA-1: the 8-digit values, of which a 6-digit code
// is the last six.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for _, c := range []struct {
		unix int64
		want string
	}{{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"}, {1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"}} {
		got := totpCode(secret, totpStep(time.Unix(c.unix, 0)))
		if got != c.want[2:] {
			t.Errorf("T=%d: %s, want %s", c.unix, got, c.want[2:])
		}
	}
}

func TestTOTPMatchWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	at := totpStep(now)
	for d, ok := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		code := totpCode(secret, at+d)
		if got := matchCode(secret, code, now); (got == at+d) != ok || (!ok && got != -1) {
			t.Errorf("step %+d: %d", d, got)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 12345", "١٢٣٤٥٦"} {
		if matchCode(secret, bad, now) != -1 {
			t.Errorf("%q matched", bad)
		}
	}
}

func TestTOTPSeal(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, 32)
	k, err := NewTOTPKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("a secret of twenty b")
	sealed, err := k.seal(secret, "alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("the secret is in the sealed bytes")
	}
	if got, err := k.open(sealed, "alice", "secret"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("roundtrip: %q %v", got, err)
	}
	// Moved to another account, or from a waiting set-up to the secret in
	// use, it does not open: the account and the use are in the AAD.
	for _, c := range []struct{ name, use string }{{"bob", "secret"}, {"alice", "pending"}} {
		if _, err := k.open(sealed, c.name, c.use); !errors.Is(err, ErrTOTPUnavailable) {
			t.Errorf("%v: %v", c, err)
		}
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := k.open(bad, "alice", "secret"); err == nil {
			t.Fatalf("byte %d changed and opened", i)
		}
	}
	if _, err := k.open(sealed[:10], "alice", "secret"); err == nil {
		t.Error("short opened")
	}
	other, _ := NewTOTPKey(bytes.Repeat([]byte{8}, 32))
	if _, err := other.open(sealed, "alice", "secret"); !errors.Is(err, ErrTOTPUnavailable) {
		t.Errorf("another key: %v", err)
	}
	again, _ := k.seal(secret, "alice", "secret")
	if bytes.Equal(again, sealed) {
		t.Error("the nonce is not fresh")
	}
}

func TestLoadTOTPKey(t *testing.T) {
	dir := t.TempDir()
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + "\n"
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadTOTPKey(write("ok", good, 0o600)); err != nil {
		t.Errorf("0600: %v", err)
	}
	// A Secret mounted with a group, as Kubernetes does with fsGroup.
	if _, err := LoadTOTPKey(write("group", good, 0o440)); err != nil {
		t.Errorf("0440: %v", err)
	}
	for name, c := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"world":  {good, 0o644},
		"gwrite": {good, 0o660},
		"short":  {base64.StdEncoding.EncodeToString(make([]byte, 16)), 0o600},
		"junk":   {"not base64 at all!", 0o600},
		"large":  {strings.Repeat("A", 2000), 0o600},
	} {
		if _, err := LoadTOTPKey(write(name, c.body, c.mode)); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
	if _, err := LoadTOTPKey(filepath.Join(dir, "none")); err == nil {
		t.Error("missing loaded")
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTOTPKey(filepath.Join(dir, "d")); err == nil {
		t.Error("a directory loaded")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, sums, err := newRecoveryCodes("alice")
	if err != nil || len(codes) != recoveryCodes || len(sums) != recoveryCodes {
		t.Fatal(codes, err)
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 || seen[c] {
			t.Fatalf("%q", c)
		}
		seen[c] = true
		n, ok := normalRecovery(strings.ToUpper(strings.ReplaceAll(c, "-", " ")))
		if !ok || !bytes.Equal(recoveryDigest("alice", n), sums[i]) {
			t.Errorf("%q does not come back to its digest", c)
		}
		if bytes.Equal(recoveryDigest("bob", n), sums[i]) {
			t.Error("the digest does not hold the account")
		}
	}
	for _, bad := range []string{"", "abcd", strings.Repeat("a", 17), "abcd-efgh-ijkl-mn01", strings.Repeat("a", 100)} {
		if _, ok := normalRecovery(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	u, err := url.Parse(otpauthURI("ali ce", []byte("12345678901234567890")))
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		t.Fatal(u, err)
	}
	q := u.Query()
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "MXWAF" || q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" {
		t.Errorf("%v", q)
	}
	if u.Path != "/MXWAF:ali ce" {
		t.Errorf("label %q", u.Path)
	}
}

func TestPasswordMinimum(t *testing.T) {
	p := "a long enough passphrase"
	if err := CheckPasswordMin("alice", p, 12); err != nil {
		t.Error(err)
	}
	err := CheckPasswordMin("alice", p, 30)
	if !errors.Is(err, ErrWeakPassword) || !strings.Contains(err.Error(), "30 to") {
		t.Errorf("30: %v", err)
	}
	// Down to the floor when set so, never below it, whatever is asked.
	if err := CheckPasswordMin("alice", "Qz7kR2pXv9", 10); err != nil {
		t.Errorf("10 at 10: %v", err)
	}
	if err := CheckPasswordMin("alice", "Qz7kR2pXv9", 12); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("10 at 12: %v", err)
	}
	err = CheckPasswordMin("alice", "Qz7kR2pXv", 4)
	if !errors.Is(err, ErrWeakPassword) || !strings.Contains(err.Error(), "10 to") {
		t.Errorf("9 below the floor: %v", err)
	}
	if got := sane(Limits{MinPassword: 4}).MinPassword; got != MinPassword {
		t.Errorf("sane 4: %d", got)
	}
	if got := sane(Limits{MinPassword: PasswordFloor}).MinPassword; got != PasswordFloor {
		t.Errorf("sane 10: %d", got)
	}
	if got := sane(Limits{}).MinPassword; got != MinPassword {
		t.Errorf("sane unset: %d", got)
	}
	// What the command line and the first administrator hold to stays 12.
	if err := CheckPassword("alice", "Qz7kR2pXv9t"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("11 by default: %v", err)
	}
}
