package accounts

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
)

// Two-step verification with time-based one-time codes (RFC 6238): HMAC-SHA1,
// six digits, 30-second steps, a step either side accepted for clocks that
// drift. Each account's secret is kept sealed with AES-256-GCM under a key
// from a file the database does not hold: whoever reads the database alone
// cannot make codes.

const (
	totpSecretLen = 20
	totpPeriod    = 30
	totpDigits    = 6
	// totpSkew is the steps accepted either side of now.
	totpSkew = 1
	// totpIssuer names the installation in authenticator apps.
	totpIssuer = "MXWAF"
	// enrollFor bounds how long a secret shown for setting up waits for
	// its first code.
	enrollFor = 10 * time.Minute
	// secondStepFor bounds how long a right password waits for its code.
	secondStepFor = 5 * time.Minute
	// maxSecondSteps bounds the second steps one account has pending; a
	// sign-in past it drops the oldest.
	maxSecondSteps = 5
	// MaxSecondStepFailures is the wrong codes in a row, from any source,
	// after which the account's second step is suspended (review H-1): the
	// per-source lock alone lets many sources guess at once.
	MaxSecondStepFailures = 10
	// MaxSecondStepSuspension bounds a suspension, which doubles each time
	// it comes again: 900 s at first is a day by the eighth.
	MaxSecondStepSuspension = 24 * time.Hour
	// recoveryCodes is how many single-use codes setting up gives.
	recoveryCodes = 10
	// recoveryLen is a recovery code's length in base32 characters, 80
	// bits: hashed with SHA-256 they cannot be guessed back.
	recoveryLen = 16
)

var (
	// ErrTOTPUnavailable is two-step verification asked for where it
	// cannot be done: no key file, one that does not read, or a secret it
	// does not open.
	ErrTOTPUnavailable = errors.New("two-step verification is unavailable: its key file is missing, does not read, or is not the one the secrets were sealed with")
	// ErrTOTPRequiredUnavailable is a sign-in refused because every
	// account must use two-step verification and it cannot be done here.
	ErrTOTPRequiredUnavailable = errors.New("two-step verification is required for every account and is unavailable here")
	// ErrTOTPEnabled is setting up two-step verification for an account
	// that has it.
	ErrTOTPEnabled = errors.New("two-step verification is already on for this account")
	// ErrTOTPNotEnabled is turning off what is not on.
	ErrTOTPNotEnabled = errors.New("two-step verification is not on for this account")
	// ErrTOTPRequired refuses turning off two-step verification while
	// every account must use it.
	ErrTOTPRequired = errors.New("two-step verification is required for every account: it cannot be turned off")
	// ErrNoEnrollment is a confirmation without a secret set up, or one
	// past its time.
	ErrNoEnrollment = errors.New("no two-step set-up is waiting, or it expired: start again")
	// ErrWrongCode is a code that is not the current one.
	ErrWrongCode = errors.New("the code is not the current one")
	// ErrNoTwoStep is a store without two-step verification (the single
	// account of file mode).
	ErrNoTwoStep = errors.New("two-step verification needs the account database")
)

// SecondStepRequired is a sign-in whose password was right, for an account
// with two-step verification: no session yet, a short-lived token to send
// the code with (SecondStep). It is not a failure.
type SecondStepRequired struct {
	Token   string
	Expires time.Time
}

func (s *SecondStepRequired) Error() string { return "a second step is required" }

// SecondStepSuspended refuses an account's second step, from every source,
// until Until: MaxSecondStepFailures wrong codes in a row. Only who knows
// the password gets this far, so it does not let others lock the account;
// a right code after Until, or an administrator's unlock or reset, clears
// the count.
type SecondStepSuspended struct{ Until time.Time }

func (s *SecondStepSuspended) Error() string {
	return "too many wrong codes in a row: this account's second step is suspended"
}

// TOTPKey seals the accounts' secrets.
type TOTPKey struct{ aead cipher.AEAD }

// maxKeyFile bounds what is read of a key file.
const maxKeyFile = 1024

// LoadTOTPKey reads a key file: 32 bytes, written in standard base64 (as
// `openssl rand -base64 32` writes them). It must be a regular file that
// nobody but its owner and group can read, and only its owner write.
func LoadTOTPKey(path string) (*TOTPKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the two-step key file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("the two-step key file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("the two-step key file %s must be a regular file, readable by its owner and group alone and written by its owner alone", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("the two-step key file: %w", err)
	}
	if len(b) > maxKeyFile {
		return nil, errors.New("the two-step key file is too large: 32 bytes in base64 are expected")
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("the two-step key file does not hold 32 bytes in base64")
	}
	return NewTOTPKey(raw)
}

// NewTOTPKey makes a key from 32 bytes.
func NewTOTPKey(raw []byte) (*TOTPKey, error) {
	if len(raw) != 32 {
		return nil, errors.New("a two-step key is 32 bytes")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &TOTPKey{aead: aead}, nil
}

// sealVersion leads every sealed secret, so that another sealing can be
// told apart later.
const sealVersion = 1

// aad binds a sealed secret to its account and use: one copied to another
// row, or from pending to set up, does not open.
func aad(name, use string) []byte { return []byte("mxwaf-totp-v1\x00" + use + "\x00" + name) }

func (k *TOTPKey) seal(secret []byte, name, use string) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{sealVersion}, nonce...)
	return k.aead.Seal(out, nonce, secret, aad(name, use)), nil
}

func (k *TOTPKey) open(sealed []byte, name, use string) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(sealed) < 1+n+k.aead.Overhead() || sealed[0] != sealVersion {
		return nil, ErrTOTPUnavailable
	}
	out, err := k.aead.Open(nil, sealed[1:1+n], sealed[1+n:], aad(name, use))
	if err != nil {
		return nil, ErrTOTPUnavailable
	}
	return out, nil
}

// totpCode is the code of a step (RFC 4226 section 5.3, with the step as
// the counter, RFC 6238 section 4).
func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// matchCode returns the step code is for, within totpSkew of now, or -1.
// Every step is compared, in constant time, whichever matches.
func matchCode(secret []byte, code string, now time.Time) int64 {
	if len(code) != totpDigits || strings.Trim(code, "0123456789") != "" {
		return -1
	}
	at := totpStep(now)
	found := int64(-1)
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, at+d)), []byte(code)) == 1 {
			found = at + d
		}
	}
	return found
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// otpauthURI is what authenticator apps read from a QR code
// (the de facto Key URI Format).
func otpauthURI(name string, secret []byte) string {
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(secret))
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + url.PathEscape(totpIssuer+":"+name) + "?" + q.Encode()
}

// newRecoveryCodes makes the codes shown once and the digests kept.
func newRecoveryCodes(name string) ([]string, [][]byte, error) {
	codes := make([]string, recoveryCodes)
	sums := make([][]byte, recoveryCodes)
	for i := range codes {
		var b [recoveryLen * 5 / 8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, nil, err
		}
		c := strings.ToLower(b32.EncodeToString(b[:]))
		codes[i] = c[0:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:16]
		sums[i] = recoveryDigest(name, c)
	}
	return codes, sums, nil
}

// normalRecovery is a recovery code as typed with its dashes and spaces
// dropped, lower case; false when it cannot be one.
func normalRecovery(code string) (string, bool) {
	if len(code) > 64 {
		return "", false
	}
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(c) != recoveryLen || strings.Trim(c, "abcdefghijklmnopqrstuvwxyz234567") != "" {
		return "", false
	}
	return c, true
}

func recoveryDigest(name, normal string) []byte {
	sum := sha256.Sum256([]byte("mxwaf-recovery-v1\x00" + name + "\x00" + normal))
	return sum[:]
}

// newToken returns a second step's token and the digest kept of it.
func newToken() (string, []byte, error) { return newSessionID() }
