package accounts

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The parameters of new hashes: OWASP's first argon2id choice. Memory is
// what a sign-in costs, so it is kept modest and bounded by hashGate.
const (
	argonMemory  = 19 * 1024 // KiB
	argonTime    = 2
	argonThreads = 1
	argonKey     = 32
	argonSalt    = 16
)

// What a stored hash may ask for. A row written by something else must not
// be able to make one sign-in take the process's memory or minutes.
const (
	maxArgonMemory  = 64 * 1024
	maxArgonTime    = 10
	maxArgonThreads = 4
)

// MinPassword and MaxPassword bound a password, in bytes.
const (
	MinPassword = 12
	MaxPassword = 1024
)

// hashesAtOnce bounds the hashes under way, and with them the memory that
// a burst of sign-ins can take: each holds argonMemory.
const hashesAtOnce = 4

// maxHashWaiting bounds the requests waiting for a hash: past it a sign-in
// is turned away at once (ErrBusy) instead of queuing without end.
const maxHashWaiting = 32

var (
	hashGate    = make(chan struct{}, hashesAtOnce)
	hashWaiting atomic.Int32
)

// ErrBusy is a sign-in turned away because too many are under way.
var ErrBusy = errors.New("too many sign-ins under way")

// ErrWeakPassword is a new password the policy does not accept.
var ErrWeakPassword = errors.New("the password must be 12 to 1024 bytes of valid UTF-8, must not contain the account's or the product's name, " +
	"and must not be a common word, a keyboard or alphabet run, or a repeat dressed up with digits and symbols")

// CheckPassword applies the policy to a new password.
func CheckPassword(name, password string) error {
	if len(password) < MinPassword || len(password) > MaxPassword || !utf8.ValidString(password) || weak(name, password) {
		return ErrWeakPassword
	}
	return nil
}

// ErrFirstPassword is a first administrator's password that cannot be one
// at all.
var ErrFirstPassword = errors.New("the password must be 12 to 1024 bytes of valid UTF-8")

// CheckFirstPassword applies only the length and encoding to the first
// administrator's password, which comes from a Secret and must be changed
// at the first sign-in, where the pattern rules apply: a generated or
// supplied one that happens to match them must not keep the control plane
// from starting. weak says it does match them, for a warning.
func CheckFirstPassword(password string) (weak bool, err error) {
	if len(password) < MinPassword || len(password) > MaxPassword || !utf8.ValidString(password) {
		return false, ErrFirstPassword
	}
	return CheckPassword("admin", password) != nil, nil
}

// commonWords are what weak passwords are made of, written for this rule
// rather than taken from a published list: a word here with only digits
// and symbols around it, or spelt with them, is refused.
var commonWords = map[string]bool{
	"password": true, "passwort": true, "passwd": true, "pass": true, "admin": true, "administrator": true,
	"root": true, "user": true, "guest": true, "test": true, "tester": true, "demo": true, "default": true,
	"changeme": true, "letmein": true, "welcome": true, "login": true, "logon": true, "secret": true,
	"master": true, "manager": true, "system": true, "server": true, "service": true, "security": true,
	"firewall": true, "gateway": true, "network": true, "internet": true, "computer": true, "access": true,
	"iloveyou": true, "love": true, "dragon": true, "monkey": true, "sunshine": true, "princess": true,
	"football": true, "baseball": true, "superman": true, "batman": true, "shadow": true, "hello": true,
	"trustno": true, "whatever": true, "freedom": true, "qwerty": true, "qwertz": true, "azerty": true,
	"qwertyuiop": true, "asdf": true, "asdfgh": true, "asdfghjkl": true, "zxcv": true, "zxcvbn": true,
	"zxcvbnm": true, "qazwsx": true, "qazwsxedc": true, "qazwsxedcrfv": true, "qweasd": true, "qweasdzxc": true, "abc": true, "abcd": true,
	"company": true, "office": true, "summer": true, "winter": true, "spring": true, "autumn": true,
}

// leet maps the stand-ins people put in words back to the letters.
var leet = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "8", "b", "@", "a", "$", "s", "!", "i", "|", "l")

// weak applies the pattern rules of docs/design/ui-accounts.md: the
// account's or the product's name anywhere; a word of commonWords, a run
// or a repeat as all the letters there are; or very few distinct
// characters. Letters are compared in lower case and with stand-ins read
// back.
func weak(name, password string) bool {
	lower := strings.ToLower(password)
	read := leet.Replace(lower)
	for _, n := range []string{strings.ToLower(name), "mxwaf"} {
		if len(n) >= 3 && (strings.Contains(lower, n) || strings.Contains(read, n)) {
			return true
		}
	}
	if distinct(lower) < 5 {
		return true
	}
	letters := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r > utf8.RuneSelf {
				return r
			}
			return -1
		}, s)
	}
	// The letters once digits and symbols are dropped: "P@ssw0rd!2024"
	// reads "password", "Admin123456!" reads "admin". Stand-ins are read
	// back only between letters, so that "2024" after a word stays digits.
	isLetter := func(r rune) bool { return r >= 'a' && r <= 'z' || r > utf8.RuneSelf }
	trimmed := strings.TrimFunc(lower, func(r rune) bool { return !isLetter(r) })
	if letters(lower) == "" {
		// Digits and symbols only: refused when they are a run or a repeat.
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, lower)
		return run(digits) || repeats(digits)
	}
	// Read with stand-ins and as typed: "1qaz2wsx3edc" is a keyboard walk
	// whose 3 is a digit, not an e.
	for _, core := range []string{letters(leet.Replace(trimmed)), letters(trimmed)} {
		if commonWords[core] || commonWords[repeatUnit(core)] || (len(core) >= 3 && run(core)) || repeats(core) {
			return true
		}
	}
	return false
}

func distinct(s string) int {
	seen := map[rune]bool{}
	for _, r := range s {
		seen[r] = true
	}
	return len(seen)
}

// run says whether s steps by one up or down all along, digits wrapping 9 to
// 0: "123456789012", "abcdef", "987654".
func run(s string) bool {
	if len(s) < 3 {
		return false
	}
	step := func(a, b byte) int {
		d := int(b) - int(a)
		if a >= '0' && a <= '9' && b >= '0' && b <= '9' {
			switch d {
			case -9:
				return 1
			case 9:
				return -1
			}
		}
		return d
	}
	d := step(s[0], s[1])
	if d != 1 && d != -1 {
		return false
	}
	for i := 1; i+1 < len(s); i++ {
		if step(s[i], s[i+1]) != d {
			return false
		}
	}
	return true
}

// repeatUnit is the shortest unit s is made of, or s.
func repeatUnit(s string) string {
	for n := 1; n <= len(s)/2; n++ {
		if len(s)%n == 0 && strings.Repeat(s[:n], len(s)/n) == s {
			return s[:n]
		}
	}
	return s
}

func repeats(s string) bool { return s != "" && len(repeatUnit(s)) < len(s) }

func enterGate(ctx context.Context) error {
	if hashWaiting.Add(1) > maxHashWaiting {
		hashWaiting.Add(-1)
		return ErrBusy
	}
	defer hashWaiting.Add(-1)
	select {
	case hashGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func leaveGate() { <-hashGate }

// hashPassword returns a PHC string for the password.
func hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, argonSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := enterGate(ctx); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKey)
	leaveGate()
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// dummyHash is checked against when there is no account, so that the time
// taken does not say whether one exists.
var dummyHash = func() string {
	h, err := hashPassword(context.Background(), "no account has this password, it is never stored")
	if err != nil {
		panic(err)
	}
	return h
}()

type phc struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

var errBadHash = errors.New("a stored password hash does not parse")

func parseHash(s string) (phc, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return phc{}, errBadHash
	}
	var p phc
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return phc{}, errBadHash
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.time = uint32(n)
		case "p":
			if n > 255 {
				return phc{}, errBadHash
			}
			p.threads = uint8(n)
		default:
			return phc{}, errBadHash
		}
	}
	if p.memory < 8*uint32(max(p.threads, 1)) || p.memory > maxArgonMemory || p.time < 1 || p.time > maxArgonTime ||
		p.threads < 1 || p.threads > maxArgonThreads {
		return phc{}, errBadHash
	}
	var err error
	b64 := base64.RawStdEncoding
	if p.salt, err = b64.DecodeString(parts[4]); err != nil || len(p.salt) < 8 || len(p.salt) > 64 {
		return phc{}, errBadHash
	}
	if p.key, err = b64.DecodeString(parts[5]); err != nil || len(p.key) < 16 || len(p.key) > 64 {
		return phc{}, errBadHash
	}
	return p, nil
}

// verifyPassword says whether password matches the stored hash. A hash that
// does not parse matches nothing.
func verifyPassword(ctx context.Context, stored, password string) (bool, error) {
	p, err := parseHash(stored)
	if err != nil {
		// Still one hash's time, as for a missing account.
		p, _ = parseHash(dummyHash)
		if err := enterGate(ctx); err != nil {
			return false, err
		}
		argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
		leaveGate()
		return false, errBadHash
	}
	if err := enterGate(ctx); err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
	leaveGate()
	return subtle.ConstantTimeCompare(got, p.key) == 1, nil
}
