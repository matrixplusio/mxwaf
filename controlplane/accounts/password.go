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
	"unicode"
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

// MinPassword and MaxPassword bound a password, in bytes. MinPassword is
// the built-in shortest, and what the command line and the first
// administrator's password hold to; the sign-in rules (section 6c of
// docs/design/ui-accounts.md) may set it down to PasswordFloor, which an
// administrator does as a loosening, with a reason.
const (
	MinPassword   = 12
	PasswordFloor = 10
	MaxPassword   = 1024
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

// The rule a refused password broke, so that its owner is told which
// (walk 2026-12-21: one sentence listing every rule left them guessing).
// It is their own new password: naming the rule tells no one else anything.
const (
	WeakLength        = "length"
	WeakEncoding      = "encoding"
	WeakAccountName   = "account-name"
	WeakProductName   = "product-name"
	WeakCharClasses   = "char-classes"
	WeakFewCharacters = "few-characters"
	WeakCommonWord    = "common-word"
	WeakRun           = "run"
	WeakRepeat        = "repeat"
	WeakKeyboard      = "keyboard"
)

// weakPassword is ErrWeakPassword with the rule it broke and the shortest
// length in force, which its text gives.
type weakPassword struct {
	min     int
	reason  string
	classes int
}

func (w weakPassword) Error() string {
	return strings.Replace(ErrWeakPassword.Error(), "12 to", strconv.Itoa(w.min)+" to", 1) + " (" + w.reason + ")"
}

func (w weakPassword) Is(target error) bool { return target == ErrWeakPassword }

// WeakReason is the rule a refused password broke and the shortest length
// in force, or "" when err is not a refused password.
func WeakReason(err error) (reason string, min int) {
	var w weakPassword
	if errors.As(err, &w) {
		return w.reason, w.min
	}
	return "", 0
}

// RefusedClasses is the kinds of character asked for when err is a password
// refused for having too few of them, else 0.
func RefusedClasses(err error) int {
	var w weakPassword
	if errors.As(err, &w) && w.reason == WeakCharClasses {
		return w.classes
	}
	return 0
}

// PasswordRules are what a new password is held to (section 6c of
// docs/design/ui-accounts.md). The zero value of AllowWeak and Classes is
// the strict built-in rule, so a rule not set loosens nothing.
type PasswordRules struct {
	// Min is the shortest, in bytes; below PasswordFloor counts as that.
	Min int
	// AllowWeak turns off the pattern rules (common words, runs, repeats,
	// keyboard walks, few different characters). The length, the account's
	// and the product's name, and the current password still count.
	AllowWeak bool
	// Classes is how many kinds of character are asked for, of lower-case,
	// upper-case, digits and anything else; 0 asks for none, past 4 is 4.
	Classes int
}

// CheckPassword applies the policy to a new password, at the built-in
// shortest length.
func CheckPassword(name, password string) error { return CheckPasswordMin(name, password, MinPassword) }

// CheckPasswordMin applies the built-in policy with min bytes the shortest.
func CheckPasswordMin(name, password string, min int) error {
	return CheckPasswordRules(name, password, PasswordRules{Min: min})
}

// CheckPasswordRules applies r to a new password; the error names the first
// rule broken (WeakReason).
func CheckPasswordRules(name, password string, r PasswordRules) error {
	shortest := max(r.Min, PasswordFloor)
	// Past the range is all four, as Limits keeps it: never fewer.
	classes := r.Classes
	if classes < 0 || classes > 4 {
		classes = 4
	}
	reason := ""
	switch {
	case len(password) < shortest || len(password) > MaxPassword:
		reason = WeakLength
	case !utf8.ValidString(password):
		reason = WeakEncoding
	default:
		reason = weakName(name, password)
		if reason == "" && charClasses(password) < classes {
			reason = WeakCharClasses
		}
		if reason == "" && !r.AllowWeak {
			reason = weakShape(password)
		}
	}
	if reason != "" {
		return weakPassword{min: shortest, reason: reason, classes: classes}
	}
	return nil
}

// charClasses counts the kinds of character in s: lower-case a-z,
// upper-case A-Z, digits, and anything else that shows (symbols, the space,
// other scripts), which is how the setting describes them. Characters that
// do not show, control and format characters and spaces other than the
// plain one, count as none (review L-2): a zero-width space must not make
// up a kind the administrator who asked for symbols cannot see.
func charClasses(s string) int {
	var lower, upper, digit, other bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case r == ' ':
			other = true
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || r == utf8.RuneError:
		default:
			other = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	return n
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
// characters. It returns the rule broken, or "". Letters are compared in
// lower case and with stand-ins read back.
func weak(name, password string) string {
	if r := weakName(name, password); r != "" {
		return r
	}
	return weakShape(password)
}

// weakName is the name a password contains, read as typed and with
// stand-ins: the rule that stays when the pattern rules are off.
func weakName(name, password string) string {
	lower := strings.ToLower(password)
	read := leet.Replace(lower)
	for _, n := range []struct{ name, reason string }{{strings.ToLower(name), WeakAccountName}, {"mxwaf", WeakProductName}} {
		if len(n.name) >= 3 && (strings.Contains(lower, n.name) || strings.Contains(read, n.name)) {
			return n.reason
		}
	}
	return ""
}

// weakShape is the pattern rule a password breaks, "" for none.
func weakShape(password string) string {
	lower := strings.ToLower(password)
	if distinct(lower) < 5 {
		return WeakFewCharacters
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
		switch {
		case run(digits):
			return WeakRun
		case repeats(digits):
			return WeakRepeat
		}
		return ""
	}
	// Read with stand-ins and as typed: "1qaz2wsx3edc" is a keyboard walk
	// whose 3 is a digit, not an e.
	// The shape is named before the word list: "abc" and "qazwsxedc" sit on
	// the list too, yet "ABCabc-123@" reads as a repeat and "1qaz2wsx3edc"
	// as a keyboard walk to the person choosing the password.
	cores := []string{letters(leet.Replace(trimmed)), letters(trimmed)}
	for _, core := range cores {
		switch {
		case len(core) >= 3 && run(core):
			return WeakRun
		case repeats(core):
			return WeakRepeat
		case keyboardWalk(core):
			return WeakKeyboard
		}
	}
	for _, core := range cores {
		if commonWords[core] || commonWords[repeatUnit(core)] {
			return WeakCommonWord
		}
	}
	return ""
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

// keyLines are the QWERTY rows and columns a finger walks along.
var keyLines = func() []string {
	lines := []string{"qwertyuiop", "asdfghjkl", "zxcvbnm", "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "ik", "ol"}
	for _, l := range lines[:len(lines):len(lines)] {
		b := []byte(l)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		lines = append(lines, string(b))
	}
	return lines
}()

// keyboardWalk says whether s is made only of keyboard runs of three keys
// or more, rows or columns, either way: "qwertyuiopasdfgh", "qazwsxedc",
// "poiuytrewq". A list of known walks misses their joins. Linear: a run is
// at most a row long.
func keyboardWalk(s string) bool {
	if len(s) < 6 {
		return false
	}
	ok := make([]bool, len(s)+1)
	ok[0] = true
	for i := 3; i <= len(s); i++ {
		for j := max(0, i-10); j <= i-3 && !ok[i]; j++ {
			if !ok[j] {
				continue
			}
			for _, l := range keyLines {
				if strings.Contains(l, s[j:i]) {
					ok[i] = true
					break
				}
			}
		}
	}
	return ok[len(s)]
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
