package accounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPasswordHashes(t *testing.T) {
	ctx := context.Background()
	h, err := hashPassword(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("%s", h)
	}
	if ok, err := verifyPassword(ctx, h, "correct horse battery staple"); !ok || err != nil {
		t.Errorf("right: %v %v", ok, err)
	}
	if ok, _ := verifyPassword(ctx, h, "correct horse battery stapl"); ok {
		t.Error("wrong accepted")
	}
	h2, _ := hashPassword(ctx, "correct horse battery staple")
	if h2 == h {
		t.Error("no salt")
	}
	// What a row may ask for is bounded: none of these is computed.
	for _, bad := range []string{
		"$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=19456,t=100000,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=19456,t=2,p=200$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=19456,t=2,p=1,x=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		"plain",
		"",
	} {
		start := time.Now()
		if ok, err := verifyPassword(ctx, bad, ""); ok || !errors.Is(err, errBadHash) {
			t.Errorf("%s: %v %v", bad, ok, err)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("%s took %v", bad, time.Since(start))
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	for pw, ok := range map[string]bool{
		"short":                       false,
		strings.Repeat("a", 1025):     false,
		"\xff\xfe invalid utf-8 here": false,
		"orchid lantern drifts":       true,
		"Tr0ub4dor&3-quiet-harbour":   true,
		"8391027465 cobalt":           true,
		"839201746385":                true,
		strings.Repeat("a", 12):       false,
		"abababababab":                false,
		"administrator":               false,
		"ADMINISTRATOR":               false,
		"P@ssw0rd!2024":               false,
		"Admin123456!":                false,
		"!Qwerty123456":               false,
		"1qaz2wsx3edc":                false,
		"qwertyuiopasdfgh":            false,
		"Poiuytrewq!lkjhgf":           false,
		"zxcvbnm,./asdfghjkl":         false,
		"Qz7kR2pXv9tLc4Hn":            true,
		"123456789012":                false,
		"987654321098":                false,
		"abcdefghijkl":                false,
		"Welcome2024!!":               false,
		"my mxwaf console key":        false,
		"MXWAF-is-great-2026":         false,
		"someone-plus-123":            false,
		"s0me0ne is my password":      false,
	} {
		if got := CheckPassword("someone", pw) == nil; got != ok {
			t.Errorf("%q: %v", pw, got)
		}
	}
	if CheckPassword("longaccountname", "LongAccountName") == nil {
		t.Error("the name as password")
	}
	// A name too short to look for is not looked for.
	if err := CheckPassword("ab", "cobalt lantern abacus"); err != nil {
		t.Error(err)
	}
}

// Each refusal names the rule it broke (walk 2026-12-21), and the error is
// still ErrWeakPassword for the callers that only ask whether.
func TestPasswordReasons(t *testing.T) {
	for _, c := range []struct{ name, pw, reason string }{
		{"someone", "short", WeakLength},
		{"someone", strings.Repeat("Qz7k", 257), WeakLength},
		{"someone", "\xff\xfe invalid utf-8 here", WeakEncoding},
		{"admin", "Admin@20261221", WeakAccountName},
		{"admin", "4dm1n-cobalt-lantern", WeakAccountName},
		{"someone", "my mxwaf console key", WeakProductName},
		{"someone", "MXW4F harbour lamp", WeakProductName},
		{"someone", "aaaaaaaabbbbbbbb", WeakFewCharacters},
		{"someone", "Welcome2024!!", WeakCommonWord},
		{"someone", "P@ssw0rd!2024", WeakCommonWord},
		{"someone", "abcdefghijkl", WeakRun},
		{"someone", "123456789012", WeakRun},
		{"someone", "abcxyzabcxyz", WeakRepeat},
		{"someone", "qwertyuiopasdfgh", WeakKeyboard},
		{"someone", "Poiuytrewq!lkjhgf", WeakKeyboard},
		{"someone", "ABCabc-123@#", WeakRepeat},
		{"someone", "1qaz2wsx3edc!!", WeakKeyboard},
		{"someone", "Welcome@2026##", WeakCommonWord},
	} {
		err := CheckPassword(c.name, c.pw)
		reason, min := WeakReason(err)
		if !errors.Is(err, ErrWeakPassword) || reason != c.reason || min != MinPassword {
			t.Errorf("%q as %s: %v, %q %d, want %q", c.pw, c.name, err, reason, min, c.reason)
		}
	}
	// The shortest length in force is given back, not the built-in one.
	if reason, min := WeakReason(CheckPasswordMin("alice", "Qz7kR2pXv9", 14)); reason != WeakLength || min != 14 {
		t.Errorf("min: %q %d", reason, min)
	}
	if reason, min := WeakReason(CheckPassword("someone", "Qz7kR2pXv9tLc4Hn")); reason != "" || min != 0 {
		t.Errorf("a good one: %q %d", reason, min)
	}
	if reason, _ := WeakReason(ErrSamePassword); reason != "" {
		t.Errorf("another error: %q", reason)
	}
}

func TestFirstPassword(t *testing.T) {
	// A first password the rules refuse is still taken, with a warning.
	if weak, err := CheckFirstPassword("Admin1234567890"); err != nil || !weak {
		t.Errorf("weak: %v %v", weak, err)
	}
	if weak, err := CheckFirstPassword("Qz7kR2pXv9tLc4Hn"); err != nil || weak {
		t.Errorf("fine: %v %v", weak, err)
	}
	for _, bad := range []string{"short", strings.Repeat("a", 1025), "\xff\xfe not valid utf-8"} {
		if _, err := CheckFirstPassword(bad); !errors.Is(err, ErrFirstPassword) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestCSRFToken(t *testing.T) {
	a, _, _ := newSessionID()
	b, _, _ := newSessionID()
	if len(a) != sessionIDLen || a == b {
		t.Fatalf("%q %q", a, b)
	}
	if !CheckCSRF(a, CSRFToken(a)) || CheckCSRF(a, CSRFToken(b)) || CheckCSRF(a, "") || CSRFToken(a) == a {
		t.Error("csrf")
	}
}

func TestSingle(t *testing.T) {
	ctx := context.Background()
	s := NewSingle("operator", func(_ context.Context, p string) bool { return p == "the token" })
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }
	var refused *Refused
	if _, _, err := s.Login(ctx, "operator", "nope", ""); !errors.As(err, &refused) || refused.Reason != "password" {
		t.Errorf("%v", err)
	}
	if _, _, err := s.Login(ctx, "root", "the token", ""); !errors.As(err, &refused) || refused.Reason != "unknown" {
		t.Errorf("%v", err)
	}
	a, id, err := s.Login(ctx, "operator", "the token", "")
	if err != nil || a.Role != Viewer || a.Name != "operator" {
		t.Fatal(a, err)
	}
	if _, err := s.Session(ctx, id); err != nil {
		t.Fatal(err)
	}
	now = now.Add(IdleTimeout)
	if _, err := s.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("idle: %v", err)
	}
	_, id, _ = s.Login(ctx, "operator", "the token", "")
	for range 25 {
		now = now.Add(IdleTimeout - time.Second)
		_, _ = s.Session(ctx, id)
	}
	if _, err := s.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("past the absolute limit: %v", err)
	}
	_, id, _ = s.Login(ctx, "operator", "the token", "")
	_ = s.Logout(ctx, id)
	if _, err := s.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("signed out: %v", err)
	}
	for range maxSingleSessions + 10 {
		_, _, _ = s.Login(ctx, "operator", "the token", "")
	}
	if len(s.sessions) > maxSingleSessions {
		t.Errorf("%d sessions", len(s.sessions))
	}
	if _, err := s.ChangePassword(ctx, id, "the token", "something longer", ""); !errors.Is(err, ErrReadOnly) {
		t.Error(err)
	}
}

// Against a real PostgreSQL, when MXWAF_TEST_UI_PG_DSN names one: a role
// owning a schema mxwaf_ui, as the chart sets up. The tables are dropped
// first: a scratch database only.
// src is the source the PG tests sign in from.
const src = "192.0.2.1"

func testPG(t *testing.T) *PG {
	t.Helper()
	dsn := os.Getenv("MXWAF_TEST_UI_PG_DSN")
	if dsn == "" {
		t.Skip("MXWAF_TEST_UI_PG_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "DROP TABLE IF EXISTS audit_log; DROP TABLE IF EXISTS login_salt; DROP TABLE IF EXISTS login_names; DROP TABLE IF EXISTS login_sources; DROP TABLE IF EXISTS login_challenges_used; DROP TABLE IF EXISTS login_keys; DROP TABLE IF EXISTS login_failures; DROP TABLE IF EXISTS sessions; DROP TABLE IF EXISTS totp_recovery; DROP TABLE IF EXISTS login_second_steps; DROP TABLE IF EXISTS api_tokens; DROP TABLE IF EXISTS accounts"); err != nil {
		t.Fatal(err)
	}
	p.Close()
	cfg, _ = pgxpool.ParseConfig(dsn)
	if p, err = Open(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestPGSignIn(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	now := time.Now()
	p.now = func() time.Time { return now }
	const first = "a first password, generated"
	made, err := p.Bootstrap(ctx, first, false)
	if err != nil || !made {
		t.Fatal(made, err)
	}
	if made, err := p.Bootstrap(ctx, "another password entirely", false); err != nil || made {
		t.Fatalf("second bootstrap: %v %v", made, err)
	}
	a, id, err := p.Login(ctx, "admin", first, src)
	if err != nil || !a.MustChangePassword || !a.GlobalAdmin() {
		t.Fatal(a, err)
	}
	var refused *Refused
	if _, err := p.ChangePassword(ctx, id, "wrong", "a new and longer one", src); !errors.As(err, &refused) {
		t.Errorf("wrong current: %v", err)
	}
	if _, err := p.ChangePassword(ctx, id, first, first, src); !errors.Is(err, ErrSamePassword) {
		t.Errorf("same: %v", err)
	}
	newID, err := p.ChangePassword(ctx, id, first, "a new and longer one", src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("the old session: %v", err)
	}
	if a, err := p.Session(ctx, newID); err != nil || a.MustChangePassword {
		t.Errorf("new: %v %v", a, err)
	}
	// The database holds digests only.
	var n int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE id = convert_to($1, 'UTF8')", newID).Scan(&n); err != nil || n != 0 {
		t.Errorf("the id itself stored: %d %v", n, err)
	}
	var hash string
	_ = p.pool.QueryRow(ctx, "SELECT password_hash FROM accounts WHERE name = 'admin'").Scan(&hash)
	if strings.Contains(hash, "longer") || !strings.HasPrefix(hash, "$argon2id$") {
		t.Errorf("%s", hash)
	}

	// Lifetimes.
	now = now.Add(IdleTimeout)
	if _, err := p.Session(ctx, newID); !errors.Is(err, ErrNoSession) {
		t.Errorf("idle: %v", err)
	}
	_, id, _ = p.Login(ctx, "admin", "a new and longer one", src)
	for range 25 {
		now = now.Add(IdleTimeout - time.Minute)
		_, _ = p.Session(ctx, id)
	}
	if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("past the absolute limit: %v", err)
	}
	if _, err := p.Session(ctx, "short"); !errors.Is(err, ErrNoSession) {
		t.Error(err)
	}

	// A source that fails maxFailures times is locked out of the account,
	// right password included, until the lock ends; another source is not.
	for i := range maxFailures {
		_, _, err := p.Login(ctx, "admin", "wrong", src)
		if !errors.As(err, &refused) || refused.Locked != (i == maxFailures-1) {
			t.Fatalf("failure %d: %+v", i, refused)
		}
	}
	if _, _, err := p.Login(ctx, "admin", "a new and longer one", src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("locked: %v", err)
	}
	if _, _, err := p.Login(ctx, "admin", "a new and longer one", "198.51.100.0/24"); err != nil {
		t.Errorf("another source: %v", err)
	}
	now = now.Add(lockFor)
	if _, _, err := p.Login(ctx, "admin", "a new and longer one", src); err != nil {
		t.Errorf("after the lock: %v", err)
	}
	if _, _, err := p.Login(ctx, "nobody", "x", src); !errors.As(err, &refused) || refused.Reason != "unknown" {
		t.Error(err)
	}

	// At most maxSessions an account.
	for range maxSessions + 5 {
		if _, _, err := p.Login(ctx, "admin", "a new and longer one", src); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account = 'admin'").Scan(&n); err != nil || n != maxSessions {
		t.Errorf("%d sessions", n)
	}
}

func TestPGManagement(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	if _, err := p.Bootstrap(ctx, "a first password, generated", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "Bad Name", Role: Viewer}, "long enough password"); !errors.Is(err, ErrInvalid) {
		t.Errorf("%v", err)
	}
	if _, err := p.Create(ctx, Account{Name: "v", Role: "root"}, "long enough password"); !errors.Is(err, ErrInvalid) {
		t.Errorf("%v", err)
	}
	if _, err := p.Create(ctx, Account{Name: "v", Role: Viewer, Namespaces: []string{"shop", "../x"}}, "long enough password"); !errors.Is(err, ErrInvalid) {
		t.Errorf("%v", err)
	}
	v, err := p.Create(ctx, Account{Name: "v", Role: Viewer, Namespaces: []string{"shop", "shop", "a"}}, "long enough password")
	if err != nil || !v.MustChangePassword || len(v.Namespaces) != 2 {
		t.Fatal(v, err)
	}
	if _, err := p.Create(ctx, v, "long enough password"); !errors.Is(err, ErrExists) {
		t.Errorf("%v", err)
	}
	_, vid, err := p.Login(ctx, "v", "long enough password", src)
	if err != nil {
		t.Fatal(err)
	}
	admin := Admin
	if _, err := p.Update(ctx, "v", Change{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Session(ctx, vid); !errors.Is(err, ErrNoSession) {
		t.Errorf("a role change keeps the session: %v", err)
	}
	disabled := true
	if _, err := p.Update(ctx, "admin", Change{Disabled: &disabled}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disabling the last: %v", err)
	}
	if err := p.Delete(ctx, "admin"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("deleting the last: %v", err)
	}
	all := true
	if _, err := p.Update(ctx, "v", Change{AllNamespaces: &all}); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, "admin"); err != nil {
		t.Errorf("with another: %v", err)
	}
	if _, _, err := p.Login(ctx, "v", "long enough password", src); err != nil {
		t.Fatal(err)
	}
	if err := p.ResetPassword(ctx, "v", "a reset password here"); err != nil {
		t.Fatal(err)
	}
	a, _, err := p.Login(ctx, "v", "a reset password here", src)
	if err != nil || !a.MustChangePassword {
		t.Errorf("after reset: %v %v", a, err)
	}
	if err := p.ResetPassword(ctx, "nobody", "a reset password here"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, _, err := p.Login(ctx, "v", "long enough password", src); err == nil {
		t.Error("the old password still works")
	}
}

// Tries running at once each count: fifty wrong ones lock the source, and
// the right password is refused while the lock lasts.
func TestPGConcurrentFailuresLock(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	if _, err := p.Bootstrap(ctx, "the first password, as given", false); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var tried atomic.Int64
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var refused *Refused
			if _, _, err := p.Login(ctx, "admin", "wrong", src); errors.As(err, &refused) && refused.Reason == "password" {
				tried.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := tried.Load(); n > maxFailures {
		t.Errorf("%d passwords checked, at most %d may be", n, maxFailures)
	}
	var refused *Refused
	if _, _, err := p.Login(ctx, "admin", "the first password, as given", src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("right password while locked: %v", err)
	}
	// The way back in from outside the UI.
	if err := p.Unlock(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Login(ctx, "admin", "the first password, as given", src); err != nil {
		t.Errorf("after unlock: %v", err)
	}
	if err := p.Unlock(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

// Failures from many sources slow the account down but lock it for none.
func TestPGAccountDelay(t *testing.T) {
	if accountDelay(4) != 0 || accountDelay(5) <= 0 || accountDelay(100) != maxAccountDelay {
		t.Error("delay")
	}
	p := testPG(t)
	ctx := context.Background()
	if _, err := p.Bootstrap(ctx, "the first password, as given", false); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		_, _, _ = p.Login(ctx, "admin", "wrong", fmt.Sprintf("203.0.113.%d", i))
	}
	start := time.Now()
	if _, _, err := p.Login(ctx, "admin", "the first password, as given", src); err != nil {
		t.Errorf("from a clean source: %v", err)
	}
	if time.Since(start) < accountDelay(6) {
		t.Errorf("no delay: %v", time.Since(start))
	}
}

// A wrong current password counts like a failed sign-in; two changes at
// once, from two sessions, leave exactly one in force.
func TestPGPasswordChangeFailures(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	const first = "the first password, as given"
	if _, err := p.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	_, id, err := p.Login(ctx, "admin", first, src)
	if err != nil {
		t.Fatal(err)
	}
	var refused *Refused
	for i := range maxFailures {
		if _, err := p.ChangePassword(ctx, id, "wrong", "a new and longer one", src); !errors.As(err, &refused) || refused.Locked != (i == maxFailures-1) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if _, err := p.ChangePassword(ctx, id, first, "a new and longer one", src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("right one while locked: %v", err)
	}
	if err := p.Unlock(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	_, a, _ := p.Login(ctx, "admin", first, src)
	_, b, _ := p.Login(ctx, "admin", first, src)
	var wg sync.WaitGroup
	var done atomic.Int64
	for i, sid := range []string{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.ChangePassword(ctx, sid, first, fmt.Sprintf("a new and longer one %d", i), src); err == nil {
				done.Add(1)
			}
		}()
	}
	wg.Wait()
	if done.Load() != 1 {
		t.Errorf("%d changes went through", done.Load())
	}
}

// An emptied table does not get a new first administrator once accounts
// were made.
func TestPGEmptiedTable(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	if made, err := p.Bootstrap(ctx, "the first password, as given", true); !errors.Is(err, ErrEmptied) || made {
		t.Errorf("%v %v", made, err)
	}
	if has, err := p.HasAccounts(ctx); err != nil || has {
		t.Errorf("%v %v", has, err)
	}
	if made, err := p.Bootstrap(ctx, "the first password, as given", false); err != nil || !made {
		t.Errorf("%v %v", made, err)
	}
	if has, _ := p.HasAccounts(ctx); !has {
		t.Error("none")
	}
}

// Once the current password is right, the try is cleared before the new
// hash: running out of time there counts as no failure. A failure is
// recorded even when the request's own context has ended.
func TestPGPasswordChangeBusyIsNoFailure(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	const first = "the first password, as given"
	if _, err := p.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	_, id, err := p.Login(ctx, "admin", first, src)
	if err != nil {
		t.Fatal(err)
	}
	// The new hash waits behind a full gate until the request runs out.
	beforeNewHash = func() {
		for range hashesAtOnce {
			hashGate <- struct{}{}
		}
	}
	defer func() {
		beforeNewHash = func() {}
		for range hashesAtOnce {
			<-hashGate
		}
	}()
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := p.ChangePassword(short, id, first, "a new and longer one", src); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	var n int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM login_failures WHERE account = 'admin'").Scan(&n); err != nil || n != 0 {
		t.Errorf("a count left after a right password: %d %v", n, err)
	}
	var failures int
	_ = p.pool.QueryRow(ctx, "SELECT failures FROM accounts WHERE name = 'admin'").Scan(&failures)
	if failures != 0 {
		t.Errorf("%d failures", failures)
	}
	// failed() does not take the request's context.
	gone, stop := context.WithCancel(ctx)
	stop()
	if _, err := p.claim(ctx, "admin", src, p.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.failed(gone, "admin", src, p.now()); err != nil {
		t.Errorf("with an ended context: %v", err)
	}
	_ = p.pool.QueryRow(ctx, "SELECT failures FROM accounts WHERE name = 'admin'").Scan(&failures)
	if failures != 1 {
		t.Errorf("not recorded: %d", failures)
	}
}

func TestPGChallenges(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)
	p.now = func() time.Time { return now }
	const first = "a first password, generated"
	if _, err := p.Bootstrap(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "v", Role: Viewer, AllNamespaces: true}, "cobalt lantern drifting"); err != nil {
		t.Fatal(err)
	}
	// Each try is counted for the name and the source, before anything is
	// checked; the larger count comes back.
	if n, err := p.Reserve(ctx, "admin", src); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, _ := p.Reserve(ctx, "v", src); n != 2 {
		t.Errorf("by source: %d", n)
	}
	if n, _ := p.Reserve(ctx, "admin", "198.51.100.9"); n != 2 {
		t.Errorf("by name: %d", n)
	}
	// A name with no account is counted as one with.
	if n, _ := p.Reserve(ctx, "nobody", "198.51.100.20"); n != 1 {
		t.Errorf("a name with no account: %d", n)
	}
	if n, _ := p.Reserve(ctx, "nobody", "198.51.100.21"); n != 2 {
		t.Errorf("a name with no account, again: %d", n)
	}
	// Given back, they are as before.
	p.Release("admin", "198.51.100.9")
	if n, _ := p.Reserve(ctx, "admin", "198.51.100.9"); n != 2 {
		t.Errorf("after a release: %d", n)
	}
	// Signing into an account of one's own ends that name's count; the
	// source only gets that try back, so the way to another account stays
	// counted.
	if n, _ := p.Reserve(ctx, "v", src); n != 3 {
		t.Errorf("v's try: %d", n)
	}
	if _, _, err := p.Login(ctx, "v", "cobalt lantern drifting", src); err != nil {
		t.Fatal(err)
	}
	if n, _ := p.Reserve(ctx, "v", "198.51.100.30"); n != 1 {
		t.Errorf("v after signing in: %d", n)
	}
	if n, _ := p.Reserve(ctx, "admin", src); n != 3 {
		t.Errorf("the source after another account signed in: %d", n)
	}
	// Names are not kept as typed.
	var typed int
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM login_names WHERE position('nobody' in encode(key, 'escape')) > 0").Scan(&typed)
	if typed != 0 {
		t.Error("a name kept as typed")
	}
	// Counts are forgotten a day after their last try, and swept.
	now = now.Add(failureMemory + 2*time.Minute)
	if n, _ := p.Reserve(ctx, "admin", src); n != 1 {
		t.Errorf("a day on: %d", n)
	}
	var counts int
	_ = p.pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM login_names) + (SELECT count(*) FROM login_sources)").Scan(&counts)
	if counts != 2 {
		t.Errorf("%d counts left after the sweep", counts)
	}
	// Unlock, the way back in, clears the name's count and every source's.
	_, _ = p.Reserve(ctx, "v", "198.51.100.11")
	_, _ = p.Reserve(ctx, "v", "198.51.100.11")
	if err := p.Unlock(ctx, "v"); err != nil {
		t.Fatal(err)
	}
	if n, _ := p.Reserve(ctx, "v", "198.51.100.11"); n != 1 {
		t.Errorf("after unlock: %d", n)
	}

	k1, err := p.ChallengeKeys(ctx)
	if err != nil || len(k1) != 1 || len(k1[0].Secret) != 32 {
		t.Fatal(k1, err)
	}
	if again, _ := p.ChallengeKeys(ctx); again[0].ID != k1[0].ID {
		t.Error("a new key within the day")
	}
	// A day on, and the cache past: a new key, the old one kept second.
	now = now.Add(keyEvery + time.Minute)
	p.keys.at = time.Time{}
	k2, err := p.ChallengeKeys(ctx)
	if err != nil || len(k2) != 2 || k2[0].ID == k1[0].ID || k2[1].ID != k1[0].ID {
		t.Fatal(k2, err)
	}
	now = now.Add(keyEvery + time.Minute)
	k3, _ := p.ChallengeKeys(ctx)
	if len(k3) != keysKept || k3[1].ID != k2[0].ID {
		t.Errorf("kept %v", k3)
	}
	var stored int
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM login_keys").Scan(&stored)
	if stored != keysKept {
		t.Errorf("%d keys stored", stored)
	}

	if fresh, err := p.SpendChallenge(ctx, "id-1", now.Add(time.Minute)); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if fresh, _ := p.SpendChallenge(ctx, "id-1", now.Add(time.Minute)); fresh {
		t.Error("spent twice")
	}
	// Spent ids go once expired.
	now = now.Add(2 * time.Minute)
	_, _ = p.SpendChallenge(ctx, "id-2", now.Add(time.Minute))
	var left int
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM login_challenges_used").Scan(&left)
	if left != 1 {
		t.Errorf("%d spent ids kept", left)
	}
}

// A first password the rules refuse makes the administrator all the same,
// who must change it at the first sign-in, where the rules apply.
func TestPGBootstrapWeakFirstPassword(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	const first = "mxwaf-admin-2026"
	if made, err := p.Bootstrap(ctx, first, false); err != nil || !made {
		t.Fatal(made, err)
	}
	a, id, err := p.Login(ctx, "admin", first, src)
	if err != nil || !a.MustChangePassword {
		t.Fatal(a, err)
	}
	if _, err := p.ChangePassword(ctx, id, first, "mxwaf-admin-2027", src); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("the rules at the change: %v", err)
	}
}

// The rules an installation may set: kinds of character asked for, and the
// pattern rules turned off. The length and the names count either way.
func TestPasswordRules(t *testing.T) {
	for _, c := range []struct {
		name, pw string
		r        PasswordRules
		reason   string
		classes  int
	}{
		{"someone", "harbourlanterncobalt", PasswordRules{Min: 12, Classes: 2}, WeakCharClasses, 2},
		{"someone", "harbour-lantern-cobalt", PasswordRules{Min: 12, Classes: 3}, WeakCharClasses, 3},
		{"someone", "Harbour-lantern-cobalt", PasswordRules{Min: 12, Classes: 3}, "", 0},
		{"someone", "Harbour-lantern-c0balt", PasswordRules{Min: 12, Classes: 4}, "", 0},
		{"someone", "港口灯笼harbourlantern", PasswordRules{Min: 12, Classes: 2}, "", 0},
		{"someone", "harbourlanterncobalt", PasswordRules{Min: 12, Classes: 9}, WeakCharClasses, 4},
		{"someone", "harbourlanterncobalt", PasswordRules{Min: 12, Classes: -3}, WeakCharClasses, 4},
		// Characters that do not show make up no kind (review L-2).
		{"someone", "Harbourlantern1\u200b", PasswordRules{Min: 12, Classes: 4}, WeakCharClasses, 4},
		{"someone", "Harbourlantern1\x00", PasswordRules{Min: 12, Classes: 4}, WeakCharClasses, 4},
		{"someone", "Harbourlantern1\u00a0", PasswordRules{Min: 12, Classes: 4}, WeakCharClasses, 4},
		{"someone", "Harbour lantern1", PasswordRules{Min: 12, Classes: 4}, "", 0},
		{"someone", "Harbourlantern1。", PasswordRules{Min: 12, Classes: 4}, "", 0},
		// Names come before kinds: the rule the owner can see first.
		{"alice", "alice-harbour-lantern", PasswordRules{Min: 12, Classes: 4}, WeakAccountName, 0},
		// Pattern rules off: a common word, a run, a keyboard walk pass;
		// the length and the names do not.
		{"someone", "Welcome@2026##", PasswordRules{Min: 12, AllowWeak: true}, "", 0},
		{"someone", "abcdefghijkl", PasswordRules{Min: 12, AllowWeak: true}, "", 0},
		{"someone", "aaaaaaaaaaaa", PasswordRules{Min: 12, AllowWeak: true}, "", 0},
		{"someone", "Welcome@2026##", PasswordRules{Min: 12}, WeakCommonWord, 0},
		{"admin", "Admin@20261221", PasswordRules{Min: 12, AllowWeak: true}, WeakAccountName, 0},
		{"someone", "my mxwaf key!", PasswordRules{Min: 12, AllowWeak: true}, WeakProductName, 0},
		{"someone", "short", PasswordRules{Min: 12, AllowWeak: true}, WeakLength, 0},
		{"someone", "nine-char", PasswordRules{Min: 4, AllowWeak: true}, WeakLength, 0},
		// Off, the kinds asked for still count.
		{"someone", "welcome2026!", PasswordRules{Min: 12, AllowWeak: true, Classes: 4}, WeakCharClasses, 4},
	} {
		err := CheckPasswordRules(c.name, c.pw, c.r)
		reason, _ := WeakReason(err)
		if reason != c.reason || RefusedClasses(err) != c.classes || (c.reason == "") != (err == nil) {
			t.Errorf("%q as %s with %+v: %v, %q %d", c.pw, c.name, c.r, err, reason, RefusedClasses(err))
		}
	}
	// The built-in rules are the zero value of the two that may be set.
	if DefaultLimits.PasswordRules() != (PasswordRules{Min: MinPassword}) {
		t.Errorf("built-in: %+v", DefaultLimits.PasswordRules())
	}
}
