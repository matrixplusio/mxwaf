package accounts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const pw = "a long enough passphrase"

// twoStepPG is a store with the key set and one administrator, alice,
// signed in, its clock in the test's hand.
func twoStepPG(t *testing.T) (*PG, *time.Time, string) {
	t.Helper()
	p := testPG(t)
	ctx := context.Background()
	now := time.Unix(1_900_000_000, 0)
	p.now = func() time.Time { return now }
	k, err := NewTOTPKey(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p.UseTOTPKey(k)
	if _, err := p.Bootstrap(ctx, "a first password, generated", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "alice", Role: Admin, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET must_change = false"); err != nil {
		t.Fatal(err)
	}
	_, id, err := p.Login(ctx, "alice", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	return p, &now, id
}

// enrol turns two-step verification on for the session's account and
// returns its secret and recovery codes.
func enrol(t *testing.T, p *PG, now *time.Time, id string) ([]byte, []string, string) {
	t.Helper()
	ctx := context.Background()
	e, err := p.BeginTOTP(ctx, id, pw, src)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := b32.DecodeString(e.Secret)
	if err != nil || len(secret) != totpSecretLen {
		t.Fatal(secret, err)
	}
	if _, _, err := p.ConfirmTOTP(ctx, id, "000000"); !errors.Is(err, ErrWrongCode) && totpCode(secret, totpStep(*now)) != "000000" {
		t.Errorf("a wrong code confirms: %v", err)
	}
	codes, newID, err := p.ConfirmTOTP(ctx, id, totpCode(secret, totpStep(*now)))
	if err != nil || len(codes) != recoveryCodes {
		t.Fatal(codes, err)
	}
	if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("the session before stays: %v", err)
	}
	return secret, codes, newID
}

func TestPGTwoStep(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, codes, sid := enrol(t, p, now, id)
	if a, err := p.Session(ctx, sid); err != nil || !a.TOTPEnabled || a.MustEnrollTOTP {
		t.Fatalf("%+v %v", a, err)
	}
	// Neither the secret nor the codes are stored as they are.
	var sealed []byte
	_ = p.pool.QueryRow(ctx, "SELECT totp_secret FROM accounts WHERE name = 'alice'").Scan(&sealed)
	if len(sealed) == 0 || bytes.Contains(sealed, secret) {
		t.Errorf("sealed %x", sealed)
	}
	var n int
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM totp_recovery WHERE account = 'alice' AND digest = convert_to($1, 'UTF8')", codes[0]).Scan(&n)
	if n != 0 {
		t.Error("a recovery code kept as it is")
	}
	if _, err := p.BeginTOTP(ctx, sid, pw, src); !errors.Is(err, ErrTOTPEnabled) {
		t.Errorf("begin again: %v", err)
	}

	signIn := func() string {
		t.Helper()
		_, _, err := p.Login(ctx, "alice", pw, src)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatalf("password alone: %v", err)
		}
		return second.Token
	}
	// The step the set-up used is taken: its code does not sign in.
	token := signIn()
	var refused *Refused
	if _, _, _, err := p.SecondStep(ctx, token, totpCode(secret, totpStep(*now)), "", src); !errors.As(err, &refused) || refused.Reason != "second-step" {
		t.Errorf("the set-up's code again: %v", err)
	}
	// The token was spent with it.
	*now = now.Add(30 * time.Second)
	code := totpCode(secret, totpStep(*now))
	if _, _, _, err := p.SecondStep(ctx, token, code, "", src); !errors.As(err, &refused) || refused.Reason != "second-step-token" {
		t.Errorf("a token twice: %v", err)
	}
	// Bound to its source and its time.
	token = signIn()
	if _, _, _, err := p.SecondStep(ctx, token, code, "", "198.51.100.7"); !errors.As(err, &refused) || refused.Reason != "second-step-token" {
		t.Errorf("another source: %v", err)
	}
	token = signIn()
	*now = now.Add(secondStepFor)
	if _, _, _, err := p.SecondStep(ctx, token, totpCode(secret, totpStep(*now)), "", src); !errors.As(err, &refused) || refused.Reason != "second-step-token" {
		t.Errorf("expired: %v", err)
	}
	// The code of the step before still counts (one step of skew), once.
	token = signIn()
	code = totpCode(secret, totpStep(*now)-1)
	a, sid2, method, err := p.SecondStep(ctx, token, code, "", src)
	if err != nil || a.Name != "alice" || method != "totp" || sid2 == "" {
		t.Fatalf("second step: %v", err)
	}
	if _, _, _, err := p.SecondStep(ctx, signIn(), code, "", src); !errors.As(err, &refused) {
		t.Errorf("replayed: %v", err)
	}
	// Nor an older step than the last taken, though in the window.
	if _, _, _, err := p.SecondStep(ctx, signIn(), totpCode(secret, totpStep(*now)-2), "", src); !errors.As(err, &refused) {
		t.Errorf("older step: %v", err)
	}

	// A recovery code, once.
	_, sid3, m, err := p.SecondStep(ctx, signIn(), "", codes[3], src)
	if err != nil || m != "recovery" {
		t.Fatalf("recovery: %v", err)
	}
	// A sign-in is a proof of its own (walk 2026-12-21), never the second
	// factor's: a password and one recovery code do not change the factor
	// itself (review M-1).
	for _, id := range []string{sid2, sid3} {
		if pr, err := p.Proven(ctx, id); pr != ProofSignIn || err != nil {
			t.Errorf("proof of a sign-in: %v %v", pr, err)
		}
		if _, _, err := p.NewRecoveryCodes(ctx, id); !errors.Is(err, ErrFactorRequired) {
			t.Errorf("new recovery codes on the sign-in alone: %v", err)
		}
	}
	if _, _, _, err := p.SecondStep(ctx, signIn(), "", codes[3], src); !errors.As(err, &refused) {
		t.Errorf("recovery twice: %v", err)
	}

	// Turning it off: the password or a code, which a wrong one counts.
	if err := p.DisableTOTP(ctx, sid2, "", "wrong password", src); !errors.As(err, &refused) {
		t.Errorf("disable, wrong: %v", err)
	}
	if err := p.DisableTOTP(ctx, sid2, "", pw, src); err != nil {
		t.Fatal(err)
	}
	if a, _, err := p.Login(ctx, "alice", pw, src); err != nil || a.TOTPEnabled {
		t.Errorf("after disable: %+v %v", a, err)
	}
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM totp_recovery WHERE account = 'alice'").Scan(&n)
	if n != 0 {
		t.Errorf("%d recovery codes left", n)
	}
}

// Wrong codes are failed sign-ins: the source is locked out after as many
// as the rules say, the right password and code included, and the right
// password alone neither clears the count nor uses it up.
func TestPGSecondStepLocks(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	p.UseLimits(FixedLimits(Limits{MaxFailures: 3, LockFor: 2 * time.Minute}))
	secret, _, _ := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	token := func() string {
		_, _, err := p.Login(ctx, "alice", pw, src)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatalf("%v", err)
		}
		return second.Token
	}
	// Passwords alone, many: no lock.
	for range 6 {
		token()
	}
	var refused *Refused
	for i := range 3 {
		_, _, _, err := p.SecondStep(ctx, token(), "999999", "", src)
		if totpCode(secret, totpStep(*now)) == "999999" {
			t.Skip("the code happens to be 999999")
		}
		if !errors.As(err, &refused) || refused.Locked != (i == 2) {
			t.Fatalf("failure %d: %v %+v", i, err, refused)
		}
	}
	if _, _, err := p.Login(ctx, "alice", pw, src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("locked: %v", err)
	}
	*now = now.Add(2 * time.Minute)
	if _, _, _, err := p.SecondStep(ctx, token(), totpCode(secret, totpStep(*now)), "", src); err != nil {
		t.Errorf("after the lock: %v", err)
	}
}

func TestPGTwoStepRequiredAndKeyMissing(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.RequireTOTP = true
	p.UseLimits(FixedLimits(lim))
	// A session opened before: restricted at its next request.
	if a, err := p.Session(ctx, id); err != nil || !a.MustEnrollTOTP {
		t.Fatalf("%+v %v", a, err)
	}
	a, id, err := p.Login(ctx, "alice", pw, src)
	if err != nil || !a.MustEnrollTOTP {
		t.Fatalf("%+v %v", a, err)
	}
	_, _, sid := enrol(t, p, now, id)
	if a, err := p.Session(ctx, sid); err != nil || a.MustEnrollTOTP {
		t.Errorf("after the set-up: %+v %v", a, err)
	}
	if err := p.DisableTOTP(ctx, sid, "", pw, src); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("disable while required: %v", err)
	}
	// Without the key: an account using it cannot sign in, and none can
	// while it is required.
	p.UseTOTPKey(nil)
	if _, _, err := p.Login(ctx, "alice", pw, src); !errors.Is(err, ErrTOTPUnavailable) {
		t.Errorf("alice without a key: %v", err)
	}
	if _, _, err := p.Login(ctx, "admin", "a first password, generated", src); !errors.Is(err, ErrTOTPRequiredUnavailable) {
		t.Errorf("admin, required, without a key: %v", err)
	}
	// Not required: password only, for those without.
	p.UseLimits(nil)
	if _, _, err := p.Login(ctx, "admin", "a first password, generated", src); err != nil {
		t.Errorf("admin, not required: %v", err)
	}
	// The key back, another one: what was sealed does not open.
	other, _ := NewTOTPKey(bytes.Repeat([]byte{9}, 32))
	p.UseTOTPKey(other)
	_, _, err = p.Login(ctx, "alice", pw, src)
	var second *SecondStepRequired
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	if _, _, _, err := p.SecondStep(ctx, second.Token, "123456", "", src); !errors.Is(err, ErrTOTPUnavailable) {
		t.Errorf("another key: %v", err)
	}
	// The administrator's reset.
	if err := p.ResetTOTP(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Session(ctx, sid); !errors.Is(err, ErrNoSession) {
		t.Errorf("a session after the reset: %v", err)
	}
	if a, _, err := p.Login(ctx, "alice", pw, src); err != nil || a.TOTPEnabled {
		t.Errorf("after the reset: %+v %v", a, err)
	}
	if err := p.ResetTOTP(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such account: %v", err)
	}
}

// The rules in effect decide at each request: new lifetimes hold for the
// sessions open, the sessions kept, the lock, the shortest password.
func TestPGLimits(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.IdleTimeout = 10 * time.Minute
	p.UseLimits(FixedLimits(lim))
	*now = now.Add(10 * time.Minute)
	if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("idle under the new rule: %v", err)
	}
	lim.IdleTimeout, lim.AbsoluteTimeout = 8*time.Hour, time.Hour
	p.UseLimits(FixedLimits(lim))
	_, id, _ = p.Login(ctx, "alice", pw, src)
	*now = now.Add(59 * time.Minute)
	if _, err := p.Session(ctx, id); err != nil {
		t.Errorf("within the hour: %v", err)
	}
	*now = now.Add(time.Minute)
	if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
		t.Errorf("past the hour: %v", err)
	}

	lim = DefaultLimits
	lim.MaxSessions, lim.MaxFailures, lim.LockFor, lim.MinPassword = 2, 4, 3*time.Minute, 30
	p.UseLimits(FixedLimits(lim))
	var last string
	for range 4 {
		_, last, _ = p.Login(ctx, "alice", pw, src)
	}
	var n int
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account = 'alice'").Scan(&n)
	if n != 2 {
		t.Errorf("%d sessions", n)
	}
	var refused *Refused
	for i := range 4 {
		if _, _, err := p.Login(ctx, "alice", "wrong", src); !errors.As(err, &refused) || refused.Locked != (i == 3) {
			t.Fatalf("failure %d: %+v", i, refused)
		}
	}
	*now = now.Add(2 * time.Minute)
	if _, _, err := p.Login(ctx, "alice", pw, src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("still locked: %v", err)
	}
	*now = now.Add(time.Minute)
	if _, _, err := p.Login(ctx, "alice", pw, src); err != nil {
		t.Errorf("after 3 minutes: %v", err)
	}
	_, last, _ = p.Login(ctx, "alice", pw, src)
	if _, err := p.ChangePassword(ctx, last, pw, "only twenty-nine bytes long!!", src); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("shorter than 30: %v", err)
	}
	if _, err := p.Create(ctx, Account{Name: "bob", Role: Viewer}, "twenty-something bytes"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("create shorter than 30: %v", err)
	}
	// An existing shorter password still signs in.
	if _, _, err := p.Login(ctx, "alice", pw, src); err != nil {
		t.Errorf("an older shorter password: %v", err)
	}
}

// A database made before two-step verification takes the new columns and
// tables, its accounts signing in as before.
func TestPGTwoStepUpgrade(t *testing.T) {
	p, _, _ := twoStepPG(t)
	ctx := context.Background()
	if _, err := p.pool.Exec(ctx, `DROP TABLE totp_recovery; DROP TABLE login_second_steps;
		ALTER TABLE accounts DROP COLUMN totp_secret, DROP COLUMN totp_enabled, DROP COLUMN totp_last_step, DROP COLUMN totp_pending, DROP COLUMN totp_pending_expires,
		DROP COLUMN second_step_failures, DROP COLUMN second_step_suspended_until`); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(p.pool.Config().ConnString())
	q, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	a, _, err := q.Login(ctx, "alice", pw, src)
	if err != nil || a.TOTPEnabled {
		t.Fatalf("%+v %v", a, err)
	}
	var n int
	if err := q.pool.QueryRow(ctx, "SELECT count(*) FROM totp_recovery").Scan(&n); err != nil {
		t.Errorf("recovery table: %v", err)
	}
}

// wrongCode is a code that is none of those accepted at now.
func wrongCode(secret []byte, now time.Time) string {
	ok := map[string]bool{}
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		ok[totpCode(secret, totpStep(now)+d)] = true
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !ok[c] {
			return c
		}
	}
}

// Guessing codes from many sources at once (review H-1): the account's
// second step takes MaxSecondStepFailures wrong codes in a row, counted
// across sources and tries running at once, then refuses every source
// until the suspension ends; each try past it suspends again, and only a
// right code ends the count.
func TestPGSecondStepSuspended(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.MaxFailures, lim.LockFor = 3, 5*time.Minute
	p.UseLimits(FixedLimits(lim))
	secret, _, _ := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	// The delay after failures in a row is no part of this, and slows it.
	noDelay := func() {
		if _, err := p.pool.Exec(ctx, "UPDATE accounts SET failures = 0"); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	checked, suspendedAt, refusedSuspended, sources := 0, 0, 0, 0
	for round := 0; round < 8; round++ {
		noDelay()
		// As many second steps as the account may have waiting.
		var tokens, from []string
		for range maxSecondSteps {
			sources++
			source := fmt.Sprintf("198.51.100.%d", sources)
			_, _, err := p.Login(ctx, "alice", pw, source)
			var second *SecondStepRequired
			var held *SecondStepSuspended
			switch {
			case errors.As(err, &second):
				tokens, from = append(tokens, second.Token), append(from, source)
			case errors.As(err, &held):
				refusedSuspended++
			default:
				t.Fatalf("round %d: %v", round, err)
			}
		}
		var wg sync.WaitGroup
		for i := range tokens {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, _, err := p.SecondStep(ctx, tokens[i], wrongCode(secret, *now), "", from[i])
				var refused *Refused
				var held *SecondStepSuspended
				mu.Lock()
				defer mu.Unlock()
				switch {
				case errors.As(err, &refused) && refused.Reason == "second-step":
					checked++
					if refused.Suspended {
						suspendedAt++
						if refused.Name != "alice" {
							t.Errorf("suspended %q", refused.Name)
						}
					}
				case errors.As(err, &held):
					refusedSuspended++
					if !held.Until.After(*now) {
						t.Errorf("suspended until %v", held.Until)
					}
				default:
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		wg.Wait()
	}
	if checked != MaxSecondStepFailures || suspendedAt != 1 || refusedSuspended == 0 {
		t.Fatalf("%d codes looked at (want %d), %d suspending, %d refused as suspended, from %d sources",
			checked, MaxSecondStepFailures, suspendedAt, refusedSuspended, sources)
	}
	// Still suspended: a right code from a new source is not looked at.
	noDelay()
	var held *SecondStepSuspended
	if _, _, err := p.Login(ctx, "alice", pw, "203.0.113.1"); !errors.As(err, &held) {
		t.Fatalf("a new source while suspended: %v", err)
	}
	// After it, one try: a wrong one suspends again at once.
	*now = held.Until
	_, _, err := p.Login(ctx, "alice", pw, "203.0.113.2")
	var second *SecondStepRequired
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	var refused *Refused
	if _, _, _, err := p.SecondStep(ctx, second.Token, wrongCode(secret, *now), "", "203.0.113.2"); !errors.As(err, &refused) || !refused.Suspended {
		t.Fatalf("a wrong code after the suspension: %v %+v", err, refused)
	}
	if _, _, err := p.Login(ctx, "alice", pw, "203.0.113.3"); !errors.As(err, &held) {
		t.Fatalf("suspended again: %v", err)
	}
	// A code guessed through turning the second step off counts the same.
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_suspended_until = NULL, second_step_failures = $1", MaxSecondStepFailures-1); err != nil {
		t.Fatal(err)
	}
	noDelay()
	_, _, err = p.Login(ctx, "alice", pw, "203.0.113.4")
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	_, sid, _, err := p.SecondStep(ctx, second.Token, totpCode(secret, totpStep(*now)), "", "203.0.113.4")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&n)
	if n != 0 {
		t.Errorf("a right code left %d", n)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = $1", MaxSecondStepFailures-1); err != nil {
		t.Fatal(err)
	}
	if err := p.DisableTOTP(ctx, sid, wrongCode(secret, *now), "", "203.0.113.5"); !errors.As(err, &refused) || !refused.Suspended {
		t.Errorf("disable with a wrong code: %v %+v", err, refused)
	}
	if err := p.DisableTOTP(ctx, sid, totpCode(secret, totpStep(*now)+1), "", "203.0.113.5"); !errors.As(err, &held) {
		t.Errorf("disable while suspended: %v", err)
	}
	// The administrator's way out.
	if err := p.Unlock(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Login(ctx, "alice", pw, "203.0.113.6"); !errors.As(err, &second) {
		t.Errorf("after unlock: %v", err)
	}
}

// Turning the second step on takes the password (review H-2), a wrong one
// counted as a failed sign-in; the session it gives ends when the one it
// replaces would have.
func TestPGEnrolmentNeedsPassword(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.MaxFailures = 3
	p.UseLimits(FixedLimits(lim))
	var refused *Refused
	for i := range 3 {
		if _, err := p.BeginTOTP(ctx, id, "not the password", src); !errors.As(err, &refused) || refused.Reason != "password" || refused.Locked != (i == 2) {
			t.Fatalf("wrong password %d: %v %+v", i, err, refused)
		}
	}
	if _, err := p.BeginTOTP(ctx, id, pw, src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("locked: %v", err)
	}
	if _, err := p.BeginTOTP(ctx, id, pw, "198.51.100.9"); err != nil {
		t.Fatalf("from another source: %v", err)
	}
	if _, err := p.BeginTOTP(ctx, id, "", "198.51.100.9"); !errors.As(err, &refused) {
		t.Errorf("no password: %v", err)
	}
	var started time.Time
	_ = p.pool.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1", digest(id)).Scan(&started)
	// Idle for long enough to tell the starts apart, the session kept.
	lim = DefaultLimits
	lim.IdleTimeout = 8 * time.Hour
	p.UseLimits(FixedLimits(lim))
	*now = now.Add(time.Hour)
	e, err := p.BeginTOTP(ctx, id, pw, "198.51.100.9")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(e.Secret)
	_, sid, err := p.ConfirmTOTP(ctx, id, totpCode(secret, totpStep(*now)))
	if err != nil {
		t.Fatal(err)
	}
	var created, expires time.Time
	_ = p.pool.QueryRow(ctx, "SELECT created, expires FROM sessions WHERE id = $1", digest(sid)).Scan(&created, &expires)
	if !created.Equal(started) || !expires.Equal(started.Add(DefaultLimits.AbsoluteTimeout)) {
		t.Errorf("the new session starts %v, ends %v; the old one started %v", created, expires, started)
	}
	// Off again and on again: still the first start.
	*now = now.Add(time.Minute)
	if err := p.DisableTOTP(ctx, sid, "", pw, "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	e, err = p.BeginTOTP(ctx, sid, pw, "198.51.100.9")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ = b32.DecodeString(e.Secret)
	_, sid2, err := p.ConfirmTOTP(ctx, sid, totpCode(secret, totpStep(*now)))
	if err != nil {
		t.Fatal(err)
	}
	_ = p.pool.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1", digest(sid2)).Scan(&created)
	if !created.Equal(started) {
		t.Errorf("after off and on: starts %v, not %v", created, started)
	}
	*now = started.Add(DefaultLimits.AbsoluteTimeout)
	if _, err := p.Session(ctx, sid2); !errors.Is(err, ErrNoSession) {
		t.Errorf("past the first session's absolute lifetime: %v", err)
	}
}

// Each suspension after the first is twice as long as the last, from the
// lock time up to MaxSecondStepSuspension (review M-1); a sign-in with the
// password and a right code starts again from the lock time.
func TestPGSecondStepSuspensionDoubles(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.LockFor = 5 * time.Minute
	p.UseLimits(FixedLimits(lim))
	secret, _, _ := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	n := 0
	try := func() *Refused {
		t.Helper()
		if _, err := p.pool.Exec(ctx, "UPDATE accounts SET failures = 0"); err != nil {
			t.Fatal(err)
		}
		n++
		source := fmt.Sprintf("198.51.100.%d", n)
		_, _, err := p.Login(ctx, "alice", pw, source)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatalf("try %d: %v", n, err)
		}
		_, _, _, err = p.SecondStep(ctx, second.Token, wrongCode(secret, *now), "", source)
		var refused *Refused
		if !errors.As(err, &refused) {
			t.Fatalf("try %d: %v", n, err)
		}
		return refused
	}
	held := func() time.Duration {
		t.Helper()
		var until time.Time
		if err := p.pool.QueryRow(ctx, "SELECT second_step_suspended_until FROM accounts WHERE name = 'alice'").Scan(&until); err != nil {
			t.Fatal(err)
		}
		var h *SecondStepSuspended
		if _, _, err := p.Login(ctx, "alice", pw, "203.0.113.200"); !errors.As(err, &h) || !h.Until.Equal(until) {
			t.Fatalf("not refused as suspended: %v", err)
		}
		return until.Sub(*now)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = $1", MaxSecondStepFailures-1); err != nil {
		t.Fatal(err)
	}
	want := lim.LockFor
	for i := range 10 {
		if r := try(); !r.Suspended {
			t.Fatalf("suspension %d: %+v", i, r)
		}
		if got := held(); got != want {
			t.Errorf("suspension %d lasts %v, want %v", i, got, want)
		}
		*now = now.Add(want)
		want = min(2*want, MaxSecondStepSuspension)
	}
	if want != MaxSecondStepSuspension {
		t.Fatalf("never reached the cap: %v", want)
	}
	// The password and a right code end the count: the next suspension is
	// the lock time again.
	_, _, err := p.Login(ctx, "alice", pw, "203.0.113.201")
	var second *SecondStepRequired
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	if _, _, _, err := p.SecondStep(ctx, second.Token, totpCode(secret, totpStep(*now)), "", "203.0.113.201"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = $1", MaxSecondStepFailures-1); err != nil {
		t.Fatal(err)
	}
	if r := try(); !r.Suspended {
		t.Fatalf("after a right code: %+v", r)
	}
	if got := held(); got != lim.LockFor {
		t.Errorf("after a right code the suspension lasts %v", got)
	}
}

// A new password, the account's own or an administrator's, ends the wrong
// codes counted and the second steps the old one opened (review L-D).
func TestPGNewPasswordForgetsSecondSteps(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, _, sid := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	pending := func(source string) string {
		t.Helper()
		_, _, err := p.Login(ctx, "alice", pw, source)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatal(err)
		}
		return second.Token
	}
	state := func() (int, bool, int) {
		t.Helper()
		var failures, steps int
		var until *time.Time
		if err := p.pool.QueryRow(ctx, `SELECT second_step_failures, second_step_suspended_until,
			(SELECT count(*) FROM login_second_steps WHERE account = 'alice') FROM accounts WHERE name = 'alice'`).Scan(&failures, &until, &steps); err != nil {
			t.Fatal(err)
		}
		return failures, until != nil, steps
	}
	token := pending("198.51.100.1")
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = 7"); err != nil {
		t.Fatal(err)
	}
	const next = "another long enough passphrase"
	if _, err := p.ChangePassword(ctx, sid, pw, next, src); err != nil {
		t.Fatal(err)
	}
	if f, held, steps := state(); f != 0 || held || steps != 0 {
		t.Errorf("after a change: %d wrong codes, suspended %v, %d second steps", f, held, steps)
	}
	var refused *Refused
	if _, _, _, err := p.SecondStep(ctx, token, totpCode(secret, totpStep(*now)), "", "198.51.100.1"); !errors.As(err, &refused) || refused.Reason != "second-step-token" {
		t.Errorf("the old password's second step: %v", err)
	}
	// The administrator's reset.
	_, _, err := p.Login(ctx, "alice", next, "198.51.100.2")
	var second *SecondStepRequired
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = $1, second_step_suspended_until = $2",
		MaxSecondStepFailures+2, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := p.ResetPassword(ctx, "alice", "a third long enough passphrase"); err != nil {
		t.Fatal(err)
	}
	if f, held, steps := state(); f != 0 || held || steps != 0 {
		t.Errorf("after a reset: %d wrong codes, suspended %v, %d second steps", f, held, steps)
	}
	if _, _, _, err := p.SecondStep(ctx, second.Token, totpCode(secret, totpStep(*now)), "", "198.51.100.2"); !errors.As(err, &refused) || refused.Reason != "second-step-token" {
		t.Errorf("a second step from before the reset: %v", err)
	}
}
