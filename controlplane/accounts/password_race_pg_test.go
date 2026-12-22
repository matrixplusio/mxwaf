package accounts

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Until the sign-in rules were ever read, the control plane's Holder gives
// the built-in rules with requireTOTP on where codes can be checked (review
// H-1). Under those, a session opened while the stored rules required
// two-step verification still may only set it up, and it may not be turned
// off: what is stored is not known, so it is not taken as off.
func TestPGRulesNotKnownKeepTwoStep(t *testing.T) {
	p, now, _ := twoStepPG(t)
	ctx := context.Background()
	stored := DefaultLimits
	stored.RequireTOTP = true
	stored.MinPassword = 20
	p.UseLimits(FixedLimits(stored))
	if _, err := p.Create(ctx, Account{Name: "bob", Role: Admin, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET must_change = false"); err != nil {
		t.Fatal(err)
	}
	a, bobSID, err := p.Login(ctx, "bob", pw, "198.51.100.7")
	if err != nil || !a.MustEnrollTOTP {
		t.Fatalf("bob under the stored rules: %+v %v", a, err)
	}
	_, aliceOld, err := p.Login(ctx, "alice", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	_, _, aliceSID := enrol(t, p, now, aliceOld)

	// Restarted, the rules not read yet: what the Holder gives then.
	unknown := DefaultLimits
	unknown.RequireTOTP = p.TOTPAvailable()
	p.UseLimits(FixedLimits(unknown))
	if s, err := p.Session(ctx, bobSID); err != nil || !s.MustEnrollTOTP {
		t.Errorf("bob's set-up-only session: %+v %v", s, err)
	}
	if err := p.DisableTOTP(ctx, aliceSID, "", pw, src); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("two-step verification turned off while the rules are not known: %v", err)
	}
}

// A sign-in with a password that is changed between its check and what it
// writes (review M-1) gets nothing: no session, no second-step token, and
// the refusal of a wrong password.
func TestPGSignInLosesToPasswordChange(t *testing.T) {
	p, now, aliceSID := twoStepPG(t)
	ctx := context.Background()
	if _, err := p.Create(ctx, Account{Name: "carol", Role: Viewer, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET must_change = false"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterPasswordChecked = func() {} })
	count := func(table, name string) int {
		var n int
		if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE account = $1", name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// No two-step verification: the session would be a whole one.
	_, carolSID, err := p.Login(ctx, "carol", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	afterPasswordChecked = func() {
		afterPasswordChecked = func() {}
		if _, err := p.ChangePassword(ctx, carolSID, pw, "a fresh long passphrase one", src); err != nil {
			t.Errorf("change: %v", err)
		}
	}
	var refused *Refused
	if _, id, err := p.Login(ctx, "carol", pw, "198.51.100.20"); !errors.As(err, &refused) || refused.Reason != "password" || id != "" {
		t.Fatalf("old password, changed meanwhile: %q %v", id, err)
	}
	if n := count("sessions", "carol"); n != 1 {
		t.Errorf("carol holds %d sessions, want the change's only", n)
	}
	// Counted as a wrong password.
	var failures int
	if err := p.pool.QueryRow(ctx, "SELECT failures FROM accounts WHERE name = 'carol'").Scan(&failures); err != nil || failures != 1 {
		t.Errorf("failures %d %v", failures, err)
	}
	// An administrator's reset the same.
	afterPasswordChecked = func() {
		afterPasswordChecked = func() {}
		if err := p.ResetPassword(ctx, "carol", "an administrator's reset one"); err != nil {
			t.Errorf("reset: %v", err)
		}
	}
	if _, _, err := p.Login(ctx, "carol", "a fresh long passphrase one", "198.51.100.21"); !errors.As(err, &refused) || refused.Reason != "password" {
		t.Errorf("after a reset meanwhile: %v", err)
	}
	if n := count("sessions", "carol"); n != 0 {
		t.Errorf("carol holds %d sessions after the reset", n)
	}

	// Two-step verification on: the second-step token.
	_, _, aliceSID = enrol(t, p, now, aliceSID)
	*now = now.Add(time.Minute)
	afterPasswordChecked = func() {
		afterPasswordChecked = func() {}
		if _, err := p.ChangePassword(ctx, aliceSID, pw, "a second fresh long passphrase", src); err != nil {
			t.Errorf("change: %v", err)
		}
	}
	if _, _, err := p.Login(ctx, "alice", pw, "198.51.100.22"); !errors.As(err, &refused) || refused.Reason != "password" {
		t.Fatalf("old password, changed meanwhile, two-step on: %v", err)
	}
	if n := count("login_second_steps", "alice"); n != 0 {
		t.Errorf("%d second-step tokens from the old password", n)
	}
	// The new password still opens the second step.
	var second *SecondStepRequired
	if _, _, err := p.Login(ctx, "alice", "a second fresh long passphrase", "198.51.100.23"); !errors.As(err, &second) {
		t.Errorf("new password: %v", err)
	}
}

// Many sign-ins with the old password running while it is changed (review
// M-1, which saw 24 of 24 sessions and 20 of 24 tokens outlive the
// change): none outlives it. Each from its own source, so that the
// refusals counted lock nothing.
func TestPGSignInsRacingPasswordChanges(t *testing.T) {
	p, now, aliceSID := twoStepPG(t)
	ctx := context.Background()
	if _, err := p.Create(ctx, Account{Name: "carol", Role: Viewer, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET must_change = false"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, _, err := p.Login(ctx, "carol", pw, src); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	const rounds = 24
	race := func(name, cur string, i int, change func() error) error {
		var wg sync.WaitGroup
		var err error
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(float64(took) * (0.9 + 0.05*float64(i%12))))
			_, _, err = p.Login(ctx, name, cur, fmt.Sprintf("198.51.100.%d", 100+i))
		}()
		if cerr := change(); cerr != nil {
			t.Fatal(cerr)
		}
		wg.Wait()
		_, _ = p.pool.Exec(ctx, "DELETE FROM login_sources")
		return err
	}

	// No two-step verification: whole sessions.
	cur := pw
	lost, won := 0, 0
	for i := range rounds {
		_, sid, err := p.Login(ctx, "carol", cur, src)
		if err != nil {
			t.Fatal(err)
		}
		next := fmt.Sprintf("a new long enough passphrase %02d", i)
		var changed string
		err = race("carol", cur, i, func() error {
			var err error
			changed, err = p.ChangePassword(ctx, sid, cur, next, src)
			return err
		})
		cur = next
		var refused *Refused
		switch {
		case err == nil:
			won++
		case errors.As(err, &refused) && refused.Reason == "password":
			lost++
		default:
			t.Fatalf("round %d: %v", i, err)
		}
		// Whatever the old password got is gone: only the change's session.
		var n int
		if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account = 'carol' AND id <> $1", digest(changed)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("round %d: %d sessions outlived the change", i, n)
		}
		_, _ = p.pool.Exec(ctx, "DELETE FROM sessions WHERE account = 'carol'")
	}
	t.Logf("sessions: %d sign-ins before the change (ended by it), %d refused as changed meanwhile", won, lost)

	// Two-step verification on: second-step tokens.
	_, _, aliceSID = enrol(t, p, now, aliceSID)
	*now = now.Add(time.Minute)
	cur = pw
	lost, won = 0, 0
	for i := range rounds {
		next := fmt.Sprintf("another long enough passphrase %02d", i)
		err := race("alice", cur, i, func() error {
			var err error
			aliceSID, err = p.ChangePassword(ctx, aliceSID, cur, next, src)
			return err
		})
		cur = next
		var refused *Refused
		var second *SecondStepRequired
		switch {
		case errors.As(err, &second):
			won++
		case errors.As(err, &refused) && refused.Reason == "password":
			lost++
		default:
			t.Fatalf("round %d: %v", i, err)
		}
		var n int
		if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM login_second_steps WHERE account = 'alice'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("round %d: %d second-step tokens outlived the change", i, n)
		}
	}
	t.Logf("tokens: %d made before the change (ended by it), %d refused as changed meanwhile", won, lost)
}

// Tries running at once that take every turn are told the suspension
// stored, or the longest the next try sets, never less (review L-3).
func TestSuspensionAfter(t *testing.T) {
	lock := 15 * time.Minute
	for _, c := range []struct {
		tries int
		want  time.Duration
	}{
		{1, lock}, {MaxSecondStepFailures, lock}, {MaxSecondStepFailures + 1, 2 * lock}, {MaxSecondStepFailures + 2, 4 * lock},
		{MaxSecondStepFailures + 6, 64 * lock}, {MaxSecondStepFailures + 7, MaxSecondStepSuspension}, {MaxSecondStepFailures + 1000, MaxSecondStepSuspension},
	} {
		if got := suspensionAfter(lock, c.tries); got != c.want {
			t.Errorf("%d tries: %v, want %v", c.tries, got, c.want)
		}
	}
	if got := suspensionAfter(MaxSecondStepSuspension, MaxSecondStepFailures+40); got != MaxSecondStepSuspension {
		t.Errorf("at the cap: %v", got)
	}
}

// Review 4 M-1: a second step whose token the old password got opens no
// session once the password is changed, whether the change commits while
// it sleeps (accountDelay, raised by wrong passwords from anywhere) or
// between the right code and the session.
func TestPGSecondStepRacingPasswordChange(t *testing.T) {
	for _, during := range []string{"delay", "before-session"} {
		t.Run(during, func(t *testing.T) {
			p, now, aliceSID := twoStepPG(t)
			ctx := context.Background()
			secret, _, aliceSID := enrol(t, p, now, aliceSID)
			*now = now.Add(time.Minute)
			const from = "198.51.100.50"
			var second *SecondStepRequired
			if _, _, err := p.Login(ctx, "alice", pw, from); !errors.As(err, &second) {
				t.Fatalf("login: %v", err)
			}
			change := func() {
				if _, err := p.ChangePassword(ctx, aliceSID, pw, "the owner's brand new passphrase", src); err != nil {
					t.Errorf("change: %v", err)
				}
			}
			type res struct {
				id  string
				err error
			}
			done := make(chan res, 1)
			code := totpCode(secret, totpStep(*now))
			if during == "delay" {
				// What wrong passwords from a few sources leave: a 1 s delay.
				if _, err := p.pool.Exec(ctx, "UPDATE accounts SET failures = 7 WHERE name = 'alice'"); err != nil {
					t.Fatal(err)
				}
				go func() {
					_, id, _, err := p.SecondStep(ctx, second.Token, code, "", from)
					done <- res{id, err}
				}()
				time.Sleep(300 * time.Millisecond)
				change()
			} else {
				beforeSecondStepSession = change
				t.Cleanup(func() { beforeSecondStepSession = func() {} })
				go func() {
					_, id, _, err := p.SecondStep(ctx, second.Token, code, "", from)
					done <- res{id, err}
				}()
			}
			r := <-done
			var refused *Refused
			if !errors.As(r.err, &refused) || refused.Reason != "password" {
				t.Fatalf("second step after the change: id=%v err=%v, want a wrong password", r.id != "", r.err)
			}
			var n int
			if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account = 'alice'").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("alice has %d sessions, want only the change's", n)
			}
			// The right code is given back: no wrong code counted.
			var tries int
			if err := p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&tries); err != nil {
				t.Fatal(err)
			}
			if tries != 0 {
				t.Errorf("second-step failures %d, want 0", tries)
			}
		})
	}
}
