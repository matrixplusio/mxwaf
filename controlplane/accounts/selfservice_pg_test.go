package accounts

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// noDelay drops the account's failures in a row, whose delay is no part of
// what is tested and only slows it.
func noDelay(t *testing.T, p *PG) {
	t.Helper()
	if _, err := p.pool.Exec(context.Background(), "UPDATE accounts SET failures = 0"); err != nil {
		t.Fatal(err)
	}
}

// Re-authentication: bound to the session it was made in, for ReauthFor
// and never past the session's end; a wrong password counts as a failed
// sign-in, lock included, and the lock is counted once.
func TestPGReauth(t *testing.T) {
	p, now, a := twoStepPG(t)
	ctx := context.Background()
	_, b, err := p.Login(ctx, "alice", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	// A sign-in is a proof itself (walk 2026-12-21), for ReauthFor.
	for _, id := range []string{a, b} {
		if pr, err := p.Proven(ctx, id); pr != ProofSignIn || err != nil {
			t.Fatalf("right after signing in: %v %v", pr, err)
		}
	}
	*now = now.Add(ReauthFor)
	if ok, err := p.Fresh(ctx, a); ok || err != nil {
		t.Fatalf("fresh before: %v %v", ok, err)
	}
	var refused *Refused
	if err := p.Reauth(ctx, a, "not the password", "", "", src); !errors.As(err, &refused) || refused.Reason != "password" {
		t.Fatalf("wrong: %v", err)
	}
	var tries int
	if err := p.pool.QueryRow(ctx, "SELECT tries FROM login_failures WHERE account = 'alice' AND source = $1", src).Scan(&tries); err != nil || tries != 1 {
		t.Errorf("a wrong one is not counted: %d %v", tries, err)
	}
	if ok, _ := p.Fresh(ctx, a); ok {
		t.Error("fresh after a wrong one")
	}
	if err := p.Reauth(ctx, a, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.Fresh(ctx, a); !ok {
		t.Error("not fresh after")
	}
	if ok, _ := p.Fresh(ctx, b); ok {
		t.Error("another session of the account is fresh too")
	}
	// A right one clears the source's count, as a sign-in does.
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM login_failures WHERE account = 'alice'").Scan(&tries); err != nil || tries != 0 {
		t.Errorf("count after a right one: %d %v", tries, err)
	}
	*now = now.Add(ReauthFor - time.Second)
	if ok, _ := p.Fresh(ctx, a); !ok {
		t.Error("expired early")
	}
	*now = now.Add(time.Second)
	if ok, _ := p.Fresh(ctx, a); ok {
		t.Error("still fresh at ReauthFor")
	}
	// Never past the session's own end.
	var created time.Time
	if err := p.pool.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1", digest(a)).Scan(&created); err != nil {
		t.Fatal(err)
	}
	*now = created.Add(AbsoluteTimeout - 2*time.Minute)
	if _, err := p.pool.Exec(ctx, "UPDATE sessions SET last_seen = $2 WHERE id = $1", digest(a), *now); err != nil {
		t.Fatal(err)
	}
	if err := p.Reauth(ctx, a, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	var until time.Time
	if err := p.pool.QueryRow(ctx, "SELECT reauth_until FROM sessions WHERE id = $1", digest(a)).Scan(&until); err != nil || !until.Equal(created.Add(AbsoluteTimeout)) {
		t.Errorf("past the session's end: %v %v", until, err)
	}
	// A renewed session starts unproven: a password change makes one.
	b2, err := p.ChangePassword(ctx, a, pw, pw+" and more", src)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.Fresh(ctx, b2); ok {
		t.Error("the renewed session carries the proof")
	}
	// Wrong passwords lock the source out, as at sign-in, and the lock is
	// counted once.
	lim := DefaultLimits
	lim.MaxFailures = 3
	p.UseLimits(FixedLimits(lim))
	before := LocksTotal()
	for i := range 3 {
		noDelay(t, p)
		err := p.Reauth(ctx, b2, "not the password", "", "", src)
		if !errors.As(err, &refused) || refused.Locked != (i == 2) {
			t.Fatalf("try %d: %v %+v", i, err, refused)
		}
	}
	if got := LocksTotal() - before; got != 1 {
		t.Errorf("locks counted: %d", got)
	}
	noDelay(t, p)
	if err := p.Reauth(ctx, b2, pw+" and more", "", "", src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("the right password while locked: %v", err)
	}
	if _, _, err := p.Login(ctx, "alice", pw+" and more", src); !errors.As(err, &refused) || refused.Reason != "locked" {
		t.Errorf("sign-in while locked: %v", err)
	}
	if ok, _ := p.Fresh(ctx, b2); ok {
		t.Error("fresh while locked")
	}
	// Another source is not locked.
	if err := p.Reauth(ctx, b2, pw+" and more", "", "", "192.0.2.9"); err != nil {
		t.Errorf("another source: %v", err)
	}
}

// With a code: counted with the second step's wrong codes, suspended with
// them, and a right one neither clears that count nor is taken twice.
func TestPGReauthCode(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, _, sid := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, sid, "", wrongCode(secret, *now), "", src); err == nil {
		t.Fatal("a wrong code passes")
	}
	var n int
	if err := p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("second-step count: %d %v", n, err)
	}
	code := totpCode(secret, totpStep(*now))
	if err := p.Reauth(ctx, sid, "", code, "", src); err != nil {
		t.Fatal(err)
	}
	if err := p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&n); err != nil || n != 1 {
		t.Errorf("a right code changed the count: %d %v", n, err)
	}
	if ok, _ := p.Fresh(ctx, sid); !ok {
		t.Error("not fresh")
	}
	var refused *Refused
	if err := p.Reauth(ctx, sid, "", code, "", src); !errors.As(err, &refused) {
		t.Errorf("a code taken twice: %v", err)
	}
	// Suspended after MaxSecondStepFailures in a row, from any source.
	var suspended bool
	for i := 0; i < MaxSecondStepFailures; i++ {
		noDelay(t, p)
		err := p.Reauth(ctx, sid, "", wrongCode(secret, *now), "", fmt.Sprintf("198.51.100.%d", i))
		if errors.As(err, &refused) && refused.Suspended {
			suspended = true
		}
	}
	if !suspended {
		t.Fatal("never suspended")
	}
	var held *SecondStepSuspended
	if err := p.Reauth(ctx, sid, "", totpCode(secret, totpStep(*now)+1), "", "198.51.100.200"); !errors.As(err, &held) {
		t.Errorf("while suspended: %v", err)
	}
	// The password still proves the owner.
	noDelay(t, p)
	if err := p.Reauth(ctx, sid, pw, "", "", "198.51.100.201"); err != nil {
		t.Errorf("password while codes are suspended: %v", err)
	}
	if err := p.Reauth(ctx, sid, "", "123456", "", src); err == nil {
		t.Error("code and nothing else passes")
	}
	if err := p.Reauth(ctx, sid, pw, "123456", "", src); !errors.Is(err, ErrWrongCode) {
		t.Errorf("both: %v", err)
	}
}

// One's own sessions: listed with where they came from, ended one by one or
// all but this one; another account's are not found.
func TestPGOwnSessions(t *testing.T) {
	p, _, a := twoStepPG(t)
	ctx := WithClient(context.Background(), "203.0.113.7", "Mozilla/5.0 \x00é"+string(make([]byte, 400)))
	_, b, err := p.Login(ctx, "alice", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(context.Background(), Account{Name: "bob", Role: Viewer, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	_, bob, err := p.Login(ctx, "bob", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	list, err := p.Sessions(ctx, b)
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	hex16 := regexp.MustCompile(`^[0-9a-f]{16}$`)
	var other string
	for _, s := range list {
		if !hex16.MatchString(s.ID) || s.Expires.IsZero() {
			t.Errorf("%+v", s)
		}
		if s.Current {
			if s.ID != SessionRef(b) || s.Source != "203.0.113.7" || len(s.UserAgent) != maxUserAgent || !regexp.MustCompile(`^[ -~]+$`).MatchString(s.UserAgent) {
				t.Errorf("current: %+v", s)
			}
		} else {
			other = s.ID
			if s.Source != "" || s.UserAgent != "" {
				t.Errorf("a session opened without a client: %+v", s)
			}
		}
	}
	if other != SessionRef(a) {
		t.Errorf("other: %s", other)
	}
	// Bob cannot end alice's, nor tell it from none.
	for _, ref := range []string{SessionRef(a), "0000000000000000", "not one"} {
		if _, err := p.EndSession(ctx, bob, ref); !errors.Is(err, ErrNoSuchSession) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	if _, err := p.Session(ctx, a); err != nil {
		t.Fatal("ended by another account")
	}
	if current, err := p.EndSession(ctx, b, SessionRef(a)); err != nil || current {
		t.Fatalf("%v %v", current, err)
	}
	if _, err := p.Session(ctx, a); !errors.Is(err, ErrNoSession) {
		t.Error("not ended")
	}
	_, c, _ := p.Login(ctx, "alice", pw, src)
	_, d, _ := p.Login(ctx, "alice", pw, src)
	if n, err := p.EndOtherSessions(ctx, b); err != nil || n != 2 {
		t.Errorf("others: %d %v", n, err)
	}
	for _, id := range []string{c, d} {
		if _, err := p.Session(ctx, id); !errors.Is(err, ErrNoSession) {
			t.Error("another left")
		}
	}
	if _, err := p.Session(ctx, bob); err != nil {
		t.Error("bob's ended too")
	}
	if current, err := p.EndSession(ctx, b, SessionRef(b)); err != nil || !current {
		t.Errorf("own: %v %v", current, err)
	}
	if n, err := p.EndAccountSessions(ctx, "bob"); err != nil || n != 1 {
		t.Errorf("bob's: %d %v", n, err)
	}
	if _, err := p.EndAccountSessions(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody: %v", err)
	}
}

// New recovery codes: only proven with the second factor, all at once,
// the old ones void. A password alone mints no factor (review H-1); a
// recovery code proves, used up, and a wrong one counts as a wrong code.
func TestPGNewRecoveryCodes(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, old, sid := enrol(t, p, now, id)
	if _, _, err := p.NewRecoveryCodes(ctx, sid); !errors.Is(err, ErrFactorRequired) {
		t.Fatalf("without re-authentication: %v", err)
	}
	if n, _ := p.RecoveryCodesLeft(ctx, "alice"); n != recoveryCodes {
		t.Fatalf("left: %d", n)
	}
	if err := p.Reauth(ctx, sid, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	if pr, err := p.Proven(ctx, sid); pr != ProofPassword || err != nil {
		t.Fatalf("by password: %v %v", pr, err)
	}
	if _, _, err := p.NewRecoveryCodes(ctx, sid); !errors.Is(err, ErrFactorRequired) {
		t.Fatalf("with the password only: %v", err)
	}
	var refused *Refused
	if err := p.Reauth(ctx, sid, "", "", "not-a-recovery-code", src); !errors.As(err, &refused) || refused.Reason != "second-step" {
		t.Fatalf("a wrong recovery code: %v", err)
	}
	var tries int
	if err := p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&tries); err != nil || tries != 1 {
		t.Errorf("a wrong recovery code is not counted: %d %v", tries, err)
	}
	if pr, _ := p.Proven(ctx, sid); pr != ProofPassword {
		t.Errorf("a wrong recovery code changed the proof: %v", pr)
	}
	if err := p.Reauth(ctx, sid, "", "", old[1], src); err != nil {
		t.Fatalf("a recovery code: %v", err)
	}
	if pr, _ := p.Proven(ctx, sid); pr != ProofRecovery {
		t.Errorf("by a recovery code: %v", pr)
	}
	if n, _ := p.RecoveryCodesLeft(ctx, "alice"); n != recoveryCodes-1 {
		t.Errorf("not used up: %d", n)
	}
	if err := p.Reauth(ctx, sid, "", "", old[1], src); err == nil {
		t.Error("a recovery code taken twice")
	}
	if err := p.Reauth(ctx, sid, "", "", old[2], src); err != nil {
		t.Fatal(err)
	}
	// On a recovery code's proof the renewal is counted, for an alert
	// (review 2 M-A); on a current code's it is not.
	before := RecoveryProofChangesTotal()
	codes, proof, err := p.NewRecoveryCodes(ctx, sid)
	if err != nil || len(codes) != recoveryCodes || proof != ProofRecovery {
		t.Fatal(codes, proof, err)
	}
	if n := RecoveryProofChangesTotal() - before; n != 1 {
		t.Errorf("counted %d", n)
	}
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, sid, "", totpCode(secret, totpStep(*now)), "", src); err != nil {
		t.Fatal(err)
	}
	if pr, _ := p.Proven(ctx, sid); pr != ProofCode {
		t.Errorf("by a code: %v", pr)
	}
	codes, proof, err = p.NewRecoveryCodes(ctx, sid)
	if err != nil || len(codes) != recoveryCodes || proof != ProofCode {
		t.Fatal(codes, proof, err)
	}
	if n := RecoveryProofChangesTotal() - before; n != 1 {
		t.Errorf("a code's proof counted: %d", n)
	}
	if n, _ := p.RecoveryCodesLeft(ctx, "alice"); n != recoveryCodes {
		t.Errorf("left after: %d", n)
	}
	signIn := func(recovery string) error {
		_, _, err := p.Login(ctx, "alice", pw, src)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatal(err)
		}
		_, _, _, err = p.SecondStep(ctx, second.Token, "", recovery, src)
		return err
	}
	if err := signIn(old[0]); err == nil {
		t.Error("an old code still works")
	}
	if err := signIn(codes[0]); err != nil {
		t.Errorf("a new code: %v", err)
	}
}

// A new authenticator: only fresh; the old one works until a code of the
// new one is sent within the time; a wrong or late code changes nothing;
// taken once; the other sessions end, the session keeps its start, and
// the recovery codes stay.
func TestPGRebind(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	lim := DefaultLimits
	lim.RequireTOTP = true
	p.UseLimits(FixedLimits(lim))
	secret, recovery, sid := enrol(t, p, now, id)
	if _, _, err := p.BeginRebind(ctx, sid); !errors.Is(err, ErrFactorRequired) {
		t.Fatalf("without re-authentication: %v", err)
	}
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, sid, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.BeginRebind(ctx, sid); !errors.Is(err, ErrFactorRequired) {
		t.Fatalf("with the password only: %v", err)
	}
	if err := p.Reauth(ctx, sid, "", totpCode(secret, totpStep(*now)), "", src); err != nil {
		t.Fatal(err)
	}
	before := RecoveryProofChangesTotal()
	e, proof, err := p.BeginRebind(ctx, sid)
	if err != nil || proof != ProofCode {
		t.Fatal(proof, err)
	}
	fresh, err := b32.DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	// Another session of the account, even one proven with a code, cannot
	// confirm it (review L-3): nothing changes, the session that began it
	// still can.
	_, tok, err := p.Login(ctx, "alice", pw, src)
	var waiting *SecondStepRequired
	if !errors.As(err, &waiting) {
		t.Fatal(tok, err)
	}
	_, otherSession, _, err := p.SecondStep(ctx, waiting.Token, "", recovery[0], src)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.ConfirmRebind(ctx, otherSession, totpCode(fresh, totpStep(*now))); !errors.Is(err, ErrNoEnrollment) {
		t.Fatalf("another session confirms: %v", err)
	}
	if _, err := p.Session(ctx, sid); err != nil {
		t.Fatalf("another session's try ended the one that began: %v", err)
	}
	recovery = recovery[1:]
	// A wrong code: nothing changes, the old authenticator works.
	if _, _, err := p.ConfirmRebind(ctx, sid, wrongCode(fresh, *now)); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("wrong: %v", err)
	}
	if _, _, err := p.ConfirmRebind(ctx, sid, totpCode(secret, totpStep(*now))); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("the old authenticator's code confirms: %v", err)
	}
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, sid, "", totpCode(secret, totpStep(*now)), "", src); err != nil {
		t.Fatalf("the old authenticator stopped: %v", err)
	}
	var created time.Time
	if err := p.pool.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1", digest(sid)).Scan(&created); err != nil {
		t.Fatal(err)
	}
	_, _, err = p.Login(ctx, "alice", pw, src)
	var second *SecondStepRequired
	if !errors.As(err, &second) {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	newID, proof, err := p.ConfirmRebind(ctx, sid, totpCode(fresh, totpStep(*now)))
	if err != nil || proof != ProofCode {
		t.Fatal(proof, err)
	}
	if n := RecoveryProofChangesTotal() - before; n != 0 {
		t.Errorf("a code's proof counted: %d", n)
	}
	if _, _, err := p.ConfirmRebind(ctx, newID, totpCode(fresh, totpStep(*now))); !errors.Is(err, ErrNoEnrollment) {
		t.Errorf("taken twice: %v", err)
	}
	if _, err := p.Session(ctx, sid); !errors.Is(err, ErrNoSession) {
		t.Error("the session before stays")
	}
	var c2 time.Time
	var until *time.Time
	if err := p.pool.QueryRow(ctx, "SELECT created, reauth_until FROM sessions WHERE id = $1", digest(newID)).Scan(&c2, &until); err != nil || !c2.Equal(created) || until != nil {
		t.Errorf("renewed: %v %v %v", c2, until, err)
	}
	// The second step waiting with the old authenticator in mind is gone.
	if _, _, _, err := p.SecondStep(ctx, second.Token, totpCode(fresh, totpStep(*now)+1), "", src); err == nil {
		t.Error("an old second step goes on")
	}
	if n, _ := p.RecoveryCodesLeft(ctx, "alice"); n != len(recovery) {
		t.Errorf("recovery codes: %d", n)
	}
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, newID, "", totpCode(secret, totpStep(*now)), "", src); err == nil {
		t.Error("the old authenticator still works")
	}
	if err := p.Reauth(ctx, newID, "", totpCode(fresh, totpStep(*now)), "", src); err != nil {
		t.Errorf("the new one: %v", err)
	}
	// Late: past enrollFor nothing is swapped.
	e, _, err = p.BeginRebind(ctx, newID)
	if err != nil {
		t.Fatal(err)
	}
	late, _ := b32.DecodeString(e.Secret)
	*now = now.Add(enrollFor)
	if _, _, err := p.ConfirmRebind(ctx, newID, totpCode(late, totpStep(*now))); !errors.Is(err, ErrNoEnrollment) {
		t.Errorf("late: %v", err)
	}
	if err := p.Reauth(ctx, newID, "", totpCode(fresh, totpStep(*now)), "", src); err != nil {
		t.Errorf("after a late confirmation: %v", err)
	}
	// Begun on a recovery code: the confirmation says so and is counted,
	// though the session was proven with a code in between (review 2 M-A).
	if err := p.Reauth(ctx, newID, "", "", recovery[0], src); err != nil {
		t.Fatal(err)
	}
	e, proof, err = p.BeginRebind(ctx, newID)
	if err != nil || proof != ProofRecovery {
		t.Fatal(proof, err)
	}
	third, _ := b32.DecodeString(e.Secret)
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, newID, "", totpCode(fresh, totpStep(*now)), "", src); err != nil {
		t.Fatal(err)
	}
	if _, proof, err = p.ConfirmRebind(ctx, newID, totpCode(third, totpStep(*now))); err != nil || proof != ProofRecovery {
		t.Fatal(proof, err)
	}
	if n := RecoveryProofChangesTotal() - before; n != 1 {
		t.Errorf("counted %d", n)
	}
}

// The account list's states: last sign-in by a sign-in only, locks and a
// suspension, and the unlock that ends them.
func TestPGStates(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := WithClient(context.Background(), "203.0.113.9", "test")
	if _, err := p.Create(ctx, Account{Name: "bob", Role: Viewer, AllNamespaces: true}, pw); err != nil {
		t.Fatal(err)
	}
	find := func(name string) AccountState {
		t.Helper()
		list, err := p.States(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			if s.Name == name {
				return s
			}
		}
		t.Fatalf("no %s", name)
		return AccountState{}
	}
	if s := find("bob"); s.LastSignIn != nil || s.LockedUntil != nil || s.LockedSources != 0 || s.SecondStepSuspendedUntil != nil {
		t.Errorf("never signed in: %+v", s)
	}
	if s := find("alice"); s.LastSignIn == nil || s.LastSignIn.Source != src || !s.LastSignIn.Time.Equal(*now) {
		t.Errorf("without a client: %+v", s.LastSignIn)
	}
	*now = now.Add(time.Minute)
	if _, _, err := p.Login(ctx, "alice", pw, src); err != nil {
		t.Fatal(err)
	}
	signed := *now
	if s := find("alice"); s.LastSignIn == nil || s.LastSignIn.Source != "203.0.113.9" || !s.LastSignIn.Time.Equal(signed) {
		t.Errorf("signed in: %+v", s.LastSignIn)
	}
	// A renewal is no sign-in.
	*now = now.Add(time.Minute)
	if _, err := p.ChangePassword(ctx, id, pw, pw+" again", src); err != nil {
		t.Fatal(err)
	}
	if s := find("alice"); !s.LastSignIn.Time.Equal(signed) {
		t.Errorf("renewal written: %+v", s.LastSignIn)
	}
	lim := DefaultLimits
	lim.MaxFailures = 2
	p.UseLimits(FixedLimits(lim))
	for _, source := range []string{"198.51.100.1", "198.51.100.2"} {
		for range 2 {
			_, _, _ = p.Login(ctx, "bob", "wrong", source)
		}
	}
	s := find("bob")
	if s.LockedSources != 2 || s.LockedUntil == nil || !s.LockedUntil.Equal(now.Truncate(time.Microsecond).Add(lim.LockFor)) {
		t.Errorf("locked: %+v", s)
	}
	until := now.Add(time.Hour)
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_suspended_until = $1 WHERE name = 'bob'", until); err != nil {
		t.Fatal(err)
	}
	if s := find("bob"); s.SecondStepSuspendedUntil == nil {
		t.Errorf("suspension: %+v", s)
	}
	if err := p.UnlockAccount(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if s := find("bob"); s.LockedSources != 0 || s.LockedUntil != nil || s.SecondStepSuspendedUntil != nil {
		t.Errorf("after unlock: %+v", s)
	}
	if _, _, err := p.Login(ctx, "bob", pw, "198.51.100.1"); err != nil {
		t.Errorf("signing in after unlock: %v", err)
	}
	// Past the lock, a source is no longer listed.
	for range 2 {
		_, _, _ = p.Login(ctx, "bob", "wrong", "198.51.100.3")
	}
	*now = now.Add(lim.LockFor)
	if s := find("bob"); s.LockedSources != 0 {
		t.Errorf("an ended lock: %+v", s)
	}
}

// A database from before takes the new columns at start; its sessions go on.
func TestPGSelfServiceUpgrade(t *testing.T) {
	p, _, id := twoStepPG(t)
	ctx := context.Background()
	if _, err := p.pool.Exec(ctx, `ALTER TABLE accounts DROP COLUMN last_signin, DROP COLUMN last_signin_source;
		ALTER TABLE sessions DROP COLUMN source, DROP COLUMN user_agent, DROP COLUMN reauth_until, DROP COLUMN reauth_with`); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(p.pool.Config().ConnString())
	q, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if _, err := q.Session(ctx, id); err != nil {
		t.Fatalf("a session from before: %v", err)
	}
	list, err := q.Sessions(ctx, id)
	if err != nil || len(list) != 1 || list[0].Source != "" {
		t.Errorf("%+v %v", list, err)
	}
	if ok, err := q.Fresh(ctx, id); ok || err != nil {
		t.Errorf("fresh: %v %v", ok, err)
	}
	states, err := q.States(ctx)
	if err != nil || len(states) != 2 || states[1].LastSignIn != nil {
		t.Errorf("%+v %v", states, err)
	}
}

// The UI's unlock leaves the counts per source over all accounts (review
// M-1): a source trying many accounts goes on being counted, and
// challenged, after one of them is unlocked. The command line's clears
// them, its way back in when challenges cannot be made.
func TestPGUnlockAccountKeepsSources(t *testing.T) {
	p, _, _ := twoStepPG(t)
	ctx := context.Background()
	const sprayer = "198.51.100.77"
	for _, name := range []string{"bob", "carol", "dave"} {
		if _, err := p.Reserve(ctx, name, sprayer); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.UnlockAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Reserve(ctx, "erin", sprayer); err != nil || n != 4 {
		t.Errorf("after the UI's unlock the source counts %d (%v), not 4", n, err)
	}
	if err := p.UnlockAccount(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody: %v", err)
	}
	if err := p.Unlock(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Reserve(ctx, "frank", sprayer); err != nil || n != 1 {
		t.Errorf("after the command line's unlock the source counts %d (%v), not 1", n, err)
	}
}

// Ending an account's sessions, all or all but one, voids its sign-ins
// waiting for their second step (review L-2), and leaves the wrong codes
// counted.
func TestPGEndSessionsVoidSecondSteps(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, _, _ := enrol(t, p, now, id)
	waiting := func() string {
		t.Helper()
		_, _, err := p.Login(ctx, "alice", pw, src)
		var second *SecondStepRequired
		if !errors.As(err, &second) {
			t.Fatal(err)
		}
		return second.Token
	}
	tok := waiting()
	if _, err := p.pool.Exec(ctx, "UPDATE accounts SET second_step_failures = 3 WHERE name = 'alice'"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EndAccountSessions(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	if _, _, _, err := p.SecondStep(ctx, tok, totpCode(secret, totpStep(*now)), "", src); err == nil {
		t.Error("a second step goes on after the account's sessions ended")
	}
	var tries int
	if err := p.pool.QueryRow(ctx, "SELECT second_step_failures FROM accounts WHERE name = 'alice'").Scan(&tries); err != nil || tries != 3 {
		t.Errorf("wrong codes forgotten: %d %v", tries, err)
	}
	*now = now.Add(time.Minute)
	_, kept, _, err := p.SecondStep(ctx, waiting(), totpCode(secret, totpStep(*now)), "", src)
	if err != nil {
		t.Fatal(err)
	}
	tok = waiting()
	if _, err := p.EndOtherSessions(ctx, kept); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	if _, _, _, err := p.SecondStep(ctx, tok, totpCode(secret, totpStep(*now)), "", src); err == nil {
		t.Error("a second step goes on after the other sessions ended")
	}
	if _, err := p.Session(ctx, kept); err != nil {
		t.Errorf("the session kept: %v", err)
	}
}

// Every transaction locks the account's row before a session's (review
// L-1): one holding the account's row and then asking for the session's,
// as Reauth does, never meets one holding the session's and asking for the
// account's.
func TestPGLockOrder(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	secret, _, sid := enrol(t, p, now, id)
	*now = now.Add(time.Minute)
	if err := p.Reauth(ctx, sid, "", totpCode(secret, totpStep(*now)), "", src); err != nil {
		t.Fatal(err)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT 1 FROM accounts WHERE name = 'alice' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 3)
	go func() { _, _, err := p.NewRecoveryCodes(ctx, sid); done <- err }()
	go func() { _, _, err := p.BeginRebind(ctx, sid); done <- err }()
	go func() { _, _, err := p.ConfirmRebind(ctx, sid, "000000"); done <- err }()
	// Long enough for them to queue for the rows they take first.
	time.Sleep(300 * time.Millisecond)
	if _, err := tx.Exec(ctx, "SELECT 1 FROM sessions WHERE id = $1 FOR UPDATE", digest(sid)); err != nil {
		t.Fatalf("the session's row after the account's: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := <-done; err != nil && strings.Contains(err.Error(), "40P01") {
			t.Errorf("deadlock: %v", err)
		}
	}
}

// waitForWaiter waits until a lock in the test's database is waited for
// (a row's waits on the holder's transaction, which has no database):
// the other side has queued behind what the hook's side holds.
func waitForWaiter(t *testing.T, p *PG) {
	t.Helper()
	ctx := context.Background()
	for range 100 {
		var n int
		if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND datname = current_database()`).Scan(&n); err != nil {
			t.Error(err)
			return
		}
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("nothing queued behind the held locks")
}

func noDeadlock(t *testing.T, side string, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "40P01") {
		t.Errorf("%s: deadlock: %v", side, err)
	}
}

// A sign-in holding the source's count while the account is unlocked or
// its password reset from the UI (review 2 N-1): before, cleared took
// login_failures, then accounts, and these the other way round.
func TestPGLockOrderSignInAndAdmin(t *testing.T) {
	ops := map[string]func(p *PG) error{
		"unlock (command line)": func(p *PG) error { return p.Unlock(context.Background(), "alice") },
		"unlock (UI)":           func(p *PG) error { return p.UnlockAccount(context.Background(), "alice") },
		"reset password": func(p *PG) error {
			return p.ResetPassword(context.Background(), "alice", "another long enough passphrase")
		},
		"end its sessions": func(p *PG) error {
			_, err := p.EndAccountSessions(context.Background(), "alice")
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			p, _, _ := twoStepPG(t)
			held := make(chan struct{})
			afterFailureLocked = func() {
				afterFailureLocked = func() {}
				close(held)
				waitForWaiter(t, p)
			}
			t.Cleanup(func() { afterFailureLocked = func() {} })
			signIn := make(chan error, 1)
			go func() { _, _, err := p.Login(context.Background(), "alice", pw, src); signIn <- err }()
			<-held
			noDeadlock(t, name, op(p))
			noDeadlock(t, "sign-in", <-signIn)
		})
	}
}

// Two-step set-up confirmed while the same session re-authenticates
// (review 2 N-1): ConfirmTOTP took the session's row before the account's.
func TestPGLockOrderConfirmAndReauth(t *testing.T) {
	p, now, id := twoStepPG(t)
	ctx := context.Background()
	e, err := p.BeginTOTP(ctx, id, pw, src)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := b32.DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan struct{})
	afterEnrolSessionLocked = func() {
		afterEnrolSessionLocked = func() {}
		close(held)
		waitForWaiter(t, p)
	}
	t.Cleanup(func() { afterEnrolSessionLocked = func() {} })
	confirm := make(chan error, 1)
	go func() { _, _, err := p.ConfirmTOTP(ctx, id, totpCode(secret, totpStep(*now))); confirm <- err }()
	<-held
	noDeadlock(t, "re-authentication", p.Reauth(ctx, id, pw, "", "", src))
	if err := <-confirm; err != nil {
		t.Errorf("confirm: %v", err)
	}
}

// The window is the sign-in rules' (user 2026-12-21: 5 minutes to 8
// hours), for a sign-in and a re-authentication alike.
func TestPGReauthWindowFollowsTheRules(t *testing.T) {
	p, now, _ := twoStepPG(t)
	ctx := context.Background()
	l := DefaultLimits
	l.ReauthFor = 20 * time.Minute
	p.UseLimits(FixedLimits(l))
	_, id, err := p.Login(ctx, "alice", pw, src)
	if err != nil {
		t.Fatal(err)
	}
	start := *now
	*now = start.Add(19 * time.Minute)
	if ok, _ := p.Fresh(ctx, id); !ok {
		t.Error("expired before the window")
	}
	*now = start.Add(20 * time.Minute)
	if ok, _ := p.Fresh(ctx, id); ok {
		t.Error("still fresh at the window's end")
	}
	if err := p.Reauth(ctx, id, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	*now = start.Add(39 * time.Minute)
	if pr, _ := p.Proven(ctx, id); pr != ProofPassword {
		t.Errorf("a re-authentication's window: %v", pr)
	}
	// Made shorter, the window holds for proofs already given (review M-1).
	l.ReauthFor = 5 * time.Minute
	p.UseLimits(FixedLimits(l))
	if ok, _ := p.Fresh(ctx, id); ok {
		t.Error("a proof outlived a shorter window")
	}
	// Past what the settings hold: the built-in five minutes.
	l.ReauthFor = 9 * time.Hour
	p.UseLimits(FixedLimits(l))
	if err := p.Reauth(ctx, id, pw, "", "", src); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(ReauthFor)
	if ok, _ := p.Fresh(ctx, id); ok {
		t.Error("a window past the bound was taken")
	}
}
