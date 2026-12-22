package accounts

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TwoStep is what a store offers for two-step verification
// (docs/design/ui-accounts.md, section 6d). The single account of file mode
// offers none: its password is the API's token, and it keeps nothing.
type TwoStep interface {
	// TOTPAvailable says whether codes can be made and checked here: the
	// key file was read.
	TOTPAvailable() bool
	// SecondStep finishes a sign-in that SecondStepRequired asked for, with
	// a code or a recovery code (exactly one), from the source the password
	// came from. It returns the account, a new session id and which was
	// used ("totp" or "recovery"); a *Refused for anything else, counted as
	// a failed sign-in of the account when the token was good.
	SecondStep(ctx context.Context, token, code, recovery, source string) (Account, string, string, error)
	// BeginTOTP makes a secret for the session's account, waiting for its
	// first code; it is shown this once. The password must come with it,
	// counted as a sign-in: a stolen session alone must not turn the
	// second step on and lock the owner out (review H-2).
	BeginTOTP(ctx context.Context, sessionID, password, source string) (Enrollment, error)
	// ConfirmTOTP turns two-step verification on with the waiting secret's
	// current code. It returns the recovery codes, shown this once, and a
	// new session id: every other session of the account ends. The new
	// session ends when the one it replaces would have (review H-2).
	ConfirmTOTP(ctx context.Context, sessionID, code string) ([]string, string, error)
	// DisableTOTP turns it off for the session's own account, with a
	// current code or the password (exactly one), counted as a sign-in.
	DisableTOTP(ctx context.Context, sessionID, code, password, source string) error
	// ResetTOTP turns it off for an account, ending its sessions: the
	// administrator's way, and the command line's.
	ResetTOTP(ctx context.Context, name string) error
}

// Enrollment is a secret being set up.
type Enrollment struct {
	// Secret is the secret in base32, for typing in; URI the otpauth URI,
	// for a QR code.
	Secret  string    `json:"secret"`
	URI     string    `json:"uri"`
	Expires time.Time `json:"expires"`
}

// UseTOTPKey sets the key the secrets are sealed with; nil leaves two-step
// verification unavailable.
func (p *PG) UseTOTPKey(k *TOTPKey) { p.totp.Store(k) }

// TOTPAvailable implements TwoStep.
func (p *PG) TOTPAvailable() bool { return p.totp.Load() != nil }

// newSecondStep keeps a token for the account and source, and drops the
// account's oldest past maxSecondSteps: only who knows the password makes
// them, and they cannot pile up. hash is what the password was checked
// against: errPasswordChanged when it no longer is the account's.
func (p *PG) newSecondStep(ctx context.Context, name, hash, source string, now time.Time) (string, error) {
	token, sum, err := newToken()
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		if err := samePassword(ctx, tx, name, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_second_steps WHERE expires <= $1", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO login_second_steps (id, account, source, created, expires) VALUES ($1, $2, $3, $4, $5)",
			sum, name, source, now, now.Add(secondStepFor)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM login_second_steps WHERE account = $1 AND id NOT IN
			(SELECT id FROM login_second_steps WHERE account = $1 ORDER BY created DESC LIMIT $2)`, name, maxSecondSteps)
		return err
	})
	return token, err
}

// takeCode checks code against the account's secret and, when it is right,
// takes its step, so that it is never taken again, nor one before it.
func (p *PG) takeCode(ctx context.Context, name string, sealed []byte, code string, now time.Time) (bool, error) {
	key := p.totp.Load()
	if key == nil {
		return false, ErrTOTPUnavailable
	}
	secret, err := key.open(sealed, name, "secret")
	if err != nil {
		return false, err
	}
	step := matchCode(secret, code, now)
	if step < 0 {
		return false, nil
	}
	tag, err := p.login.Exec(ctx, "UPDATE accounts SET totp_last_step = $2 WHERE name = $1 AND totp_enabled AND totp_last_step < $2", name, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// claimSecondStep takes one try at the account's codes, from whatever
// source, before the code is checked, in one statement: tries running at
// once each count, and none gets past a suspension another set. The try
// that reaches MaxSecondStepFailures suspends at once, so that it is the
// last until it is known or the suspension ends; each later try, one per
// suspension, suspends again, for twice as long as the last, up to
// MaxSecondStepSuspension (review M-1): one guess per lock period would add
// up over months. Only a sign-in with the password and a right code, the
// administrator's unlock, or a new password clears the count. It gives the
// count with this try and the suspension it set, if any.
func (p *PG) claimSecondStep(ctx context.Context, name string, now time.Time) (int, *time.Time, error) {
	lock := p.limits.get().LockFor
	for range 3 {
		var tries int
		var set *time.Time
		// The suspension the n-th try past the limit sets is lock * 2^n;
		// the exponent is bounded so that the float stays finite, the
		// LEAST does the rest.
		err := p.login.QueryRow(ctx, `UPDATE accounts SET second_step_failures = second_step_failures + 1,
				second_step_suspended_until = CASE WHEN second_step_failures + 1 >= $2
					THEN $4::timestamptz + make_interval(secs => LEAST($3::float8 * power(2::float8, LEAST(second_step_failures + 1 - $2, 40)), $5::float8))
					ELSE NULL END
			WHERE name = $1 AND (second_step_suspended_until IS NULL OR second_step_suspended_until <= $4)
			RETURNING second_step_failures, second_step_suspended_until`,
			name, MaxSecondStepFailures, lock.Seconds(), now, MaxSecondStepSuspension.Seconds()).Scan(&tries, &set)
		if err == nil {
			return tries, set, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
		var held *time.Time
		err = p.login.QueryRow(ctx, "SELECT second_step_suspended_until FROM accounts WHERE name = $1", name).Scan(&held)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, &Refused{Reason: "second-step-token"}
		}
		if err != nil {
			return 0, nil, err
		}
		if held != nil && now.Before(*held) {
			return 0, nil, &SecondStepSuspended{Until: *held}
		}
		// Given back meanwhile: try again.
	}
	// Tries running at once took every turn (review L-3): the suspension
	// stored if there is one, else the longest the next try could set, so
	// that the wait told is never short of it.
	var failures int
	var held *time.Time
	err := p.login.QueryRow(ctx, "SELECT second_step_failures, second_step_suspended_until FROM accounts WHERE name = $1", name).Scan(&failures, &held)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, err
	}
	if held != nil && now.Before(*held) {
		return 0, nil, &SecondStepSuspended{Until: *held}
	}
	return 0, nil, &SecondStepSuspended{Until: now.Add(suspensionAfter(lock, failures+1))}
}

// suspensionAfter is how long the tries-th try in a row suspends for, as
// claimSecondStep's statement computes it: lock * 2^(tries-limit), at most
// MaxSecondStepSuspension; a lock length below the limit, where it sets
// none, for a wait to tell.
func suspensionAfter(lock time.Duration, tries int) time.Duration {
	d := lock
	// Doubled while short of the cap only, so that it cannot overflow.
	for i := MaxSecondStepFailures; i < tries && d < MaxSecondStepSuspension; i++ {
		d *= 2
	}
	return min(d, MaxSecondStepSuspension)
}

// unclaimSecondStep gives back a try whose code was not looked at, and the
// suspension it set: being busy is no wrong code.
func (p *PG) unclaimSecondStep(name string, set *time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = p.login.Exec(ctx, `UPDATE accounts SET second_step_failures = GREATEST(second_step_failures - 1, 0),
		second_step_suspended_until = CASE WHEN second_step_suspended_until = $2::timestamptz THEN NULL ELSE second_step_suspended_until END
		WHERE name = $1`, name, set)
}

// clearSecondStep ends the count after a right code.
const clearSecondStep = "UPDATE accounts SET second_step_failures = 0, second_step_suspended_until = NULL WHERE name = $1"

// SecondStep implements TwoStep.
func (p *PG) SecondStep(ctx context.Context, token, code, recovery, source string) (Account, string, string, error) {
	if len(token) != sessionIDLen || (code == "") == (recovery == "") {
		return Account{}, "", "", &Refused{Reason: "second-step-token"}
	}
	now := p.now().Truncate(time.Microsecond)
	var name, bound string
	var expires time.Time
	var hash *string
	// Taken whatever follows: a token is good for one try. The account's
	// hash is read by the same statement: while the token is there no
	// password change has committed (one deletes the tokens with it), so
	// this is the hash the password was checked against, and the session
	// is written only while it still is (review 4 M-1).
	err := p.login.QueryRow(ctx, `DELETE FROM login_second_steps s WHERE s.id = $1
		RETURNING s.account, s.source, s.expires, (SELECT a.password_hash FROM accounts a WHERE a.name = s.account)`, digest(token)).
		Scan(&name, &bound, &expires, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, "", "", &Refused{Reason: "second-step-token"}
	}
	if err != nil {
		return Account{}, "", "", err
	}
	if hash == nil || bound != source || !now.Before(expires) {
		return Account{}, "", "", &Refused{Reason: "second-step-token"}
	}
	var failures int
	var sealed []byte
	a, err := scanAccount(p.login.QueryRow(ctx, "SELECT "+accountColumns+", failures, totp_secret FROM accounts WHERE name = $1", name), &failures, &sealed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !a.TOTPEnabled {
		// Reset or deleted since the password was checked.
		return Account{}, "", "", &Refused{Reason: "second-step-token"}
	}
	if err != nil {
		return Account{}, "", "", err
	}
	if err := sleepCtx(ctx, accountDelay(failures)); err != nil {
		return Account{}, "", "", err
	}
	ok, err := p.claim(ctx, name, source, now)
	if err != nil {
		return Account{}, "", "", err
	}
	if !ok {
		return Account{}, "", "", &Refused{Reason: "locked"}
	}
	tries, set, err := p.claimSecondStep(ctx, name, now)
	if err != nil {
		// Not looked at: no failure of the source.
		p.unclaim(name, source)
		return Account{}, "", "", err
	}
	method := "totp"
	var right bool
	if code != "" {
		right, err = p.takeCode(ctx, name, sealed, code, now)
	} else {
		method = "recovery"
		if c, valid := normalRecovery(recovery); valid {
			var tag pgconn.CommandTag
			tag, err = p.login.Exec(ctx, "DELETE FROM totp_recovery WHERE account = $1 AND digest = $2", name, recoveryDigest(name, c))
			right = err == nil && tag.RowsAffected() == 1
		}
	}
	if err != nil {
		// Not looked at, or not stored: no failure.
		p.unclaim(name, source)
		p.unclaimSecondStep(name, set)
		return Account{}, "", "", err
	}
	if !right {
		locked, err := p.failed(ctx, name, source, now)
		if err != nil {
			return Account{}, "", "", err
		}
		return Account{}, "", "", &Refused{Reason: "second-step", Locked: locked, Suspended: tries >= MaxSecondStepFailures, Name: name}
	}
	if a.Disabled {
		return Account{}, "", "", &Refused{Reason: "disabled"}
	}
	beforeSecondStepSession()
	var id string
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		ok, err := p.cleared(ctx, tx, name, source, now)
		if err != nil {
			return err
		}
		if !ok {
			return &Refused{Reason: "locked"}
		}
		// Before anything is written, so that a change waits for this session to
		// commit and then ends it, or commits first and is seen here.
		if err := samePassword(ctx, tx, name, *hash); err != nil {
			return err
		}
		// Only a right code ends the count: a right password alone does not.
		if _, err := tx.Exec(ctx, clearSecondStep, name); err != nil {
			return err
		}
		if err := signedIn(ctx, tx, name, source, now); err != nil {
			return err
		}
		if id, err = p.newSession(ctx, tx, name, now); err != nil {
			return err
		}
		return p.provenAtSignIn(ctx, tx, id, now)
	})
	if errors.Is(err, errPasswordChanged) {
		// Rolled back: the password the token came from is no longer the
		// account's, so it counts as a wrong one. The code was right: its
		// try is given back.
		p.unclaimSecondStep(name, set)
		return Account{}, "", "", p.wrongPassword(ctx, name, source, now)
	}
	var refused *Refused
	if err != nil && !errors.As(err, &refused) {
		p.unclaim(name, source)
		p.unclaimSecondStep(name, set)
	}
	if err != nil {
		return Account{}, "", "", err
	}
	return a, id, method, nil
}

// beforeSecondStepSession lets a test change the password between a right
// code and the session it opens.
var beforeSecondStepSession = func() {}

// BeginTOTP implements TwoStep. A wrong password counts as a failed
// sign-in from the source, lock included, as for a password change.
func (p *PG) BeginTOTP(ctx context.Context, sessionID, password, source string) (Enrollment, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return Enrollment{}, err
	}
	if a.TOTPEnabled {
		return Enrollment{}, ErrTOTPEnabled
	}
	key := p.totp.Load()
	if key == nil {
		return Enrollment{}, ErrTOTPUnavailable
	}
	if err := p.checkPassword(ctx, a.Name, password, source); err != nil {
		return Enrollment{}, err
	}
	secret := make([]byte, totpSecretLen)
	if _, err := rand.Read(secret); err != nil {
		return Enrollment{}, err
	}
	sealed, err := key.seal(secret, a.Name, "pending")
	if err != nil {
		return Enrollment{}, err
	}
	expires := p.now().Truncate(time.Microsecond).Add(enrollFor)
	tag, err := p.pool.Exec(ctx, "UPDATE accounts SET totp_pending = $2, totp_pending_expires = $3 WHERE name = $1 AND NOT totp_enabled", a.Name, sealed, expires)
	if err != nil {
		return Enrollment{}, err
	}
	if tag.RowsAffected() == 0 {
		return Enrollment{}, ErrTOTPEnabled
	}
	return Enrollment{Secret: b32.EncodeToString(secret), URI: otpauthURI(a.Name, secret), Expires: expires}, nil
}

// afterEnrolSessionLocked lets a test run something while ConfirmTOTP
// holds the session's row.
var afterEnrolSessionLocked = func() {}

// ConfirmTOTP implements TwoStep.
func (p *PG) ConfirmTOTP(ctx context.Context, sessionID, code string) ([]string, string, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return nil, "", err
	}
	key := p.totp.Load()
	if key == nil {
		return nil, "", ErrTOTPUnavailable
	}
	var pending []byte
	var expires *time.Time
	var enabled bool
	if err := p.pool.QueryRow(ctx, "SELECT totp_pending, totp_pending_expires, totp_enabled FROM accounts WHERE name = $1", a.Name).
		Scan(&pending, &expires, &enabled); err != nil {
		return nil, "", err
	}
	now := p.now().Truncate(time.Microsecond)
	switch {
	case enabled:
		return nil, "", ErrTOTPEnabled
	case pending == nil || expires == nil || !now.Before(*expires):
		return nil, "", ErrNoEnrollment
	}
	secret, err := key.open(pending, a.Name, "pending")
	if err != nil {
		return nil, "", err
	}
	step := matchCode(secret, code, now)
	if step < 0 {
		return nil, "", ErrWrongCode
	}
	sealed, err := key.seal(secret, a.Name, "secret")
	if err != nil {
		return nil, "", err
	}
	codes, sums, err := newRecoveryCodes(a.Name)
	if err != nil {
		return nil, "", err
	}
	var id string
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// The account's row before the session's, the order of cleared.
		if err := lockAccount(ctx, tx, a.Name); err != nil {
			return err
		}
		// The new session keeps the old one's start, so that turning the
		// second step off and on again never stretches a session past its
		// absolute lifetime.
		var created time.Time
		err := tx.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1 FOR UPDATE", digest(sessionID)).Scan(&created)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		afterEnrolSessionLocked()
		// Only over the secret checked: another set-up meanwhile replaced it.
		tag, err := tx.Exec(ctx, `UPDATE accounts SET totp_secret = $2, totp_enabled = true, totp_last_step = $3,
			totp_pending = NULL, totp_pending_expires = NULL, updated = $5
			WHERE name = $1 AND totp_pending = $4 AND NOT totp_enabled`, a.Name, sealed, step, pending, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoEnrollment
		}
		if _, err := tx.Exec(ctx, "DELETE FROM totp_recovery WHERE account = $1", a.Name); err != nil {
			return err
		}
		for _, sum := range sums {
			if _, err := tx.Exec(ctx, "INSERT INTO totp_recovery (account, digest) VALUES ($1, $2)", a.Name, sum); err != nil {
				return err
			}
		}
		// The sessions opened with the password alone end with it.
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", a.Name); err != nil {
			return err
		}
		id, err = p.openSession(ctx, tx, a.Name, now, created)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	return codes, id, nil
}

// totpOff is what turning two-step verification off writes.
const totpOff = `UPDATE accounts SET totp_secret = NULL, totp_enabled = false, totp_last_step = 0,
	totp_pending = NULL, totp_pending_expires = NULL, second_step_failures = 0, second_step_suspended_until = NULL,
	updated = $2 WHERE name = $1`

func clearTwoStep(ctx context.Context, tx pgx.Tx, name string, now time.Time) error {
	tag, err := tx.Exec(ctx, totpOff, name, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, "DELETE FROM totp_recovery WHERE account = $1", name); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM login_second_steps WHERE account = $1", name)
	return err
}

// DisableTOTP implements TwoStep. A wrong code or password counts as a
// failed sign-in, lock included, as for a password change: a stolen
// session must not be a way to turn the second step off.
func (p *PG) DisableTOTP(ctx context.Context, sessionID, code, password, source string) error {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return err
	}
	switch {
	case !a.TOTPEnabled:
		return ErrTOTPNotEnabled
	case p.limits.get().RequireTOTP:
		return ErrTOTPRequired
	case (code == "") == (password == ""):
		return ErrWrongCode
	}
	var hash string
	var sealed []byte
	if err := p.login.QueryRow(ctx, "SELECT password_hash, totp_secret FROM accounts WHERE name = $1", a.Name).Scan(&hash, &sealed); err != nil {
		return err
	}
	now := p.now().Truncate(time.Microsecond)
	ok, err := p.claim(ctx, a.Name, source, now)
	if err != nil {
		return err
	}
	if !ok {
		if password != "" {
			if _, err := verifyPassword(ctx, hash, password); errors.Is(err, ErrBusy) {
				return err
			}
		}
		return &Refused{Reason: "locked"}
	}
	var right bool
	reason := "second-step"
	tries := 0
	var set *time.Time
	if password != "" {
		reason = "password"
		right, err = verifyPassword(ctx, hash, password)
		if errors.Is(err, errBadHash) {
			err = nil
		}
	} else {
		// A code guessed here is one more guess at the account's codes,
		// from wherever the session is used: counted with the second step's.
		tries, set, err = p.claimSecondStep(ctx, a.Name, now)
		if err != nil {
			p.unclaim(a.Name, source)
			return err
		}
		right, err = p.takeCode(ctx, a.Name, sealed, code, now)
		if err != nil {
			p.unclaimSecondStep(a.Name, set)
		}
	}
	if err != nil {
		p.unclaim(a.Name, source)
		return err
	}
	if !right {
		locked, err := p.failed(ctx, a.Name, source, now)
		if err != nil {
			return err
		}
		return &Refused{Reason: reason, Locked: locked, Suspended: tries >= MaxSecondStepFailures, Name: a.Name}
	}
	// Ending no session and making none, so that no deadline moves.
	return pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		ok, err := p.cleared(ctx, tx, a.Name, source, now)
		if err != nil {
			return err
		}
		if !ok {
			return &Refused{Reason: "locked"}
		}
		return clearTwoStep(ctx, tx, a.Name, now)
	})
}

// ResetTOTP implements TwoStep.
func (p *PG) ResetTOTP(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if err := clearTwoStep(ctx, tx, name, p.now()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", name)
		return err
	})
}

func (d *Deferred) twoStep() (TwoStep, error) {
	s, err := d.get()
	if err != nil {
		return nil, err
	}
	t, ok := s.(TwoStep)
	if !ok {
		return nil, ErrNoTwoStep
	}
	return t, nil
}

// TOTPAvailable implements TwoStep.
func (d *Deferred) TOTPAvailable() bool {
	t, err := d.twoStep()
	return err == nil && t.TOTPAvailable()
}

// SecondStep implements TwoStep.
func (d *Deferred) SecondStep(ctx context.Context, token, code, recovery, source string) (Account, string, string, error) {
	t, err := d.twoStep()
	if err != nil {
		return Account{}, "", "", err
	}
	return t.SecondStep(ctx, token, code, recovery, source)
}

// BeginTOTP implements TwoStep.
func (d *Deferred) BeginTOTP(ctx context.Context, sessionID, password, source string) (Enrollment, error) {
	t, err := d.twoStep()
	if err != nil {
		return Enrollment{}, err
	}
	return t.BeginTOTP(ctx, sessionID, password, source)
}

// ConfirmTOTP implements TwoStep.
func (d *Deferred) ConfirmTOTP(ctx context.Context, sessionID, code string) ([]string, string, error) {
	t, err := d.twoStep()
	if err != nil {
		return nil, "", err
	}
	return t.ConfirmTOTP(ctx, sessionID, code)
}

// DisableTOTP implements TwoStep.
func (d *Deferred) DisableTOTP(ctx context.Context, sessionID, code, password, source string) error {
	t, err := d.twoStep()
	if err != nil {
		return err
	}
	return t.DisableTOTP(ctx, sessionID, code, password, source)
}

// ResetTOTP implements TwoStep.
func (d *Deferred) ResetTOTP(ctx context.Context, name string) error {
	t, err := d.twoStep()
	if err != nil {
		return err
	}
	return t.ResetTOTP(ctx, name)
}
