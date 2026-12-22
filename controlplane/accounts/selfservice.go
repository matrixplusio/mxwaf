package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Self-service and account management (docs/design/ui-accounts.md, section
// 6e): the account list's lock and sign-in states, an administrator's
// unlock and ending of sessions, re-authentication before the operations
// that change accounts and sign-in, one's own sessions, new recovery codes
// and a new authenticator.

// SelfService is what a store offers for it; file mode's single account
// offers none.
type SelfService interface {
	FreshChecker
	// States lists the accounts with their locks and last sign-in.
	States(ctx context.Context) ([]AccountState, error)
	// UnlockAccount ends every source's lock on the account and its second
	// step's suspension. Unlike Unlock (the command line's), the counts per
	// source over all accounts stay: they are what catches one source
	// trying many accounts, which unlocking one of them must not reset.
	UnlockAccount(ctx context.Context, name string) error
	// Reauth proves the session's owner again, with the password, a current
	// code or a recovery code (exactly one), counted as a sign-in from
	// source. Right, the session counts as proven for ReauthFor, and how.
	Reauth(ctx context.Context, sessionID, password, code, recovery, source string) error
	// Sessions lists the live sessions of the session's account.
	Sessions(ctx context.Context, sessionID string) ([]SessionInfo, error)
	// EndSession ends the session of the session's own account whose
	// public id is ref; ErrNoSuchSession when there is none. It says
	// whether that was the session itself.
	EndSession(ctx context.Context, sessionID, ref string) (bool, error)
	// EndOtherSessions ends every session of the account but this one.
	EndOtherSessions(ctx context.Context, sessionID string) (int, error)
	// EndAccountSessions ends every session of the account named.
	EndAccountSessions(ctx context.Context, name string) (int, error)
	// RecoveryCodesLeft is how many unused recovery codes the account has.
	RecoveryCodesLeft(ctx context.Context, name string) (int, error)
	// NewRecoveryCodes makes new recovery codes for the session's account,
	// voiding the old, in one transaction. The proof is the session's.
	NewRecoveryCodes(ctx context.Context, sessionID string) ([]string, Proof, error)
	// BeginRebind makes a new secret for the session's account, waiting
	// for its first code; the old one goes on working meanwhile. The
	// proof is the session's.
	BeginRebind(ctx context.Context, sessionID string) (Enrollment, Proof, error)
	// ConfirmRebind swaps the secret for the waiting one, on its current
	// code. Every other session ends; the new session id keeps the old
	// one's start. The proof is the one BeginRebind was let in on.
	ConfirmRebind(ctx context.Context, sessionID, code string) (string, Proof, error)
}

// FreshChecker says how a session was proven again lately, if it was.
type FreshChecker interface {
	Proven(ctx context.Context, sessionID string) (Proof, error)
}

// Proof is how a session was last proven again, within ReauthFor.
type Proof int

const (
	// ProofNone is no proof in the last ReauthFor.
	ProofNone Proof = iota
	// ProofPassword is the password.
	ProofPassword
	// ProofCode is a current code from the authenticator.
	ProofCode
	// ProofRecovery is a recovery code. It is the second factor too, but
	// one the owner may not hold (review 2 M-A): what it lets change is
	// counted for an alert.
	ProofRecovery
	// ProofSignIn is the sign-in that opened the session (walk 2026-12-21):
	// enough for the operations that ask for any proof, not for those on
	// the second factor itself nor for a new API token (review M-1), which
	// ask for one given on purpose.
	ProofSignIn
)

// Factor says whether the proof was the second factor.
func (p Proof) Factor() bool { return p == ProofCode || p == ProofRecovery }

// Method names the proof in records and in the session's row.
func (p Proof) Method() string {
	switch p {
	case ProofPassword:
		return "password"
	case ProofCode:
		return "totp"
	case ProofRecovery:
		return "recovery"
	case ProofSignIn:
		return "sign-in"
	}
	return ""
}

// ReauthFor is the built-in Limits.ReauthFor: how long a re-authentication
// lets the operations that ask for it go ahead.
const ReauthFor = 5 * time.Minute

var (
	// ErrReauthRequired is an operation asked of a session not proven in
	// the last ReauthFor.
	ErrReauthRequired = errors.New("this operation needs the account's password or a current code again first")
	// ErrFactorRequired is an operation on the second factor itself asked
	// of a session not proven with it (a current code or a recovery code)
	// in the last ReauthFor: a password alone must not mint a second
	// factor (review H-1).
	ErrFactorRequired = errors.New("this operation needs a current code or a recovery code again first")
	// ErrNoSuchSession is a session id of no live session of the account.
	ErrNoSuchSession = errors.New("no such session of this account")
	// ErrSamePassword is a new password that is the current one.
	ErrSamePassword = errors.New("the new password is the current one: choose another")
	// ErrNoSelfService is a store without self-service (the single account
	// of file mode).
	ErrNoSelfService = errors.New("this needs the account database")
)

// AccountState is an account as an administrator's list shows it.
type AccountState struct {
	Account
	// LockedSources counts the sources locked out of the account now, and
	// LockedUntil is the latest of their ends. A count, not the addresses:
	// the audit log names them.
	LockedSources            int        `json:"lockedSources"`
	LockedUntil              *time.Time `json:"lockedUntil"`
	SecondStepSuspendedUntil *time.Time `json:"secondStepSuspendedUntil"`
	LastSignIn               *SignIn    `json:"lastSignIn"`
}

// SignIn is when and from where a sign-in opened a session.
type SignIn struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
}

// SessionInfo is a session as its owner's list shows it.
type SessionInfo struct {
	// ID is derived from the stored digest (SessionRef): the cookie cannot
	// be worked back from it.
	ID        string    `json:"id"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"lastSeen"`
	Expires   time.Time `json:"expires"`
	Source    string    `json:"source"`
	UserAgent string    `json:"userAgent"`
	Current   bool      `json:"current"`
}

// sessionRef is a session's public id: 16 hex digits of a hash, under a
// label of its own, of the digest kept of the cookie, itself a hash of 256
// random bits. Neither the cookie nor the digest comes back from it.
func sessionRef(sum []byte) string {
	h := sha256.Sum256(append([]byte("mxwaf-session-ref-v1\x00"), sum...))
	return hex.EncodeToString(h[:8])
}

// SessionRef is the public id of the session whose cookie is id.
func SessionRef(id string) string { return sessionRef(digest(id)) }

func validRef(ref string) bool {
	if len(ref) != 16 {
		return false
	}
	return strings.Trim(ref, "0123456789abcdef") == ""
}

// locks counts sources locked out of an account, for a metric.
var locks atomic.Uint64

// LocksTotal is how many times a source was locked out of an account by
// this process.
func LocksTotal() uint64 { return locks.Load() }

// recoveryChanges counts recovery codes renewed and authenticators rebound
// on a recovery code's proof, for a metric and its alert (review 2 M-A).
var recoveryChanges atomic.Uint64

// RecoveryProofChangesTotal is how many times this process renewed the
// recovery codes or rebound the authenticator on a recovery code's proof.
func RecoveryProofChangesTotal() uint64 { return recoveryChanges.Load() }

type clientKey struct{}

// Client is where a request comes from, as the API sees it.
type Client struct {
	Addr      string
	UserAgent string
}

// maxUserAgent bounds the user agent kept with a session.
const maxUserAgent = 256

// WithClient carries the client's address and user agent to the sessions a
// call opens. The user agent is kept as printable ASCII, at most
// maxUserAgent bytes: it is shown back in the UI and copied to logs.
func WithClient(ctx context.Context, addr, userAgent string) context.Context {
	b := make([]byte, 0, min(len(userAgent), maxUserAgent))
	for i := 0; i < len(userAgent) && len(b) < maxUserAgent; i++ {
		c := userAgent[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	if len(addr) > 64 {
		addr = addr[:64]
	}
	return context.WithValue(ctx, clientKey{}, Client{Addr: addr, UserAgent: string(b)})
}

func clientOf(ctx context.Context) Client {
	c, _ := ctx.Value(clientKey{}).(Client)
	return c
}

// signedIn records a sign-in that opens a session: with the client's own
// address when the call carries it, else the source counted.
func signedIn(ctx context.Context, tx pgx.Tx, name, source string, now time.Time) error {
	addr := clientOf(ctx).Addr
	if addr == "" {
		addr = source
	}
	_, err := tx.Exec(ctx, "UPDATE accounts SET last_signin = $2, last_signin_source = $3 WHERE name = $1", name, now, addr)
	return err
}

// States implements SelfService.
func (p *PG) States(ctx context.Context) ([]AccountState, error) {
	now := p.now()
	rows, err := p.pool.Query(ctx, "SELECT "+accountColumns+", second_step_suspended_until, last_signin, last_signin_source FROM accounts ORDER BY name")
	if err != nil {
		return nil, err
	}
	out := []AccountState{}
	at := map[string]int{}
	for rows.Next() {
		var st AccountState
		var held, last *time.Time
		var from *string
		st.Account, err = scanAccount(rows, &held, &last, &from)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if held != nil && now.Before(*held) {
			st.SecondStepSuspendedUntil = held
		}
		if last != nil {
			st.LastSignIn = &SignIn{Time: *last}
			if from != nil {
				st.LastSignIn.Source = *from
			}
		}
		at[st.Name] = len(out)
		out = append(out, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = p.pool.Query(ctx, "SELECT account, count(*), max(locked_until) FROM login_failures WHERE locked_until > $1 GROUP BY account", now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var n int
		var until time.Time
		if err := rows.Scan(&name, &n, &until); err != nil {
			return nil, err
		}
		i, ok := at[name]
		if !ok {
			continue
		}
		out[i].LockedSources = n
		out[i].LockedUntil = &until
	}
	return out, rows.Err()
}

// Proven implements FreshChecker. A session that is not, or no longer,
// one has no proof.
func (p *PG) Proven(ctx context.Context, sessionID string) (Proof, error) {
	if len(sessionID) != sessionIDLen {
		return ProofNone, nil
	}
	var until, at *time.Time
	var with string
	err := p.pool.QueryRow(ctx, "SELECT reauth_until, reauth_at, reauth_with FROM sessions WHERE id = $1", digest(sessionID)).Scan(&until, &at, &with)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProofNone, nil
	}
	if err != nil {
		return ProofNone, err
	}
	return proofOf(until, at, with, p.now(), p.limits.get().ReauthFor), nil
}

// Fresh says whether the session was proven again at all lately.
func (p *PG) Fresh(ctx context.Context, sessionID string) (bool, error) {
	pr, err := p.Proven(ctx, sessionID)
	return pr != ProofNone, err
}

// proofOf reads the session's row; anything but a known factor is taken
// for the password, the weaker. A proof lasts to its end as written, and no
// longer than the window now in effect from when it was given (at): a
// window made shorter holds for the proofs already given too (review M-1).
func proofOf(until, at *time.Time, with string, now time.Time, window time.Duration) Proof {
	switch {
	case until == nil || !now.Before(*until):
		return ProofNone
	case at != nil && !now.Before(at.Add(window)):
		return ProofNone
	case with == ProofCode.Method():
		return ProofCode
	case with == ProofSignIn.Method():
		return ProofSignIn
	case with == ProofRecovery.Method():
		return ProofRecovery
	}
	return ProofPassword
}

// freshSession locks the session's row and checks, in the transaction the
// operation writes in, that it is the account's and proven with the second
// factor: the handler's check came first, and this one holds to the write.
// The account's row is locked first, by the caller, in the order cleared
// gives (review L-1, review 2 N-1).
func (p *PG) freshSession(ctx context.Context, tx pgx.Tx, sessionID, name string) (Proof, error) {
	var until, at *time.Time
	var with string
	err := tx.QueryRow(ctx, "SELECT reauth_until, reauth_at, reauth_with FROM sessions WHERE id = $1 AND account = $2 FOR UPDATE", digest(sessionID), name).
		Scan(&until, &at, &with)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProofNone, ErrNoSession
	}
	if err != nil {
		return ProofNone, err
	}
	proof := proofOf(until, at, with, p.now(), p.limits.get().ReauthFor)
	if !proof.Factor() {
		return ProofNone, ErrFactorRequired
	}
	return proof, nil
}

// Reauth implements SelfService. It is a sign-in in all but the session it
// makes: the account's delay, the source's count and lock, and for a code
// the second step's count and suspension, as Login and SecondStep take
// them, so that it is no cheaper a way to guess either.
func (p *PG) Reauth(ctx context.Context, sessionID, password, code, recovery, source string) error {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return err
	}
	given := 0
	for _, v := range []string{password, code, recovery} {
		if v != "" {
			given++
		}
	}
	switch {
	case given != 1:
		return ErrWrongCode
	case password == "" && !a.TOTPEnabled:
		return ErrTOTPNotEnabled
	case code != "" && p.totp.Load() == nil:
		return ErrTOTPUnavailable
	}
	var hash string
	var failures int
	var sealed []byte
	if err := p.login.QueryRow(ctx, "SELECT password_hash, failures, totp_secret FROM accounts WHERE name = $1", a.Name).
		Scan(&hash, &failures, &sealed); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSession
		}
		return err
	}
	if err := sleepCtx(ctx, accountDelay(failures)); err != nil {
		return err
	}
	now := p.now().Truncate(time.Microsecond)
	ok, err := p.claim(ctx, a.Name, source, now)
	if err != nil {
		return err
	}
	if !ok {
		if password != "" {
			// Checked anyway, as at sign-in: the time taken is the same.
			if _, err := verifyPassword(ctx, hash, password); errors.Is(err, ErrBusy) {
				return err
			}
		}
		return &Refused{Reason: "locked", Name: a.Name}
	}
	var right bool
	reason := "password"
	tries := 0
	var set *time.Time
	if password != "" {
		right, err = verifyPassword(ctx, hash, password)
		if errors.Is(err, errBadHash) {
			err = nil
		}
	} else {
		reason = "second-step"
		// A code guessed here is one more at the account's codes, wherever
		// the session is used: counted, and held while suspended, with the
		// second step's.
		tries, set, err = p.claimSecondStep(ctx, a.Name, now)
		if err != nil {
			p.unclaim(a.Name, source)
			return err
		}
		if code != "" {
			right, err = p.takeCode(ctx, a.Name, sealed, code, now)
		} else if c, valid := normalRecovery(recovery); valid {
			// Used up, as at sign-in.
			var tag pgconn.CommandTag
			tag, err = p.login.Exec(ctx, "DELETE FROM totp_recovery WHERE account = $1 AND digest = $2", a.Name, recoveryDigest(a.Name, c))
			right = err == nil && tag.RowsAffected() == 1
		}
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
	if password == "" {
		// A right code is no wrong one: its try is given back. The count is
		// not cleared, only a sign-in with password and code does that.
		p.unclaimSecondStep(a.Name, set)
	}
	lim := p.limits.get()
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		ok, err := p.cleared(ctx, tx, a.Name, source, now)
		if err != nil {
			return err
		}
		if !ok {
			return &Refused{Reason: "locked", Name: a.Name}
		}
		if err := samePassword(ctx, tx, a.Name, hash); err != nil {
			return err
		}
		var created time.Time
		err = tx.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1 AND account = $2 FOR UPDATE", digest(sessionID), a.Name).Scan(&created)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		// Never past the session's own end.
		until := now.Add(lim.ReauthFor)
		if end := created.Add(lim.AbsoluteTimeout); end.Before(until) {
			until = end
		}
		proof := ProofPassword
		switch {
		case code != "":
			proof = ProofCode
		case recovery != "":
			proof = ProofRecovery
		}
		_, err = tx.Exec(ctx, "UPDATE sessions SET reauth_until = $2, reauth_with = $3, reauth_at = $4 WHERE id = $1", digest(sessionID), until, proof.Method(), now)
		return err
	})
	if errors.Is(err, errPasswordChanged) {
		// The password was changed meanwhile, which ended the session.
		return ErrNoSession
	}
	var refused *Refused
	if err != nil && !errors.As(err, &refused) {
		p.unclaim(a.Name, source)
	}
	return err
}

// Sessions implements SelfService.
func (p *PG) Sessions(ctx context.Context, sessionID string) ([]SessionInfo, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	now := p.now()
	lim := p.limits.get()
	rows, err := p.pool.Query(ctx, "SELECT id, created, last_seen, source, user_agent FROM sessions WHERE account = $1 ORDER BY created DESC, id", a.Name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	self := digest(sessionID)
	out := []SessionInfo{}
	for rows.Next() {
		var sum []byte
		var s SessionInfo
		if err := rows.Scan(&sum, &s.Created, &s.LastSeen, &s.Source, &s.UserAgent); err != nil {
			return nil, err
		}
		s.Expires = s.Created.Add(lim.AbsoluteTimeout)
		// Ended by the lifetimes in effect now, if not yet swept.
		if !now.Before(s.Expires) || now.Sub(s.LastSeen) >= lim.IdleTimeout {
			continue
		}
		s.ID = sessionRef(sum)
		s.Current = subtle.ConstantTimeCompare(sum, self) == 1
		out = append(out, s)
	}
	return out, rows.Err()
}

// EndSession implements SelfService. Only the account's own sessions are
// looked among: another account's, or none, is ErrNoSuchSession alike.
func (p *PG) EndSession(ctx context.Context, sessionID, ref string) (bool, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return false, err
	}
	if !validRef(ref) {
		return false, ErrNoSuchSession
	}
	rows, err := p.pool.Query(ctx, "SELECT id FROM sessions WHERE account = $1", a.Name)
	if err != nil {
		return false, err
	}
	var found []byte
	for rows.Next() {
		var sum []byte
		if err := rows.Scan(&sum); err != nil {
			rows.Close()
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(sessionRef(sum)), []byte(ref)) == 1 {
			found = sum
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if found == nil {
		return false, ErrNoSuchSession
	}
	tag, err := p.pool.Exec(ctx, "DELETE FROM sessions WHERE id = $1 AND account = $2", found, a.Name)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, ErrNoSuchSession
	}
	return subtle.ConstantTimeCompare(found, digest(sessionID)) == 1, nil
}

// EndOtherSessions implements SelfService.
func (p *PG) EndOtherSessions(ctx context.Context, sessionID string) (int, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return 0, err
	}
	n := 0
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// The account's row first, the order of cleared.
		if err := lockAccount(ctx, tx, a.Name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1 AND id <> $2", a.Name, digest(sessionID))
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return voidSecondSteps(ctx, tx, a.Name)
	})
	return n, err
}

// voidSecondSteps voids the account's sign-ins waiting for their second
// step: ending the account's sessions must not leave one to be opened
// after (review L-2). Unlike forgetSecondSteps the wrong codes stay
// counted: ending sessions is no reason to stop a suspension.
func voidSecondSteps(ctx context.Context, tx pgx.Tx, name string) error {
	_, err := tx.Exec(ctx, "DELETE FROM login_second_steps WHERE account = $1", name)
	return err
}

// EndAccountSessions implements SelfService.
func (p *PG) EndAccountSessions(ctx context.Context, name string) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// Locked, not only looked up: the account's row first, the order of
		// cleared.
		tag, err := tx.Exec(ctx, "SELECT 1 FROM accounts WHERE name = $1 FOR UPDATE", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		tag, err = tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", name)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return voidSecondSteps(ctx, tx, name)
	})
	return n, err
}

// RecoveryCodesLeft implements SelfService.
func (p *PG) RecoveryCodesLeft(ctx context.Context, name string) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, "SELECT count(*) FROM totp_recovery WHERE account = $1", name).Scan(&n)
	return n, err
}

// NewRecoveryCodes implements SelfService.
func (p *PG) NewRecoveryCodes(ctx context.Context, sessionID string) ([]string, Proof, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return nil, ProofNone, err
	}
	if !a.TOTPEnabled {
		return nil, ProofNone, ErrTOTPNotEnabled
	}
	codes, sums, err := newRecoveryCodes(a.Name)
	if err != nil {
		return nil, ProofNone, err
	}
	var proof Proof
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT totp_enabled FROM accounts WHERE name = $1 FOR UPDATE", a.Name).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return ErrTOTPNotEnabled
		}
		if proof, err = p.freshSession(ctx, tx, sessionID, a.Name); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM totp_recovery WHERE account = $1", a.Name); err != nil {
			return err
		}
		for _, sum := range sums {
			if _, err := tx.Exec(ctx, "INSERT INTO totp_recovery (account, digest) VALUES ($1, $2)", a.Name, sum); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, ProofNone, err
	}
	if proof == ProofRecovery {
		recoveryChanges.Add(1)
	}
	return codes, proof, nil
}

// rebindUse seals a new secret waiting for its first code, for the session
// that asked for it: neither it nor a set-up's ("pending") opens as the
// other, and another session of the account cannot confirm it (review
// L-3). The proof it was begun on goes in too, for the confirmation to
// be recorded and counted by (review 2 M-A): the session's own may have
// run out by then.
func rebindUse(sessionID string, proof Proof) string {
	return "rebind:" + sessionRef(digest(sessionID)) + ":" + proof.Method()
}

// BeginRebind implements SelfService. It uses the columns a set-up does,
// which are free while two-step verification is on.
func (p *PG) BeginRebind(ctx context.Context, sessionID string) (Enrollment, Proof, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return Enrollment{}, ProofNone, err
	}
	if !a.TOTPEnabled {
		return Enrollment{}, ProofNone, ErrTOTPNotEnabled
	}
	key := p.totp.Load()
	if key == nil {
		return Enrollment{}, ProofNone, ErrTOTPUnavailable
	}
	secret := make([]byte, totpSecretLen)
	if _, err := rand.Read(secret); err != nil {
		return Enrollment{}, ProofNone, err
	}
	expires := p.now().Truncate(time.Microsecond).Add(enrollFor)
	var proof Proof
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT totp_enabled FROM accounts WHERE name = $1 FOR UPDATE", a.Name).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return ErrTOTPNotEnabled
		}
		if proof, err = p.freshSession(ctx, tx, sessionID, a.Name); err != nil {
			return err
		}
		sealed, err := key.seal(secret, a.Name, rebindUse(sessionID, proof))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE accounts SET totp_pending = $2, totp_pending_expires = $3 WHERE name = $1", a.Name, sealed, expires)
		return err
	})
	if err != nil {
		return Enrollment{}, ProofNone, err
	}
	return Enrollment{Secret: b32.EncodeToString(secret), URI: otpauthURI(a.Name, secret), Expires: expires}, proof, nil
}

// ConfirmRebind implements SelfService. Everything is read and written in
// one transaction with the account's row locked, so that a confirmation
// is taken once, and a wrong or late one leaves the old secret as it was.
func (p *PG) ConfirmRebind(ctx context.Context, sessionID, code string) (string, Proof, error) {
	a, err := p.Session(ctx, sessionID)
	if err != nil {
		return "", ProofNone, err
	}
	key := p.totp.Load()
	if key == nil {
		return "", ProofNone, ErrTOTPUnavailable
	}
	now := p.now().Truncate(time.Microsecond)
	var id string
	var proof Proof
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var pending []byte
		var expires *time.Time
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT totp_pending, totp_pending_expires, totp_enabled FROM accounts WHERE name = $1 FOR UPDATE", a.Name).
			Scan(&pending, &expires, &enabled); err != nil {
			return err
		}
		var created time.Time
		err := tx.QueryRow(ctx, "SELECT created FROM sessions WHERE id = $1 AND account = $2 FOR UPDATE", digest(sessionID), a.Name).Scan(&created)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		switch {
		case !enabled:
			return ErrTOTPNotEnabled
		case pending == nil || expires == nil || !now.Before(*expires):
			return ErrNoEnrollment
		}
		// Sealed for the session that began it: any other's does not open.
		var secret []byte
		for _, pr := range []Proof{ProofCode, ProofRecovery} {
			if secret, err = key.open(pending, a.Name, rebindUse(sessionID, pr)); err == nil {
				proof = pr
				break
			}
		}
		if err != nil {
			return ErrNoEnrollment
		}
		step := matchCode(secret, code, now)
		if step < 0 {
			return ErrWrongCode
		}
		sealed, err := key.seal(secret, a.Name, "secret")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET totp_secret = $2, totp_last_step = $3, totp_pending = NULL, totp_pending_expires = NULL,
			updated = $4 WHERE name = $1`, a.Name, sealed, step, now); err != nil {
			return err
		}
		// Second steps opened with the old authenticator in mind go too:
		// their code is now the new one's.
		if err := voidSecondSteps(ctx, tx, a.Name); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", a.Name); err != nil {
			return err
		}
		id, err = p.openSession(ctx, tx, a.Name, now, created)
		return err
	})
	if err != nil {
		return "", ProofNone, err
	}
	if proof == ProofRecovery {
		recoveryChanges.Add(1)
	}
	return id, proof, nil
}

func (d *Deferred) selfService() (SelfService, error) {
	s, err := d.get()
	if err != nil {
		return nil, err
	}
	m, ok := s.(SelfService)
	if !ok {
		return nil, ErrNoSelfService
	}
	return m, nil
}

// Proven implements FreshChecker.
func (d *Deferred) Proven(ctx context.Context, sessionID string) (Proof, error) {
	m, err := d.selfService()
	if err != nil {
		return ProofNone, err
	}
	return m.Proven(ctx, sessionID)
}

// States implements SelfService.
func (d *Deferred) States(ctx context.Context) ([]AccountState, error) {
	m, err := d.selfService()
	if err != nil {
		return nil, err
	}
	return m.States(ctx)
}

// UnlockAccount implements SelfService.
func (d *Deferred) UnlockAccount(ctx context.Context, name string) error {
	m, err := d.selfService()
	if err != nil {
		return err
	}
	return m.UnlockAccount(ctx, name)
}

// Reauth implements SelfService.
func (d *Deferred) Reauth(ctx context.Context, sessionID, password, code, recovery, source string) error {
	m, err := d.selfService()
	if err != nil {
		return err
	}
	return m.Reauth(ctx, sessionID, password, code, recovery, source)
}

// Sessions implements SelfService.
func (d *Deferred) Sessions(ctx context.Context, sessionID string) ([]SessionInfo, error) {
	m, err := d.selfService()
	if err != nil {
		return nil, err
	}
	return m.Sessions(ctx, sessionID)
}

// EndSession implements SelfService.
func (d *Deferred) EndSession(ctx context.Context, sessionID, ref string) (bool, error) {
	m, err := d.selfService()
	if err != nil {
		return false, err
	}
	return m.EndSession(ctx, sessionID, ref)
}

// EndOtherSessions implements SelfService.
func (d *Deferred) EndOtherSessions(ctx context.Context, sessionID string) (int, error) {
	m, err := d.selfService()
	if err != nil {
		return 0, err
	}
	return m.EndOtherSessions(ctx, sessionID)
}

// EndAccountSessions implements SelfService.
func (d *Deferred) EndAccountSessions(ctx context.Context, name string) (int, error) {
	m, err := d.selfService()
	if err != nil {
		return 0, err
	}
	return m.EndAccountSessions(ctx, name)
}

// RecoveryCodesLeft implements SelfService.
func (d *Deferred) RecoveryCodesLeft(ctx context.Context, name string) (int, error) {
	m, err := d.selfService()
	if err != nil {
		return 0, err
	}
	return m.RecoveryCodesLeft(ctx, name)
}

// NewRecoveryCodes implements SelfService.
func (d *Deferred) NewRecoveryCodes(ctx context.Context, sessionID string) ([]string, Proof, error) {
	m, err := d.selfService()
	if err != nil {
		return nil, ProofNone, err
	}
	return m.NewRecoveryCodes(ctx, sessionID)
}

// BeginRebind implements SelfService.
func (d *Deferred) BeginRebind(ctx context.Context, sessionID string) (Enrollment, Proof, error) {
	m, err := d.selfService()
	if err != nil {
		return Enrollment{}, ProofNone, err
	}
	return m.BeginRebind(ctx, sessionID)
}

// ConfirmRebind implements SelfService.
func (d *Deferred) ConfirmRebind(ctx context.Context, sessionID, code string) (string, Proof, error) {
	m, err := d.selfService()
	if err != nil {
		return "", ProofNone, err
	}
	return m.ConfirmRebind(ctx, sessionID, code)
}
