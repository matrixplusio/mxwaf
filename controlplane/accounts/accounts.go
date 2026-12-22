// Package accounts holds the web UI's accounts and sessions
// (docs/design/ui-accounts.md). Passwords are kept as argon2id hashes and
// session ids as their SHA-256 only.
package accounts

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"time"
)

// Role is what an account may do.
type Role string

const (
	// Admin reads and writes in its namespaces.
	Admin Role = "admin"
	// Viewer only reads.
	Viewer Role = "viewer"
)

// Account is an account as callers see it: never its password hash.
type Account struct {
	Name string `json:"name"`
	Role Role   `json:"role"`
	// AllNamespaces gives every namespace, and cluster-wide lists; otherwise
	// only Namespaces.
	AllNamespaces      bool      `json:"allNamespaces"`
	Namespaces         []string  `json:"namespaces"`
	Disabled           bool      `json:"disabled"`
	MustChangePassword bool      `json:"mustChangePassword"`
	Created            time.Time `json:"created"`
	Updated            time.Time `json:"updated"`
	// TOTPEnabled: signing in takes a code after the password.
	TOTPEnabled bool `json:"totpEnabled"`
	// MustEnrollTOTP: every account must use two-step verification and
	// this one does not yet; its session can only set it up. Of a session
	// only, false in lists.
	MustEnrollTOTP bool `json:"mustEnrollTOTP"`
}

// GlobalAdmin says whether the account may manage accounts.
func (a Account) GlobalAdmin() bool { return a.Role == Admin && a.AllNamespaces && !a.Disabled }

// Sees says whether the account may see namespace ns; "" is cluster-wide.
func (a Account) Sees(ns string) bool {
	if a.AllNamespaces {
		return true
	}
	return ns != "" && slices.Contains(a.Namespaces, ns)
}

// Change is an update to an account; nil fields stay as they are.
type Change struct {
	Role          *Role     `json:"role"`
	AllNamespaces *bool     `json:"allNamespaces"`
	Namespaces    *[]string `json:"namespaces"`
	Disabled      *bool     `json:"disabled"`
}

// Store keeps accounts and their sessions.
type Store interface {
	// Login returns the account and a new session id, or a *Refused for
	// anything that is not a sign-in: no account, wrong password, disabled
	// or locked. The caller is told none of that apart.
	// source is where the sign-in comes from (SourceKey), which failures
	// and locks are counted by.
	Login(ctx context.Context, name, password, source string) (Account, string, error)
	// Session returns the account of a live session, or ErrNoSession.
	Session(ctx context.Context, id string) (Account, error)
	Logout(ctx context.Context, id string) error
	// ChangePassword ends every session of the account and returns a new
	// one. A wrong current password counts as a failed sign-in from source.
	ChangePassword(ctx context.Context, id, current, next, source string) (string, error)

	List(ctx context.Context) ([]Account, error)
	Create(ctx context.Context, a Account, password string) (Account, error)
	Update(ctx context.Context, name string, c Change) (Account, error)
	// ResetPassword sets a password that must be changed at the next
	// sign-in, and ends the account's sessions.
	ResetPassword(ctx context.Context, name, password string) error
	Delete(ctx context.Context, name string) error
}

var (
	// ErrBadCredentials is a refused sign-in, whatever the reason.
	ErrBadCredentials = errors.New("the name or password was not accepted, or the account is locked")
	// ErrNoSession is a session id that is not, or no longer, a session.
	ErrNoSession = errors.New("no such session")
	// ErrNotFound is a name with no account.
	ErrNotFound = errors.New("no such account")
	// ErrExists is a name already taken.
	ErrExists = errors.New("the account exists")
	// ErrLastAdmin refuses a change that would leave no enabled
	// administrator of all namespaces.
	ErrLastAdmin = errors.New("this would leave no enabled administrator of all namespaces")
	// ErrReadOnly is a change where accounts cannot be changed.
	ErrReadOnly = errors.New("accounts cannot be changed here")
	// ErrInvalid is an account that does not pass the checks.
	ErrInvalid = errors.New("the account is not valid: a name of 1 to 63 lower-case letters, digits, '.', '_' or '-'; role admin or viewer; namespaces as Kubernetes names, at most 256")
)

// Refused is a refused sign-in. Reason is for the audit only: the caller is
// answered alike whatever it is.
type Refused struct {
	// Reason is unknown, password, disabled or locked.
	Reason string
	// Locked says this failure locked the account.
	Locked bool
	// Suspended says this wrong code suspended the account's second step
	// (SecondStepSuspended), and Name is that account, for the record.
	Suspended bool
	Name      string
}

func (r *Refused) Error() string { return ErrBadCredentials.Error() }

func (r *Refused) Unwrap() error { return ErrBadCredentials }

// Lifetimes of a session, and how many an account may hold: the built-in
// ones (DefaultLimits), which an installation may change.
const (
	IdleTimeout     = 30 * time.Minute
	AbsoluteTimeout = 12 * time.Hour
	maxSessions     = 20
	// touchEvery bounds the writes a busy session makes to keep itself
	// alive.
	touchEvery = time.Minute
)

// A source that fails maxFailures times for an account is locked out of it
// for lockFor; tries are remembered for failureMemory.
const (
	maxFailures   = 10
	lockFor       = 15 * time.Minute
	failureMemory = 24 * time.Hour
)

var (
	nameRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)
	namespaceRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// ValidName says whether name can be an account's.
func ValidName(name string) bool { return nameRE.MatchString(name) }

func validate(a Account) error {
	if !ValidName(a.Name) || (a.Role != Admin && a.Role != Viewer) || len(a.Namespaces) > 256 {
		return ErrInvalid
	}
	for _, ns := range a.Namespaces {
		if !namespaceRE.MatchString(ns) {
			return ErrInvalid
		}
	}
	return nil
}

func normalise(a *Account) {
	if a.AllNamespaces || a.Namespaces == nil {
		a.Namespaces = []string{}
	}
	slices.Sort(a.Namespaces)
	a.Namespaces = slices.Compact(a.Namespaces)
}

// newSessionID returns a session id and the digest kept of it.
func newSessionID() (string, []byte, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(b[:])
	return id, digest(id), nil
}

func digest(id string) []byte {
	sum := sha256.Sum256([]byte(id))
	return sum[:]
}

// sessionIDLen is the length of every id newSessionID makes; anything else
// is not looked up.
const sessionIDLen = 43

// CSRFToken is the token a session's unsafe requests carry: keyed by the
// session id, which another site cannot read, so it cannot be worked out
// without it.
func CSRFToken(id string) string {
	m := hmac.New(sha256.New, []byte(id))
	m.Write([]byte("mxwaf-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// CheckCSRF compares in constant time.
func CheckCSRF(id, token string) bool {
	return hmac.Equal([]byte(CSRFToken(id)), []byte(token))
}
