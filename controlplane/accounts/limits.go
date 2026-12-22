package accounts

import (
	"sync/atomic"
	"time"
)

// Limits are the sign-in rules an installation may set
// (docs/design/ui-accounts.md, section 6c). The built-in ones,
// DefaultLimits, are what the control plane did before they could be set.
type Limits struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	MaxSessions     int
	// MaxFailures from one source lock that source out of the account for
	// LockFor.
	MaxFailures int
	LockFor     time.Duration
	// SourceSignInsPerMinute bounds the sign-ins, second steps and password
	// changes of one source, before anything is checked.
	SourceSignInsPerMinute int
	// MinPassword is the shortest new password, in bytes.
	MinPassword int
	// AllowWeakPasswords turns off the pattern rules for new passwords;
	// false, the built-in rule, keeps them.
	AllowWeakPasswords bool
	// PasswordCharClasses is how many kinds of character a new password
	// must have, 0 to 4; 0, the built-in rule, asks for none.
	PasswordCharClasses int
	// RequireTOTP: every account must use two-step verification; one
	// without gets a session that can only set it up.
	RequireTOTP bool
	// ReauthFor is how long a re-authentication, or the sign-in itself,
	// lets the operations that ask for one go ahead.
	ReauthFor time.Duration
}

// PasswordRules are the rules l holds new passwords to.
func (l Limits) PasswordRules() PasswordRules {
	return PasswordRules{Min: l.MinPassword, AllowWeak: l.AllowWeakPasswords, Classes: l.PasswordCharClasses}
}

// MaxReauthFor is the longest ReauthFor the settings may give.
const MaxReauthFor = 8 * time.Hour

// DefaultLimits are the built-in rules.
var DefaultLimits = Limits{
	IdleTimeout:            IdleTimeout,
	AbsoluteTimeout:        AbsoluteTimeout,
	MaxSessions:            maxSessions,
	MaxFailures:            maxFailures,
	LockFor:                lockFor,
	SourceSignInsPerMinute: 10,
	MinPassword:            MinPassword,
	ReauthFor:              ReauthFor,
}

// LimitsSource gives the rules in effect now.
type LimitsSource interface{ Limits() Limits }

// FixedLimits is a LimitsSource that does not change.
type FixedLimits Limits

// Limits implements LimitsSource.
func (f FixedLimits) Limits() Limits { return Limits(f) }

// limitsRef holds a store's source of rules, the built-in ones until set.
type limitsRef struct{ p atomic.Pointer[LimitsSource] }

func (l *limitsRef) set(s LimitsSource) { l.p.Store(&s) }

func (l *limitsRef) get() Limits {
	if p := l.p.Load(); p != nil && *p != nil {
		return sane((*p).Limits())
	}
	return DefaultLimits
}

// sane keeps whatever a source gives within what the store can work with:
// the settings are checked before they are stored, so this only guards
// against a source that was not, never widening past the bounds.
func sane(l Limits) Limits {
	d := DefaultLimits
	if l.IdleTimeout <= 0 {
		l.IdleTimeout = d.IdleTimeout
	}
	if l.AbsoluteTimeout <= 0 {
		l.AbsoluteTimeout = d.AbsoluteTimeout
	}
	if l.MaxSessions <= 0 {
		l.MaxSessions = d.MaxSessions
	}
	if l.MaxFailures <= 0 {
		l.MaxFailures = d.MaxFailures
	}
	if l.LockFor <= 0 {
		l.LockFor = d.LockFor
	}
	if l.SourceSignInsPerMinute <= 0 {
		l.SourceSignInsPerMinute = d.SourceSignInsPerMinute
	}
	// A value the settings cannot hold (unset, or under the floor) is the
	// built-in shortest, not the floor: what is not understood loosens
	// nothing.
	if l.MinPassword < PasswordFloor {
		l.MinPassword = d.MinPassword
	}
	// Past what the settings can hold: all four kinds, never fewer.
	if l.PasswordCharClasses < 0 || l.PasswordCharClasses > 4 {
		l.PasswordCharClasses = 4
	}
	// Unset, or past what the settings can hold: the built-in five minutes.
	if l.ReauthFor <= 0 || l.ReauthFor > MaxReauthFor {
		l.ReauthFor = d.ReauthFor
	}
	return l
}

// UseLimits makes s the source of the rules; nil goes back to the built-in
// ones.
func (p *PG) UseLimits(s LimitsSource) { p.limits.set(s) }
