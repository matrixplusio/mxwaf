// Package loginsec keeps the installation's sign-in rules
// (docs/design/ui-accounts.md, section 6c): session lifetimes, how many
// sessions an account holds, the lock after failures, the limit per
// source, the shortest password and whether every account must use
// two-step verification. One set for the whole installation, kept in a
// ConfigMap of the control plane's namespace (on a host, a file of its
// own), written by global administrator accounts through the management
// API and read by every replica.
//
// Unset fields keep the built-in rules, which are what the control plane
// did before they could be set. Stored settings that cannot be read never
// loosen anything: the rules then in effect are the stricter, field by
// field, of the built-in ones and the last ones read.
package loginsec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// Key is the ConfigMap key the settings are kept under, as one JSON object;
// HistoryKey the last changes.
const (
	Key        = "login-security.json"
	HistoryKey = "history.json"
	maxStored  = 4 << 10
)

// Settings are what may be set; zero is unset.
type Settings struct {
	IdleTimeoutSeconds     int  `json:"idleTimeoutSeconds,omitempty"`
	AbsoluteTimeoutSeconds int  `json:"absoluteTimeoutSeconds,omitempty"`
	MaxSessions            int  `json:"maxSessions,omitempty"`
	MaxFailures            int  `json:"maxFailures,omitempty"`
	LockSeconds            int  `json:"lockSeconds,omitempty"`
	SourceSignInsPerMinute int  `json:"sourceSignInsPerMinute,omitempty"`
	MinPasswordLength      int  `json:"minPasswordLength,omitempty"`
	RequireTOTP            bool `json:"requireTOTP,omitempty"`
	// AllowWeakPasswords turns off the pattern rules for new passwords;
	// PasswordCharClasses asks for that many kinds of character. Unset, the
	// built-in rules: pattern rules on, no kinds asked for.
	AllowWeakPasswords  bool `json:"allowWeakPasswords,omitempty"`
	PasswordCharClasses int  `json:"passwordCharClasses,omitempty"`
	// ReauthSeconds is how long signing in, or proving the session again,
	// lets the operations that ask for a fresh proof go ahead.
	ReauthSeconds int `json:"reauthSeconds,omitempty"`
}

// Range is what a field may be.
type Range struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// Ranges are the bounds of each field, by its JSON name.
var Ranges = map[string]Range{
	"idleTimeoutSeconds":     {Min: 5 * 60, Max: 8 * 3600},
	"absoluteTimeoutSeconds": {Min: 3600, Max: 7 * 24 * 3600},
	"maxSessions":            {Min: 1, Max: 50},
	"maxFailures":            {Min: 3, Max: 20},
	"lockSeconds":            {Min: 60, Max: 24 * 3600},
	"sourceSignInsPerMinute": {Min: 3, Max: 60},
	// Below the built-in 12 down to the floor is a loosening (Loosened).
	"minPasswordLength":   {Min: accounts.PasswordFloor, Max: 64},
	"passwordCharClasses": {Min: 0, Max: 4},
	"reauthSeconds":       {Min: 5 * 60, Max: int(accounts.MaxReauthFor / time.Second)},
}

// Fields are the fields in the order they are shown and compared.
var Fields = []string{"idleTimeoutSeconds", "absoluteTimeoutSeconds", "maxSessions", "maxFailures", "lockSeconds",
	"sourceSignInsPerMinute", "minPasswordLength", "allowWeakPasswords", "passwordCharClasses", "requireTOTP", "reauthSeconds"}

func (s Settings) ints() map[string]int {
	return map[string]int{
		"idleTimeoutSeconds": s.IdleTimeoutSeconds, "absoluteTimeoutSeconds": s.AbsoluteTimeoutSeconds,
		"maxSessions": s.MaxSessions, "maxFailures": s.MaxFailures, "lockSeconds": s.LockSeconds,
		"sourceSignInsPerMinute": s.SourceSignInsPerMinute, "minPasswordLength": s.MinPasswordLength,
		"passwordCharClasses": s.PasswordCharClasses, "reauthSeconds": s.ReauthSeconds,
	}
}

// Problems lists what is out of bounds, one message per field naming what
// it may be; nil when the settings may be stored.
func (s Settings) Problems() []string {
	var out []string
	v := s.ints()
	for _, f := range Fields {
		r, bounded := Ranges[f]
		if !bounded {
			continue
		}
		if n := v[f]; n != 0 && (n < r.Min || n > r.Max) {
			out = append(out, fmt.Sprintf("%s must be from %d to %d, or unset", f, r.Min, r.Max))
		}
	}
	if len(out) == 0 {
		if l := s.Limits(); l.AbsoluteTimeout < l.IdleTimeout {
			out = append(out, fmt.Sprintf("absoluteTimeoutSeconds (%d) must be at least idleTimeoutSeconds (%d)",
				int(l.AbsoluteTimeout.Seconds()), int(l.IdleTimeout.Seconds())))
		}
	}
	return out
}

// Limits are the rules the settings make, unset fields the built-in ones.
func (s Settings) Limits() accounts.Limits {
	l := accounts.DefaultLimits
	set := func(d *time.Duration, seconds int) {
		if seconds != 0 {
			*d = time.Duration(seconds) * time.Second
		}
	}
	set(&l.IdleTimeout, s.IdleTimeoutSeconds)
	set(&l.AbsoluteTimeout, s.AbsoluteTimeoutSeconds)
	set(&l.LockFor, s.LockSeconds)
	set(&l.ReauthFor, s.ReauthSeconds)
	for _, p := range []struct {
		to *int
		v  int
	}{{&l.MaxSessions, s.MaxSessions}, {&l.MaxFailures, s.MaxFailures}, {&l.SourceSignInsPerMinute, s.SourceSignInsPerMinute}, {&l.MinPassword, s.MinPasswordLength}, {&l.PasswordCharClasses, s.PasswordCharClasses}} {
		if p.v != 0 {
			*p.to = p.v
		}
	}
	l.RequireTOTP = s.RequireTOTP
	l.AllowWeakPasswords = s.AllowWeakPasswords
	return l
}

// Of is the settings, every field set, that give l.
func Of(l accounts.Limits) Settings {
	return Settings{IdleTimeoutSeconds: int(l.IdleTimeout / time.Second), AbsoluteTimeoutSeconds: int(l.AbsoluteTimeout / time.Second),
		MaxSessions: l.MaxSessions, MaxFailures: l.MaxFailures, LockSeconds: int(l.LockFor / time.Second),
		SourceSignInsPerMinute: l.SourceSignInsPerMinute, MinPasswordLength: l.MinPassword, RequireTOTP: l.RequireTOTP,
		AllowWeakPasswords: l.AllowWeakPasswords, PasswordCharClasses: l.PasswordCharClasses,
		ReauthSeconds: int(l.ReauthFor / time.Second)}
}

// BuiltIn are the built-in rules as settings.
func BuiltIn() Settings { return Of(accounts.DefaultLimits) }

// Relaxation is one field made looser.
type Relaxation struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// field compares one field: looser says whether b is looser than a.
type field struct {
	name   string
	looser func(a, b accounts.Limits) bool
	show   func(l accounts.Limits) string
}

var fields = []field{
	{"idleTimeoutSeconds", func(a, b accounts.Limits) bool { return b.IdleTimeout > a.IdleTimeout }, func(l accounts.Limits) string { return secs(l.IdleTimeout) }},
	{"absoluteTimeoutSeconds", func(a, b accounts.Limits) bool { return b.AbsoluteTimeout > a.AbsoluteTimeout }, func(l accounts.Limits) string { return secs(l.AbsoluteTimeout) }},
	{"maxSessions", func(a, b accounts.Limits) bool { return b.MaxSessions > a.MaxSessions }, func(l accounts.Limits) string { return fmt.Sprint(l.MaxSessions) }},
	{"maxFailures", func(a, b accounts.Limits) bool { return b.MaxFailures > a.MaxFailures }, func(l accounts.Limits) string { return fmt.Sprint(l.MaxFailures) }},
	{"lockSeconds", func(a, b accounts.Limits) bool { return b.LockFor < a.LockFor }, func(l accounts.Limits) string { return secs(l.LockFor) }},
	{"sourceSignInsPerMinute", func(a, b accounts.Limits) bool { return b.SourceSignInsPerMinute > a.SourceSignInsPerMinute }, func(l accounts.Limits) string { return fmt.Sprint(l.SourceSignInsPerMinute) }},
	{"minPasswordLength", func(a, b accounts.Limits) bool { return b.MinPassword < a.MinPassword }, func(l accounts.Limits) string { return fmt.Sprint(l.MinPassword) }},
	{"allowWeakPasswords", func(a, b accounts.Limits) bool { return !a.AllowWeakPasswords && b.AllowWeakPasswords }, func(l accounts.Limits) string { return fmt.Sprint(l.AllowWeakPasswords) }},
	{"passwordCharClasses", func(a, b accounts.Limits) bool { return b.PasswordCharClasses < a.PasswordCharClasses }, func(l accounts.Limits) string { return fmt.Sprint(l.PasswordCharClasses) }},
	{"requireTOTP", func(a, b accounts.Limits) bool { return a.RequireTOTP && !b.RequireTOTP }, func(l accounts.Limits) string { return fmt.Sprint(l.RequireTOTP) }},
	{"reauthSeconds", func(a, b accounts.Limits) bool { return b.ReauthFor > a.ReauthFor }, func(l accounts.Limits) string { return secs(l.ReauthFor) }},
}

func secs(d time.Duration) string { return fmt.Sprint(int(d / time.Second)) }

// Relaxations lists the fields after makes looser than before.
func Relaxations(before, after accounts.Limits) []Relaxation {
	out := []Relaxation{}
	for _, f := range fields {
		if f.looser(before, after) {
			out = append(out, Relaxation{Field: f.name, From: f.show(before), To: f.show(after)})
		}
	}
	return out
}

// Stricter is, field by field, the stricter of a and b.
func Stricter(a, b accounts.Limits) accounts.Limits {
	return accounts.Limits{
		IdleTimeout: min(a.IdleTimeout, b.IdleTimeout), AbsoluteTimeout: min(a.AbsoluteTimeout, b.AbsoluteTimeout),
		MaxSessions: min(a.MaxSessions, b.MaxSessions), MaxFailures: min(a.MaxFailures, b.MaxFailures),
		LockFor: max(a.LockFor, b.LockFor), SourceSignInsPerMinute: min(a.SourceSignInsPerMinute, b.SourceSignInsPerMinute),
		MinPassword: max(a.MinPassword, b.MinPassword), RequireTOTP: a.RequireTOTP || b.RequireTOTP,
		AllowWeakPasswords: a.AllowWeakPasswords && b.AllowWeakPasswords, PasswordCharClasses: max(a.PasswordCharClasses, b.PasswordCharClasses),
		ReauthFor: min(a.ReauthFor, b.ReauthFor),
	}
}

// ErrInvalid is stored settings that do not read or do not pass.
var ErrInvalid = errors.New("the sign-in settings are not valid")

// Parse reads stored settings strictly: anything unknown or out of bounds
// is refused whole.
func Parse(data []byte) (Settings, error) {
	var s Settings
	if len(data) > maxStored {
		return s, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxStored)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("%w: not the expected JSON", ErrInvalid)
	}
	if dec.More() {
		return Settings{}, fmt.Errorf("%w: more than one JSON value", ErrInvalid)
	}
	// encoding/json matches names whatever their case; Lenient, which reads
	// what this refuses, matches them exactly. Both take names as written
	// (review L-A), so that one spelling never means on here and off there.
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) != nil {
		return Settings{}, fmt.Errorf("%w: not the expected JSON", ErrInvalid)
	}
	for k := range keys {
		if !slices.Contains(Fields, k) {
			return Settings{}, fmt.Errorf("%w: unknown field %q (names are case-sensitive)", ErrInvalid, clip(k))
		}
	}
	if p := s.Problems(); len(p) > 0 {
		return Settings{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(p, "; "))
	}
	return s, nil
}

// Lenient reads stored settings that Parse refuses, field by field (review
// M-1), so that one bad field does not undo the others: a field that reads
// and is in bounds counts where it is stricter than the built-in rule, any
// other is the built-in rule. A requireTOTP that does not read is taken as
// on when codes can be checked (totp): an "on" written badly must not turn
// into off, nor lock every account out where it cannot be done; so is
// one next to any name that is not a field's, which may be it misspelt.
// It gives the rules and the fields that did not read.
func Lenient(data []byte, totp bool) (accounts.Limits, []string) {
	var m map[string]json.RawMessage
	whole := len(data) <= maxStored && json.Unmarshal(data, &m) == nil && m != nil
	var s Settings
	var unread []string
	to := map[string]*int{
		"idleTimeoutSeconds": &s.IdleTimeoutSeconds, "absoluteTimeoutSeconds": &s.AbsoluteTimeoutSeconds,
		"maxSessions": &s.MaxSessions, "maxFailures": &s.MaxFailures, "lockSeconds": &s.LockSeconds,
		"sourceSignInsPerMinute": &s.SourceSignInsPerMinute, "minPasswordLength": &s.MinPasswordLength,
		"passwordCharClasses": &s.PasswordCharClasses, "reauthSeconds": &s.ReauthSeconds,
	}
	requireUnread := !whole
	for _, f := range Fields {
		raw, there := m[f]
		switch {
		case !whole:
			unread = append(unread, f)
		case !there:
		case f == "requireTOTP":
			if json.Unmarshal(raw, &s.RequireTOTP) != nil {
				requireUnread = true
				unread = append(unread, f)
			}
		case f == "allowWeakPasswords":
			// Read only to name it when it does not: being looser than the
			// built-in rule, it never counts here (Stricter below).
			var b bool
			if json.Unmarshal(raw, &b) != nil {
				unread = append(unread, f)
			}
		default:
			var n int
			if r := Ranges[f]; json.Unmarshal(raw, &n) != nil || n < r.Min || n > r.Max {
				unread = append(unread, f)
				continue
			}
			*to[f] = n
		}
	}
	for k := range m {
		if slices.Contains(Fields, k) {
			continue
		}
		unread = append(unread, clip(k))
		// Any name not known may be requireTOTP written wrong: another
		// case (review L-A), a space, a character unseen, a misspelling
		// (review L-2). There is no telling which, so it is taken as on
		// where codes can be checked.
		requireUnread = true
	}
	slices.Sort(unread)
	// Stricter of each and the built-in rule; the timeouts' bounds keep the
	// absolute one past the idle one (idle at most the built-in 30 minutes,
	// absolute at least an hour).
	l := Stricter(accounts.DefaultLimits, s.Limits())
	l.RequireTOTP = s.RequireTOTP || requireUnread && totp
	return l, unread
}

// clip bounds a name read from the file, for the log and errors.
func clip(k string) string {
	if len(k) > 64 {
		return k[:64] + "…"
	}
	return k
}

// Encode is what is stored for s; nothing for no settings.
func Encode(s Settings) []byte {
	if s == (Settings{}) {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

// MaxHistory is how many changes are kept, the oldest dropped past it.
const (
	MaxHistory      = 20
	maxHistoryBytes = 64 << 10
	maxBy           = 256
	maxReason       = 2048
)

// Revision is one change of the settings.
type Revision struct {
	Time        time.Time    `json:"time"`
	By          string       `json:"by"`
	Before      Settings     `json:"before"`
	After       Settings     `json:"after"`
	Relaxations []Relaxation `json:"relaxations"`
	Reason      string       `json:"reason,omitempty"`
	// BeforeUnknown: the stored settings did not read when this change was
	// made, so Before is not what was in effect; not to go back to.
	BeforeUnknown bool `json:"beforeUnknown,omitempty"`
	// Restored is the time of the change this one went back to.
	Restored *time.Time `json:"restored,omitempty"`
}

// ParseHistory reads the stored history, newest first, leaving out what
// does not read.
func ParseHistory(data []byte) []Revision {
	if len(data) == 0 || len(data) > maxHistoryBytes {
		return []Revision{}
	}
	var raw []json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return []Revision{}
	}
	h := []Revision{}
	for _, e := range raw {
		var r Revision
		dec := json.NewDecoder(bytes.NewReader(e))
		dec.DisallowUnknownFields()
		if dec.Decode(&r) != nil || len(r.Before.Problems()) > 0 || len(r.After.Problems()) > 0 || len(r.By) > maxBy || len(r.Reason) > maxReason {
			continue
		}
		if r.Relaxations == nil {
			r.Relaxations = []Relaxation{}
		}
		h = append(h, r)
		if len(h) == MaxHistory {
			break
		}
	}
	return h
}

// AddHistory is the history with r first, at most MaxHistory long.
func AddHistory(h []Revision, r Revision) []byte {
	h = append([]Revision{r}, h...)
	if len(h) > MaxHistory {
		h = h[:MaxHistory]
	}
	for {
		b, _ := json.Marshal(h)
		if len(b) <= maxHistoryBytes || len(h) == 1 {
			return b
		}
		h = h[:len(h)-1]
	}
}
