package accesslog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// SettingsKey is the key the settings are kept under in their file's one
// object (alerting.FileObjects), as the other host settings are.
const SettingsKey = "access-log.json"

// The query string's modes.
const (
	QueryRedact = "redact"
	QueryFull   = "full"
	QueryOff    = "off"
)

// Bounds of what may be set.
const (
	MaxHeaders     = 16
	MaxRedactNames = 64
	maxStored      = 8 << 10
)

// Settings are what an administrator chooses of the access log beyond its
// fixed fields; the zero value is the default: no header, the query string
// with the default names redacted.
type Settings struct {
	// Headers are request headers logged by name, lower case. Those in
	// the sensitive list are logged as present with their length, never
	// their value.
	Headers []string `json:"headers,omitempty"`
	// Query is redact (the default, also when empty), full or off.
	Query string `json:"query,omitempty"`
	// Redact are parameter names redacted beside DefaultRedact, lower case.
	Redact []string `json:"redact,omitempty"`
}

var (
	headerName = regexp.MustCompile("^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	paramName  = regexp.MustCompile(`^[a-z0-9._~\[\]-]{1,64}$`)
)

// Mode is the query string's mode in effect.
func (s Settings) Mode() string {
	if s.Query == "" {
		return QueryRedact
	}
	return s.Query
}

// Normalized lowers the names, drops duplicates and sorts them, so that
// one setting has one spelling.
func (s Settings) Normalized() Settings {
	norm := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, len(in))
		for _, n := range in {
			out = append(out, strings.ToLower(strings.TrimSpace(n)))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return Settings{Headers: norm(s.Headers), Query: s.Query, Redact: norm(s.Redact)}
}

// Problems lists what is wrong; nil when valid. The names are checked as
// stored: lower case.
func (s Settings) Problems() []string {
	var out []string
	switch s.Query {
	case "", QueryRedact, QueryFull, QueryOff:
	default:
		out = append(out, "query must be redact, full or off")
	}
	if len(s.Headers) > MaxHeaders {
		out = append(out, fmt.Sprintf("at most %d headers are logged", MaxHeaders))
	}
	for _, h := range s.Headers {
		if !headerName.MatchString(h) {
			out = append(out, "a header is a header name in lower case, at most 64 characters, without a colon")
			break
		}
	}
	if len(s.Redact) > MaxRedactNames {
		out = append(out, fmt.Sprintf("at most %d parameter names are added", MaxRedactNames))
	}
	for _, n := range s.Redact {
		if !paramName.MatchString(n) {
			out = append(out, "a parameter name is 1 to 64 lower-case letters, digits and . _ ~ - [ ]")
			break
		}
	}
	return out
}

// ParseSettings reads stored settings strictly: an unknown field or a value
// out of bounds is an error, never read as unset.
func ParseSettings(b []byte) (Settings, error) {
	var s Settings
	if len(b) == 0 {
		return s, nil
	}
	if len(b) > maxStored {
		return Settings{}, errors.New("the access log settings are too long")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("the access log settings: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Settings{}, errors.New("the access log settings: more than one JSON value")
	}
	if p := s.Problems(); len(p) > 0 {
		return Settings{}, fmt.Errorf("the access log settings: %s", p[0])
	}
	if !slices.Equal(s.Normalized().Headers, s.Headers) || !slices.Equal(s.Normalized().Redact, s.Redact) {
		return Settings{}, errors.New("the access log settings: names are not in their stored form")
	}
	return s, nil
}

// EncodeSettings is the stored form; nil for the defaults.
func EncodeSettings(s Settings) []byte {
	if s.Query == "" && len(s.Headers) == 0 && len(s.Redact) == 0 {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

// Relaxation is one way a change shows more of the requests than before.
type Relaxation struct {
	Field string `json:"field"`
	// From and To are the query modes; Names the headers added or the
	// parameter names no longer redacted.
	From  string   `json:"from,omitempty"`
	To    string   `json:"to,omitempty"`
	Names []string `json:"names,omitempty"`
}

// Relaxations lists what of after shows more than before: the query string
// from off, or from redacted to full; a parameter name no longer redacted;
// a header now logged. Whatever does not read before is taken as the
// strictest: off, no header, every name it might have held.
func Relaxations(before, after Settings, beforeUnknown bool) []Relaxation {
	var out []Relaxation
	from, to := before.Mode(), after.Mode()
	if beforeUnknown {
		from = QueryOff
	}
	if rank(to) > rank(from) {
		out = append(out, Relaxation{Field: "query", From: from, To: to})
	}
	if beforeUnknown {
		if len(after.Headers) > 0 {
			out = append(out, Relaxation{Field: "headers", Names: after.Headers})
		}
		// Not known what was redacted: any write may remove a name.
		out = append(out, Relaxation{Field: "redact"})
		return out
	}
	if added := minus(after.Headers, before.Headers); len(added) > 0 {
		out = append(out, Relaxation{Field: "headers", Names: added})
	}
	if removed := minus(before.Redact, after.Redact); len(removed) > 0 {
		out = append(out, Relaxation{Field: "redact", Names: removed})
	}
	return out
}

// rank orders the modes by how much they show.
func rank(mode string) int {
	switch mode {
	case QueryOff:
		return 0
	case QueryRedact:
		return 1
	}
	return 2
}

func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// Unreadable is what is in effect while the stored settings do not read:
// the least, no query string and no header. What was chosen before is not
// known after a restart, so nothing that may show more than it is kept.
var Unreadable = Settings{Query: QueryOff}
