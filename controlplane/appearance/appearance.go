// Package appearance is the look of the pages visitors are shown: the block
// page the WAF module answers with, and the challenge service's challenge
// and waiting pages. One set of settings for the whole installation, kept in
// a ConfigMap of the control plane's own namespace and written through the
// management API (docs/design/management-api.md).
//
// The checks are the WAF module's own (crates/envoy-module/src/block_page.rs
// and the line reading of config.rs): what passes here the module loads, so
// that a setting can never make a gateway refuse its whole configuration.
package appearance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Key is the ConfigMap key the settings are kept under, as one JSON object:
// the kubelet and the API swap it whole, never one field of it.
const Key = "appearance.json"

// Characters, not bytes, as the module counts them.
const (
	MaxTitle       = 80
	MaxDescription = 400
	MaxSiteName    = 80
)

// maxStored bounds what is read back: four short texts and a colour.
const maxStored = 8 << 10

// Defaults are what the pages show with nothing set, as the module has them.
const (
	DefaultTitle       = "请求已被拦截 · Request blocked"
	DefaultDescription = "出于安全原因，这次请求没有送达网站。\nThis request was stopped for security reasons and did not reach the site."
	DefaultBrandColor  = "#165DFF"
)

// Settings are what may be set. An empty text is unset and leaves the
// default; PoweredBy nil is on.
type Settings struct {
	// Title and Description are the block page's.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	// BrandColor is #RRGGBB, the main colour of every page.
	BrandColor string `json:"brandColor,omitempty"`
	// SiteName is shown at the top of every page; empty shows none.
	SiteName string `json:"siteName,omitempty"`
	// PoweredBy false leaves out the footer line naming MXWAF.
	PoweredBy *bool `json:"poweredBy,omitempty"`
}

// ShowPoweredBy says whether the footer line is shown.
func (s Settings) ShowPoweredBy() bool { return s.PoweredBy == nil || *s.PoweredBy }

// IsZero says nothing is set.
func (s Settings) IsZero() bool {
	return s.Title == "" && s.Description == "" && s.BrandColor == "" && s.SiteName == "" && s.PoweredBy == nil
}

var color = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// Refused says whether the module turns a character down in a text.
func Refused(r rune) bool { return refused(r) }

// refused are the characters the module turns down in a text: controls
// (Unicode's Cc, as Rust's char::is_control), and the formatting characters
// that reorder what follows them, which could make a page read other than
// its source.
func refused(r rune) bool {
	switch {
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return true
	case r == 0x061C, r == 0x200E, r == 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x2028, r == 0x2029:
		return true
	}
	return false
}

// text checks one setting; lines allows line breaks, which the module takes
// as an escape.
func text(field, v string, most int, lines bool) []string {
	if v == "" {
		return nil
	}
	if !utf8.ValidString(v) {
		return []string{field + " is not UTF-8"}
	}
	var out []string
	for _, r := range v {
		if r == '\n' && lines {
			continue
		}
		if refused(r) {
			out = append(out, field+" holds a control or bidirectional formatting character")
			break
		}
	}
	// The module trims ASCII blanks around a value: stored and shown must
	// be the same text.
	if strings.TrimLeft(v, " ") != v || strings.TrimRight(v, " ") != v {
		out = append(out, field+" starts or ends with a space")
	}
	if n := utf8.RuneCountInString(v); n > most {
		out = append(out, fmt.Sprintf("%s is at most %d characters, got %d", field, most, n))
	}
	return out
}

// Problems are what is wrong with s, none when the module takes it.
func (s Settings) Problems() []string {
	var out []string
	out = append(out, text("title", s.Title, MaxTitle, false)...)
	out = append(out, text("description", s.Description, MaxDescription, true)...)
	out = append(out, text("siteName", s.SiteName, MaxSiteName, false)...)
	if s.BrandColor != "" && !color.MatchString(s.BrandColor) {
		out = append(out, "brandColor is # and six hex digits")
	}
	return out
}

// ErrInvalid is stored settings that do not read or do not pass.
var ErrInvalid = errors.New("the appearance settings are not valid")

// Parse reads stored settings strictly: anything unknown or out of bounds
// is refused whole, never taken in part.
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
	if p := s.Problems(); len(p) > 0 {
		return Settings{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(p, "; "))
	}
	return s, nil
}

// Encode is what is stored for s: nothing for no settings.
func Encode(s Settings) []byte {
	if s.IsZero() {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

// Color is the colour the pages use.
func (s Settings) Color() string {
	if s.BrandColor == "" {
		return DefaultBrandColor
	}
	return s.BrandColor
}
