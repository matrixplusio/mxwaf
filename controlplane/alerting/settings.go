// Package alerting sends the installation's alerts (docs/design/alerting.md):
// the control plane's leader looks at a few conditions (attacks rising,
// gateways in trouble, certificates expiring, events being lost), and tells
// the channels global administrators set up: a webhook or email.
//
// It is the control plane's only connection to addresses outside the
// cluster that are not the Kubernetes API, so every one of them goes through
// Guard: names on the installer's allow-list, HTTPS or SMTP over TLS only,
// and the address actually connected to checked, never just the name.
package alerting

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Key is the ConfigMap key the settings are kept under, as one JSON object.
const Key = "alerting.json"

// Bounds of what may be set.
const (
	MaxChannels   = 10
	MaxRecipients = 20
	MaxName       = 64
	MaxURL        = 2048
	MaxSecret     = 512
	// maxStored bounds what is read back.
	maxStored = 32 << 10
)

// Channel types. DingTalk is not one yet: its signing could not be checked
// against its documentation, and a channel of it is refused, saying so.
const (
	TypeWebhook  = "webhook"
	TypeFeishu   = "feishu"
	TypeWeCom    = "wecom"
	TypeEmail    = "email"
	typeDingTalk = "dingtalk"
)

// Categories of alerts.
const (
	CategoryAttack      = "attack"
	CategoryGateway     = "gateway"
	CategoryCertificate = "certificate"
	CategoryEvents      = "events"
)

// Categories lists them in the order messages show them.
var Categories = []string{CategoryGateway, CategoryCertificate, CategoryEvents, CategoryAttack}

// Severities, least first.
const (
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Settings are what global administrators set. Nothing secret is in them:
// webhook URLs, signing keys and passwords are in the Secret (Secrets).
type Settings struct {
	Channels []Channel `json:"channels,omitempty"`
	Rules    Rules     `json:"rules"`
}

// Channel is where alerts go.
type Channel struct {
	// ID names the channel in the Secret's keys and the history.
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name,omitempty"`
	Enabled bool   `json:"enabled"`
	// Categories it is sent; empty sends them all.
	Categories []string `json:"categories,omitempty"`
	// MinSeverity leaves out the less severe; empty sends warnings too.
	MinSeverity string `json:"minSeverity,omitempty"`
	Email       *Email `json:"email,omitempty"`
}

// Email is an email channel's server and addresses; its password is in the
// Secret.
type Email struct {
	Host string `json:"host"`
	// Port 465 is TLS from the start, 587 STARTTLS, which is required.
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Rules are the conditions' settings.
type Rules struct {
	Attack      AttackRule      `json:"attack"`
	Gateway     Switch          `json:"gateway"`
	Certificate CertificateRule `json:"certificate"`
	Events      Switch          `json:"events"`
}

// Switch is a rule with nothing to set but itself.
type Switch struct {
	Disabled bool `json:"disabled,omitempty"`
}

// AttackRule fires when the blocked events of the last five minutes are at
// least Min and at least Factor times the five-minute average of the hour
// before, for the installation and for each namespace.
type AttackRule struct {
	Disabled bool  `json:"disabled,omitempty"`
	Min      int64 `json:"min,omitempty"`
	Factor   int64 `json:"factor,omitempty"`
}

// CertificateRule warns WarnDays before a certificate expires and is
// critical CriticalDays before.
type CertificateRule struct {
	Disabled     bool `json:"disabled,omitempty"`
	WarnDays     int  `json:"warnDays,omitempty"`
	CriticalDays int  `json:"criticalDays,omitempty"`
}

// Defaults, as the Prometheus rules have theirs where one exists.
const (
	DefaultAttackMin    = 300
	DefaultAttackFactor = 3
	DefaultWarnDays     = 14
	DefaultCriticalDays = 3
)

// WithDefaults fills what is unset.
func (r Rules) WithDefaults() Rules {
	if r.Attack.Min == 0 {
		r.Attack.Min = DefaultAttackMin
	}
	if r.Attack.Factor == 0 {
		r.Attack.Factor = DefaultAttackFactor
	}
	if r.Certificate.WarnDays == 0 {
		r.Certificate.WarnDays = DefaultWarnDays
	}
	if r.Certificate.CriticalDays == 0 {
		r.Certificate.CriticalDays = DefaultCriticalDays
	}
	return r
}

var channelID = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// Problems lists what is wrong, empty when the settings may be stored.
func (s Settings) Problems() []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if len(s.Channels) > MaxChannels {
		add("channels: at most %d", MaxChannels)
	}
	seen := map[string]bool{}
	for i, c := range s.Channels {
		at := fmt.Sprintf("channels[%d]", i)
		if !channelID.MatchString(c.ID) {
			add("%s.id: 1 to 32 lower-case letters, digits and inner hyphens", at)
		} else if seen[c.ID] {
			add("%s.id: %q is used twice", at, c.ID)
		}
		seen[c.ID] = true
		if !plainText(c.Name, MaxName) {
			add("%s.name: at most %d characters, no control characters", at, MaxName)
		}
		for j, cat := range c.Categories {
			switch {
			case !slices.Contains(Categories, cat):
				add("%s.categories: %q is not one of %s", at, cat, strings.Join(Categories, ", "))
			case slices.Contains(c.Categories[:j], cat):
				add("%s.categories: %q is named twice", at, cat)
			}
		}
		if c.MinSeverity != "" && c.MinSeverity != SeverityWarning && c.MinSeverity != SeverityCritical {
			add("%s.minSeverity: warning or critical", at)
		}
		switch c.Type {
		case TypeWebhook, TypeFeishu, TypeWeCom:
			if c.Email != nil {
				add("%s.email: only for an email channel", at)
			}
		case typeDingTalk:
			add("%s.type: DingTalk is not supported yet (its signing is still to be checked against its documentation); use a webhook through your own relay meanwhile", at)
		case TypeEmail:
			if c.Email == nil {
				add("%s.email: required", at)
				continue
			}
			out = append(out, c.Email.problems(at+".email")...)
		default:
			add("%s.type: webhook, feishu, wecom or email", at)
		}
	}
	r := s.Rules
	if r.Attack.Min < 0 || r.Attack.Min > 10_000_000 {
		add("rules.attack.min: 1 to 10000000")
	}
	if r.Attack.Factor < 0 || r.Attack.Factor > 100 {
		add("rules.attack.factor: 1 to 100")
	}
	c := r.WithDefaults().Certificate
	if c.WarnDays < 1 || c.WarnDays > 90 {
		add("rules.certificate.warnDays: 1 to 90")
	}
	if r.Certificate.CriticalDays < 0 || c.CriticalDays > c.WarnDays {
		add("rules.certificate.criticalDays: 1 to warnDays")
	}
	return out
}

func (e *Email) problems(at string) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if !hostName(e.Host) {
		add("%s.host: a host name (on the installation's allow-list)", at)
	}
	if e.Port != 465 && e.Port != 587 {
		add("%s.port: 465 (TLS) or 587 (STARTTLS)", at)
	}
	if !plainText(e.Username, 256) {
		add("%s.username: at most 256 characters, no control characters", at)
	}
	if !address(e.From) {
		add("%s.from: one address, as user@domain", at)
	}
	switch {
	case len(e.To) == 0:
		add("%s.to: at least one address", at)
	case len(e.To) > MaxRecipients:
		add("%s.to: at most %d addresses", at, MaxRecipients)
	}
	for i, a := range e.To {
		if !address(a) {
			add("%s.to[%d]: one address, as user@domain", at, i)
		}
	}
	return out
}

// address accepts a bare address, never a name or a list: what is written
// is what goes in the header, so it may hold no line break or comma.
func address(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, "\r\n,<>\"") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// hostName accepts a lower-case DNS name with a dot, never an address in
// any spelling: its last label is not all digits.
func hostName(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != "" && !strings.HasPrefix(last, "0x")
}

// plainText is at most max characters of UTF-8 without control characters.
func plainText(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

// ErrUnreadable is stored settings that do not pass.
var ErrUnreadable = errors.New("the stored alerting settings are not valid")

// Parse reads stored settings, refusing what Problems would.
func Parse(b []byte) (Settings, error) {
	var s Settings
	if len(b) > maxStored {
		return s, ErrUnreadable
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil || d.More() || len(s.Problems()) > 0 {
		return Settings{}, ErrUnreadable
	}
	return s, nil
}

// Encode gives what is stored.
func Encode(s Settings) []byte {
	b, _ := json.Marshal(s)
	return b
}

// Secret keys: "<channel>.<field>".
const (
	SecretURL        = "url"
	SecretSigningKey = "signingKey"
	SecretPassword   = "password"
)

// SecretFields are the fields a channel of a type keeps in the Secret.
func SecretFields(typ string) []string {
	switch typ {
	case TypeWebhook, TypeFeishu:
		return []string{SecretURL, SecretSigningKey}
	case TypeWeCom:
		return []string{SecretURL}
	case TypeEmail:
		return []string{SecretPassword}
	}
	return nil
}

// Secrets are the Secret's data, by key.
type Secrets map[string][]byte

// Get gives a channel's field.
func (s Secrets) Get(channel, field string) string { return string(s[channel+"."+field]) }

// SecretKey names a channel's field in the Secret.
func SecretKey(channel, field string) string { return channel + "." + field }
