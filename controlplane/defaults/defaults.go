// Package defaults is the installation's own layer under every WAF policy
// and Gateway: the protection mode, Core Rule Set level and inspection limit
// a route gets when no policy of its own sets them, and the trusted proxies
// of a Gateway without the trusted-proxies annotation. One set for the whole
// installation, kept in a ConfigMap of the control plane's namespace and
// written by global administrator accounts through the management API
// (docs/design/management-api.md, "Defaults").
//
// Unset fields leave the built-in defaults, so an empty set behaves exactly
// as an installation without this layer.
package defaults

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Key is the ConfigMap key the settings are kept under, as one JSON object.
const Key = "defaults.json"

const (
	// MinInspectBodyBytes and MaxInspectBodyBytes bound the default
	// inspection limit; the upper bound is the WAFPolicy one.
	MinInspectBodyBytes int64 = 64 << 10
	MaxInspectBodyBytes int64 = 16 << 20
	// MaxTrustedProxies is the Gateway annotation's bound.
	MaxTrustedProxies = 64
	// maxStored bounds what is read back.
	maxStored = 16 << 10
)

// Settings are what may be set. Mode and Level take the WAFPolicy names.
type Settings struct {
	// Mode is Observe or Block. Off is not offered: switching every route's
	// WAF off at once is not a default, and a route that needs it off says
	// so in its own policy.
	Mode             string   `json:"mode,omitempty"`
	Level            string   `json:"level,omitempty"`
	InspectBodyBytes int64    `json:"inspectBodyBytes,omitempty"`
	TrustedProxies   []string `json:"trustedProxies,omitempty"`
}

// IsZero says nothing is set.
func (s Settings) IsZero() bool {
	return s.Mode == "" && s.Level == "" && s.InspectBodyBytes == 0 && len(s.TrustedProxies) == 0
}

var modes = map[string]policy.Mode{"Observe": policy.ModeObserve, "Block": policy.ModeBlock}

var levels = map[string]policy.Level{"Relaxed": policy.LevelRelaxed, "Balanced": policy.LevelBalanced, "Strict": policy.LevelStrict}

// Problems lists what is wrong, one message each; nil when valid.
func (s Settings) Problems() []string {
	var out []string
	if _, ok := modes[s.Mode]; s.Mode != "" && !ok {
		out = append(out, "mode must be Observe or Block")
	}
	if _, ok := levels[s.Level]; s.Level != "" && !ok {
		out = append(out, "level must be Relaxed, Balanced or Strict")
	}
	if b := s.InspectBodyBytes; b != 0 && (b < MinInspectBodyBytes || b > MaxInspectBodyBytes) {
		out = append(out, fmt.Sprintf("inspectBodyBytes must be from %d to %d", MinInspectBodyBytes, MaxInspectBodyBytes))
	}
	if len(s.TrustedProxies) > MaxTrustedProxies {
		out = append(out, fmt.Sprintf("at most %d trusted proxy ranges", MaxTrustedProxies))
	} else {
		seen := map[netip.Prefix]bool{}
		for _, r := range s.TrustedProxies {
			p, ok := ProxyRange(r)
			switch {
			case !ok:
				out = append(out, fmt.Sprintf("trusted proxy %q is not an address or a range without host bits; /0, loopback, link-local, multicast and unspecified addresses are refused", clip(r)))
			case seen[p]:
				out = append(out, fmt.Sprintf("trusted proxy %s is listed twice", p))
			}
			seen[p] = true
		}
	}
	return out
}

// clip keeps an echoed value short.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

// ProxyRange accepts an address or a canonical prefix, never /0, and none
// that can only be the proxy's own host or no proxy at all: loopback,
// link-local, multicast, unspecified. The same rule as the PROXY protocol's
// load balancer ranges (provision.Defaults).
func ProxyRange(s string) (netip.Prefix, bool) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return p, false
	}
	return p, p.Masked() == p && p.Bits() > 0 && !a.Is4In6() && a.Zone() == ""
}

// wholePrivate are the shared and private ranges a trusted proxy range
// should not cover whole: every pod and node of a cluster usually has an
// address in one of them. Built from bytes, as addresses are kept out of the
// code's text.
var wholePrivate = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10),
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfc}), 7),
}

// Warnings are ranges accepted but wide enough that hosts other than the
// proxies are likely in them: any of them can then name its own client
// address. The control plane cannot see the cluster's pod and node ranges,
// so a warning is all it can give.
func (s Settings) Warnings() []string {
	var out []string
	for _, p := range s.Proxies() {
		wide := p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32
		for _, w := range wholePrivate {
			if p.Addr().BitLen() == w.Addr().BitLen() && p.Bits() <= w.Bits() && p.Contains(w.Addr()) {
				wide = true
			}
		}
		if wide {
			out = append(out, fmt.Sprintf("trusted proxy range %s is wide: any host in it, pods of the cluster included, can name its own client address", p))
		}
	}
	return out
}

// Proxies are the trusted proxy ranges, canonical and sorted; the valid ones
// only.
func (s Settings) Proxies() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range s.TrustedProxies {
		if p, ok := ProxyRange(r); ok {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out)
}

// WAF is the layer the settings make under every WAF policy: the fields
// set, the others unset.
func (s Settings) WAF() policy.WAFSpec {
	return policy.WAFSpec{Mode: modes[s.Mode], Level: levels[s.Level], InspectBodyBytes: s.InspectBodyBytes}
}

// ErrInvalid is stored settings that do not read or do not pass.
var ErrInvalid = errors.New("the default settings are not valid")

// Parse reads stored settings strictly: anything unknown or out of bounds is
// refused whole, never taken in part.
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

// Encode is what is stored for s: nothing for no settings. Ranges are kept
// canonical and sorted, so that two writes of one set compare equal.
func Encode(s Settings) []byte {
	if s.IsZero() {
		return nil
	}
	if len(s.TrustedProxies) > 0 {
		ranges := s.Proxies()
		s.TrustedProxies = make([]string, len(ranges))
		for i, p := range ranges {
			s.TrustedProxies[i] = p.String()
		}
	}
	b, _ := json.Marshal(s)
	return b
}

// Change kinds.
const (
	// Relaxes: less is inspected or blocked, or more hosts may name their
	// client address.
	Relaxes = "relaxes"
	// Tightens: more is inspected or blocked.
	Tightens = "tightens"
	// Availability: what was there keeps working less well, e.g. clients
	// behind a proxy no longer trusted share its address.
	Availability = "availability"
	// Reconnects: the list changes without any host gaining or losing
	// trust (a range added or taken away inside a wider one), and still
	// the listeners are rebuilt.
	Reconnects = "reconnects"
)

// bodyKeptBound is the size past which, on routes with rules reading the
// body after inspection, an upload is refused (docs/known-limits.md: the
// kept copies' share per network).
const bodyKeptBound int64 = 2 << 20

// Change is one difference between two settings, as what the routes and
// Gateways that inherit the field end up with.
type Change struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"`
	// Note says more, for people.
	Note string `json:"note,omitempty"`
}

// Changes lists what changes from before to after, each with its kind. A
// trusted proxy change can be two: ranges added relax, ranges taken away
// cost availability.
func Changes(before, after Settings) []Change {
	var out []Change
	b, a := before.WAF().WithDefaults(), after.WAF().WithDefaults()
	if b.Mode != a.Mode {
		kind := Tightens
		if a.Mode < b.Mode {
			kind = Relaxes
		}
		out = append(out, Change{Field: "mode", From: nameOf(modes, b.Mode), To: nameOf(modes, a.Mode), Kind: kind})
	}
	if b.Level != a.Level {
		kind, note := Tightens, "more requests are matched, false positives too"
		if a.Level < b.Level {
			kind, note = Relaxes, ""
		}
		out = append(out, Change{Field: "level", From: nameOf(levels, b.Level), To: nameOf(levels, a.Level), Kind: kind, Note: note})
	}
	if b.InspectBodyBytes != a.InspectBodyBytes {
		kind, note := Tightens, "each request takes more of the inspection budget; under load more bodies pass uninspected, each counted"
		if a.InspectBodyBytes < b.InspectBodyBytes {
			kind, note = Relaxes, ""
		}
		if a.InspectBodyBytes > bodyKeptBound {
			note = strings.TrimPrefix(note+"; ", "; ") + "past 2 MiB: on routes whose rules read the body after inspection, uploads larger than 2 MiB answer 503"
		}
		out = append(out, Change{Field: "inspectBodyBytes", From: fmt.Sprint(b.InspectBodyBytes), To: fmt.Sprint(a.InspectBodyBytes), Kind: kind, Note: note})
	}
	bp, ap := before.Proxies(), after.Proxies()
	from, to := joinRanges(bp), joinRanges(ap)
	if added := uncovered(ap, bp); len(added) > 0 {
		out = append(out, Change{Field: "trustedProxies", From: from, To: to, Kind: Relaxes,
			Note: "hosts in " + joinRanges(added) + " may name the client address"})
	}
	removed := uncovered(bp, ap)
	if len(removed) > 0 {
		out = append(out, Change{Field: "trustedProxies", From: from, To: to, Kind: Availability,
			Note: "clients behind " + joinRanges(removed) + " share its address: rate rules, bans and the waiting room count them as one"})
	}
	if from != to && !slices.ContainsFunc(out, func(c Change) bool { return c.Field == "trustedProxies" }) {
		out = append(out, Change{Field: "trustedProxies", From: from, To: to, Kind: Reconnects,
			Note: "no host gains or loses trust; the listeners of the Gateways using them are rebuilt, their connections drained"})
	}
	return out
}

// nameOf is the settings' name of a value, as Settings spells it.
func nameOf[V comparable](names map[string]V, v V) string {
	for n, x := range names {
		if x == v {
			return n
		}
	}
	return fmt.Sprint(v)
}

// Canonical is s as Encode stores it.
func Canonical(s Settings) Settings {
	out, err := Parse(Encode(s))
	if err != nil {
		return s
	}
	return out
}

// uncovered are the ranges of xs no range of ys holds whole.
func uncovered(xs, ys []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range xs {
		held := false
		for _, y := range ys {
			if y.Addr().BitLen() == x.Addr().BitLen() && y.Bits() <= x.Bits() && y.Contains(x.Addr()) {
				held = true
				break
			}
		}
		if !held {
			out = append(out, x)
		}
	}
	return out
}

func joinRanges(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return "none"
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// Relaxing says whether any change relaxes.
func Relaxing(cs []Change) bool {
	return slices.ContainsFunc(cs, func(c Change) bool { return c.Kind == Relaxes })
}

// HistoryKey keeps the last changes, beside the settings, so that one can
// be undone; a history that does not read is shown as none and never stops
// the settings from being read or written.
const HistoryKey = "history.json"

// MaxHistory is how many changes are kept, and MaxHistoryBytes what they
// may take, the oldest dropped past it. Each holds two settings of at most 64
// ranges (about 3 KiB each) and a name of at most 256 bytes: 20 take about
// 135 KiB, well within the ConfigMap's 1 MiB with the settings beside them.
const (
	MaxHistory      = 20
	MaxHistoryBytes = 256 << 10
)

// Revision is one change of the settings.
type Revision struct {
	Time    time.Time `json:"time"`
	By      string    `json:"by"`
	Before  Settings  `json:"before"`
	After   Settings  `json:"after"`
	Relaxes bool      `json:"relaxes"`
	// BeforeUnknown: the stored settings did not read when this change was
	// made, so Before is not what replicas had; not to go back to.
	BeforeUnknown bool `json:"beforeUnknown,omitempty"`
}

// ParseHistory reads the stored history, newest first. A change that does
// not read is left out, the others kept (review L-1): one bad entry must
// not cost the rest at the next write.
func ParseHistory(data []byte) []Revision {
	if len(data) == 0 || len(data) > MaxHistoryBytes {
		return nil
	}
	var raw []json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return nil
	}
	var h []Revision
	for _, e := range raw {
		var r Revision
		dec := json.NewDecoder(bytes.NewReader(e))
		dec.DisallowUnknownFields()
		if dec.Decode(&r) != nil || len(r.Before.Problems()) > 0 || len(r.After.Problems()) > 0 || len(r.By) > 256 {
			continue
		}
		h = append(h, r)
		if len(h) == MaxHistory {
			break
		}
	}
	return h
}

// AddHistory is the history with r first, at most MaxHistory long and
// MaxHistoryBytes large.
func AddHistory(h []Revision, r Revision) []byte {
	h = append([]Revision{r}, h...)
	if len(h) > MaxHistory {
		h = h[:MaxHistory]
	}
	for {
		b, _ := json.Marshal(h)
		if len(b) <= MaxHistoryBytes || len(h) == 1 {
			return b
		}
		h = h[:len(h)-1]
	}
}
