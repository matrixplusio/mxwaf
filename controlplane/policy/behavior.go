package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The behaviour layer's settings (docs/design/behavior.md, section 6). The
// bounds are the WAF module's: a value it refuses would take the whole route
// configuration down with it, so they are checked here first.

// BehaviorMode switches the layer. Unset inside a set Behavior is refused:
// the layer is never switched on by implication.
type BehaviorMode int

const (
	BehaviorModeUnset BehaviorMode = iota
	BehaviorOff
	BehaviorOn
)

func (m BehaviorMode) String() string {
	switch m {
	case BehaviorOff:
		return "off"
	case BehaviorOn:
		return "on"
	}
	return "unset"
}

// BehaviorAct is what a threshold does. The numeric order is the strictness
// order, which RelaxedFrom relies on.
type BehaviorAct int

const (
	ActUnset BehaviorAct = iota
	ActRecord
	// ActLimit answers 429 on one rate rule's requests while a source is
	// over it; rate rules alone take it.
	ActLimit
	ActChallenge
	ActBan
)

func (a BehaviorAct) String() string {
	switch a {
	case ActRecord:
		return "record"
	case ActLimit:
		return "limit"
	case ActChallenge:
		return "challenge"
	case ActBan:
		return "ban"
	}
	return "unset"
}

const (
	// MaxBehaviorLimit is the module's u32.
	MaxBehaviorLimit = 1<<32 - 1
	// MaxScanLimit is the distinct rules the module keeps per source.
	MaxScanLimit = 32
	// MaxBanSeconds is the module's longest ban.
	MaxBanSeconds = 24 * 60 * 60
	// maxExempt bounds the exempt networks: each is checked per request.
	maxExempt = 256
	// minExemptIPv4 and minExemptIPv6 are the widest exempt networks.
	minExemptIPv4 = 8
	minExemptIPv6 = 32
	// maxLoginStatuses bounds the failure statuses.
	maxLoginStatuses = 16
	// maxLoginPath bounds the login path, and a rate rule's.
	maxLoginPath = 1024
	// MaxRateRules bounds the rate rules of a route.
	MaxRateRules = 16
	// MaxRateLimit and MaxRateWindow are the module's bounds for a rate
	// rule's threshold and window.
	MaxRateLimit  = 1_000_000
	MaxRateWindow = 3600
)

// RatePer is what a rate rule counts as one source.
type RatePer int

const (
	// PerAddress is the default: the zero value reads as it.
	PerAddress RatePer = iota
	PerNetwork
)

func (p RatePer) String() string {
	switch p {
	case PerAddress:
		return "address"
	case PerNetwork:
		return "network"
	}
	return "unset"
}

// Rate is a rate rule (behavior.md, section 13): every request a source
// sends to Path (a prefix unless Exact) with one of Methods, all when none,
// counted within Window seconds.
type Rate struct {
	Name    string
	Per     RatePer
	Exact   bool
	Path    string
	Methods []string
	Threshold
	Window int64
}

// covers reports whether r counts at least the requests base does.
func (r Rate) covers(base Rate) bool {
	switch {
	case r.Exact && (!base.Exact || r.Path != base.Path):
		return false
	case !r.Exact && !strings.HasPrefix(base.Path, r.Path):
		return false
	}
	if len(r.Methods) == 0 {
		return true
	}
	return len(base.Methods) > 0 && subsetStrings(base.Methods, r.Methods)
}

func (r Rate) text() string {
	match := "prefix"
	if r.Exact {
		match = "exact"
	}
	methods := "*"
	if len(r.Methods) > 0 {
		methods = strings.Join(r.Methods, ",")
	}
	return fmt.Sprintf("%s %s %s %s %s/%ds", r.Per, match, r.Path, methods, r.Threshold.text(), r.Window)
}

// behaviorRate decides whether rate rules reach the data plane; see
// EnableBehaviorRate. Set once at start.
var behaviorRate bool

// EnableBehaviorRate says whether the data plane takes rate rules. A WAF
// module from before them refuses the whole configuration that names one,
// so they are held back until the installation says its module has them.
func EnableBehaviorRate(on bool) { behaviorRate = on }

// BehaviorRateEnabled reports what EnableBehaviorRate set.
func BehaviorRateEnabled() bool { return behaviorRate }

// Threshold is a count within the window and its action. BanSeconds goes
// with ActBan alone.
type Threshold struct {
	Limit      int64
	Act        BehaviorAct
	BanSeconds int64
}

// Login counts a route's failed logins.
type Login struct {
	Threshold
	Method   string
	Path     string
	Statuses []int
}

// Behavior is the layer on a route. It is taken whole from one layer, like
// the interface definition.
type Behavior struct {
	Mode        BehaviorMode
	Score       *Threshold
	Scan        *Threshold
	Enumeration *Threshold
	Login       *Login
	// Rate rules, sorted by name.
	Rate   []Rate
	Exempt []string
}

// On reports whether the layer counts on a route with these settings.
func (b *Behavior) On() bool { return b != nil && b.Mode == BehaviorOn }

// RateOnly reports whether the layer is on with rate rules and nothing
// else: held back from a data plane that does not take them, it leaves
// the route without the layer, and what it replaced does not hold either.
func (b *Behavior) RateOnly() bool {
	return b.On() && b.Score == nil && b.Scan == nil && b.Enumeration == nil && b.Login == nil && len(b.Rate) > 0
}

// InEffect reports whether the layer reaches the data plane.
func (b *Behavior) InEffect() bool { return b.On() && (behaviorRate || !b.RateOnly()) }

// clone copies b so that the effective policy never aliases caller memory,
// with the exempt networks and statuses sorted, so that equal settings
// compare equal.
func (b *Behavior) clone() *Behavior {
	if b == nil {
		return nil
	}
	c := *b
	for _, p := range []**Threshold{&c.Score, &c.Scan, &c.Enumeration} {
		if *p != nil {
			t := **p
			*p = &t
		}
	}
	if b.Login != nil {
		l := *b.Login
		l.Statuses = slices.Clone(l.Statuses)
		slices.Sort(l.Statuses)
		l.Statuses = slices.Compact(l.Statuses)
		c.Login = &l
	}
	if len(b.Rate) == 0 {
		c.Rate = nil
	} else {
		c.Rate = make([]Rate, len(b.Rate))
		for i, r := range b.Rate {
			if len(r.Methods) == 0 {
				r.Methods = nil
			} else {
				r.Methods = slices.Clone(r.Methods)
				slices.Sort(r.Methods)
				r.Methods = slices.Compact(r.Methods)
			}
			c.Rate[i] = r
		}
		slices.SortFunc(c.Rate, func(a, b Rate) int { return strings.Compare(a.Name, b.Name) })
	}
	if len(b.Exempt) == 0 {
		c.Exempt = nil
	} else {
		c.Exempt = slices.Clone(b.Exempt)
		slices.Sort(c.Exempt)
		c.Exempt = slices.Compact(c.Exempt)
	}
	return &c
}

func thresholdProblems(name string, t *Threshold, maxLimit int64) []string {
	if t == nil {
		return nil
	}
	var p []string
	if t.Limit < 1 || t.Limit > maxLimit {
		p = append(p, fmt.Sprintf("behavior.%s: the threshold is 1 to %d", name, maxLimit))
	}
	switch t.Act {
	case ActRecord, ActChallenge:
		if t.BanSeconds != 0 {
			p = append(p, fmt.Sprintf("behavior.%s: banSeconds goes with Ban only", name))
		}
	case ActBan:
		if t.BanSeconds < 1 || t.BanSeconds > MaxBanSeconds {
			p = append(p, fmt.Sprintf("behavior.%s: Ban needs banSeconds from 1 to %d", name, MaxBanSeconds))
		}
	case ActLimit:
		p = append(p, fmt.Sprintf("behavior.%s: Limit is for rate rules only", name))
	default:
		p = append(p, fmt.Sprintf("behavior.%s: unknown action %d", name, int(t.Act)))
	}
	return p
}

// nameChar is what a rate rule's name may hold.
func nameChar(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' }

func upperWord(m string) bool {
	return m != "" && len(m) <= 16 && !strings.ContainsFunc(m, func(r rune) bool { return r < 'A' || r > 'Z' })
}

func rateProblems(rules []Rate) []string {
	var p []string
	if len(rules) > MaxRateRules {
		p = append(p, fmt.Sprintf("behavior.rate: more than %d rules", MaxRateRules))
	}
	seen := map[string]bool{}
	for _, r := range rules {
		field := "behavior.rate " + strconv.Quote(clip(r.Name))
		if r.Name == "" || len(r.Name) > 63 || strings.ContainsFunc(r.Name, func(c rune) bool { return !nameChar(c) }) {
			p = append(p, field+": the name is 1 to 63 of a-z, 0-9 and -")
		} else if seen[r.Name] {
			p = append(p, field+" is listed twice")
		}
		seen[r.Name] = true
		if r.Per != PerAddress && r.Per != PerNetwork {
			p = append(p, field+": per is Address or Network")
		}
		if !strings.HasPrefix(r.Path, "/") || len(r.Path) > maxLoginPath || strings.ContainsFunc(r.Path, func(c rune) bool { return !pathChar(c) }) {
			p = append(p, fmt.Sprintf("%s: the path starts with / and is up to %d printable characters, without spaces, a query or a fragment", field, maxLoginPath))
		} else if !RatePathNormal(r.Path) {
			p = append(p, field+": the path is compared after normalisation and is written so: no %, ;, \\, . or .. segments, or repeated /")
		}
		if len(r.Methods) > 16 {
			p = append(p, field+": at most 16 methods")
		}
		for _, m := range r.Methods {
			if !upperWord(m) {
				p = append(p, field+": methods are 1 to 16 upper-case letters, as clients send them")
				break
			}
		}
		if r.Window < 1 || r.Window > MaxRateWindow {
			p = append(p, fmt.Sprintf("%s: the window is 1 to %d seconds", field, MaxRateWindow))
		}
		if r.Limit < 1 || r.Limit > MaxRateLimit {
			p = append(p, fmt.Sprintf("%s: the threshold is 1 to %d", field, MaxRateLimit))
		}
		switch r.Act {
		case ActRecord, ActLimit, ActChallenge:
			if r.BanSeconds != 0 {
				p = append(p, field+": banSeconds goes with Ban only")
			}
		case ActBan:
			if r.BanSeconds < 1 || r.BanSeconds > MaxBanSeconds {
				p = append(p, fmt.Sprintf("%s: Ban needs banSeconds from 1 to %d", field, MaxBanSeconds))
			}
		default:
			p = append(p, fmt.Sprintf("%s: unknown action %d", field, int(r.Act)))
		}
	}
	return p
}

// pathChar is what a login path may hold: it ends up on one line of the
// module's configuration, which takes it as one word.
func pathChar(r rune) bool { return r > ' ' && r < 0x7f && r != '?' && r != '#' }

// RatePathNormal says that a rate rule's path is written as the module
// compares paths: no percent-encoding, `;` parameter, backslash, `.` or `..`
// segment, or repeated `/`. The module refuses any other, and with it the
// route's whole configuration.
func RatePathNormal(p string) bool {
	if strings.ContainsAny(p, "%;\\") || strings.Contains(p, "//") {
		return false
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// ExemptProblem says why an exempt network would be refused by the module,
// or "" when it is accepted: an address, a slash and a length, with no bits
// set below it, and not in an IPv4-mapped or NAT64 form (the module compares
// those as IPv4, so such a range would match nothing).
func ExemptProblem(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.String() != s {
		return "not an address/length range as written, without bits below the length"
	}
	if p.Masked() != p {
		return "has bits set below its length"
	}
	a := p.Addr()
	if a.Is4In6() || a.Is6() && netip.MustParsePrefix("64:ff9b::/96").Contains(a) {
		return "an IPv4 range must be written as IPv4"
	}
	// Wider would exempt a good part of the Internet, the layer off in all
	// but name: switching it off says so plainly.
	if a.Is4() && p.Bits() < minExemptIPv4 || a.Is6() && p.Bits() < minExemptIPv6 {
		return fmt.Sprintf("wider than /%d for IPv4 or /%d for IPv6; switch the layer off instead", minExemptIPv4, minExemptIPv6)
	}
	return ""
}

func (b *Behavior) problems() []string {
	if b == nil {
		return nil
	}
	var p []string
	switch b.Mode {
	case BehaviorOff, BehaviorOn:
	case BehaviorModeUnset:
		p = append(p, "behavior.mode is required")
	default:
		p = append(p, fmt.Sprintf("behavior: unknown mode %d", int(b.Mode)))
	}
	p = append(p, thresholdProblems("score", b.Score, MaxBehaviorLimit)...)
	p = append(p, thresholdProblems("scan", b.Scan, MaxScanLimit)...)
	p = append(p, thresholdProblems("enumeration", b.Enumeration, MaxBehaviorLimit)...)
	if l := b.Login; l != nil {
		p = append(p, thresholdProblems("login", &l.Threshold, MaxBehaviorLimit)...)
		if l.Method == "" || len(l.Method) > 16 || strings.ContainsFunc(l.Method, func(r rune) bool { return r < 'A' || r > 'Z' }) {
			p = append(p, "behavior.login.method is 1 to 16 upper-case letters, as clients send it")
		}
		if !strings.HasPrefix(l.Path, "/") || len(l.Path) > maxLoginPath || strings.ContainsFunc(l.Path, func(r rune) bool { return !pathChar(r) }) {
			p = append(p, fmt.Sprintf("behavior.login.path starts with / and is up to %d printable characters, without spaces, a query or a fragment", maxLoginPath))
		}
		if len(l.Statuses) == 0 || len(l.Statuses) > maxLoginStatuses {
			p = append(p, fmt.Sprintf("behavior.login.failureStatuses holds 1 to %d statuses", maxLoginStatuses))
		}
		for _, s := range l.Statuses {
			// 1xx and 2xx are not failures; 3xx stays, for sites that send a
			// failed login back to the form.
			if s < 300 || s > 599 {
				p = append(p, fmt.Sprintf("behavior.login.failureStatuses: %d is not 300 to 599", s))
			}
		}
	}
	p = append(p, rateProblems(b.Rate)...)
	if b.Mode == BehaviorOn && b.Score == nil && b.Scan == nil && b.Enumeration == nil && b.Login == nil && len(b.Rate) == 0 {
		p = append(p, "behavior: mode On needs at least one of score, scan, enumeration, login and rate")
	}
	if len(b.Exempt) > maxExempt {
		p = append(p, fmt.Sprintf("behavior.exempt: more than %d networks", maxExempt))
	} else {
		seen := make(map[string]bool, len(b.Exempt))
		for _, e := range b.Exempt {
			if why := ExemptProblem(e); why != "" {
				p = append(p, fmt.Sprintf("behavior.exempt %s: %s", strconv.Quote(clip(e)), why))
			} else if seen[e] {
				p = append(p, fmt.Sprintf("behavior.exempt %s is listed twice", e))
			}
			seen[e] = true
		}
	}
	return p
}

// routeBehaviorActions lets policies below the Gateway ban and challenge;
// see AllowRouteBehaviorActions. Set once at start, before any policy is
// checked.
var routeBehaviorActions bool

// AllowRouteBehaviorActions decides whether namespace and route policies may
// use Ban and Challenge. Bans and challenge demands are kept per source on
// the whole gateway (behavior.md, section 5): one tenant's policy that bans
// a source refuses it on every other tenant's routes too. Off by default,
// for the platform to switch on where tenants are trusted with that; it is
// the installation's setting rather than a Gateway's, so that a policy
// attached to several Gateways is valid or not alike on all of them.
func AllowRouteBehaviorActions(allow bool) { routeBehaviorActions = allow }

// RouteBehaviorActions reports the setting AllowRouteBehaviorActions made.
func RouteBehaviorActions() bool { return routeBehaviorActions }

// ActsOnSources reports whether the layer is on with a threshold or rate
// rule that bans or challenges: what reaches beyond the routes the policy
// targets. Limit holds on its own rule's requests only.
func (b *Behavior) ActsOnSources() bool {
	if !b.On() {
		return false
	}
	for _, t := range []*Threshold{b.Score, b.Scan, b.Enumeration} {
		if t != nil && t.Act >= ActChallenge {
			return true
		}
	}
	for _, r := range b.Rate {
		if r.Act >= ActChallenge {
			return true
		}
	}
	return b.Login != nil && b.Login.Act >= ActChallenge
}

// BehaviorScopeProblems refuses Ban and Challenge in a policy below the
// Gateway unless the installation allows them there.
func BehaviorScopeProblems(scope Scope, s WAFSpec) []string {
	if scope == ScopeGateway || routeBehaviorActions || !s.Behavior.ActsOnSources() {
		return nil
	}
	return []string{"behavior: Ban and Challenge hold for a source on every route of the gateway, other namespaces' included, so only a Gateway policy may use them; a namespace or route policy may Record (the platform can allow them with controlplane.behavior.routeActions)"}
}

// AsksForChallenge reports whether any threshold asks for a pass.
func (b *Behavior) AsksForChallenge() bool {
	if !b.On() {
		return false
	}
	for _, t := range []*Threshold{b.Score, b.Scan, b.Enumeration} {
		if t != nil && t.Act == ActChallenge {
			return true
		}
	}
	// Rate rules count only where the data plane takes them.
	for _, r := range b.Rate {
		if behaviorRate && r.Act == ActChallenge {
			return true
		}
	}
	return b.Login != nil && b.Login.Act == ActChallenge
}

func (t *Threshold) text() string {
	if t == nil {
		return "none"
	}
	s := strconv.FormatInt(t.Limit, 10) + " " + t.Act.String()
	if t.Act == ActBan {
		s += " " + strconv.FormatInt(t.BanSeconds, 10) + "s"
	}
	return s
}

// thresholdRelaxed: a threshold dropped, raised, given a weaker action or a
// shorter ban asks less of a source.
func thresholdRelaxed(s, base *Threshold) bool {
	if base == nil {
		return false
	}
	if s == nil {
		return true
	}
	return s.Limit > base.Limit || s.Act < base.Act ||
		s.Act == ActBan && base.Act == ActBan && s.BanSeconds < base.BanSeconds
}

// behaviorRelaxed lists what s asks less of than base. Off stands for nil.
func behaviorRelaxed(s, base *Behavior) []Relaxation {
	if !base.On() {
		return nil
	}
	if !s.On() {
		return []Relaxation{{Field: "behavior", From: "on", To: "off"}}
	}
	var r []Relaxation
	for _, t := range []struct {
		name    string
		v, base *Threshold
	}{{"behavior.score", s.Score, base.Score}, {"behavior.scan", s.Scan, base.Scan}, {"behavior.enumeration", s.Enumeration, base.Enumeration}} {
		if thresholdRelaxed(t.v, t.base) {
			r = append(r, Relaxation{Field: t.name, From: t.base.text(), To: t.v.text()})
		}
	}
	if bl := base.Login; bl != nil {
		var to string
		switch l := s.Login; {
		case l == nil:
			to = "none"
		case thresholdRelaxed(&l.Threshold, &bl.Threshold):
			to = l.Threshold.text()
		// Another login interface, or fewer failure statuses, counts what the
		// old one did no longer: said so, whatever it holds.
		case l.Method != bl.Method || l.Path != bl.Path || !subset(bl.Statuses, l.Statuses):
			to = l.Method + " " + l.Path
		}
		if to != "" {
			r = append(r, Relaxation{Field: "behavior.login", From: bl.Method + " " + bl.Path + " " + bl.Threshold.text(), To: to})
		}
	}
	for _, br := range base.Rate {
		i, found := slices.BinarySearchFunc(s.Rate, br.Name, func(r Rate, n string) int { return strings.Compare(r.Name, n) })
		to := "none"
		if found {
			// A higher threshold, a shorter window, a weaker action or ban,
			// fewer paths or methods, or a single address where a network was
			// counted all let more through.
			sr := s.Rate[i]
			to = ""
			if thresholdRelaxed(&sr.Threshold, &br.Threshold) || sr.Window < br.Window || !sr.covers(br) || sr.Per == PerAddress && br.Per == PerNetwork {
				to = sr.text()
			}
		}
		if to != "" {
			r = append(r, Relaxation{Field: "behavior.rate." + br.Name, From: br.text(), To: to})
		}
	}
	var added []string
	for _, e := range s.Exempt {
		if _, found := slices.BinarySearch(base.Exempt, e); !found {
			added = append(added, e)
		}
	}
	if len(added) > 0 {
		r = append(r, Relaxation{Field: "behavior.exempt", From: "counted", To: "exempt " + strings.Join(added[:min(len(added), maxListedTargets)], ",")})
	}
	return r
}

// subsetStrings reports whether every element of a is in b; both sorted.
func subsetStrings(a, b []string) bool {
	for _, v := range a {
		if _, found := slices.BinarySearch(b, v); !found {
			return false
		}
	}
	return true
}

// subset reports whether every element of a is in b; both sorted.
func subset(a, b []int) bool {
	for _, v := range a {
		if _, found := slices.BinarySearch(b, v); !found {
			return false
		}
	}
	return true
}
