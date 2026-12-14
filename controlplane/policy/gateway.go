package policy

import (
	"fmt"
	"time"
)

// Toggle is a boolean whose zero value means "unset", so that an omitted
// field takes the secure default instead of silently meaning "off".
type Toggle int

const (
	ToggleUnset Toggle = iota
	On
	Off
)

func (t Toggle) String() string {
	switch t {
	case On:
		return "on"
	case Off:
		return "off"
	}
	return "unset"
}

// EscapedSlashAction is what happens to a path containing %2F or %5C.
type EscapedSlashAction int

const (
	EscapedSlashUnset EscapedSlashAction = iota
	EscapedSlashReject
	// EscapedSlashKeep forwards the path unchanged; the backend may then see a
	// different path than the one policies were matched against.
	EscapedSlashKeep
)

func (a EscapedSlashAction) String() string {
	switch a {
	case EscapedSlashReject:
		return "reject"
	case EscapedSlashKeep:
		return "keep"
	}
	return "unset"
}

// UnderscoreHeaderAction is what happens to a request header whose name
// contains an underscore, which some backends read as a hyphen.
type UnderscoreHeaderAction int

const (
	UnderscoreUnset UnderscoreHeaderAction = iota
	UnderscoreRejectRequest
	UnderscoreDropHeader
	UnderscoreAllow
)

func (a UnderscoreHeaderAction) String() string {
	switch a {
	case UnderscoreRejectRequest:
		return "reject-request"
	case UnderscoreDropHeader:
		return "drop-header"
	case UnderscoreAllow:
		return "allow"
	}
	return "unset"
}

// GatewaySettings are the protocol-level protections of one gateway. They act
// before route matching, so they cannot vary per route.
//
// Envoy leaves all of them off; here they are on unless a gateway relaxes
// them explicitly. Without them a path-bound policy or rule can be sidestepped
// by spelling the path differently.
type GatewaySettings struct {
	NormalizePath     Toggle
	MergeSlashes      Toggle
	EscapedSlashes    EscapedSlashAction
	UnderscoreHeaders UnderscoreHeaderAction

	// Listener-level Envoy parameters. A nil pointer means unset: the value
	// Envoy ran with before these were configurable applies (the constants in
	// envoycfg). These bound values only; none turns a safety baseline off,
	// and buffers and connection caps are not here (they tie into the N3
	// request-body budget; see docs/design/configurable-layer.md, batch 2).
	ConnectTimeout        *time.Duration
	IdleConnectionTimeout *time.Duration
	RequestHeadersTimeout *time.Duration
	StreamIdleTimeout     *time.Duration
	ConnectionWindowBytes *uint32
	MaxConcurrentStreams  *uint32
	MaxRequestHeaders     *uint32
}

// Listener parameter bounds, matching the CRD markers in
// api/v1alpha1/gatewaypolicy_types.go. The control plane checks them again
// here, not relying on the API server having applied them.
//
// The defaults these replace are hardening, not Envoy's own defaults, so
// the ceilings do not reach back to Envoy's. The HTTP/2 window and stream
// count ceilings are the defaults themselves: raising either multiplies what
// one client connection can make the proxy hold, past the per-connection
// cost the default connection cap is derived from. The idle and
// request-headers ceilings stay a small multiple of the defaults, which bound
// how long a silent or slow client holds a connection slot; keeping every
// slot from being taken needs per-source limits, which these are not.
const (
	MinConnectTimeout        = 1 * time.Second
	MaxConnectTimeout        = 75 * time.Second
	MinIdleConnectionTimeout = 1 * time.Second
	MaxIdleConnectionTimeout = 10 * time.Minute
	MinRequestHeadersTimeout = 1 * time.Second
	MaxRequestHeadersTimeout = 30 * time.Second
	MinStreamIdleTimeout     = 1 * time.Second
	MaxStreamIdleTimeout     = 1 * time.Hour

	MinConnectionWindowBytes = 64 << 10
	MaxConnectionWindowBytes = 1 << 20
	MinConcurrentStreams     = 1
	MaxConcurrentStreamsCap  = 100
	MinRequestHeaders        = 1
	MaxRequestHeadersCap     = 200
)

// WithListener returns g with the listener parameters that o sets laid over
// it, for the layers (install, class, single Gateway) to apply in order. Only
// the listener parameters are carried: the protocol protections above are
// not configurable through these layers, and a layer must not become a way
// to relax them.
func (g GatewaySettings) WithListener(o GatewaySettings) GatewaySettings {
	if o.ConnectTimeout != nil {
		g.ConnectTimeout = o.ConnectTimeout
	}
	if o.IdleConnectionTimeout != nil {
		g.IdleConnectionTimeout = o.IdleConnectionTimeout
	}
	if o.RequestHeadersTimeout != nil {
		g.RequestHeadersTimeout = o.RequestHeadersTimeout
	}
	if o.StreamIdleTimeout != nil {
		g.StreamIdleTimeout = o.StreamIdleTimeout
	}
	if o.ConnectionWindowBytes != nil {
		g.ConnectionWindowBytes = o.ConnectionWindowBytes
	}
	if o.MaxConcurrentStreams != nil {
		g.MaxConcurrentStreams = o.MaxConcurrentStreams
	}
	if o.MaxRequestHeaders != nil {
		g.MaxRequestHeaders = o.MaxRequestHeaders
	}
	return g
}

// WithDefaults fills unset fields with the secure defaults.
func (g GatewaySettings) WithDefaults() GatewaySettings {
	if g.NormalizePath == ToggleUnset {
		g.NormalizePath = On
	}
	if g.MergeSlashes == ToggleUnset {
		g.MergeSlashes = On
	}
	if g.EscapedSlashes == EscapedSlashUnset {
		g.EscapedSlashes = EscapedSlashReject
	}
	if g.UnderscoreHeaders == UnderscoreUnset {
		g.UnderscoreHeaders = UnderscoreRejectRequest
	}
	return g
}

// Validate returns one message per problem, or nil.
func (g GatewaySettings) Validate() []string {
	var problems []string
	if g.NormalizePath < ToggleUnset || g.NormalizePath > Off {
		problems = append(problems, fmt.Sprintf("unknown path-normalisation value %d", int(g.NormalizePath)))
	}
	if g.MergeSlashes < ToggleUnset || g.MergeSlashes > Off {
		problems = append(problems, fmt.Sprintf("unknown merge-slashes value %d", int(g.MergeSlashes)))
	}
	if g.EscapedSlashes < EscapedSlashUnset || g.EscapedSlashes > EscapedSlashKeep {
		problems = append(problems, fmt.Sprintf("unknown escaped-slash action %d", int(g.EscapedSlashes)))
	}
	if g.UnderscoreHeaders < UnderscoreUnset || g.UnderscoreHeaders > UnderscoreAllow {
		problems = append(problems, fmt.Sprintf("unknown underscore-header action %d", int(g.UnderscoreHeaders)))
	}
	checkDur := func(name string, p *time.Duration, lo, hi time.Duration) {
		if p != nil && (*p < lo || *p > hi) {
			problems = append(problems, fmt.Sprintf("%s must be from %s to %s", name, lo, hi))
		}
	}
	checkU32 := func(name string, p *uint32, lo, hi uint32) {
		if p != nil && (*p < lo || *p > hi) {
			problems = append(problems, fmt.Sprintf("%s must be from %d to %d", name, lo, hi))
		}
	}
	checkDur("connectTimeout", g.ConnectTimeout, MinConnectTimeout, MaxConnectTimeout)
	checkDur("idleConnectionTimeout", g.IdleConnectionTimeout, MinIdleConnectionTimeout, MaxIdleConnectionTimeout)
	checkDur("requestHeadersTimeout", g.RequestHeadersTimeout, MinRequestHeadersTimeout, MaxRequestHeadersTimeout)
	checkDur("streamIdleTimeout", g.StreamIdleTimeout, MinStreamIdleTimeout, MaxStreamIdleTimeout)
	checkU32("connectionWindowBytes", g.ConnectionWindowBytes, MinConnectionWindowBytes, MaxConnectionWindowBytes)
	checkU32("maxConcurrentStreams", g.MaxConcurrentStreams, MinConcurrentStreams, MaxConcurrentStreamsCap)
	checkU32("maxRequestHeaders", g.MaxRequestHeaders, MinRequestHeaders, MaxRequestHeadersCap)
	return problems
}

// Relaxations lists the fields in which the settings are weaker than the
// secure defaults.
//
// The signature differs from Spec on purpose: these settings belong to a
// gateway and must never go through Resolve, where a route- or
// namespace-scoped object could override them for a shared listener.
func (g GatewaySettings) Relaxations() []Relaxation {
	g = g.WithDefaults()
	var r []Relaxation
	add := func(field, from, to string) {
		r = append(r, Relaxation{Field: field, From: from, To: to, Against: AgainstDefaults})
	}
	// Anything that is not the safe value counts, including a value that
	// never went through Validate.
	if g.NormalizePath != On {
		add("normalizePath", "on", "off")
	}
	if g.MergeSlashes != On {
		add("mergeSlashes", "on", "off")
	}
	if g.EscapedSlashes != EscapedSlashReject {
		add("escapedSlashes", "reject", "keep")
	}
	// Dropping the header is as safe as rejecting the request; only letting
	// it through is weaker.
	if g.UnderscoreHeaders != UnderscoreRejectRequest && g.UnderscoreHeaders != UnderscoreDropHeader {
		add("underscoreHeaders", "reject-request", "allow")
	}
	return r
}
