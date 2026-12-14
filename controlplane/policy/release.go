package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// Releasing a ban (docs/design/behavior.md, section 12): the network a release
// names and whether the data plane is sent any.

const (
	// WidestReleaseIPv4 and WidestReleaseIPv6 are the widest networks one
	// release may name, as the module bounds them: one entry must not be able
	// to empty the whole table.
	WidestReleaseIPv4 = 16
	WidestReleaseIPv6 = 32
)

// behaviorRelease decides whether releases reach the data plane; see
// EnableBehaviorRelease. Set once at start.
var behaviorRelease bool

// EnableBehaviorRelease says whether the data plane takes `behavior_release`.
// A WAF module from before it refuses the whole configuration that names
// one, so releases are neither taken nor sent until the installation says
// its modules have it.
func EnableBehaviorRelease(on bool) { behaviorRelease = on }

// BehaviorReleaseEnabled reports what EnableBehaviorRelease set.
func BehaviorReleaseEnabled() bool { return behaviorRelease }

// nat64 is the well-known NAT64 prefix: the module compares such addresses as
// the IPv4 ones they carry, so a range written in it would match nothing.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// ReleaseNetwork reads the network of a release: address/length with no bits
// set below the length, or one address (taken as /32 or /128), IPv4 written
// as IPv4, at widest /16 for IPv4 and /32 for IPv6. It returns the network,
// or a problem saying why it is refused. These are the module's own rules: an
// entry it refuses would take the gateway's whole configuration with it.
func ReleaseNetwork(s string) (netip.Prefix, string) {
	const form = "is address/length with no bits set below the length, or one address"
	if s == "" || len(s) > 64 || strings.TrimSpace(s) != s {
		return netip.Prefix{}, form
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, form
		}
		if p.Masked() != p {
			return netip.Prefix{}, "has bits set below its length"
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, form
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	if a.Is4In6() || a.Is6() && nat64.Contains(a) {
		return netip.Prefix{}, "an IPv4 network must be written as IPv4"
	}
	if a.Is4() && p.Bits() < WidestReleaseIPv4 || a.Is6() && p.Bits() < WidestReleaseIPv6 {
		return netip.Prefix{}, fmt.Sprintf("is wider than /%d for IPv4 or /%d for IPv6", WidestReleaseIPv4, WidestReleaseIPv6)
	}
	return p, ""
}
