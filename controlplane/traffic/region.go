package traffic

import (
	"net/netip"
	"regexp"
)

// Resolver places a source network in a region: a country (ISO 3166-1
// alpha-2) and, where the database has one, a first-level subdivision (ISO
// 3166-2). The networks it is given are never kept: once placed they are
// dropped (docs/design/traffic-stats.md, section 6).
type Resolver interface {
	// Available says whether a database is loaded: without one every
	// network is unknown, and the API says regions are not available.
	Available() bool
	// Lookup gives the country and subdivision codes, or ok false.
	Lookup(p netip.Prefix) (country, subdivision string, ok bool)
}

// NoResolver is the resolver without a database.
//
// TODO: an mmdb reader (the design's candidate is
// github.com/oschwald/maxminddb-golang) needs its dependency review before it
// is added; until then regions are unknown and /info says regions false.
type NoResolver struct{}

// Available implements Resolver.
func (NoResolver) Available() bool { return false }

// Lookup implements Resolver.
func (NoResolver) Lookup(netip.Prefix) (string, string, bool) { return "", "", false }

var regionCode = regexp.MustCompile(`^[A-Z]{2}(-[A-Z0-9]{1,3})?$`)

// RegionCode is the code a lookup is stored under: the subdivision if there
// is one that belongs to the country, else the country, else "" for unknown.
// Anything not of the form is unknown: the database is an outside file.
func RegionCode(country, subdivision string) string {
	if len(country) != 2 || !regionCode.MatchString(country) {
		return ""
	}
	if subdivision != "" && len(subdivision) > 3 && subdivision[:2] == country && subdivision[2] == '-' && regionCode.MatchString(subdivision) {
		return subdivision
	}
	return country
}

// ValidRegionCode says whether code is one RegionCode can give.
func ValidRegionCode(code string) bool { return regionCode.MatchString(code) }

func placeNetworks(r Resolver, nets []Network, other int64, into *Region) (found, notFound int) {
	into.Unresolved = satAdd(into.Unresolved, other)
	for _, n := range nets {
		if internal(n.Prefix) {
			// No database places a private address; counted apart so
			// a page behind a VPN or NAT can say why it shows no map.
			into.Internal = satAdd(into.Internal, n.Count)
			continue
		}
		code := ""
		if r != nil {
			if c, s, ok := r.Lookup(n.Prefix); ok {
				code = RegionCode(c, s)
			}
		}
		if code == "" {
			notFound++
			into.Unknown = satAdd(into.Unknown, n.Count)
			continue
		}
		found++
		if into.Codes == nil {
			into.Codes = Counts{}
		}
		if !into.Codes.AddBounded(code, n.Count, MaxRegionCodes) {
			into.Unknown = satAdd(into.Unknown, n.Count)
		}
	}
	return found, notFound
}

// cgnat is the shared address space (RFC 6598), private in all but name.
var cgnat = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), 10)

// internal says whether a source network is one no database can place:
// private (RFC 1918, RFC 4193), loopback, link-local or shared.
func internal(p netip.Prefix) bool {
	a := p.Addr().Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// RegionItem is one code of a regions answer.
type RegionItem struct {
	Code  string `json:"code"`
	Count int64  `json:"count"`
}

// ScopeRegions turns stored counts into a scope's answer: countries for the
// world (subdivisions added into their country), or one country's
// subdivisions. For a country, what was placed in it at country level only
// is unknown; what was placed nowhere is the world's unknown. Internal
// sources belong to no country: counted for the world alone.
func ScopeRegions(r *Region, country string) (items []RegionItem, unknown, unresolved, internal int64) {
	byCode := map[string]int64{}
	unknown = 0
	for code, n := range r.Codes {
		c := code[:2]
		switch {
		case country == "":
			byCode[c] = satAdd(byCode[c], n)
		case c != country:
		case len(code) == 2:
			unknown = satAdd(unknown, n)
		default:
			byCode[code] = satAdd(byCode[code], n)
		}
	}
	if country == "" {
		unknown, internal = r.Unknown, r.Internal
	}
	t := Top{}
	for k, n := range byCode {
		t[k] = TopEntry{Count: n}
	}
	for _, it := range t.Sorted() {
		items = append(items, RegionItem{Code: it.Key, Count: it.Count})
	}
	if items == nil {
		items = []RegionItem{}
	}
	return items, unknown, r.Unresolved, internal
}
