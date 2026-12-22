package envoycfg

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
)

// Regular expressions are not supported, in paths, headers or query
// parameters. Envoy refuses a regex whose RE2 program exceeds a size, and
// refusing one it refuses the whole listener update, for every owner of
// routes on it. Estimating that size from Go's parse of the pattern proved
// unreliable against Envoy's RE2 three times over; until patterns can be
// checked with RE2 itself, a tenant must not be able to write one.

const (
	// MaxValueMatches bounds the header and query matches of a route
	// together.
	MaxValueMatches = 16
	maxValueLen     = 1024
)

// ValueMatch matches a header or query parameter by name and exact value.
type ValueMatch struct {
	Name  string
	Value string
}

// methods are those Gateway API allows to match on.
var methods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}

// validHeaderName accepts lower-case HTTP tokens. Pseudo-headers are not
// matched here: the path and method have their own fields.
func validHeaderName(n string) bool {
	if n == "" || len(n) > 256 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// validMatchValue accepts printable ASCII. Leading or trailing blanks are
// refused: Envoy strips them from header values, so such a match would
// silently never hold.
func validMatchValue(v string) bool {
	if len(v) > maxValueLen || strings.TrimSpace(v) != v {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < ' ' || v[i] >= 0x7f {
			return false
		}
	}
	return true
}

// matchProblems checks the parts of a route's match other than the
// hostnames.
func matchProblems(r Route) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	switch {
	case (r.PathPrefix == "") == (r.PathExact == ""):
		add("exactly one of path prefix and exact path must be set")
	case r.PathPrefix != "" && !validPathPrefix(r.PathPrefix):
		add("path prefix is not valid: %s", quote(r.PathPrefix))
	case r.PathExact != "" && !validExactPath(r.PathExact):
		add("exact path is not valid: %s", quote(r.PathExact))
	}
	if r.Method != "" && !slices.Contains(methods, r.Method) {
		add("method is not valid: %s", quote(r.Method))
	}
	if len(r.Headers)+len(r.Query) > MaxValueMatches {
		add("more than %d header and query matches", MaxValueMatches)
		return problems
	}
	check := func(kind string, ms []ValueMatch, validName func(string) bool) {
		seen := map[string]bool{}
		for _, m := range ms {
			if !validName(m.Name) {
				add("%s name is not valid: %s", kind, quote(m.Name))
				continue
			}
			// Gateway API: a repeated name is matched on its first entry
			// only; refused here instead, so that nothing is ignored.
			if seen[m.Name] {
				add("%s %s is matched twice", kind, m.Name)
			}
			seen[m.Name] = true
			if !validMatchValue(m.Value) {
				add("%s %s: value is not valid", kind, m.Name)
			}
		}
	}
	check("header", r.Headers, validHeaderName)
	check("query parameter", r.Query, func(n string) bool { return n != "" && validMatchValue(n) && len(n) <= 256 })
	return problems
}

// validExactPath is a path prefix that may also end in one "/".
func validExactPath(p string) bool {
	if p == "/" {
		return true
	}
	trimmed := strings.TrimSuffix(p, "/")
	return trimmed != "/" && validPathPrefix(trimmed)
}

func matchWeight(r Route) int { return MatchWeight(r) }

// MatchWeight is what a route costs in a route table entry, relative to a
// route that matches on the path alone: every method, header or query
// matcher is repeated with the entry.
func MatchWeight(r Route) int {
	w := 1 + len(r.Headers) + len(r.Query)
	if r.Method != "" {
		w++
	}
	// Each backend of a split is named in the entry too.
	if len(r.Split) > 1 {
		w += len(r.Split) - 1
	}
	// So are its header changes, redirect, rewrite and mirrors.
	w += filterWeight(r)
	// The 415 entry repeats every matcher but the backends, and the gRPC
	// entry adds the content type.
	if r.GRPC {
		w += 1 + len(r.Headers) + len(r.Query) + 1
		if r.Method != "" {
			w++
		}
	}
	// A redirect that may get a twin for authorities with a port (see
	// portedRedirect) repeats every matcher and the redirect, and adds the
	// authority matcher. Counted wherever it may happen, as the virtual hosts
	// are not known here.
	if redirectMaySplit(r) {
		w += 1 + len(r.Headers) + len(r.Query) + 1 + 1
		if r.Method != "" {
			w++
		}
	}
	return w
}

// MatchKey identifies what a route matches on, hostnames aside. Two routes
// with the same key on the same hostname would leave the winner to order.
func MatchKey(r Route) string {
	var b strings.Builder
	if r.PathExact != "" {
		b.WriteString("=" + r.PathExact)
	} else {
		b.WriteString("^" + r.PathPrefix)
	}
	b.WriteString("\x00" + r.Method)
	for _, set := range [][]ValueMatch{r.Headers, r.Query} {
		parts := make([]string, 0, len(set))
		for _, m := range set {
			parts = append(parts, m.Name+"\x01"+m.Value)
		}
		slices.Sort(parts)
		b.WriteString("\x00" + strings.Join(parts, "\x02"))
	}
	return b.String()
}

// precedence orders two routes under the same hostname specificity, most
// specific first, as Gateway API ranks matches: an exact path, then the
// longest prefix; then a method; then more header matches; then more query
// matches; then the older route, the owner alphabetically, and the match's
// place in its route. The name only makes the order total.
// Precedence orders two routes of a listener as the gateway tries them:
// negative when a is tried first.
func Precedence(a, b Route) int { return precedence(a, b) }

func precedence(a, b Route) int {
	if ae, be := a.PathExact != "", b.PathExact != ""; ae != be {
		if ae {
			return -1
		}
		return 1
	}
	if c := len(b.PathPrefix) - len(a.PathPrefix); c != 0 {
		return c
	}
	if am, bm := a.Method != "", b.Method != ""; am != bm {
		if am {
			return -1
		}
		return 1
	}
	if c := len(b.Headers) - len(a.Headers); c != 0 {
		return c
	}
	if c := len(b.Query) - len(a.Query); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Order, b.Order); c != 0 {
		return c
	}
	if c := strings.Compare(a.Owner, b.Owner); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Index, b.Index); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

func exactMatch(v string) *matcherv3.StringMatcher {
	return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: v}}
}

// routeMatch is the route's match in Envoy's terms.
func routeMatch(r Route) *routev3.RouteMatch {
	var m *routev3.RouteMatch
	if r.PathExact != "" {
		m = &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Path{Path: r.PathExact}}
	} else {
		m = pathMatch(r.PathPrefix)
	}
	if r.Method != "" {
		m.Headers = append(m.Headers, &routev3.HeaderMatcher{Name: ":method",
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: exactMatch(r.Method)}})
	}
	for _, h := range r.Headers {
		m.Headers = append(m.Headers, &routev3.HeaderMatcher{Name: h.Name,
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: exactMatch(h.Value)}})
	}
	for _, q := range r.Query {
		m.QueryParameters = append(m.QueryParameters, &routev3.QueryParameterMatcher{Name: q.Name,
			QueryParameterMatchSpecifier: &routev3.QueryParameterMatcher_StringMatch{StringMatch: exactMatch(q.Value)}})
	}
	if r.GRPC {
		m.Headers = append(m.Headers, grpcHeaders()...)
	}
	return m
}
