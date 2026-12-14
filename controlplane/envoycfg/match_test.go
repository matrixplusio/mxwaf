package envoycfg

import (
	"errors"
	"strings"
	"testing"
)

func matchSample() Gateway {
	g := sample()
	host := []string{"shop.example.com"}
	web := backend("web", "10.0.0.1", "10.0.0.2")
	g.Listeners[0].Routes = []Route{
		{Name: "prefix-api", Hostnames: host, PathPrefix: "/api", Backend: web},
		{Name: "exact-api", Hostnames: host, PathExact: "/api", Backend: web},
		{Name: "api-post", Hostnames: host, PathPrefix: "/api", Method: "POST", Backend: web},
		{Name: "api-beta", Hostnames: host, PathPrefix: "/api", Headers: []ValueMatch{{Name: "x-beta", Value: "1"}}, Backend: web},
		{Name: "api-old", Hostnames: host, PathPrefix: "/api", Query: []ValueMatch{{Name: "v", Value: "1"}}, Order: 2, Backend: web},
		{Name: "api-older", Hostnames: host, PathPrefix: "/api", Query: []ValueMatch{{Name: "v", Value: "2"}}, Order: 1, Backend: web},
		{Name: "root", Hostnames: host, PathPrefix: "/", Backend: web},
	}
	return g
}

// Gateway API's ranking: exact path, then the longest prefix; then a method; then more headers; then more query parameters;
// then the older route.
func TestMatchPrecedence(t *testing.T) {
	var got []string
	for _, r := range hcmOf(t, matchSample()).GetRouteConfig().VirtualHosts[0].Routes {
		got = append(got, r.Name)
	}
	want := "exact-api,api-post,api-beta,api-older,api-old,prefix-api,root"
	if strings.Join(got, ",") != want {
		t.Errorf("order %v\nwant  %s", got, want)
	}
}

// Each tier of the ranking decides on its own, ahead of every tier after it.
func TestPrecedenceTiers(t *testing.T) {
	hdr := func(n int) []ValueMatch { return make([]ValueMatch, n) }
	base := Route{PathPrefix: "/a", Order: 1, Owner: "ns/a", Index: 0, Name: "a"}
	with := func(f func(*Route)) Route { r := base; f(&r); return r }
	cases := []struct {
		name          string
		first, second Route
	}{
		{"exact over a longer prefix", with(func(r *Route) { r.PathPrefix, r.PathExact = "", "/a" }),
			with(func(r *Route) { r.PathPrefix, r.Method, r.Headers = "/a/b/c", "GET", hdr(3) })},
		{"longer prefix over a method", with(func(r *Route) { r.PathPrefix = "/a/b" }),
			with(func(r *Route) { r.Method, r.Headers = "GET", hdr(3) })},
		{"method over headers", with(func(r *Route) { r.Method = "GET" }),
			with(func(r *Route) { r.Headers, r.Query = hdr(3), hdr(3) })},
		{"more headers over more query", with(func(r *Route) { r.Headers = hdr(2) }),
			with(func(r *Route) { r.Headers, r.Query = hdr(1), hdr(5) })},
		{"more query over age", with(func(r *Route) { r.Query, r.Order = hdr(1), 9 }),
			with(func(r *Route) { r.Order = 0 })},
		{"older over owner", with(func(r *Route) { r.Order, r.Owner = 0, "zz/z" }),
			with(func(r *Route) { r.Owner = "aa/a" })},
		{"owner over index", with(func(r *Route) { r.Owner, r.Index = "ns/a", 7 }),
			with(func(r *Route) { r.Owner, r.Index = "ns/b", 0 })},
		{"index over name", with(func(r *Route) { r.Index, r.Name = 1, "z" }),
			with(func(r *Route) { r.Index, r.Name = 2, "a" })},
		{"name last", with(func(r *Route) { r.Name = "a" }), with(func(r *Route) { r.Name = "b" })},
	}
	for _, c := range cases {
		if precedence(c.first, c.second) >= 0 || precedence(c.second, c.first) <= 0 {
			t.Errorf("%s: wrong order", c.name)
		}
	}
	if precedence(base, base) != 0 {
		t.Error("a route does not tie with itself")
	}
}

func TestMatchGeneration(t *testing.T) {
	routes := map[string]bool{}
	for _, r := range hcmOf(t, matchSample()).GetRouteConfig().VirtualHosts[0].Routes {
		routes[r.Name] = true
		m := r.Match
		switch r.Name {
		case "exact-api":
			if m.GetPath() != "/api" {
				t.Errorf("exact: %v", m)
			}
		case "api-post":
			if len(m.Headers) != 1 || m.Headers[0].Name != ":method" || m.Headers[0].GetStringMatch().GetExact() != "POST" {
				t.Errorf("method: %v", m)
			}
		case "api-beta":
			if len(m.Headers) != 1 || m.Headers[0].Name != "x-beta" || m.Headers[0].GetStringMatch().GetExact() != "1" {
				t.Errorf("header: %v", m)
			}
		case "api-old":
			if len(m.QueryParameters) != 1 || m.QueryParameters[0].Name != "v" || m.QueryParameters[0].GetStringMatch().GetExact() != "1" {
				t.Errorf("query: %v", m)
			}
		}
	}
	if len(routes) != 7 {
		t.Errorf("routes %v", routes)
	}
}

func TestMatchValidation(t *testing.T) {
	cases := map[string]func(*Route){
		"two path kinds":     func(r *Route) { r.PathExact = "/x" },
		"no path":            func(r *Route) { r.PathPrefix = "" },
		"bad method":         func(r *Route) { r.Method = "BREW" },
		"bad header name":    func(r *Route) { r.Headers = []ValueMatch{{Name: "X-Upper", Value: "1"}} },
		"pseudo header":      func(r *Route) { r.Headers = []ValueMatch{{Name: ":path", Value: "1"}} },
		"repeated header":    func(r *Route) { r.Headers = []ValueMatch{{Name: "x", Value: "1"}, {Name: "x", Value: "2"}} },
		"control in value":   func(r *Route) { r.Headers = []ValueMatch{{Name: "x", Value: "a\nb"}} },
		"too many matches":   func(r *Route) { r.Query = make([]ValueMatch, MaxValueMatches+1) },
		"exact path dot-dot": func(r *Route) { r.PathPrefix, r.PathExact = "", "/a/../b" },
		"exact path //":      func(r *Route) { r.PathPrefix, r.PathExact = "", "//" },
		"padded value":       func(r *Route) { r.Headers = []ValueMatch{{Name: "x", Value: " 1"}} },
	}
	for name, mutate := range cases {
		g := sample()
		mutate(&g.Listeners[0].Routes[1])
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same match twice on one host is refused; a different header is not.
	g := matchSample()
	dup := g.Listeners[0].Routes[4]
	dup.Name = "dup"
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, dup)
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate match accepted: %v", err)
	}
}

// A route's matchers count against the route table bound.
func TestMatchersAreWeighed(t *testing.T) {
	r := Route{Method: "GET", Headers: make([]ValueMatch, 3), Query: make([]ValueMatch, 2)}
	if w := matchWeight(r); w != 1+1+3+2 {
		t.Errorf("weight %d", w)
	}
}
