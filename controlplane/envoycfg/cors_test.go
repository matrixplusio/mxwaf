package envoycfg

import (
	"regexp"
	"strings"
	"testing"

	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
)

func corsOf(t *testing.T, g Gateway) *corsv3.CorsPolicy {
	t.Helper()
	per := entry(t, g).TypedPerFilterConfig[corsFilterName]
	if per == nil {
		t.Fatal("no CORS policy on the route")
	}
	p := &corsv3.CorsPolicy{}
	if err := per.UnmarshalTo(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCORSPolicy(t *testing.T) {
	g := filterSample(80, Route{CORS: &CORS{
		AllowOrigins: []CORSOrigin{
			{Scheme: "https", Host: "app.example.com"},
			{Scheme: "https", Host: "example.com", Subdomains: true, Port: 8443},
			{Scheme: "http", Subdomains: true},
		},
		AllowMethods: []string{"GET", "POST"}, AllowHeaders: []string{"x-token"}, ExposeHeaders: []string{"x-total"},
		MaxAgeSeconds: 600, AllowCredentials: true,
	}})
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	p := corsOf(t, g)
	if p.AllowMethods != "GET,POST" || p.AllowHeaders != "x-token" || p.ExposeHeaders != "x-total" || p.MaxAge != "600" || !p.GetAllowCredentials().GetValue() ||
		p.GetFilterEnabled().GetDefaultValue().GetNumerator() != 100 {
		t.Errorf("policy %v", p)
	}
	m := p.AllowOriginStringMatch
	if len(m) != 3 || m[0].GetExact() != "https://app.example.com" || !m[0].IgnoreCase {
		t.Fatalf("matchers %v", m)
	}
	// The expressions are RE2, as Go's: they are tried here as they are.
	for i, tc := range []struct {
		yes, no []string
	}{
		{},
		{
			yes: []string{"https://a.example.com:8443", "https://a.b.example.com:8443", "HTTPS://A.EXAMPLE.COM:8443"},
			no:  []string{"xhttps://a.example.com:8443", "null https://a.example.com:8443", "https://example.com:8443", "https://a.example.com", "https://a.example.com:8443.evil.test", "https://evilexample.com:8443", "http://a.example.com:8443", "https://a.example.com.evil.test:8443", "https://a_b.example.com:8443"},
		},
		{
			yes: []string{"http://anything.test", "http://10.0.0.1"},
			no:  []string{"https://anything.test", "http://anything.test:8080", "http://a/b", "http://u@a.test"},
		},
	} {
		if i == 0 {
			continue
		}
		re := regexp.MustCompile(m[i].GetSafeRegex().GetRegex())
		for _, o := range tc.yes {
			if !re.MatchString(o) {
				t.Errorf("matcher %d refuses %s", i, o)
			}
		}
		for _, o := range tc.no {
			if re.MatchString(o) {
				t.Errorf("matcher %d takes %s", i, o)
			}
		}
	}

	// The filter is in the chain after the WAF, and only routes with a
	// policy of their own have one: not the guards, nor the challenge route.
	g = challenging(g)
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := res.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	with, challenge := 0, false
	for _, vh := range hcm.GetRouteConfig().GetVirtualHosts() {
		for _, r := range vh.Routes {
			challenge = challenge || strings.Contains(r.Name, "challenge")
			if _, ok := r.TypedPerFilterConfig[corsFilterName]; ok {
				with++
				if r.Name != "r" {
					t.Errorf("route %s has a CORS policy", r.Name)
				}
			}
		}
	}
	if !challenge {
		t.Error("no challenge route to look at")
	}
	if with == 0 {
		t.Error("no route has the policy")
	}

	// An unavailable route answers 503 by itself: no policy there.
	g = filterSample(80, Route{CORS: &CORS{AllowOrigins: []CORSOrigin{{Any: true}}, MaxAgeSeconds: 5}, Unavailable: true})
	if _, ok := entry(t, g).TypedPerFilterConfig[corsFilterName]; ok {
		t.Error("an unavailable route has a CORS policy")
	}
}

func TestCORSValidation(t *testing.T) {
	ok := func() *CORS {
		return &CORS{AllowOrigins: []CORSOrigin{{Scheme: "https", Host: "a.example"}}, MaxAgeSeconds: 5}
	}
	if p := ValidateRoute(Route{Name: "r", PathPrefix: "/", Backend: backend("web", "10.0.0.1"), CORS: ok()}, false); len(p) > 0 {
		t.Fatalf("base: %v", p)
	}
	for name, mutate := range map[string]func(*CORS){
		"credentials any":     func(c *CORS) { c.AllowOrigins = []CORSOrigin{{Any: true}}; c.AllowCredentials = true },
		"credentials headers": func(c *CORS) { c.AllowHeaders = []string{"*"}; c.AllowCredentials = true },
		"credentials methods": func(c *CORS) { c.AllowMethods = []string{"*"}; c.AllowCredentials = true },
		"credentials expose":  func(c *CORS) { c.ExposeHeaders = []string{"*"}; c.AllowCredentials = true },
		"wildcard not alone":  func(c *CORS) { c.AllowHeaders = []string{"*", "a"} },
		"scheme":              func(c *CORS) { c.AllowOrigins[0].Scheme = "javascript" },
		"host":                func(c *CORS) { c.AllowOrigins[0].Host = "a.example/x" },
		"upper host":          func(c *CORS) { c.AllowOrigins[0].Host = "A.example" },
		"no host":             func(c *CORS) { c.AllowOrigins[0].Host = "" },
		"any with host":       func(c *CORS) { c.AllowOrigins[0].Any = true },
		"method":              func(c *CORS) { c.AllowMethods = []string{"get"} },
		"header":              func(c *CORS) { c.AllowHeaders = []string{"x token"} },
		"max age":             func(c *CORS) { c.MaxAgeSeconds = 0 },
		"max age big":         func(c *CORS) { c.MaxAgeSeconds = MaxCORSMaxAge + 1 },
		"too many":            func(c *CORS) { c.AllowOrigins = make([]CORSOrigin, MaxCORSOrigins+1) },
	} {
		c := ok()
		mutate(c)
		if p := ValidateRoute(Route{Name: "r", PathPrefix: "/", Backend: backend("web", "10.0.0.1"), CORS: c}, false); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if p := ValidateRoute(Route{Name: "r", PathPrefix: "/", Backend: backend("web", "10.0.0.1"), GRPC: true, CORS: ok()}, false); !strings.Contains(strings.Join(p, ";"), "gRPC") {
		t.Errorf("gRPC route: %v", p)
	}
	// A policy weighs on the route table entry.
	r := Route{Name: "r", PathPrefix: "/", Backend: backend("web", "10.0.0.1")}
	before := MatchWeight(r)
	r.CORS = ok()
	if MatchWeight(r) <= before {
		t.Error("CORS adds no weight")
	}
}
