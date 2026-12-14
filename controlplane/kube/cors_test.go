package kube

import (
	"reflect"
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func origins(s ...string) []gatewayv1.CORSOrigin {
	var out []gatewayv1.CORSOrigin
	for _, o := range s {
		out = append(out, gatewayv1.CORSOrigin(o))
	}
	return out
}

func TestParseCORS(t *testing.T) {
	got, why := parseCORS(&gatewayv1.HTTPCORSFilter{
		AllowOrigins:     origins("https://App.Example.com", "http://*.example.com:8080", "https://*"),
		AllowCredentials: ptr(true),
		AllowMethods:     []gatewayv1.HTTPMethodWithWildcard{"GET", "POST"},
		AllowHeaders:     []gatewayv1.HTTPHeaderName{"X-Token"},
		ExposeHeaders:    []gatewayv1.HTTPHeaderName{"X-Total"},
		MaxAge:           600,
	})
	want := &CORS{
		AllowOrigins: []CORSOrigin{
			{Scheme: "https", Host: "app.example.com"},
			{Scheme: "http", Host: "example.com", Subdomains: true, Port: 8080},
			{Scheme: "https", Subdomains: true},
		},
		AllowMethods: []string{"GET", "POST"}, AllowHeaders: []string{"x-token"}, ExposeHeaders: []string{"x-total"},
		MaxAgeSeconds: 600, AllowCredentials: true,
	}
	if len(why) > 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v", got, why)
	}
	// A scheme's own port is what browsers leave out of Origin.
	for in, port := range map[string]uint32{"https://a.example:443": 0, "http://a.example:80": 0, "https://a.example:80": 80, "http://*.a.example:80": 0} {
		got, why := parseCORS(&gatewayv1.HTTPCORSFilter{AllowOrigins: origins(in)})
		if len(why) > 0 || got.AllowOrigins[0].Port != port {
			t.Errorf("%s: %+v %v", in, got, why)
		}
	}
	// Gateway API's default.
	if got, _ := parseCORS(&gatewayv1.HTTPCORSFilter{AllowOrigins: origins("*")}); got == nil || got.MaxAgeSeconds != 5 || !got.AllowOrigins[0].Any {
		t.Errorf("defaults %+v", got)
	}
}

func TestParseCORSRefuses(t *testing.T) {
	for name, f := range map[string]gatewayv1.HTTPCORSFilter{
		"credentials with any origin": {AllowOrigins: origins("https://a.example", "*"), AllowCredentials: ptr(true)},
		"path":                        {AllowOrigins: origins("https://a.example/x")},
		"user info":                   {AllowOrigins: origins("https://u@a.example")},
		"query":                       {AllowOrigins: origins("https://a.example?x")},
		"scheme":                      {AllowOrigins: origins("javascript://a.example")},
		"no scheme":                   {AllowOrigins: origins("a.example")},
		"inner wildcard":              {AllowOrigins: origins("https://a.*.example")},
		"port zero":                   {AllowOrigins: origins("https://a.example:0")},
		"port big":                    {AllowOrigins: origins("https://a.example:65536")},
		"port sign":                   {AllowOrigins: origins("https://a.example:+80")},
		"empty host":                  {AllowOrigins: origins("https://")},
		"ipv6":                        {AllowOrigins: origins("https://[::1]")},
		"too many origins":            {AllowOrigins: origins(strings.Split(strings.Repeat("https://a.example,", 65), ",")[:65]...)},
		"method":                      {AllowMethods: []gatewayv1.HTTPMethodWithWildcard{"get"}},
		"method twice":                {AllowMethods: []gatewayv1.HTTPMethodWithWildcard{"GET", "GET"}},
		"method wildcard and more":    {AllowMethods: []gatewayv1.HTTPMethodWithWildcard{"*", "GET"}},
		"header":                      {AllowHeaders: []gatewayv1.HTTPHeaderName{"x token"}},
		"pseudo header":               {ExposeHeaders: []gatewayv1.HTTPHeaderName{":path"}},
		"header wildcard and more":    {AllowHeaders: []gatewayv1.HTTPHeaderName{"*", "a"}},
		"header twice":                {AllowHeaders: []gatewayv1.HTTPHeaderName{"A", "a"}},
		"max age negative":            {MaxAge: -1},
		"max age over a day":          {MaxAge: 86401},
	} {
		if got, why := parseCORS(&f); got != nil || len(why) == 0 {
			t.Errorf("%s: accepted %+v", name, got)
		}
	}
}

// A rule's CORS filter reaches its routes; a wrong one refuses the route,
// and a GRPCRoute takes none.
func TestCORSFilterOnRoutes(t *testing.T) {
	withCORS := func(f gatewayv1.HTTPCORSFilter) gatewayv1.HTTPRouteRule {
		r := rule("cart", 8080, "/")
		r.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterCORS, CORS: &f}}
		return r
	}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, withCORS(gatewayv1.HTTPCORSFilter{AllowOrigins: origins("https://a.example")}))}})
	if r := res.Gateway.Listeners[0].Routes[0]; r.CORS == nil || r.CORS.AllowOrigins[0].Host != "a.example" {
		t.Fatalf("%+v\n%s", r, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
	for _, f := range []gatewayv1.HTTPCORSFilter{
		{AllowOrigins: origins("*"), AllowCredentials: ptr(true)},
		{AllowOrigins: origins("https://a.example"), AllowCredentials: ptr(true), AllowHeaders: []gatewayv1.HTTPHeaderName{"*"}},
		{AllowOrigins: origins("https://a.example"), AllowCredentials: ptr(true), AllowMethods: []gatewayv1.HTTPMethodWithWildcard{"*"}},
		{AllowOrigins: origins("https://a.example"), AllowCredentials: ptr(true), ExposeHeaders: []gatewayv1.HTTPHeaderName{"*"}},
	} {
		_, reasons := parseRuleFilters(withCORS(f), false)
		if msg := strings.Join(reasons, "; "); !strings.Contains(msg, "CORS: ") {
			t.Errorf("%+v accepted: %s", f, msg)
		}
	}
	// Without credentials, "*" is "*".
	if _, reasons := parseRuleFilters(withCORS(gatewayv1.HTTPCORSFilter{AllowOrigins: origins("*"), AllowHeaders: []gatewayv1.HTTPHeaderName{"*"}}), false); len(reasons) > 0 {
		t.Errorf("refused: %v", reasons)
	}
	if _, reasons := parseRuleFilters(withCORS(gatewayv1.HTTPCORSFilter{AllowOrigins: origins("https://a.example")}), true); !strings.Contains(strings.Join(reasons, ";"), "not supported on a GRPCRoute rule") {
		t.Errorf("gRPC: %v", reasons)
	}
}
