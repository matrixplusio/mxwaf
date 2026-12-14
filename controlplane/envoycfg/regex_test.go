package envoycfg

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
)

// envoyMaxProgramSize is the margin's bound (MaxRegexProgram) here: Envoy's
// own is 100 (re2.max_program_size.error_level).
const envoyMaxProgramSize = MaxRegexProgram

func programSize(t *testing.T, re string) int {
	t.Helper()
	n := regexProgram(re)
	if n < 0 {
		t.Fatalf("%q does not parse", re)
	}
	return n
}

// Calibration against Envoy 1.39.4 (envoy --mode validate, error threshold
// 1): the estimate is never below what Envoy counted.
func TestRegexEstimateIsNotBelowEnvoys(t *testing.T) {
	for re, envoy := range map[string]int{
		"x-(mxwaf|forwarded|original)-.*|x-real-ip|x-rewrite-url|x-request-id|forwarded|true-client-ip":                                                         81,
		"(?i)^(host|x-envoy-.*|x-mxwaf-.*|x-forwarded-.*|forwarded|x-real-ip|true-client-ip|x-original-.*|x-rewrite-url|x-request-id|x-forwarded-client-cert)$": 127,
		`(?i)^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.qwertyuiop\.asdfghjkl\.zxcvbnm$`:                                         56,
		`^/qwertyuiop/asdfghjkl/zxcvbnm/poiuytrewq/lkjhgfdsa/mnbvcxz/qazwsxedc/rfvtgb/yhnujm/ik(?:/|$)`:                                                         6,
		`^collector-qwertyuiop-asdfghjkl\.observability-zxcvbnm-poiuytrewq\.svc$`:                                                                               4,
	} {
		if n := programSize(t, re); n < envoy {
			t.Errorf("estimate %d below Envoy's %d: %q", n, envoy, re)
		}
	}
}

// Expressions built from owners' input are refused when too big, the route
// alone: a prefix to replace, a wildcard CORS domain. The installation's
// own names (tracing collector, challenge service) likewise.
func TestOversizedExpressionsRefused(t *testing.T) {
	long := "/" + strings.Repeat("abcdefghij/", 9) + "x"
	cases := map[string]Route{
		"prefix rewrite":  {Name: "r", PathPrefix: long, Backend: backend("b", "10.0.0.1"), Rewrite: &Rewrite{Path: &PathRewrite{Prefix: strPtr("/new")}}},
		"prefix redirect": {Name: "r", PathPrefix: long, Redirect: &Redirect{Path: &PathRewrite{Prefix: strPtr("")}, Status: 302}},
		"cors domain": {Name: "r", PathPrefix: "/", Backend: backend("b", "10.0.0.1"), CORS: &CORS{
			AllowOrigins: []CORSOrigin{{Scheme: "https", Host: strings.Repeat("abcdefghi.", 7) + "example", Subdomains: true}}, MaxAgeSeconds: 5}},
	}
	for name, r := range cases {
		if p := ValidateRoute(r, false); !strings.Contains(strings.Join(p, ";"), "too long") {
			t.Errorf("%s: %v", name, p)
		}
	}
	short := Route{Name: "r", PathPrefix: "/api", Backend: backend("b", "10.0.0.1"), Rewrite: &Rewrite{Path: &PathRewrite{Prefix: strPtr("/new")}}}
	if p := ValidateRoute(short, false); len(p) != 0 {
		t.Errorf("short prefix refused: %v", p)
	}
	longHost := strings.Repeat("abcdefghi", 7) + "." + strings.Repeat("klmnopqrs", 7) + ".svc"
	if p := CheckOperations(&Operations{Tracing: &Tracing{Host: longHost, Port: 4317, Plaintext: true, SamplingPercent: 1}}); !strings.Contains(strings.Join(p, ";"), "too long") {
		t.Errorf("tracing: %v", p)
	}
	g := sample()
	g.Challenge = &Challenge{Host: "10.0.0.50", Port: 8080, TLS: &ChallengeTLS{ServerName: longHost,
		CertSDSPath: "/a", CertSecret: "a", TrustSDSPath: "/b", TrustSecret: "b"}}
	if p := g.Validate(); !strings.Contains(strings.Join(p, ";"), "too long") {
		t.Errorf("challenge: %v", p)
	}
}

// regexesIn collects the expressions of every RegexMatcher in a message,
// packed configurations included.
func regexesIn(t *testing.T, m protoreflect.Message, out *[]string) {
	t.Helper()
	if m.Descriptor().FullName() == "envoy.type.matcher.v3.RegexMatcher" {
		*out = append(*out, m.Get(m.Descriptor().Fields().ByName("regex")).String())
	}
	if a, ok := m.Interface().(*anypb.Any); ok {
		inner, err := a.UnmarshalNew()
		if err != nil {
			if _, findErr := protoregistry.GlobalTypes.FindMessageByURL(a.TypeUrl); findErr != nil {
				t.Fatalf("unknown packed type %s", a.TypeUrl)
			}
			t.Fatal(err)
		}
		regexesIn(t, inner.ProtoReflect(), out)
		return
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() && fd.Message() != nil:
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				regexesIn(t, l.Get(i).Message(), out)
			}
		case fd.IsMap() && fd.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				regexesIn(t, mv.Message(), out)
				return true
			})
		case !fd.IsList() && !fd.IsMap() && fd.Message() != nil:
			regexesIn(t, v.Message(), out)
		}
		return true
	})
}

// Every expression the generator writes must fit Envoy's limit: one that
// does not makes the proxy refuse the whole listener and keep running the
// previous one, which for a new authentication filter means without it.
func TestGeneratedRegexesFitRE2(t *testing.T) {
	g := tlsSample(t)
	jwt := jwtRoute(t, "secure")
	cors := extAuthRoute("checked", true)
	cors.CORS = &CORS{AllowOrigins: []CORSOrigin{{Scheme: "https", Host: "example.com", Subdomains: true}, {Scheme: "https", Host: "app.example.com", Port: 8443}}, AllowMethods: []string{"GET"}, MaxAgeSeconds: 5}
	httpAuth := extAuthRoute("checked-http", false)
	httpAuth.Auth.ExtAuth.Backend.Name = "authz-http"
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, jwt, httpAuth, cors)
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	var all []proto.Message
	for _, l := range res.Listeners {
		all = append(all, l)
	}
	for _, r := range res.Routes {
		all = append(all, r)
	}
	for _, c := range res.Clusters {
		all = append(all, c)
	}
	for _, e := range res.Extensions {
		all = append(all, e)
	}
	var regexes []string
	for _, m := range all {
		regexesIn(t, m.ProtoReflect(), &regexes)
	}
	if len(regexes) == 0 {
		t.Fatal("no expressions found; the walk is broken")
	}
	found := false
	for _, re := range regexes {
		found = found || re == authMutationDenied
		if n := programSize(t, re); n > envoyMaxProgramSize {
			t.Errorf("program size %d > %d: %q", n, envoyMaxProgramSize, re)
		}
	}
	if !found {
		t.Error("the authorization filter's expression was not looked at")
	}
}

func strPtr(s string) *string { return &s }
