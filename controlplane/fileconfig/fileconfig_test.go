package fileconfig

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

const good = `{
  "gateways": [{
    "name": "edge",
    "trustedProxies": ["10.0.0.0/8"],
    "waf": {"mode": "Block", "level": "Strict"},
    "listeners": [{
      "name": "http",
      "port": 8080,
      "routes": [
        {"name": "web", "pathPrefix": "/", "backend": {"name": "web", "endpoints": [{"host": "10.0.0.1", "port": 8080}, {"host": "10.0.0.2", "port": 8080}]}},
        {"name": "api", "hostnames": ["shop.example.com"], "pathPrefix": "/api",
         "backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]},
         "waf": {"mode": "Observe", "excludedRules": [942100]}}
      ]
    }]
  }]
}`

func TestParse(t *testing.T) {
	gws, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(gws) != 1 {
		t.Fatalf("%d gateways", len(gws))
	}
	g := gws[0]
	if g.Model.Name != "edge" || len(g.Model.TrustedProxies) != 1 || len(g.Model.Listeners[0].Routes) != 2 {
		t.Errorf("model %+v", g.Model)
	}
	if _, err := envoycfg.Generate(g.Model); err != nil {
		t.Errorf("the generator refuses the parsed gateway: %v", err)
	}

	effs, diags := policy.Resolve(g.Policies, g.Attachments)
	if len(diags) != 0 {
		t.Fatalf("policy diagnostics: %v", diags)
	}
	// "web" follows the system setting; "api" changes the mode and adds an
	// exclusion, and keeps the system's level.
	web, api := effs[0].Spec, effs[1].Spec
	if web.Mode != policy.ModeBlock || web.Level != policy.LevelStrict {
		t.Errorf("web: %+v", web)
	}
	if api.Mode != policy.ModeObserve || api.Level != policy.LevelStrict || !reflect.DeepEqual(api.ExcludedRules, []int64{942100}) {
		t.Errorf("api: %+v", api)
	}
	if g.RouteOwner["api"] != (policy.ObjectRef{Namespace: Namespace, Name: "api"}) {
		t.Errorf("route owner %v", g.RouteOwner)
	}
}

// A gateway that sets nothing about security is still complete.
func TestMinimalFile(t *testing.T) {
	gws, err := Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(gws[0].Policies) != 0 || len(gws[0].Attachments) != 1 {
		t.Errorf("%+v", gws[0])
	}
	if s := gws[0].Model.Settings.WithDefaults(); len(s.Relaxations()) != 0 {
		t.Errorf("default settings relaxed: %v", s.Relaxations())
	}
}

func TestSettings(t *testing.T) {
	gws, err := Parse([]byte(`{"gateways":[{"name":"edge","allowLoopbackBackends":true,
		"settings":{"normalizePath":"Off","underscoreHeaders":"DropHeader"},
		"listeners":[{"name":"http","port":80,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"127.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := policy.GatewaySettings{NormalizePath: policy.Off, UnderscoreHeaders: policy.UnderscoreDropHeader}
	if gws[0].Model.Settings != want || !gws[0].Model.AllowLoopbackBackends {
		t.Errorf("settings %+v", gws[0].Model.Settings)
	}
}

// The file is accepted as a whole or not at all.
func TestRefused(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(good, old) {
			panic("test input does not contain " + old)
		}
		return strings.Replace(good, old, new, 1)
	}
	cases := map[string]string{
		"empty":                         ``,
		"not json":                      `gateways: []`,
		"array":                         `[]`,
		"no gateways":                   `{"gateways": []}`,
		"no listeners":                  `{"gateways": [{"name": "edge", "listeners": []}]}`,
		"trailing content":              good + ` {"gateways": []}`,
		"trailing garbage":              good + ` x`,
		"unknown top-level field":       replace(`"gateways"`, `"gatways"`),
		"misspelt waf":                  replace(`"waf": {"mode": "Block"`, `"WAF2": {"mode": "Block"`),
		"misspelt mode key":             replace(`{"mode": "Observe"`, `{"mod": "Observe"`),
		"lower-case mode":               replace(`"mode": "Block"`, `"mode": "block"`),
		"empty mode":                    replace(`"mode": "Block"`, `"mode": ""`),
		"unknown level":                 replace(`"level": "Strict"`, `"level": "Paranoid"`),
		"mode of the wrong type":        replace(`"mode": "Block"`, `"mode": 3`),
		"zero body limit":               replace(`"mode": "Observe"`, `"mode": "Observe", "maxBodyBytes": 0`),
		"negative inspect limit":        replace(`"mode": "Observe"`, `"mode": "Observe", "inspectBodyBytes": -1`),
		"scoring rule excluded":         replace(`[942100]`, `[949110]`),
		"port out of range":             replace(`"port": 8080,`, `"port": 70000,`),
		"negative port":                 replace(`"port": 9000`, `"port": -1`),
		"metadata backend":              replace(`"api.internal"`, `"169.254.169.254"`),
		"loopback without consent":      replace(`"api.internal"`, `"127.0.0.1"`),
		"relative path":                 replace(`"pathPrefix": "/api"`, `"pathPrefix": "api"`),
		"duplicate route name":          replace(`"name": "api", "hostnames"`, `"name": "web", "hostnames"`),
		"bad gateway name":              replace(`"name": "edge"`, `"name": "Edge\n"`),
		"unknown setting value":         replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"normalizePath": "off"},`),
		"unknown setting key":           replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"allowChunkedLength": "On"},`),
		"stream idle past 1h":           replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"streamIdleTimeout": "2h"},`),
		"header timeout not a duration": replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"requestHeadersTimeout": "10"},`),
		"connect timeout zero":          replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"connectTimeout": "0s"},`),
		"window widened":                replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"http2": {"connectionWindowBytes": 2097152}},`),
		"streams widened":               replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"http2": {"maxConcurrentStreams": 1000}},`),
		"streams negative":              replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"http2": {"maxConcurrentStreams": -1}},`),
		"streams past uint32":           replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"http2": {"maxConcurrentStreams": 4294967297}},`),
		"headers past 200":              replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"maxRequestHeaders": 201}},`),
		"unknown http2 key":             replace(`"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["10.0.0.0/8"], "settings": {"http2": {"streamWindowBytes": 65536}},`),
		// encoding/json would take the last of these, so the file would say
		// one thing to a reader and another to the gateway.
		"duplicate key":        replace(`{"mode": "Observe"`, `{"mode": "Observe", "mode": "Off"`),
		"key in another case":  replace(`{"mode": "Observe"`, `{"mode": "Observe", "Mode": "Off"`),
		"upper-case key alone": replace(`{"mode": "Observe"`, `{"Mode": "Observe"`),
		"two waf objects":      replace(`"waf": {"mode": "Observe"`, `"waf": {"level": "Relaxed"}, "waf": {"mode": "Observe"`),
		// null would read as "absent", which means "inherit".
		"null mode":    replace(`"mode": "Block"`, `"mode": null`),
		"null limit":   replace(`{"mode": "Observe"`, `{"maxBodyBytes": null, "mode": "Observe"`),
		"null waf":     replace(`"waf": {"mode": "Observe", "excludedRules": [942100]}`, `"waf": null`),
		"null list":    replace(`"excludedRules": [942100]`, `"excludedRules": null`),
		"deep nesting": replace(`"excludedRules": [942100]`, `"excludedRules": `+strings.Repeat("[", 40)+strings.Repeat("]", 40)),
		// Generated policy names that would be refused later.
		"route name too long for its policy": replace(`"name": "api", "hostnames"`, `"name": "`+strings.Repeat("a.", 126)+`a", "hostnames"`),
	}
	for name, input := range cases {
		gws, err := Parse([]byte(input))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
		if gws != nil {
			t.Errorf("%s: a configuration was returned alongside the error", name)
		}
		if err != nil && (len(err.Error()) > 8192 || strings.Contains(err.Error(), "\n")) {
			t.Errorf("%s: error unbounded or unescaped: %d bytes", name, len(err.Error()))
		}
	}
}

func TestTwoGatewaysShareNoRouteNames(t *testing.T) {
	one := `{"name":"%s","listeners":[{"name":"http","port":80,"routes":[{"name":"%s","pathPrefix":"/","backend":{"name":"b","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}`
	file := func(a, b string) string {
		return `{"gateways":[` + strings.Replace(strings.Replace(one, "%s", "edge", 1), "%s", a, 1) + `,` +
			strings.Replace(strings.Replace(one, "%s", "internal", 1), "%s", b, 1) + `]}`
	}
	if _, err := Parse([]byte(file("web", "web"))); !errors.Is(err, ErrInvalid) {
		t.Errorf("the same route name in two gateways was accepted: %v", err)
	}
	if gws, err := Parse([]byte(file("web", "admin"))); err != nil || len(gws) != 2 {
		t.Errorf("two gateways: %v, %v", gws, err)
	}
	if _, err := Parse([]byte(`{"gateways":[` + strings.Replace(strings.Replace(one, "%s", "edge", 1), "%s", "a", 1) + `,` +
		strings.Replace(strings.Replace(one, "%s", "edge", 1), "%s", "b", 1) + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a gateway defined twice was accepted: %v", err)
	}
}

func TestSizeLimitAndManyProblems(t *testing.T) {
	if _, err := Parse(make([]byte, MaxSize+1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized file: %v", err)
	}
	var b strings.Builder
	b.WriteString(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[`)
	for i := range 2000 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"name":"BAD","pathPrefix":"x","backend":{"name":"b","endpoints":[]},"waf":{"mode":"nope"}}`)
	}
	b.WriteString(`]}]}]}`)
	_, err := Parse([]byte(b.String()))
	if !errors.Is(err, ErrInvalid) || len(err.Error()) > 8192 {
		t.Errorf("error of %d bytes", len(err.Error()))
	}
}

// Keys and values that are legitimate in themselves still pass the strict
// reading: the same key in different objects, empty objects and lists.
func TestStrictReadingAcceptsOrdinaryFiles(t *testing.T) {
	file := `{"gateways":[{"name":"edge","settings":{},"waf":{},"listeners":[{"name":"http","port":80,"routes":[
		{"name":"a","hostnames":[],"pathPrefix":"/a","backend":{"name":"a","endpoints":[{"host":"10.0.0.1","port":80}]},"waf":{"mode":"Block"}},
		{"name":"b","pathPrefix":"/b","backend":{"name":"b","endpoints":[{"host":"10.0.0.2","port":80}]},"waf":{"mode":"Observe"}}]}]}]}`
	if _, err := Parse([]byte(file)); err != nil {
		t.Errorf("an ordinary file was refused: %v", err)
	}
}

func TestAccess(t *testing.T) {
	doc := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict"}, "access": {"deny": ["192.0.2.0/24"]},`, 1)
	doc = strings.Replace(doc, `"waf": {"mode": "Observe", "excludedRules": [942100]}}`,
		`"waf": {"mode": "Observe", "excludedRules": [942100]}, "access": {"allow": []}}`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	effs, diags := policy.Resolve(gws[0].Access, gws[0].Attachments)
	if len(diags) != 0 {
		t.Fatal(diags)
	}
	web, api := effs[0].Spec, effs[1].Spec
	if web.Allow != nil || !reflect.DeepEqual(web.Deny, []string{"192.0.2.0/24"}) {
		t.Errorf("web: %+v", web)
	}
	// An explicitly empty allow list is kept as such: nobody gets through.
	if api.Allow == nil || len(api.Allow) != 0 || !reflect.DeepEqual(api.Deny, []string{"192.0.2.0/24"}) {
		t.Errorf("api: %+v", api)
	}

	bad := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict"}, "access": {"deny": ["10.0.0.1/8"]},`, 1)
	if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "access policy") {
		t.Errorf("bad prefix: %v", err)
	}
	unknown := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict"}, "access": {"allowed": ["10.0.0.0/8"]},`, 1)
	if _, err := Parse([]byte(unknown)); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown field: %v", err)
	}
}

func TestTrustedProxies(t *testing.T) {
	for _, bad := range []string{`"0.0.0.0/0"`, `"10.0.0.1/8"`, `"fe80::1%eth0"`, `"proxy.internal"`, `"::ffff:10.0.0.0/104"`} {
		doc := strings.Replace(good, `"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": [`+bad+`],`, 1)
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	doc := strings.Replace(good, `"trustedProxies": ["10.0.0.0/8"],`, `"trustedProxies": ["192.0.2.7"],`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil || gws[0].Model.TrustedProxies[0].String() != "192.0.2.7/32" {
		t.Errorf("%v %v", gws, err)
	}
}

func TestTLSListener(t *testing.T) {
	doc := strings.Replace(good, `"port": 8080,`, `"port": 8443, "tls": {"certificates": [
		{"certFile": "/etc/tls/default.crt", "keyFile": "/etc/tls/default.key"},
		{"serverName": "shop.example.com", "certFile": "/etc/tls/shop.crt", "keyFile": "/etc/tls/shop.key"},
		{"serverName": "shop.example.com", "certFile": "/etc/tls/shop-rsa.crt", "keyFile": "/etc/tls/shop-rsa.key"}]},`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m := gws[0].Model
	tls := m.Listeners[0].TLS
	if tls == nil || len(tls.Chains) != 2 || len(tls.Chains[1].Certificates) != 2 || len(m.Secrets) != 3 || m.Secrets[1].KeyFile != "/etc/tls/shop.key" {
		t.Errorf("tls %+v secrets %v", tls, m.Secrets)
	}
	// The files do not exist here; loading them fails rather than serving
	// without a certificate.
	if err := LoadSecrets(&gws[0]); err == nil {
		t.Error("missing files were accepted")
	}
	for _, bad := range []string{`"tls": {"certificates": []},`, `"tls": {"certificates": [{"certFile": "rel.crt", "keyFile": "/k"}]},`} {
		d := strings.Replace(good, `"port": 8080,`, `"port": 8443, `+bad, 1)
		if _, err := Parse([]byte(d)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestRicherMatches(t *testing.T) {
	doc := strings.Replace(good, `"pathPrefix": "/api",`, `"pathExact": "/api/login", "method": "POST",
		 "headers": [{"name": "x-client", "value": "app"}, {"name": "user-agent", "value": "curl/8"}],
		 "query": [{"name": "v", "value": "2"}],`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r := gws[0].Model.Listeners[0].Routes[1]
	if r.PathExact != "/api/login" || r.PathPrefix != "" || r.Method != "POST" || len(r.Headers) != 2 || len(r.Query) != 1 || r.Order != 1 {
		t.Errorf("%+v", r)
	}
	for _, bad := range []string{
		`"pathExact": "/x", "pathPrefix": "/api",`,
		`"headers": [{"name": "X-Upper", "value": "1"}],`,
		`"headers": [{"name": "x", "value": "a{1,60}", "regex": true}],`,
	} {
		d := strings.Replace(good, `"pathPrefix": "/api",`, bad, 1)
		if _, err := Parse([]byte(d)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestSemantic(t *testing.T) {
	doc := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`, `"waf": {"mode": "Block", "level": "Strict", "semantic": "Block"},`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil || gws[0].Policies[0].Spec.Semantic != policy.SemanticBlock {
		t.Fatalf("%v %v", gws, err)
	}
	bad := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`, `"waf": {"mode": "Block", "level": "Strict", "semantic": "block"},`, 1)
	if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
		t.Errorf("lower-case value accepted: %v", err)
	}
}

func TestWhatCannotBeJudged(t *testing.T) {
	field := func(s string) string {
		return strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`, `"waf": {"mode": "Block", "level": "Strict", `+s+`},`, 1)
	}
	gws, err := Parse([]byte(field(`"unparsedBody": "Block", "malformedBody": "Block", "ambiguousContentType": "Scan", "tooManyArguments": "Block", "encodedBody": "Block", "rawScan": "Off", "context": {"onFailure": "Reject"}`)))
	if err != nil {
		t.Fatal(err)
	}
	s := gws[0].Policies[0].Spec
	if s.UnparsedBody != policy.UnparsedBlock || s.MalformedBody != policy.ReadFailureBlock || s.AmbiguousContentType != policy.ReadFailureScan ||
		s.TooManyArguments != policy.ReadFailureBlock || s.EncodedBody != policy.ReadFailureBlock || s.RawScan != policy.RawScanOff || s.ContextOnFailure != policy.ContextFailureReject {
		t.Errorf("%+v", s)
	}
	for _, bad := range []string{`"unparsedBody": "Scan"`, `"malformedBody": "Record"`, `"rawScan": "On"`, `"encodedBody": "block"`, `"context": {"onFailure": "Allow"}`} {
		if _, err := Parse([]byte(field(bad))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}
}

func TestWeightedBackendsInFile(t *testing.T) {
	split := `"backends": [{"name": "blue", "endpoints": [{"host": "10.0.0.5", "port": 80}], "weight": 90},
		{"name": "green", "endpoints": [{"host": "10.0.0.6", "port": 80}]}]`
	doc := strings.Replace(good, `"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}`, split, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r := gws[0].Model.Listeners[0].Routes[1]
	if r.Backend.Name != "" || len(r.Split) != 2 || r.Split[0].Weight != 90 || r.Split[1].Weight != 1 {
		t.Errorf("%+v", r)
	}
	both := strings.Replace(good, `"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}`,
		`"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}, `+split, 1)
	if _, err := Parse([]byte(both)); !errors.Is(err, ErrInvalid) {
		t.Errorf("both accepted: %v", err)
	}
	empty := strings.Replace(good, `"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}`, `"backends": []`, 1)
	if _, err := Parse([]byte(empty)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "backends lists no backend") {
		t.Errorf("empty list: %v", err)
	}
}

func TestTimeoutsAndRetryInFile(t *testing.T) {
	backend := `"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}`
	doc := strings.Replace(good, backend, backend+`, "timeouts": {"request": "0s", "backendRequest": "5s"}, "retry": {"codes": [503], "attempts": 2, "backoff": "100ms"}`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r := gws[0].Model.Listeners[0].Routes[1]
	if r.RequestTimeout != envoycfg.MaxRequestTimeout || r.BackendRequestTimeout != 5*time.Second || r.Retry == nil || r.Retry.Attempts != 2 || r.Retry.Backoff != 100*time.Millisecond {
		t.Errorf("%+v %+v", r, r.Retry)
	}
	for name, extra := range map[string]string{
		"go syntax":   `"timeouts": {"request": "1.5s"}`,
		"unknown key": `"retry": {"tries": 2}`,
		"bad backoff": `"retry": {"backoff": "soon"}`,
	} {
		bad := strings.Replace(good, backend, backend+", "+extra, 1)
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestExcludedTargets(t *testing.T) {
	doc := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict", "excludedTargets": [{"rule": 942100, "target": "ARGS:q"}]},`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []policy.ExcludedTarget{{Rule: 942100, Target: "ARGS:q"}}
	if got := gws[0].Policies[0].Spec.ExcludedTargets; !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
	doc = strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict", "excludedSemantic": [{"kind": "sqli", "target": "ARGS:q"}]},`, 1)
	if gws, err := Parse([]byte(doc)); err != nil || !reflect.DeepEqual(gws[0].Policies[0].Spec.ExcludedSemantic, []policy.SemanticExclusion{{Kind: "sqli", Target: "ARGS:q"}}) {
		t.Errorf("semantic: %v", err)
	}
	bad := strings.Replace(good, `"waf": {"mode": "Block", "level": "Strict"},`,
		`"waf": {"mode": "Block", "level": "Strict", "excludedTargets": [{"rule": 942100, "target": "ARGS:/x/", "extra": 1}]},`, 1)
	if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown key accepted: %v", err)
	}
	// On a route, the deepest place the key can be.
	doc = strings.Replace(good, `"excludedRules": [942100]`, `"excludedRules": [942100], "excludedTargets": [{"rule": 941100, "target": "REQUEST_COOKIES:pref"}]`, 1)
	if _, err := Parse([]byte(doc)); err != nil {
		t.Errorf("route: %v", err)
	}
}

func TestFileHTTPOptionsAndDirectResponse(t *testing.T) {
	gws, err := Parse([]byte(`{"gateways":[{"name":"edge",
		"http":{"extraMethods":["PROPFIND"],"http10":true,"errorPages":[{"status":503,"contentType":"text/html","body":"<p>later</p>"}]},
		"listeners":[{"name":"http","port":80,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}},
		{"name":"down","pathPrefix":"/maintenance","directResponse":{"status":503,"contentType":"text/plain","body":"later\n"}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m := gws[0].Model
	if strings.Join(m.HTTP.ExtraMethods, ",") != "PROPFIND" || !m.HTTP.HTTP10 || len(m.HTTP.ErrorPages) != 1 || m.HTTP.ErrorPages[0].Status != 503 {
		t.Errorf("http %+v", m.HTTP)
	}
	if d := m.Listeners[0].Routes[1].DirectResponse; d == nil || d.Status != 503 || d.Body != "later\n" {
		t.Errorf("direct %+v", d)
	}
	if _, err := envoycfg.Generate(m); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{
		"trace":  `{"gateways":[{"name":"edge","http":{"extraMethods":["TRACE"]},"listeners":[{"name":"http","port":80,"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`,
		"both":   `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"web","pathPrefix":"/","directResponse":{"status":200,"contentType":"text/plain"},"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`,
		"status": `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"web","pathPrefix":"/","directResponse":{"status":301,"contentType":"text/plain"}}]}]}]}`,
	} {
		gws, err := Parse([]byte(file))
		if err == nil {
			_, err = envoycfg.Generate(gws[0].Model)
		}
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The listener parameters read into the same settings the Kubernetes
// layers give envoycfg (TestListenerParamsAreHonoured covers the rest).
func TestListenerSettings(t *testing.T) {
	gws, err := Parse([]byte(`{"gateways":[{"name":"edge",
		"settings":{"connectTimeout":"3s","idleConnectionTimeout":"10m","requestHeadersTimeout":"5s","streamIdleTimeout":"1h",
			"maxRequestHeaders":64,"http2":{"connectionWindowBytes":262144,"maxConcurrentStreams":50}},
		"listeners":[{"name":"http","port":80,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := gws[0].Model.Settings
	if *s.ConnectTimeout != 3*time.Second || *s.IdleConnectionTimeout != 10*time.Minute || *s.RequestHeadersTimeout != 5*time.Second ||
		*s.StreamIdleTimeout != time.Hour || *s.MaxRequestHeaders != 64 || *s.ConnectionWindowBytes != 262144 || *s.MaxConcurrentStreams != 50 {
		t.Errorf("%+v", s)
	}
	// Path and header handling stay as they were: unset, the safe defaults.
	if len(s.WithDefaults().Relaxations()) != 0 {
		t.Errorf("relaxed: %v", s.WithDefaults().Relaxations())
	}
}

// A redirect changes only the scheme and port: the host is the route's own
// name, the path kept, so no file can send a visitor to another site.
func TestFileRedirect(t *testing.T) {
	gws, err := Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[
		{"name":"to-https","hostnames":["www.test"],"pathPrefix":"/","redirect":{}},
		{"name":"alt","hostnames":["alt.test"],"pathPrefix":"/","redirect":{"scheme":"https","port":8443,"status":308}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rs := gws[0].Model.Listeners[0].Routes
	if d := rs[0].Redirect; d == nil || d.Scheme != "https" || d.Port != 0 || d.Status != 301 || d.Hostname != "" || d.Path != nil {
		t.Errorf("defaults %+v", d)
	}
	if d := rs[1].Redirect; d == nil || d.Port != 8443 || d.Status != 308 {
		t.Errorf("set %+v", d)
	}
	res, err := envoycfg.Generate(gws[0].Model)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if a := r.GetRedirect(); a != nil {
					got[vh.Domains[0]] = fmt.Sprintf("%s://%s:%d %v", a.GetSchemeRedirect(), a.HostRedirect, a.PortRedirect, a.ResponseCode)
				}
			}
		}
	}
	if got["www.test"] != "https://www.test:0 MOVED_PERMANENTLY" || got["alt.test"] != "https://alt.test:8443 PERMANENT_REDIRECT" {
		t.Errorf("generated %v", got)
	}
	for name, route := range map[string]string{
		"with backend":    `"redirect":{},"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}`,
		"and direct":      `"redirect":{},"directResponse":{"status":503,"contentType":"text/plain"}`,
		"scheme":          `"redirect":{"scheme":"ftp"}`,
		"down to http":    `"redirect":{"scheme":"http","status":307}`,
		"port":            `"redirect":{"port":70000}`,
		"status":          `"redirect":{"status":200}`,
		"host is not set": `"redirect":{"hostname":"evil.test"}`,
		"path is not set": `"redirect":{"path":"/x"}`,
	} {
		if _, err := Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"r","hostnames":["www.test"],"pathPrefix":"/",` + route + `}]}]}]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// On TLS a redirect to HTTPS points at itself or another port of the
	// same host (review L-2): refused, whatever its port.
	for _, rd := range []string{`{}`, `{"port":8443}`} {
		_, err := Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"https","port":443,"tls":{"certificates":[{"certFile":"/c.crt","keyFile":"/c.key"}]},"routes":[{"name":"r","hostnames":["www.test"],"pathPrefix":"/","redirect":` + rd + `}]}]}]}`))
		if err == nil || !strings.Contains(err.Error(), "without TLS") {
			t.Errorf("redirect %s on TLS: %v", rd, err)
		}
	}
}
