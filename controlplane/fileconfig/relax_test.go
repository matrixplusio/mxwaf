package fileconfig

import (
	"fmt"
	"strings"
	"testing"
)

func relaxDoc(gateway, route string) string {
	return `{"gateways":[{"name":"edge"` + gateway + `,"listeners":[
		{"name":"http","port":80,"routes":[{"name":"web","pathPrefix":"/"` + route + `,
			"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
}

func relaxations(t *testing.T, before, after string) []Relaxation {
	t.Helper()
	b, err := Parse([]byte(before))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse([]byte(after))
	if err != nil {
		t.Fatal(err)
	}
	return Relaxations(b, a)
}

func TestRelaxations(t *testing.T) {
	block := `,"waf":{"mode":"Block","level":"Strict"}`
	for _, c := range []struct {
		name          string
		before, after string
		want          string // "" for none
	}{
		{"same", relaxDoc(block, ""), relaxDoc(block, ""), ""},
		{"stricter", relaxDoc("", ""), relaxDoc(block, ""), ""},
		{"mode lowered", relaxDoc(block, ""), relaxDoc(`,"waf":{"mode":"Observe","level":"Strict"}`, ""), "WAF mode"},
		{"route off", relaxDoc(block, ""), relaxDoc(block, `,"waf":{"mode":"Off"}`), "WAF mode"},
		{"rule excluded", relaxDoc(block, ""), relaxDoc(block, `,"waf":{"excludedRules":[942100]}`), "edge/web"},
		{"trusted proxy", relaxDoc("", ""), relaxDoc(`,"trustedProxies":["10.0.0.0/8"]`, ""), "trusted proxies"},
		{"trusted proxy narrower (review6 H-1)", relaxDoc(`,"trustedProxies":["10.0.0.0/8"]`, ""), relaxDoc(`,"trustedProxies":["10.1.0.0/16"]`, ""), "trusted proxies removed"},
		{"proxy protocol", relaxDoc("", ""), relaxDoc(`,"proxyProtocol":{"from":["10.1.0.0/16"]}`, ""), "PROXY protocol"},
		{"allow widened", relaxDoc("", `,"access":{"allow":["10.0.0.0/8"]}`), relaxDoc("", `,"access":{"allow":["10.0.0.0/8","192.0.2.0/24"]}`), "access allow"},
		{"allow dropped", relaxDoc("", `,"access":{"allow":["10.0.0.0/8"]}`), relaxDoc("", ""), "access allow"},
		{"deny removed", relaxDoc("", `,"access":{"deny":["192.0.2.0/24"]}`), relaxDoc("", ""), "deny entries removed"},
		{"loopback backends", relaxDoc("", ""), relaxDoc(`,"allowLoopbackBackends":true`, ""), "own host"},
		{"http10", relaxDoc("", ""), relaxDoc(`,"http":{"http10":true}`, ""), "HTTP/1.0"},
		{"path handling", relaxDoc("", ""), relaxDoc(`,"settings":{"mergeSlashes":"Off"}`, ""), "path or header"},
		// Listener parameters: tighter needs nothing, wider is named, and
		// clearing one set below the default widens it back (user 2026-12-21).
		{"timeouts tightened", relaxDoc("", ""), relaxDoc(`,"settings":{"requestHeadersTimeout":"5s","streamIdleTimeout":"1m","connectTimeout":"3s","idleConnectionTimeout":"30s","maxRequestHeaders":64,"http2":{"connectionWindowBytes":262144,"maxConcurrentStreams":50}}`, ""), ""},
		{"default written out", relaxDoc("", ""), relaxDoc(`,"settings":{"streamIdleTimeout":"5m","maxRequestHeaders":100}`, ""), ""},
		{"stream idle longer", relaxDoc("", ""), relaxDoc(`,"settings":{"streamIdleTimeout":"1h"}`, ""), "streamIdleTimeout longer: 5m0s → 1h0m0s"},
		{"header timeout longer", relaxDoc("", ""), relaxDoc(`,"settings":{"requestHeadersTimeout":"30s"}`, ""), "requestHeadersTimeout longer"},
		{"connect timeout longer", relaxDoc("", ""), relaxDoc(`,"settings":{"connectTimeout":"75s"}`, ""), "connectTimeout longer"},
		{"more headers", relaxDoc("", ""), relaxDoc(`,"settings":{"maxRequestHeaders":200}`, ""), "maxRequestHeaders larger"},
		{"cleared back to wider", relaxDoc(`,"settings":{"http2":{"maxConcurrentStreams":10}}`, ""), relaxDoc("", ""), "http2.maxConcurrentStreams larger: 10 → 100"},
		{"window back up", relaxDoc(`,"settings":{"http2":{"connectionWindowBytes":65536}}`, ""), relaxDoc(`,"settings":{"http2":{"connectionWindowBytes":131072}}`, ""), "http2.connectionWindowBytes larger"},
		// Where the sites are is shown, never served: no reason asked.
		{"location set", relaxDoc("", ""), relaxDoc(`,"location":{"name":"香港","country":"HK","lat":22.3193,"lon":114.1694}`, ""), ""},
		{"location cleared", relaxDoc(`,"location":{"name":"香港","lat":22.3,"lon":114.2}`, ""), relaxDoc("", ""), ""},
		{"idle tightened from set", relaxDoc(`,"settings":{"idleConnectionTimeout":"10m"}`, ""), relaxDoc(`,"settings":{"idleConnectionTimeout":"2m"}`, ""), ""},
	} {
		got := relaxations(t, c.before, c.after)
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", c.name, got)
			}
			continue
		}
		var all []string
		for _, r := range got {
			all = append(all, r.Where+": "+r.What)
		}
		if !strings.Contains(strings.Join(all, "\n"), c.want) {
			t.Errorf("%s: want %q in %q", c.name, c.want, all)
		}
	}
}

func TestRelaxationsNewRouteAndTCP(t *testing.T) {
	before := relaxDoc(`,"waf":{"mode":"Block"}`, "")
	after := `{"gateways":[{"name":"edge","waf":{"mode":"Block"},"listeners":[
		{"name":"http","port":80,"routes":[
			{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}},
			{"name":"admin","pathPrefix":"/admin","waf":{"mode":"Off"},"backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}]},
		{"name":"ssh","port":2222,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":22}]}}}]}]}`
	got := relaxations(t, before, after)
	var all []string
	for _, r := range got {
		all = append(all, r.Where+": "+r.What)
	}
	s := strings.Join(all, "\n")
	for _, want := range []string{"edge/admin: new route, WAF mode: block → off", "edge/ssh: listener added"} {
		if !strings.Contains(s, want) {
			t.Errorf("want %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "edge/web") {
		t.Errorf("unchanged route listed:\n%s", s)
	}
}

func TestRelaxationsBackendTLS(t *testing.T) {
	tlsRoute := func(tls string) string {
		return `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"api","pathPrefix":"/",
			"backend":{"name":"api","endpoints":[{"host":"api.internal","port":443}]` + tls + `}}]}]}]}`
	}
	sys := `,"tls":{"serverName":"api.internal","caFile":"/etc/mxwaf/certs/ca.pem"}`
	if got := relaxations(t, tlsRoute(sys), tlsRoute("")); len(got) != 1 || !strings.Contains(got[0].What, "certificate checks") {
		t.Errorf("TLS dropped: %+v", got)
	}
	if got := relaxations(t, tlsRoute(sys), tlsRoute(sys)); len(got) != 0 {
		t.Errorf("unchanged: %+v", got)
	}
}

// Review3: takeovers are judged without mirroring the gateway's order, so
// none of these slips through on how paths or hosts rank.
func TestRelaxationsTakeoverShapes(t *testing.T) {
	doc := func(routes ...string) string {
		return `{"gateways":[{"name":"edge","waf":{"mode":"Observe"},"listeners":[{"name":"http","port":80,"routes":[` + strings.Join(routes, ",") + `]}]}]}`
	}
	be := `"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}`
	site := `{"name":"site","pathPrefix":"/","access":{"allow":["10.0.0.0/8"]},` + be + `}`
	api := `{"name":"api","pathPrefix":"/api",` + be + `}`
	admin := `{"name":"admin","hostnames":["*.example.com"],"pathPrefix":"/admin","waf":{"mode":"Block"},` + be + `}`
	mixed := `{"name":"admin","hostnames":["example.com","*.example.com"],"pathPrefix":"/admin","waf":{"mode":"Block"},` + be + `}`
	for name, c := range map[string]struct{ before, after, want string }{
		"segment, not string, prefix": {doc(site, api), doc(`{"name":"docs","pathPrefix":"/api-docs",`+be+`}`, site, api), "route added where"},
		"longer wildcard":             {doc(admin), doc(`{"name":"corp","hostnames":["*.corp.example.com"],"pathPrefix":"/",`+be+`}`, admin), "route added where"},
		"mixed host list":             {doc(mixed), doc(`{"name":"shop","hostnames":["shop.example.com"],"pathPrefix":"/",`+be+`}`, mixed), "route added where"},
		"inserted first in the file":  {doc(admin), doc(`{"name":"first","hostnames":["*.example.com"],"pathPrefix":"/admin","method":"GET",`+be+`}`, admin), "route added where"},
	} {
		got := relaxations(t, c.before, c.after)
		if len(got) == 0 || !strings.Contains(fmt.Sprint(got), c.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Without hostnames a route may take any host's requests: listed. One
	// that refuses takes nothing; a site of its own, on names and a backend
	// no other route has, is not listed either.
	own := `{"name":"own","pathPrefix":"/own","backend":{"name":"own","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	if got := relaxations(t, doc(api), doc(own, api)); len(got) != 1 || !strings.Contains(got[0].What, "route added where") {
		t.Errorf("route for any host: %+v", got)
	}
	deny := `{"name":"deny","pathPrefix":"/admin/.git","directResponse":{"status":403,"contentType":"text/plain","body":"no"}}`
	if got := relaxations(t, doc(admin), doc(deny, admin)); len(got) != 0 {
		t.Errorf("refusing route: %+v", got)
	}
	// A redirect to HTTPS reaches no backend: added, it gives nobody more.
	// Turning a forwarding route into one changes what it does: listed.
	redirect := `{"name":"deny","hostnames":["admin.test"],"pathPrefix":"/","redirect":{}}`
	if got := relaxations(t, doc(admin), doc(redirect, admin)); len(got) != 0 {
		t.Errorf("redirecting route: %+v", got)
	}
	if got := relaxations(t, doc(own, api), doc(strings.Replace(own, `"backend":{"name":"own","endpoints":[{"host":"10.0.0.2","port":80}]}`, `"redirect":{}`, 1), api)); len(got) != 1 {
		t.Errorf("forwarding route turned into a redirect: %+v", got)
	}
	// A Block route turned into a redirect is not also a weaker WAF: the
	// redirect guards nothing (only the change itself is listed).
	blocked := `{"name":"shop","hostnames":["shop.test"],"pathPrefix":"/","waf":{"mode":"Block"},"access":{"allow":["10.0.0.0/8"]},"backend":{"name":"shop","endpoints":[{"host":"10.0.0.4","port":80}]}}`
	moved := `{"name":"shop","hostnames":["shop.test"],"pathPrefix":"/","redirect":{}}`
	if got := relaxations(t, doc(blocked, api), doc(moved, api)); len(got) != 1 || strings.Contains(got[0].What, "WAF") || strings.Contains(got[0].What, "access") {
		t.Errorf("Block route turned into a redirect: %+v", got)
	}
	site2 := `{"name":"blog","hostnames":["blog.test","*.blog.test"],"pathPrefix":"/","backend":{"name":"blog","endpoints":[{"host":"10.0.0.3","port":80}]}}`
	if got := relaxations(t, doc(admin), doc(site2, admin)); len(got) != 0 {
		t.Errorf("site of its own: %+v", got)
	}
}

// Review3 H-4: a check staged on a backend weighted 0 is listed, and so is
// moving traffic onto it.
func TestRelaxationsStagedBackend(t *testing.T) {
	tlsb := func(name, ca string, w int) string {
		return fmt.Sprintf(`{"name":"%s","weight":%d,"endpoints":[{"host":"api.internal","port":443}],"tls":{"serverName":"api.internal","caFile":"%s"}}`, name, w, ca)
	}
	r := func(bs ...string) string {
		return `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"api","pathPrefix":"/api","backends":[` + strings.Join(bs, ",") + `]}]}]}]}`
	}
	a, b := "/etc/mxwaf/certs/a.pem", "/etc/mxwaf/certs/b.pem"
	if got := relaxations(t, r(tlsb("x", a, 1), tlsb("y", a, 0)), r(tlsb("x", a, 1), tlsb("y", b, 0))); len(got) != 1 {
		t.Errorf("staged: %+v", got)
	}
	if got := relaxations(t, r(tlsb("x", a, 1), tlsb("y", b, 0)), r(tlsb("x", a, 0), tlsb("y", b, 1))); len(got) != 1 {
		t.Errorf("shifted: %+v", got)
	}
	if got := relaxations(t, r(tlsb("x", a, 1)), r(tlsb("renamed", b, 1))); len(got) != 1 {
		t.Errorf("renamed with another CA: %+v", got)
	}
}

func TestLocation(t *testing.T) {
	gws, err := Parse([]byte(relaxDoc(`,"location":{"name":"香港","country":"HK","lat":22.3193,"lon":114.1694}`, "")))
	if err != nil {
		t.Fatal(err)
	}
	if l := gws[0].Location; l == nil || l.Name != "香港" || l.Lat != 22.3193 || !gws[0].Model.Welcome {
		t.Errorf("%+v", gws[0])
	}
	for _, bad := range []string{
		`,"location":{"name":"x","lat":91,"lon":0}`,
		`,"location":{"name":"","lat":0,"lon":0}`,
		`,"location":{"name":"x","lat":0,"lon":0,"city":"y"}`,
	} {
		if _, err := Parse([]byte(relaxDoc(bad, ""))); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
