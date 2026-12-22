package fileconfig

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func topoDoc(listeners ...string) string {
	return `{"gateways":[{"name":"edge","waf":{"mode":"Block"},"listeners":[` + strings.Join(listeners, ",") + `]}]}`
}

func httpListener(name string, port int, routes ...string) string {
	return fmt.Sprintf(`{"name":%q,"port":%d,"routes":[%s]}`, name, port, strings.Join(routes, ","))
}

func backendAt(name, host string, port int) string {
	return fmt.Sprintf(`"backend":{"name":%q,"endpoints":[{"host":%q,"port":%d}]}`, name, host, port)
}

func joined(rs []Relaxation) string {
	var all []string
	for _, r := range rs {
		all = append(all, r.Where+": "+r.What)
	}
	return strings.Join(all, "\n")
}

// Review4: what the old per-field comparison missed is listed, because
// only what is known not to loosen anything goes without a reason.
func TestRelaxationsTopology(t *testing.T) {
	web := `{"name":"web","hostnames":["www.test"],"pathPrefix":"/",` + backendAt("web", "10.0.0.1", 80) + `}`
	admin := `{"name":"admin","hostnames":["admin.test"],"pathPrefix":"/","access":{"allow":["10.0.0.0/8"]},` + backendAt("adm", "10.0.0.2", 80) + `}`
	tcp := func(name string, port int, host string) string {
		return fmt.Sprintf(`{"name":%q,"port":%d,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":%q,"port":22}]}}}`, name, port, host)
	}
	base := topoDoc(httpListener("http", 80, web, admin), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9"))
	for _, c := range []struct{ name, after, want string }{
		{"H-1 TCP backend changed", topoDoc(httpListener("http", 80, web, admin), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.2")), "edge/ssh: listener changed"},
		{"H-2 ports swapped", topoDoc(httpListener("http", 8080, web, admin), httpListener("alt", 80, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/http: listener changed"},
		{"H-2 listener renamed", topoDoc(httpListener("web", 80, web, admin), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/http: listener removed or renamed"},
		{"M-1 alias on a used backend", topoDoc(httpListener("http", 80, web, admin, `{"name":"alias","hostnames":["alias.test"],"pathPrefix":"/",`+backendAt("adm2", "10.0.0.2", 80)+`}`), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/alias: route added where"},
		{"alias on a TCP backend", topoDoc(httpListener("http", 80, web, admin, `{"name":"alias","hostnames":["alias.test"],"pathPrefix":"/",`+backendAt("j", "10.0.0.9", 22)+`}`), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/alias: route added where"},
		{"wildcard over a name", topoDoc(httpListener("http", 80, web, admin, `{"name":"wild","hostnames":["*.test"],"pathPrefix":"/",`+backendAt("w", "10.0.0.7", 80)+`}`), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/wild: route added where"},
		{"name under a wildcard", topoDoc(httpListener("http", 80, web, admin), httpListener("alt", 8080, web2(), `{"name":"sub","hostnames":["a.alt.test"],"pathPrefix":"/",`+backendAt("s", "10.0.0.8", 80)+`}`), tcp("ssh", 2222, "10.0.0.9")), "edge/sub: route added where"},
		{"path changed", topoDoc(httpListener("http", 80, web, strings.Replace(admin, `"pathPrefix":"/"`, `"pathPrefix":"/x"`, 1)), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/admin: route changed: what it matches"},
		{"backend changed", topoDoc(httpListener("http", 80, web, strings.Replace(admin, "10.0.0.2", "10.0.0.3", 1)), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/admin: route changed: its backends"},
		{"reordered", topoDoc(httpListener("http", 80, admin, web), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9")), "edge/http: routes in another order"},
		{"listener added", topoDoc(httpListener("http", 80, web, admin), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9"), httpListener("new", 9090, `{"name":"n","hostnames":["n.test"],"pathPrefix":"/",`+backendAt("n", "10.0.0.5", 80)+`}`)), "edge/new: listener added"},
	} {
		got := joined(relaxations(t, base, c.after))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", c.name, c.want, got)
		}
	}
	// Known not to loosen anything: none listed.
	stricter := strings.Replace(base, `"waf":{"mode":"Block"}`, `"waf":{"mode":"Block","level":"Strict"}`, 1)
	denied := strings.Replace(base, `"access":{"allow":["10.0.0.0/8"]}`, `"access":{"allow":["10.0.0.0/8"],"deny":["10.6.6.0/24"]}`, 1)
	site := topoDoc(httpListener("http", 80, web, admin, `{"name":"blog","hostnames":["blog.test","*.blog.test"],"pathPrefix":"/","waf":{"mode":"Block"},`+backendAt("blog", "10.0.0.4", 80)+`}`), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9"))
	first := topoDoc(httpListener("http", 80, `{"name":"blog","hostnames":["blog.test"],"pathPrefix":"/",`+backendAt("blog", "10.0.0.4", 80)+`}`, web, admin), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9"))
	refuse := topoDoc(httpListener("http", 80, web, admin, `{"name":"no-git","pathPrefix":"/.git","directResponse":{"status":404,"contentType":"text/plain","body":"no"}}`), httpListener("alt", 8080, web2()), tcp("ssh", 2222, "10.0.0.9"))
	for name, after := range map[string]string{"same": base, "stricter": stricter, "deny added": denied, "site of its own": site, "site first in the file": first, "refusing route": refuse} {
		if got := relaxations(t, base, after); len(got) != 0 {
			t.Errorf("%s: %s", name, joined(got))
		}
	}
}

func web2() string {
	return `{"name":"web2","hostnames":["*.alt.test"],"pathPrefix":"/",` + backendAt("web2", "10.0.0.10", 80) + `}`
}

// Review4 H-4 and M-2: the cost is linear in routes and names.
func TestRelaxationsTopologyCost(t *testing.T) {
	var routes, more []string
	for i := 0; i < 150; i++ {
		var hosts []string
		for j := 0; j < 64; j++ {
			hosts = append(hosts, fmt.Sprintf(`"h%d-%d.example.test"`, i, j))
		}
		r := fmt.Sprintf(`{"name":"r%d","hostnames":[%s],"pathPrefix":"/",%s}`, i, strings.Join(hosts[:64], ","), backendAt(fmt.Sprintf("b%d", i), fmt.Sprintf("10.1.%d.%d", i/250, i%250+1), 80))
		routes = append(routes, r)
		n := fmt.Sprintf(`{"name":"n%d","hostnames":[%s],"pathPrefix":"/",%s}`, i, strings.ReplaceAll(strings.Join(hosts[:64], ","), "example.test", "other.test"), backendAt(fmt.Sprintf("c%d", i), fmt.Sprintf("10.2.%d.%d", i/250, i%250+1), 80))
		more = append(more, n)
	}
	before := topoDoc(httpListener("http", 80, routes...))
	after := topoDoc(httpListener("http", 80, append(routes, more...)...))
	start := time.Now()
	if got := relaxations(t, before, after); len(got) != 0 {
		t.Fatalf("own sites listed: %d, first %+v", len(got), got[0])
	}
	if got := relaxations(t, after, after); len(got) != 0 {
		t.Fatalf("unchanged: %d", len(got))
	}
	if d := time.Since(start); d > 5*timeScale*time.Second {
		t.Errorf("took %v", d)
	}
}

// Review5: what the allowlist let through.
func TestRelaxationsReview5(t *testing.T) {
	admin := `{"name":"admin","hostnames":["admin.test"],"pathPrefix":"/","access":{"allow":["10.0.0.0/8"]},` + backendAt("adm", "10.0.0.2", 80) + `}`
	deny := `{"name":"no-admin","hostnames":["www.test"],"pathPrefix":"/admin","directResponse":{"status":403,"contentType":"text/plain","body":"no"}}`
	www := `{"name":"www","hostnames":["www.test"],"pathPrefix":"/",` + backendAt("www", "2001:db8::5", 80) + `}`
	gw := func(name string, listeners ...string) string {
		return fmt.Sprintf(`{"name":%q,"waf":{"mode":"Block"},"listeners":[%s]}`, name, strings.Join(listeners, ","))
	}
	doc := func(gws ...string) string { return `{"gateways":[` + strings.Join(gws, ",") + `]}` }
	base := doc(gw("edge", httpListener("http", 80, admin, deny, www), httpListener("alt", 8080)))
	site := func(host string, port int) string {
		return `{"name":"new","hostnames":["new.test"],"pathPrefix":"/",` + backendAt("n", host, port) + `}`
	}
	for _, c := range []struct{ name, after, want string }{
		{"H-1 gateway added with TCP forwarding", doc(gw("edge", httpListener("http", 80, admin, deny, www), httpListener("alt", 8080)), gw("other", `{"name":"t","port":9000,"tcp":{"name":"t","backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}}`)), "other: gateway added"},
		{"H-2 refusing route moved", doc(gw("edge", httpListener("http", 80, admin, www), httpListener("alt", 8080, deny))), "edge/no-admin: route moved from listener http"},
		{"H-2 protected route moved to a new backend", doc(gw("edge", httpListener("http", 80, deny, www), httpListener("alt", 8080, strings.Replace(admin, "10.0.0.2", "10.0.0.99", 1)))), "edge/admin: route moved from listener http"},
		{"H-4 IPv4-mapped address", doc(gw("edge", httpListener("http", 80, admin, deny, www, site("::ffff:10.0.0.2", 80)), httpListener("alt", 8080))), "edge/new: route added where"},
		{"H-4 IPv6 written otherwise", doc(gw("edge", httpListener("http", 80, admin, deny, www, site("2001:db8:0:0::5", 80)), httpListener("alt", 8080))), "edge/new: route added where"},
		{"H-4 backend of another gateway", doc(gw("edge", httpListener("http", 80, admin, deny, www), httpListener("alt", 8080)), gw("b", httpListener("x", 81))), "b: gateway added"},
		{"H-5 new name under a * route", strings.Replace(base, `"hostnames":["admin.test"]`, `"hostnames":["*"]`, 1), ""},
		{"H-5 new * route", doc(gw("edge", httpListener("http", 80, admin, deny, www, `{"name":"all","hostnames":["*"],"pathPrefix":"/",`+backendAt("all", "10.0.0.98", 80)+`}`), httpListener("alt", 8080))), "edge/all: route added where"},
		{"M-1 backend by name", doc(gw("edge", httpListener("http", 80, admin, deny, www, site("adm.internal", 80)), httpListener("alt", 8080))), "edge/new: route added where"},
	} {
		if c.want == "" {
			continue
		}
		got := joined(relaxations(t, base, c.after))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", c.name, c.want, got)
		}
	}
	// H-4 across gateways: a site of its own on one gateway to another's backend.
	two := doc(gw("edge", httpListener("http", 80, admin, deny, www)), gw("b", httpListener("x", 81)))
	moved := doc(gw("edge", httpListener("http", 80, admin, deny, www)), gw("b", httpListener("x", 81, site("10.0.0.2", 80))))
	if got := joined(relaxations(t, two, moved)); !strings.Contains(got, "b/new: route added where") {
		t.Errorf("H-4 across gateways: %s", got)
	}
	// H-5: a new name where a * route takes every host.
	star := strings.Replace(base, `"hostnames":["admin.test"]`, `"hostnames":["*"]`, 1)
	starNew := strings.Replace(star, `]},{"name":"alt"`, `,`+site("10.0.0.97", 80)+`]},{"name":"alt"`, 1)
	if got := joined(relaxations(t, star, starNew)); !strings.Contains(got, "edge/new: route added where") {
		t.Errorf("H-5 under *: %s", got)
	}
	// H-3: deny on two layers, either removed.
	layered := func(gwDeny, routeDeny string) string {
		r := `{"name":"web","hostnames":["www.test"],"pathPrefix":"/","access":{"deny":[` + routeDeny + `]},` + backendAt("web", "10.0.0.1", 80) + `}`
		return `{"gateways":[{"name":"edge","access":{"deny":[` + gwDeny + `]},"listeners":[` + httpListener("http", 80, r) + `]}]}`
	}
	full := layered(`"192.0.2.0/24"`, `"198.51.100.0/24"`)
	for name, after := range map[string]string{"gateway entry": layered(`"192.0.2.1/32"`, `"198.51.100.0/24"`), "route entry": layered(`"192.0.2.0/24"`, `"198.51.100.1/32"`)} {
		if got := joined(relaxations(t, full, after)); !strings.Contains(got, "deny entries removed") {
			t.Errorf("H-3 %s: %s", name, got)
		}
	}
	// L-2: names in another order are the same route.
	re := strings.Replace(base, `"hostnames":["admin.test"]`, `"hostnames":["admin.test","b.test"]`, 1)
	reo := strings.Replace(base, `"hostnames":["admin.test"]`, `"hostnames":["b.test","admin.test"]`, 1)
	if got := relaxations(t, re, reo); len(got) != 0 {
		t.Errorf("L-2: %s", joined(got))
	}
}

// Review5 H-6: many listeners sharing a large backend.
func TestRelaxationsSharedBackendCost(t *testing.T) {
	var eps []string
	for i := 0; i < 1024; i++ {
		eps = append(eps, fmt.Sprintf(`{"host":"10.3.%d.%d","port":80}`, i/250, i%250+1))
	}
	be := `"backend":{"name":"big","endpoints":[` + strings.Join(eps, ",") + `]}`
	var ls []string
	for l := 0; l < 64; l++ {
		var rs []string
		for r := 0; r < 8; r++ {
			rs = append(rs, fmt.Sprintf(`{"name":"r%d-%d","pathPrefix":"/p%d",%s}`, l, r, r, be))
		}
		ls = append(ls, httpListener(fmt.Sprintf("l%d", l), 10000+l, rs...))
	}
	doc := topoDoc(ls...)
	b, err := Parse([]byte(doc))
	if err != nil {
		t.Skipf("over the file's limits: %v", err)
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	if got := Relaxations(b, b); len(got) != 0 {
		t.Fatalf("unchanged: %s", joined(got))
	}
	d := time.Since(start)
	runtime.ReadMemStats(&m1)
	// Was 2.1 s and 1.1 GiB allocated.
	if mib := (m1.TotalAlloc - m0.TotalAlloc) >> 20; d > 2*timeScale*time.Second || mib > 200 {
		t.Errorf("took %v, %d MiB allocated", d, mib)
	}
	t.Logf("%v, %d MiB", d, (m1.TotalAlloc-m0.TotalAlloc)>>20)
}

// Review6.
func TestRelaxationsReview6(t *testing.T) {
	web := `{"name":"web","hostnames":["www.test"],"pathPrefix":"/","access":{"allow":["10.0.0.0/8"]},` + backendAt("web", "10.0.0.1", 80) + `}`
	blog := `{"name":"blog","hostnames":["blog.test"],"pathPrefix":"/",` + backendAt("blog", "10.0.0.4", 80) + `}`
	gwWith := func(extra string, routes ...string) string {
		return `{"gateways":[{"name":"edge"` + extra + `,"listeners":[` + httpListener("http", 80, routes...) + `]}]}`
	}
	gw := func(extra string) string { return gwWith(extra, web) }
	// H-1: a proxy no longer trusted, wholly or in part.
	for name, after := range map[string]string{"removed": gw(""), "narrowed": gw(`,"trustedProxies":["10.9.1.0/24"]`)} {
		if got := joined(relaxations(t, gw(`,"trustedProxies":["10.9.0.0/16"]`), after)); !strings.Contains(got, "trusted proxies removed") {
			t.Errorf("H-1 %s: %s", name, got)
		}
	}
	// L-4: a gateway layer looser than the defaults does not make a site
	// of its own need a reason.
	loose := `,"waf":{"mode":"Block","excludedRules":[920350]}`
	before, after := gwWith(loose, web), gwWith(loose, web, blog)
	if got := relaxations(t, before, after); len(got) != 0 {
		t.Errorf("L-4: %s", joined(got))
	}
}

// Review6 H-2: a large deny list compared in linear time.
func TestRelaxationsDenyListCost(t *testing.T) {
	var deny []string
	for i := 0; i < 4096; i++ {
		deny = append(deny, fmt.Sprintf(`"10.%d.%d.0/24"`, i/256, i%256))
	}
	doc := func(list []string) string {
		return `{"gateways":[{"name":"edge","access":{"deny":[` + strings.Join(list, ",") + `]},"listeners":[` + httpListener("http", 80, `{"name":"web","pathPrefix":"/",`+backendAt("web", "10.200.0.1", 80)+`}`) + `]}]}`
	}
	start := time.Now()
	got := relaxations(t, doc(deny), doc(deny[1:]))
	if !strings.Contains(joined(got), "deny entries removed: 10.0.0.0/24") {
		t.Errorf("not listed: %s", joined(got))
	}
	if d := time.Since(start); d > timeScale*time.Second {
		t.Errorf("took %v", d)
	}
}

// Review6 H-3: routes sharing a large CA.
func TestRelaxationsSharedCACost(t *testing.T) {
	ca := []byte(strings.Repeat("x", 256<<10))
	var rs []envoycfg.Route
	for i := 0; i < 10000; i++ {
		rs = append(rs, envoycfg.Route{Name: fmt.Sprintf("r%d", i), Hostnames: []string{fmt.Sprintf("h%d.test", i)}, PathPrefix: "/",
			Backend: envoycfg.Backend{Name: "api", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 443}}, TLS: &envoycfg.UpstreamTLS{ServerName: "api.internal", CAPEM: ca}}})
	}
	g := Gateway{Model: envoycfg.Gateway{Name: "edge", Listeners: []envoycfg.Listener{{Name: "http", Port: 80, Routes: rs}}}}
	other := []byte(strings.Repeat("y", 256<<10))
	renewed := Gateway{Model: g.Model}
	renewed.Model.Listeners = []envoycfg.Listener{{Name: "http", Port: 80, Routes: slices.Clone(rs)}}
	for i := range renewed.Model.Listeners[0].Routes {
		t := *rs[i].Backend.TLS
		t.CAPEM = other
		renewed.Model.Listeners[0].Routes[i].Backend.TLS = &t
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	if got := Relaxations([]Gateway{g}, []Gateway{g}); len(got) != 0 {
		t.Fatalf("unchanged: %d", len(got))
	}
	if got := Relaxations([]Gateway{g}, []Gateway{renewed}); len(got) != 10000 {
		t.Errorf("CA replaced: %d listed", len(got))
	}
	d := time.Since(start)
	runtime.ReadMemStats(&m1)
	// Was 2 s and 13.7 GiB for the first alone.
	if mib := (m1.TotalAlloc - m0.TotalAlloc) >> 20; d > 2*timeScale*time.Second || mib > 500 {
		t.Errorf("took %v, %d MiB allocated", d, mib)
	}
	t.Logf("%v, %d MiB", d, (m1.TotalAlloc-m0.TotalAlloc)>>20)
}

// Review7 H-1, H-2: the gateway's own layers are compared even when every
// route sets the field itself, so a new route taking them is not missed.
func TestRelaxationsGatewayLayer(t *testing.T) {
	web := `{"name":"web","hostnames":["www.test"],"pathPrefix":"/","waf":{"level":"Balanced","semantic":"Record","rawScan":"Semantic","inspectBodyBytes":1048576,"excludedRules":[942100]},"access":{"allow":["10.0.0.0/8"],"deny":["203.0.113.0/24"]},` + backendAt("web", "10.0.0.1", 80) + `}`
	blog := `{"name":"blog","hostnames":["blog.test"],"pathPrefix":"/",` + backendAt("blog", "10.0.0.4", 80) + `}`
	doc := func(waf, access string, routes ...string) string {
		return `{"gateways":[{"name":"edge","waf":{"mode":"Block"` + waf + `},"access":{"allow":["10.0.0.0/8"]` + access + `},"listeners":[` + httpListener("http", 80, routes...) + `]}]}`
	}
	base := doc("", `,"deny":["203.0.113.0/24"]`, web)
	for name, c := range map[string]struct{ after, want string }{
		"level":         {doc(`,"level":"Relaxed"`, `,"deny":["203.0.113.0/24"]`, web, blog), "gateway WAF level"},
		"semantic off":  {doc(`,"semantic":"Off","rawScan":"Off"`, `,"deny":["203.0.113.0/24"]`, web, blog), "gateway WAF semantic"},
		"inspect 1":     {doc(`,"inspectBodyBytes":1`, `,"deny":["203.0.113.0/24"]`, web, blog), "gateway WAF inspectBodyBytes"},
		"excluded rule": {doc(`,"excludedRules":[942100]`, `,"deny":["203.0.113.0/24"]`, web, blog), "gateway WAF excludedRules"},
		"deny removed":  {doc("", "", web, blog), "edge: access deny entries removed: 203.0.113.0/24"},
	} {
		if got := joined(relaxations(t, base, c.after)); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	// Two steps: the layer loosened first, the site added after.
	loose := doc(`,"level":"Relaxed"`, `,"deny":["203.0.113.0/24"]`, web)
	if got := joined(relaxations(t, base, loose)); !strings.Contains(got, "gateway WAF level") {
		t.Errorf("step 1: %s", got)
	}
	allowGone := `{"gateways":[{"name":"edge","waf":{"mode":"Block"},"access":{"deny":["203.0.113.0/24"]},"listeners":[` + httpListener("http", 80, web, blog) + `]}]}`
	if got := joined(relaxations(t, base, allowGone)); !strings.Contains(got, "gateway access allow") {
		t.Errorf("allow removed: %s", got)
	}
}

// Review7 H-3: a route policy each and a long gateway deny list.
func TestRelaxationsRoutePoliciesCost(t *testing.T) {
	var deny []string
	for i := 0; i < 4096; i++ {
		deny = append(deny, fmt.Sprintf(`"10.%d.%d.0/24"`, i/256, i%256))
	}
	var routes []string
	for i := 0; i < 10000; i++ {
		routes = append(routes, fmt.Sprintf(`{"name":"r%d","hostnames":["h%d.test"],"pathPrefix":"/","access":{"deny":["11.%d.%d.0/24"]},%s}`, i, i, i/256, i%256, backendAt("b", "10.200.0.1", 80)))
	}
	doc := func(d []string) string {
		return `{"gateways":[{"name":"edge","access":{"deny":[` + strings.Join(d, ",") + `]},"listeners":[` + httpListener("http", 80, routes...) + `]}]}`
	}
	b, err := Parse([]byte(doc(deny)))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse([]byte(doc(deny[1:])))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got := joined(Relaxations(b, a)); !strings.Contains(got, "deny entries removed: 10.0.0.0/24") {
		t.Errorf("not listed: %s", got)
	}
	// Was 1.3 s, most of it each route looking at every policy.
	if d := time.Since(start); d > timeScale*time.Second/2 {
		t.Errorf("took %v", d)
	}
}
