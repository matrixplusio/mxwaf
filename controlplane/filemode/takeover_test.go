package filemode

import (
	"context"
	"strings"
	"testing"
	"time"
)

func writeDoc(t *testing.T, r *Runner, doc string) {
	t.Helper()
	_, base, _ := r.Read()
	if _, err := r.Write(context.Background(), []byte(doc), base, true); err != nil {
		t.Fatalf("base write: %v", err)
	}
}

// Review2 N-1 and L-N1: what takes over a protected route's requests is
// listed, and what does not loosen anything is not.
func TestRelaxationsTakeovers(t *testing.T) {
	r, _ := uploader(t)
	ctx := context.Background()
	ca, _ := pemPair(t, time.Now().Add(time.Hour), nil)
	u, err := r.PutCA(ctx, "internal", ca, false)
	if err != nil {
		t.Fatal(err)
	}
	gw := func(loop bool, routes, tcp string) string {
		l := ""
		if loop {
			l = `"allowLoopbackBackends":true,`
		}
		return `{"gateways":[{"name":"edge",` + l + `"waf":{"mode":"Observe"},"listeners":[{"name":"http","port":8080,"routes":[` + routes + `]}` + tcp + `]}]}`
	}
	admin := `{"name":"admin","pathPrefix":"/admin","waf":{"mode":"Block"},"access":{"allow":["10.0.0.0/8"]},"backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	web := `{"name":"web","pathPrefix":"/","waf":{"mode":"Off"},"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}`
	deny := `{"name":"deny-actuator","pathPrefix":"/actuator","directResponse":{"status":403,"contentType":"text/plain","body":"no"}}`
	denyToBackend := `{"name":"deny-actuator","pathPrefix":"/actuator","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}`
	dupX := `{"name":"dup-a","hostnames":["a.test"],"pathPrefix":"/","headers":[{"name":"x-a","value":"1"}],"waf":{"mode":"Block"},"access":{"allow":["10.0.0.0/8"]},"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}`
	dupY := `{"name":"dup-b","hostnames":["a.test"],"pathPrefix":"/","headers":[{"name":"x-b","value":"1"}],"waf":{"mode":"Off"},"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}`
	api := func(w1, w2 string) string {
		return `{"name":"api","pathPrefix":"/api","headers":[{"name":"x-env","value":"prod"}],"query":[{"name":"v","value":"1"}],"backends":[
		{"name":"api-tls","weight":` + w1 + `,"endpoints":[{"host":"api.internal","port":443}],"tls":{"serverName":"api.internal","caFile":"` + u.File + `"}},
		{"name":"api-plain","weight":` + w2 + `,"endpoints":[{"host":"api.internal","port":80}]}]}`
	}
	tcp := func(host string) string {
		return `,{"name":"ssh","port":2222,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":"` + host + `","port":22}]}}}`
	}
	expect := func(name, doc, want string) {
		t.Helper()
		rs, err := r.CheckFile(ctx, []byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var all []string
		for _, x := range rs {
			all = append(all, x.Where+": "+x.What)
		}
		got := strings.Join(all, " | ")
		if want == "" && len(rs) != 0 || want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: want %q, got %s", name, want, got)
		}
	}
	baseRoutes := strings.Join([]string{admin, deny, dupX, dupY, api("1", "0"), web}, ",")
	base := gw(true, baseRoutes, tcp("10.0.0.9"))
	writeDoc(t, r, base)

	expect("no-op (same doc)", base, "")
	newShadow := `{"name":"admin-api","pathPrefix":"/admin/api","backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	expect("add more-specific route under protected path", gw(true, newShadow+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	newExact := `{"name":"admin-exact","pathExact":"/admin","backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	expect("add exact route on protected path", gw(true, newExact+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	newHdr := `{"name":"admin-hdr","pathPrefix":"/admin","method":"GET","backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	expect("add same path + method (more specific)", gw(true, newHdr+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	swapped := strings.Join([]string{admin, deny, dupY, dupX, api("1", "0"), web}, ",")
	expect("swap order of equally specific routes", gw(true, swapped, tcp("10.0.0.9")), "routes in another order in the file")
	d2b := strings.Join([]string{admin, denyToBackend, dupX, dupY, api("1", "0"), web}, ",")
	expect("directResponse 403 -> forward to backend", gw(true, d2b, tcp("10.0.0.9")), "route changed")
	wshift := strings.Join([]string{admin, deny, dupX, dupY, api("0", "1"), web}, ",")
	expect("split weight shift TLS -> plaintext", gw(true, wshift, tcp("10.0.0.9")), "route changed")
	expect("existing TCP route -> 127.0.0.1:22", gw(true, baseRoutes, tcp("127.0.0.1")), "own host")
	expect("existing TCP route -> x.localhost", gw(true, baseRoutes, tcp("x.localhost")), "own host")
	loopName := func(h string) string {
		return `{"name":"loop","pathPrefix":"/loop","backend":{"name":"loop","endpoints":[{"host":"` + h + `","port":6379}]}}`
	}
	for _, h := range []string{"127.0.0.1", "localhost", "localhost.", "redis.localhost", "::1", "::ffff:127.0.0.2"} {
		expect("new HTTP route to "+h, gw(true, loopName(h)+","+baseRoutes, tcp("10.0.0.9")), "own host")
	}
	// A new name on a backend another route uses is not a site of its own.
	other := `{"name":"other","hostnames":["other.test"],"pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}`
	expect("new route on another host", gw(true, other+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	elsewhere := `,{"name":"alt","port":8081,"routes":[{"name":"alt","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}`
	expect("new route on another listener", gw(true, baseRoutes, elsewhere+tcp("10.0.0.9")), "listener added")
	ownSite := `{"name":"blog","hostnames":["blog.test"],"pathPrefix":"/","waf":{"mode":"Block"},"backend":{"name":"blog","endpoints":[{"host":"10.0.0.50","port":80}]}}`
	// The listener has a route for any host: the new name may still be
	// served by it before, so even this is listed there.
	expect("new site where a route takes any host", gw(true, ownSite+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	same := `{"name":"admin-v2","pathPrefix":"/admin/v2","waf":{"mode":"Block"},"access":{"allow":["10.0.0.0/8"]},"backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	expect("new route protected alike", gw(true, same+","+baseRoutes, tcp("10.0.0.9")), "route added where")
	// One that answers itself takes nothing on.
	refuse := `{"name":"deny-env","pathPrefix":"/.env","directResponse":{"status":403,"contentType":"text/plain","body":"no"}}`
	expect("new refusing route", gw(true, refuse+","+baseRoutes, tcp("10.0.0.9")), "")
	adminNoACL := `{"name":"admin","pathPrefix":"/admin","waf":{"mode":"Block"},"backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}}`
	expect("control: drop allow list on same route", gw(true, strings.Replace(baseRoutes, admin, adminNoACL, 1), tcp("10.0.0.9")), "access")
	expect("control: delete admin", gw(true, strings.Replace(baseRoutes, admin+",", "", 1), tcp("10.0.0.9")), "route removed or renamed")
}
