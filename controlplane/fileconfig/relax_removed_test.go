package fileconfig

import (
	"strings"
	"testing"
)

func reviewTwo(adminWAF, adminAccess, adminMatch, webWAF string, withAdmin bool, adminName string) string {
	admin := ""
	if withAdmin {
		admin = `{"name":"` + adminName + `","pathPrefix":"` + adminMatch + `"` + adminWAF + adminAccess + `,"backend":{"name":"adm","endpoints":[{"host":"10.0.0.2","port":80}]}},`
	}
	return `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[` + admin +
		`{"name":"web","pathPrefix":"/"` + webWAF + `,"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
}

func TestRelaxationsRemovedRenamedMoved(t *testing.T) {
	block := `,"waf":{"mode":"Block","level":"Strict"}`
	acl := `,"access":{"allow":["10.0.0.0/8"]}`
	off := `,"waf":{"mode":"Off"}`
	base := reviewTwo(block, acl, "/admin", off, true, "admin")
	for _, c := range []struct{ name, after string }{
		{"delete protected route (traffic falls to WAF-off catch-all, allow list gone)", reviewTwo("", "", "", off, false, "")},
		{"rename protected route, drop its WAF and allow list", reviewTwo("", "", "/admin", off, true, "admin2")},
		{"shift match away from protected route", reviewTwo(block, acl, "/nothing-here", off, true, "admin")},
	} {
		got := relaxations(t, base, c.after)
		var all []string
		for _, r := range got {
			all = append(all, r.Where+": "+r.What)
		}
		if len(got) == 0 {
			t.Errorf("%s: not listed", c.name)
		}
		_ = strings.Join(all, " | ")
	}
	// backend TLS dropped by renaming the backend
	tlsRoute := func(bname, tls string) string {
		return `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":80,"routes":[{"name":"api","pathPrefix":"/",
			"backend":{"name":"` + bname + `","endpoints":[{"host":"api.internal","port":443}]` + tls + `}}]}]}]}`
	}
	sys := `,"tls":{"serverName":"api.internal","caFile":"/etc/mxwaf/certs/ca.pem"}`
	got := relaxations(t, tlsRoute("api", sys), tlsRoute("api-plain", ""))
	if len(got) == 0 {
		t.Errorf("%s: not listed", "backend renamed, TLS dropped")
	}
	// listener TLS removed: HTTPS listener becomes plaintext
	tlsL := `{"gateways":[{"name":"edge","listeners":[{"name":"https","port":443,"tls":{"certificates":[{"certFile":"/etc/mxwaf/certs/a.crt","keyFile":"/etc/mxwaf/certs/a.key"}]},"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	plainL := `{"gateways":[{"name":"edge","listeners":[{"name":"https","port":443,"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	got = relaxations(t, tlsL, plainL)
	if len(got) == 0 {
		t.Errorf("%s: not listed", "listener TLS removed")
	}
	// gateway removed entirely
	g2 := `{"name":"other","waf":{"mode":"Block"},"listeners":[{"name":"h","port":8080,"routes":[{"name":"x","pathPrefix":"/","backend":{"name":"x","endpoints":[{"host":"10.0.0.3","port":80}]}}]}]}`
	both := strings.Replace(base, `]}]}]}`, `]}]},`+g2+`]}`, 1)
	got = relaxations(t, both, base)
	if len(got) == 0 {
		t.Errorf("%s: not listed", "gateway with WAF Block removed (its port then free)")
	}
}
