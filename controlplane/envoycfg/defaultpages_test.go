package envoycfg

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// catchAllOf is the virtual host answering hosts no route serves, if any.
func catchAllOf(t *testing.T, g Gateway) (name string, status uint32, found bool) {
	t.Helper()
	for _, vh := range hcmOf(t, g).GetRouteConfig().GetVirtualHosts() {
		if len(vh.Domains) == 1 && vh.Domains[0] == "*" && strings.HasPrefix(vh.Name, ".mxwaf-") {
			r := vh.Routes[len(vh.Routes)-1]
			if r.Name != vh.Name {
				t.Fatalf("catch-all %v", vh)
			}
			return r.Name, r.GetDirectResponse().GetStatus(), true
		}
	}
	return "", 0, false
}

func TestCatchAllHost(t *testing.T) {
	// A route for any host: nothing to catch.
	if _, _, ok := catchAllOf(t, sample()); ok {
		t.Error("catch-all beside a route for any host")
	}
	g := sample()
	g.Listeners[0].Routes = g.Listeners[0].Routes[1:]
	if name, status, ok := catchAllOf(t, g); !ok || name != noSiteRoute || status != 404 {
		t.Errorf("sites but an unknown host: %s %d %v", name, status, ok)
	}
	// Welcome asked for, but there are sites: still the missing site.
	g.Welcome = true
	if name, _, _ := catchAllOf(t, g); name != noSiteRoute {
		t.Errorf("welcome shown beside sites: %s", name)
	}
	g.Listeners[0].Routes = nil
	if name, status, ok := catchAllOf(t, g); !ok || name != welcomeRoute || status != 200 {
		t.Errorf("no route, welcome: %s %d %v", name, status, ok)
	}
	// Without Welcome (a cluster), Gateway API's 404.
	g.Welcome = false
	if name, status, _ := catchAllOf(t, g); name != noSiteRoute || status != 404 {
		t.Errorf("no route, no welcome: %s %d", name, status)
	}
}

// The listener is the same whatever its routes: a site added or removed
// must not have the proxies drain their connections.
func TestPagesDoNotFollowRoutes(t *testing.T) {
	g := sample()
	g.Welcome = true
	with := hcmOf(t, g).LocalReplyConfig
	g.Listeners[0].Routes = nil
	if without := hcmOf(t, g).LocalReplyConfig; !proto.Equal(with, without) {
		t.Error("local replies change with the routes")
	}
}

func TestDefaultPages(t *testing.T) {
	g := sample()
	g.Welcome = true
	g.Look = appearance.Settings{Pages: &appearance.Pages{Unavailable: &appearance.PageText{Title: "维护中 100%"}}}
	lr := hcmOf(t, g).LocalReplyConfig
	if len(lr.Mappers) != mapperCount+1 {
		t.Fatalf("%d mappers", len(lr.Mappers))
	}
	page := lr.Mappers[0]
	answers := page.Filter.GetAndFilter().GetFilters()[2].GetOrFilter().GetFilters()
	// The refusal, the missing site, the welcome, four errors.
	if len(answers) != 3+len(defaultErrorPages) {
		t.Fatalf("%d answers", len(answers))
	}
	for i, want := range []string{noSiteRoute, welcomeRoute} {
		a := answers[1+i].GetAndFilter().GetFilters()
		if !strings.Contains(string(a[1].GetExtensionFilter().GetTypedConfig().GetValue()), "xds.route_name == '"+want+"'") {
			t.Errorf("%s not told by its route", want)
		}
		// Its plain line, for a client that is not a browser.
		if line := lr.Mappers[2+i]; !proto.Equal(line.Filter.GetAndFilter().GetFilters()[1], answers[1+i]) || line.Body.GetInlineString() == "" {
			t.Errorf("%s line %v", want, line)
		}
	}
	for i, d := range defaultErrorPages {
		a := answers[3+i].GetAndFilter().GetFilters()
		// Gateway errors only.
		if a[0].GetStatusCodeFilter().GetComparison().GetValue().GetDefaultValue() != d.status || len(a[1].GetResponseFlagFilter().GetFlags()) == 0 {
			t.Errorf("%d: %v", d.status, answers[3+i])
		}
	}
	body := page.BodyFormatOverride.GetTextFormatSource().GetInlineString()
	// The administrator's "%" is text, not a command; unset texts are the
	// defaults.
	if !strings.Contains(body, "维护中 100%%") || !strings.Contains(body, htmlEscape(appearance.DefaultPages.Unavailable.Message)) ||
		!strings.Contains(body, htmlEscape(appearance.DefaultPages.Welcome.Title)) {
		t.Error("page texts")
	}
	// A page of the class's own leaves its status out of the installation's.
	g.HTTP.ErrorPages = []Response{{Status: 503, ContentType: "text/html", Body: "x"}}
	lr = hcmOf(t, g).LocalReplyConfig
	if n := len(lr.Mappers[1].Filter.GetAndFilter().GetFilters()[2].GetOrFilter().GetFilters()); n != 3+len(defaultErrorPages)-1 {
		t.Errorf("%d answers beside a class page", n)
	}
	if strings.Contains(lr.Mappers[1].BodyFormatOverride.GetTextFormatSource().GetInlineString(), "mx-v-unavailable") {
		t.Error("text kept for a status the class answers")
	}
}
