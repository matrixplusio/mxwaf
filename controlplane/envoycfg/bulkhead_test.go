package envoycfg

import (
	"strings"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	dynmodv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// moduleTextOf is the WAF text a route's module is turned on with; "" when
// the module stays off there.
func moduleTextOf(t *testing.T, r *routev3.Route) string {
	t.Helper()
	a, ok := r.TypedPerFilterConfig[wafFilterName]
	if !ok {
		return ""
	}
	fc := &routev3.FilterConfig{}
	if err := a.UnmarshalTo(fc); err != nil || fc.Disabled {
		return ""
	}
	per := &dynmodv3.DynamicModuleFilterPerRoute{}
	if err := fc.Config.UnmarshalTo(per); err != nil {
		t.Fatal(err)
	}
	s := &wrapperspb.StringValue{}
	if err := per.FilterConfig.UnmarshalTo(s); err != nil {
		t.Fatal(err)
	}
	return s.Value
}

// A route with the WAF off, once quiet, now has the module on to count its
// slow bodies; the share follows the backend's own cap.
func TestBulkheadLines(t *testing.T) {
	g := sample()
	g.WAF = &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"}
	g.BackendConnections = 204
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode off\n"
	}
	// A policy's lower cap is shared out; a higher one is held to the
	// proxy's (capConnections), here on another route.
	g.Listeners[0].Routes[0].Backend.Policy = &BackendPolicy{CircuitBreaker: &CircuitBreaker{MaxConnections: 100}}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				text := moduleTextOf(t, r)
				if !strings.Contains(text, "\nbulkhead ") {
					continue
				}
				seen++
				if !strings.HasPrefix(text, "version 1\nmode off\n") {
					t.Errorf("%s: %q", r.Name, text)
				}
				want := " 102 8\n"
				if r.Name == g.Listeners[0].Routes[0].Name {
					want = " 50 8\n"
				}
				if !strings.HasSuffix(text, want) {
					t.Errorf("%s: %q, want share%s", r.Name, text, want)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("no route counts its bodies")
	}
	// An HTTP/2 backend has no line: its streams share connections.
	g.Listeners[0].Routes[0].Backend.HTTP2 = true
	res, err = Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Name == g.Listeners[0].Routes[0].Name && strings.Contains(moduleTextOf(t, r), "\nbulkhead ") {
					t.Errorf("%s: an HTTP/2 backend is counted", r.Name)
				}
			}
		}
	}
	g.Listeners[0].Routes[0].Backend.HTTP2 = false
	// Without a cap there is nothing to share: file mode keeps quiet routes off.
	g.BackendConnections = 0
	res, _ = Generate(g)
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if strings.Contains(moduleTextOf(t, r), "bulkhead") {
					t.Errorf("%s: bulkhead without a cap", r.Name)
				}
			}
		}
	}
}
