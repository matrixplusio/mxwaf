package envoycfg

import (
	"fmt"
	"net/netip"
	"testing"
)

// Usage counts what Validate counts: at a limit the gateway passes and
// Usage says the limit, one past it Validate refuses and Usage is past it.
func TestUsageMatchesValidate(t *testing.T) {
	gw := func(routes, hostsPerRoute int) Gateway {
		l := Listener{Name: "http", Port: 8080}
		for i := range routes {
			r := Route{Name: fmt.Sprintf("r%d", i), PathPrefix: "/", Backend: Backend{Name: fmt.Sprintf("b%d", i), Endpoints: []Endpoint{{Host: "10.0.0.1", Port: 80}}}}
			for j := range hostsPerRoute {
				r.Hostnames = append(r.Hostnames, fmt.Sprintf("h%d-%d.example.com", i, j))
			}
			l.Routes = append(l.Routes, r)
		}
		return Gateway{Name: "g", Listeners: []Listener{l}}
	}
	g := gw(3, 2)
	if p := g.Validate(); len(p) != 0 {
		t.Fatal(p)
	}
	if u := g.Usage(); u != (Usage{Listeners: 1, Routes: 3, Hostnames: 6, Backends: 3, Endpoints: 3}) {
		t.Errorf("%+v", u)
	}
	at := gw(MaxRoutes, 0)
	if u := at.Usage(); u.Routes != MaxRoutes || u.Backends != MaxRoutes {
		t.Errorf("at the limit: %+v", u)
	}
	past := gw(MaxRoutes+1, 0)
	if len(past.Validate()) == 0 {
		t.Fatal("past the route limit passed")
	}
	if u := past.Usage(); u.Routes <= MaxRoutes {
		t.Errorf("past the limit: %+v", u)
	}
	// Access entries come from the access lists.
	a := gw(1, 1)
	a.Listeners[0].Routes[0].Access = &Access{Deny: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}}
	if u := a.Usage(); u.AccessEntries != GatewayAccessEntries(a) || u.AccessEntries == 0 {
		t.Errorf("access: %+v", u)
	}
}
