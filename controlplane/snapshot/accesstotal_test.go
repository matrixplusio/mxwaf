package snapshot

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

type demandRoute struct {
	namespace, name string
	entries         int
}

// totalInput is a gateway whose routes each deny entries addresses of
// their own, on one host each, so that a route costs its entries.
func totalInput(gateway string, routes ...demandRoute) Input {
	in := Input{Gateway: envoycfg.Gateway{Name: gateway}, RouteOwner: map[string]policy.ObjectRef{}, Rules: testRules}
	var rs []envoycfg.Route
	for k, r := range routes {
		owner := policy.ObjectRef{Namespace: r.namespace, Name: r.name}
		name := r.namespace + "-" + r.name
		rs = append(rs, envoycfg.Route{Name: name, Hostnames: []string{name + ".example.com"}, PathPrefix: "/",
			Backend: envoycfg.Backend{Name: "web", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.1", Port: 8080}}}})
		in.Attachments = append(in.Attachments, policy.Attachment{Route: owner, Gateway: policy.ObjectRef{Namespace: "infra", Name: gateway}})
		in.RouteOwner[name] = owner
		if r.entries == 0 {
			continue
		}
		deny := make([]string, r.entries)
		for i := range deny {
			deny[i] = netip.AddrFrom4([4]byte{10, byte(k), byte(i >> 8), byte(i)}).String()
		}
		in.Access = append(in.Access, policy.Policy[policy.AccessSpec]{Meta: policy.Meta{Namespace: r.namespace, Name: r.name, Target: policy.Target{Scope: policy.ScopeRoute, Name: r.name}},
			Spec: policy.AccessSpec{Deny: deny}})
	}
	in.Gateway.Listeners = []envoycfg.Listener{{Name: "http", Port: 8080, Routes: rs}}
	return in
}

// Each gateway's budget is an equal share of the total among those
// admitted, never past its own maximum; no total leaves the maximum.
func TestGatewayAccessBudget(t *testing.T) {
	for _, c := range []struct{ total, gateways, want int }{
		{DefaultAccessTotal, 1, envoycfg.MaxGatewayAccessEntries},
		{DefaultAccessTotal, 32, DefaultAccessTotal / 32},
		{DefaultAccessTotal, 0, envoycfg.MaxGatewayAccessEntries},
		{0, 32, envoycfg.MaxGatewayAccessEntries},
	} {
		if got := GatewayAccessBudget(c.total, c.gateways); got != c.want {
			t.Errorf("%d over %d: %d, want %d", c.total, c.gateways, got, c.want)
		}
	}
}

// Quota review 2 H-A: a route's cost counts against the namespace it is
// in, whoever wrote its lists. Another namespace hanging many routes under
// the Gateway's list of 2048 entries loses its own past its share; the
// victim's four, under the same list, lose nothing.
func TestOthersRoutesUnderAnUpperListCloseNoVictim(t *testing.T) {
	routes := []demandRoute{}
	for i := range 4 {
		routes = append(routes, demandRoute{"aaa", fmt.Sprintf("v%d", i), 0})
	}
	for i := range 120 {
		routes = append(routes, demandRoute{"zzz", fmt.Sprintf("a%03d", i), 0})
	}
	in := totalInput("edge", routes...)
	deny := make([]string, 2048)
	for i := range deny {
		deny[i] = netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String()
	}
	in.Access = append(in.Access, policy.Policy[policy.AccessSpec]{Meta: policy.Meta{Namespace: "infra", Name: "gw", Target: policy.Target{Scope: policy.ScopeGateway, Name: "edge"}},
		Spec: policy.AccessSpec{Deny: deny}})
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	closed := map[string]int{}
	for _, rt := range snap.Routes {
		if rt.State == Unavailable {
			closed[rt.Owner.Namespace]++
		}
	}
	if closed["aaa"] != 0 || closed["zzz"] == 0 {
		t.Errorf("closed %v", closed)
	}
}

// A WAF policy its namespace's quota leaves out closes the routes it
// targets (503), rather than leave them to the layers above.
func TestWAFPolicyPastQuotaCloses(t *testing.T) {
	in := input(system, payStrict)
	in.PoliciesPast = map[policy.ObjectRef]string{ref("pay"): "past the quota"}
	in.Policies = []policy.Policy[policy.WAFSpec]{system, {Meta: payStrict.Meta, Problems: []string{"past the quota"}}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if pay := snap.Routes["pay"]; pay.State != Unavailable || !strings.Contains(strings.Join(pay.Reasons, ";"), "past the quota") {
		t.Errorf("pay: %+v", pay)
	}
	if web := snap.Routes["web"]; web.State != Applied {
		t.Errorf("web: %+v", web)
	}
}
