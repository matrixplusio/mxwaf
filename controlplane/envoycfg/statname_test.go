package envoycfg

import (
	"maps"
	"regexp"
	"slices"
	"testing"
)

// Every cluster the generator makes has statistics under a name Envoy's
// default tag extraction takes whole, and no two share one: backends with
// dotted names, a mirror, the reject cluster of TCP, the challenge service,
// the tracing collector and an authorization service.
func TestClusterStatNames(t *testing.T) {
	g := sample()
	g.Name = "mxwaf-system.edge"
	g.Listeners[0].Routes[0].Backend = backend("mxwaf-demo.web.80", "10.0.0.1")
	g.Listeners[0].Routes[0].Mirrors = []Mirror{{Backend: backend("mxwaf-demo.shadow.80", "10.0.0.3"), PerMillion: 1000}}
	g.Listeners[0].Routes = append(g.Listeners[0].Routes, extAuthRoute("checked", false))
	g.Listeners = append(g.Listeners, Listener{Name: "tcp", Port: 9000, L4: &L4Listener{Routes: []L4Route{{
		Name: "db", Backends: []WeightedBackend{{Backend: backend("mxwaf-demo.db.5432", "10.0.0.5"), Weight: 1}}, InvalidWeight: 1,
	}}}})
	g.Challenge = &Challenge{Host: "mxwaf-challenge.mxwaf-system.svc", Port: 8080}
	g = challenging(g)
	g.Operations = &Operations{Tracing: &Tracing{Host: "otel.observability.svc", Port: 4317, Plaintext: true}}
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`^[a-z0-9_-]+$`)
	seen := map[string]string{}
	for _, c := range res.Clusters {
		n := c.GetAltStatName()
		if !pattern.MatchString(n) {
			t.Errorf("cluster %s: stat name %q", c.Name, n)
		}
		if other, dup := seen[n]; dup {
			t.Errorf("clusters %s and %s share the stat name %q", c.Name, other, n)
		}
		seen[n] = c.Name
	}
	if len(res.Clusters) < 8 {
		t.Errorf("only %d clusters: the sample does not cover the kinds", len(res.Clusters))
	}
	if got := seen["mxwaf-system_edge__mxwaf-demo_web_80"]; got != "mxwaf-system.edge/mxwaf-demo.web.80" {
		t.Errorf("readable stat name: %q", got)
	}
	// The names themselves stay: route tables and endpoints refer to them.
	if seen["mxwaf-system_edge___mxwaf-otlp"] != "mxwaf-system.edge/.mxwaf-otlp" {
		t.Errorf("%v", seen)
	}
	if !slices.Contains(slices.Collect(maps.Values(seen)), "mxwaf-system.edge/.mxwaf-challenge") {
		t.Errorf("no challenge cluster: %v", seen)
	}
	// Static keeps them.
	st, err := res.Static()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range st.Clusters {
		if c.GetAltStatName() == "" {
			t.Errorf("static cluster %s lost its stat name", c.Name)
		}
	}
}

func TestStatNameCollisions(t *testing.T) {
	taken := map[string]bool{}
	a := statName("gw/a.b", taken)
	b := statName("gw/a_b", taken)
	c := statName("GW/X", taken)
	if a != "gw__a_b" || b == a || !statNamePattern.MatchString(b) || !statNamePattern.MatchString(c) {
		t.Errorf("%q %q %q", a, b, c)
	}
}
