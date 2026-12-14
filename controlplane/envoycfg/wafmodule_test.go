package envoycfg

import (
	"slices"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	earlyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
)

const quietText = "version 1\nevent_log stdout\nrules /etc/mxwaf/rules.conf\nrules_sha256 " +
	"abababababababababababababababababababababababababababababababab\n"

func TestIdleRoute(t *testing.T) {
	for text, want := range map[string]bool{
		"version 1\nconfig_version 0123456789abcdef\nroute_namespace shop\nroute_name web\nmode off\n": true,
		"version 1\nmode off\n": true,
		// What the module acts on, or might.
		"version 1\nmode off\noff_reason no_policy\n":     false,
		"version 1\nmode off\nmax_body_bytes 1024\n":      false,
		"version 1\nmode observe\ninspect_body_bytes 1\n": false,
		"version 1\nmode off\nmode off\n":                 false,
		"version 1\nmode off\nroute_name a b\n":           false,
		"version 1\nmode off\nsomething_new 1\n":          false,
		"version 1\nmode off":                             false,
		"version 2\nmode off\n":                           false,
		"":                                                false,
	} {
		if got := idleRoute(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestQuietGlobal(t *testing.T) {
	for text, want := range map[string]bool{
		quietText: true,
		"version 1\nrules /etc/mxwaf/rules.conf\n":                                 true,
		"version 1\nevent_log stdout\nevent_detail full\nrules /r.conf\n":          true,
		"version 1\nevent_log stdout\nevent_clean on\nrules /r.conf\n":             false,
		"version 1\nchallenge_key_file /etc/mxwaf/challenge/keys\nrules /r.conf\n": false,
		"version 1\nrules /r.conf\nbehavior_release 1 address 192.0.2.1\n":         false,
		"version 1\nrules /r.conf\nblock_page_title x\n":                           false,
		"version 1\n": false,
	} {
		if got := quietGlobal(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// earlyDrops lists what a listener's early sanitizer removes by name.
func earlyDrops(t *testing.T, g Gateway) []string {
	t.Helper()
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, fc := range res.Listeners[0].FilterChains {
		m := &earlyv3.HeaderMutation{}
		if err := chainHCM(t, fc).EarlyHeaderMutationExtensions[0].TypedConfig.UnmarshalTo(m); err != nil {
			t.Fatal(err)
		}
		for _, mu := range m.Mutations {
			if r := mu.GetRemove(); r != "" {
				out = append(out, r)
			}
		}
	}
	return out
}

func residentSample(global string) Gateway {
	g := sample()
	g.WAF = &WAFFilter{Config: global}
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nmode off\n"
	}
	return g
}

// The pass header reaches no backend: the module takes it off where it
// checks passes, which is on every route; elsewhere the proxy drops it first.
func TestPassHeaderIsDropped(t *testing.T) {
	for name, c := range map[string]struct {
		g    Gateway
		drop bool
	}{
		"no module":    {sample(), true},
		"no keys":      {residentSample(quietText), true},
		"keys":         {residentSample("version 1\nchallenge_key_file /etc/mxwaf/challenge/keys\nrules /r.conf\n"), false},
		"keys, events": {residentSample("version 1\nevent_log stdout\nchallenge_key_file /k\nrules /r.conf\n"), false},
	} {
		if got := slices.Contains(earlyDrops(t, c.g), passHeader); got != c.drop {
			t.Errorf("%s: dropped %v", name, got)
		}
	}
	// Where the proxy leaves it, the module runs on every route.
	g := residentSample("version 1\nchallenge_key_file /k\nrules /r.conf\n")
	for _, r := range g.Listeners[0].Routes {
		if wafIdle(g, r) {
			t.Errorf("%s: idle with keys", r.Name)
		}
	}
}

func TestWAFIdle(t *testing.T) {
	g := residentSample(quietText)
	r := g.Listeners[0].Routes[0]
	if !wafIdle(g, r) {
		t.Fatal("a plainly off route is not idle")
	}
	kept := r
	kept.KeepWAF = true
	withChallenge := g
	withChallenge.Challenge = &Challenge{Host: "challenge.mxwaf.svc", Port: 8080, WAFConfig: "version 1\nmode off\n"}
	noModule := g
	noModule.WAF = nil
	// The challenge service alone asks nothing of the module on a route that
	// is off: without keys it checks no passes. Its own route is turned on
	// apart (challengeRoute); with keys, every route keeps the module.
	if !wafIdle(withChallenge, r) {
		t.Error("a challenge service without keys keeps the module on an off route")
	}
	withKeys := residentSample("version 1\nchallenge_key_file /k\nrules /r.conf\n")
	withKeys.Challenge = withChallenge.Challenge
	for name, c := range map[string]struct {
		g Gateway
		r Route
	}{
		"challenge and keys": {withKeys, r},
		"kept":               {g, kept},
		"no module":          {noModule, r},
		"clean events":       {residentSample("version 1\nevent_log stdout\nevent_clean on\nrules /r.conf\n"), r},
		"inspected":          {g, Route{Name: "x", WAFConfig: "version 1\nmode block\n"}},
		"no config text":     {g, Route{Name: "x"}},
	} {
		if wafIdle(c.g, c.r) {
			t.Errorf("%s: idle", name)
		}
	}
}

// challenging makes the gateway one whose routes can demand a pass: the
// module has keys and the first route's behaviour layer is on.
func challenging(g Gateway) Gateway {
	if g.WAF == nil {
		g.WAF = &WAFFilter{Config: "version 1\nrules /r.conf\n"}
	}
	g.WAF = &WAFFilter{Config: strings.Replace(g.WAF.Config, "version 1\n", "version 1\nchallenge_key_file /k\n", 1)}
	g.Listeners = slices.Clone(g.Listeners)
	routes := slices.Clone(g.Listeners[0].Routes)
	for i := range routes {
		if routes[i].WAFConfig == "" {
			routes[i].WAFConfig = "version 1\nmode observe\n"
		}
	}
	routes[0].WAFConfig += "behavior on\n"
	g.Listeners[0].Routes = routes
	if g.Challenge == nil {
		g.Challenge = &Challenge{Host: "10.0.0.50", Port: 8080}
	}
	if g.Challenge.WAFConfig == "" {
		c := *g.Challenge
		c.WAFConfig = "version 1\nmode observe\n"
		g.Challenge = &c
	}
	return g
}

// hasChallenge reports whether the challenge route is in every virtual host
// and the cluster is there, and fails on anything in between.
func hasChallenge(t *testing.T, g Gateway) bool {
	t.Helper()
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	cluster := slices.ContainsFunc(res.Clusters, func(c *clusterv3.Cluster) bool { return c.Name == g.Name+"/.mxwaf-challenge" })
	hosts, with := 0, 0
	for _, rc := range res.Routes {
		for _, vh := range rc.VirtualHosts {
			hosts++
			if slices.ContainsFunc(vh.Routes, func(r *routev3.Route) bool { return r.Name == ".mxwaf-challenge" }) {
				with++
			}
		}
	}
	if with != 0 && with != hosts || cluster != (with != 0) {
		t.Fatalf("challenge route in %d of %d virtual hosts, cluster %v", with, hosts, cluster)
	}
	return cluster
}

// The challenge service's route and cluster are there only where a route
// can demand a pass, and are kept wherever that cannot be ruled out.
func TestChallengeOnlyWhereIssued(t *testing.T) {
	on := challenging(wafSample())
	if !hasChallenge(t, on) {
		t.Fatal("a gateway that can challenge has no challenge route")
	}
	with := func(edit func(*Gateway)) Gateway {
		g := on
		g.Listeners = slices.Clone(on.Listeners)
		g.Listeners[0].Routes = slices.Clone(on.Listeners[0].Routes)
		edit(&g)
		return g
	}
	first := func(text string) Gateway {
		return with(func(g *Gateway) { g.Listeners[0].Routes[0].WAFConfig = text })
	}
	for name, c := range map[string]struct {
		g    Gateway
		want bool
	}{
		"no service": {with(func(g *Gateway) { g.Challenge = nil }), false},
		"no keys":    {with(func(g *Gateway) { g.WAF = &WAFFilter{Config: "version 1\nrules /r.conf\n"} }), false},
		// The behaviour layer, which alone demands passes, is off everywhere.
		"no behaviour": {first("version 1\nmode observe\n"), false},
		// Every behaviour line counts, not only "behavior on": a demand made
		// on another route is enforced where the layer is on at all.
		"rate rule":    {first("version 1\nmode block\nbehavior_rate x address prefix / * 5 1 challenge\n"), true},
		"another word": {first("version 1\nmode block\nbehavior_new 1\n"), true},
		// The module is off on the route: it demands nothing there.
		"unavailable": {with(func(g *Gateway) { g.Listeners[0].Routes[0].Unavailable = true }), false},
		// Texts it cannot read count as able to challenge.
		"unreadable route": {first("version 1\nmode block\nbehavior on"), true},
		"unreadable global": {with(func(g *Gateway) {
			g.WAF = &WAFFilter{Config: "version 1\nrules /r.conf"}
		}), true},
		// Another listener's route counts as much as the first's.
		"second listener": {with(func(g *Gateway) {
			g.Listeners[0].Routes[0].WAFConfig = "version 1\nmode observe\n"
			g.Listeners = append(g.Listeners, Listener{Name: "other", Port: 9090, Routes: []Route{{
				Name: "other", PathPrefix: "/", Backend: backend("other", "10.0.0.7"), WAFConfig: "version 1\nmode block\nbehavior on\n",
			}}})
		}), true},
	} {
		// The unreadable texts fail validation before generation; what is
		// tested is the decision itself.
		if got := challengeIssued(c.g); got != c.want {
			t.Errorf("%s: challengeIssued %v", name, got)
		}
		if len(c.g.Validate()) == 0 {
			if got := hasChallenge(t, c.g); got != c.want {
				t.Errorf("%s: challenge route %v", name, got)
			}
		}
	}
}

// Without the challenge route the pass header still never reaches a
// backend: where keys exist the module, on every route, takes it off; where
// none do the early sanitizer drops it.
func TestPassHeaderWithoutChallengeRoute(t *testing.T) {
	keys := challenging(wafSample())
	keys.Listeners[0].Routes[0].WAFConfig = "version 1\nmode observe\n"
	noKeys := wafSample()
	noKeys.Challenge = &Challenge{Host: "10.0.0.50", Port: 8080, WAFConfig: "version 1\nmode observe\n"}
	for name, g := range map[string]Gateway{"keys": keys, "no keys": noKeys} {
		if hasChallenge(t, g) {
			t.Fatalf("%s: challenge route generated", name)
		}
		dropped := !checksPasses(g, chainTrim{})
		for _, r := range g.Listeners[0].Routes {
			if !dropped && wafIdle(g, r) {
				t.Errorf("%s: route %s goes without the module and keeps the pass header", name, r.Name)
			}
		}
		if name == "keys" && dropped || name == "no keys" && !dropped {
			t.Errorf("%s: the sanitizer drops the pass header: %v", name, dropped)
		}
	}
}

func TestWAFBufferBytes(t *testing.T) {
	for text, want := range map[string]uint64{
		// Request bodies do not raise it: the module raises a held stream's own.
		"version 1\nmode block\ninspect_body_bytes 1048576\n":                               connectionBufferBytes,
		"version 1\nmode block\ninspect_body_bytes 16777216\n":                              connectionBufferBytes,
		"version 1\nmode block\ninspect_body_bytes 65536\ninspect_response_bytes 2097152\n": 2 << 20,
		"version 1\nmode block\ninspect_response_bytes 65536\n":                             64 << 10,
		"version 1\nmode off\n": connectionBufferBytes,
		// Never below the connection's limit.
		"version 1\nmode block\ninspect_response_bytes 1024\n": connectionBufferBytes,
		// What cannot be read counts as nothing to inspect.
		"version 1\nmode block\ninspect_response_bytes x\n": connectionBufferBytes,
		"version 1\nmode block":                             connectionBufferBytes,
	} {
		if got := wafBufferBytes(text); got != want {
			t.Errorf("%q: %d", text, got)
		}
	}
}
