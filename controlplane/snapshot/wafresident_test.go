package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	mutationv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	earlyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// challengeKeys is withChallenge on a gateway that checks passes.
func challengeKeys(in Input) Input {
	in = withChallenge(in)
	in.ChallengeKeyFile = "/etc/mxwaf/challenge/keys"
	return in
}

// challengeIssued is a gateway whose routes can demand a pass: keys, and a
// system policy that challenges. Only such a gateway gets the challenge
// service's route and cluster.
func challengeIssued(in Input) Input {
	in = challengeKeys(in)
	in.Policies = append(slices.Clone(in.Policies), pol("system", policy.ScopeGateway, "edge", policy.WAFSpec{Mode: policy.ModeBlock, Behavior: &policy.Behavior{
		Mode: policy.BehaviorOn, Score: &policy.Threshold{Limit: 30, Act: policy.ActChallenge},
	}}))
	return in
}

func withChallenge(in Input) Input {
	in.Challenge = &ChallengeService{Host: "challenge.mxwaf.svc", Port: 8080}
	return in
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func repack(t *testing.T, a *anypb.Any, m proto.Message) {
	t.Helper()
	if err := anypb.MarshalFrom(a, m, proto.MarshalOptions{Deterministic: true}); err != nil {
		t.Fatal(err)
	}
}

// asBefore undoes what keeping the module resident but disabled changed, and
// hashes what is left: the module's filter marked disabled, its per-route
// configurations wrapped in a FilterConfig, and the pass header taken off by
// the early sanitizer. Applied to a build from before the change, it changes
// nothing; equal hashes say the change is these three things and no other.
//
// It also undoes the edge baseline, which came later: the router's
// suppressed x-envoy-* headers, the listeners' buffer and accept limits, the
// routes' body buffer limits, the retries' previous-hosts predicate, and the
// challenge service's route and cluster, and the HTTP backends' socket
// options and default limits with the HTTP listeners' receive buffer,
// which are now generated only where a route can challenge (TestChallenge*
// cover them); and it writes a one-entry split as the plain cluster it now
// is, and least request without options as Envoy's default round robin.
func asBefore(t *testing.T, s *Snapshot) string {
	t.Helper()
	h := sha256.New()
	res := s.Resources
	for _, lis := range res.Listeners {
		lis = proto.Clone(lis).(*listenerv3.Listener)
		lis.PerConnectionBufferLimitBytes, lis.MaxConnectionsToAcceptPerSocketEvent = nil, nil
		// The HTTP listeners' receive buffer came later still, on all gateways.
		lis.SocketOptions = nil
		for _, fc := range lis.FilterChains {
			for _, f := range fc.Filters {
				hcm := &hcmv3.HttpConnectionManager{}
				if f.GetTypedConfig().UnmarshalTo(hcm) != nil {
					continue
				}
				for _, hf := range hcm.HttpFilters {
					if hf.Name == "mxwaf" {
						hf.Disabled = false
					}
					if hf.Name == "envoy.filters.http.router" {
						repack(t, hf.GetTypedConfig(), &routerv3.Router{})
					}
				}
				for _, e := range hcm.EarlyHeaderMutationExtensions {
					m := &earlyv3.HeaderMutation{}
					if err := e.TypedConfig.UnmarshalTo(m); err != nil {
						t.Fatal(err)
					}
					m.Mutations = slices.DeleteFunc(m.Mutations, func(x *mutationv3.HeaderMutation) bool { return x.GetRemove() == "mxwaf-pass" })
					repack(t, e.TypedConfig, m)
				}
				// The access-denied page came later, on all gateways.
				if lr := hcm.LocalReplyConfig; lr != nil {
					// So did the default site and error pages, on the same
					// page: every mapper that asks CEL is one of them.
					var asksCEL func(f *accesslogv3.AccessLogFilter) bool
					asksCEL = func(f *accesslogv3.AccessLogFilter) bool {
						if f.GetExtensionFilter() != nil {
							return true
						}
						for _, g := range append(slices.Clone(f.GetAndFilter().GetFilters()), f.GetOrFilter().GetFilters()...) {
							if asksCEL(g) {
								return true
							}
						}
						return false
					}
					// And the lines of the gateway's own 5xx for API clients.
					var lineFor func(f *accesslogv3.AccessLogFilter) bool
					lineFor = func(f *accesslogv3.AccessLogFilter) bool {
						if strings.HasPrefix(f.GetStatusCodeFilter().GetComparison().GetValue().GetRuntimeKey(), "mxwaf.default_line.") {
							return true
						}
						return slices.ContainsFunc(f.GetAndFilter().GetFilters(), lineFor)
					}
					lr.Mappers = slices.DeleteFunc(lr.Mappers, func(m *hcmv3.ResponseMapper) bool { return asksCEL(m.GetFilter()) || lineFor(m.GetFilter()) })
					if len(lr.Mappers) == 0 {
						hcm.LocalReplyConfig = nil
					}
				}
				repack(t, f.GetTypedConfig(), hcm)
			}
		}
		h.Write(mustMarshal(t, lis))
	}
	for _, rc := range res.Routes {
		rc = proto.Clone(rc).(*routev3.RouteConfiguration)
		// The catch-all host came later, on all gateways.
		rc.VirtualHosts = slices.DeleteFunc(rc.VirtualHosts, func(vh *routev3.VirtualHost) bool {
			return vh.Name == ".mxwaf-welcome" || vh.Name == ".mxwaf-no-site"
		})
		for _, vh := range rc.VirtualHosts {
			vh.Routes = slices.DeleteFunc(vh.Routes, func(r *routev3.Route) bool { return r.Name == ".mxwaf-challenge" })
			for _, r := range vh.Routes {
				r.RequestBodyBufferLimit = nil
				if a := r.GetRoute(); a != nil {
					if rp := a.RetryPolicy; rp != nil {
						rp.RetryHostPredicate, rp.HostSelectionRetryMaxAttempts = nil, 0
					}
					if wc := a.GetWeightedClusters().GetClusters(); len(wc) == 1 && a.ClusterNotFoundResponseCode == routev3.RouteAction_SERVICE_UNAVAILABLE &&
						proto.Equal(wc[0], &routev3.WeightedCluster_ClusterWeight{Name: wc[0].Name, Weight: wc[0].Weight}) {
						a.ClusterSpecifier = &routev3.RouteAction_Cluster{Cluster: wc[0].Name}
					}
				}
				a, ok := r.TypedPerFilterConfig["mxwaf"]
				if !ok {
					continue
				}
				fc := &routev3.FilterConfig{}
				if a.UnmarshalTo(fc) == nil && !fc.Disabled && fc.Config != nil {
					r.TypedPerFilterConfig["mxwaf"] = fc.Config
				}
			}
		}
		h.Write(mustMarshal(t, rc))
	}
	for _, c := range res.Clusters {
		if strings.HasSuffix(c.Name, "/.mxwaf-challenge") {
			continue
		}
		c = proto.Clone(c).(*clusterv3.Cluster)
		if c.LbPolicy == clusterv3.Cluster_LEAST_REQUEST && c.LbConfig == nil {
			c.LbPolicy = clusterv3.Cluster_ROUND_ROBIN
		}
		// Backend connections took the listeners' edge limit later, on all
		// gateways alike.
		c.PerConnectionBufferLimitBytes = nil
		// So did the bound on the wait for endpoints.
		if src := c.GetEdsClusterConfig().GetEdsConfig(); src != nil {
			src.InitialFetchTimeout = durationpb.New(0)
		}
		// And the backend socket options and default limits (sockets.go),
		// on every HTTP backend alike.
		c.UpstreamBindConfig = nil
		for _, th := range c.GetCircuitBreakers().GetThresholds() {
			if th.GetMaxPendingRequests().GetValue() == 1024 {
				th.MaxPendingRequests = wrapperspb.UInt32(4294967295)
			}
		}
		// And the backend idle timeout, which brings protocol options to
		// clusters that had none.
		if a, ok := c.TypedExtensionProtocolOptions["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]; ok {
			opts := &upstreamhttpv3.HttpProtocolOptions{}
			if err := a.UnmarshalTo(opts); err != nil {
				t.Fatal(err)
			}
			opts.CommonHttpProtocolOptions = nil
			if proto.Equal(opts.GetExplicitHttpConfig(), &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{HttpProtocolOptions: &corev3.Http1ProtocolOptions{}},
			}) {
				delete(c.TypedExtensionProtocolOptions, "envoy.extensions.upstreams.http.v3.HttpProtocolOptions")
			} else {
				repack(t, a, opts)
			}
			if len(c.TypedExtensionProtocolOptions) == 0 {
				c.TypedExtensionProtocolOptions = nil
			}
		}
		h.Write(mustMarshal(t, c))
	}
	for _, e := range res.Endpoints {
		if strings.HasSuffix(e.ClusterName, "/.mxwaf-challenge") {
			continue
		}
		h.Write(mustMarshal(t, e))
	}
	for _, x := range res.Secrets {
		h.Write(mustMarshal(t, x))
	}
	for _, x := range res.Extensions {
		h.Write(mustMarshal(t, x))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Gateways on which the module has something to do on every route are what
// they were, but for the module being off by default and on per route. The
// hashes were taken from the build before the change, with asBefore a no-op;
// the five with a challenge service again from the build before the edge
// baseline (dev e44eb56), with asBefore as it is now.
func TestInspectingGatewaysAreAsBefore(t *testing.T) {
	keys := withChallenge(input(system, payStrict))
	keys.ChallengeKeyFile = "/etc/mxwaf/challenge/keys"
	keys.Events = dataplane.Events{Log: "stdout"}
	keysOff := withChallenge(input(allOff))
	keysOff.ChallengeKeyFile = "/etc/mxwaf/challenge/keys"
	clean := input(allOff)
	clean.Events = dataplane.Events{Log: "stdout", Clean: true}
	unavailable := input(system)
	unavailable.Access = []policy.Policy[policy.AccessSpec]{accessPol("bad", policy.ScopeRoute, "pay", policy.AccessSpec{Allow: []string{"not-a-network"}})}
	for name, c := range map[string]struct {
		in   Input
		want string
	}{
		"block":                  {input(system, payStrict), "3d820aac66058fde9aa29fd0783e2805d32c0f9f661801153df8b9908bda530f"},
		"default policy":         {input(), "a4c9de550d3c0443706b395b93247426071df5bf799d8b3aa2d4dfa81d8db9cd"},
		"challenge":              {withChallenge(input()), "a4c9de550d3c0443706b395b93247426071df5bf799d8b3aa2d4dfa81d8db9cd"},
		"keys and events":        {keys, "157f9614b9ec28c19ed968d2e051fc2750108013e94c51afc458d0963df59339"},
		"keys, routes off":       {keysOff, "80a625abf0478cd24f9def5f1035d4842449f3d8df1f6bb3d4704617f8334c20"},
		"clean events, off":      {clean, "34ba06287af98f58391d99c55b35173823eef6a2a5d0f60cb6e587696bdd7af1"},
		"unavailable":            {withChallenge(unavailable), "83924161012a9d70fe01c9d9db7f96740d53ae1f5911164f9e4ba819cb55a433"},
		"degraded":               {input(allOff, payBroken, webObserve), "87a6ea2a7e400e7db04357e64c209800e6db6f4b3255dec3f1754d0535ab1050"},
		"off with a body limit":  {input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{MaxBodyBytes: 1024}), webObserve), "4d0a897e85e44dcaa135d5aaabc58a2a8bd221f911a307e17d2cbe4506935b2b"},
		"tls to the challenge":   {challengeOverTLS(), "5070dee2263cd252422f54b15623240a223e9ffd1cf66e4a5d245e10d975ff86"},
		"behaviour release, off": {released(), "9e432076db9553b3e1e007e767946dffecd7b3a7d2158ef90211f2b55fc6ef56"},
	} {
		snap, err := Build(c.in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := asBefore(t, snap); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// webObserve inspects web, so that the gateway has nothing the module is
// off on but what the case is about.
var webObserve = pol("web", policy.ScopeRoute, "web", policy.WAFSpec{Mode: policy.ModeObserve})

var allOff = pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{Mode: policy.ModeOff})

func released() Input {
	in := input(allOff)
	in.Releases = releasesOf(1, 1_700_000_000)
	return in
}

func challengeOverTLS() Input {
	in := input(system)
	in.Challenge = &ChallengeService{Host: "challenge.mxwaf.svc", Port: 8080, TLS: &envoycfg.ChallengeTLS{
		ServerName: "challenge.mxwaf.svc", CertSDSPath: "/etc/mxwaf/xds/cert.json", CertSecret: "xds-cert",
		TrustSDSPath: "/etc/mxwaf/xds/ca.json", TrustSecret: "xds-ca",
	}}
	return in
}

// tooLong leaves pay with a configuration too long to write, which takes its
// inspection off (Uninspected, off_reason no_policy); web is off.
func tooLong() Input {
	targets := func(prefix string) []policy.ExcludedTarget {
		var out []policy.ExcludedTarget
		for i := range 120 {
			out = append(out, policy.ExcludedTarget{Rule: 942100, Target: fmt.Sprintf("ARGS:%s%0240d", prefix, i)})
		}
		return out
	}
	ns := pol("ns", policy.ScopeNamespace, "", policy.WAFSpec{Mode: policy.ModeOff, ExcludedTargets: targets("a")})
	return input(ns, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeObserve, ExcludedTargets: targets("b")}))
}

// wafFilters lists the module's HTTP filter of every connection manager of
// the snapshot.
func wafFilters(t *testing.T, s *Snapshot) []*hcmv3.HttpFilter {
	t.Helper()
	var out []*hcmv3.HttpFilter
	for _, lis := range s.Resources.Listeners {
		for _, fc := range lis.FilterChains {
			hcm := &hcmv3.HttpConnectionManager{}
			if err := fc.Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
				t.Fatal(err)
			}
			for _, f := range hcm.HttpFilters {
				if f.Name == "mxwaf" {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// moduleOn says, by route name, whether the module runs on the route: a
// FilterConfig with a configuration turns it on; a disabled one or none
// leaves it off, as the listener has it.
func moduleOn(t *testing.T, s *Snapshot) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, rc := range s.Resources.Routes {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				on := false
				if a, ok := r.TypedPerFilterConfig["mxwaf"]; ok {
					fc := &routev3.FilterConfig{}
					if err := a.UnmarshalTo(fc); err != nil {
						t.Fatalf("%s: the module's configuration is not wrapped: %v", r.Name, err)
					}
					on = !fc.Disabled && fc.Config != nil
				}
				if prev, seen := out[r.Name]; seen && prev != on {
					t.Fatalf("%s is on in one virtual host and off in another", r.Name)
				}
				out[r.Name] = on
			}
		}
	}
	return out
}

// Whatever the routes say, the module is in every listener's chain and off
// there: turning it on is the route table's business.
func TestModuleIsResidentAndOffByDefault(t *testing.T) {
	noRoutes := input(allOff)
	noRoutes.Gateway.Listeners[0].Routes = nil
	noRoutes.Attachments, noRoutes.RouteOwner = nil, map[string]policy.ObjectRef{}
	for name, in := range map[string]Input{
		"all off":   input(allOff),
		"inspected": input(system),
		"challenge": withChallenge(input(allOff)),
		"no routes": noRoutes,
	} {
		snap, err := Build(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fs := wafFilters(t, snap)
		if len(fs) == 0 {
			t.Errorf("%s: no module in the chain", name)
		}
		for _, f := range fs {
			if !f.Disabled {
				t.Errorf("%s: the module is on by default", name)
			}
		}
	}
}

// The module runs on every route where it has something to do, and only
// there: a route set plainly to mode Off, nothing else asking for it, goes
// without. Unavailable routes and the guards keep it off, as before.
func TestModuleRunsWhereItHasSomethingToDo(t *testing.T) {
	keys := input(allOff)
	keys.ChallengeKeyFile = "/etc/mxwaf/challenge/keys"
	clean := input(allOff)
	clean.Events = dataplane.Events{Log: "stdout", Clean: true}
	quiet := input(allOff)
	quiet.Events = dataplane.Events{Log: "stdout", Detail: "full"}
	unavailable := input(allOff)
	unavailable.Access = []policy.Policy[policy.AccessSpec]{accessPol("bad", policy.ScopeRoute, "pay", policy.AccessSpec{Allow: []string{"not-a-network"}})}
	for name, c := range map[string]struct {
		in            Input
		web, pay, chl bool
	}{
		"all off":             {in: input(allOff)},
		"events, not clean":   {in: quiet},
		"one route inspected": {in: input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeObserve})), pay: true},
		"default policy":      {in: input(), web: true, pay: true},
		"off with body limit": {in: input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{MaxBodyBytes: 1024})), pay: true},
		"degraded to off":     {in: input(allOff, payBroken), pay: true},
		"no usable policy":    {in: tooLong(), pay: true},
		"unavailable":         {in: unavailable},
		"clean events":        {in: clean, web: true, pay: true},
		"challenge keys":      {in: keys, web: true, pay: true},
		"behaviour release":   {in: released(), web: true, pay: true},
		// No route can demand a pass, so the service's route is left out.
		"challenge service":    {in: withChallenge(input(allOff))},
		"challenge and keys":   {in: challengeKeys(input(allOff)), web: true, pay: true},
		"challenge, pay on":    {in: withChallenge(input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock}))), pay: true},
		"challenge, inspected": {in: withChallenge(input(system)), web: true, pay: true},
		"challenge issued":     {in: challengeIssued(input()), web: true, pay: true, chl: true},
	} {
		snap, err := Build(c.in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		on := moduleOn(t, snap)
		if on["web"] != c.web || on["pay"] != c.pay || on[".mxwaf-challenge"] != c.chl || on[".mxwaf-queue"] != c.chl {
			t.Errorf("%s: web %v pay %v challenge %v queue %v", name, on["web"], on["pay"], on[".mxwaf-challenge"], on[".mxwaf-queue"])
		}
		for r, v := range on {
			if v && r != "web" && r != "pay" && r != ".mxwaf-challenge" && r != ".mxwaf-queue" {
				t.Errorf("%s: on on %s", name, r)
			}
		}
	}
	// The cases are what they say.
	if s, _ := Build(input(allOff, payBroken)); s.Routes["pay"].State != Degraded || s.Routes["pay"].WAF.Engine != nil {
		t.Errorf("pay is %v", s.Routes["pay"].State)
	}
	if s, _ := Build(tooLong()); s.Routes["pay"].State != Uninspected {
		t.Errorf("pay is %v", s.Routes["pay"].State)
	}
	if s, _ := Build(unavailable); s.Routes["pay"].State != Unavailable {
		t.Errorf("pay is %v", s.Routes["pay"].State)
	}
}

// Turning inspection on or off for a route, or a route appearing, changes the
// route table and not the listener: the proxies drain nothing, open
// connections take the new table at once, and the module keeps its state.
func TestTurningInspectionOnChangesOnlyTheRouteTable(t *testing.T) {
	noRoutes := input(allOff)
	noRoutes.Gateway.Listeners[0].Routes = nil
	noRoutes.Attachments, noRoutes.RouteOwner = nil, map[string]policy.ObjectRef{}
	builds := map[string]Input{
		"all off":     input(allOff),
		"pay blocks":  input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock})),
		"all inspect": input(system),
		"degraded":    input(allOff, payBroken),
		"no routes":   noRoutes,
		"body limit":  input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{MaxBodyBytes: 1024})),
		"uninspected": tooLong(),
		"access fails": func() Input {
			in := input(allOff)
			in.Access = []policy.Policy[policy.AccessSpec]{accessPol("bad", policy.ScopeRoute, "pay", policy.AccessSpec{Allow: []string{"not-a-network"}})}
			return in
		}(),
	}
	// The same with the challenge service: its route is on throughout, and
	// the other routes come and go in the route table alone.
	for name, in := range map[string]Input{
		"challenge, all off":    withChallenge(input(allOff)),
		"challenge, pay blocks": withChallenge(input(allOff, pol("pay", policy.ScopeRoute, "pay", policy.WAFSpec{Mode: policy.ModeBlock}))),
		"challenge, inspected":  withChallenge(input(system)),
	} {
		builds[name] = in
	}
	var first, firstName string
	routes := map[string]string{}
	for name, in := range builds {
		snap, err := Build(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if first == "" {
			first, firstName = snap.Versions.Listeners, name
		} else if snap.Versions.Listeners != first {
			t.Errorf("listener of %s differs from that of %s", name, firstName)
		}
		routes[name] = snap.Versions.Routes
	}
	if routes["challenge, all off"] == routes["challenge, pay blocks"] {
		t.Error("the route tables do not say what is inspected, with the challenge service")
	}
	if routes["all off"] == routes["pay blocks"] || routes["all off"] == routes["all inspect"] {
		t.Error("the route tables do not say what is inspected")
	}
}
