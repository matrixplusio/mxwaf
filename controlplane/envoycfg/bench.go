package envoycfg

import (
	"fmt"
	"os"
	"strings"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
)

// BenchOnlyEnv names the switches that exist for load tests alone: a
// comma-separated list of benchFilters, benchRequestID and benchWAF, unset
// by default. Not a setting: each one makes the filter chain depend on the
// routes, so that adding the first route with CORS, access rules, gRPC-Web
// or WAF changes the listener and drains its connections. Each applies to
// a listener only where it leaves out nothing a route of it uses.
const BenchOnlyEnv = "MXWAF_BENCH_ONLY"

const (
	// benchFilters leaves the RBAC, CORS and gRPC-Web filters out of a
	// listener none of whose routes configures them.
	benchFilters = "filters"
	// benchRequestID stops Envoy from generating request ids on a listener
	// without the WAF module, access logs or tracing, which read them.
	benchRequestID = "request-id"
	// benchWAF leaves the WAF module out of a Gateway whose routes are all
	// plainly off: no body limit, no missing policy, no challenge.
	benchWAF = "waf"
)

type benchSwitches struct {
	filters, requestID, waf bool
}

// bench is read once: the control plane is started with it or without.
var bench, benchErr = parseBench(os.Getenv(BenchOnlyEnv))

func parseBench(v string) (benchSwitches, error) {
	var b benchSwitches
	if v == "" {
		return b, nil
	}
	for _, s := range strings.Split(v, ",") {
		switch strings.TrimSpace(s) {
		case benchFilters:
			b.filters = true
		case benchRequestID:
			b.requestID = true
		case benchWAF:
			b.waf = true
		default:
			// Refused rather than ignored: a misspelt switch would
			// measure the default under the name of the experiment.
			return benchSwitches{}, fmt.Errorf("%w: %s: unknown switch %q", ErrInvalid, BenchOnlyEnv, clip(s))
		}
	}
	return b, nil
}

func clip(s string) string {
	if len(s) > 32 {
		return s[:32]
	}
	return s
}

// chainTrim is what a listener's filter chain leaves out.
type chainTrim struct {
	rbac, cors, grpcWeb, waf, requestID bool
}

// trimFor works out what the switches leave out of one listener, from its
// generated route table: a filter is left out only when no route of the
// table has a configuration for it, which the filter would otherwise
// enforce.
func trimFor(b benchSwitches, g Gateway, rc *routev3.RouteConfiguration) chainTrim {
	var t chainTrim
	if b.filters {
		t.rbac = !routesConfigure(rc, rbacFilterName)
		t.cors = !routesConfigure(rc, corsFilterName)
		t.grpcWeb = !routesConfigure(rc, grpcWebFilterName)
	}
	t.waf = b.waf && wafAllOff(g)
	if b.requestID && (g.WAF == nil || t.waf) {
		o := g.Operations
		t.requestID = o == nil || !o.AccessLog && !o.AccessLogService && o.Tracing == nil
	}
	return t
}

func routesConfigure(rc *routev3.RouteConfiguration, filter string) bool {
	if _, ok := rc.GetTypedPerFilterConfig()[filter]; ok {
		return true
	}
	for _, vh := range rc.GetVirtualHosts() {
		if _, ok := vh.GetTypedPerFilterConfig()[filter]; ok {
			return true
		}
		for _, r := range vh.GetRoutes() {
			if _, ok := r.GetTypedPerFilterConfig()[filter]; ok {
				return true
			}
		}
	}
	return false
}

// plainOff are the only lines of a route that is off and asks the module
// for nothing: anything else (a body limit, off_reason no_policy, which the
// module counts and alerts are raised on) needs the module.
var plainOff = map[string]bool{"version": true, "config_version": true, "route_namespace": true, "route_name": true}

// wafAllOff reports whether the module has nothing to do on any route of
// the Gateway. It also takes challenge passes off every request; with no
// challenge configured there are none to take.
func wafAllOff(g Gateway) bool {
	if g.WAF == nil || g.Challenge != nil || hasLine(g.WAF.Config, "challenge_key_file") {
		return false
	}
	for _, l := range g.Listeners {
		if l.L4 != nil {
			continue
		}
		for _, r := range l.Routes {
			if r.Unavailable {
				// The module is turned off on it already.
				continue
			}
			off := false
			for _, line := range strings.Split(strings.TrimSuffix(r.WAFConfig, "\n"), "\n") {
				key, value, _ := strings.Cut(line, " ")
				switch {
				case line == "mode off":
					off = true
				case plainOff[key] && value != "":
				default:
					return false
				}
			}
			if !off {
				return false
			}
		}
	}
	return true
}

func hasLine(text, key string) bool {
	for _, line := range strings.Split(text, "\n") {
		if k, _, _ := strings.Cut(line, " "); k == key {
			return true
		}
	}
	return false
}

// withoutWAF takes the module's route configurations out of a table whose
// listener runs without it.
func withoutWAF(rc *routev3.RouteConfiguration) {
	for _, vh := range rc.GetVirtualHosts() {
		for _, r := range vh.GetRoutes() {
			delete(r.TypedPerFilterConfig, wafFilterName)
			if len(r.TypedPerFilterConfig) == 0 {
				r.TypedPerFilterConfig = nil
			}
		}
	}
}
