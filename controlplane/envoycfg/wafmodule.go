package envoycfg

import (
	"strconv"
	"strings"
)

// The WAF module is in every HTTP listener's filter chain, off by default,
// and turned on by the route table for each route it has something to do on
// (routeConfig). Turning inspection on or off is then a change of the route
// table alone: open connections take it at once, nothing drains, and the
// module's filter configuration, which holds its ban and rate tables, stays.

// idleRouteKeys are the only lines a route's configuration may have, besides
// "version 1" and "mode off", for the module to have nothing to do on it.
// Anything else needs it: a body limit, and off_reason no_policy above all,
// whose passes the module counts and writes events for.
var idleRouteKeys = map[string]bool{"config_version": true, "route_namespace": true, "route_name": true}

// quietGlobalKeys are the only gateway-wide lines that ask nothing of the
// module on a route that is plainly off: the rules it loads and where its
// events go. Anything else keeps it on every route, a key added later
// included: event_clean (an event for each request of a route that is off),
// challenge_key_file (passes to take off requests, in cookies the proxy
// cannot strip on its own), behavior_release (what lifting bans counted
// waits for a request through the module).
var quietGlobalKeys = map[string]bool{"rules": true, "rules_sha256": true, "event_log": true, "event_detail": true}

// wafIdle reports whether the module has nothing to do on a route, which
// then goes without it. It errs towards running the module: a route that
// did not get the policy aimed at it (KeepWAF), or anything in either text
// not known to be quiet, keeps it on. A challenge service alone does not:
// its own route is turned on apart (challengeRoute), and without keys
// (challenge_key_file) the module checks no passes; a pass cookie it would
// have taken off is one for this host, bound to it, as on a gateway without
// the service (whose route is then left out: challengeIssued).
func wafIdle(g Gateway, r Route) bool { return wafIdler(g)(r) }

// wafIdler is wafIdle for the routes of one gateway, reading its
// gateway-wide text once rather than for every route of every virtual host.
func wafIdler(g Gateway) func(Route) bool {
	if g.WAF == nil || !quietGlobal(g.WAF.Config) {
		return func(Route) bool { return false }
	}
	return func(r Route) bool { return !r.KeepWAF && idleRoute(r.WAFConfig) }
}

// textLines splits a configuration text of version 1 into its other lines, or
// says it is not one.
func textLines(text string) ([]string, bool) {
	rest, ok := strings.CutPrefix(text, "version 1\n")
	if !ok || !strings.HasSuffix(rest, "\n") {
		return nil, false
	}
	return strings.Split(strings.TrimSuffix(rest, "\n"), "\n"), true
}

func quietGlobal(text string) bool {
	ls, ok := textLines(text)
	if !ok {
		return false
	}
	for _, line := range ls {
		key, value, _ := strings.Cut(line, " ")
		if !quietGlobalKeys[key] || value == "" {
			return false
		}
	}
	return true
}

// idleRoute reports whether a route's text is "mode off" with nothing the
// module would act on.
func idleRoute(text string) bool {
	ls, ok := textLines(text)
	if !ok {
		return false
	}
	off := false
	for _, line := range ls {
		key, value, _ := strings.Cut(line, " ")
		switch {
		case line == "mode off" && !off:
			off = true
		case idleRouteKeys[key] && value != "" && !strings.Contains(value, " "):
		default:
			return false
		}
	}
	return off
}

// challengeIssued reports whether the challenge service's route and cluster
// go in: only where a route can send a client to the service. The module
// demands a pass only with keys to check it (challenge_key_file) and only
// on a route whose behaviour layer is on, which also enforces demands that
// another route made, so any such route keeps them. It errs towards keeping
// them: a text it cannot read counts as one that can challenge. Passes are
// still taken off requests where keys exist (checksPasses), with or without
// the route.
func challengeIssued(g Gateway) bool {
	if g.Challenge == nil || g.WAF == nil {
		return false
	}
	if _, ok := textLines(g.WAF.Config); ok && !hasLine(g.WAF.Config, "challenge_key_file") {
		return false
	}
	idle := wafIdler(g)
	for _, l := range g.Listeners {
		if l.L4 != nil {
			continue
		}
		for _, r := range l.Routes {
			// routeConfig leaves the module off on these.
			if r.WAFConfig == "" || r.Unavailable || idle(r) {
				continue
			}
			ls, ok := textLines(r.WAFConfig)
			if !ok {
				return true
			}
			for _, line := range ls {
				// A waiting room sends browsers to its page, which the
				// service serves too.
				if key, _, _ := strings.Cut(line, " "); key == "behavior" || strings.HasPrefix(key, "behavior_") || key == "waiting_room" {
					return true
				}
			}
		}
	}
	return false
}

// wafBufferBytes is the stream buffer limit of a route the module is on: the
// most the module reads of a response body, and never less than the
// connection's own limit. Request bodies are not counted: the module raises
// the limit of a stream it holds for inspection, as far as the bytes it has
// counted against its memory ceiling, so that a route's inspection limit
// does not let every stream on it buffer that much. The router keeps a
// request body for a retry only within this limit, so a larger body is not
// retried. A value that cannot be read counts as nothing to inspect.
func wafBufferBytes(text string) uint64 {
	response := uint64(0)
	ls, _ := textLines(text)
	for _, line := range ls {
		key, value, _ := strings.Cut(line, " ")
		if key != "inspect_response_bytes" {
			continue
		}
		if v, err := strconv.ParseUint(value, 10, 64); err == nil {
			response = v
		}
	}
	return max(response, connectionBufferBytes)
}

// checksPasses reports whether the module checks challenge passes on this
// gateway, and so must read the pass header itself: it has the keys.
// Elsewhere the header can only be forged or meant for another gateway, and
// the early sanitizer drops it, on routes without the module too.
func checksPasses(g Gateway, trim chainTrim) bool {
	return g.WAF != nil && !trim.waf && hasLine(g.WAF.Config, "challenge_key_file")
}
