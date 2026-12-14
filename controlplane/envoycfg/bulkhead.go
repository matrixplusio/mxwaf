package envoycfg

import (
	"fmt"
	"slices"
	"strings"
)

// The module's bulkhead (crates/envoy-module/src/bulkhead.rs) holds the
// requests a backend is sent while their bodies are still arriving to a
// share of its connections, and each client network to a share of that:
// each such request holds one of the backend's connections for as long as
// its client takes, and a few HTTP/2 connections carry hundreds. Short
// requests always find the other half.
const (
	bulkheadBackendShare = 2
	// bulkheadSourceMin keeps an office or a carrier NAT, many users on one
	// network, from being held to a handful.
	bulkheadSourceMin     = 8
	bulkheadSourceDivisor = 16
)

// WithBulkhead is the text a route's module is turned on with, its bulkhead
// lines included: what the snapshot measures against MaxWAFText, so that the
// lines added here can never take a text past what the module accepts.
func WithBulkhead(g Gateway, r Route) string {
	return withBulkhead(g, r)
}

// withBulkhead adds the bulkhead lines to a route's WAF configuration: one
// per backend the route forwards to, by its cluster name, which is what the
// module sees once the route has picked a backend. Nothing without a
// connection cap to share (file mode) or a WAF filter to count with.
func withBulkhead(g Gateway, r Route) string {
	if g.WAF == nil || g.BackendConnections == 0 || r.WAFConfig == "" || r.Unavailable {
		return r.WAFConfig
	}
	var lines []string
	for _, wb := range r.backends() {
		// An HTTP/2 backend (gRPC, h2c) carries every stream on a few shared
		// connections and its request count is not capped (retry.go): a slow
		// stream holds no connection and fills no limit, while a long gRPC
		// stream held to a pace would be cut. A backend that may only
		// negotiate HTTP/2 (TLS with ALPN) is still counted.
		if wb.Backend.HTTP2 {
			continue
		}
		// The cluster's cap, a policy's held to the proxy's (capConnections).
		limit := g.BackendConnections
		if p := wb.Backend.Policy; p != nil && p.CircuitBreaker != nil && p.CircuitBreaker.MaxConnections > 0 {
			limit = min(p.CircuitBreaker.MaxConnections, g.BackendConnections)
		}
		share := max(limit/bulkheadBackendShare, 1)
		source := min(max(share/bulkheadSourceDivisor, bulkheadSourceMin), share)
		line := fmt.Sprintf("bulkhead %s %d %d", clusterName(g, wb.Backend), share, source)
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 || !strings.HasSuffix(r.WAFConfig, "\n") {
		return r.WAFConfig
	}
	return r.WAFConfig + strings.Join(lines, "\n") + "\n"
}
