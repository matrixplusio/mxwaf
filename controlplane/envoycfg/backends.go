package envoycfg

import (
	"slices"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	// MaxBackendsPerRoute is Gateway API's own bound on a rule's backends.
	MaxBackendsPerRoute = 16
	// MaxBackendWeight is Gateway API's bound on one backend's weight.
	MaxBackendWeight = 1_000_000
)

// WeightedBackend is one backend of a route that splits its traffic.
type WeightedBackend struct {
	Backend Backend
	// Weight is the backend's share against the others' sum; 0 sends it
	// nothing.
	Weight uint32
	// RequestHeaders and ResponseHeaders change headers of the requests sent
	// to this backend alone, and of its responses.
	RequestHeaders, ResponseHeaders HeaderMods
}

// backends lists a route's backends: Split when set, else the single
// Backend at weight 1.
func (r Route) backends() []WeightedBackend {
	if r.NoBackend || r.Redirect != nil || r.DirectResponse != nil {
		return nil
	}
	if len(r.Split) > 0 {
		return r.Split
	}
	return []WeightedBackend{{Backend: r.Backend, Weight: 1}}
}

// clusterBackends lists every backend a route needs a cluster for: its own,
// its mirrors' and its authentication's.
func (r Route) clusterBackends() []WeightedBackend {
	out := slices.Clone(r.backends())
	for _, m := range r.Mirrors {
		out = append(out, WeightedBackend{Backend: mirrorOf(m.Backend)})
	}
	for _, b := range r.authBackends() {
		out = append(out, WeightedBackend{Backend: b})
	}
	return out
}

// BackendNames lists a route's distinct backend names, its mirrors'
// included; each is one cluster of the gateway.
func BackendNames(r Route) []string {
	var names []string
	for _, wb := range r.clusterBackends() {
		if !slices.Contains(names, wb.Backend.Name) {
			names = append(names, wb.Backend.Name)
		}
	}
	return names
}

// totalWeight is the sum of a route's weights; 0 means no backend is to
// receive anything. The invalid backends' share is not in it: a route with
// nothing else answers 500 as a whole.
func (r Route) totalWeight() uint64 {
	var t uint64
	for _, b := range r.backends() {
		t += uint64(b.Weight)
	}
	return t
}

// noBackendStatus answers a route whose backends all have weight 0, as
// Gateway API asks.
const noBackendStatus = 500

// routeAction sends a route's requests to its backend, or splits them.
func routeAction(g Gateway, r Route, https bool) *routev3.Route_Route {
	a := routeTarget(g, r)
	// Mirrors are left out: the key picks the endpoint of the request's own
	// backend.
	a.Route.HashPolicy = hashPolicy(r.backends(), https)
	applyRewrite(a.Route, r)
	applyMirrors(a.Route, g, r)
	a.Route.RetryPolicy = retryPolicy(r)
	if r.RequestTimeout > 0 {
		a.Route.Timeout = durationpb.New(r.RequestTimeout)
	}
	if r.GRPC {
		grpcStreamLimits(a.Route, r)
	}
	// Envoy cannot carry an HTTP/1 upgrade to an HTTP/2 backend, and a gRPC
	// route has nothing to upgrade to: turned off here rather than left to
	// fail at the backend.
	if !g.WebSocketOff && r.http2Backend() {
		a.Route.UpgradeConfigs = []*routev3.RouteAction_UpgradeConfig{{
			UpgradeType: webSocketUpgrade,
			Enabled:     wrapperspb.Bool(false),
		}}
	}
	return a
}

// http2Backend reports whether any of the route's backends speaks HTTP/2.
func (r Route) http2Backend() bool {
	return slices.ContainsFunc(r.backends(), func(wb WeightedBackend) bool { return wb.Backend.HTTP2 })
}

// invalidClusterName names no cluster: a backend name cannot start with a
// dot. The invalid backends' share of a split is sent there, and Envoy
// answers it with the route's cluster-not-found status, set to 500.
func invalidClusterName(g Gateway) string { return g.Name + "/.mxwaf-invalid-backend" }

func routeTarget(g Gateway, r Route) *routev3.Route_Route {
	if len(r.Split) == 0 {
		return &routev3.Route_Route{Route: &routev3.RouteAction{
			ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: clusterName(g, r.Backend)},
		}}
	}
	wc := &routev3.WeightedCluster{}
	for _, b := range r.Split {
		// Weight 0 is left out rather than listed: Envoy would refuse a
		// list whose weights are all 0, and listed it does nothing.
		if b.Weight == 0 {
			continue
		}
		cw := &routev3.WeightedCluster_ClusterWeight{
			Name:   clusterName(g, b.Backend),
			Weight: wrapperspb.UInt32(b.Weight),
		}
		cw.RequestHeadersToAdd, cw.RequestHeadersToRemove = headerOptions(b.RequestHeaders)
		cw.ResponseHeadersToAdd, cw.ResponseHeadersToRemove = headerOptions(b.ResponseHeaders)
		wc.Clusters = append(wc.Clusters, cw)
	}
	a := &routev3.RouteAction{ClusterSpecifier: &routev3.RouteAction_WeightedClusters{WeightedClusters: wc}}
	if r.InvalidWeight > 0 {
		wc.Clusters = append(wc.Clusters, &routev3.WeightedCluster_ClusterWeight{
			Name:   invalidClusterName(g),
			Weight: wrapperspb.UInt32(r.InvalidWeight),
		})
		a.ClusterNotFoundResponseCode = routev3.RouteAction_INTERNAL_SERVER_ERROR
	}
	directCluster(a)
	return &routev3.Route_Route{Route: a}
}

// directCluster names the cluster of a split left with one entry directly,
// which spares Envoy picking among one: only where that entry carries
// nothing a plain cluster cannot (headers of its own, filter configurations,
// a host rewrite) and no invalid share has set a status of its own.
func directCluster(a *routev3.RouteAction) {
	wc := a.GetWeightedClusters()
	if wc == nil || len(wc.GetClusters()) != 1 || a.GetClusterNotFoundResponseCode() != routev3.RouteAction_SERVICE_UNAVAILABLE {
		return
	}
	cw := wc.GetClusters()[0]
	only := &routev3.WeightedCluster_ClusterWeight{Name: cw.GetName(), Weight: cw.GetWeight()}
	if !proto.Equal(cw, only) || wc.GetTotalWeight() != nil || wc.GetRuntimeKeyPrefix() != "" || wc.GetRandomValueSpecifier() != nil {
		return
	}
	a.ClusterSpecifier = &routev3.RouteAction_Cluster{Cluster: cw.GetName()}
}
