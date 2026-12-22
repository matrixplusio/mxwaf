package xds

import (
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// The gateway label only ever takes names from authenticated client
// certificates or from the control plane's own snapshots: its values are
// bounded by the certificates issued and the gateways that ever existed since
// this process started, and they are not forgotten when a gateway goes.
var (
	connectedProxies = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_xds_connected_proxies",
		Help: "Proxy streams open, by the gateway their certificate is of.",
	}, []string{"gateway"})
	rejected = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_xds_rejected_total",
		Help: "Configuration a proxy refused (NACK), by gateway and resource type. The proxy keeps its previous configuration.",
	}, []string{"gateway", "type"})
	accessLogStreams = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_xds_access_log_streams_total",
		Help: "Access log streams from proxies, by outcome: opened, refused (the certificate is of no gateway served here), busy (too many open: the entries a refused stream carried are lost, and not counted in mxwaf_access_log_dropped_total).",
	}, []string{"outcome"})
	refusedStreams = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mxwaf_xds_refused_requests_total",
		Help: "Streams and requests refused because the proxy's certificate is of no gateway, or not of the one it claims.",
	})
	removedGateways = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_xds_removed_total",
		Help: "Snapshots dropped because their gateway was deleted or is no longer served here, by gateway.",
	}, []string{"gateway"})
	proxiesWithoutSnapshot = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_xds_proxies_without_snapshot",
		Help: "Proxy streams open on this replica for a gateway with no snapshot on it, by gateway (streams, not proxies; add up over the replicas): proxies that run whatever they had and get nothing new, and if restarted do not come up. Brief after a control plane starts; lasting, the gateway is gone or not served.",
	}, []string{"gateway"})
	// Let through by rule, so to be alerted on rather than found out.
	contextSkipped = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_context_skipped_routes",
		Help: "Routes in effect running without the context layer they asked for, their definition being unavailable as the control plane sees it, by gateway. A definition a proxy alone cannot read is not among them: the module skips the layer and counts context-unavailable.",
	}, []string{"gateway"})
	uninspectedRoutes = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_uninspected_routes",
		Help: "Routes in effect served without inspection, having no usable WAF configuration, by gateway. Routes set to mode Off are not among them.",
	}, []string{"gateway"})
	// The label is not "namespace": a scrape's target label of that name would
	// take it over.
	quotaEvicted = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_quota_evicted_routes",
		Help: "Routes that gave way to their own namespace's quota of WAF configuration, by gateway and namespace: served uninspected, or answering 503 if set to refuse.",
	}, []string{"gateway", "route_namespace"})
	totalEvicted = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_total_evicted_routes",
		Help: "Routes that gave way to the gateway's total of WAF configurations with the namespaces within their quotas, by gateway and namespace. Unlike a quota, this can come of what other namespaces hold.",
	}, []string{"gateway", "route_namespace"})
	rejectedRoutes = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_rejected_routes",
		Help: "Routes answering 503 because they are set to refuse rather than go unchecked (context.onFailure: Reject), by gateway. The WAF module is off on them, so it counts nothing.",
	}, []string{"gateway"})
	eventsEnabled = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_events_enabled",
		Help: "1 when the gateways' WAF module is told to write decision events, 0 when what passes leaves counts only.",
	})
	degradedRoutes = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_degraded_routes",
		Help: "Routes in effect on less than their policies ask for, one of those not having been applied, by gateway: settings such as refusing what cannot be judged may be gone.",
	}, []string{"gateway"})
	publishes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_xds_publishes_total",
		Help: "Built snapshots handed to the xDS server, put into effect or refused there, by gateway and result. Configurations that could not be built are counted in mxwaf_config_refused_total.",
	}, []string{"gateway", "result"})
)

func init() {
	metrics.Registry.MustRegister(connectedProxies, rejected, refusedStreams, accessLogStreams, publishes, removedGateways, proxiesWithoutSnapshot, contextSkipped, uninspectedRoutes, degradedRoutes, quotaEvicted, totalEvicted, rejectedRoutes, eventsEnabled)
}

// SetEventsEnabled says whether decision events are written.
func SetEventsEnabled(on bool) {
	if on {
		eventsEnabled.Set(1)
		return
	}
	eventsEnabled.Set(0)
}

// typeLabel names a resource type for a label; a type this server does not
// serve is "other", so a proxy cannot add label values.
func typeLabel(url string) string {
	switch url {
	case resourcev3.ListenerType:
		return "listener"
	case resourcev3.ClusterType:
		return "cluster"
	case resourcev3.SecretType:
		return "secret"
	case resourcev3.RouteType:
		return "route"
	case resourcev3.EndpointType:
		return "endpoint"
	case resourcev3.ExtensionConfigType:
		return "extension"
	}
	return "other"
}
