package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// configRefused counts configurations that could not be built for a
// Gateway of this class. Its proxies keep running the previous one, which
// nothing else in the metrics would show.
var configRefused = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_config_refused_total",
	Help: "Gateway configurations that could not be built; the gateway's proxies keep the previous one. By gateway, as namespace/name.",
}, []string{"gateway"})

// challengeKeysMissing is 1 while the gateway that mounts the challenge keys
// is configured without them: its routes' challenge actions only record.
var challengeKeysMissing = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "mxwaf_challenge_keys_missing",
	Help: "1 while the gateway given the challenge keys has none it can read yet (missing, invalid, or too new for the pods to have them); challenge actions then only record.",
})

// endpointsCut counts, per Gateway, the backends served with fewer
// endpoints than they have because the endpoint quotas ran out.
var endpointsCut = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "mxwaf_controlplane_endpoints_cut_backends",
	Help: "Backends served with fewer endpoints than their Service has, the endpoint quotas being used up; the routes stay served and their status says so. By gateway, as namespace.name.",
}, []string{"gateway"})

// accessObjects and groupEntries say what the cache holds of IP groups and
// access policies: their memory has no bound across namespaces, only per
// namespace, so it is watched (review 5 H-3).
var (
	accessObjects = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_cached_access_objects",
		Help: "IP groups and access policies the control plane's cache holds, by kind: they take its memory whether or not they are in effect.",
	}, []string{"kind"})
	groupEntries = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_ipgroup_entries",
		Help: "Entries of all IP groups the control plane's cache holds, in effect or not; a namespace at every bound holds 65,536, about 4.6 MiB of objects.",
	})
)

func init() {
	metrics.Registry.MustRegister(configRefused, challengeKeysMissing, endpointsCut, accessObjects, groupEntries)
}
