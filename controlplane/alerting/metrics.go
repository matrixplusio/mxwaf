package alerting

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	sentTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_alerting_sent_total",
		Help: "Tries at sending an alert message, by channel type and result: sent, retrying (failed, to be tried again), failed (given up).",
	}, []string{"channel_type", "result"})
	droppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_alerting_dropped_total",
		Help: "Alert messages dropped before being sent, by channel type and reason: queue-full (the channel's queue was full, the oldest was dropped).",
	}, []string{"channel_type", "reason"})
	firingGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "mxwaf_alerting_firing",
		Help: "Alerts firing, by category, as the leader's notifier sees them (0 on the other replicas).",
	}, []string{"category"})
	sourceErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_alerting_source_errors_total",
		Help: "Looks for alerts that failed, by category: its alerts stay as they were, neither fired nor resolved.",
	}, []string{"category"})
	configErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mxwaf_alerting_config_errors_total",
		Help: "Readings of the alerting settings that failed; the last ones read stay in effect.",
	})
)

func init() {
	metrics.Registry.MustRegister(sentTotal, droppedTotal, firingGauge, sourceErrors, configErrors)
}
