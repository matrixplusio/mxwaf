package eventship

import (
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
)

// counterNames map this sidecar's metrics to the report's counters: what the
// event store is told is exactly what /metrics shows here.
var counterNames = map[[2]string]string{
	{"mxwaf_eventship_received_total", ""}:                 "received",
	{"mxwaf_eventship_dropped_total", "invalid"}:           "invalid",
	{"mxwaf_eventship_delivered_total", ""}:                "kafka_delivered",
	{"mxwaf_eventship_dropped_total", "buffer-full"}:       "kafka_buffer_full",
	{"mxwaf_eventship_dropped_total", "failed"}:            "kafka_failed",
	{"mxwaf_eventship_store_delivered_total", ""}:          "store_delivered",
	{"mxwaf_eventship_store_dropped_total", "buffer-full"}: "store_buffer_full",
	{"mxwaf_eventship_store_dropped_total", "failed"}:      "store_failed",
	{"mxwaf_eventship_store_skipped_total", ""}:            "store_skipped",
}

// Reporter writes this sidecar's counters as the counts header of every
// batch it sends the event store.
type Reporter struct {
	Gatherer prometheus.Gatherer
	Instance string
	Started  time.Time
	// Kafka says the sidecar writes to Kafka too: its Kafka counters are
	// then the report's, and left out otherwise.
	Kafka bool
}

// Header is the value of the counts header now, or "" when it cannot be
// made: the batch then goes without, as from a sidecar before reports.
func (r *Reporter) Header() string {
	if r == nil || r.Instance == "" {
		return ""
	}
	families, err := r.Gatherer.Gather()
	if err != nil {
		return ""
	}
	counts := map[string]uint64{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			reason := ""
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" {
					reason = l.GetValue()
				}
			}
			name, ok := counterNames[[2]string{f.GetName(), reason}]
			if !ok || !r.Kafka && strings.HasPrefix(name, "kafka_") {
				continue
			}
			if v := m.GetCounter().GetValue(); v >= 0 && v <= shipcounts.MaxCount {
				counts[name] = uint64(v)
			}
		}
	}
	return shipcounts.Format(shipcounts.Report{Instance: r.Instance, Started: r.Started, Kafka: r.Kafka, Counts: counts})
}
