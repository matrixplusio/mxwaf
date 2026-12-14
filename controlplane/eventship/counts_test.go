package eventship

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
)

func TestReporterHeader(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	sink := &StoreSink{}
	sink.NewStoreMetrics(reg)
	m.Received.Add(7)
	m.Dropped.WithLabelValues("invalid").Inc()
	sink.Delivered.Add(5)
	sink.Dropped.WithLabelValues("failed").Add(2)
	started := time.Now().Add(-time.Minute).Truncate(time.Second)
	r := &Reporter{Gatherer: reg, Instance: "edge-1", Started: started}
	got, err := shipcounts.Parse(r.Header(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.Counts["received"] != 7 || got.Counts["invalid"] != 1 || got.Counts["store_delivered"] != 5 || got.Counts["store_failed"] != 2 || !got.Started.Equal(started) || got.Kafka {
		t.Fatalf("%+v", got)
	}
	if _, ok := got.Counts["kafka_delivered"]; ok {
		t.Error("Kafka's counters without Kafka")
	}
	r.Kafka = true
	if got, _ := shipcounts.Parse(r.Header(), time.Now()); !got.Kafka || got.Counts["kafka_failed"] != 0 {
		t.Fatalf("%+v", got)
	}
	if (&Reporter{Gatherer: reg}).Header() != "" || (*Reporter)(nil).Header() != "" {
		t.Error("a report with no instance")
	}
}

// The batch carries the report; one without a reporter goes as before.
func TestBatchCarriesTheCounts(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get(shipcounts.Header))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	reg := prometheus.NewRegistry()
	sink := &StoreSink{URL: srv.URL, Gateway: "ns.gw", Client: srv.Client()}
	sink.NewStoreMetrics(reg)
	if err := sink.post(t.Context(), []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	sink.Counts = &Reporter{Gatherer: reg, Instance: "p", Started: time.Now()}
	if err := sink.post(t.Context(), []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "" || got[1] == "" {
		t.Fatalf("%q", got)
	}
}
