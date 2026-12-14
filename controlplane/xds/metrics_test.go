package xds

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// eventually waits for a metric the server updates on its own goroutines.
func eventually(t *testing.T, what string, get func() float64, want float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for get() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v, want %v", what, get(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The gateway names are this test's own: the metrics are process-wide.
func TestMetrics(t *testing.T) {
	s := New()
	if err := s.Publish(context.Background(), buildSnapshot(t, "infra.metrics-gw", "Block")); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(publishes.WithLabelValues("infra.metrics-gw", "published")); got != 1 {
		t.Errorf("publishes %v", got)
	}
	p := newPKI(t)
	addr := serve(t, s, p)

	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn("infra.metrics-gw"), false)
	c, _ := tls.LoadX509KeyPair(certFile, keyFile)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	node := &corev3.Node{Id: "proxy-1", Cluster: "infra.metrics-gw"}
	_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: resourcev3.ListenerType})
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	connected := func() float64 { return testutil.ToFloat64(connectedProxies.WithLabelValues("infra.metrics-gw")) }
	eventually(t, "connected", connected, 1)

	// Refuse the version, as Envoy does when it cannot apply it.
	_ = stream.Send(&discoveryv3.DiscoveryRequest{
		Node: node, TypeUrl: resourcev3.ListenerType, ResponseNonce: resp.Nonce,
		ErrorDetail: &statuspb.Status{Code: 3, Message: "refused"},
	})
	eventually(t, "rejected", func() float64 {
		return testutil.ToFloat64(rejected.WithLabelValues("infra.metrics-gw", "listener"))
	}, 1)

	conn.Close()
	eventually(t, "connected after close", connected, 0)

	before := testutil.ToFloat64(refusedStreams)
	if _, err := fetch(t, addr, p, "infra.metrics-gw", "infra.another-gw"); err == nil {
		t.Fatal("another gateway was served")
	}
	eventually(t, "refused", func() float64 { return testutil.ToFloat64(refusedStreams) }, before+1)

	if typeLabel("type.googleapis.com/anything.else") != "other" {
		t.Error("an unknown type gets a label value of its own")
	}
}
