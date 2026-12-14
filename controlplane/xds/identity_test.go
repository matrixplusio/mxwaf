package xds

import (
	"context"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

// A Gateway whose namespace and name are longer than a common name may be is
// served all the same: its certificate names a hash.
func TestLongGatewayIsServedByItsHashCertificate(t *testing.T) {
	key := "tenant-with-a-rather-long-namespace." + strings.Repeat("g", 42)
	if len(key) != 78 {
		t.Fatalf("the key is %d long", len(key))
	}
	s := New()
	snap := buildSnapshot(t, key, "Block")
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	if len(cn(key)) != 55 {
		t.Fatalf("common name %q", cn(key))
	}
	resp, err := fetch(t, addr, p, key, key)
	if err != nil || resp.VersionInfo != snap.Versions.Listeners {
		t.Fatalf("%v %v", resp, err)
	}
}

// Every way of claiming a gateway the certificate is not of is refused and
// counted, and none of them is counted as connected.
func TestIdentityRefusals(t *testing.T) {
	s := New()
	for _, gw := range []string{"infra.edge", "infra.internal"} {
		if err := s.Publish(context.Background(), buildSnapshot(t, gw, "Block")); err != nil {
			t.Fatal(err)
		}
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	node := func(cluster string) *corev3.Node { return &corev3.Node{Id: "p", Cluster: cluster} }
	for _, c := range []struct {
		what, cert string
		node       *corev3.Node
	}{
		{"a hash of no gateway", "gw-0000000000000000", node("infra.edge")},
		{"the earlier 16-digit common name", "gw-" + gatewayid.Hash("infra", "edge"), node("infra.edge")},
		{"a claim of the certificate's own name", cn("infra.edge"), node(cn("infra.edge"))},
		{"another gateway's certificate", cn("infra.internal"), node("infra.edge")},
		{"another gateway's old common name", "infra.internal", node("infra.edge")},
		{"an old common name claiming its hash", "infra.edge", node(cn("infra.edge"))},
		{"an old common name differing in case", "Infra.edge", node("infra.edge")},
		{"upper-case hash", strings.ToUpper(cn("infra.edge")), node("infra.edge")},
		{"no node", cn("infra.edge"), nil},
		{"no dot", cn("infra.edge"), node("infraedge")},
		{"empty", cn("infra.edge"), node("")},
		{"slash", cn("infra.edge"), node("infra/edge")},
		{"upper case", cn("infra.edge"), node("Infra.edge")},
		{"empty namespace", cn("infra.edge"), node(".infra.edge")},
		{"empty label", cn("infra.edge"), node("infra..edge")},
		{"trailing dot", cn("infra.edge"), node("infra.edge.")},
		{"NUL", cn("infra.edge"), node("infra.edge\x00")},
		{"too long", cn("infra.edge"), node("infra." + strings.Repeat("a.", 124) + "edge")},
	} {
		before := testutil.ToFloat64(refusedStreams)
		resp, err := fetchAs(t, addr, p, c.cert, c.node, resourcev3.ListenerType)
		if err == nil {
			t.Errorf("%s: served %v", c.what, resp.VersionInfo)
			continue
		}
		eventually(t, c.what, func() float64 { return testutil.ToFloat64(refusedStreams) }, before+1)
	}
	for _, gw := range []string{"infra.edge", "infra.internal"} {
		if got := testutil.ToFloat64(connectedProxies.WithLabelValues(gw)); got != 0 {
			t.Errorf("%s: %v connected", gw, got)
		}
	}
	// And the certificate of the gateway claimed is served.
	if _, err := fetch(t, addr, p, "infra.edge", "infra.edge"); err != nil {
		t.Fatal(err)
	}
}

// Once bound, a stream cannot move to another gateway, even one the same
// certificate would not be refused for on a stream of its own.
func TestBoundStreamKeepsItsGateway(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.internal", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.edge")
	_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.internal"}, TypeUrl: resourcev3.ClusterType})
	for {
		if _, err := stream.Recv(); err != nil {
			if !strings.Contains(err.Error(), "not of the gateway claimed") {
				t.Errorf("ended with %v", err)
			}
			return
		}
	}
}

// A certificate naming the gateway itself, as file mode's are and those
// issued before the hash, is served with no setting.
func TestOldCommonNameIsServed(t *testing.T) {
	s := New()
	snap := buildSnapshot(t, "infra.edge", "Block")
	_ = s.Publish(context.Background(), snap)
	p := newPKI(t)
	addr := serve(t, s, p)
	resp, err := fetchAs(t, addr, p, "infra.edge", &corev3.Node{Id: "p", Cluster: "infra.edge"}, resourcev3.ListenerType)
	if err != nil || resp.VersionInfo != snap.Versions.Listeners {
		t.Fatalf("%v %v", resp, err)
	}
}

// File mode keeps a certificate naming its gateway, and nothing else.
func TestFileModeCommonNameIsTheGateway(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "edge", "Block"))
	_ = s.Publish(context.Background(), buildSnapshot(t, "other", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	if _, err := fetchAs(t, addr, p, "edge", &corev3.Node{Id: "p", Cluster: "edge"}, resourcev3.ListenerType); err != nil {
		t.Fatal(err)
	}
	if _, err := fetchAs(t, addr, p, "edge", &corev3.Node{Id: "p", Cluster: "other"}, resourcev3.ListenerType); err == nil {
		t.Error("another gateway was served")
	}
	if _, err := fetchAs(t, addr, p, "edge", nil, resourcev3.ListenerType); err == nil {
		t.Error("served with no node")
	}
}
