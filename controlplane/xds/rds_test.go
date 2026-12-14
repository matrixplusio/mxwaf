package xds

import (
	"context"
	"encoding/pem"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// A route changing reaches a connected proxy as a route table alone: the
// listener keeps its version and bytes and is not sent again, so the proxy
// has nothing to drain. Whether Envoy really keeps its connections is for a
// real proxy to show; this shows what it is sent.
func TestRouteChangeLeavesTheListenerAlone(t *testing.T) {
	s := New()
	first := buildSnapshotOn(t, "infra.edge", "Observe", 8080)
	second := buildSnapshotOn(t, "infra.edge", "Block", 8080)
	if first.Versions.Listeners != second.Versions.Listeners || first.Versions.Routes == second.Versions.Routes ||
		first.Versions.Clusters != second.Versions.Clusters || first.Versions.Endpoints != second.Versions.Endpoints {
		t.Fatalf("versions %+v and %+v", first.Versions, second.Versions)
	}
	for i := range first.Resources.Listeners {
		a, _ := proto.MarshalOptions{Deterministic: true}.Marshal(first.Resources.Listeners[i])
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(second.Resources.Listeners[i])
		if string(a) != string(b) {
			t.Fatal("the listener's bytes changed with a route")
		}
	}
	_ = s.Publish(context.Background(), first)
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.edge")
	node := &corev3.Node{Id: "p", Cluster: "infra.edge"}
	ask := func(typ, version, nonce string, names ...string) {
		t.Helper()
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: typ, VersionInfo: version, ResponseNonce: nonce, ResourceNames: names}); err != nil {
			t.Fatal(err)
		}
	}
	ask(resourcev3.ListenerType, "", "")
	l, err := stream.Recv()
	if err != nil || l.VersionInfo != first.Versions.Listeners {
		t.Fatalf("listeners: %v %v", l, err)
	}
	ask(resourcev3.ListenerType, l.VersionInfo, l.Nonce)
	ask(resourcev3.RouteType, "", "", "infra.edge/http")
	r, err := stream.Recv()
	if err != nil || r.TypeUrl != resourcev3.RouteType || r.VersionInfo != first.Versions.Routes || len(r.Resources) != 1 {
		t.Fatalf("routes: %v %v", r, err)
	}
	ask(resourcev3.RouteType, r.VersionInfo, r.Nonce, "infra.edge/http")
	waitForWatch(t, s, "infra.edge")

	if err := s.Publish(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	r, err = stream.Recv()
	if err != nil || r.TypeUrl != resourcev3.RouteType || r.VersionInfo != second.Versions.Routes {
		t.Fatalf("after the change: %v %v", r, err)
	}
	ask(resourcev3.RouteType, r.VersionInfo, r.Nonce, "infra.edge/http")
	nothingFor(t, stream, 300*time.Millisecond)
}

// A backend's TLS settings changing reach a connected proxy as a cluster and
// its endpoints. Envoy keeps a changed EDS cluster warming, with the old one
// serving and further cluster updates held back, until endpoints come for
// it; asking again for a version it has gets it nothing. Found on a real
// proxy: a new CA was taken in but the old one trusted until a restart.
func TestClusterChangeSendsItsEndpoints(t *testing.T) {
	ca := func() []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newPKI(t).ca.Raw})
	}
	withCA := func(pemCA []byte) *snapshot.Snapshot {
		gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"infra.edge","waf":{"mode":"Observe"},"listeners":[{"name":"http","port":8080,"routes":[
			{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}]}}]}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		in := snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}})
		in.Gateway.Listeners[0].Routes[0].Backend.TLS = &envoycfg.UpstreamTLS{ServerName: "web.example.com", CAPEM: pemCA}
		snap, err := snapshot.Build(in)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	first, second := withCA(ca()), withCA(ca())
	s := New()
	if err := s.Publish(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.edge")
	node := &corev3.Node{Id: "p", Cluster: "infra.edge"}
	ask := func(typ, version, nonce string, names ...string) {
		t.Helper()
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: typ, VersionInfo: version, ResponseNonce: nonce, ResourceNames: names}); err != nil {
			t.Fatal(err)
		}
	}
	recv := func(typ string) *discoveryv3.DiscoveryResponse {
		t.Helper()
		resp, err := stream.Recv()
		if err != nil || resp.TypeUrl != typ {
			t.Fatalf("want %s: %v %v", typ, resp, err)
		}
		return resp
	}
	const name = "infra.edge/web"
	ask(resourcev3.ClusterType, "", "")
	c := recv(resourcev3.ClusterType)
	ask(resourcev3.ClusterType, c.VersionInfo, c.Nonce)
	ask(resourcev3.EndpointType, "", "", name)
	e := recv(resourcev3.EndpointType)
	ask(resourcev3.EndpointType, e.VersionInfo, e.Nonce, name)
	for deadline := time.Now().Add(5 * time.Second); s.cache.GetStatusInfo("infra.edge").GetNumWatches() < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the watches did not come up")
		}
	}

	if err := s.Publish(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	c2 := recv(resourcev3.ClusterType)
	if c2.VersionInfo != second.Versions.Clusters {
		t.Fatalf("cluster version %q", c2.VersionInfo)
	}
	// As Envoy does: the new cluster asks for its endpoints with what it has,
	// and holds back its acknowledgement of the clusters until it gets them.
	ask(resourcev3.EndpointType, e.VersionInfo, e.Nonce, name)
	e2 := recv(resourcev3.EndpointType)
	if e2.VersionInfo == e.VersionInfo || e2.VersionInfo != second.Versions.Endpoints || len(e2.Resources) != 1 {
		t.Fatalf("endpoints %q (had %q), %d resources", e2.VersionInfo, e.VersionInfo, len(e2.Resources))
	}
}

// A version is in effect on a proxy once it took every kind that serves a
// request; one that changed only route tables needs only those taken.
func TestConfirmedNeedsEveryKindThatServes(t *testing.T) {
	s := New()
	answering(s, 1, "infra.edge")
	first := buildSnapshotOn(t, "infra.edge", "Observe", 8080)
	_ = s.Publish(context.Background(), first)
	ack(s, 1, first.Versions.Listeners)
	if got := s.Standing("infra.edge"); got.Confirmed != 0 {
		t.Errorf("listeners alone: %+v", got)
	}
	ackAll(s, 1, first)
	if got := s.Standing("infra.edge"); got.Confirmed != 1 {
		t.Errorf("all taken: %+v", got)
	}
	second := buildSnapshotOn(t, "infra.edge", "Block", 8080)
	_ = s.Publish(context.Background(), second)
	if got := s.Standing("infra.edge"); got.Confirmed != 0 {
		t.Errorf("new route tables not taken yet: %+v", got)
	}
	s.observe(1, &discoveryv3.DiscoveryRequest{TypeUrl: resourcev3.RouteType, VersionInfo: second.Versions.Routes})
	if got := s.Standing("infra.edge"); got.Confirmed != 1 {
		t.Errorf("route tables taken, the rest unchanged: %+v", got)
	}
	// Endpoints behind count as well.
	s.observe(1, &discoveryv3.DiscoveryRequest{TypeUrl: resourcev3.EndpointType, VersionInfo: "older"})
	if got := s.Standing("infra.edge"); got.Confirmed != 0 {
		t.Errorf("endpoints behind: %+v", got)
	}
	// A refused route table is said to be one, in its own version.
	nack(s, 1, first.Versions.Routes, "no")
	if got := s.Rejected("infra.edge"); got == "" {
		t.Error("route refusal not reported")
	}
}

// Every kind is in the snapshot with a version even when it holds nothing:
// the cache does not answer a first request for a kind it has no version of,
// and with no fetch timeout the proxy would wait for good. Here no cluster
// takes endpoints over EDS and there are no secrets.
func TestEmptyRouteAndEndpointKindsAreAnswered(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"infra.edge","waf":{"mode":"Observe"},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web-edge","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"web.internal","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Resources.Endpoints) != 0 || len(snap.Resources.Secrets) != 0 {
		t.Fatalf("the test needs empty kinds: %v", snap.Resources)
	}
	s := New()
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	node := &corev3.Node{Id: "p", Cluster: "infra.edge"}
	for typ, want := range map[string]string{
		resourcev3.EndpointType: snap.Versions.Endpoints, resourcev3.SecretType: snap.Versions.Secrets,
		resourcev3.RouteType: snap.Versions.Routes, resourcev3.ClusterType: snap.Versions.Clusters,
	} {
		stream := proxyStream(t, addr, p, "infra.edge")
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: typ}); err != nil {
			t.Fatal(err)
		}
		resp, err := stream.Recv()
		if err != nil || resp.VersionInfo != want {
			t.Errorf("%s: %v %v", typ, resp, err)
		}
	}
}

// The snapshot handed to the cache is consistent: every route table and
// endpoint set a listener or cluster names, and nothing more.
func TestPrepareCarriesEveryKind(t *testing.T) {
	snap := buildSnapshot(t, "infra.edge", "Observe")
	out, err := prepare(snap)
	if err != nil {
		t.Fatal(err)
	}
	for typ, want := range map[string]string{
		resourcev3.ListenerType: snap.Versions.Listeners, resourcev3.RouteType: snap.Versions.Routes,
		resourcev3.ClusterType: snap.Versions.Clusters, resourcev3.EndpointType: snap.Versions.Endpoints,
	} {
		if got := out.GetVersion(typ); got != want || len(out.GetResources(typ)) == 0 {
			t.Errorf("%s: version %q, %d resources", typ, got, len(out.GetResources(typ)))
		}
	}
	broken := *snap
	res := *snap.Resources
	res.Endpoints = nil
	broken.Resources = &res
	if _, err := prepare(&broken); err == nil {
		t.Error("a cluster without its endpoints was accepted")
	}
}
