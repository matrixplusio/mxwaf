package xds

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// buildSnapshot makes a small real snapshot for a gateway. The mode is in the
// route table only; the port follows it, so that snapshots of two modes also
// differ in their listener, which most tests here watch.
func buildSnapshot(t *testing.T, gateway, mode string) *snapshot.Snapshot {
	t.Helper()
	return buildSnapshotOn(t, gateway, mode, map[string]int{"Observe": 8080, "Block": 8081, "Off": 8082}[mode])
}

// buildSnapshotOn is buildSnapshot on a port of the caller's choice.
func buildSnapshotOn(t *testing.T, gateway, mode string, port int) *snapshot.Snapshot {
	t.Helper()
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"` + gateway + `","waf":{"mode":"` + mode + `"},"listeners":[{"name":"http","port":` + strconv.Itoa(port) + `,"routes":[
		{"name":"web-` + gateway + `","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}}))
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, caKey: key}
	p.caFile = filepath.Join(p.dir, "ca.pem")
	_ = os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return p
}

// issue writes a certificate and key signed by the CA and returns their paths.
func (p *pki) issue(t *testing.T, name string, server bool) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certFile, keyFile
}

// serve starts the server on a loopback port and returns its address.
func serve(t *testing.T, s *Server, p *pki) string {
	t.Helper()
	cert, key := p.issue(t, "control-plane", true)
	cfg, err := TLSConfig(cert, key, p.caFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := s.GRPCServer(ctx, cfg)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(func() { g.Stop(); cancel() })
	return lis.Addr().String()
}

// cn is the common name of the certificate made for a gateway's proxies.
func cn(key string) string {
	ns, name, ok := gatewayid.Parse(key)
	if !ok {
		panic("not a gateway key: " + key)
	}
	return gatewayid.CommonName(ns, name)
}

// fetch opens an ADS stream as a proxy holding the certificate of gateway
// certFor ("" for none), asks for listeners as a member of cluster, and
// returns the first response.
func fetch(t *testing.T, addr string, p *pki, certFor, cluster string) (*discoveryv3.DiscoveryResponse, error) {
	t.Helper()
	return fetchType(t, addr, p, certFor, cluster, resourcev3.ListenerType)
}

// fetchType is fetch for any resource type.
func fetchType(t *testing.T, addr string, p *pki, certFor, cluster, typeURL string) (*discoveryv3.DiscoveryResponse, error) {
	t.Helper()
	certName := ""
	if certFor != "" {
		certName = cn(certFor)
	}
	return fetchAs(t, addr, p, certName, &corev3.Node{Id: "proxy-1", Cluster: cluster}, typeURL)
}

// fetchAs is fetch with a certificate of any common name ("" for none) and
// any node (nil for none).
func fetchAs(t *testing.T, addr string, p *pki, certName string, node *corev3.Node, typeURL string) (*discoveryv3.DiscoveryResponse, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if certName != "" {
		certFile, keyFile := p.issue(t, certName, false)
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: typeURL}); err != nil {
		return nil, err
	}
	return stream.Recv()
}

func TestProxyReceivesItsGatewaysSnapshot(t *testing.T) {
	s := New()
	snap := buildSnapshot(t, "infra.edge", "Block")
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if s.Version("infra.edge") != snap.Version {
		t.Fatalf("version %q, want %q", s.Version("infra.edge"), snap.Version)
	}
	p := newPKI(t)
	addr := serve(t, s, p)

	resp, err := fetch(t, addr, p, "infra.edge", "infra.edge")
	if err != nil {
		t.Fatal(err)
	}
	if resp.VersionInfo != snap.Versions.Listeners || len(resp.Resources) != 1 {
		t.Fatalf("response version %q with %d resources", resp.VersionInfo, len(resp.Resources))
	}
	l := &listenerv3.Listener{}
	if err := resp.Resources[0].UnmarshalTo(l); err != nil || l.Name != snap.Resources.Listeners[0].Name {
		t.Errorf("listener %v %v", l.Name, err)
	}
}

// A Gateway without routes has no clusters. Its proxies still get an answer
// for them, or, waiting for their first configuration without end, they
// would never become ready.
func TestEmptyTypesAreAnswered(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"infra.bare","waf":{"mode":"Block"},"listeners":[{"name":"http","port":8080,"routes":[]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Resources.Clusters) != 0 {
		t.Fatalf("the sample has %d clusters", len(snap.Resources.Clusters))
	}
	s := New()
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	resp, err := fetchType(t, addr, p, "infra.bare", "infra.bare", resourcev3.ClusterType)
	if err != nil {
		t.Fatalf("no answer for an empty cluster list: %v", err)
	}
	if resp.VersionInfo != snap.Versions.Clusters || len(resp.Resources) != 0 {
		t.Fatalf("response version %q with %d resources", resp.VersionInfo, len(resp.Resources))
	}
	// The same for endpoints, of which there are none either.
	resp, err = fetchType(t, addr, p, "infra.bare", "infra.bare", resourcev3.EndpointType)
	if err != nil || resp.VersionInfo != snap.Versions.Endpoints || len(resp.Resources) != 0 {
		t.Fatalf("endpoints: %v %v", resp, err)
	}
}

// A Gateway whose TLS or TCP listeners have no routes has no listeners at
// all. Its proxies get an empty answer, which they acknowledge, and so the
// Gateway can be confirmed as programmed.
func TestEmptyListenerSetIsAnswered(t *testing.T) {
	snap, err := snapshot.Build(snapshot.Input{Gateway: envoycfg.Gateway{Name: "infra.bare"}, Rules: []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	resp, err := fetch(t, addr, p, "infra.bare", "infra.bare")
	if err != nil {
		t.Fatalf("no answer for an empty listener list: %v", err)
	}
	if resp.VersionInfo != snap.Versions.Listeners || resp.VersionInfo == "" || len(resp.Resources) != 0 {
		t.Fatalf("response version %q with %d resources", resp.VersionInfo, len(resp.Resources))
	}
}

// A certificate for one gateway does not open another gateway's
// configuration.
func TestProxyCannotAskForAnotherGateway(t *testing.T) {
	s := New()
	for _, gw := range []string{"infra.edge", "infra.internal"} {
		if err := s.Publish(context.Background(), buildSnapshot(t, gw, "Block")); err != nil {
			t.Fatal(err)
		}
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	resp, err := fetch(t, addr, p, "infra.edge", "infra.internal")
	if err == nil {
		t.Fatalf("got a response for another gateway: %v", resp.VersionInfo)
	}
	if !strings.Contains(err.Error(), "not of the gateway claimed") {
		t.Errorf("error %v", err)
	}
}

func TestProxyWithoutCertificateIsRefused(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	if resp, err := fetch(t, addr, p, "", "infra.edge"); err == nil {
		t.Fatalf("a client without a certificate got %v", resp.VersionInfo)
	}
}

// A certificate from another CA is refused even if it names the gateway.
func TestCertificateFromAnotherCAIsRefused(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	other := newPKI(t)
	// Trust the server's CA, present a certificate from the other one.
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := other.issue(t, cn("infra.edge"), false)
	c, _ := tls.LoadX509KeyPair(certFile, keyFile)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err == nil {
		_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
		_, err = stream.Recv()
	}
	if err == nil {
		t.Fatal("a certificate from another CA was accepted")
	}
}

// A new snapshot reaches a connected proxy without it reconnecting: this is
// how a policy change takes effect without a restart.
func TestUpdateReachesConnectedProxy(t *testing.T) {
	s := New()
	first := buildSnapshot(t, "infra.edge", "Observe")
	_ = s.Publish(context.Background(), first)
	p := newPKI(t)
	addr := serve(t, s, p)

	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn("infra.edge"), false)
	c, _ := tls.LoadX509KeyPair(certFile, keyFile)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	node := &corev3.Node{Id: "proxy-1", Cluster: "infra.edge"}
	_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: resourcev3.ListenerType})
	resp, err := stream.Recv()
	if err != nil || resp.VersionInfo != first.Versions.Listeners {
		t.Fatalf("first: %v %v", resp, err)
	}
	// Acknowledge, as Envoy does, then change the policy.
	_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: resourcev3.ListenerType, VersionInfo: resp.VersionInfo, ResponseNonce: resp.Nonce})
	second := buildSnapshot(t, "infra.edge", "Block")
	if second.Version == first.Version {
		t.Fatal("the test needs two different versions")
	}
	if err := s.Publish(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	resp, err = stream.Recv()
	if err != nil || resp.VersionInfo != second.Versions.Listeners {
		t.Fatalf("update: %v %v", resp, err)
	}
}

func TestIncrementalProtocolIsNotOffered(t *testing.T) {
	s := New()
	p := newPKI(t)
	addr := serve(t, s, p)
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn("infra.edge"), false)
	c, _ := tls.LoadX509KeyPair(certFile, keyFile)
	conn, _ := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	if err == nil {
		_ = stream.Send(&discoveryv3.DeltaDiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
		_, err = stream.Recv()
	}
	if err == nil {
		t.Fatal("incremental xDS answered")
	}
}

func TestTLSConfigRefusesBadInput(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue(t, "control-plane", true)
	empty := filepath.Join(p.dir, "empty.pem")
	_ = os.WriteFile(empty, []byte("not a certificate"), 0o600)
	for name, args := range map[string][3]string{
		"missing certificate": {filepath.Join(p.dir, "nope"), key, p.caFile},
		"missing CA":          {cert, key, filepath.Join(p.dir, "nope")},
		"CA without certs":    {cert, key, empty},
	} {
		if _, err := TLSConfig(args[0], args[1], args[2]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := TLSConfig(cert, key, p.caFile)
	if err != nil || cfg.MinVersion != tls.VersionTLS13 || cfg.GetConfigForClient == nil {
		t.Fatalf("%v %v", cfg, err)
	}
	conn, _ := cfg.GetConfigForClient(nil)
	if conn.ClientAuth != tls.RequireAndVerifyClientCert || conn.MinVersion != tls.VersionTLS13 || len(conn.Certificates) != 1 {
		t.Errorf("per connection: %v", conn)
	}
}

// proxyStream opens an ADS stream holding the certificate of gateway.
func proxyStream(t *testing.T, addr string, p *pki, gateway string, opts ...grpc.DialOption) discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesClient {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn(gateway), false)
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(func() { cancel(); conn.Close() })
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func askListeners(t *testing.T, stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesClient, version, nonce string) {
	t.Helper()
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "proxy-1", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType, VersionInfo: version, ResponseNonce: nonce}); err != nil {
		t.Fatal(err)
	}
}

func waitForWatch(t *testing.T, s *Server, gateway string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if info := s.cache.GetStatusInfo(gateway); info != nil && info.GetNumWatches() > 0 {
			return
		}
	}
	t.Fatal("no watch came up")
}

// nothingFor says the stream got no answer in the time given.
func nothingFor(t *testing.T, stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesClient, d time.Duration) {
	t.Helper()
	got := make(chan *discoveryv3.DiscoveryResponse, 1)
	go func() {
		if resp, err := stream.Recv(); err == nil {
			got <- resp
		}
	}()
	select {
	case resp := <-got:
		t.Fatalf("answered with version %q and %d resources", resp.VersionInfo, len(resp.Resources))
	case <-time.After(d):
	}
}

// A deleted gateway's configuration, keys included, is out of reach. The proxy
// connected is told nothing, so it keeps what it runs; it reconnects, and a
// gateway re-created under the same name reaches it.
func TestRemovedGatewayIsOutOfReachAndCanComeBack(t *testing.T) {
	s := New()
	first := buildSnapshot(t, "infra.edge", "Observe")
	_ = s.Publish(context.Background(), first)
	p := newPKI(t)
	addr := serve(t, s, p)

	old := proxyStream(t, addr, p, "infra.edge")
	askListeners(t, old, "", "")
	resp, err := old.Recv()
	if err != nil {
		t.Fatal(err)
	}
	askListeners(t, old, resp.VersionInfo, resp.Nonce)
	// Past the first request, so that the watch to lose is in place.
	waitForWatch(t, s, "infra.edge")

	s.Remove("infra.edge")

	if _, err := s.cache.GetSnapshot("infra.edge"); err == nil || s.Version("infra.edge") != "" {
		t.Error("the snapshot is still held")
	}
	if _, err := old.Recv(); status.Code(err) != codes.Unavailable {
		t.Fatalf("the connected proxy got %v, want its stream ended as unavailable", err)
	}

	back := proxyStream(t, addr, p, "infra.edge")
	askListeners(t, back, resp.VersionInfo, "")
	fresh := proxyStream(t, addr, p, "infra.edge")
	askListeners(t, fresh, "", "")
	nothingFor(t, fresh, 300*time.Millisecond)

	second := buildSnapshot(t, "infra.edge", "Block")
	if err := s.Publish(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	got, err := back.Recv()
	if err != nil || got.VersionInfo != second.Versions.Listeners || len(got.Resources) == 0 {
		t.Fatalf("the re-created gateway did not reach the proxy: %v %v", got, err)
	}
}

// Remove comes again and again while a gateway stays gone, and for gateways
// that were never served: a proxy waiting there is not to be thrown off, or
// it would lose the moment the gateway appears.
func TestRemovingWhatIsNotServedLeavesProxiesAlone(t *testing.T) {
	s := New()
	p := newPKI(t)
	addr := serve(t, s, p)
	waiting := proxyStream(t, addr, p, "infra.edge")
	askListeners(t, waiting, "", "")
	waitForWatch(t, s, "infra.edge")
	s.Remove("infra.edge")
	snap := buildSnapshot(t, "infra.edge", "Observe")
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if got, err := waiting.Recv(); err != nil || got.VersionInfo != snap.Versions.Listeners {
		t.Fatalf("the waiting proxy got %v %v", got, err)
	}
}

// Removing one gateway does not touch another's proxies.
func TestRemovingAGatewayLeavesOthersConnected(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Observe"))
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.other", "Observe"))
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.other")
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.other"}, TypeUrl: resourcev3.ListenerType}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.other"}, TypeUrl: resourcev3.ListenerType, VersionInfo: resp.VersionInfo, ResponseNonce: resp.Nonce}); err != nil {
		t.Fatal(err)
	}
	s.Remove("infra.edge")
	if s.Version("infra.other") == "" {
		t.Fatal("the other gateway's snapshot went")
	}
	next := buildSnapshot(t, "infra.other", "Block")
	if err := s.Publish(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if got, err := stream.Recv(); err != nil || got.VersionInfo != next.Versions.Listeners {
		t.Fatalf("the other gateway's proxy got %v %v", got, err)
	}
}

// What holds a private key is out of reach too, asked for by name.
func TestRemovedGatewaysSecretCannotBeFetched(t *testing.T) {
	s := New()
	snap := buildSnapshot(t, "infra.edge", "Observe")
	snap.Resources.Secrets = []*tlsv3.Secret{{Name: "cert", Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
		PrivateKey: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "not a real key"}}}}}}
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	ask := func() discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesClient {
		stream := proxyStream(t, addr, p, "infra.edge")
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.SecretType, ResourceNames: []string{"cert"}}); err != nil {
			t.Fatal(err)
		}
		return stream
	}
	if resp, err := ask().Recv(); err != nil || len(resp.Resources) != 1 {
		t.Fatalf("before: %v %v", resp, err)
	}
	s.Remove("infra.edge")
	nothingFor(t, ask(), 300*time.Millisecond)
}

// stuckSends counts goroutines inside gRPC waiting for flow control to let a
// write through.
func stuckSends() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "transport.(*writeQuota).get")
}

// A proxy that stops reading leaves the discovery server waiting in Send. The
// stream has to end all the same, or it would hold what was to be dropped, and
// nothing is to stay behind waiting.
func TestRemoveEndsAStreamStuckSending(t *testing.T) {
	s := New()
	big := func(prefix string) []types.Resource {
		var out []types.Resource
		for i := range 40 {
			out = append(out, &listenerv3.Listener{Name: fmt.Sprintf("%s-%d-%s", prefix, i, strings.Repeat("x", 64<<10))})
		}
		return out
	}
	snap, err := cachev3.NewSnapshot("v1", map[resourcev3.Type][]types.Resource{resourcev3.ListenerType: big("l"), resourcev3.RouteType: nil})
	if err != nil {
		t.Fatal(err)
	}
	snap.Resources[types.Cluster] = cachev3.NewResources("v1", big("c"))
	if err := s.cache.SetSnapshot(context.Background(), "infra.edge", snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.edge", grpc.WithInitialWindowSize(1<<16), grpc.WithInitialConnWindowSize(1<<16))
	node := &corev3.Node{Id: "p", Cluster: "infra.edge"}
	for _, typ := range []string{resourcev3.ListenerType, resourcev3.ClusterType} {
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: typ}); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, "a send stuck on flow control", func() bool { return stuckSends() > 0 })

	s.Remove("infra.edge")

	waitUntil(t, "the stream to end", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.streams) == 0
	})
	waitUntil(t, "the abandoned send to end", func() bool { return stuckSends() == 0 })
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

// heldStream is a stream whose SendMsg waits until released.
type heldStream struct {
	grpc.ServerStream
	entered, release chan struct{}
	returned         chan struct{}
	sends            atomic.Int32
}

func (h *heldStream) SendMsg(any) error {
	h.sends.Add(1)
	close(h.entered)
	<-h.release
	close(h.returned)
	return errors.New("the stream is finished")
}

// Ended, a stream returns from a held send at once, sends nothing more, and
// the send left behind goes away when gRPC finishes the stream.
func TestEndedStreamStopsSending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &heldStream{entered: make(chan struct{}), release: make(chan struct{}), returned: make(chan struct{})}
	stream := &stoppableStream{ServerStream: h, ctx: ctx}
	got := make(chan error, 1)
	go func() { got <- stream.SendMsg("first") }()
	<-h.entered
	cancel()
	select {
	case err := <-got:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("held send: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the held send did not return")
	}
	if err := stream.SendMsg("second"); !errors.Is(err, context.Canceled) {
		t.Errorf("after the end: %v", err)
	}
	if n := h.sends.Load(); n != 1 {
		t.Errorf("%d sends reached the stream", n)
	}
	close(h.release)
	select {
	case <-h.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the abandoned send did not end")
	}
}

// Stop does not wait for ever on a stream that will not finish.
func TestStopGivesUpOnAStreamThatWillNotEnd(t *testing.T) {
	s := New()
	p := newPKI(t)
	cert, key := p.issue(t, "control-plane", true)
	cfg, err := TLSConfig(cert, key, p.caFile)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := s.GRPCServer(context.Background(), cfg)
	go func() { _ = g.Serve(lis) }()
	stream := proxyStream(t, lis.Addr().String(), p, "infra.edge")
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType}); err != nil {
		t.Fatal(err)
	}
	waitForWatch(t, s, "infra.edge")
	done := make(chan struct{})
	go func() { Stop(g); close(done) }()
	select {
	case <-done:
	case <-time.After(stopGrace + 5*time.Second):
		t.Fatal("Stop did not return")
	}
}

// Counts racing with streams opening and closing end at the true number.
func TestOrphanCountRacingStreams(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			s.mu.Lock()
			s.streams[id] = &stream{gateway: "orphans"}
			s.mu.Unlock()
			s.countOrphans("orphans")
			if id%2 == 0 {
				s.mu.Lock()
				delete(s.streams, id)
				s.mu.Unlock()
				s.countOrphans("orphans")
			}
		}(int64(i))
	}
	wg.Wait()
	if got := testutil.ToFloat64(proxiesWithoutSnapshot.WithLabelValues("orphans")); got != 32 {
		t.Errorf("counted %v, want 32", got)
	}
}

// Repeating Remove changes nothing and is not counted; orphans are.
func TestRemoveSignals(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.signals", "Observe"))
	p := newPKI(t)
	addr := serve(t, s, p)
	stream := proxyStream(t, addr, p, "infra.signals")
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.signals"}, TypeUrl: resourcev3.ListenerType}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	before := testutil.ToFloat64(removedGateways.WithLabelValues("infra.signals"))
	if got := testutil.ToFloat64(proxiesWithoutSnapshot.WithLabelValues("infra.signals")); got != 0 {
		t.Errorf("orphans while served: %v", got)
	}
	s.Remove("infra.signals")
	s.Remove("infra.signals")
	if got := testutil.ToFloat64(removedGateways.WithLabelValues("infra.signals")) - before; got != 1 {
		t.Errorf("counted %v times", got)
	}
	// It reconnects, and is then what the gauge is for.
	back := proxyStream(t, addr, p, "infra.signals")
	if err := back.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.signals"}, TypeUrl: resourcev3.ListenerType}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); testutil.ToFloat64(proxiesWithoutSnapshot.WithLabelValues("infra.signals")) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no orphan counted")
		}
	}
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.signals", "Block"))
	if got := testutil.ToFloat64(proxiesWithoutSnapshot.WithLabelValues("infra.signals")); got != 0 {
		t.Errorf("orphans after the gateway came back: %v", got)
	}
}

// Streams opening while the gateway goes and comes back. For the race
// detector, and to see that the end state is a working one.
func TestRemoveRacingStreams(t *testing.T) {
	s := New()
	p := newPKI(t)
	addr := serve(t, s, p)
	snap := buildSnapshot(t, "infra.edge", "Observe")
	var wg sync.WaitGroup
	for range 8 {
		stream := proxyStream(t, addr, p, "infra.edge")
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
			_, _ = stream.Recv()
		}()
		_ = s.Publish(context.Background(), snap)
		s.Remove("infra.edge")
		s.Remove("infra.edge")
	}
	final := buildSnapshot(t, "infra.edge", "Block")
	if err := s.Publish(context.Background(), final); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	got, err := fetch(t, addr, p, "infra.edge", "infra.edge")
	if err != nil || got.VersionInfo != final.Versions.Listeners {
		t.Fatalf("after the race: %v %v", got, err)
	}
}

// The xDS CA also signs the challenge service's certificate, for server
// authentication only (docs/design/challenge.md, section 7). Such a
// certificate is refused as a proxy's, even when it names the gateway.
func TestServerOnlyCertificateIsRefused(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn("infra.edge"), true)
	c, _ := tls.LoadX509KeyPair(certFile, keyFile)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err == nil {
		_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
		_, err = stream.Recv()
	}
	if err == nil {
		t.Fatal("a server-only certificate was accepted as a proxy's")
	}
}

// Go takes a certificate without extended key usages for any purpose; the
// xDS CA also signs server certificates, which must not pass for proxies
// even if issued without usages.
func TestCertificateWithoutUsagesIsRefused(t *testing.T) {
	for name, usages := range map[string][]x509.ExtKeyUsage{"no usages": nil, "any usage": {x509.ExtKeyUsageAny}} {
		t.Run(name, func(t *testing.T) { refusedWithUsages(t, usages) })
	}
}

func refusedWithUsages(t *testing.T, usages []x509.ExtKeyUsage) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	p := newPKI(t)
	addr := serve(t, s, p)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn("infra.edge")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	c := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err == nil {
		_ = stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "p", Cluster: "infra.edge"}, TypeUrl: resourcev3.ListenerType})
		_, err = stream.Recv()
	}
	if err == nil {
		t.Fatal("accepted as a proxy's")
	}
}
