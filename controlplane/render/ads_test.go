package render

import (
	"errors"
	"net/netip"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/protobuf/encoding/protojson"
)

func adsSample() ADS {
	return ADS{
		Gateway: "infra.edge", NodeID: "edge-0", Host: "mxwaf-controlplane.mxwaf-test.svc", Port: 18000,
		CertFile: "/etc/mxwaf/xds/tls.crt", KeyFile: "/etc/mxwaf/xds/tls.key", CAFile: "/etc/mxwaf/xds/ca.crt",
		Dir: "/etc/mxwaf/bootstrap", MaxConnections: 1234,
	}
}

func TestADSBootstrap(t *testing.T) {
	files, err := ADSBootstrap(adsSample())
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(files.Bootstrap, b); err != nil {
		t.Fatal(err)
	}
	if b.Node.Cluster != "infra.edge" || b.Node.Id != "edge-0" || b.Admin != nil {
		t.Errorf("node %v admin %v", b.Node, b.Admin)
	}
	if b.DynamicResources.LdsConfig.GetAds() == nil || b.DynamicResources.CdsConfig.GetAds() == nil {
		t.Error("listeners and clusters do not come over ADS")
	}
	for _, cs := range []*corev3.ConfigSource{b.DynamicResources.LdsConfig, b.DynamicResources.CdsConfig} {
		if to := cs.GetInitialFetchTimeout(); to == nil || to.AsDuration() != 0 {
			t.Errorf("a proxy would initialise without its first configuration: initial fetch timeout %v", to)
		}
	}
	checkConnectionLimit(t, b, 1234)
	xds := b.StaticResources.Clusters[0]
	tlsCtx := &tlsv3.UpstreamTlsContext{}
	if err := xds.TransportSocket.GetTypedConfig().UnmarshalTo(tlsCtx); err != nil {
		t.Fatal("the control plane is not reached over TLS")
	}
	// The certificate and CA come from the files beside the bootstrap.
	ctx := tlsCtx.CommonTlsContext
	if sds := ctx.GetTlsCertificateSdsSecretConfigs(); len(sds) != 1 ||
		sds[0].GetSdsConfig().GetPathConfigSource().GetPath() != "/etc/mxwaf/bootstrap/"+CertSDSFile {
		t.Errorf("certificate source %v", sds)
	}
	if sds := ctx.GetValidationContextSdsSecretConfig(); sds.GetSdsConfig().GetPathConfigSource().GetPath() != "/etc/mxwaf/bootstrap/"+CASDSFile {
		t.Errorf("CA source %v", sds)
	}
	cert := secretIn(t, files.CertSDS).GetTlsCertificate()
	if cert.GetCertificateChain().GetFilename() != "/etc/mxwaf/xds/tls.crt" || cert.GetPrivateKey().GetFilename() != "/etc/mxwaf/xds/tls.key" ||
		cert.GetWatchedDirectory().GetPath() != "/etc/mxwaf/xds" {
		t.Errorf("certificate secret %v", cert)
	}
	vc := secretIn(t, files.CASDS).GetValidationContext()
	if vc.TrustedCa.GetFilename() != "/etc/mxwaf/xds/ca.crt" || vc.GetWatchedDirectory().GetPath() != "/etc/mxwaf/xds" || len(vc.MatchTypedSubjectAltNames) != 1 ||
		vc.MatchTypedSubjectAltNames[0].Matcher.GetSafeRegex().GetRegex() != `^mxwaf-controlplane\.mxwaf-test\.svc$` {
		t.Errorf("the control plane's certificate is not pinned to its name: %v", vc)
	}
	// The trust file has the CA alone: the challenge cluster adds its own
	// name, and the control plane's must not pass there.
	if tv := secretIn(t, files.TrustSDS).GetValidationContext(); tv.TrustedCa.GetFilename() != "/etc/mxwaf/xds/ca.crt" ||
		tv.GetWatchedDirectory().GetPath() != "/etc/mxwaf/xds" || len(tv.MatchTypedSubjectAltNames) != 0 {
		t.Errorf("trust secret %v", tv)
	}
	if len(ctx.TlsCertificates) != 0 || ctx.TlsParams.TlsMinimumProtocolVersion != tlsv3.TlsParameters_TLSv1_3 ||
		// Envoy's client default maximum is 1.2; without this the minimum
		// above leaves no version and every handshake fails.
		tlsCtx.CommonTlsContext.TlsParams.TlsMaximumProtocolVersion != tlsv3.TlsParameters_TLSv1_3 {
		t.Errorf("client certificate or TLS version: %v", tlsCtx.CommonTlsContext)
	}
}

func TestADSBootstrapRefusesBadInput(t *testing.T) {
	cases := map[string]func(*ADS){
		"no gateway":        func(a *ADS) { a.Gateway = "" },
		"blank in host":     func(a *ADS) { a.Host = "a b" },
		"newline in file":   func(a *ADS) { a.CertFile = "/x\n" },
		"no port":           func(a *ADS) { a.Port = 0 },
		"port out of range": func(a *ADS) { a.Port = 70000 },
		"no connection cap": func(a *ADS) { a.MaxConnections = 0 },
		"relative file":     func(a *ADS) { a.CAFile = "ca.crt" },
		"no directory":      func(a *ADS) { a.Dir = "" },
		"key elsewhere":     func(a *ADS) { a.KeyFile = "/etc/mxwaf/key/tls.key" },
		"huge cap":          func(a *ADS) { a.MaxConnections = 1 << 40 },
	}
	for name, mutate := range cases {
		a := adsSample()
		mutate(&a)
		if _, err := ADSBootstrap(a); !errors.Is(err, ErrADS) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// secretIn reads the one secret of a file-based SDS source, which is all
// Envoy accepts in one.
func secretIn(t *testing.T, data []byte) *tlsv3.Secret {
	t.Helper()
	resp := &discoveryv3.DiscoveryResponse{}
	if err := protojson.Unmarshal(data, resp); err != nil || len(resp.Resources) != 1 {
		t.Fatalf("%v %d resources", err, len(resp.Resources))
	}
	s := &tlsv3.Secret{}
	if err := resp.Resources[0].UnmarshalTo(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// On a host the xDS service listens on one address; the name stays for TLS.
func TestADSBootstrapAddress(t *testing.T) {
	a := adsSample()
	a.Host, a.Address = "localhost", netip.MustParseAddr("127.0.0.1")
	files, err := ADSBootstrap(a)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(files.Bootstrap, b); err != nil {
		t.Fatal(err)
	}
	xds := b.StaticResources.Clusters[0]
	sa := xds.LoadAssignment.Endpoints[0].LbEndpoints[0].GetEndpoint().Address.GetSocketAddress()
	if xds.GetType() != clusterv3.Cluster_STATIC || sa.Address != "127.0.0.1" || sa.GetPortValue() != 18000 {
		t.Errorf("cluster %v %v", xds.GetType(), sa)
	}
	tlsCtx := &tlsv3.UpstreamTlsContext{}
	if err := xds.TransportSocket.GetTypedConfig().UnmarshalTo(tlsCtx); err != nil || tlsCtx.Sni != "localhost" {
		t.Errorf("sni %q %v", tlsCtx.Sni, err)
	}
	if vc := secretIn(t, files.CASDS).GetValidationContext(); vc.MatchTypedSubjectAltNames[0].Matcher.GetSafeRegex().GetRegex() != `^localhost$` {
		t.Errorf("name %v", vc)
	}
	// Without an address, the host is resolved as before.
	files, _ = ADSBootstrap(adsSample())
	_ = protojson.Unmarshal(files.Bootstrap, b)
	if b.StaticResources.Clusters[0].GetType() != clusterv3.Cluster_STRICT_DNS {
		t.Error("not resolved")
	}
	a.Address = netip.MustParseAddr("fe80::1%eth0")
	if _, err := ADSBootstrap(a); err == nil {
		t.Error("zone accepted")
	}
}
