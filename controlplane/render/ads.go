package render

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// ADS describes how a gateway's proxy reaches the control plane.
type ADS struct {
	// Gateway is the gateway the proxy serves, as namespace.name (in file
	// mode, its name). It is sent as the node's cluster, and the proxy's
	// client certificate must be that gateway's (see gatewayid), or the
	// control plane serves it nothing.
	Gateway string
	// NodeID identifies this proxy among the gateway's replicas.
	NodeID string
	// Host and Port of the control plane's xDS service. Host is also the name
	// the control plane's certificate must carry.
	Host string
	Port uint32
	// Address, when set, is the IP the xDS service is reached at, with Host
	// kept for the server name and the certificate check. On a host the
	// control plane listens on 127.0.0.1 alone, and "localhost" resolved by
	// the proxy could be ::1 first.
	Address netip.Addr
	// Files inside the proxy's container. The certificate and key must be in
	// one directory: they are reloaded together when it is replaced.
	CertFile, KeyFile, CAFile string
	// Dir is where the bootstrap and its two secret files are inside the
	// proxy's container (see ADSFiles).
	Dir string
	// MaxConnections caps the proxy's client connections; see
	// DefaultMaxConnections.
	MaxConnections int64
	// MemoryLimit is the container's memory limit in bytes. Set, the memory
	// guard sheds new requests near it; 0 leaves the guard off. See
	// overloadManager.
	MemoryLimit uint64
	// Stats, when set, exposes the proxy's statistics; see Stats.
	Stats *Stats
	// AdminSocket, when set, puts the admin interface on this unix socket
	// (mode 0600, the proxy's user only), with no listener in front of it:
	// the readiness probe mxwaf-probe asks it for /ready from inside the
	// proxy's container. Stats, when set, must name the same socket.
	AdminSocket string
}

// xdsClusterName is envoycfg's: the access log service of a host is sent
// through this cluster too.
const xdsClusterName = envoycfg.XDSClusterName

// The secret files beside the bootstrap. The client certificate and the
// CA come through SDS from these files, not inline: Envoy reloads
// file-based certificates only when SDS delivers them, watching the
// directory that holds them, which Kubernetes replaces as a whole when a
// Secret is renewed. Inline, they would be read once, and the proxy would
// lose the control plane at the first reconnection after they expired.
// Tested on Envoy 1.39.4. Each file carries exactly one secret, as Envoy
// requires.
//
// TrustSDSFile holds the same CA without the control plane's name: the
// challenge service's cluster (docs/design/challenge.md, section 7) uses
// it with that service's name instead. Reusing the CA file with its name
// would let either name pass for the other.
const (
	CertSDSFile  = "xds-certificate.json"
	CASDSFile    = "xds-ca.json"
	TrustSDSFile = "xds-trust.json"
)

// ADSFiles are what a proxy needs to start: its bootstrap and the secret
// files the bootstrap and the challenge cluster refer to, all to be placed
// in ADS.Dir.
type ADSFiles struct {
	Bootstrap, CertSDS, CASDS, TrustSDS []byte
}

// ErrADS is returned for a description that cannot be written.
var ErrADS = errors.New("invalid ADS description")

// ADSBootstrap returns the bootstrap of a proxy that takes its listeners and
// clusters from the control plane over mutual TLS. It has no admin
// interface unless a.Stats or a.AdminSocket asks for one, and then only on a
// unix socket.
func ADSBootstrap(a ADS) (*ADSFiles, error) {
	for name, v := range map[string]string{"gateway": a.Gateway, "node id": a.NodeID, "host": a.Host, "certificate": a.CertFile, "key": a.KeyFile, "CA": a.CAFile, "directory": a.Dir} {
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			return nil, fmt.Errorf("%w: %s is empty or contains blanks", ErrADS, name)
		}
	}
	for name, v := range map[string]string{"certificate": a.CertFile, "key": a.KeyFile, "CA": a.CAFile, "directory": a.Dir} {
		if !filepath.IsAbs(v) {
			return nil, fmt.Errorf("%w: %s must be an absolute path", ErrADS, name)
		}
	}
	if filepath.Dir(a.CertFile) != filepath.Dir(a.KeyFile) {
		return nil, fmt.Errorf("%w: the certificate and key must be in one directory, which is watched for their renewal", ErrADS)
	}
	if a.Port == 0 || a.Port > 65535 {
		return nil, fmt.Errorf("%w: port %d", ErrADS, a.Port)
	}
	if a.Address.IsValid() && a.Address.Zone() != "" {
		return nil, fmt.Errorf("%w: the address has a zone", ErrADS)
	}
	file := func(path string) *corev3.DataSource {
		return &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: path}}
	}
	watch := func(path string) *corev3.WatchedDirectory {
		return &corev3.WatchedDirectory{Path: filepath.Dir(path)}
	}
	fromFile := func(name string) *corev3.ConfigSource {
		return &corev3.ConfigSource{
			ConfigSourceSpecifier: &corev3.ConfigSource_PathConfigSource{PathConfigSource: &corev3.PathConfigSource{Path: filepath.Join(a.Dir, name)}},
			ResourceApiVersion:    corev3.ApiVersion_V3,
		}
	}
	certSDS, err := secretFile(&tlsv3.Secret{Name: certSecretName, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
		CertificateChain: file(a.CertFile), PrivateKey: file(a.KeyFile), WatchedDirectory: watch(a.CertFile),
	}}})
	if err != nil {
		return nil, err
	}
	// The control plane is trusted by its CA and its name: a CA alone would
	// accept any certificate it ever issued.
	caSDS, err := secretFile(&tlsv3.Secret{Name: caSecretName, Type: &tlsv3.Secret_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
		TrustedCa: file(a.CAFile), WatchedDirectory: watch(a.CAFile),
		MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{{
			SanType: tlsv3.SubjectAltNameMatcher_DNS,
			// Anchored, not exact: an exact match lets a wildcard in
			// the certificate stand for this name.
			Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: "^" + regexp.QuoteMeta(strings.ToLower(a.Host)) + "$"}}},
		}},
	}}})
	if err != nil {
		return nil, err
	}
	trustSDS, err := secretFile(&tlsv3.Secret{Name: TrustSecretName, Type: &tlsv3.Secret_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
		TrustedCa: file(a.CAFile), WatchedDirectory: watch(a.CAFile),
	}}})
	if err != nil {
		return nil, err
	}
	tlsCtx, err := anypb.New(&tlsv3.UpstreamTlsContext{
		Sni: a.Host,
		CommonTlsContext: &tlsv3.CommonTlsContext{
			// Both ends are set: as a client Envoy defaults to a maximum of
			// TLS 1.2, and a minimum of 1.3 alone leaves no version to use.
			TlsParams: &tlsv3.TlsParameters{
				TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
				TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
			},
			TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{Name: certSecretName, SdsConfig: fromFile(CertSDSFile)}},
			ValidationContextType: &tlsv3.CommonTlsContext_ValidationContextSdsSecretConfig{
				ValidationContextSdsSecretConfig: &tlsv3.SdsSecretConfig{Name: caSecretName, SdsConfig: fromFile(CASDSFile)},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	h2, err := anypb.New(&httpv3.HttpProtocolOptions{
		UpstreamProtocolOptions: &httpv3.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: &httpv3.HttpProtocolOptions_ExplicitHttpConfig{
			ProtocolConfig: &httpv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{Http2ProtocolOptions: &corev3.Http2ProtocolOptions{}},
		}},
	})
	if err != nil {
		return nil, err
	}
	ads := &corev3.ConfigSource{
		ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}},
		ResourceApiVersion:    corev3.ApiVersion_V3,
		// Zero waits for the first listeners and clusters without end. Envoy's
		// default of 15 seconds finishes initialising without them, and /ready
		// would then pass a proxy that has no configuration at all.
		InitialFetchTimeout: durationpb.New(0),
	}
	overload, err := overloadManager(a.MaxConnections, a.MemoryLimit)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrADS, err)
	}
	discovery, target := clusterv3.Cluster_STRICT_DNS, a.Host
	if a.Address.IsValid() {
		discovery, target = clusterv3.Cluster_STATIC, a.Address.String()
	}
	b := &bootstrapv3.Bootstrap{
		OverloadManager: overload,
		StatsConfig:     statsConfig(),
		Node:            &corev3.Node{Id: a.NodeID, Cluster: a.Gateway},
		DynamicResources: &bootstrapv3.Bootstrap_DynamicResources{
			AdsConfig: &corev3.ApiConfigSource{
				ApiType:             corev3.ApiConfigSource_GRPC,
				TransportApiVersion: corev3.ApiVersion_V3,
				GrpcServices: []*corev3.GrpcService{{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{
					EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: xdsClusterName},
				}}},
			},
			LdsConfig: ads,
			CdsConfig: proto.Clone(ads).(*corev3.ConfigSource),
		},
		StaticResources: &bootstrapv3.Bootstrap_StaticResources{Clusters: []*clusterv3.Cluster{{
			Name:                 xdsClusterName,
			ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: discovery},
			ConnectTimeout:       durationpb.New(5e9),
			TypedExtensionProtocolOptions: map[string]*anypb.Any{
				"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": h2,
			},
			TransportSocket: &corev3.TransportSocket{
				Name:       "envoy.transport_sockets.tls",
				ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tlsCtx},
			},
			LoadAssignment: &endpointv3.ClusterLoadAssignment{
				ClusterName: xdsClusterName,
				Endpoints: []*endpointv3.LocalityLbEndpoints{{LbEndpoints: []*endpointv3.LbEndpoint{{
					HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
						Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
							Address: target, PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: a.Port},
						}}},
					}},
				}}}},
			},
		}}},
	}
	if a.Stats != nil {
		if err := a.Stats.apply(b); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrADS, err)
		}
	}
	if a.AdminSocket != "" {
		if err := validSocket(a.AdminSocket); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrADS, err)
		}
		if err := setAdmin(b, a.AdminSocket); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrADS, err)
		}
	}
	if err := b.ValidateAll(); err != nil {
		return nil, err
	}
	boot, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(b)
	if err != nil {
		return nil, err
	}
	return &ADSFiles{Bootstrap: boot, CertSDS: certSDS, CASDS: caSDS, TrustSDS: trustSDS}, nil
}

// The secrets' names in those files. CertSecretName and TrustSecretName are
// also what the control plane's challenge cluster refers to.
const (
	CertSecretName  = "mxwaf-xds-certificate"
	TrustSecretName = "mxwaf-xds-trust"
	caSecretName    = "mxwaf-xds-ca"
	certSecretName  = CertSecretName
)

// secretFile is a file-based SDS source holding one secret: a discovery
// response, as Envoy reads it from a path.
func secretFile(s *tlsv3.Secret) ([]byte, error) {
	if err := s.ValidateAll(); err != nil {
		return nil, err
	}
	res, err := anypb.New(s)
	if err != nil {
		return nil, err
	}
	return protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(&discoveryv3.DiscoveryResponse{Resources: []*anypb.Any{res}})
}

// ChallengeTLS is the challenge cluster's mutual TLS for gateways whose
// bootstrap files are in dir (ADS.Dir): the xDS client certificate, and the
// CA without the control plane's name, matched to serverName instead.
func ChallengeTLS(serverName, dir string) *envoycfg.ChallengeTLS {
	return &envoycfg.ChallengeTLS{
		ServerName:  serverName,
		CertSDSPath: filepath.Join(dir, CertSDSFile), CertSecret: CertSecretName,
		TrustSDSPath: filepath.Join(dir, TrustSDSFile), TrustSecret: TrustSecretName,
	}
}
