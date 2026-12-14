package xds

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// A gateway whose route checks tokens has its JWT configuration served
// over ECDS, under the name its listeners ask for.
func TestJWTConfigurationIsServed(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"infra.edge","waf":{"mode":"Block"},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	b64 := base64.RawURLEncoding.EncodeToString
	keys, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "n": b64(k.N.Bytes()), "e": b64([]byte{1, 0, 1})}}})
	in := snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}})
	in.Gateway.Listeners[0].Routes[0].Auth = &envoycfg.RouteAuth{JWT: &envoycfg.JWTAuth{Policy: "shop.p", Providers: []envoycfg.JWTProvider{{
		Name: "idp", Issuer: "https://idp.example.com", Audiences: []string{"shop"}, LocalJWKS: string(keys)}}}}
	snap, err := snapshot.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	if err := s.Publish(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	addr := serve(t, s, p)

	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, cn("infra.edge"), false)
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c}})))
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
	if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "proxy-1", Cluster: "infra.edge"},
		TypeUrl: resourcev3.ExtensionConfigType, ResourceNames: []string{"envoy.filters.http.jwt_authn"}}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.VersionInfo != snap.Versions.Extensions || len(resp.Resources) != 1 {
		t.Fatalf("version %q, %d resources", resp.VersionInfo, len(resp.Resources))
	}
	ext := &corev3.TypedExtensionConfig{}
	if err := resp.Resources[0].UnmarshalTo(ext); err != nil || ext.Name != "envoy.filters.http.jwt_authn" {
		t.Errorf("%v %v", ext.Name, err)
	}
}
