package snapshot

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// staticOf is a snapshot's resources with route tables and endpoints inline,
// for tests that read routes through the listener.
func staticOf(t *testing.T, s *Snapshot) *envoycfg.Resources {
	t.Helper()
	out, err := s.Resources.Static()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func listenerBytes(t *testing.T, s *Snapshot) string {
	t.Helper()
	var all []byte
	for _, l := range s.Resources.Listeners {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return string(all)
}

// Each kind of resource has a version of its own: a policy changing a route
// changes the route tables' alone, so the listener is neither resent nor
// drained, and endpoints changing change only the endpoints'.
func TestVersionsFollowTheirKind(t *testing.T) {
	base, err := Build(input(system))
	if err != nil {
		t.Fatal(err)
	}
	v := base.Versions
	for _, x := range []string{v.Listeners, v.Routes, v.Clusters, v.Endpoints, v.Secrets} {
		if len(x) != 64 {
			t.Fatalf("versions %+v", v)
		}
	}

	policyChange, err := Build(input(system, payStrict))
	if err != nil {
		t.Fatal(err)
	}
	pv := policyChange.Versions
	if pv.Listeners != v.Listeners || listenerBytes(t, policyChange) != listenerBytes(t, base) {
		t.Error("a route's policy changed the listener")
	}
	if pv.Routes == v.Routes || pv.Clusters != v.Clusters || pv.Endpoints != v.Endpoints || policyChange.Version == base.Version {
		t.Errorf("policy change: %+v from %+v", pv, v)
	}

	in := input(system)
	in.Gateway.Listeners[0].Routes[0].Backend.Endpoints[0].Host = "10.0.0.9"
	moved, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	mv := moved.Versions
	if mv.Listeners != v.Listeners || mv.Routes != v.Routes || mv.Clusters != v.Clusters || mv.Endpoints == v.Endpoints || moved.Version == base.Version {
		t.Errorf("endpoint change: %+v from %+v", mv, v)
	}

	// A new route on the listener is still a route table change.
	in = input(system)
	in.Gateway.Listeners[0].Routes = append(in.Gateway.Listeners[0].Routes, envoycfg.Route{Name: "more", PathPrefix: "/more",
		Backend: envoycfg.Backend{Name: "pay", Endpoints: []envoycfg.Endpoint{{Host: "10.0.0.2", Port: 8080}}}})
	in.RouteOwner["more"] = ref("more")
	in.Attachments = append(in.Attachments, policy.Attachment{Route: ref("more"), Gateway: ref("edge")})
	added, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if added.Versions.Listeners != v.Listeners || added.Versions.Routes == v.Routes {
		t.Errorf("new route: %+v from %+v", added.Versions, v)
	}
}

// pemCA is a fresh self-signed CA certificate, in PEM.
func pemCA(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A cluster changing with its endpoints unchanged, as with a backend's CA
// or server name, changes the endpoints' version too. Envoy keeps a changed
// EDS cluster warming, and the old one serving, until endpoints come for it,
// and the cache sends none of a version the proxy has: without this the
// proxy would keep trusting the old CA until restarted.
func TestClusterChangeChangesTheEndpointsVersion(t *testing.T) {
	withTLS := func(tls *envoycfg.UpstreamTLS) *Snapshot {
		t.Helper()
		in := input(system)
		in.Gateway.Listeners[0].Routes[0].Backend.TLS = tls
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	caA, caB := pemCA(t, "a"), pemCA(t, "b")
	base := withTLS(&envoycfg.UpstreamTLS{ServerName: "web.example.com", CAPEM: caA})
	for name, s := range map[string]*Snapshot{
		"other CA":          withTLS(&envoycfg.UpstreamTLS{ServerName: "web.example.com", CAPEM: caB}),
		"other server name": withTLS(&envoycfg.UpstreamTLS{ServerName: "other.example.com", CAPEM: caA}),
		"plain text":        withTLS(nil),
	} {
		v, bv := s.Versions, base.Versions
		if v.Clusters == bv.Clusters || v.Endpoints == bv.Endpoints || v.Listeners != bv.Listeners || v.Routes != bv.Routes {
			t.Errorf("%s: %+v from %+v", name, v, bv)
		}
	}
	if again := withTLS(&envoycfg.UpstreamTLS{ServerName: "web.example.com", CAPEM: caA}); again.Versions != base.Versions {
		t.Errorf("same settings, other versions: %+v from %+v", again.Versions, base.Versions)
	}
}
