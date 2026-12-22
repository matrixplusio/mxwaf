package fileconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

const apiBackend = `"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9000}]}`

func TestProxyProtocolInFile(t *testing.T) {
	doc := strings.Replace(good, `"name": "edge",`, `"name": "edge", "proxyProtocol": {"from": ["10.1.0.0/16", "192.0.2.9"]},`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	o := gws[0].Model.Operations
	if o == nil || !o.ProxyProtocol || len(o.ProxyProtocolFrom) != 2 || o.ProxyProtocolFrom[1].String() != "192.0.2.9/32" {
		t.Fatalf("operations %+v", o)
	}
	snap, err := envoycfg.Generate(gws[0].Model)
	if err != nil {
		t.Fatal(err)
	}
	for _, lis := range snap.Listeners {
		if len(lis.ListenerFilters) == 0 || !strings.Contains(lis.ListenerFilters[0].Name, "proxy_protocol") {
			t.Errorf("listener %s does not start with the PROXY protocol filter", lis.Name)
		}
	}
	// Without ranges anyone could claim any address; a bad range is not
	// skipped.
	for _, bad := range []string{`{}`, `{"from": []}`, `{"from": ["0.0.0.0/0"]}`, `{"from": ["lb.internal"]}`} {
		d := strings.Replace(good, `"name": "edge",`, `"name": "edge", "proxyProtocol": `+bad+`,`, 1)
		if _, err := Parse([]byte(d)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestTCPListenerInFile(t *testing.T) {
	const tcp = `{"gateways":[{"name":"edge","listeners":[
		{"name":"http","port":80,"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]},
		{"name":"ssh","port":2222,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":2222}]}}}]}]}`
	gws, err := Parse([]byte(tcp))
	if err != nil {
		t.Fatal(err)
	}
	g := gws[0]
	l := g.Model.Listeners[1]
	if l.L4 == nil || l.L4.SNI || len(l.L4.Routes) != 1 || l.L4.Routes[0].Name != "jump" || len(l.L4.Routes[0].Backends) != 1 || l.L4.Routes[0].Backends[0].Weight != 1 {
		t.Fatalf("tcp listener %+v", l.L4)
	}
	// Not a route policies can name: neither the WAF nor access lists
	// reach it.
	if len(g.Attachments) != 1 {
		t.Errorf("attachments %v", g.Attachments)
	}
	if _, err := envoycfg.Generate(g.Model); err != nil {
		t.Errorf("the generator refuses it: %v", err)
	}
	split := strings.Replace(tcp, `"backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":2222}]}`,
		`"backends":[{"name":"a","endpoints":[{"host":"10.0.0.9","port":22}],"weight":3},{"name":"b","endpoints":[{"host":"10.0.0.10","port":22}]}]`, 1)
	gws, err = Parse([]byte(split))
	if err != nil || len(gws[0].Model.Listeners[1].L4.Routes[0].Backends) != 2 {
		t.Errorf("weighted: %v", err)
	}
	for name, bad := range map[string]string{
		"routes too": strings.Replace(tcp, `"tcp":{`, `"routes":[],"tcp":{`, 1),
		"tls too":    strings.Replace(tcp, `"tcp":{`, `"tls":{"certificates":[{"certFile":"/c","keyFile":"/k"}]},"tcp":{`, 1),
		"no backend": strings.Replace(tcp, `,"backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":2222}]}`, ``, 1),
		"name reuse": strings.Replace(tcp, `"tcp":{"name":"jump"`, `"tcp":{"name":"web"`, 1),
	} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// caOf returns the trusted CA source of the cluster of a backend.
func caOf(t *testing.T, g Gateway, backend string) *tlsv3.CertificateValidationContext {
	t.Helper()
	snap, err := envoycfg.Generate(g.Model)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Clusters {
		if !strings.Contains(c.Name, backend) || c.TransportSocket == nil {
			continue
		}
		var ctx tlsv3.UpstreamTlsContext
		if err := c.TransportSocket.GetTypedConfig().UnmarshalTo(&ctx); err != nil {
			t.Fatal(err)
		}
		if ctx.Sni != "api.internal" {
			t.Errorf("sni %q", ctx.Sni)
		}
		return ctx.CommonTlsContext.GetValidationContext()
	}
	t.Fatalf("no TLS cluster for %s", backend)
	return nil
}

func TestBackendTLSInFile(t *testing.T) {
	withTLS := func(tls string) string {
		return strings.Replace(good, apiBackend,
			`"backend": {"name": "api", "endpoints": [{"host": "api.internal", "port": 9443}], "tls": `+tls+`}`, 1)
	}
	gws, err := Parse([]byte(withTLS(`{"serverName": "api.internal", "caFile": "/etc/mxwaf/certs/internal-ca.pem", "subjectAltNames": ["api.internal", "*.svc.internal"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	b := gws[0].Model.Listeners[0].Routes[1].Backend
	if b.TLS == nil || b.TLS.CAFile != "/etc/mxwaf/certs/internal-ca.pem" || len(b.TLS.SubjectAltNames) != 2 {
		t.Fatalf("tls %+v", b.TLS)
	}
	vc := caOf(t, gws[0], "api")
	if vc.GetTrustedCa().GetFilename() != "/etc/mxwaf/certs/internal-ca.pem" || len(vc.MatchTypedSubjectAltNames) != 2 {
		t.Errorf("validation %+v", vc)
	}

	// The system bundle is the first one this host has.
	dir := t.TempDir()
	bundle := filepath.Join(dir, "ca-certificates.crt")
	if err := os.WriteFile(bundle, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := systemCAFiles
	t.Cleanup(func() { systemCAFiles = old })
	systemCAFiles = []string{filepath.Join(dir, "absent.crt"), dir, bundle}
	gws, err = Parse([]byte(withTLS(`{"serverName": "api.internal", "systemCA": true}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := caOf(t, gws[0], "api").GetTrustedCa().GetFilename(); got != bundle {
		t.Errorf("system bundle %q", got)
	}
	systemCAFiles = []string{filepath.Join(dir, "absent.crt")}
	if _, err := Parse([]byte(withTLS(`{"serverName": "api.internal", "systemCA": true}`))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no system CA bundle") {
		t.Errorf("no bundle: %v", err)
	}

	// There is no way to turn the check off, and no guessing which CA.
	for _, bad := range []string{
		`{"serverName": "api.internal"}`,
		`{"serverName": "api.internal", "caFile": "/ca.pem", "systemCA": true}`,
		`{"serverName": "api.internal", "caFile": "certs/ca.pem"}`,
		`{"serverName": "api.internal", "caFile": "/etc/mxwaf/../ca.pem"}`,
		`{"caFile": "/ca.pem"}`,
		`{"serverName": "api.internal", "caFile": "/ca.pem", "insecure": true}`,
		`{"serverName": "api.internal", "caFile": "/ca.pem", "subjectAltNames": ["bad name"]}`,
	} {
		if _, err := Parse([]byte(withTLS(bad))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// Weighted backends take TLS the same way.
func TestBackendTLSInSplit(t *testing.T) {
	doc := strings.Replace(good, apiBackend, `"backends": [
		{"name": "api", "endpoints": [{"host": "api.internal", "port": 9443}], "tls": {"serverName": "api.internal", "caFile": "/ca.pem"}, "weight": 2},
		{"name": "api2", "endpoints": [{"host": "10.0.0.7", "port": 9000}]}]`, 1)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	s := gws[0].Model.Listeners[0].Routes[1].Split
	if s[0].Backend.TLS == nil || s[1].Backend.TLS != nil {
		t.Errorf("split %+v", s)
	}
}

func TestPaths(t *testing.T) {
	doc := `{"gateways":[{"name":"edge",
		"waf":{"context":{"definition":{"path":"/etc/mxwaf/defs/a.json"}}},
		"listeners":[
		{"name":"https","port":443,"tls":{"certificates":[{"certFile":"/etc/mxwaf/certs/a.crt","keyFile":"/etc/mxwaf/certs/a.key"}]},
		 "routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],"tls":{"serverName":"web","caFile":"/etc/mxwaf/certs/ca1.pem"}},
		   "waf":{"context":{"definition":{"path":"/etc/mxwaf/defs/b.json"}}}},
		  {"name":"api","pathPrefix":"/api","backends":[{"name":"api","endpoints":[{"host":"10.0.0.2","port":443}],"tls":{"serverName":"api","caFile":"/etc/mxwaf/certs/ca2.pem"}}]}]},
		{"name":"ssh","port":2222,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":22}],"tls":{"serverName":"jump","caFile":"/etc/mxwaf/certs/ca3.pem"}}}}]}]}`
	got, err := Paths([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/mxwaf/defs/a.json", "/etc/mxwaf/certs/a.crt", "/etc/mxwaf/certs/a.key",
		"/etc/mxwaf/defs/b.json", "/etc/mxwaf/certs/ca1.pem", "/etc/mxwaf/certs/ca2.pem", "/etc/mxwaf/certs/ca3.pem"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v", got)
	}
	if _, err := Paths([]byte(`{"gateways":[{"name":"edge","sneaky":"/etc/shadow"}]}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestCAFileWithComments(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	block := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	dir := t.TempDir()
	bundle := filepath.Join(dir, "ca-bundle.crt")
	// As the system bundles are written: a comment before each block.
	if err := os.WriteFile(bundle, []byte("# Root One\n"+block+"\n# Root Two\n"+block), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkCAFile(bundle); err != nil {
		t.Error(err)
	}
	empty := filepath.Join(dir, "empty.pem")
	_ = os.WriteFile(empty, []byte("# nothing\n"), 0o644)
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), 0o644)
	for _, p := range []string{empty, bad, dir, filepath.Join(dir, "absent.pem"), "rel.pem"} {
		if err := checkCAFile(p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestCAInlined(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	ca := filepath.Join(dir, "internal.pem")
	if err := os.WriteFile(ca, append([]byte("# internal root\n"), block...), 0o600); err != nil {
		t.Fatal(err)
	}
	sys := filepath.Join(dir, "bundle.crt")
	_ = os.WriteFile(sys, block, 0o644)
	old := systemCAFiles
	t.Cleanup(func() { systemCAFiles = old })
	systemCAFiles = []string{sys}

	doc := `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
		{"name":"a","pathPrefix":"/a","backend":{"name":"a","endpoints":[{"host":"10.0.0.1","port":443}],"tls":{"serverName":"a.internal","caFile":"` + ca + `"}}},
		{"name":"b","pathPrefix":"/b","backend":{"name":"b","endpoints":[{"host":"10.0.0.2","port":443}],"tls":{"serverName":"b.internal","systemCA":true}}}]},
		{"name":"ssh","port":2222,"tcp":{"name":"jump","backend":{"name":"jump","endpoints":[{"host":"10.0.0.9","port":22}]}}}]}]}`
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := LoadSecrets(&gws[0]); err != nil {
		t.Fatal(err)
	}
	m := gws[0].Model
	a, b := m.Listeners[0].Routes[0].Backend.TLS, m.Listeners[0].Routes[1].Backend.TLS
	// Inline, comment dropped; the proxy's user need not read the file.
	if a.CAFile != "" || string(a.CAPEM) != string(block) {
		t.Errorf("not inlined: %q", a.CAFile)
	}
	if b.CAFile != sys || len(b.CAPEM) != 0 {
		t.Errorf("system bundle: %+v", b)
	}
	if _, err := envoycfg.Generate(m); err != nil {
		t.Errorf("generator: %v", err)
	}
	// Parse's own model is left alone: a second load reads again.
	gws2, _ := Parse([]byte(doc))
	if gws2[0].Model.Listeners[0].Routes[0].Backend.TLS.CAFile != ca {
		t.Error("parsed model changed")
	}
}
