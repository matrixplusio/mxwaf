package envoycfg

import "testing"

func TestUpstreamCAFile(t *testing.T) {
	ok := &UpstreamTLS{ServerName: "api.internal", CAFile: "/etc/pki/tls/certs/ca-bundle.crt"}
	if p := upstreamTLSProblems(ok, nil); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for _, f := range []string{"rel/ca.pem", "/a/../ca.pem", "/a//ca.pem", "/a/ca.pem/", "/a/\nca.pem"} {
		if p := upstreamTLSProblems(&UpstreamTLS{ServerName: "api.internal", CAFile: f}, nil); len(p) == 0 {
			t.Errorf("%q accepted", f)
		}
	}
	both := &UpstreamTLS{ServerName: "api.internal", CAFile: "/ca.pem", CAPEM: []byte("x")}
	if p := upstreamTLSProblems(both, nil); len(p) == 0 {
		t.Error("both accepted")
	}
	// Two backends of one name with different CA files are two clusters.
	if ok.signature() == (&UpstreamTLS{ServerName: "api.internal", CAFile: "/other.pem"}).signature() {
		t.Error("CA file not in the signature")
	}
}
