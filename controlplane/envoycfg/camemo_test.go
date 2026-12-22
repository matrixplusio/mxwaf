package envoycfg

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// Review6 H-3: many backends sharing one large CA bundle are validated
// with it checked once, not per backend.
func TestValidateSharedCA(t *testing.T) {
	one := caPEM(t)
	bundle := bytes.Repeat(one, maxCACerts)
	var rs []Route
	for i := 0; i < 5000; i++ {
		rs = append(rs, Route{Name: fmt.Sprintf("r%d", i), Hostnames: []string{fmt.Sprintf("h%d.test", i)}, PathPrefix: "/",
			Backend: Backend{Name: "api", Endpoints: []Endpoint{{Host: "10.0.0.1", Port: 443}}, TLS: &UpstreamTLS{ServerName: "api.internal", CAPEM: bundle}}})
	}
	g := Gateway{Name: "edge", Listeners: []Listener{{Name: "http", Port: 80, Routes: rs}}}
	start := time.Now()
	if p := g.Validate(); len(p) != 0 {
		t.Fatalf("problems: %v", p[0])
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	// The memo keys bytes by where they are: equal content read apart is
	// checked again, and a bad bundle is still found.
	m := &caMemo{}
	if m.check(bundle) != nil || m.check(bytes.Clone(bundle)) != nil {
		t.Error("good bundle refused")
	}
	if m.check([]byte("not a CA")) == nil {
		t.Error("bad bundle taken")
	}
	if !bytes.Equal(m.digest(bundle), m.digest(bytes.Clone(bundle))) {
		t.Error("digest differs for equal content")
	}
}
