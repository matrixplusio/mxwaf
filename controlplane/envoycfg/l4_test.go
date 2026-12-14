package envoycfg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strconv"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

func l4Gateway(listeners ...Listener) Gateway {
	return Gateway{Name: "edge", Listeners: listeners}
}

func passthrough(routes ...L4Route) Listener {
	return Listener{Name: "p443", Port: 443, L4: &L4Listener{SNI: true, Routes: routes}}
}

func tcpProxyOf(t *testing.T, fc *listenerv3.FilterChain) *tcpproxyv3.TcpProxy {
	t.Helper()
	if len(fc.Filters) != 1 || fc.Filters[0].Name != tcpProxyName {
		t.Fatalf("chain %s: %v", fc.Name, fc.Filters)
	}
	tp := &tcpproxyv3.TcpProxy{}
	if err := fc.Filters[0].GetTypedConfig().UnmarshalTo(tp); err != nil {
		t.Fatal(err)
	}
	return tp
}

func TestPassthroughListener(t *testing.T) {
	g := l4Gateway(passthrough(
		L4Route{Name: "shop.db.tls", ServerNames: []string{"db.example.com"}, Backends: []WeightedBackend{{Backend: backend("shop.db.5432.l4", "10.0.0.5"), Weight: 1}}},
		L4Route{Name: "shop.any.tls", ServerNames: []string{"*.example.com"}, Backends: []WeightedBackend{
			{Backend: backend("shop.a.443.l4", "10.0.0.6"), Weight: 3},
			{Backend: backend("shop.b.443.l4", "10.0.0.7"), Weight: 0},
		}, InvalidWeight: 1},
	))
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Routes) != 0 {
		t.Errorf("a forwarding listener has no route table: %v", res.Routes)
	}
	lis := res.Listeners[0]
	if len(lis.ListenerFilters) != 1 || lis.ListenerFilters[0].Name != tlsInspectorName {
		t.Errorf("listener filters %v", lis.ListenerFilters)
	}
	if len(lis.FilterChains) != 2 {
		t.Fatalf("%d chains", len(lis.FilterChains))
	}
	for _, fc := range lis.FilterChains {
		// Nothing is decrypted or read, and there is no default chain.
		if fc.TransportSocket != nil {
			t.Errorf("chain %s terminates TLS", fc.Name)
		}
		if len(fc.GetFilterChainMatch().GetServerNames()) == 0 {
			t.Errorf("chain %s matches without a server name", fc.Name)
		}
		for _, f := range fc.Filters {
			if f.Name == hcmFilterName {
				t.Errorf("chain %s has a connection manager", fc.Name)
			}
		}
	}
	if lis.DefaultFilterChain != nil {
		t.Error("default chain")
	}
	single := tcpProxyOf(t, lis.FilterChains[0])
	if single.GetCluster() != "edge/shop.db.5432.l4" || single.StatPrefix != "l4.edge.shop.db.tls" {
		t.Errorf("%v", single)
	}
	split := tcpProxyOf(t, lis.FilterChains[1]).GetWeightedClusters().GetClusters()
	var got []string
	for _, c := range split {
		got = append(got, c.Name+"="+strconv.FormatUint(uint64(c.Weight), 10))
	}
	if want := []string{"edge/shop.a.443.l4=3", "edge/.mxwaf-reject=1"}; !slices.Equal(got, want) {
		t.Errorf("split %v, want %v", got, want)
	}
	var reject *clusterv3.Cluster
	for _, c := range res.Clusters {
		if c.Name == "edge/.mxwaf-reject" {
			reject = c
		}
	}
	if reject == nil || reject.GetType() != clusterv3.Cluster_STATIC || len(reject.GetLoadAssignment().GetEndpoints()) != 0 {
		t.Errorf("reject cluster %v", reject)
	}
	if _, err := res.Static(); err != nil {
		t.Error(err)
	}
}

func TestTCPListener(t *testing.T) {
	g := l4Gateway(Listener{Name: "p5432", Port: 5432, L4: &L4Listener{Routes: []L4Route{
		{Name: "db.pg.tcp", Backends: []WeightedBackend{{Backend: backend("db.pg.5432.l4", "10.0.0.5"), Weight: 1}}},
	}}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	lis := res.Listeners[0]
	if len(lis.ListenerFilters) != 0 || len(lis.FilterChains) != 1 || lis.FilterChains[0].FilterChainMatch != nil {
		t.Fatalf("%v", lis)
	}
	if tp := tcpProxyOf(t, lis.FilterChains[0]); tp.GetCluster() != "edge/db.pg.5432.l4" {
		t.Errorf("%v", tp)
	}
	for _, c := range res.Clusters {
		if strings.Contains(c.Name, "reject") {
			t.Error("reject cluster without a need for it")
		}
	}
}

func TestL4EverythingInvalidIsRefused(t *testing.T) {
	g := l4Gateway(Listener{Name: "p5432", Port: 5432, L4: &L4Listener{Routes: []L4Route{{Name: "db.pg.tcp", InvalidWeight: 1}}}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	if tp := tcpProxyOf(t, res.Listeners[0].FilterChains[0]); tp.GetCluster() != "edge/.mxwaf-reject" {
		t.Errorf("%v", tp)
	}
}

func TestL4Validation(t *testing.T) {
	b := []WeightedBackend{{Backend: backend("x.l4", "10.0.0.5"), Weight: 1}}
	for name, l := range map[string]Listener{
		"same name twice": passthrough(
			L4Route{Name: "a", ServerNames: []string{"db.example.com"}, Backends: b},
			L4Route{Name: "b", ServerNames: []string{"db.example.com"}, Backends: b}),
		"reserved and served": {Name: "p443", Port: 443, L4: &L4Listener{SNI: true, Reserved: []string{"db.example.com"},
			Routes: []L4Route{{Name: "a", ServerNames: []string{"db.example.com"}, Backends: b}}}},
		"no server name": passthrough(L4Route{Name: "a", Backends: b}),
		"any host":       passthrough(L4Route{Name: "a", ServerNames: []string{"*"}, Backends: b}),
		"two TCP routes": {Name: "p1", Port: 1, L4: &L4Listener{Routes: []L4Route{{Name: "a", Backends: b}, {Name: "b", Backends: b}}}},
		"TCP with names": {Name: "p1", Port: 1, L4: &L4Listener{Routes: []L4Route{{Name: "a", ServerNames: []string{"x.example.com"}, Backends: b}}}},
		"h2 backend": passthrough(L4Route{Name: "a", ServerNames: []string{"db.example.com"},
			Backends: []WeightedBackend{{Backend: Backend{Name: "x", HTTP2: true, Endpoints: []Endpoint{{Host: "10.0.0.5", Port: 1}}}, Weight: 1}}}),
		"HTTP routes too": {Name: "p1", Port: 1, Routes: []Route{{Name: "r", PathPrefix: "/", Backend: backend("w", "10.0.0.1")}},
			L4: &L4Listener{Routes: []L4Route{{Name: "a", Backends: b}}}},
		"metadata address": passthrough(L4Route{Name: "a", ServerNames: []string{"db.example.com"}, Backends: []WeightedBackend{{Backend: backend("m", "169.254.169.254"), Weight: 1}}}),
	} {
		if problems := l4Gateway(l).Validate(); len(problems) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// One backend name is one cluster: forwarded and HTTP traffic do not
	// share one.
	g := l4Gateway(
		Listener{Name: "p80", Port: 80, Routes: []Route{{Name: "r", PathPrefix: "/", Backend: backend("x", "10.0.0.5")}}},
		Listener{Name: "p1", Port: 1, L4: &L4Listener{Routes: []L4Route{{Name: "a", Backends: []WeightedBackend{{Backend: backend("x", "10.0.0.5"), Weight: 1}}}}}},
	)
	if problems := g.Validate(); len(problems) == 0 {
		t.Error("an HTTP and a forwarding backend shared a name")
	}
}

func TestReservedServerNames(t *testing.T) {
	l := passthrough(L4Route{Name: "a", ServerNames: []string{"*.example.com"}, Backends: []WeightedBackend{{Backend: backend("x.l4", "10.0.0.5"), Weight: 1}}})
	l.L4.Reserved = []string{"admin.example.com"}
	res, err := Generate(l4Gateway(l))
	if err != nil {
		t.Fatal(err)
	}
	chains := res.Listeners[0].FilterChains
	if len(chains) != 2 || chains[1].FilterChainMatch.ServerNames[0] != "admin.example.com" || tcpProxyOf(t, chains[1]).GetCluster() != "edge/.mxwaf-reject" {
		t.Errorf("%v", chains)
	}
}

func caPEM(t *testing.T) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, _ := keyPair(t, key)
	return cert
}

func TestUpstreamTLS(t *testing.T) {
	ca := caPEM(t)
	b := backend("shop.api.443.tls", "10.0.0.5")
	b.TLS = &UpstreamTLS{ServerName: "api.example.com", CAPEM: ca}
	g := l4Gateway(Listener{Name: "p80", Port: 80, Routes: []Route{{Name: "r", PathPrefix: "/", Backend: b}}})
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	ctx := upstreamContext(t, res.Clusters[0])
	if ctx.Sni != "api.example.com" {
		t.Errorf("sni %q", ctx.Sni)
	}
	vc := ctx.GetCommonTlsContext().GetValidationContext()
	if string(vc.GetTrustedCa().GetInlineBytes()) != string(ca) {
		t.Error("CA not inlined")
	}
	if sans := vc.GetMatchTypedSubjectAltNames(); len(sans) != 1 || sans[0].SanType != tlsv3.SubjectAltNameMatcher_DNS || sans[0].GetMatcher().GetExact() != "api.example.com" {
		t.Errorf("SANs %v", sans)
	}
	if len(ctx.GetCommonTlsContext().AlpnProtocols) != 0 {
		t.Error("ALPN on an HTTP/1 backend")
	}

	// Named SANs replace the server name; HTTP/2 asks for h2.
	b.TLS.SubjectAltNames = []SubjectAltName{{Value: "other.example.com"}, {URI: true, Value: "spiffe://cluster.local/ns/shop/sa/api"}}
	b.HTTP2 = true
	g.Listeners[0].Routes[0].Backend = b
	if res, err = Generate(g); err != nil {
		t.Fatal(err)
	}
	ctx = upstreamContext(t, res.Clusters[0])
	sans := ctx.GetCommonTlsContext().GetValidationContext().GetMatchTypedSubjectAltNames()
	if len(sans) != 2 || sans[0].GetMatcher().GetExact() != "other.example.com" || sans[1].SanType != tlsv3.SubjectAltNameMatcher_URI {
		t.Errorf("SANs %v", sans)
	}
	if !slices.Equal(ctx.GetCommonTlsContext().AlpnProtocols, []string{"h2"}) {
		t.Errorf("ALPN %v", ctx.GetCommonTlsContext().AlpnProtocols)
	}

	// No CA, no TLS: refused, never spoken to unverified.
	for name, tls := range map[string]*UpstreamTLS{
		"no CA":            {ServerName: "api.example.com"},
		"wildcard SNI":     {ServerName: "*.example.com", CAPEM: ca},
		"bad SAN":          {ServerName: "api.example.com", CAPEM: ca, SubjectAltNames: []SubjectAltName{{URI: true, Value: "not a uri"}}},
		"garbage CA":       {ServerName: "api.example.com", CAPEM: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")},
		"too many SANs":    {ServerName: "api.example.com", CAPEM: ca, SubjectAltNames: make([]SubjectAltName, 6)},
		"CA with trailing": {ServerName: "api.example.com", CAPEM: append(slices.Clone(ca), "junk"...)},
	} {
		b.TLS = tls
		g.Listeners[0].Routes[0].Backend = b
		if _, err := Generate(g); err == nil {
			t.Errorf("%s: generated", name)
		}
	}

	// The same name with other TLS settings is another cluster's.
	b1, b2 := backend("x", "10.0.0.5"), backend("x", "10.0.0.5")
	b1.TLS = &UpstreamTLS{ServerName: "a.example.com", CAPEM: ca}
	g = l4Gateway(Listener{Name: "p80", Port: 80, Routes: []Route{
		{Name: "r1", PathPrefix: "/a", Backend: b1}, {Name: "r2", PathPrefix: "/b", Backend: b2},
	}})
	if problems := g.Validate(); len(problems) == 0 {
		t.Error("a TLS and a plain backend shared a name")
	}
}

func upstreamContext(t *testing.T, c *clusterv3.Cluster) *tlsv3.UpstreamTlsContext {
	t.Helper()
	if c.TransportSocket == nil {
		t.Fatalf("cluster %s has no TLS", c.Name)
	}
	ctx := &tlsv3.UpstreamTlsContext{}
	if err := c.TransportSocket.GetTypedConfig().UnmarshalTo(ctx); err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestCheckCABundle(t *testing.T) {
	ca := caPEM(t)
	if err := CheckCABundle(append(slices.Clone(ca), caPEM(t)...)); err != nil {
		t.Error(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, keyPEM := keyPair(t, key)
	big := make([]byte, 0, MaxCABundle+len(ca))
	for len(big) <= MaxCABundle {
		big = append(big, ca...)
	}
	for name, b := range map[string][]byte{
		"empty": nil, "space": []byte("  \n"), "not PEM": []byte("hello"), "key": keyPEM,
		"trailing": append(slices.Clone(ca), "x"...), "too large": big,
		"leading text": append([]byte("comment\n"), ca...), "text between": append(append(slices.Clone(ca), "note\n"...), ca...),
	} {
		if err := CheckCABundle(b); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: the error quotes content", name)
		}
	}
}
