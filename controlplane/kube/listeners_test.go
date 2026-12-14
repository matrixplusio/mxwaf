package kube

import (
	"slices"
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func listenerOf(t *testing.T, res Result, name string) ListenerStatus {
	t.Helper()
	for _, l := range res.Listeners {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no status for listener %s: %+v", name, res.Listeners)
	return ListenerStatus{}
}

func TestListenerStatus(t *testing.T) {
	https := listener("tls", 443, gatewayv1.NamespacesFromAll, "")
	https.Protocol = gatewayv1.HTTPSProtocolType
	https.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "missing"}}}
	foreign := listener("foreign", 8443, gatewayv1.NamespacesFromAll, "")
	foreign.Protocol = gatewayv1.HTTPSProtocolType
	foreign.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "cert", Namespace: ptr(gatewayv1.Namespace("other"))}}}
	passthrough := listener("pass", 9443, gatewayv1.NamespacesFromAll, "")
	passthrough.Protocol = gatewayv1.HTTPSProtocolType
	passthrough.TLS = &gatewayv1.ListenerTLSConfig{Mode: ptr(gatewayv1.TLSModePassthrough)}
	tcp := listener("tcp", 5432, gatewayv1.NamespacesFromAll, "")
	tcp.Protocol = gatewayv1.TCPProtocolType
	mixedHTTP := listener("mixed-http", 8000, gatewayv1.NamespacesFromAll, "a.example.com")
	mixedHTTPS := listener("mixed-https", 8000, gatewayv1.NamespacesFromAll, "b.example.com")
	mixedHTTPS.Protocol = gatewayv1.HTTPSProtocolType
	mixedHTTPS.TLS = &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "missing"}}}
	twinA := listener("twin-a", 81, gatewayv1.NamespacesFromAll, "x.example.com")
	twinB := listener("twin-b", 81, gatewayv1.NamespacesFromAll, "x.example.com")
	kinds := listener("kinds", 82, gatewayv1.NamespacesFromAll, "")
	kinds.AllowedRoutes.Kinds = []gatewayv1.RouteGroupKind{{Kind: "HTTPRoute"}, {Kind: "TCPRoute"}}
	onlyBad := listener("only-bad", 83, gatewayv1.NamespacesFromAll, "")
	onlyBad.AllowedRoutes.Kinds = []gatewayv1.RouteGroupKind{{Kind: "TLSRoute"}}
	reserved := listener("stats", 19001, gatewayv1.NamespacesFromAll, "")
	web := listener("web", 80, gatewayv1.NamespacesFromAll, "")
	gw := gateway(web, https, foreign, passthrough, tcp, mixedHTTP, mixedHTTPS, twinA, twinB, kinds, onlyBad, reserved)

	res := Convert(Input{
		Gateway: gw, Services: services, GRPC: true, ReservedPorts: map[int32]string{19001: "statistics"},
		Routes: []*gatewayv1.HTTPRoute{
			route("shop", "a", 0, nil, rule("svc", 80, "/")),
			route("shop", "b", 1, nil, rule("svc", 80, "/b")),
			// Not served: its backend's rule is fine but it names no rules.
			route("shop", "empty", 2, nil),
		},
	})
	cases := map[string]struct {
		notAccepted, unresolved, conflicted string
		served                              bool
		kinds                               []string
	}{
		"web":         {served: true, kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"tls":         {unresolved: "InvalidCertificateRef", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"foreign":     {unresolved: "RefNotPermitted", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"pass":        {notAccepted: "UnsupportedValue"},
		"tcp":         {notAccepted: "UnsupportedProtocol"},
		"mixed-http":  {conflicted: "ProtocolConflict", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"mixed-https": {unresolved: "InvalidCertificateRef", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"twin-a":      {conflicted: "HostnameConflict", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"twin-b":      {conflicted: "HostnameConflict", kinds: []string{"HTTPRoute", "GRPCRoute"}},
		"kinds":       {unresolved: "InvalidRouteKinds", served: true, kinds: []string{"HTTPRoute"}},
		"only-bad":    {unresolved: "InvalidRouteKinds", served: true},
		"stats":       {notAccepted: "PortUnavailable"},
	}
	if len(res.Listeners) != len(cases) {
		t.Fatalf("%d statuses", len(res.Listeners))
	}
	for name, want := range cases {
		got := listenerOf(t, res, name)
		if got.NotAccepted != want.notAccepted || got.Unresolved != want.unresolved || got.Conflicted != want.conflicted || got.Served != want.served || !slices.Equal(got.SupportedKinds, want.kinds) {
			t.Errorf("%s: %+v", name, got)
		}
		if (want.notAccepted != "" || want.unresolved != "" || want.conflicted != "") && got.Message == "" {
			t.Errorf("%s: no message", name)
		}
	}
	// Two routes served on the listeners that take any route and any host.
	if got := listenerOf(t, res, "web"); got.AttachedRoutes != 2 {
		t.Errorf("web attached %d", got.AttachedRoutes)
	}
	// Accepted though not served, for its certificate is missing: the routes
	// it admits are attached all the same, as Gateway API counts them.
	if got := listenerOf(t, res, "tls"); got.AttachedRoutes != 2 {
		t.Errorf("a listener with unresolved references has %d routes", got.AttachedRoutes)
	}
	// Not accepted: none.
	for _, name := range []string{"tcp", "mixed-http", "twin-a", "stats"} {
		if got := listenerOf(t, res, name); got.AttachedRoutes != 0 {
			t.Errorf("%s: %d routes on a listener not accepted", name, got.AttachedRoutes)
		}
	}
	if got := listenerOf(t, res, "only-bad"); got.AttachedRoutes != 0 {
		t.Errorf("a listener taking no route kind has %d", got.AttachedRoutes)
	}
	// Listener problems are marked as theirs, for the Gateway's status to leave out.
	marked := 0
	for _, d := range res.Diagnostics {
		if d.Object.Kind == "Gateway" && strings.HasPrefix(d.Message, "listener ") {
			if d.Listener == "" {
				t.Errorf("a listener's problem not marked: %s", d.Message)
			}
			marked++
		}
	}
	if marked == 0 {
		t.Error("no listener problems reported")
	}
	// The reserved port is not listened on.
	for _, l := range res.Gateway.Listeners {
		if l.Port == 19001 {
			t.Error("a listener on the proxy's own port")
		}
	}
	// Accepted means part of the Service.
	if !listenerOf(t, res, "tls").Accepted() || listenerOf(t, res, "mixed-http").Accepted() || listenerOf(t, res, "tcp").Accepted() {
		t.Error("Accepted")
	}
}

func TestListenerKindsWithoutGRPC(t *testing.T) {
	res := Convert(Input{Gateway: gateway(listener("web", 80, gatewayv1.NamespacesFromAll, "")), Services: services})
	if got := listenerOf(t, res, "web"); !slices.Equal(got.SupportedKinds, []string{"HTTPRoute"}) {
		t.Errorf("%v", got.SupportedKinds)
	}
}
