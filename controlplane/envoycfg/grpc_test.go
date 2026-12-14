package envoycfg

import (
	"errors"
	"regexp"
	"testing"
	"time"

	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
)

func grpcSample() Gateway {
	g := sample()
	api := &g.Listeners[0].Routes[1]
	api.GRPC, api.PathPrefix = true, "/shop.Cart"
	api.Backend.HTTP2 = true
	return g
}

// gRPC requests are forwarded; anything else on the same match gets 415
// right after, so it neither reaches the backend nor falls to a broader route.
func TestGRPCRouteEntries(t *testing.T) {
	g := grpcSample()
	r := routeNamed(t, g, 1, "api")
	h := r.GetMatch().GetHeaders()
	if len(h) != 1 || h[0].GetName() != "content-type" || h[0].GetStringMatch().GetSafeRegex().GetRegex() != `^application/grpc(-web(-text)?)?(\+proto)?$` || h[0].GetInvertMatch() {
		t.Errorf("headers %v", h)
	}
	a := r.GetRoute()
	if a.GetTimeout().AsDuration() != MaxRequestTimeout || a.GetMaxStreamDuration().GetGrpcTimeoutHeaderMax().AsDuration() != MaxRequestTimeout {
		t.Errorf("limits %v", a)
	}
	other := routeNamed(t, g, 1, "api~not-grpc")
	if other.GetDirectResponse().GetStatus() != 415 || len(other.GetMatch().GetHeaders()) != 0 ||
		other.GetMatch().GetPathSeparatedPrefix() != "/shop.Cart" {
		t.Errorf("415 entry %v", other)
	}
	// The 415 entry follows the gRPC one.
	routes := hcmOf(t, g).GetRouteConfig().VirtualHosts[1].Routes
	for i, rt := range routes {
		if rt.Name == "api" && (i+1 >= len(routes) || routes[i+1].Name != "api~not-grpc") {
			t.Errorf("order %v", routes)
		}
	}
	// A route timeout lowers both limits.
	g.Listeners[0].Routes[1].RequestTimeout = time.Minute
	if a := routeNamed(t, g, 1, "api").GetRoute(); a.GetTimeout().AsDuration() != time.Minute || a.GetMaxStreamDuration().GetGrpcTimeoutHeaderMax().AsDuration() != time.Minute {
		t.Errorf("limits %v", a)
	}
}

func TestGRPCBackendSpeaksHTTP2(t *testing.T) {
	res, err := Generate(grpcSample())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		opts, ok := c.TypedExtensionProtocolOptions["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
		if !ok {
			t.Errorf("%s: no protocol options", c.Name)
			continue
		}
		p := &upstreamhttpv3.HttpProtocolOptions{}
		if err := opts.UnmarshalTo(p); err != nil || (p.GetExplicitHttpConfig().GetHttp2ProtocolOptions() != nil) != (c.Name == "edge/api") {
			t.Errorf("%s: HTTP/2 options %v %v", c.Name, p, err)
		}
		// The idle timeout goes on top, HTTP/2 or not.
		if p.GetCommonHttpProtocolOptions().GetIdleTimeout().AsDuration() != upstreamIdleTimeout {
			t.Errorf("%s: idle timeout %v", c.Name, p.GetCommonHttpProtocolOptions())
		}
	}
}

func TestGRPCValidation(t *testing.T) {
	cases := map[string]func(*Route){
		"http1 backend": func(r *Route) { r.Backend.HTTP2 = false },
		"retry":         func(r *Route) { r.Retry = &Retry{Attempts: 1} },
	}
	// An HTTP route may have an h2c backend (appProtocol kubernetes.io/h2c).
	h2 := grpcSample()
	h2.Listeners[0].Routes[1].GRPC = false
	if _, err := Generate(h2); err != nil {
		t.Errorf("h2c backend on an HTTP route: %v", err)
	}
	for name, mutate := range cases {
		g := grpcSample()
		mutate(&g.Listeners[0].Routes[1])
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One name, two protocols: two different backends under one name.
	g := grpcSample()
	g.Listeners[0].Routes[2].Backend = Backend{Name: "api", Endpoints: g.Listeners[0].Routes[1].Backend.Endpoints}
	if _, err := Generate(g); !errors.Is(err, ErrInvalid) {
		t.Errorf("same name, both protocols: %v", err)
	}
}

// The route table is charged for both entries: the 415 one repeats every
// matcher.
func TestGRPCMatchWeight(t *testing.T) {
	r := Route{PathPrefix: "/x", Method: "POST", Headers: []ValueMatch{{Name: "a", Value: "1"}, {Name: "b", Value: "2"}}, Query: []ValueMatch{{Name: "q", Value: "v"}}}
	plain := MatchWeight(r)
	r.GRPC = true
	if got := MatchWeight(r); got != 2*plain+1 {
		t.Errorf("weight %d, plain %d", got, plain)
	}
}

// Only the WAF's accepted gRPC types match the forwarding entry; the regex
// is checked here as Envoy's RE2 reads it for these inputs.
func TestGRPCContentTypePattern(t *testing.T) {
	re := regexp.MustCompile(grpcContentTypeRE)
	for v, want := range map[string]bool{
		"application/grpc":                  true,
		"application/grpc+proto":            true,
		"application/grpc+json":             false,
		"application/grpc-web":              true,
		"application/grpc-web+proto":        true,
		"application/grpc-web-text":         true,
		"application/grpc-web-text+proto":   true,
		"application/grpc-web+json":         false,
		"application/grpc-webx":             false,
		"application/grpc-text":             false,
		"application/grpcfoo":               false,
		"application/grpc;x=y":              false,
		"application/grpc,application/json": false,
		"Application/GRPC":                  false,
		"text/plain; application/grpc":      false,
	} {
		if re.MatchString(v) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
}
