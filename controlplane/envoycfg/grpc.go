package envoycfg

import (
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// A gRPC route is served in two entries with the same match: the first
// takes requests whose content type is gRPC's, the second answers anything
// else with 415. The WAF does not parse gRPC messages, so without the
// second a plain HTTP body sent to a gRPC path would reach a backend that
// may also accept it, uninspected. gRPC-Web is taken on the first entry and
// turned into gRPC by Envoy's filter, after the WAF has inspected it as sent
// (see connectionManager); there is no CORS, so only same-origin pages can
// call it.
const (
	notGRPCStatus     = 415
	notGRPCNameSuffix = "~not-grpc"
)

// grpcContentTypeRE is exactly the types forwarded on a gRPC route: gRPC
// and gRPC-Web, binary or base64 text, protobuf only. A fixed pattern, not a
// tenant's: user-supplied regular expressions stay unsupported. Anchored, so
// parameters, other encodings and several Content-Type headers (which Envoy
// joins with commas) get 415 rather than reaching the backend to be judged by
// the WAF settings alone.
const grpcContentTypeRE = `^application/grpc(-web(-text)?)?(\+proto)?$`

// grpcHeaders narrows a match to gRPC requests.
func grpcHeaders() []*routev3.HeaderMatcher {
	return []*routev3.HeaderMatcher{{
		Name: "content-type",
		HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: grpcContentTypeRE}},
		}},
	}}
}

// grpcStreamLimits bound a gRPC call: the client's grpc-timeout header is
// honoured up to the longest route timeout, and a call without one gets
// that longest timeout, not Envoy's 15 seconds, which would cut every
// stream. An idle stream is still closed by the stream idle timeout.
func grpcStreamLimits(a *routev3.RouteAction, r Route) {
	limit := MaxRequestTimeout
	if r.RequestTimeout > 0 {
		limit = r.RequestTimeout
	}
	a.Timeout = durationpb.New(limit)
	a.MaxStreamDuration = &routev3.RouteAction_MaxStreamDuration{GrpcTimeoutHeaderMax: durationpb.New(limit)}
}

// http2Upstream makes a cluster speak HTTP/2 without TLS (h2c), as gRPC
// backends do and Services ask for with appProtocol kubernetes.io/h2c.
func http2Upstream(c *clusterv3.Cluster) error {
	opts, err := anypb.New(&upstreamhttpv3.HttpProtocolOptions{
		UpstreamProtocolOptions: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_{
			ExplicitHttpConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{
					// Bounded as downstream: with Envoy's 256 MiB defaults a
					// backend could make the proxy buffer that much per
					// stream for a slow client.
					Http2ProtocolOptions: &corev3.Http2ProtocolOptions{
						InitialStreamWindowSize:     wrapperspb.UInt32(http2StreamWindow),
						InitialConnectionWindowSize: wrapperspb.UInt32(http2ConnectionWindow),
					},
				},
			},
		},
	})
	if err != nil {
		return err
	}
	c.TypedExtensionProtocolOptions = map[string]*anypb.Any{"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": opts}
	return nil
}

func grpcProblems(r Route) []string {
	var problems []string
	for _, wb := range r.clusterBackends() {
		if r.GRPC && !wb.Backend.HTTP2 {
			problems = append(problems, "a gRPC route takes HTTP/2 backends only")
			break
		}
	}
	if r.GRPC && r.Retry != nil {
		problems = append(problems, "a gRPC route has no retry policy of its own")
	}
	return problems
}
