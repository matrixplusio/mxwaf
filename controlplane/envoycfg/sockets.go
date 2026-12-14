package envoycfg

import (
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Kernel socket buffers of the connections to HTTP backends and of the
// HTTP listeners' client connections. Without these the kernel grows a
// connection's buffers on its own, measured up to 4 MiB to send and 6 MiB to
// receive, which Envoy's own buffer limits do not see: 200 clients sending
// to a backend that reads slowly held 2.2 MiB each in the kernel and took a
// 512 MiB proxy to 86%. The kernel counts twice what is set, and clamps
// what is set to net.core.wmem_max and rmem_max (212992 by default), so
// these stay under that. The cost is throughput over long round trips: a
// window of about this much per connection, roughly 0.6 MB/s at 100 ms.
const (
	backendSendBufferBytes     = 64 << 10
	listenerReceiveBufferBytes = 64 << 10
)

// SendTimeout bounds how long data sent to a backend may go unacknowledged,
// a backend that stopped reading included, before the kernel ends the
// connection (TCP_USER_TIMEOUT). It holds for connections Envoy has closed
// too: without it, such a connection to a backend that does not read stays
// in the kernel with its send queue for about five minutes, and a few
// requests a second to such a backend held the proxy above its memory
// guard's threshold. It also ends live streams whose backend stalls this
// long, so the default leaves room for a backend pausing while it writes
// an upload away (25 s measured fine at 30 s, cut at 20 s).
const (
	DefaultSendTimeout = 30 * time.Second
	MinSendTimeout     = 10 * time.Second
	MaxSendTimeout     = 5 * time.Minute
)

// defaultPendingRequests caps the requests waiting for a connection to a
// backend at its connection cap. Envoy has no time limit on waiting, and a
// WebSocket route has no request timeout: past the cap, a waiting request
// would hang until its client gave up. Over this many, Envoy answers 503 at
// once. Envoy's own default: a cold pool, a rebuilt cluster or slow TLS
// handshakes put many requests in wait for a moment, and those must not be
// refused.
const defaultPendingRequests = 1024

// upstreamIdleTimeout closes a backend connection idle this long. The
// connection cap counts idle pooled connections too: with Envoy's default of
// an hour, a pool grown to the cap kept new endpoints (a scale-up) waiting
// that long for a share of it.
const upstreamIdleTimeout = 60 * time.Second

// A mirror gets copies at the request's own pace: a slow body holds a mirror
// connection as long as it holds the route's own. Its cluster is its own, so
// that this never takes from a backend some route forwards to, and a small
// cap with no waiting drops copies rather than queueing them.
const (
	mirrorSuffix          = ".mirror"
	mirrorConnectionShare = 4
)

// Socket options at the Linux values: SOL_SOCKET, IPPROTO_TCP.
const (
	solSocket      = 1
	soSndbuf       = 7
	soRcvbuf       = 8
	soLinger       = 13
	ipprotoTCP     = 6
	tcpUserTimeout = 18
)

// backendSockets sets the socket options of a cluster to an HTTP backend.
//
// SO_LINGER with a zero time makes closing the connection reset it: what is
// still in the kernel's send queue is dropped at once instead of staying
// behind Envoy's close. Envoy closes a backend connection that way only
// with nothing left to send (a finished exchange) or with a request it has
// given up on, whose rest is not wanted. The backend sees a reset rather
// than a FIN.
func backendSockets(c *clusterv3.Cluster, timeout time.Duration) {
	if timeout == 0 {
		timeout = DefaultSendTimeout
	}
	c.UpstreamBindConfig = &corev3.BindConfig{SocketOptions: []*corev3.SocketOption{
		{
			Description: "SO_LINGER 0: closing drops the send queue",
			Level:       solSocket, Name: soLinger,
			// struct linger { int l_onoff = 1; int l_linger = 0; }
			Value: &corev3.SocketOption_BufValue{BufValue: []byte{1, 0, 0, 0, 0, 0, 0, 0}},
			State: corev3.SocketOption_STATE_PREBIND,
		},
		intOption("TCP_USER_TIMEOUT", ipprotoTCP, tcpUserTimeout, timeout.Milliseconds()),
		intOption("SO_SNDBUF", solSocket, soSndbuf, backendSendBufferBytes),
	}}
}

// backendLimits are an HTTP backend's circuit breaker defaults, before its
// BackendPolicy: connections capped at the proxy's own client connection
// cap, when the model has it, and waiting requests at defaultPendingRequests.
// A client connection over HTTP/1, WebSocket included, needs one backend
// connection, so the cap only binds on HTTP/2 clients' streams, each of
// which needs a backend connection of its own over HTTP/1 (measured up to
// 2445 for 204 clients).
func backendLimits(c *clusterv3.Cluster, connections uint32) {
	t := c.CircuitBreakers.GetThresholds()
	if len(t) == 0 {
		return
	}
	if connections > 0 {
		t[0].MaxConnections = wrapperspb.UInt32(connections)
	}
	t[0].MaxPendingRequests = wrapperspb.UInt32(defaultPendingRequests)
}

// mirrorOf is the backend a mirror sends to: the same endpoints under a
// cluster of its own. Backend names are dotted labels ending in a port or a
// protocol, so the suffix can name no other backend.
func mirrorOf(b Backend) Backend {
	b.Name += mirrorSuffix
	b.mirror = true
	return b
}

// mirrorLimits holds a mirror cluster to its share of the proxy's
// connection cap, a policy's limit only lower, with as many waiting: over
// them Envoy drops the copy and the request itself goes on.
func mirrorLimits(c *clusterv3.Cluster, connections uint32) {
	t := c.CircuitBreakers.GetThresholds()
	if len(t) == 0 || connections == 0 {
		return
	}
	limit := max(connections/mirrorConnectionShare, 1)
	if set := t[0].GetMaxConnections(); set != nil && set.GetValue() < limit {
		limit = set.GetValue()
	}
	t[0].MaxConnections = wrapperspb.UInt32(limit)
	// As many waiting as connections, not none: every request waits for its
	// connection to come up, and with no room to wait no mirror is ever sent.
	t[0].MaxPendingRequests = wrapperspb.UInt32(limit)
}

// backendIdle closes idle backend connections after upstreamIdleTimeout,
// on top of whatever protocol options the cluster already has.
func backendIdle(c *clusterv3.Cluster) error {
	const key = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
	opts := &upstreamhttpv3.HttpProtocolOptions{}
	if a, ok := c.TypedExtensionProtocolOptions[key]; ok {
		if err := a.UnmarshalTo(opts); err != nil {
			return err
		}
	} else {
		opts.UpstreamProtocolOptions = &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_{
			ExplicitHttpConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{HttpProtocolOptions: &corev3.Http1ProtocolOptions{}},
			},
		}
	}
	if opts.CommonHttpProtocolOptions == nil {
		opts.CommonHttpProtocolOptions = &corev3.HttpProtocolOptions{}
	}
	opts.CommonHttpProtocolOptions.IdleTimeout = durationpb.New(upstreamIdleTimeout)
	a, err := anypb.New(opts)
	if err != nil {
		return err
	}
	if c.TypedExtensionProtocolOptions == nil {
		c.TypedExtensionProtocolOptions = map[string]*anypb.Any{}
	}
	c.TypedExtensionProtocolOptions[key] = a
	return nil
}

// httpListenerSockets sets the HTTP listeners' socket options. Set on the
// listening socket before it listens, so that accepted connections inherit
// the size and the window scale is chosen from it.
func httpListenerSockets(lis *listenerv3.Listener) {
	lis.SocketOptions = append(lis.SocketOptions, intOption("SO_RCVBUF", solSocket, soRcvbuf, listenerReceiveBufferBytes))
}

func intOption(desc string, level, name, value int64) *corev3.SocketOption {
	return &corev3.SocketOption{
		Description: desc, Level: level, Name: name,
		Value: &corev3.SocketOption_IntValue{IntValue: value},
		State: corev3.SocketOption_STATE_PREBIND,
	}
}
