package xds

import (
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

// AccessLogReceiver takes the access log entries of a gateway's proxies; the
// gateway is the one their client certificate is of. It must not wait.
type AccessLogReceiver interface {
	Receive(gateway string, entries []*datav3.HTTPAccessLogEntry)
}

// Option adds to what GRPCServer offers.
type Option func(*options)

type options struct {
	accessLog AccessLogReceiver
}

// WithAccessLog offers the access log service too (a host's control plane):
// a gateway's proxies send their entries over the connection they take
// their configuration by.
func WithAccessLog(r AccessLogReceiver) Option {
	return func(o *options) { o.accessLog = r }
}

// maxAccessLogStreams bounds the access log streams open at once, over every
// connection. A proxy opens one per worker thread, by default one per core:
// the bound is well above the cores of a host, as every stream refused loses
// the entries of a worker (review M-2), and still keeps a gateway
// certificate's holder from opening streams without end.
const maxAccessLogStreams = 512

// busyWarned is when a refused stream was last logged (Unix seconds), so
// that a host past the bound says so once a minute rather than per flush.
var busyWarned atomic.Int64

var errNoGateway = errors.New("the client certificate is of no gateway served here")

// accessLogService checks every stream's certificate as the discovery
// service does, and takes nothing from what the proxy says of itself: the
// node in a stream's first message is the client's claim.
type accessLogService struct {
	alsv3.UnimplementedAccessLogServiceServer
	s     *Server
	r     AccessLogReceiver
	slots chan struct{}
}

func (a *accessLogService) StreamAccessLogs(stream alsv3.AccessLogService_StreamAccessLogsServer) error {
	select {
	case a.slots <- struct{}{}:
	default:
		// The proxy counts what it sent as sent: only here are the entries
		// of this worker known to be lost.
		accessLogStreams.WithLabelValues("busy").Inc()
		if now := time.Now().Unix(); now-busyWarned.Load() >= 60 {
			busyWarned.Store(now)
			slog.Warn("an access log stream was refused, too many are open: the entries of a proxy worker are lost (mxwaf_xds_access_log_streams_total{outcome=\"busy\"}); run fewer proxy workers", "bound", maxAccessLogStreams)
		}
		return status.Error(codes.ResourceExhausted, "too many access log streams")
	}
	defer func() { <-a.slots }()
	cn, err := clientIdentity(stream.Context())
	if err != nil {
		refusedStreams.Inc()
		accessLogStreams.WithLabelValues("refused").Inc()
		return status.Error(codes.PermissionDenied, err.Error())
	}
	gateway, ok := a.s.gatewayOf(cn)
	if !ok {
		refusedStreams.Inc()
		accessLogStreams.WithLabelValues("refused").Inc()
		return status.Error(codes.PermissionDenied, errNoGateway.Error())
	}
	accessLogStreams.WithLabelValues("opened").Inc()
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&alsv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		// A gateway removed since is no longer taken from.
		if !a.s.serves(gateway) {
			return status.Error(codes.Unavailable, "the gateway is no longer served")
		}
		// TCP entries are not kept: those routes are counted per route.
		if h := msg.GetHttpLogs(); h != nil {
			a.r.Receive(gateway, h.GetLogEntry())
		}
	}
}

// gatewayOf is the gateway served here whose proxies a verified common name
// is of, by gatewayid.Matches as bind checks a claim.
func (s *Server) gatewayOf(cn string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, n := "", 0
	for gw := range s.served {
		if gatewayid.Matches(cn, gw) {
			found, n = gw, n+1
		}
	}
	// Two would be one certificate for two gateways: neither.
	return found, n == 1
}

func (s *Server) serves(gateway string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served[gateway]
}
