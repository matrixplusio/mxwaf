package xds

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type received struct {
	mu   sync.Mutex
	from map[string]int
}

func (r *received) Receive(gateway string, entries []*datav3.HTTPAccessLogEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.from == nil {
		r.from = map[string]int{}
	}
	r.from[gateway] += len(entries)
}

func (r *received) count(gateway string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.from[gateway]
}

func serveWith(t *testing.T, s *Server, p *pki, opts ...Option) string {
	t.Helper()
	cert, key := p.issue(t, "control-plane", true)
	cfg, err := TLSConfig(cert, key, p.caFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := s.GRPCServer(ctx, cfg, opts...)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(func() { g.Stop(); cancel() })
	return lis.Addr().String()
}

// sendLogs streams one message of n entries as the holder of a certificate
// of the common name given, claiming the node given, and closes.
func sendLogs(t *testing.T, addr string, p *pki, certName string, claimed string, n int) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, certName, false)
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := alsv3.NewAccessLogServiceClient(conn).StreamAccessLogs(ctx)
	if err != nil {
		return err
	}
	entries := make([]*datav3.HTTPAccessLogEntry, n)
	for i := range entries {
		entries[i] = &datav3.HTTPAccessLogEntry{Request: &datav3.HTTPRequestProperties{Path: "/x"}}
	}
	msg := &alsv3.StreamAccessLogsMessage{
		Identifier: &alsv3.StreamAccessLogsMessage_Identifier{Node: &corev3.Node{Id: "p", Cluster: claimed}, LogName: "mxwaf"},
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{LogEntry: entries}},
	}
	// Send gives io.EOF once the server has ended the stream; its status
	// comes with the receive.
	if err := stream.Send(msg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err = stream.CloseAndRecv()
	return err
}

// Entries are filed under the gateway the certificate is of, whatever the
// node claims; a certificate of no gateway served is refused.
func TestAccessLogTakesTheCertificatesGateway(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "edge", "Block"))
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block"))
	p := newPKI(t)
	r := &received{}
	addr := serveWith(t, s, p, WithAccessLog(r))

	if err := sendLogs(t, addr, p, "edge", "other", 3); err != nil {
		t.Fatalf("known gateway: %v", err)
	}
	if r.count("edge") != 3 || r.count("other") != 0 {
		t.Fatalf("received %v", r.from)
	}
	// A Kubernetes proxy's certificate carries the gateway's hash.
	if err := sendLogs(t, addr, p, cn("infra.edge"), "", 1); err != nil || r.count("infra.edge") != 1 {
		t.Fatalf("hash common name: %v %v", err, r.from)
	}
	err := sendLogs(t, addr, p, "stranger", "edge", 2)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unknown identity: %v", err)
	}
	if r.count("edge") != 3 {
		t.Errorf("an unknown identity's entries were taken: %v", r.from)
	}
	// A gateway removed is refused from then on.
	s.Remove("edge")
	if err := sendLogs(t, addr, p, "edge", "edge", 1); status.Code(err) != codes.PermissionDenied {
		t.Errorf("removed gateway: %v", err)
	}
}

// Without the option, as in the Kubernetes edition, the service is not
// offered at all.
func TestAccessLogIsNotOfferedByDefault(t *testing.T) {
	s := New()
	_ = s.Publish(context.Background(), buildSnapshot(t, "edge", "Block"))
	p := newPKI(t)
	addr := serveWith(t, s, p)
	if err := sendLogs(t, addr, p, "edge", "edge", 1); status.Code(err) != codes.Unimplemented {
		t.Fatalf("got %v", err)
	}
}

// Streams beyond the bound are refused, not queued.
func TestAccessLogStreamsAreBounded(t *testing.T) {
	a := &accessLogService{s: New(), r: &received{}, slots: make(chan struct{}, 1)}
	a.slots <- struct{}{}
	err := a.StreamAccessLogs(nil)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("got %v", err)
	}
}

// Review M-2: a proxy opens a stream per worker thread; past a few dozen
// workers every one still gets its entries through.
func TestAccessLogManyWorkers(t *testing.T) {
	s := New()
	if err := s.Publish(context.Background(), buildSnapshot(t, "edge", "Block")); err != nil {
		t.Fatal(err)
	}
	p := newPKI(t)
	r := &received{}
	addr := serveWith(t, s, p, WithAccessLog(r))
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	certFile, keyFile := p.issue(t, "edge", false)
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	msg := func(n int) *alsv3.StreamAccessLogsMessage {
		entries := make([]*datav3.HTTPAccessLogEntry, n)
		for i := range entries {
			entries[i] = &datav3.HTTPAccessLogEntry{Request: &datav3.HTTPRequestProperties{Path: "/x"}}
		}
		return &alsv3.StreamAccessLogsMessage{
			Identifier: &alsv3.StreamAccessLogsMessage_Identifier{Node: &corev3.Node{Id: "p"}, LogName: "mxwaf"},
			LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{LogEntry: entries}},
		}
	}
	const workers = 96
	var streams []alsv3.AccessLogService_StreamAccessLogsClient
	for w := 0; w < workers; w++ {
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13})))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		st, err := alsv3.NewAccessLogServiceClient(conn).StreamAccessLogs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Send(msg(1)); err != nil {
			t.Fatal(err)
		}
		streams = append(streams, st)
	}
	for _, st := range streams {
		if err := st.Send(msg(10)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CloseAndRecv(); err != nil {
			t.Fatalf("stream refused: %v", err)
		}
	}
	if got := r.count("edge"); got != workers*11 {
		t.Errorf("received %d of %d", got, workers*11)
	}
}
