package grpcecho

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func dial(t *testing.T, f Func) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	s := grpc.NewServer()
	Register(s, "test.v1.Echo", "Unary", f)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	conn, err := grpc.NewClient("passthrough:///buf",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestUnaryEchoes(t *testing.T) {
	conn := dial(t, func(_ context.Context, req []byte) ([]byte, error) { return append([]byte("re:"), req...), nil })
	out := new(wrapperspb.BytesValue)
	if err := conn.Invoke(context.Background(), "/test.v1.Echo/Unary", wrapperspb.Bytes([]byte("hi")), out); err != nil {
		t.Fatal(err)
	}
	if string(out.GetValue()) != "re:hi" {
		t.Fatalf("got %q", out.GetValue())
	}
}

func TestUnaryError(t *testing.T) {
	conn := dial(t, func(context.Context, []byte) ([]byte, error) {
		return nil, status.Error(codes.NotFound, "no")
	})
	err := conn.Invoke(context.Background(), "/test.v1.Echo/Unary", wrapperspb.Bytes(nil), new(wrapperspb.BytesValue))
	if status.Code(err) != codes.NotFound {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatal("unexpected cancel")
	}
}
