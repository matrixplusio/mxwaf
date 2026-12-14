// Package grpcecho registers a one-method unary gRPC service whose messages
// are google.protobuf.BytesValue, so that no generated code (and no protoc in
// the build) is needed. The .proto files next to the commands describe the
// same service for load tools such as ghz.
package grpcecho

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Func answers one request. It must not keep req.
type Func func(ctx context.Context, req []byte) ([]byte, error)

type handler interface {
	call(ctx context.Context, req []byte) ([]byte, error)
}

type impl struct{ f Func }

func (i impl) call(ctx context.Context, req []byte) ([]byte, error) { return i.f(ctx, req) }

// Register adds service/method to s, answered by f.
func Register(s *grpc.Server, service, method string, f Func) {
	desc := grpc.ServiceDesc{
		ServiceName: service,
		// RegisterService checks the implementation against this interface.
		HandlerType: (*handler)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: method,
			Handler: func(srv any, ctx context.Context, dec func(any) error, ic grpc.UnaryServerInterceptor) (any, error) {
				in := new(wrapperspb.BytesValue)
				if err := dec(in); err != nil {
					return nil, status.Error(codes.InvalidArgument, "bad request")
				}
				run := func(ctx context.Context, req any) (any, error) {
					out, err := srv.(handler).call(ctx, req.(*wrapperspb.BytesValue).GetValue())
					if err != nil {
						return nil, err
					}
					return wrapperspb.Bytes(out), nil
				}
				if ic == nil {
					return run(ctx, in)
				}
				return ic(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/" + service + "/" + method}, run)
			},
		}},
		Metadata: service,
	}
	s.RegisterService(&desc, impl{f})
}
