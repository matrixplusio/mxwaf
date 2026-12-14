// Command demo is a small shop split into services, one per -role, so that a
// gateway routes a realistic mix (mix.json) to several backends: auth (login),
// catalog (paginated list, item pages, static assets), upload (multipart),
// realtime (WebSocket chat) and orders (unary gRPC, orders.proto).
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/matrixplusio/mxwaf/bench/internal/grpcecho"
	"github.com/matrixplusio/mxwaf/bench/internal/serve"
)

var errBadOrder = status.Error(codes.InvalidArgument, "bad order id")

// minPassword keeps a forgotten or empty variable from starting a login that
// anything passes.
const minPassword = 16

func main() {
	role := flag.String("role", "", "auth, catalog, upload, realtime or orders")
	httpAddr := flag.String("http", ":8080", "HTTP listen address")
	grpcAddr := flag.String("grpc", ":9090", "gRPC listen address (orders)")
	flag.Parse()

	var h http.Handler
	var gs *grpc.Server
	switch *role {
	case "auth":
		user, pass := os.Getenv("DEMO_USER"), os.Getenv("DEMO_PASSWORD")
		if user == "" || len(pass) < minPassword {
			fmt.Fprintf(os.Stderr, "demo: auth needs DEMO_USER and a DEMO_PASSWORD of at least %d characters\n", minPassword)
			os.Exit(2)
		}
		h = authRoutes(user, pass)
	case "catalog":
		h = catalogRoutes()
	case "upload":
		h = uploadRoutes()
	case "realtime":
		h = realtimeRoutes()
	case "orders":
		gs = grpc.NewServer()
		grpcecho.Register(gs, "mxwaf.demo.v1.Orders", "Get", order)
		healthpb.RegisterHealthServer(gs, health.NewServer())
		// A health endpoint for the kubelet's HTTP probe.
		mux := http.NewServeMux()
		healthz(mux)
		h = mux
	default:
		fmt.Fprintln(os.Stderr, "demo: -role must be auth, catalog, upload, realtime or orders")
		os.Exit(2)
	}
	if err := serve.Run(serve.HTTP(*httpAddr, h), gs, *grpcAddr); err != nil {
		log.Fatal(err)
	}
}
