// Command backend is the benchmark's upstream: a fixed-size answer after a
// fixed delay over HTTP/1.1 and h2c, a WebSocket echo at /ws, and a unary
// gRPC echo (echo.proto). It does nothing else, so that what is measured is
// the gateway in front of it.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/matrixplusio/mxwaf/bench/internal/grpcecho"
	"github.com/matrixplusio/mxwaf/bench/internal/serve"
)

func main() {
	httpAddr := flag.String("http", ":8080", "HTTP/1.1 and h2c listen address")
	grpcAddr := flag.String("grpc", ":9090", "gRPC listen address; empty disables")
	size := flag.Int("size", 128, "default response size in bytes (?size= overrides)")
	delay := flag.Duration("delay", 0, "default added latency (?delay= in ms overrides)")
	version := flag.String("version", "", "release name sent as X-Bench-Version (release scenarios)")
	statsAddr := flag.String("stats", "", "listen address of GET /stats (requests served); empty disables")
	flag.Parse()
	if len(*version) > 32 || strings.ContainsAny(*version, "\r\n") {
		fmt.Fprintln(os.Stderr, "backend: -version must be at most 32 characters on one line")
		os.Exit(2)
	}
	if *size < 0 || *size > maxSize || *delay < 0 || *delay > maxDelay {
		fmt.Fprintf(os.Stderr, "backend: -size must be 0..%d and -delay 0..%s\n", maxSize, maxDelay)
		os.Exit(2)
	}
	b := newBackend(config{size: *size, delay: *delay, version: *version})
	if *statsAddr != "" {
		ss := serve.HTTP(*statsAddr, b.statsRoutes())
		go func() { log.Fatal(ss.ListenAndServe()) }()
	}
	var gs *grpc.Server
	if *grpcAddr != "" {
		// The default 4 MiB receive limit is kept: the 1 MiB body scenario fits.
		gs = grpc.NewServer()
		grpcecho.Register(gs, "mxwaf.bench.v1.Echo", "Unary", func(ctx context.Context, req []byte) ([]byte, error) {
			if b.cfg.delay > 0 {
				t := time.NewTimer(b.cfg.delay)
				defer t.Stop()
				select {
				case <-t.C:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return req, nil
		})
		hs := health.NewServer()
		healthpb.RegisterHealthServer(gs, hs)
	}
	if err := serve.Run(serve.HTTP(*httpAddr, b.routes()), gs, *grpcAddr); err != nil {
		log.Fatal(err)
	}
}
