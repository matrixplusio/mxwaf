// Package serve runs the benchmark programs' HTTP and gRPC listeners and
// stops them on SIGTERM, so that a rolling Pod drains instead of resetting
// connections in the middle of a measurement.
package serve

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
)

// HTTP returns a server for h on addr that speaks HTTP/1.1 and cleartext
// HTTP/2 (h2c) on the same port: gateways forward h2c to backends for the
// HTTP/2 scenario. Header and idle limits keep a stuck client from holding
// the backend forever; there is no write timeout, since the delay parameter
// and large bodies are the point.
func HTTP(addr string, h http.Handler) *http.Server {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		Protocols:         p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// Run serves hs (if any) and gs on grpcAddr (if any) until SIGTERM or
// SIGINT, then shuts both down gracefully within 20 seconds.
func Run(hs *http.Server, gs *grpc.Server, grpcAddr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errc := make(chan error, 2)
	if hs != nil {
		go func() {
			if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
		log.Printf("http listening on %s", hs.Addr)
	}
	if gs != nil {
		lis, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			return err
		}
		go func() { errc <- gs.Serve(lis) }()
		log.Printf("grpc listening on %s", grpcAddr)
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if gs != nil {
		done := make(chan struct{})
		go func() { gs.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-sctx.Done():
			gs.Stop()
		}
	}
	if hs != nil {
		return hs.Shutdown(sctx)
	}
	return nil
}
