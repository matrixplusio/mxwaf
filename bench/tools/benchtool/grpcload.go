package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// grpc load: unary calls of a BytesValue method on a fixed schedule (open
// loop, latency from the scheduled time). It replaces ghz in the runner:
// ghz's JSON report lists every request, which at a few thousand calls per
// second outgrows a Pod log, and its load is a closed loop per worker.

type grpcResult struct {
	Target        string           `json:"target"`
	Rate          int              `json:"rate"`
	Sent          int64            `json:"sent"`
	ClientDropped int64            `json:"client_dropped"`
	Codes         map[string]int64 `json:"codes"`
	ActualRPS     float64          `json:"actual_rps"`
	DurationNS    int64            `json:"duration_ns"`
	Latency       percentiles      `json:"latency"`
}

func runGRPC(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("grpc", flag.ContinueOnError)
	addr := fs.String("addr", "", "host:port to connect to (the gateway, TLS)")
	authority := fs.String("authority", "", "TLS server name and :authority")
	cacert := fs.String("cacert", "", "PEM CA file to verify the gateway with")
	method := fs.String("method", "", "full method, /package.Service/Method")
	data := fs.String("data", "", "request bytes, base64")
	rate := fs.Int("rate", 1000, "calls per second (fixed schedule)")
	dur := fs.Duration("duration", 60*time.Second, "how long to send")
	conns := fs.Int("conns", 8, "HTTP/2 connections, used in turn")
	maxInflight := fs.Int("max-inflight", 8192, "calls outstanding at most; beyond, counted as client_dropped")
	timeout := fs.Duration("timeout", 5*time.Second, "per call")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr == "" || *authority == "" || *cacert == "" || !strings.HasPrefix(*method, "/") {
		return errors.New("grpc: -addr, -authority, -cacert and a -method starting with / are required")
	}
	if *rate < 1 || *rate > maxRolloutRate || *dur <= 0 || *conns < 1 || *conns > 64 || *maxInflight < 1 {
		return fmt.Errorf("grpc: -rate 1..%d, -duration > 0, -conns 1..64", maxRolloutRate)
	}
	payload, err := base64.StdEncoding.DecodeString(*data)
	if err != nil {
		return fmt.Errorf("grpc: -data is not base64: %w", err)
	}
	pem, err := os.ReadFile(*cacert)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return errors.New("grpc: no certificate in -cacert")
	}
	creds := credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: *authority, MinVersion: tls.VersionTLS12})
	cs := make([]*grpc.ClientConn, *conns)
	for i := range cs {
		c, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(creds), grpc.WithAuthority(*authority))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		cs[i] = c
	}

	res := grpcResult{Target: *addr + *method, Rate: *rate, Codes: map[string]int64{}}
	var mu sync.Mutex
	var lat []time.Duration
	var inflight atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	total := int(float64(*rate) * dur.Seconds())
	for i := 0; i < total; i++ {
		at := start.Add(time.Duration(float64(i) / float64(*rate) * float64(time.Second)))
		time.Sleep(time.Until(at))
		res.Sent++
		if inflight.Load() >= int64(*maxInflight) {
			res.ClientDropped++
			continue
		}
		inflight.Add(1)
		wg.Add(1)
		conn := cs[i%len(cs)]
		go func() {
			defer wg.Done()
			defer inflight.Add(-1)
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			err := conn.Invoke(ctx, *method, wrapperspb.Bytes(payload), new(wrapperspb.BytesValue))
			d := time.Since(at)
			code := status.Code(err).String()
			mu.Lock()
			res.Codes[code]++
			if len(lat) < maxSamples {
				lat = append(lat, d)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	res.DurationNS = elapsed.Nanoseconds()
	var done int64
	for _, n := range res.Codes {
		done += n
	}
	res.ActualRPS = float64(done) / elapsed.Seconds()
	res.Latency = summarize(lat)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}
