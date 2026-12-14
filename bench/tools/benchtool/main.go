// Command benchtool covers the two measurements fortio and ghz do not:
//
//	benchtool ws     hold many WebSocket connections through the gateway
//	benchtool probe  time until a new route answers (configuration convergence)
//	benchtool rollout  fixed-rate requests, answers counted per version (release scenarios)
//	benchtool grpc   fixed-rate unary gRPC calls over TLS
//	benchtool fetch  print a backend's /stats from inside the cluster
//	benchtool idle   keep the load Pod running until it is deleted
//
// ws, probe and rollout print one JSON object on stdout. They run in the load Pod,
// whose image has no shell, so each is a single process with flags only.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "ws":
		err = runWS(os.Args[2:], os.Stdout)
	case "probe":
		err = runProbe(os.Args[2:], os.Stdout)
	case "rollout":
		err = runRollout(os.Args[2:], os.Stdout)
	case "grpc":
		err = runGRPC(os.Args[2:], os.Stdout)
	case "fetch":
		err = runFetch(os.Args[2:], os.Stdout)
	case "idle":
		// The image has no shell or sleep; the runner execs into this Pod.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		<-ctx.Done()
		stop()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchtool:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: benchtool ws|probe|rollout|grpc|fetch|idle [flags]")
	os.Exit(2)
}

type percentiles struct {
	P50  float64 `json:"p50_ms"`
	P99  float64 `json:"p99_ms"`
	P999 float64 `json:"p999_ms"`
	Max  float64 `json:"max_ms"`
	N    int     `json:"n"`
}

func summarize(d []time.Duration) percentiles {
	if len(d) == 0 {
		return percentiles{}
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	at := func(q float64) float64 {
		i := int(q*float64(len(s))+0.5) - 1
		i = max(0, min(i, len(s)-1))
		return float64(s[i].Microseconds()) / 1000
	}
	return percentiles{P50: at(0.5), P99: at(0.99), P999: at(0.999), Max: float64(s[len(s)-1].Microseconds()) / 1000, N: len(s)}
}
