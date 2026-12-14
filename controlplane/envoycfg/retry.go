package envoycfg

import (
	"regexp"
	"slices"
	"strings"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	previoushostsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/retry/host/previous_hosts/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Bounds on what a route may ask for. A route owner's timeout holds a
// connection and a request buffer in a proxy every tenant shares; retries
// multiply the requests a backend receives.
const (
	MaxRequestTimeout = time.Hour
	MaxRetryAttempts  = 5
	MaxRetryBackoff   = 10 * time.Second
)

// gepDuration is Gateway API's duration syntax (GEP-2257), a strict subset
// of Go's, used by the file configuration too.
var gepDuration = regexp.MustCompile(`^([0-9]{1,5}(h|m|s|ms)){1,4}$`)

// ParseDuration reads a duration in Gateway API's syntax.
func ParseDuration(s string) (time.Duration, bool) {
	if !gepDuration.MatchString(s) {
		return 0, false
	}
	v, err := time.ParseDuration(s)
	return v, err == nil
}

// Retry is a route's explicit retry policy.
type Retry struct {
	// Attempts is the number of retries after the first try, 1 to
	// MaxRetryAttempts.
	Attempts uint32
	// Codes are the response statuses retried, each 500 to 599.
	Codes []uint32
	// Backoff is the base of Envoy's jittered exponential backoff, so a
	// first retry may come sooner than it; 0 leaves Envoy's default.
	Backoff time.Duration
}

// Without an explicit policy a request is retried once, and only when it
// cannot have reached the backend: the connection failed, the stream was
// refused, or the connection reset before the request was sent. Replaying
// those is safe for any method. "reset" alone would also cover resets and
// read timeouts after the request was sent, which can run a POST twice.
const safeRetryOn = "connect-failure,refused-stream,reset-before-request"

// An explicit policy is the route owner's request, and Gateway API asks for
// retries on disconnects, resets and timeouts then, sent or not.
const explicitRetryOn = "connect-failure,refused-stream,reset"

func retryProblems(r Route) []string {
	var problems []string
	if r.RequestTimeout < 0 || r.RequestTimeout > MaxRequestTimeout {
		problems = append(problems, "the request timeout is out of range")
	}
	if r.BackendRequestTimeout < 0 || r.BackendRequestTimeout > MaxRequestTimeout {
		problems = append(problems, "the backend request timeout is out of range")
	}
	if r.RequestTimeout > 0 && r.BackendRequestTimeout > r.RequestTimeout {
		problems = append(problems, "the backend request timeout is longer than the request timeout")
	}
	if p := r.Retry; p != nil {
		if p.Attempts < 1 || p.Attempts > MaxRetryAttempts {
			problems = append(problems, "retry attempts are out of range")
		}
		if p.Backoff < 0 || p.Backoff > MaxRetryBackoff {
			problems = append(problems, "the retry backoff is out of range")
		}
		seen := map[uint32]bool{}
		for _, c := range p.Codes {
			if c < 500 || c > 599 || seen[c] {
				problems = append(problems, "retry status codes must be distinct, from 500 to 599")
				break
			}
			seen[c] = true
		}
	}
	return problems
}

// previousHostsName is Envoy's retry host predicate that avoids the
// endpoints a request already tried.
const previousHostsName = "envoy.retry_host_predicates.previous_hosts"

// hostSelectionAttempts is how often a retry may pick again before taking
// an endpoint it already tried: enough for the predicate to find another
// one among a few, and a cluster of one endpoint still gets its retry.
// With two endpoints, one refusing connections, 5 still left about 1% of
// requests at 503 over 200 runs and 10 none; the extra picks happen only on
// a retry.
const hostSelectionAttempts = 10

// retryPolicy is what every forwarding route carries. A retry goes to
// another endpoint where there is one: least request, unlike round robin,
// picks the endpoint that just failed a connection again about half the
// time between two, and the retry is then lost.
func retryPolicy(r Route) *routev3.RetryPolicy {
	p := &routev3.RetryPolicy{
		RetryOn:    safeRetryOn,
		NumRetries: wrapperspb.UInt32(1),
		RetryHostPredicate: []*routev3.RetryPolicy_RetryHostPredicate{{
			Name: previousHostsName,
			// The predicate has no fields: its encoding is empty.
			ConfigType: &routev3.RetryPolicy_RetryHostPredicate_TypedConfig{TypedConfig: &anypb.Any{
				TypeUrl: "type.googleapis.com/" + string((&previoushostsv3.PreviousHostsPredicate{}).ProtoReflect().Descriptor().FullName()),
			}},
		}},
		HostSelectionRetryMaxAttempts: hostSelectionAttempts,
	}
	if r.BackendRequestTimeout > 0 {
		p.PerTryTimeout = durationpb.New(r.BackendRequestTimeout)
	}
	if e := r.Retry; e != nil {
		on := []string{explicitRetryOn}
		if len(e.Codes) > 0 {
			on = append(on, "retriable-status-codes")
			p.RetriableStatusCodes = slices.Sorted(slices.Values(e.Codes))
		}
		p.RetryOn = strings.Join(on, ",")
		p.NumRetries = wrapperspb.UInt32(e.Attempts)
		if e.Backoff > 0 {
			p.RetryBackOff = &routev3.RetryPolicy_RetryBackOff{BaseInterval: durationpb.New(e.Backoff)}
		}
	}
	return p
}

// unboundedThreshold is Istio's default for a cluster's connection and
// request thresholds: the largest value Envoy takes.
const unboundedThreshold = 4294967295

// retryBudget bounds the retries in flight to a share of a backend's
// active requests. It replaces Envoy's default of 3 concurrent retries,
// which would otherwise make retries fail under any real load.
//
// Connections, pending and active requests start unbounded, as in Istio:
// Envoy's default of 1024 each would cap a backend at 1024 WebSocket
// connections per proxy. An HTTP backend's connections and waiting requests
// are then capped from the proxy's own limit (backendLimits), and a backend
// policy can set its own.
func retryBudget() *clusterv3.CircuitBreakers {
	return &clusterv3.CircuitBreakers{Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{
		MaxConnections:     wrapperspb.UInt32(unboundedThreshold),
		MaxPendingRequests: wrapperspb.UInt32(unboundedThreshold),
		MaxRequests:        wrapperspb.UInt32(unboundedThreshold),
		RetryBudget: &clusterv3.CircuitBreakers_Thresholds_RetryBudget{
			BudgetPercent:       &typev3.Percent{Value: 20},
			MinRetryConcurrency: wrapperspb.UInt32(3),
		},
	}}}
}
