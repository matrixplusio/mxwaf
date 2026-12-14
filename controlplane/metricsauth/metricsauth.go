// Package metricsauth puts the control plane's metrics behind Kubernetes
// authentication and authorisation, with bounds in front of them.
package metricsauth

import (
	"net/http"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const (
	// maxAuthorization bounds the Authorization header. Every unknown token
	// costs a TokenReview, so a large one is refused before it reaches the
	// API server; a service account token is far shorter.
	maxAuthorization = 8 << 10
	// A scraper asks a few times a minute and its token is cached for a
	// minute; these bounds only bite on a flood of distinct tokens.
	requestsPerSecond = 5
	burst             = 20
	maxInFlight       = 8
	// The reviews go through a client of their own, rate-limited apart from
	// the control plane's: a flood must not take the API server budget that
	// reconciliation and leader election need.
	reviewQPS   = 5
	reviewBurst = 10
)

// FilterProvider is filters.WithAuthenticationAndAuthorization behind a
// size check, a rate limit and a bound on requests in flight, using a
// client of its own.
func FilterProvider(c *rest.Config, _ *http.Client) (metricsserver.Filter, error) {
	own := rest.CopyConfig(c)
	own.QPS, own.Burst = reviewQPS, reviewBurst
	client, err := rest.HTTPClientFor(own)
	if err != nil {
		return nil, err
	}
	inner, err := filters.WithAuthenticationAndAuthorization(own, client)
	if err != nil {
		return nil, err
	}
	return func(log logr.Logger, next http.Handler) (http.Handler, error) {
		h, err := inner(log, next)
		if err != nil {
			return nil, err
		}
		return Guard(h), nil
	}, nil
}

// Guard refuses what should not reach authentication at all.
func Guard(next http.Handler) http.Handler {
	limit := rate.NewLimiter(requestsPerSecond, burst)
	slots := make(chan struct{}, maxInFlight)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) > 1 || len(r.Header.Get("Authorization")) > maxAuthorization {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if !limit.Allow() {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
