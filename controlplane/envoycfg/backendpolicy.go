package envoycfg

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// BackendPolicy is how the proxies treat one backend cluster: balancing,
// limits, ejection and health checks. A nil section keeps Envoy's defaults.
type BackendPolicy struct {
	LoadBalancer     *LoadBalancing
	CircuitBreaker   *CircuitBreaker
	OutlierDetection *OutlierDetection
	HealthCheck      *HealthCheck
	// SendTimeout is MinSendTimeout to MaxSendTimeout, 0 for
	// DefaultSendTimeout; HTTP backends only (sockets.go).
	SendTimeout time.Duration
}

// LoadBalancerType is a balancing algorithm.
type LoadBalancerType string

const (
	LBRoundRobin     LoadBalancerType = "RoundRobin"
	LBLeastRequest   LoadBalancerType = "LeastRequest"
	LBRandom         LoadBalancerType = "Random"
	LBConsistentHash LoadBalancerType = "ConsistentHash"
)

// LoadBalancing is the algorithm and its settings.
type LoadBalancing struct {
	Type LoadBalancerType
	// Hash is set with LBConsistentHash, and only with it. Envoy reads the
	// key from the route, so it goes on every route to the cluster (see
	// RouteHash).
	Hash *HashKey
	// SlowStart is a window, 0 for none; with RoundRobin or LeastRequest
	// only, the algorithms Envoy has it for.
	SlowStart time.Duration
}

// HashKey is exactly one of a header, a cookie and the client address.
type HashKey struct {
	// Header is a lower-case header name.
	Header   string
	Cookie   *HashCookie
	SourceIP bool
}

// HashCookie is the cookie hashed on; Envoy sets it, with TTL and Path, on
// a response to a request that has none.
type HashCookie struct {
	Name string
	TTL  time.Duration
	// Path is "" or starts with "/" and has no ";", space or control byte.
	Path string
}

// CircuitBreaker values are 1 to MaxCircuit, 0 for the gateway's default:
// for an HTTP backend, connections capped at the proxy's client connection
// cap and waiting requests at defaultPendingRequests (backendLimits); active
// requests unbounded; retries held to the budget.
type CircuitBreaker struct {
	MaxConnections, MaxPendingRequests, MaxRequests, MaxRetries uint32
}

// OutlierDetection values are 0 for Envoy's default.
type OutlierDetection struct {
	Consecutive5xx, ConsecutiveGatewayErrors uint32
	Interval, BaseEjectionTime               time.Duration
	MaxEjectionPercent                       uint32
}

// HealthCheck is an HTTP health check with every value filled in.
type HealthCheck struct {
	// Path goes to each endpoint's own address.
	Path string
	// Host is the request's Host, worked out by the control plane from the
	// Service or the backend's TLS name, never from the policy. Envoy's
	// default, the cluster's name, has a slash many servers answer 400 to,
	// which would mark every endpoint unhealthy, and names the gateway.
	Host string
	// ExpectedStatuses are inclusive ranges within 100 to 599.
	ExpectedStatuses   []StatusRange
	Interval, Timeout  time.Duration
	HealthyThreshold   uint32
	UnhealthyThreshold uint32
}

// StatusRange is a range of statuses, both ends included.
type StatusRange struct{ Start, End uint32 }

// Bounds of a backend policy, the CRD's.
const (
	MaxCircuit          = 100000
	MaxConsecutive      = 1000
	MaxHealthThreshold  = 10
	MaxStatusRanges     = 16
	MaxBackendPathBytes = 1024
	MaxHashHeaderBytes  = 256
	MaxHashCookieBytes  = 64
)

// signature tells policies apart, for one backend defined in several places.
func (p *BackendPolicy) signature() string {
	if p == nil {
		return ""
	}
	raw, _ := json.Marshal(p)
	return "\x00policy" + string(raw)
}

// authorityRe is the guards' rule for an authority (guard.go).
var authorityRe = regexp.MustCompile(authorityPattern)

// HashKeyName is a header name, an RFC 9110 token, which rules out
// pseudo-headers.
func HashKeyName(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// policyProblems checks a policy again on the generator's side: the model
// may come from somewhere that did not.
func policyProblems(p *BackendPolicy, l4 bool) []string {
	if p == nil {
		return nil
	}
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if lb := p.LoadBalancer; lb != nil {
		switch lb.Type {
		case LBRoundRobin, LBLeastRequest, LBRandom, LBConsistentHash:
		default:
			add("load balancer %s is not supported", quote(string(lb.Type)))
		}
		if (lb.Type == LBConsistentHash) != (lb.Hash != nil) {
			add("a hash key goes with consistent hashing, and only with it")
		}
		if h := lb.Hash; h != nil {
			n := 0
			if h.Header != "" {
				n++
				if !HashKeyName(h.Header, MaxHashHeaderBytes) || strings.ToLower(h.Header) != h.Header {
					add("hash header %s is not a lower-case header name", quote(h.Header))
				}
			}
			if c := h.Cookie; c != nil {
				n++
				if c.Name == "" || len(c.Name) > MaxHashCookieBytes || strings.Trim(c.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
					add("hash cookie name %s is not valid", quote(c.Name))
				}
				if c.TTL < time.Second || c.TTL > 24*time.Hour {
					add("hash cookie ttl must be from 1s to 24h")
				}
				if c.Path != "" && !cookiePath(c.Path) {
					add("hash cookie path is not valid")
				}
			}
			if h.SourceIP {
				n++
			}
			if n != 1 {
				add("a hash key is exactly one of a header, a cookie and the source address")
			}
			// A forwarded connection has no headers or cookies to hash.
			if l4 && !h.SourceIP {
				add("forwarded connections hash on the source address only")
			}
		}
		if lb.SlowStart != 0 && (lb.Type != LBRoundRobin && lb.Type != LBLeastRequest || lb.SlowStart < time.Second || lb.SlowStart > 10*time.Minute) {
			add("slow start is 1s to 10m, with round robin or least request")
		}
	}
	if c := p.CircuitBreaker; c != nil {
		for _, v := range []uint32{c.MaxConnections, c.MaxPendingRequests, c.MaxRequests, c.MaxRetries} {
			if v > MaxCircuit {
				add("circuit breaker values are at most %d", MaxCircuit)
				break
			}
		}
	}
	if t := p.SendTimeout; t != 0 {
		if l4 {
			add("forwarded connections take no send timeout")
		}
		if t < MinSendTimeout || t > MaxSendTimeout {
			add("send timeout must be from %s to %s", MinSendTimeout, MaxSendTimeout)
		}
	}
	if o := p.OutlierDetection; o != nil {
		if o.Consecutive5xx > MaxConsecutive || o.ConsecutiveGatewayErrors > MaxConsecutive || o.MaxEjectionPercent > 100 ||
			o.Interval != 0 && (o.Interval < time.Second || o.Interval > 5*time.Minute) ||
			o.BaseEjectionTime != 0 && (o.BaseEjectionTime < time.Second || o.BaseEjectionTime > time.Hour) {
			add("outlier detection is out of bounds")
		}
	}
	if h := p.HealthCheck; h != nil {
		if l4 {
			add("forwarded connections take no HTTP health check")
		}
		if !authorityRe.MatchString(h.Host) {
			add("health check host %s is not a valid authority", quote(h.Host))
		}
		if !healthPath(h.Path) {
			add("health check path %s is not valid", quote(h.Path))
		}
		if len(h.ExpectedStatuses) == 0 || len(h.ExpectedStatuses) > MaxStatusRanges {
			add("health check needs 1 to %d status ranges", MaxStatusRanges)
		}
		for _, r := range h.ExpectedStatuses {
			if r.Start < 100 || r.End > 599 || r.Start > r.End {
				add("health check status range %d-%d is not within 100-599", r.Start, r.End)
			}
		}
		if h.Interval < time.Second || h.Interval > 5*time.Minute || h.Timeout <= 0 || h.Timeout > h.Interval {
			add("health check interval must be 1s to 5m, and the timeout above 0 and not over it")
		}
		if h.HealthyThreshold < 1 || h.HealthyThreshold > MaxHealthThreshold || h.UnhealthyThreshold < 1 || h.UnhealthyThreshold > MaxHealthThreshold {
			add("health check thresholds are 1 to %d", MaxHealthThreshold)
		}
	}
	return out
}

func cookiePath(s string) bool {
	if len(s) > MaxBackendPathBytes || !strings.HasPrefix(s, "/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == ';' {
			return false
		}
	}
	return true
}

// healthPath: a path only. Envoy sends it to the endpoint's own address
// whatever it says; "//" and backslashes are refused so that it cannot
// read as another host to the backend either.
func healthPath(s string) bool {
	if s == "" || s[0] != '/' || len(s) > MaxBackendPathBytes || strings.HasPrefix(s, "//") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == '\\' {
			return false
		}
	}
	return true
}

// applyBackendPolicy sets a cluster's balancing, limits, ejection and
// health checks. The cluster already has the retry budget.
// capConnections holds an HTTP route backend's connections to the proxy's
// own client connection cap, whatever a BackendPolicy asks: that cap is what
// the proxy's memory was sized for (each backend connection carries its
// kernel buffers), and a tenant's policy must not take one backend past it.
// No raising it: a backend that needs more needs a proxy with more memory.
func capConnections(c *clusterv3.Cluster, limit uint32) {
	if limit == 0 {
		return
	}
	for _, t := range c.GetCircuitBreakers().GetThresholds() {
		if t.MaxConnections != nil && t.MaxConnections.GetValue() > limit {
			t.MaxConnections = wrapperspb.UInt32(limit)
		}
	}
}

func applyBackendPolicy(c *clusterv3.Cluster, b Backend) {
	p := b.Policy
	if p == nil || p.LoadBalancer == nil {
		// Where nobody chose: round robin keeps sending a slow endpoint its
		// full share, least request steers around it.
		c.LbPolicy = clusterv3.Cluster_LEAST_REQUEST
	}
	if p == nil {
		return
	}
	if lb := p.LoadBalancer; lb != nil {
		var slow *clusterv3.Cluster_SlowStartConfig
		if lb.SlowStart > 0 {
			slow = &clusterv3.Cluster_SlowStartConfig{SlowStartWindow: durationpb.New(lb.SlowStart)}
		}
		switch lb.Type {
		case LBRoundRobin:
			c.LbPolicy = clusterv3.Cluster_ROUND_ROBIN
			if slow != nil {
				c.LbConfig = &clusterv3.Cluster_RoundRobinLbConfig_{RoundRobinLbConfig: &clusterv3.Cluster_RoundRobinLbConfig{SlowStartConfig: slow}}
			}
		case LBLeastRequest:
			c.LbPolicy = clusterv3.Cluster_LEAST_REQUEST
			if slow != nil {
				c.LbConfig = &clusterv3.Cluster_LeastRequestLbConfig_{LeastRequestLbConfig: &clusterv3.Cluster_LeastRequestLbConfig{SlowStartConfig: slow}}
			}
		case LBRandom:
			c.LbPolicy = clusterv3.Cluster_RANDOM
		case LBConsistentHash:
			// Ring hash rather than Maglev: when an endpoint comes or goes it
			// moves only the keys next to it on the ring, where Maglev's
			// table moves more of them; session affinity is what this is for.
			c.LbPolicy = clusterv3.Cluster_RING_HASH
		}
	}
	if cb := p.CircuitBreaker; cb != nil {
		t := c.CircuitBreakers.GetThresholds()
		if len(t) == 0 {
			c.CircuitBreakers = &clusterv3.CircuitBreakers{Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{}}}
			t = c.CircuitBreakers.Thresholds
		}
		// 0 keeps what the cluster has, unbounded unless set here.
		set := func(v uint32, kept *wrapperspb.UInt32Value) *wrapperspb.UInt32Value {
			if v == 0 {
				return kept
			}
			return wrapperspb.UInt32(v)
		}
		t[0].MaxConnections = set(cb.MaxConnections, t[0].MaxConnections)
		t[0].MaxPendingRequests = set(cb.MaxPendingRequests, t[0].MaxPendingRequests)
		t[0].MaxRequests = set(cb.MaxRequests, t[0].MaxRequests)
		if cb.MaxRetries > 0 {
			// Envoy ignores max_retries while a retry budget is set.
			t[0].RetryBudget, t[0].MaxRetries = nil, wrapperspb.UInt32(cb.MaxRetries)
		}
	}
	if o := p.OutlierDetection; o != nil {
		od := &clusterv3.OutlierDetection{}
		if o.Consecutive5xx > 0 {
			od.Consecutive_5Xx = wrapperspb.UInt32(o.Consecutive5xx)
		}
		if o.ConsecutiveGatewayErrors > 0 {
			// Envoy enforces this check on no host by default.
			od.ConsecutiveGatewayFailure = wrapperspb.UInt32(o.ConsecutiveGatewayErrors)
			od.EnforcingConsecutiveGatewayFailure = wrapperspb.UInt32(100)
		}
		if o.Interval > 0 {
			od.Interval = durationpb.New(o.Interval)
		}
		if o.BaseEjectionTime > 0 {
			od.BaseEjectionTime = durationpb.New(o.BaseEjectionTime)
		}
		if o.MaxEjectionPercent > 0 {
			od.MaxEjectionPercent = wrapperspb.UInt32(o.MaxEjectionPercent)
		}
		c.OutlierDetection = od
	}
	// Only where the endpoints are the Pods: checking a cluster IP would
	// check whichever Pod the Service picked each time.
	if h := p.HealthCheck; h != nil && b.Discovered {
		hh := &corev3.HealthCheck_HttpHealthCheck{Path: h.Path, Host: h.Host}
		for _, r := range h.ExpectedStatuses {
			hh.ExpectedStatuses = append(hh.ExpectedStatuses, &typev3.Int64Range{Start: int64(r.Start), End: int64(r.End) + 1})
		}
		if b.HTTP2 {
			hh.CodecClientType = typev3.CodecClientType_HTTP2
		}
		c.HealthChecks = []*corev3.HealthCheck{{
			Timeout:            durationpb.New(h.Timeout),
			Interval:           durationpb.New(h.Interval),
			HealthyThreshold:   wrapperspb.UInt32(h.HealthyThreshold),
			UnhealthyThreshold: wrapperspb.UInt32(h.UnhealthyThreshold),
			HealthChecker:      &corev3.HealthCheck_HttpHealthCheck_{HttpHealthCheck: hh},
		}}
	}
}

// RouteHash is the hash key of a route's backends: the key of those that
// hash, when they all agree. Backends that hash on different keys cannot
// share a route's hash policy, so none is set, and conflict says so; the
// clusters then pick endpoints without affinity.
func RouteHash(backends []WeightedBackend) (key *HashKey, conflict bool) {
	for _, wb := range backends {
		p := wb.Backend.Policy
		if p == nil || p.LoadBalancer == nil || p.LoadBalancer.Hash == nil {
			continue
		}
		h := p.LoadBalancer.Hash
		switch {
		case key == nil:
			key = h
		case !sameHash(key, h):
			return nil, true
		}
	}
	return key, false
}

func sameHash(a, b *HashKey) bool {
	if a.Header != b.Header || a.SourceIP != b.SourceIP || (a.Cookie == nil) != (b.Cookie == nil) {
		return false
	}
	return a.Cookie == nil || *a.Cookie == *b.Cookie
}

// hashPolicy is a route's hash policy, or nil. On HTTPS listeners the
// cookie the proxy sets is Secure, so that it is not sent in plain text,
// and SameSite=Lax, so that other sites' subrequests do not carry it.
func hashPolicy(backends []WeightedBackend, https bool) []*routev3.RouteAction_HashPolicy {
	h, _ := RouteHash(backends)
	switch {
	case h == nil:
		return nil
	case h.Header != "":
		return []*routev3.RouteAction_HashPolicy{{PolicySpecifier: &routev3.RouteAction_HashPolicy_Header_{Header: &routev3.RouteAction_HashPolicy_Header{HeaderName: h.Header}}}}
	case h.Cookie != nil:
		c := &routev3.RouteAction_HashPolicy_Cookie{Name: h.Cookie.Name, Ttl: durationpb.New(h.Cookie.TTL), Path: h.Cookie.Path}
		if https {
			c.Attributes = []*routev3.RouteAction_HashPolicy_CookieAttribute{{Name: "Secure"}, {Name: "SameSite", Value: "Lax"}}
		}
		return []*routev3.RouteAction_HashPolicy{{PolicySpecifier: &routev3.RouteAction_HashPolicy_Cookie_{Cookie: c}}}
	}
	return []*routev3.RouteAction_HashPolicy{{PolicySpecifier: &routev3.RouteAction_HashPolicy_ConnectionProperties_{
		ConnectionProperties: &routev3.RouteAction_HashPolicy_ConnectionProperties{SourceIp: true},
	}}}
}

// l4HashPolicy is a forwarding route's hash policy: the source address, or
// nil.
func l4HashPolicy(backends []WeightedBackend) []*typev3.HashPolicy {
	if h, _ := RouteHash(backends); h != nil && h.SourceIP {
		return []*typev3.HashPolicy{{PolicySpecifier: &typev3.HashPolicy_SourceIp_{SourceIp: &typev3.HashPolicy_SourceIp{}}}}
	}
	return nil
}
