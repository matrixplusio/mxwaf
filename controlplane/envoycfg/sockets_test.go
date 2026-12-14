package envoycfg

import (
	"bytes"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
)

// option finds a socket option by level and name.
func option(opts []*corev3.SocketOption, level, name int64) *corev3.SocketOption {
	for _, o := range opts {
		if o.Level == level && o.Name == name {
			return o
		}
	}
	return nil
}

func checkBackendSockets(t *testing.T, c *clusterv3.Cluster, timeout time.Duration) {
	t.Helper()
	opts := c.GetUpstreamBindConfig().GetSocketOptions()
	if len(opts) != 3 {
		t.Fatalf("%s: socket options %v", c.Name, opts)
	}
	for _, o := range opts {
		if o.State != corev3.SocketOption_STATE_PREBIND {
			t.Errorf("%s: %s set at %v", c.Name, o.Description, o.State)
		}
	}
	if o := option(opts, solSocket, soLinger); o == nil || !bytes.Equal(o.GetBufValue(), []byte{1, 0, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("%s: SO_LINGER %v", c.Name, o)
	}
	if o := option(opts, ipprotoTCP, tcpUserTimeout); o == nil || o.GetIntValue() != timeout.Milliseconds() {
		t.Errorf("%s: TCP_USER_TIMEOUT %v, want %d", c.Name, o, timeout.Milliseconds())
	}
	if o := option(opts, solSocket, soSndbuf); o == nil || o.GetIntValue() != backendSendBufferBytes {
		t.Errorf("%s: SO_SNDBUF %v", c.Name, o)
	}
	// Under net.core.wmem_max's default, or the kernel clamps it.
	if backendSendBufferBytes > 212992 || listenerReceiveBufferBytes > 212992 {
		t.Error("buffer sizes over the kernel's default ceiling")
	}
}

// HTTP backends get the socket options and the default limits; the
// platform's own clusters keep the defaults.
func TestBackendSockets(t *testing.T) {
	g := sample()
	g.BackendConnections = 204
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	routed := 0
	for _, c := range res.Clusters {
		if !strings.HasPrefix(c.Name, "edge/") || strings.Contains(c.Name, "mxwaf-reject") {
			continue
		}
		routed++
		checkBackendSockets(t, c, DefaultSendTimeout)
		th := c.GetCircuitBreakers().GetThresholds()
		if len(th) != 1 || th[0].GetMaxConnections().GetValue() != 204 || th[0].GetMaxPendingRequests().GetValue() != defaultPendingRequests ||
			th[0].GetMaxRequests().GetValue() != unboundedThreshold || th[0].GetRetryBudget() == nil {
			t.Errorf("%s: thresholds %v", c.Name, th)
		}
	}
	if routed == 0 {
		t.Fatal("no backend clusters")
	}
	for _, l := range res.Listeners {
		if o := option(l.SocketOptions, solSocket, soRcvbuf); o == nil || o.GetIntValue() != listenerReceiveBufferBytes || o.State != corev3.SocketOption_STATE_PREBIND {
			t.Errorf("listener %s: SO_RCVBUF %v", l.Name, o)
		}
	}
}

// A policy's send timeout and limits replace the defaults; its connection
// cap is held to the proxy's (the reviewer's M-3), a lower one kept.
func TestBackendSocketsPolicy(t *testing.T) {
	p := &BackendPolicy{SendTimeout: 2 * time.Minute, CircuitBreaker: &CircuitBreaker{MaxConnections: 5000, MaxPendingRequests: 7}}
	g := oneRoute(discovered("shop.ws.80", p))
	g.BackendConnections = 204
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	c := clusterOf(t, res, "shop.ws.80")
	checkBackendSockets(t, c, 2*time.Minute)
	if th := c.GetCircuitBreakers().GetThresholds(); th[0].GetMaxConnections().GetValue() != 204 || th[0].GetMaxPendingRequests().GetValue() != 7 {
		t.Errorf("thresholds %v", th)
	}
	p.CircuitBreaker.MaxConnections = 50
	res, err = Generate(oneRoute(discovered("shop.ws.80", p)))
	if err != nil {
		t.Fatal(err)
	}
	if th := clusterOf(t, res, "shop.ws.80").GetCircuitBreakers().GetThresholds(); th[0].GetMaxConnections().GetValue() != 50 {
		t.Errorf("a lower cap: %v", th)
	}
}

// Forwarded connections and the challenge service keep the kernel's and
// Envoy's defaults.
func TestBackendSocketsNotElsewhere(t *testing.T) {
	g := l4Gateway(Listener{Name: "p5432", Port: 5432, L4: &L4Listener{Routes: []L4Route{{Name: "shop.db.tcp", Backends: []WeightedBackend{{Backend: discovered("shop.db.5432.l4", nil), Weight: 1}}}}}})
	g.BackendConnections = 204
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	c := clusterOf(t, res, "shop.db.5432.l4")
	if c.UpstreamBindConfig != nil {
		t.Errorf("forwarded: %v", c.UpstreamBindConfig)
	}
	if th := c.GetCircuitBreakers().GetThresholds(); th[0].GetMaxConnections().GetValue() != unboundedThreshold || th[0].GetMaxPendingRequests().GetValue() != unboundedThreshold {
		t.Errorf("forwarded thresholds %v", th)
	}
	if len(res.Listeners[0].SocketOptions) != 0 {
		t.Errorf("forwarding listener: %v", res.Listeners[0].SocketOptions)
	}

	// The platform's own services (challenge, tracing) are built unrouted.
	own, _, err := cluster(sample(), challengeBackend(&Challenge{Host: "10.0.0.50", Port: 8080}), false)
	if err != nil {
		t.Fatal(err)
	}
	if own.UpstreamBindConfig != nil || own.GetCircuitBreakers().GetThresholds()[0].GetMaxPendingRequests().GetValue() != unboundedThreshold {
		t.Errorf("own service: %v %v", own.UpstreamBindConfig, own.CircuitBreakers)
	}
}

func TestSendTimeoutValidation(t *testing.T) {
	for name, d := range map[string]time.Duration{"short": MinSendTimeout - time.Millisecond, "long": MaxSendTimeout + time.Second, "negative": -time.Second} {
		_, err := Generate(oneRoute(discovered("shop.api.80", &BackendPolicy{SendTimeout: d})))
		if err == nil || !strings.Contains(err.Error(), "send timeout") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, d := range []time.Duration{MinSendTimeout, MaxSendTimeout} {
		if _, err := Generate(oneRoute(discovered("shop.api.80", &BackendPolicy{SendTimeout: d}))); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	tcp := l4Gateway(Listener{Name: "p5432", Port: 5432, L4: &L4Listener{Routes: []L4Route{{Name: "shop.db.tcp",
		Backends: []WeightedBackend{{Backend: discovered("shop.db.5432.l4", &BackendPolicy{SendTimeout: time.Minute}), Weight: 1}}}}}})
	if _, err := Generate(tcp); err == nil || !strings.Contains(err.Error(), "forwarded connections") {
		t.Errorf("forwarded: %v", err)
	}
}

// A mirror's copies go to a cluster of their own, capped small with as many
// waiting, whatever the policy of the backend says above that.
func TestMirrorClusterLimits(t *testing.T) {
	g := filterSample(80, Route{Mirrors: []Mirror{{Backend: backend("web", "10.0.0.1"), PerMillion: 1_000_000}}})
	g.BackendConnections = 204
	res, err := Generate(g)
	if err != nil {
		t.Fatal(err)
	}
	own, mirror := clusterOf(t, res, "web"), clusterOf(t, res, "web.mirror")
	if th := own.GetCircuitBreakers().GetThresholds()[0]; th.GetMaxConnections().GetValue() != 204 || th.GetMaxPendingRequests().GetValue() != defaultPendingRequests {
		t.Errorf("own %v", th)
	}
	if th := mirror.GetCircuitBreakers().GetThresholds()[0]; th.GetMaxConnections().GetValue() != 51 || th.GetMaxPendingRequests() == nil || th.GetMaxPendingRequests().GetValue() != 51 {
		t.Errorf("mirror %v", th)
	}
	checkBackendSockets(t, mirror, DefaultSendTimeout)
}
