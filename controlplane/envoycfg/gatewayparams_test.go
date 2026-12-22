package envoycfg

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func durp(d time.Duration) *time.Duration { return &d }
func u32p(v uint32) *uint32               { return &v }

// backendConnectTimeout returns the connect timeout of the one real backend
// cluster, skipping the internal clusters (reject, invalid) whose names start
// with a dot segment.
func backendConnectTimeout(t *testing.T, g Gateway) time.Duration {
	t.Helper()
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Clusters {
		if strings.Contains(c.Name, "/.mxwaf-") {
			continue
		}
		return c.ConnectTimeout.AsDuration()
	}
	t.Fatal("no real backend cluster")
	return 0
}

// A gateway that sets listener parameters has them rendered exactly, in place
// of the defaults. The per-stream window is not configurable and stays put.
func TestListenerParamsAreHonoured(t *testing.T) {
	g := sample()
	g.Settings = policy.GatewaySettings{
		ConnectTimeout:        durp(9 * time.Second),
		IdleConnectionTimeout: durp(30 * time.Second),
		RequestHeadersTimeout: durp(7 * time.Second),
		StreamIdleTimeout:     durp(20 * time.Minute),
		ConnectionWindowBytes: u32p(512 << 10),
		MaxConcurrentStreams:  u32p(50),
		MaxRequestHeaders:     u32p(150),
	}
	hcm := hcmOf(t, g)
	if d := hcm.CommonHttpProtocolOptions.GetIdleTimeout().AsDuration(); d != 30*time.Second {
		t.Errorf("idle timeout = %v", d)
	}
	if d := hcm.GetRequestHeadersTimeout().AsDuration(); d != 7*time.Second {
		t.Errorf("request-headers timeout = %v", d)
	}
	if d := hcm.GetStreamIdleTimeout().AsDuration(); d != 20*time.Minute {
		t.Errorf("stream-idle timeout = %v", d)
	}
	if v := hcm.CommonHttpProtocolOptions.GetMaxHeadersCount(); v == nil || v.Value != 150 {
		t.Errorf("max headers count = %v", v)
	}
	if v := hcm.GetMaxRequestHeadersKb(); v == nil || v.Value != maxRequestHeadersKB {
		t.Errorf("max request headers KiB = %v, want it unchanged at %d", v, maxRequestHeadersKB)
	}
	h2 := hcm.Http2ProtocolOptions
	if v := h2.GetMaxConcurrentStreams(); v == nil || v.Value != 50 {
		t.Errorf("max concurrent streams = %v", v)
	}
	if v := h2.GetInitialStreamWindowSize(); v == nil || v.Value != http2StreamWindow {
		t.Errorf("stream window = %v, want it unchanged", v)
	}
	if v := h2.GetInitialConnectionWindowSize(); v == nil || v.Value != 512<<10 {
		t.Errorf("connection window = %v", v)
	}
	if d := backendConnectTimeout(t, g); d != 9*time.Second {
		t.Errorf("connect timeout = %v", d)
	}
}

// A gateway that sets nothing keeps the listener defaults, the constants Envoy
// ran with before these were configurable.
func TestListenerParamsDefaultWhenUnset(t *testing.T) {
	hcm := hcmOf(t, sample())
	if d := hcm.CommonHttpProtocolOptions.GetIdleTimeout().AsDuration(); d != idleConnectionTimeout {
		t.Errorf("idle timeout = %v, want %v", d, idleConnectionTimeout)
	}
	if d := hcm.GetRequestHeadersTimeout().AsDuration(); d != requestHeadersTimeout {
		t.Errorf("request-headers timeout = %v", d)
	}
	if d := hcm.GetStreamIdleTimeout().AsDuration(); d != streamIdleTimeout {
		t.Errorf("stream-idle timeout = %v", d)
	}
	if v := hcm.CommonHttpProtocolOptions.GetMaxHeadersCount(); v == nil || v.Value != maxRequestHeaders {
		t.Errorf("max headers count = %v", v)
	}
	h2 := hcm.Http2ProtocolOptions
	if v := h2.GetMaxConcurrentStreams(); v == nil || v.Value != maxConcurrentStreams {
		t.Errorf("max concurrent streams = %v", v)
	}
	if v := h2.GetInitialStreamWindowSize(); v == nil || v.Value != http2StreamWindow {
		t.Errorf("stream window = %v", v)
	}
	if v := h2.GetInitialConnectionWindowSize(); v == nil || v.Value != http2ConnectionWindow {
		t.Errorf("connection window = %v", v)
	}
	if d := backendConnectTimeout(t, sample()); d != connectTimeout {
		t.Errorf("connect timeout = %v, want %v", d, connectTimeout)
	}
}

// The ceilings of the memory-bearing HTTP/2 parameters are the defaults
// themselves: these can only be tightened. If a default changes, the bound
// must be looked at again, not silently left above it.
func TestHTTP2CeilingsAreTheDefaults(t *testing.T) {
	if policy.MaxConnectionWindowBytes != http2ConnectionWindow {
		t.Errorf("connection window ceiling %d, default %d", policy.MaxConnectionWindowBytes, http2ConnectionWindow)
	}
	if policy.MaxConcurrentStreamsCap != maxConcurrentStreams {
		t.Errorf("concurrent streams ceiling %d, default %d", policy.MaxConcurrentStreamsCap, maxConcurrentStreams)
	}
}

// Out-of-range listener parameters are refused by Generate like any invalid
// settings: one just above each ceiling and one below each floor.
func TestListenerParamsOutOfRangeRefused(t *testing.T) {
	for name, s := range map[string]policy.GatewaySettings{
		"connect high":         {ConnectTimeout: durp(76 * time.Second)},
		"connect low":          {ConnectTimeout: durp(500 * time.Millisecond)},
		"idle high":            {IdleConnectionTimeout: durp(11 * time.Minute)},
		"request headers high": {RequestHeadersTimeout: durp(31 * time.Second)},
		"stream idle high":     {StreamIdleTimeout: durp(61 * time.Minute)},
		"conn window high":     {ConnectionWindowBytes: u32p(1<<20 + 1)},
		"conn window low":      {ConnectionWindowBytes: u32p(1 << 10)},
		"streams high":         {MaxConcurrentStreams: u32p(101)},
		"streams zero":         {MaxConcurrentStreams: u32p(0)},
		"headers high":         {MaxRequestHeaders: u32p(201)},
	} {
		g := sample()
		g.Settings = s
		if res, err := Generate(g); !errors.Is(err, ErrInvalid) || res != nil {
			t.Errorf("%s: res=%v err=%v", name, res, err)
		}
	}
}

// ListenerDefaults is what an unset parameter runs with.
func TestListenerDefaultsAreTheConstants(t *testing.T) {
	d := ListenerDefaults()
	if *d.ConnectTimeout != connectTimeout || *d.IdleConnectionTimeout != idleConnectionTimeout || *d.RequestHeadersTimeout != requestHeadersTimeout ||
		*d.StreamIdleTimeout != streamIdleTimeout || *d.ConnectionWindowBytes != http2ConnectionWindow || *d.MaxConcurrentStreams != maxConcurrentStreams ||
		*d.MaxRequestHeaders != maxRequestHeaders || len(d.Validate()) != 0 {
		t.Errorf("%+v", d)
	}
}
