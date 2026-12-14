package render

import (
	"maps"
	"strings"
	"testing"

	downstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/downstream_connections/v3"
	fixedheapv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/fixed_heap/v3"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func TestBootstrapRoundTrips(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","waf":{"mode":"Block"},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf", SHA256: strings.Repeat("ab", 32)}}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Bootstrap(snap, DefaultMaxConnections, nil)
	if err != nil {
		t.Fatal(err)
	}
	// What Envoy reads back must be exactly what was generated, typed
	// configuration included.
	back := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(out, back); err != nil {
		t.Fatalf("output does not parse: %v", err)
	}
	// The static form of it: route tables and endpoints inline.
	static, err := snap.Resources.Static()
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(back.StaticResources.Listeners[0], static.Listeners[0]) || !proto.Equal(back.StaticResources.Clusters[0], static.Clusters[0]) {
		t.Error("the bootstrap differs from the snapshot")
	}
	if len(back.StaticResources.Clusters[0].GetLoadAssignment().GetEndpoints()) != 1 || back.StaticResources.Clusters[0].GetEdsClusterConfig() != nil {
		t.Errorf("the cluster's endpoints are not inline: %v", back.StaticResources.Clusters[0])
	}
	for _, want := range []string{"envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter", "DynamicModuleFilterPerRoute", "mode block"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

// A rendered bootstrap refers to certificate files; it never holds a key.
func TestBootstrapRefersToCertificateFiles(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"https","port":8443,
		"tls":{"certificates":[{"certFile":"/etc/mxwaf/tls/tls.crt","keyFile":"/etc/mxwaf/tls/tls.key"}]},"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rules := []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf"}}
	g := gws[0]
	g.Model.StaticSecrets = true
	snap, err := snapshot.Build(snapshot.FromFile(g, rules))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Bootstrap(snap, DefaultMaxConnections, nil)
	if err != nil {
		t.Fatal(err)
	}
	back := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(out, back); err != nil {
		t.Fatal(err)
	}
	if s := back.StaticResources.Secrets; len(s) != 1 || s[0].GetTlsCertificate().GetPrivateKey().GetFilename() != "/etc/mxwaf/tls/tls.key" {
		t.Errorf("secrets %v", s)
	}
	if strings.Contains(string(out), `"ads"`) {
		t.Error("a static bootstrap refers to ADS for its secrets")
	}

	// Content instead of files is refused.
	snap.Resources.Secrets[0].GetTlsCertificate().PrivateKey.Specifier = nil
	if _, err := Bootstrap(snap, DefaultMaxConnections, nil); err == nil {
		t.Error("a secret without key file was rendered")
	}
}

func checkConnectionLimit(t *testing.T, b *bootstrapv3.Bootstrap, want int64) {
	t.Helper()
	mons := b.GetOverloadManager().GetResourceMonitors()
	if len(mons) != 1 || mons[0].Name != downstreamMonitorName {
		t.Fatalf("monitors %v", mons)
	}
	cfg := &downstreamv3.DownstreamConnectionsConfig{}
	if err := mons[0].GetTypedConfig().UnmarshalTo(cfg); err != nil || cfg.MaxActiveDownstreamConnections != want {
		t.Errorf("limit %v %v", cfg, err)
	}
}

func TestStaticBootstrapCapsConnections(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf"}}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Bootstrap(snap, 77, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(out, b); err != nil {
		t.Fatal(err)
	}
	checkConnectionLimit(t, b, 77)
	if _, err := Bootstrap(snap, 0, nil); err == nil {
		t.Error("no cap accepted")
	}
}

// The connection cap alone does not bound memory; asked for, the guard does.
func TestMemoryGuard(t *testing.T) {
	plain, err := overloadManager(100, 0)
	if err != nil || len(plain.ResourceMonitors) != 1 || len(plain.Actions) != 0 || plain.BufferFactoryConfig != nil {
		t.Fatalf("%v %v", plain, err)
	}
	with, err := overloadManager(100, 512<<20)
	if err != nil || len(with.ResourceMonitors) != 3 || len(with.Actions) != 4 || with.RefreshInterval == nil {
		t.Fatalf("%v %v", with, err)
	}
	if err := with.ValidateAll(); err != nil {
		t.Fatal(err)
	}
	heap := &fixedheapv3.FixedHeapConfig{}
	if m := with.ResourceMonitors[2]; m.Name != heapMonitorName || m.GetTypedConfig().UnmarshalTo(heap) != nil || heap.MaxHeapSizeBytes != 512<<20 {
		t.Errorf("heap monitor %v", with.ResourceMonitors[2])
	}
}

// A limit the guard cannot work with is refused, not taken as off.
func TestMemoryGuardLimitBounds(t *testing.T) {
	for _, c := range []struct {
		limit uint64
		ok    bool
	}{
		{1, false},
		{MinMemoryLimit - 1, false},
		{MinMemoryLimit, true},
		{2 << 30, true},
		{MaxMemoryLimit, true},
		{MaxMemoryLimit + 1, false},
		{1 << 63, false},
	} {
		if _, err := overloadManager(100, c.limit); (err == nil) != c.ok {
			t.Errorf("limit %d: %v", c.limit, err)
		}
	}
}

// Refusing new requests and connections reads both the heap and the
// container, so that freed memory tcmalloc keeps after a flood does not hold
// it on, and a flood it does not see still trips it. Hand-back reads the
// container alone.
func TestMemoryGuardRefusesOnHeapOrContainer(t *testing.T) {
	with, err := overloadManager(100, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]float64{
		"envoy.overload_actions.shrink_heap":                {memoryMonitorName: 0.75},
		"envoy.overload_actions.stop_accepting_requests":    {heapMonitorName: 0.80, memoryMonitorName: 0.90},
		"envoy.overload_actions.stop_accepting_connections": {heapMonitorName: 0.85, memoryMonitorName: 0.92},
	}
	for _, a := range with.Actions {
		w, ok := want[a.Name]
		if !ok {
			continue
		}
		got := map[string]float64{}
		for _, tr := range a.Triggers {
			if tr.GetThreshold() == nil {
				t.Fatalf("%s: trigger %v is not a threshold", a.Name, tr)
			}
			got[tr.Name] = tr.GetThreshold().GetValue()
		}
		if !maps.Equal(got, w) {
			t.Errorf("%s: %v, want %v", a.Name, got, w)
		}
		delete(want, a.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing actions %v", want)
	}
}

// With the guard, streams holding the most buffered data are reset as
// memory runs short, from past the point where the heap has new requests
// refused, and accounting covers streams from 128 KiB: a body the WAF module
// holds.
func TestMemoryGuardResetsLargestStreams(t *testing.T) {
	with, err := overloadManager(100, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	if b := with.GetBufferFactoryConfig(); b == nil || b.MinimumAccountToTrackPowerOfTwo != 18 {
		t.Fatalf("buffer accounting %v", b)
	}
	var reset, stop float64
	for _, a := range with.Actions {
		switch a.Name {
		case "envoy.overload_actions.reset_high_memory_stream":
			s := a.Triggers[0].GetScaled()
			if s == nil || a.Triggers[0].Name != memoryMonitorName || s.SaturationThreshold <= s.ScalingThreshold || s.SaturationThreshold >= 1 {
				t.Fatalf("reset trigger %v", a.Triggers)
			}
			reset = s.ScalingThreshold
		case "envoy.overload_actions.stop_accepting_requests":
			stop = a.Triggers[0].GetThreshold().GetValue()
		}
	}
	if reset == 0 || reset <= stop {
		t.Errorf("reset starts at %v, refusing new requests at %v: resetting must come after", reset, stop)
	}
}
