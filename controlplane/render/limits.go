package render

import (
	"fmt"
	"time"

	overloadv3 "github.com/envoyproxy/go-control-plane/envoy/config/overload/v3"
	memoryv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/cgroup_memory/v3"
	downstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/downstream_connections/v3"
	fixedheapv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/fixed_heap/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	// DefaultMaxConnections bounds the client connections one proxy holds
	// at once. Provisional: to be set from load tests.
	DefaultMaxConnections = 50000
	maxMaxConnections     = 10_000_000

	downstreamMonitorName = "envoy.resource_monitors.global_downstream_max_connections"
	memoryMonitorName     = "envoy.resource_monitors.cgroup_memory"

	// Streams are accounted from 128 KiB of buffered data up: Envoy starts its
	// first bucket at half the power of two given here (watermark_buffer.cc,
	// bitshift N-1; its own tests take 21 for 1 MiB). The listener's 32 KiB
	// buffers stay below it and cost nothing to track.
	accountFromPowerOfTwo = 18
	// The reset of the streams holding the most memory starts once the
	// container is past the point where streams holding bodies have the heap
	// refusing new requests, and reaches every accounted stream before the
	// container's limit (provisional, to be set from kind measurements).
	resetFrom, resetAll = 0.85, 0.95

	heapMonitorName = "envoy.resource_monitors.fixed_heap"
	// New requests and connections are refused on whichever comes first: the
	// heap Envoy uses, or the container's memory at a higher mark. The
	// container alone kept refusing long after a flood ended (measured: over
	// five minutes, all 503): tcmalloc holds freed pages on partly used huge
	// pages while recent demand was high, and the container counts them. The
	// heap alone came too late during a flood, when the container also holds
	// socket buffers the heap does not see: more proxies were killed. The
	// container's marks sit above where it stays once a flood ends: orphaned
	// backend sockets and pages tcmalloc keeps held one at 89% for minutes,
	// so 0.85 kept refusing; this leaves 10% before the limit (measured on
	// kind, 512 MiB). Envoy takes the highest of an action's triggers
	// (overload_manager_impl.cc).
	refuseRequestsHeap, refuseRequestsContainer       = 0.80, 0.90
	refuseConnectionsHeap, refuseConnectionsContainer = 0.85, 0.92

	// The memory limits the guard takes. Below the lower one little is left
	// between an idle proxy (measured at about 50 MiB) and the marks above,
	// and at the extreme it answers 503 from the start; above the upper one
	// the number is a mistake, not a container (a quantity that overflows
	// used to read as 0, which left the guard off without a word).
	MinMemoryLimit = 256 << 20
	MaxMemoryLimit = 1 << 40
)

// overloadManager caps a proxy's client connections. Without it Envoy
// accepts connections until it runs out of file descriptors or memory, and
// says so in its log at start. Past the cap new connections are refused and
// those already open are kept.
//
// memoryLimit, the container's memory limit in bytes, turns on the memory
// guard; 0 leaves it off. The guard is what actually bounds memory: a
// connection cap cannot, since each HTTP/2 connection may hold many streams,
// each with an inspected body held until its response ends. Near the limit it
// hands freed memory back, then answers new requests 503 and stops accepting
// connections, rather than be killed and take every connection with it.
// Hand-back and resets read the container's memory; refusing reads both the
// container and the heap (see refuseRequestsHeap). The WAF module allocates
// through Envoy's tcmalloc, so the heap counts what it holds (measured on
// Envoy 1.39.6).
//
// Past that, it resets the streams that hold the most buffered data, the
// largest first, as pressure rises. It is a best effort, not a bound: Envoy
// accounts HTTP/2 streams only (the HTTP/1 codec does not tie its buffers to
// a stream's account, Envoy 1.39.6 source/common/http/http2/codec_impl.cc),
// copies the router makes are not charged, and a refresh can come too late
// for a fast rise. For HTTP/1.1 the connection cap and the listener's 32 KiB
// buffer bound what Envoy holds, not the kernel's socket buffers, which have
// no per-connection cap yet. A reset stream fails; it is never forwarded
// uninspected.
func overloadManager(maxConnections int64, memoryLimit uint64) (*overloadv3.OverloadManager, error) {
	if maxConnections < 1 || maxConnections > maxMaxConnections {
		return nil, fmt.Errorf("the connection limit must be between 1 and %d", maxMaxConnections)
	}
	cfg, err := anypb.New(&downstreamv3.DownstreamConnectionsConfig{MaxActiveDownstreamConnections: maxConnections})
	if err != nil {
		return nil, err
	}
	out := &overloadv3.OverloadManager{ResourceMonitors: []*overloadv3.ResourceMonitor{{
		Name:       downstreamMonitorName,
		ConfigType: &overloadv3.ResourceMonitor_TypedConfig{TypedConfig: cfg},
	}}}
	if memoryLimit == 0 {
		return out, nil
	}
	if memoryLimit < MinMemoryLimit || memoryLimit > MaxMemoryLimit {
		return nil, fmt.Errorf("the memory guard needs a memory limit from %d to %d bytes, not %d", uint64(MinMemoryLimit), uint64(MaxMemoryLimit), memoryLimit)
	}
	memory, err := anypb.New(&memoryv3.CgroupMemoryConfig{})
	if err != nil {
		return nil, err
	}
	heap, err := anypb.New(&fixedheapv3.FixedHeapConfig{MaxHeapSizeBytes: memoryLimit})
	if err != nil {
		return nil, err
	}
	out.RefreshInterval = durationpb.New(250 * time.Millisecond)
	out.ResourceMonitors = append(out.ResourceMonitors,
		&overloadv3.ResourceMonitor{Name: memoryMonitorName, ConfigType: &overloadv3.ResourceMonitor_TypedConfig{TypedConfig: memory}},
		&overloadv3.ResourceMonitor{Name: heapMonitorName, ConfigType: &overloadv3.ResourceMonitor_TypedConfig{TypedConfig: heap}},
	)
	at := func(monitor string, value float64) *overloadv3.Trigger {
		return &overloadv3.Trigger{Name: monitor, TriggerOneof: &overloadv3.Trigger_Threshold{Threshold: &overloadv3.ThresholdTrigger{Value: value}}}
	}
	action := func(name string, triggers ...*overloadv3.Trigger) *overloadv3.OverloadAction {
		return &overloadv3.OverloadAction{Name: name, Triggers: triggers}
	}
	out.Actions = []*overloadv3.OverloadAction{
		action("envoy.overload_actions.shrink_heap", at(memoryMonitorName, 0.75)),
		action("envoy.overload_actions.stop_accepting_requests", at(heapMonitorName, refuseRequestsHeap), at(memoryMonitorName, refuseRequestsContainer)),
		action("envoy.overload_actions.stop_accepting_connections", at(heapMonitorName, refuseConnectionsHeap), at(memoryMonitorName, refuseConnectionsContainer)),
	}
	out.BufferFactoryConfig = &overloadv3.BufferFactoryConfig{MinimumAccountToTrackPowerOfTwo: accountFromPowerOfTwo}
	out.Actions = append(out.Actions, &overloadv3.OverloadAction{Name: "envoy.overload_actions.reset_high_memory_stream", Triggers: []*overloadv3.Trigger{{
		Name:         memoryMonitorName,
		TriggerOneof: &overloadv3.Trigger_Scaled{Scaled: &overloadv3.ScaledTrigger{ScalingThreshold: resetFrom, SaturationThreshold: resetAll}},
	}}})
	return out, nil
}
