package snapshot

import (
	"runtime"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// heapPeak samples the heap until stopped, for a gate's peak.
func heapPeak() (stop func() uint64) {
	var peak atomic.Uint64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var m runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	return func() uint64 {
		close(done)
		<-finished
		return peak.Load()
	}
}

func heapNow() (heap uint64, gcs uint32) {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc, m.NumGC
}

// The quota batch's first regression gate (review 6 H-1, quota review
// H-3): 32 gateways, each asking for its whole own budget of 400,000
// access-list entries (48 routes of 8192 over 64 ports, 393,216 entries).
// Before the total each held its own: 274 MiB of snapshots (review 6). With
// the default total of the chart's 384 MiB (2,097,152 entries) shared
// equally, each holds its share whatever the others do, at every moment,
// built in any order, under the control plane's Go memory limit of 85% of
// 384 MiB.
func TestAccessTotalBoundsManyGateways(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("a memory gate: not under the race detector or -short")
	}
	const gateways = 32
	var ins []Input
	for g := range gateways {
		in := portsInput(64, 48, true)
		in.Gateway.Name = "edge" + strconv.Itoa(g)
		for i := range in.Attachments {
			in.Attachments[i].Gateway = ref(in.Gateway.Name)
		}
		in.AccessBudget = GatewayAccessBudget(DefaultAccessTotal, gateways)
		ins = append(ins, in)
	}
	before, gcBefore := heapNow()
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(384 << 20 * 85 / 100))
	stop := heapPeak()
	start := time.Now()
	var snaps []*Snapshot
	entries, most := 0, 0
	for _, in := range ins {
		snap, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, snap)
		entries += snap.AccessEntries
		most = max(most, entries)
	}
	took := time.Since(start)
	peak := stop()
	ins = nil
	after, gcAfter := heapNow()
	held := after - min(after, before)
	kept := 0
	for _, s := range snaps {
		for _, r := range s.Routes {
			if r.State != Unavailable {
				kept++
			}
		}
	}
	t.Logf("%d gateways at their own budget under a total of %d (%d each): %d entries held, %d routes kept; snapshots held %d MiB, peak %d MiB with %d collections under a 326 MiB Go limit, %v",
		gateways, DefaultAccessTotal, GatewayAccessBudget(DefaultAccessTotal, gateways), entries, kept, held>>20, (peak-min(peak, before))>>20, gcAfter-gcBefore, took)
	if most > DefaultAccessTotal {
		t.Errorf("held %d entries at most, past the total of %d", most, DefaultAccessTotal)
	}
	// Measured about 67 MiB held, 129 MiB at the peak (docs/design/controlplane.md);
	// the visitor pages since put some 9 KB on each of the 2048 listeners
	// here (95 MiB held, 181 at the peak with the access refusal's page;
	// 104 and 195 with the default site and error pages).
	if held > 128<<20 || peak-min(peak, before) > 256<<20 {
		t.Errorf("held %d MiB, peak %d MiB; at most 128 and 256", held>>20, (peak-min(peak, before))>>20)
	}
	runtime.KeepAlive(snaps)
}
