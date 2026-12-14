package preflight

import (
	"errors"
	"fmt"
	"os"
	"runtime/metrics"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	maxToolMemory = 2 << 30
	// Measured: 64 MiB aborts on the largest definition a ConfigMap holds, 128
	// is enough.
	minToolMemory = 128 << 20
)

// toolMemory is what one more tool may take: half of the container's
// limit less what the control plane needs now (inUse) and what the tools
// running hold, at least minToolMemory and at most maxToolMemory. Going over the container's limit would kill the
// control plane, not the tool. With no limit to read it stays at the least
// that works.
func toolMemory(cgroupMax string, readable bool, used, reserved uint64) (uint64, error) {
	text := strings.TrimSpace(cgroupMax)
	if !readable {
		return minToolMemory, nil
	}
	if text == "max" {
		return maxToolMemory, nil
	}
	limit, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return minToolMemory, nil
	}
	left := uint64(0)
	if held := used + reserved; limit > held {
		left = limit - held
	}
	if left < minToolMemory {
		return 0, fmt.Errorf("%w: a limit of %d bytes, %d in use and %d for checks running", errNoMemory, limit, used, reserved)
	}
	// Half of what is left, so that the control plane, whose soft limit is
	// lowered by as much, keeps room to grow while the check runs; never
	// less than a check needs.
	return min(max(left/2, minToolMemory), maxToolMemory), nil
}

// cgroupLimit reads the container's memory limit, cgroup v2 or v1.
func cgroupLimit() (string, bool) {
	for _, f := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		if b, err := os.ReadFile(f); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// inUse is what this process needs of its memory now: Go's live heap, as
// the last collection measured it, and everything Go holds outside the
// heap (stacks, runtime structures). Not the resident size, which also
// holds garbage not collected yet: with GOGC at 100 that is about twice the
// live heap, and checks would be skipped from half the memory they need
// (review 6 M-2). Garbage is what the lowered soft limit makes Go collect
// while a check runs.
func inUse() uint64 {
	samples := []metrics.Sample{
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	v := make([]uint64, len(samples))
	for i, s := range samples {
		if s.Value.Kind() == metrics.KindUint64 {
			v[i] = s.Value.Uint64()
		}
	}
	live, total := v[0], v[1]
	heap := v[2] + v[3] + v[4] + v[5]
	outside := uint64(0)
	if total > heap {
		outside = total - heap
	}
	return live + outside
}

func containerToolMemory(reserved uint64) (uint64, error) {
	limit, ok := cgroupLimit()
	return toolMemory(limit, ok, inUse(), reserved)
}

// limitResources caps a running tool. Set just after its start, so a moment
// late; the timeout and the container's own limits stand behind it.
func limitResources(pid int, memory uint64) error {
	return errors.Join(
		unix.Prlimit(pid, unix.RLIMIT_AS, &unix.Rlimit{Cur: memory, Max: memory}, nil),
		unix.Prlimit(pid, unix.RLIMIT_CPU, &unix.Rlimit{Cur: 15, Max: 15}, nil),
		unix.Prlimit(pid, unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 16, Max: 16}, nil),
	)
}
