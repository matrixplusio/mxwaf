package preflight

import (
	"errors"
	"testing"
)

func TestToolMemoryFitsTheContainer(t *testing.T) {
	const mi = 1 << 20
	for _, c := range []struct {
		in                 string
		readable           bool
		resident, reserved uint64
		want               uint64
		fails              bool
	}{
		{"max\n", true, 0, 0, maxToolMemory, false},
		{"", false, 0, 0, minToolMemory, false},
		{"garbage", true, 0, 0, minToolMemory, false},
		// 384 MiB, the control plane at 64 MiB: half of 320.
		{"402653184\n", true, 64 * mi, 0, 160 * mi, false},
		// Another check running with 160: 160 left, so the least that works.
		{"402653184", true, 64 * mi, 160 * mi, 128 * mi, false},
		// The control plane at 260 MiB: 124 left, too little (review 5 M-1).
		{"402653184", true, 260 * mi, 0, 0, true},
		{"8589934592", true, 0, 0, maxToolMemory, false},
		{"1048576", true, 0, 0, 0, true},
	} {
		got, err := toolMemory(c.in, c.readable, c.resident, c.reserved)
		if (err != nil) != c.fails || got != c.want || c.fails && !errors.Is(err, errNoMemory) {
			t.Errorf("%q, %d resident, %d reserved: %d %v, want %d", c.in, c.resident, c.reserved, got, err, c.want)
		}
	}
}
