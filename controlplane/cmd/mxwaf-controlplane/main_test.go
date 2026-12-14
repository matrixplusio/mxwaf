package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "memory.max")
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if n, why := memoryLimit("", write("402653184\n")); n != 402653184/100*85 {
		t.Errorf("384Mi: %d %s", n, why)
	}
	// cgroup v1, the v2 file missing.
	if n, _ := memoryLimit("", filepath.Join(dir, "none"), write("402653184")); n != 402653184/100*85 {
		t.Errorf("v1: %d", n)
	}
	for name, c := range map[string]struct{ env, file string }{
		"GOMEMLIMIT set": {"300MiB", write("402653184")},
		"no limit":       {"", write("max")},
		"v1 no limit":    {"", write("9223372036854771712")},
		"no cgroup":      {"", filepath.Join(dir, "none")},
	} {
		if n, why := memoryLimit(c.env, c.file); n != 0 || why == "" {
			t.Errorf("%s: %d %q", name, n, why)
		}
	}
}
