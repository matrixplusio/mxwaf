package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// kubeletWrite updates a ConfigMap volume as the kubelet's atomic writer
// does: the files in a new timestamped directory, ..data swapped to it by a
// rename, each key a symlink through ..data, made once.
func kubeletWrite(t *testing.T, dir, ts string, files map[string]string) {
	t.Helper()
	tsDir := filepath.Join(dir, ts)
	if err := os.Mkdir(tsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(tsDir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(ts, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	for k := range files {
		link := filepath.Join(dir, k)
		if _, err := os.Lstat(link); os.IsNotExist(err) {
			if err := os.Symlink(filepath.Join("..data", k), link); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestLookFileFollowsKubeletSwaps(t *testing.T) {
	dir := t.TempDir()
	kubeletWrite(t, dir, "..2026_11_27_00_00_00.1", map[string]string{})
	reg := prometheus.NewRegistry()
	l := newLookFile(filepath.Join(dir, "appearance.json"), slog.New(slog.NewTextHandler(io.Discard, nil)), reg)
	l.load()
	if !l.current().IsZero() {
		t.Fatal("empty volume")
	}
	for i, v := range []string{`{"siteName":"Kind Shop"}`, `{"siteName":"Kind Shop 2"}`, `{"siteName":"Kind Shop 3","poweredBy":false}`, `{"siteName":"Kind Shop 3","poweredBy":true}`} {
		kubeletWrite(t, dir, "..2026_11_27_00_00_0"+string(rune('2'+i))+".1", map[string]string{"appearance.json": v})
		l.load()
		got := l.current()
		want := map[int]string{0: "Kind Shop", 1: "Kind Shop 2", 2: "Kind Shop 3", 3: "Kind Shop 3"}[i]
		if got.SiteName != want || (i == 2) == got.ShowPoweredBy() {
			t.Fatalf("change %d: %+v", i+1, got)
		}
		// Read again with nothing new: not counted again.
		l.load()
		if n := testutil.ToFloat64(l.reloads.WithLabelValues("loaded")); n != float64(i+1) {
			t.Fatalf("change %d: loaded counted %v", i+1, n)
		}
	}
	if testutil.ToFloat64(l.reloads.WithLabelValues("missing")) != 1 {
		t.Error("the empty volume not counted")
	}
	// A broken file: the defaults, counted once, then a fix taken up.
	kubeletWrite(t, dir, "..2026_11_27_00_00_09.1", map[string]string{"appearance.json": `{"siteName":"a\u202eb"}`})
	l.load()
	l.load()
	if !l.current().IsZero() || testutil.ToFloat64(l.reloads.WithLabelValues("failed")) != 1 {
		t.Fatalf("broken: %+v", l.current())
	}
	kubeletWrite(t, dir, "..2026_11_27_00_00_10.1", map[string]string{"appearance.json": `{"siteName":"Fixed"}`})
	l.load()
	if l.current().SiteName != "Fixed" {
		t.Fatal("not taken up after a failure")
	}
}
