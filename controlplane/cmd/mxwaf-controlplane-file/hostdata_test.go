package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/traffic/mmdbtest"
)

func TestHostDataFlagsCheck(t *testing.T) {
	dir := t.TempDir()
	api := apiFlags{addr: "127.0.0.1:9443", uiDir: "/opt/ui"}
	day := 180 * 24 * time.Hour
	for name, c := range map[string]struct {
		h  hostFlags
		ok bool
	}{
		"all":              {hostFlags{historyDir: dir, trafficFile: "/etc/mxwaf/traffic.json", trafficKeyFile: "/etc/mxwaf/traffic.key", geoipDir: "/var/lib/mxwaf/geoip", auditRetention: day}, true},
		"switch alone":     {hostFlags{trafficFile: "/etc/mxwaf/traffic.json", auditRetention: day}, false},
		"key, no switch":   {hostFlags{historyDir: dir, trafficKeyFile: "/etc/mxwaf/traffic.key", auditRetention: day}, false},
		"geoip alone":      {hostFlags{geoipDir: "/var/lib/mxwaf/geoip", auditRetention: day}, false},
		"geoip relative":   {hostFlags{historyDir: dir, geoipDir: "var/lib/mxwaf/geoip", auditRetention: day}, false},
		"switch unclean":   {hostFlags{historyDir: dir, trafficFile: "/etc/mxwaf/../traffic.json", auditRetention: day}, false},
		"geoip in history": {hostFlags{historyDir: dir, geoipDir: filepath.Join(dir, "geoip"), auditRetention: day}, false},
		"geoip is uploads": {hostFlags{historyDir: "/var/lib/mxwaf/history", uploadDir: dir, geoipDir: dir, auditRetention: day}, false},
		"key is switch":    {hostFlags{historyDir: dir, trafficFile: "/etc/mxwaf/traffic.json", trafficKeyFile: "/etc/mxwaf/traffic.json", auditRetention: day}, false},
		"switch is look":   {hostFlags{historyDir: dir, trafficFile: "/etc/mxwaf/x.json", appearanceFile: "/etc/mxwaf/x.json", auditRetention: day}, false},
	} {
		if err := c.h.check(api); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoadTrafficKey(t *testing.T) {
	dir := t.TempDir()
	raw := []byte("0123456789abcdef")
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if k, err := loadTrafficKey(write("b64", []byte(base64.StdEncoding.EncodeToString(raw)+"\n"), 0o600)); err != nil || !bytes.Equal(k, raw) {
		t.Errorf("base64: %x %v", k, err)
	}
	if k, err := loadTrafficKey(write("raw", raw, 0o600)); err != nil || !bytes.Equal(k, raw) {
		t.Errorf("raw: %x %v", k, err)
	}
	for name, p := range map[string]string{
		"others read": write("open", raw, 0o604),
		"group write": write("gw", raw, 0o620),
		"short":       write("short", []byte(base64.StdEncoding.EncodeToString(raw[:8])), 0o600),
		"long":        write("long", bytes.Repeat([]byte("A"), 2048), 0o600),
		"missing":     filepath.Join(dir, "none"),
	} {
		if _, err := loadTrafficKey(p); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "raw"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrafficKey(link); err == nil {
		t.Error("a link was followed")
	}
}

func TestGeoIPCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(t.TempDir(), "dbip-country-lite.mmdb")
	if err := os.WriteFile(pkg, mmdbtest.Build("DBIP-Country-Lite", 1766000000, map[string]string{"1.1.1.0/24": "AU", "8.8.8.0/24": "US", "9.9.9.0/24": "CH"}), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := geoipCommand([]string{"-dir", dir, "bundle", pkg}, &out); code != 0 {
		t.Fatalf("bundle: %d %s", code, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "current.mmdb")); err != nil {
		t.Fatal(err)
	}
	if code := geoipCommand([]string{"-dir", "rel", "bundle", pkg}, &out); code != 2 {
		t.Errorf("relative dir: %d", code)
	}
	if code := geoipCommand([]string{"-dir", dir, "bundle", filepath.Join(dir, "none")}, &out); code != 1 {
		t.Errorf("missing file: %d", code)
	}
}

func TestTrafficSetup(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	key := filepath.Join(dir, "traffic.key")
	if err := os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))), 0o600); err != nil {
		t.Fatal(err)
	}
	h := hostFlags{trafficFile: filepath.Join(dir, "traffic.json"), trafficKeyFile: key}
	store := h.trafficSwitchStore()
	read, blocked := h.trafficSetup(log, store, true)
	if blocked != "" || read() != nil {
		t.Fatalf("missing file: %q %v", blocked, read())
	}
	if _, err := store.Put(t.Context(), true, "0"); err != nil {
		t.Fatal(err)
	}
	if tr := read(); tr == nil || len(tr.Key) != 16 || tr.Validate() != nil {
		t.Fatalf("on: %+v", tr)
	}
	// Without a key, or without events, the switch has no effect and says so.
	h.trafficKeyFile = filepath.Join(dir, "none")
	if read, blocked := h.trafficSetup(log, store, true); blocked != "no-key" || read() != nil {
		t.Errorf("no key: %q", blocked)
	}
	if read, blocked := h.trafficSetup(log, store, false); blocked != "no-event-log" || read() != nil {
		t.Errorf("no events: %q", blocked)
	}
	// A file that does not read is off.
	if err := os.WriteFile(h.trafficFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.trafficKeyFile = key
	if read, _ := h.trafficSetup(log, store, true); read() != nil {
		t.Error("unreadable is on")
	}
}
