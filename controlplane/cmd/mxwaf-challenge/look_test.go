package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestLookFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	l := newLookFile(path, slog.New(slog.NewTextHandler(io.Discard, nil)), prometheus.NewRegistry())
	l.load()
	if !l.current().IsZero() {
		t.Fatal("no file is no setting")
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		l.load()
	}
	write(`{"siteName":"Shop"}`)
	if l.current().SiteName != "Shop" {
		t.Fatalf("%+v", l.current())
	}
	// Not valid: the defaults, not the settings before, as on the gateways.
	write(`{"siteName":"a‮b"}`)
	if !l.current().IsZero() {
		t.Fatalf("%+v", l.current())
	}
	write(strings.Repeat(" ", maxLookFile+1))
	if !l.current().IsZero() {
		t.Fatal("past the bound")
	}
	write(`{"brandColor":"#000000"}`)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l.load()
	if !l.current().IsZero() {
		t.Fatal("removed")
	}
}
