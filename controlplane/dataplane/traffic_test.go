package dataplane

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestTrafficLines(t *testing.T) {
	rules := []RuleFile{{Path: "/etc/mxwaf/rules.conf"}}
	key := []byte("0123456789abcdef")
	ev := Events{Log: "unix:/run/mxwaf-events/events/events.sock", Traffic: &Traffic{RoutesMax: 256, PartBytes: 60000, Key: key}}
	got, err := GlobalTextWithEvents(rules, ev)
	if err != nil {
		t.Fatal(err)
	}
	want := "traffic_stats on\ntraffic_routes_max 256\ntraffic_part_bytes 60000\ntraffic_hash_key 30313233343536373839616263646566\n"
	if !strings.Contains(got, want) {
		t.Errorf("%q", got)
	}
	// The module's tests read this file (crates/envoy-module/src/config.rs):
	// what is written here is what it parses.
	fixture, err := os.ReadFile("../traffic/testdata/controlplane-global.conf")
	if err != nil || string(fixture) != got {
		t.Errorf("the module's fixture differs from what is written now: %v\n%s", err, got)
	}
	// Off, nothing is written: a module from before the items still loads.
	if got, _ := GlobalTextWithEvents(rules, Events{Log: "stdout"}); strings.Contains(got, "traffic") {
		t.Errorf("%q", got)
	}
	for name, bad := range map[string]Events{
		"no log":    {Traffic: &Traffic{RoutesMax: 1, PartBytes: 2048, Key: key}},
		"short key": {Log: "stdout", Traffic: &Traffic{RoutesMax: 1, PartBytes: 2048, Key: key[:8]}},
		"no routes": {Log: "stdout", Traffic: &Traffic{PartBytes: 2048, Key: key}},
		"big part":  {Log: "stdout", Traffic: &Traffic{RoutesMax: 1, PartBytes: 70000, Key: key}},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrBadEvents) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
