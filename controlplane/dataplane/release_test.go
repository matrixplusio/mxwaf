package dataplane

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestGlobalTextReleases(t *testing.T) {
	rules := []RuleFile{{Path: "/etc/rules"}}
	plain, err := GlobalText(rules)
	if err != nil {
		t.Fatal(err)
	}
	none, err := GlobalTextWithReleases(rules, Events{}, "", nil)
	if err != nil || none != plain || strings.Contains(none, "behavior_release") {
		t.Fatalf("without releases: %q %v", none, err)
	}
	rs := []Release{
		{Network: netip.MustParsePrefix("2001:db8::/48"), Before: 20},
		{Network: netip.MustParsePrefix("203.0.113.7/32"), Before: 20},
		{Network: netip.MustParsePrefix("198.51.100.0/24"), Before: 10},
	}
	text, err := GlobalTextWithReleases(rules, Events{}, "", rs)
	if err != nil {
		t.Fatal(err)
	}
	// Oldest first, then by address, whatever order they came in.
	want := plain + "behavior_release 198.51.100.0/24 10\nbehavior_release 203.0.113.7/32 20\nbehavior_release 2001:db8::/48 20\n"
	if text != want {
		t.Errorf("%q", text)
	}
	again, _ := GlobalTextWithReleases(rules, Events{}, "", []Release{rs[2], rs[0], rs[1]})
	if again != text || rs[0].Network.String() != "2001:db8::/48" {
		t.Error("order depends on the input")
	}
	if got := ReleaseLine(rs[1]); got != "behavior_release 203.0.113.7/32 20\n" {
		t.Errorf("%q", got)
	}
	// What the module would refuse is never written: it would take the
	// whole configuration with it.
	for _, bad := range []Release{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Before: 1},
		{Network: netip.MustParsePrefix("203.0.113.1/24"), Before: 1},
		{Network: netip.MustParsePrefix("::ffff:203.0.113.0/120"), Before: 1},
		{Network: netip.MustParsePrefix("203.0.113.0/24"), Before: -1},
		{},
	} {
		if _, err := GlobalTextWithReleases(rules, Events{}, "", []Release{bad}); !errors.Is(err, ErrBadValue) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
