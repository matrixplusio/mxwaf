package snapshot

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func releasesOf(n int, at int64) []dataplane.Release {
	var rs []dataplane.Release
	for i := range n {
		rs = append(rs, dataplane.Release{Network: netip.MustParsePrefix(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:%x:ffff/128", i)), Before: at + int64(i)})
	}
	return rs
}

func TestReleasesAreSentAndChangeTheVersion(t *testing.T) {
	plain, err := Build(input())
	if err != nil {
		t.Fatal(err)
	}
	in := input()
	in.Releases = releasesOf(3, 1_800_000_000)
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version == plain.Version || snap.ReleaseProblem != "" {
		t.Errorf("version %s, problem %q", snap.Version, snap.ReleaseProblem)
	}
	text, _, _ := globalText(in)
	if n := strings.Count(text, "\nbehavior_release "); n != 3 {
		t.Errorf("%d releases sent", n)
	}
}

// Past the module's limit the oldest give way, and the snapshot says how
// many: the gateway is not refused as a whole, and nothing goes unsaid.
func TestReleasesBeyondTheLimitGiveWayOldestFirst(t *testing.T) {
	in := input()
	in.Releases = releasesOf(1024, 1_800_000_000)
	// Rule files take room too: with enough of them the releases no longer
	// fit, whatever the API kept them to.
	in.Rules = []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}}
	for i := range 200 {
		in.Rules = append(in.Rules, dataplane.RuleFile{Path: fmt.Sprintf("/etc/mxwaf/extra/%03d/%s.conf", i, strings.Repeat("r", 60))})
	}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	text, problem, err := globalText(in)
	if err != nil || problem != snap.ReleaseProblem {
		t.Fatal(err, problem)
	}
	if len(text) > envoycfg.MaxWAFText {
		t.Fatalf("%d bytes", len(text))
	}
	sent := strings.Count(text, "\nbehavior_release ")
	if sent == 0 || sent == 1024 || !strings.HasPrefix(snap.ReleaseProblem, fmt.Sprintf("%d of 1024 behavior releases, the oldest, are not sent", 1024-sent)) {
		t.Fatalf("%d sent: %q", sent, snap.ReleaseProblem)
	}
	newest := in.Releases[1023]
	if !strings.Contains(text, dataplane.ReleaseLine(newest)) || strings.Contains(text, dataplane.ReleaseLine(in.Releases[0])) {
		t.Error("not the newest kept")
	}
	// One more release would not have fitted.
	room := envoycfg.MaxWAFText - len(text)
	if next := in.Releases[1023-sent]; room >= len(dataplane.ReleaseLine(next)) {
		t.Errorf("%d bytes left unused", room)
	}
}
