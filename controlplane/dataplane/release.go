package dataplane

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Release is one `behavior_release` item (docs/design/behavior.md, section
// 12): lift the bans and challenge demands of sources in Network that began
// before Before, in seconds since the Unix epoch.
type Release struct {
	Network netip.Prefix
	Before  int64
}

// ReleaseLine is the item as written into the gateway-wide configuration,
// line end included: what it costs of the module's 64 KiB.
func ReleaseLine(r Release) string {
	return "behavior_release " + r.Network.String() + " " + strconv.FormatInt(r.Before, 10) + "\n"
}

// releaseProblem says why a release cannot be written, or "".
func releaseProblem(r Release) string {
	p, problem := policy.ReleaseNetwork(r.Network.String())
	switch {
	case problem != "":
		return "network " + problem
	case p != r.Network:
		return "network not written as the module reads it"
	case r.Before < 0:
		return "time before the Unix epoch"
	}
	return ""
}

// SortReleases puts releases in the order they are written: oldest first,
// then by network, so that the text depends on the set alone and a budget
// cut from the front gives up the oldest.
func SortReleases(rs []Release) {
	slices.SortFunc(rs, func(a, b Release) int {
		if c := cmp.Compare(a.Before, b.Before); c != 0 {
			return c
		}
		if c := a.Network.Addr().Compare(b.Network.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Network.Bits(), b.Network.Bits())
	})
}

func releaseLines(rs []Release) (string, error) {
	sorted := slices.Clone(rs)
	SortReleases(sorted)
	var out []byte
	for _, r := range sorted {
		if problem := releaseProblem(r); problem != "" {
			return "", fmt.Errorf("%w: behavior release %s: %s", ErrBadValue, clipText(r.Network.String()), problem)
		}
		out = append(out, ReleaseLine(r)...)
	}
	return string(out), nil
}
