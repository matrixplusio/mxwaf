package snapshot

import (
	"fmt"
	"slices"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// globalText renders the gateway-wide configuration with as many of the
// releases as fit in the module's limit, newest first. The API keeps the
// releases well within it; the rest of the text (rule files above all) can
// still grow past what was left for them, and then the oldest give way and
// the problem says how many, rather than the whole gateway being refused.
func globalText(in Input) (string, string, error) {
	base, err := dataplane.GlobalTextWithPage(in.Rules, in.Events, in.ChallengeKeyFile, nil, in.Appearance)
	if err != nil || len(in.Releases) == 0 {
		return base, "", err
	}
	rs := slices.Clone(in.Releases)
	dataplane.SortReleases(rs)
	room, keep := envoycfg.MaxWAFText-len(base), len(rs)
	for i := len(rs) - 1; i >= 0; i-- {
		room -= len(dataplane.ReleaseLine(rs[i]))
		if room < 0 {
			keep = len(rs) - 1 - i
			break
		}
	}
	text, err := dataplane.GlobalTextWithPage(in.Rules, in.Events, in.ChallengeKeyFile, rs[len(rs)-keep:], in.Appearance)
	if err != nil {
		return "", "", err
	}
	problem := ""
	if left := len(rs) - keep; left > 0 {
		problem = fmt.Sprintf("%d of %d behavior releases, the oldest, are not sent: with them the gateway's WAF configuration would be longer than %d bytes", left, len(rs), envoycfg.MaxWAFText)
	}
	return text, problem, nil
}
