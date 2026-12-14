package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// reviewedUntagged are the excludable rules of the pinned rule set that carry
// no attack tag, each read and judged harmless to exclude:
//
//	920539, 941010: helpers that only remove checks; without them more runs.
//	921200: a detection rule the rule set happens not to tag as an attack.
var reviewedUntagged = []int64{920539, 921200, 941010}

var (
	ruleStart = regexp.MustCompile(`(?m)^Sec(Rule|Action)\b`)
	ruleID    = regexp.MustCompile(`\bid:(\d+)`)
)

// ExcludableRule works from id ranges, which is only right as long as the
// rule set keeps to its numbering. This pins it to the real files: every rule
// it lets an operator switch off must be a detection rule (tagged as an
// attack) or one of the reviewed exceptions, and nothing that sets up or
// evaluates the anomaly score may be excludable. A rule-set upgrade that
// breaks the assumption fails here instead of opening a silent bypass.
func TestExcludableRuleAgainstRuleSet(t *testing.T) {
	dir := os.Getenv("MXWAF_CRS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "third_party", "coreruleset")
	}
	files, err := filepath.Glob(filepath.Join(dir, "rules", "*.conf"))
	if err != nil || len(files) == 0 {
		// Failing, not skipping: a missing corpus must not look like a pass.
		t.Fatalf("rule set not found under %s (run scripts/fetch-crs.sh or set MXWAF_CRS_DIR)", dir)
	}

	var rules, excludable int
	var untagged []int64
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		starts := ruleStart.FindAllStringIndex(text, -1)
		for i, s := range starts {
			end := len(text)
			if i+1 < len(starts) {
				end = starts[i+1][0]
			}
			body := text[s[0]:end]
			m := ruleID.FindStringSubmatch(body)
			if m == nil {
				continue // a chained rule; it shares its parent's id
			}
			id, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil {
				t.Fatalf("%s: rule id %q", f, m[1])
			}
			rules++
			if !ExcludableRule(id) {
				continue
			}
			excludable++
			if strings.Contains(body, "anomaly_score_threshold") || strings.Contains(body, "blocking_paranoia_level=") {
				t.Errorf("rule %d evaluates or initialises scoring but is excludable", id)
			}
			if !strings.Contains(body, "tag:'attack-") {
				untagged = append(untagged, id)
			}
		}
	}
	slices.Sort(untagged)
	if !slices.Equal(untagged, reviewedUntagged) {
		t.Errorf("excludable rules without an attack tag: %v, reviewed list: %v", untagged, reviewedUntagged)
	}
	// Guards against the parser above matching nothing.
	if rules < 500 || excludable < 250 {
		t.Errorf("parsed %d rules, %d excludable: too few to trust this test", rules, excludable)
	}
}
