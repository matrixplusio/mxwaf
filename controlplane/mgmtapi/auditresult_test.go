package mgmtapi

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every outcome the handlers write sorts into a result: one left as
// "unknown" is counted and filtered as neither a success nor a refusal, as
// turning two-step verification on was (host walkthrough, item a). Read
// from the source so that an outcome added later is held to it too.
func TestEveryOutcomeHasAResult(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	set := regexp.MustCompile(`\["outcome"\]\s*=\s*"([^"]+)"|outcome\s*:?=\s*[^"\n]*"([a-z-]+)"`)
	// Meant to read as unknown: a write whose effect could not be told
	// (unknown), and a test send that reached some channels only (partial).
	unknownOnPurpose := map[string]bool{"unknown": true, "partial": true}
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range set.FindAllStringSubmatch(string(b), -1) {
			outcome := m[1] + m[2]
			seen++
			if got := auditResult("write", outcome); got == "unknown" && !unknownOnPurpose[outcome] {
				t.Errorf("%s: outcome %q has no result", f, outcome)
			}
		}
	}
	if seen < 5 {
		t.Fatalf("found %d outcomes: the pattern no longer matches how they are written", seen)
	}
}
