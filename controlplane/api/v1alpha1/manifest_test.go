package v1alpha1

import (
	"os"
	"path/filepath"
	"testing"
)

// The validation rules are written in comments and copied into the manifest.
// A formatter once turned two quotes in such a comment into a typographic
// quote, leaving a rule the API server cannot compile. Nothing here needs a
// character outside ASCII, so any is a sign of that kind of damage.
func TestTypesAndManifestsAreASCII(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRD manifests found: %v", err)
	}
	files = append(files, "wafpolicy_types.go", "accesspolicy_types.go", "backendpolicy_types.go", "authpolicy_types.go", "gatewaypolicy_types.go")
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range raw {
			if b >= 0x80 {
				t.Errorf("%s: non-ASCII byte at offset %d", f, i)
				break
			}
		}
	}
}
