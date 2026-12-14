package gatewayid

import (
	"strings"
	"testing"
)

func TestCommonName(t *testing.T) {
	// The value object names were made with before the hash moved here.
	if h := Hash("infra", "edge"); h != "e138d4a8adfc86a1" {
		t.Errorf("hash %s", h)
	}
	// The longest key allowed: 63 for the namespace, the rest the name.
	ns := strings.Repeat("n", 63)
	long := strings.Repeat("g", 63) + "." + strings.Repeat("g", 63) + "." + strings.Repeat("g", 61)
	if len(ns+"."+long) != MaxKey {
		t.Fatalf("key of %d", len(ns+"."+long))
	}
	if c := CommonName(ns, long); len(c) != 55 || len(c) > 64 || !strings.HasPrefix(c, "gw-") || !Matches(c, ns+"."+long) {
		t.Errorf("common name %q", c)
	}
	// The whole digest, not the object names' hash.
	if c := CommonName("infra", "edge"); c != "gw-4e4njkfn7sdkdcsrgx4bq3hwti5yjjclg6rf2ume6rwmzgyd23aa" || strings.Contains(c, Hash("infra", "edge")) {
		t.Errorf("common name %q", c)
	}
	if CommonName("a", "b.c") == CommonName("a.b", "c") {
		t.Error("the split is lost")
	}
}

func TestParse(t *testing.T) {
	for key, want := range map[string][2]string{
		"infra.edge":                   {"infra", "edge"},
		"infra.edge.v2":                {"infra", "edge.v2"},
		"a-1.b-2":                      {"a-1", "b-2"},
		"x." + strings.Repeat("a", 63): {"x", strings.Repeat("a", 63)},
	} {
		ns, name, ok := Parse(key)
		if !ok || ns != want[0] || name != want[1] {
			t.Errorf("%q: %q %q %v", key, ns, name, ok)
		}
	}
	for _, key := range []string{"", "edge", ".edge", "infra.", "infra..edge", "Infra.edge", "infra.Edge", "infra/edge", "infra.ed/ge",
		"-infra.edge", "infra-.edge", "infra.-edge", "infra.edge-", "infra.edge\x00", "infra.ed ge", "infra.édge",
		strings.Repeat("a", 64) + ".edge", "infra." + strings.Repeat("a", 64),
		"infra." + strings.Repeat("a.", 124) + "edge"} {
		if _, _, ok := Parse(key); ok {
			t.Errorf("%q parsed", key)
		}
	}
}

func TestMatches(t *testing.T) {
	cn := CommonName("infra", "edge")
	for _, c := range [][2]string{
		{cn, "infra.edge"},
		// The claim itself: file mode, and certificates from before the hash.
		{"infra.edge", "infra.edge"}, {"edge", "edge"},
	} {
		if !Matches(c[0], c[1]) {
			t.Errorf("%q for %q refused", c[0], c[1])
		}
	}
	for _, c := range [][2]string{
		{cn, "infra.other"}, {CommonName("infra", "other"), "infra.edge"}, {"infra.other", "infra.edge"},
		{"infra.edge", cn}, {"Infra.edge", "infra.edge"}, {"infra.edge ", "infra.edge"}, {"infra.edge", "Infra.edge"},
		{strings.ToUpper(cn), "infra.edge"}, {"", ""}, {cn, ""}, {"infra/edge", "infra/edge"}, {"a\x00", "a\x00"},
		{strings.Repeat("a.", 127) + "a", strings.Repeat("a.", 127) + "a"},
		// The earlier 16-digit common name, for the Gateway it was of.
		{"gw-" + Hash("infra", "edge"), "infra.edge"},
		// A claim of a hash common name's form, either length, is no
		// gateway, even for that very certificate.
		{cn, cn}, {"gw-e138d4a8adfc86a1", "gw-e138d4a8adfc86a1"},
	} {
		if Matches(c[0], c[1]) {
			t.Errorf("%q for %q", c[0], c[1])
		}
	}
}

// The two forms cannot stand for each other: a hash common name holds no
// dot, so it is never a key, and no key is ever a hash common name.
func TestHashIsNeverAKey(t *testing.T) {
	for _, gw := range [][2]string{{"infra", "edge"}, {"a", "b.c"}, {"x", strings.Repeat("g", 63)}} {
		c := CommonName(gw[0], gw[1])
		if strings.Contains(c, ".") {
			t.Errorf("%q has a dot", c)
		}
		if _, _, ok := Parse(c); ok {
			t.Errorf("%q reads as a key", c)
		}
		if key := gw[0] + "." + gw[1]; c == key || Matches(key, c) {
			t.Errorf("%q and %q confused", c, key)
		}
	}
}

// No gateway is claimed by a name of a hash common name's form, of either
// length; other names starting gw- are names like any.
func TestValidName(t *testing.T) {
	for _, n := range []string{CommonName("infra", "edge"), "gw-" + Hash("infra", "edge"), "gw-0000000000000000", "gw-" + strings.Repeat("a", 52)} {
		if ValidName(n) {
			t.Errorf("%q valid", n)
		}
	}
	for _, n := range []string{"edge", "infra.edge", "gw-edge", "gw-" + strings.Repeat("a", 51), "gw-" + strings.Repeat("a", 53), "gw-000000000000000g", "infra.gw-" + Hash("a", "b")} {
		if !ValidName(n) {
			t.Errorf("%q refused", n)
		}
	}
}
