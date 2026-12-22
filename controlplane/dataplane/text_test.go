package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func TestRouteText(t *testing.T) {
	w, err := FromPolicy(policy.WAFSpec{
		Mode: policy.ModeBlock, Level: policy.LevelStrict, OnEngineError: policy.FailureDeny,
		ExcludedRules:    []int64{942100, 942101, 920100},
		ExcludedTargets:  []policy.ExcludedTarget{{Rule: 942100, Target: "ARGS:q"}, {Rule: 941100, Target: "REQUEST_HEADERS:Referer"}},
		ExcludedSemantic: []policy.SemanticExclusion{{Kind: "sqli", Target: "ARGS:Q"}},
	}.WithDefaults(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RouteText(w)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if lines[0] != "version 1" || !strings.HasPrefix(lines[1], "config_version ") || len(lines[1]) != len("config_version ")+16 {
		t.Fatalf("header: %q", lines[:2])
	}
	want := []string{
		"mode block",
		"truncated_body inspect_prefix",
		"variable blocking_paranoia_level 2",
		"variable inbound_anomaly_score_threshold 5",
		"exclude_rules 920100-920100",
		"exclude_rules 942100-942101",
		"exclude_target 941100-941100 REQUEST_HEADERS:referer",
		"exclude_target 942100-942100 ARGS:q",
		"exclude_semantic sqli ARGS:q",
		"inspect_body_bytes 1048576",
		"on_engine_error deny",
	}
	if strings.Join(lines[2:], "\n") != strings.Join(want, "\n") {
		t.Errorf("body:\n%s", strings.Join(lines[2:], "\n"))
	}
}

// No route is given response inspection: the module holds a response body
// with no process-wide ceiling, and a raised response limit raises the
// stream's request limit too. 0.1 does not support it (docs/known-limits.md);
// a policy field for it needs the same ceiling the request side has first.
func TestRouteTextNeverInspectsResponses(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeBlock, policy.ModeObserve, policy.ModeOff} {
		w, err := FromPolicy(policy.WAFSpec{Mode: mode}.WithDefaults(), nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := RouteText(w)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "inspect_response_bytes") {
			t.Errorf("%s: %q", mode, got)
		}
	}
}

// The policy checks targets already; the text refuses anything that would
// break a line all the same.
func TestRouteTextRefusesBrokenTarget(t *testing.T) {
	w, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeBlock}.WithDefaults(), nil)
	for _, target := range []string{"ARGS:a b", "ARGS:a\nmode off", ""} {
		w.Engine.ExcludedTargets = []TargetExclusion{{Rules: RuleRange{First: 942100, Last: 942100}, Target: target}}
		if _, err := RouteText(w); !errors.Is(err, ErrBadValue) {
			t.Errorf("%q: %v", target, err)
		}
	}
}

func TestRouteTextOff(t *testing.T) {
	w, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeOff}.WithDefaults(), nil)
	text, _ := RouteText(w)
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 3 || lines[2] != "mode off" {
		t.Errorf("off: %q", lines)
	}
	// A limit asked for holds on an uninspected route.
	w, _ = FromPolicy(policy.WAFSpec{Mode: policy.ModeOff, MaxBodyBytes: 100}.WithDefaults(), nil)
	if text, _ = RouteText(w); !strings.Contains(text, "max_body_bytes 100\n") {
		t.Errorf("off with a limit: %q", text)
	}
}

// Each behaviour goes back to refusing on its own, and the text says only
// what differs from what the module does unasked.
func TestRouteTextSendsWhatCannotBeJudgedBack(t *testing.T) {
	base, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeBlock}.WithDefaults(), nil)
	plain, err := RouteText(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"unparsed_body", "malformed_body", "ambiguous_content_type", "too_many_arguments", "encoded_body", "raw_scan", "context_skipped", "max_body_bytes"} {
		if strings.Contains(plain, key) {
			t.Errorf("default text has %s:\n%s", key, plain)
		}
	}
	for line, set := range map[string]func(*policy.WAFSpec){
		"unparsed_body block":          func(s *policy.WAFSpec) { s.UnparsedBody = policy.UnparsedBlock },
		"malformed_body block":         func(s *policy.WAFSpec) { s.MalformedBody = policy.ReadFailureBlock },
		"ambiguous_content_type block": func(s *policy.WAFSpec) { s.AmbiguousContentType = policy.ReadFailureBlock },
		"too_many_arguments block":     func(s *policy.WAFSpec) { s.TooManyArguments = policy.ReadFailureBlock },
		"encoded_body block":           func(s *policy.WAFSpec) { s.EncodedBody = policy.ReadFailureBlock },
		"raw_scan off":                 func(s *policy.WAFSpec) { s.RawScan = policy.RawScanOff },
		"truncated_body block":         func(s *policy.WAFSpec) { s.OverInspectLimit = policy.OverLimitReject },
	} {
		s := policy.WAFSpec{Mode: policy.ModeBlock}
		set(&s)
		w, err := FromPolicy(s.WithDefaults(), nil)
		if err != nil {
			t.Fatal(err)
		}
		text, err := RouteText(w)
		if err != nil || !strings.Contains(text, line+"\n") {
			t.Errorf("%s: %v\n%s", line, err, text)
		}
	}
}

func TestRouteTextNamesTheRoute(t *testing.T) {
	w := &RouteWAF{RouteNamespace: "shop", RouteName: "web.1", NoPolicy: true, MaxBodyBytes: 9}
	text, err := RouteText(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"route_namespace shop\n", "route_name web.1\n", "mode off\n", "off_reason no_policy\n", "max_body_bytes 9\n"} {
		if !strings.Contains(text, line) {
			t.Errorf("no %q in:\n%s", line, text)
		}
	}
	// A name the module would refuse, refusing the whole text, is left out.
	for _, bad := range []string{"Shop", "a b", "a\nmode off", strings.Repeat("a", 254), "a_b"} {
		text, err := RouteText(&RouteWAF{RouteNamespace: bad, RouteName: bad})
		if err != nil || strings.Contains(text, "route_n") {
			t.Errorf("%q: %v\n%s", bad, err, text)
		}
	}
	if text, _ := RouteText(&RouteWAF{}); strings.Contains(text, "off_reason") {
		t.Errorf("set Off says no_policy: %s", text)
	}
}

func TestRouteTextContextSkipped(t *testing.T) {
	w, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeBlock}.WithDefaults(), nil)
	for _, kind := range []string{SkipUnavailable, SkipRefused, SkipNotChecked} {
		w.Engine.ContextSkipped = kind
		if text, err := RouteText(w); err != nil || !strings.Contains(text, "context_skipped "+kind+"\n") {
			t.Errorf("%s: %v %s", kind, err, text)
		}
	}
	w.Engine.ContextSkipped = "maybe"
	if _, err := RouteText(w); !errors.Is(err, ErrBadValue) {
		t.Errorf("unknown kind: %v", err)
	}
	w.Engine.ContextSkipped, w.Engine.Context = SkipRefused, &ContextCheck{Path: "/a", Unknown: "record"}
	if _, err := RouteText(w); !errors.Is(err, ErrBadValue) {
		t.Errorf("both on and skipped: %v", err)
	}
}

// The text leaves out what equals the module's defaults, so the two must not
// drift: read from the module's own source.
func TestDefaultsAreTheModules(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "crates", "engine", "src", "waf.rs"))
	if err != nil {
		t.Fatal(err)
	}
	// Only within the Default of the module's policy: the same words elsewhere
	// say nothing.
	_, rest, ok := strings.Cut(string(src), "fn default() -> Self {\n        Self {\n            mode: Mode::Observe,")
	if !ok {
		t.Fatal("the module's default policy was not found")
	}
	body, _, ok := strings.Cut(rest, "\n        }\n    }\n")
	if !ok {
		t.Fatal("the end of the module's default policy was not found")
	}
	for _, want := range []string{
		"unparsed_body: UnparsedBody::Record", "truncated_body: TruncatedBody::InspectPrefix",
		"malformed_body: ReadFailure::Scan", "ambiguous_content_type: ReadFailure::Scan",
		"too_many_arguments: ReadFailure::Scan", "encoded_body: ReadFailure::Scan", "raw_scan: RawScan::Semantic",
		"semantic: Semantic::Record",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the module's defaults no longer have %q", want)
		}
	}
	cfg, err := os.ReadFile(filepath.Join("..", "..", "crates", "envoy-module", "src", "config.rs"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), "max_body_bytes: None") {
		t.Error("the module's body limit default is no longer none")
	}
}

// The version names the content: equal content, equal version; any change,
// a different one.
func TestConfigVersion(t *testing.T) {
	a, _ := FromPolicy(policy.WAFSpec{}.WithDefaults(), nil)
	b, _ := FromPolicy(policy.WAFSpec{}.WithDefaults(), nil)
	c, _ := FromPolicy(policy.WAFSpec{Level: policy.LevelStrict}.WithDefaults(), nil)
	head := func(w *RouteWAF) string { s, _ := RouteText(w); return strings.Split(s, "\n")[1] }
	if head(a) != head(b) || head(a) == head(c) {
		t.Errorf("%s %s %s", head(a), head(b), head(c))
	}
}

func TestGlobalText(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	got, err := GlobalText([]RuleFile{{Path: "/etc/mxwaf/rules/crs-setup.conf", SHA256: digest}, {Path: "/etc/mxwaf/rules/rules.conf", SHA256: digest}})
	if err != nil {
		t.Fatal(err)
	}
	want := "version 1\nrules /etc/mxwaf/rules/crs-setup.conf\nrules_sha256 " + digest + "\nrules /etc/mxwaf/rules/rules.conf\nrules_sha256 " + digest + "\n"
	if got != want {
		t.Errorf("%q", got)
	}
	for name, rf := range map[string]RuleFile{
		"relative path":   {Path: "rules.conf", SHA256: digest},
		"space in path":   {Path: "/etc/a b.conf", SHA256: digest},
		"newline in path": {Path: "/etc/a\nmode off", SHA256: digest},
		"short digest":    {Path: "/etc/a.conf", SHA256: "abcd"},
		"upper-case hex":  {Path: "/etc/a.conf", SHA256: strings.ToUpper(digest)},
		"not hex":         {Path: "/etc/a.conf", SHA256: strings.Repeat("zz", 32)},
	} {
		if _, err := GlobalText([]RuleFile{rf}); !errors.Is(err, ErrBadRuleFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a digest the path alone is written.
	if got, err := GlobalText([]RuleFile{{Path: "/etc/mxwaf/crs/rules"}}); err != nil || got != "version 1\nrules /etc/mxwaf/crs/rules\n" {
		t.Errorf("no digest: %q %v", got, err)
	}
	mixed := []RuleFile{{Path: "/a.conf", SHA256: digest}, {Path: "/b"}}
	if _, err := GlobalText(mixed); !errors.Is(err, ErrBadRuleFile) {
		t.Errorf("a mix of paths with and without digests: %v", err)
	}
	if _, err := GlobalText(nil); !errors.Is(err, ErrBadRuleFile) {
		t.Errorf("no rule files: %v", err)
	}
}

// No value may end its line: a newline in a variable would let it add an
// item of its own, such as "mode off". Inner spaces are allowed in values,
// which the module reads to the end of the line, but not in names.
func TestRouteTextRefusesValuesThatBreakTheLine(t *testing.T) {
	base := func() *RouteWAF {
		w, _ := FromPolicy(policy.WAFSpec{}.WithDefaults(), nil)
		return w
	}
	cases := map[string]func(*RouteWAF){
		"newline in value": func(w *RouteWAF) { w.Engine.Variables[0].Value = "1\nmode off" },
		"space in name":    func(w *RouteWAF) { w.Engine.Variables[0].Name = "a b" },
		"empty value":      func(w *RouteWAF) { w.Engine.Variables[0].Value = "" },
		"leading space":    func(w *RouteWAF) { w.Engine.Variables[0].Value = " 1" },
		"trailing space":   func(w *RouteWAF) { w.Engine.Variables[0].Value = "1 " },
		"tab in value":     func(w *RouteWAF) { w.Engine.Variables[0].Value = "1\t2" },
		"return in value":  func(w *RouteWAF) { w.Engine.Variables[0].Value = "1\rmode off" },
		"long value":       func(w *RouteWAF) { w.Engine.Variables[0].Value = strings.Repeat("9", 300) },
		"unknown mode":     func(w *RouteWAF) { w.Engine.Mode = 9 },
		"unknown action":   func(w *RouteWAF) { w.Engine.TruncatedBody = 9 },
	}
	for name, mutate := range cases {
		w := base()
		mutate(w)
		if text, err := RouteText(w); !errors.Is(err, ErrBadValue) || text != "" {
			t.Errorf("%s: %q %v", name, text, err)
		}
	}
}

// The default rule files' digests are those of the rule set the image pins
// and of the exclusions file in the repository; a rule set upgrade that
// forgets them fails here, not on every gateway at load time.
func TestDefaultRulesDigests(t *testing.T) {
	crs := os.Getenv("MXWAF_CRS_DIR")
	if crs == "" {
		crs = filepath.Join("..", "..", "third_party", "coreruleset")
	}
	// The image installs crs-setup.conf.example as crs-setup.conf.
	local := map[string]string{
		"/etc/mxwaf/crs/crs-setup.conf":      filepath.Join(crs, "crs-setup.conf.example"),
		"/etc/mxwaf/crs/mxwaf-setup.conf":    filepath.Join("..", "..", "deploy", "crs", "mxwaf-setup.conf"),
		"/etc/mxwaf/crs/rules":               filepath.Join(crs, "rules"),
		"/etc/mxwaf/crs/mxwaf-defaults.conf": filepath.Join("..", "..", "deploy", "crs", "mxwaf-defaults.conf"),
	}
	if len(DefaultRules) != len(local) {
		t.Fatalf("%d default rule files", len(DefaultRules))
	}
	for _, r := range DefaultRules {
		path, ok := local[r.Path]
		if !ok {
			t.Fatalf("unexpected default %s", r.Path)
		}
		// Failing, not skipping: a missing corpus must not look like a pass.
		got, err := RulesDigest(path)
		if err != nil {
			t.Fatalf("%s: %v (run scripts/fetch-crs.sh or set MXWAF_CRS_DIR)", r.Path, err)
		}
		if got != r.SHA256 {
			t.Errorf("%s: digest %s, pinned %s", r.Path, got, r.SHA256)
		}
	}
	if _, err := GlobalText(DefaultRules); err != nil {
		t.Error(err)
	}
}

func TestRulesDigest(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("b.conf", "SecRule B")
	write("a.data", "x\ny\n")
	write("README.md", "ignored")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("sub/c.conf", "ignored too")

	file := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	// The rule restated by hand, in name order: a.data before b.conf.
	want := file("a.data\x00" + file("x\ny\n") + "\n" + "b.conf\x00" + file("SecRule B") + "\n")
	got, err := RulesDigest(dir)
	if err != nil || got != want {
		t.Errorf("directory: %s %v, want %s", got, err, want)
	}
	// A file that does not count may change without changing the digest; one
	// that counts may not.
	write("README.md", "changed")
	if again, _ := RulesDigest(dir); again != want {
		t.Error("a file that does not count changed the digest")
	}
	write("b.conf", "SecRule B changed")
	if again, _ := RulesDigest(dir); again == want {
		t.Error("a rule change did not change the digest")
	}
	if got, err := RulesDigest(filepath.Join(dir, "a.data")); err != nil || got != file("x\ny\n") {
		t.Errorf("file: %s %v", got, err)
	}
	if _, err := RulesDigest(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing path was digested")
	}
}

// The digest follows the module's reading of a directory in the corner
// cases: links, hidden entries, upper-case extensions, an empty set, and a
// Kubernetes ConfigMap volume.
func TestRulesDigestCornerCases(t *testing.T) {
	file := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	// Links are followed.
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "a.conf"), []byte("SecRule A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("store", "a.conf"), filepath.Join(dir, "a.conf")); err != nil {
		t.Fatal(err)
	}
	// Not counted: no extension of its own, or not lower case.
	for _, name := range []string{".conf", "B.CONF"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := file("a.conf\x00" + file("SecRule A") + "\n")
	if got, err := RulesDigest(dir); err != nil || got != want {
		t.Errorf("directory with a link: %s %v, want %s", got, err, want)
	}

	// The vector shared with the module's test
	// a_configmap_volume_hashes_like_a_plain_directory: a ConfigMap volume,
	// whose hidden entries are skipped and whose visible names are links.
	cm := t.TempDir()
	stamp := "..2026_10_14_00_00_00.000000001"
	if err := os.Mkdir(filepath.Join(cm, stamp), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cm, stamp, "a.conf"), []byte("SecRuleEngine On\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cm, stamp, "b.data"), []byte("x\ny\n"), 0o600)
	_ = os.Symlink(stamp, filepath.Join(cm, "..data"))
	_ = os.Symlink(filepath.Join("..data", "a.conf"), filepath.Join(cm, "a.conf"))
	_ = os.Symlink(filepath.Join("..data", "b.data"), filepath.Join(cm, "b.data"))
	_ = os.WriteFile(filepath.Join(cm, ".hidden.conf"), []byte("not read"), 0o600)
	if got, err := RulesDigest(cm); err != nil || got != "204f95b5354c4ae7768ef02acafe99b05bf82d1067f9384e710ceb2debffc0ec" {
		t.Errorf("shared ConfigMap vector: %s %v", got, err)
	}

	// A subdirectory named like a rule file is an error, as in the module.
	sub := t.TempDir()
	_ = os.WriteFile(filepath.Join(sub, "a.conf"), []byte("x"), 0o600)
	_ = os.Mkdir(filepath.Join(sub, "c.conf"), 0o700)
	if _, err := RulesDigest(sub); err == nil {
		t.Error("a subdirectory named c.conf was accepted")
	}

	// A counted name that leads to a directory is an error, not skipped.
	odd := t.TempDir()
	if err := os.Mkdir(filepath.Join(odd, "x.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RulesDigest(odd); err == nil {
		t.Error("a directory named x.conf was accepted")
	}
	// A directory with nothing to load is refused, as the module refuses it.
	if _, err := RulesDigest(t.TempDir()); err == nil {
		t.Error("an empty rule directory was accepted")
	}
	// A dangling link is an error.
	dangling := t.TempDir()
	_ = os.Symlink("nowhere.conf", filepath.Join(dangling, "a.conf"))
	if _, err := RulesDigest(dangling); err == nil {
		t.Error("a dangling link was accepted")
	}
}

// "record" is the format's default and is left out, so that a module from
// before the semantic layer still accepts a policy that does not use it.
func TestSemanticLineOnlyWhenNotDefault(t *testing.T) {
	for mode, want := range map[policy.SemanticMode]string{policy.SemanticRecord: "", policy.SemanticOff: "semantic off\n", policy.SemanticCombine: "semantic combine\n", policy.SemanticBlock: "semantic block\n"} {
		w, err := FromPolicy(policy.WAFSpec{Semantic: mode}.WithDefaults(), nil)
		if err != nil {
			t.Fatal(err)
		}
		text, err := RouteText(w)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(text, "semantic"); got != (want != "") || want != "" && !strings.Contains(text, want) {
			t.Errorf("%v: %q", mode, text)
		}
	}
	// Not with mode off, whatever the setting.
	w, _ := FromPolicy(policy.WAFSpec{Mode: policy.ModeOff, Semantic: policy.SemanticBlock}.WithDefaults(), nil)
	if text, _ := RouteText(w); strings.Contains(text, "semantic") {
		t.Errorf("mode off: %q", text)
	}
}
