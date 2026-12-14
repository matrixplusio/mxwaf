package envoycfg

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
)

// The block page's lines as the WAF module reads them: testdata holds what
// the module itself said of each text wafTextCases makes (a probe run against
// crates/envoy-module's config::parse), with a digest of the texts, and the
// control plane must say the same of every one (review 2, L-1).
// MXWAF_WAFTEXT_GEN=<file> writes the texts, hex, one a line, for the probe;
// a change of the texts changes the digest and needs the probe again.
func TestWAFTextMatchesTheModule(t *testing.T) {
	cases := wafTextCases()
	if out := os.Getenv("MXWAF_WAFTEXT_GEN"); out != "" {
		var b strings.Builder
		for _, c := range cases {
			b.WriteString(hex.EncodeToString([]byte(c)) + "\n")
		}
		if err := os.WriteFile(out, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile("testdata/waftext-module-verdicts.txt")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 {
		t.Fatal("the verdicts file does not read")
	}
	sum := sha256.New()
	for _, c := range cases {
		sum.Write([]byte(c))
		sum.Write([]byte{0})
	}
	if hex.EncodeToString(sum.Sum(nil)) != lines[0] {
		t.Fatal("the texts are not those the module judged: run the probe again (MXWAF_WAFTEXT_GEN)")
	}
	verdicts := lines[1]
	if len(verdicts) != len(cases) {
		t.Fatalf("%d verdicts for %d texts", len(verdicts), len(cases))
	}
	n, taken, skipped := 0, 0, 0
	for i, raw := range cases {
		module := verdicts[i] == '1'
		// Printable ASCII lines of other names are the module's to judge
		// (an unknown setting, say), and held here only to their bytes:
		// nothing the control plane writes is one. They are left out.
		if otherASCIILine(raw) {
			skipped++
			continue
		}
		n++
		if module {
			taken++
		}
		if got := validWAFText(raw, true); got != module {
			t.Errorf("%q: control plane %v, module %v", raw, got, module)
		}
	}
	if n < 2000 || taken < n/20 {
		t.Fatalf("%d cases compared (%d left out), %d taken by the module", n, skipped, taken)
	}
	t.Logf("%d cases compared, %d taken by the module, %d left out", n, taken, skipped)
}

// otherASCIILine says whether a text has a line, past the first two, of
// printable ASCII whose name is not one of textKeys.
func otherASCIILine(s string) bool {
	lines := strings.Split(s, "\n")
	for _, raw := range lines[min(2, len(lines)):] {
		line := strings.Trim(raw, " \t")
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		if _, ok := textKeys[name]; ok {
			continue
		}
		ascii := true
		for k := 0; k < len(raw); k++ {
			if raw[k] < ' ' && raw[k] != '\t' || raw[k] >= 0x7f {
				ascii = false
			}
		}
		if ascii {
			return true
		}
	}
	return false
}

// wafTextCases are texts of the version line, a rule line and block page
// lines made of what is hardest to read alike: scripts, combining marks,
// blanks of every kind, controls C0 and C1, bidirectional formatting,
// escapes, separators other than a space, values at their bounds, repeated
// keys and names that are nearly one.
func wafTextCases() []string {
	rng := rand.New(rand.NewPCG(20261127, 2))
	pieces := []string{"拦", "é", "e\u0301", "\u00a0", "\u3000", "\u200b", "\ufeff", "\u2028", "\u2029", "\u0085", "\u009f", "\u061c",
		"\u200e", "\u200f", "\u202a", "\u202e", "\u2066", "\u2069", "\u00ad", "\ufffd", "😀", "\U0010ffff", "\t", "\r", "\x0c", "\x7f",
		"\x00", "\x1b", "\\", "\\n", "\\\\", "\\t", "n", "#", " ", "a", "Z", "1", ";", "=", "<", "\xff", "\xe6\x8b"}
	keys := []string{"block_page_title", "block_page_message", "block_page_brand", "block_page_title", "block_page_message", "block_page_brand",
		"block_page_titl", "block_page_title2", "BLOCK_PAGE_TITLE"}
	seps := []string{" ", " ", " ", "  ", "\t", " \t", "\r", "\x0c", ""}
	edges := []string{"", " ", "\t", "  ", "\u3000"}
	value := func() string {
		var b strings.Builder
		switch rng.IntN(4) {
		case 0:
			// At a bound: 79 to 81, or 399 to 401, of one piece.
			p := []string{"拦", "a", "é", "\\n", "\\\\"}[rng.IntN(5)]
			n := []int{79, 80, 81, 399, 400, 401}[rng.IntN(6)]
			b.WriteString(strings.Repeat(p, n))
		default:
			for range rng.IntN(12) {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			}
		}
		return b.String()
	}
	line := func() string {
		return edges[rng.IntN(len(edges))] + keys[rng.IntN(len(keys))] + seps[rng.IntN(len(seps))] + value() + edges[rng.IntN(len(edges))]
	}
	var out []string
	for range 3000 {
		text := "version 1\nrules /r\n" + line() + "\n"
		if rng.IntN(5) == 0 {
			text += line() + "\n"
		}
		if rng.IntN(10) == 0 {
			text = strings.TrimSuffix(text, "\n")
		}
		out = append(out, text)
	}
	// And the plain ones, so that what is right is seen to pass.
	for _, v := range []string{"访问被拒绝 · Access denied", "示例商城", "第一行\\n第二行 \\\\ end", strings.Repeat("拦", 80), "\u3000\u00a0拦截\u00a0\u3000", "e\u0301"} {
		for _, k := range []string{"block_page_title", "block_page_brand", "block_page_message"} {
			out = append(out, "version 1\nrules /r\n"+k+" "+v+"\n")
		}
	}
	return out
}
