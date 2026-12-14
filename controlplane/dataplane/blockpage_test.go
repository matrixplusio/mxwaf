package dataplane

import (
	"errors"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

func TestGlobalTextBlockPage(t *testing.T) {
	rules := []RuleFile{{Path: "/r"}}
	plain, err := GlobalTextWithPage(rules, Events{}, "", nil, appearance.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "block_page_") {
		t.Fatalf("nothing set writes nothing:\n%s", plain)
	}
	if same, _ := GlobalText(rules); same != plain {
		t.Fatal("unset settings change the text")
	}
	off, on := false, true
	got, err := GlobalTextWithPage(rules, Events{}, "", nil, appearance.Settings{
		Title: "访问被拒绝 · Access denied", Description: "第一行\n第二行 \\ end\\n", SiteName: "示例商城", PoweredBy: &off, BrandColor: "#00a870"})
	if err != nil {
		t.Fatal(err)
	}
	want := "block_page_title 访问被拒绝 · Access denied\n" +
		"block_page_message 第一行\\n第二行 \\\\ end\\\\n\n" +
		"block_page_brand 示例商城\n" +
		"block_page_brand_line off\n" +
		"block_page_color #00a870\n"
	if !strings.Contains(got, want) {
		t.Fatalf("got\n%s\nwant within it\n%s", got, want)
	}
	// One line per item: nothing a text holds starts another.
	for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if l == "" {
			t.Fatalf("an empty line in\n%s", got)
		}
	}
	// On is the module's default: not written.
	if got, _ := GlobalTextWithPage(rules, Events{}, "", nil, appearance.Settings{PoweredBy: &on}); strings.Contains(got, "block_page_") {
		t.Fatal(got)
	}
	for _, bad := range []appearance.Settings{{Title: "a\nblock_page_color #000000"}, {SiteName: "a\rb"}, {BrandColor: "#000000\nrules /etc/passwd"}, {Description: strings.Repeat("x", 401)}} {
		if _, err := GlobalTextWithPage(rules, Events{}, "", nil, bad); !errors.Is(err, ErrBadValue) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}
