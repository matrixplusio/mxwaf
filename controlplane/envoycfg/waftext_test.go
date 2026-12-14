package envoycfg

import "testing"

// Text other than ASCII only in the block page's three texts, and only in a
// gateway's own configuration, as the module reads it (review H-1).
func TestValidWAFTextAllowsTheBlockPageTexts(t *testing.T) {
	const head = "version 1\nrules /r\n"
	for _, c := range []struct {
		text      string
		gw, route bool
	}{
		{head, true, true},
		{head + "block_page_title 访问被拒绝 · Access denied\n", true, false},
		{head + "block_page_brand 示例商城\n", true, false},
		{head + "block_page_message 第一行\\n第二行 é\n", true, false},
		{head + "  block_page_title 拦截\n", true, false},
		{head + "mode blocké\n", false, false},
		{head + "rules /etc/é\n", false, false},
		{head + "block_page_titles 拦截\n", false, false},
		{head + "# 注释\n", false, false},
		{head + "block_page_title a\tb\n", false, false},
		{head + "block_page_title a\x7fb\n", false, false},
		{head + "block_page_title a\rb\n", false, false},
		{head + "block_page_title \xff\n", false, false},
		{head + "block_page_title\t拦截\n", true, false},
	} {
		if got := validWAFText(c.text, true); got != c.gw {
			t.Errorf("gateway %q: %v", c.text, got)
		}
		if got := validWAFText(c.text, false); got != c.route {
			t.Errorf("route %q: %v", c.text, got)
		}
	}
}
