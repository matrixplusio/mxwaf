package appearance

import (
	"strings"
	"testing"
)

func TestProblemsMatchTheModule(t *testing.T) {
	no := false
	for _, c := range []struct {
		name string
		s    Settings
		ok   bool
	}{
		{"empty", Settings{}, true},
		{"all set", Settings{Title: "访问被拒绝 · Access denied", Description: "第一行\n第二行 \\ end", BrandColor: "#00a870", SiteName: "示例商城", PoweredBy: &no}, true},
		{"title at 80", Settings{Title: strings.Repeat("拦", 80)}, true},
		{"title at 81", Settings{Title: strings.Repeat("拦", 81)}, false},
		{"description at 400", Settings{Description: strings.Repeat("拦", 400)}, true},
		{"description at 401", Settings{Description: strings.Repeat("拦", 401)}, false},
		{"line breaks count once", Settings{Description: strings.Repeat("a\n", 200)}, true},
		{"site name at 80", Settings{SiteName: strings.Repeat("x", 80)}, true},
		{"site name at 81", Settings{SiteName: strings.Repeat("x", 81)}, false},
		{"line break in title", Settings{Title: "a\nb"}, false},
		{"line break in site name", Settings{SiteName: "a\nb"}, false},
		{"tab", Settings{Title: "a\tb"}, false},
		{"carriage return in description", Settings{Description: "a\rb"}, false},
		{"NUL", Settings{SiteName: "a\x00b"}, false},
		{"DEL", Settings{Title: "a\x7fb"}, false},
		{"C1 control", Settings{Title: "a\u0085b"}, false},
		{"right-to-left override", Settings{SiteName: "a‮b"}, false},
		{"isolate", Settings{Description: "a⁦b"}, false},
		{"line separator", Settings{Title: "a b"}, false},
		{"arabic letter mark", Settings{Title: "a؜b"}, false},
		{"leading space", Settings{Title: " a"}, false},
		{"trailing space", Settings{SiteName: "a "}, false},
		{"other blanks kept", Settings{Title: "　 拦截 　"}, true},
		{"not UTF-8", Settings{Title: "\xff"}, false},
		{"markup is text", Settings{SiteName: `<script>alert(1)</script>`}, true},
		{"colour upper", Settings{BrandColor: "#165DFF"}, true},
		{"colour name", Settings{BrandColor: "red"}, false},
		{"colour short", Settings{BrandColor: "#12345"}, false},
		{"colour long", Settings{BrandColor: "#1234567"}, false},
		{"colour three", Settings{BrandColor: "#fff"}, false},
		{"colour with style", Settings{BrandColor: "#000000;}body{x:y"}, false},
		{"colour not hex", Settings{BrandColor: "#12345g"}, false},
	} {
		got := c.s.Problems()
		if (len(got) == 0) != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestParse(t *testing.T) {
	s, err := Parse([]byte(`{"title":"x","brandColor":"#000000","poweredBy":false}`))
	if err != nil || s.Title != "x" || s.ShowPoweredBy() {
		t.Fatal(s, err)
	}
	for _, bad := range []string{`{"title":"x","extra":1}`, `{"title":"a\tb"}`, `{} {}`, `[]`, `{"brandColor":"blue"}`, strings.Repeat(" ", maxStored+1)} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if Encode(Settings{}) != nil {
		t.Fatal("nothing set is stored as nothing")
	}
	back, err := Parse(Encode(s))
	if err != nil || back.Title != s.Title || back.ShowPoweredBy() {
		t.Fatal(back, err)
	}
}

func TestPages(t *testing.T) {
	var s Settings
	if s.PageText(PageNoSite) != *DefaultPages.NoSite || !s.IsZero() {
		t.Fatal("unset pages are not the defaults")
	}
	s.Pages = &Pages{NotFound: &PageText{Title: "没有这个页面"}}
	if got := s.PageText(PageNotFound); got.Title != "没有这个页面" || got.Message != DefaultPages.NotFound.Message {
		t.Errorf("one field set: %+v", got)
	}
	if s.IsZero() {
		t.Error("a page set is not zero")
	}
	// Empty texts are as unset.
	if (Settings{Pages: &Pages{Timeout: &PageText{}}}).IsZero() != true {
		t.Error("empty page text counts as set")
	}
	for _, bad := range []PageText{
		{Title: strings.Repeat("x", MaxTitle+1)},
		{Title: "a\nb"},
		{Message: strings.Repeat("x", MaxPageMessage+1)},
		{Message: "x‮y"},
		{Message: " lead"},
	} {
		if len((Settings{Pages: &Pages{Welcome: &bad}}).Problems()) == 0 {
			t.Errorf("%q passed", bad)
		}
	}
	if p := (Settings{Pages: &Pages{Welcome: &PageText{Message: strings.Repeat("页", MaxPageMessage)}}}).Problems(); len(p) != 0 {
		t.Errorf("at the bound: %v", p)
	}
	// Every page round-trips through what is stored.
	all := Pages{}
	for _, k := range AllPages {
		all.Set(k, &PageText{Title: string(k), Message: strings.Repeat("长", MaxPageMessage)})
	}
	got, err := Parse(Encode(Settings{Pages: &all}))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range AllPages {
		if got.PageText(k).Title != string(k) {
			t.Errorf("%s lost", k)
		}
	}
}
