package envoycfg

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// mapperCount is how many mappers every gateway's local replies have without
// pages of a class: the page, the refusal's line, the missing site's line,
// and the lines of the gateway's 502, 503 and 504.
const mapperCount = 6

// The copies are the module's: one look for a refusal by the WAF and one by
// an access list.
func TestDeniedPageIsTheModulesPage(t *testing.T) {
	for copy, module := range map[string]string{
		deniedTemplate: "../../crates/envoy-module/src/block_page/page.html",
		deniedStyle:    "../../crates/envoy-module/src/block_page/page.css",
	} {
		b, err := os.ReadFile(module)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != copy {
			t.Errorf("envoycfg/deniedpage differs from %s: copy it again", module)
		}
	}
	src, err := os.ReadFile("../../crates/envoy-module/src/block_page.rs")
	if err != nil {
		t.Fatal(err)
	}
	const open = `const BRAND_LINE: &str = r#"`
	s := string(src)
	at := strings.Index(s, open)
	end := strings.Index(s[at+len(open):], `"#;`)
	if at < 0 || end < 0 || s[at+len(open):at+len(open)+end] != deniedBrandLine {
		t.Error("deniedpage/brand_line.html differs from BRAND_LINE in block_page.rs")
	}
}

// Only the four commands are read as commands; everything else, the site
// name too, is text.
func TestDeniedPageCommands(t *testing.T) {
	look := appearance.Settings{SiteName: `<script>%REQ(cookie)%</script>`, BrandColor: "#00A870"}
	look.Pages = &appearance.Pages{NotFound: &appearance.PageText{Title: "<b>100%</b>"}}
	page, csp := visitorPage(look, appearance.AllPages)
	rest := strings.ReplaceAll(page, "%%", "")
	for _, c := range []string{deniedRequestID, deniedTime, pageStatus, pageRoute} {
		rest = strings.Replace(rest, c, "", 1)
	}
	if strings.Contains(rest, "%") {
		t.Errorf("a %% outside the commands: %q", rest[strings.Index(rest, "%")-20:strings.Index(rest, "%")+20])
	}
	if !strings.Contains(page, `<body data-s="%RESPONSE_CODE%" data-r="`+pageRoute+`">`) || !strings.Contains(page, "&lt;b&gt;100%%&lt;/b&gt;") {
		t.Error("switch or administrator's text")
	}
	// A route's name would tell any visitor the namespace and route behind
	// a site; the page says only which catch-all answered.
	if strings.Contains(page, "%ROUTE_NAME%") || strings.Contains(page, "%ROUTE_") {
		t.Error("the page writes a route's name")
	}
	// Each text once, in its own span; the tab's title is the site's name.
	for _, k := range appearance.AllPages {
		if strings.Count(page, `class="mx-v mx-v-`+string(k)+`"`) != 2 {
			t.Errorf("%s: title and message spans", k)
		}
	}
	if !strings.Contains(page, "&lt;script&gt;%%REQ(cookie)%%&lt;/script&gt;") || strings.Contains(page, "<script>") {
		t.Error("site name not escaped")
	}
	if strings.Count(page, "访问被拒绝 · Access denied") != 1 || !strings.Contains(page, "Security by MXWAF") || !strings.Contains(page, "<title>&lt;script&gt;") {
		t.Error("title or footer missing")
	}
	// The policy allows exactly the style sheet sent.
	style := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(strings.ReplaceAll(page, "%%", "%"))
	if style == nil || !strings.HasPrefix(style[1], ":root{--mx-brand:#00A870}\n") {
		t.Fatalf("style %v", style)
	}
	sum := sha256.Sum256([]byte(style[1]))
	if !strings.Contains(csp, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || !strings.HasPrefix(csp, "default-src 'none'") {
		t.Errorf("csp %s", csp)
	}
}

func TestDeniedPageLook(t *testing.T) {
	off := false
	page, _ := visitorPage(appearance.Settings{BrandColor: "red;}body{x", PoweredBy: &off}, []appearance.Page{appearance.PageDenied})
	if !strings.Contains(page, ":root{--mx-brand:#165DFF}") {
		t.Error("an unchecked colour reached the style sheet")
	}
	if strings.Contains(page, "Security by MXWAF") || strings.Contains(page, `class="mx-site"`) {
		t.Error("footer or site line shown when off or empty")
	}
}

// The page goes to a browser and nothing else: not gRPC, not an API client.
// The refusal of an access list is told by the RBAC filter's details, never
// the WAF's own answers.
func TestAccessDeniedMappers(t *testing.T) {
	lr := hcmOf(t, sample()).LocalReplyConfig
	if lr == nil || len(lr.Mappers) != mapperCount {
		t.Fatalf("%v", lr)
	}
	page := lr.Mappers[0]
	and := page.Filter.GetAndFilter().GetFilters()
	if h := and[0].GetHeaderFilter().GetHeader(); h.GetStringMatch().GetPrefix() != "application/grpc" || !h.InvertMatch {
		t.Error("gRPC not left out")
	}
	if and[1].GetAndFilter() == nil || and[2].GetOrFilter() == nil {
		t.Fatalf("not navigation and answers: %v", page.Filter)
	}
	answers := and[2].GetOrFilter().GetFilters()
	refused := answers[0].GetAndFilter().GetFilters()
	// Cheap tests ahead of CEL.
	if refused[0].GetStatusCodeFilter().GetComparison().GetValue().GetDefaultValue() != 403 ||
		!strings.Contains(string(refused[1].GetExtensionFilter().GetTypedConfig().GetValue()), "response.code_details.startsWith('rbac_access_denied')") {
		t.Errorf("refusal %v", answers[0])
	}
	if page.StatusCode != nil || page.BodyFormatOverride.ContentType != "text/html; charset=utf-8" || !strings.Contains(page.BodyFormatOverride.GetTextFormatSource().GetInlineString(), deniedRequestID) {
		t.Error("page mapper")
	}
	var csp bool
	for _, h := range page.HeadersToAdd {
		csp = csp || h.Header.Key == "content-security-policy"
	}
	if !csp {
		t.Error("page sent without its policy")
	}
	plain := lr.Mappers[1]
	if plain.Body.GetInlineString() != "Request blocked.\n" || plain.BodyFormatOverride.GetTextFormatSource().GetInlineString() != "%LOCAL_REPLY_BODY%" ||
		!proto.Equal(plain.Filter.GetAndFilter().GetFilters()[1], answers[0]) {
		t.Errorf("plain mapper %v", plain)
	}
}

// The default error pages, as plain bodies, are pages a file or the
// console may save as they are: within the limit, nothing for Envoy to
// fill in, and the administrator's text as written.
func TestErrorPageDefault(t *testing.T) {
	look := appearance.Settings{SiteName: "Shop <&> 100%"}
	for _, status := range ErrorPageStatuses {
		page, ok := ErrorPageDefault(look, status)
		if !ok {
			t.Fatalf("%d: none", status)
		}
		if p := responseProblems(Response{Status: status, ContentType: "text/html", Body: page}, MaxErrorPageBody); len(p) > 0 {
			t.Errorf("%d: %v (%d bytes)", status, p, len(page))
		}
		for _, bad := range []string{"%REQ", "%START_TIME", "%RESPONSE_CODE", "%CEL", "%%", "<script"} {
			if strings.Contains(page, bad) {
				t.Errorf("%d: has %q", status, bad)
			}
		}
		if !strings.Contains(page, fmt.Sprintf(`<body data-s="%d" data-r="-">`, status)) || !strings.Contains(page, "Shop &lt;&amp;&gt; 100%") || !strings.Contains(page, ".mx-card{display:none}") {
			t.Errorf("%d: page %.300s", status, page)
		}
	}
	if _, ok := ErrorPageDefault(look, 403); ok {
		t.Error("403 has no error page")
	}
}
