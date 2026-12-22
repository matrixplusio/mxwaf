package envoycfg

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// The block page's template, style sheet and footer, copied from the WAF
// module (crates/envoy-module/src/block_page): a browser an access list
// refuses never reaches the module, so Envoy answers it with the same page
// built here. A test keeps the copies equal to the module's.
var (
	//go:embed deniedpage/page.html
	deniedTemplate string
	//go:embed deniedpage/page.css
	deniedStyle string
	//go:embed deniedpage/brand_line.html
	deniedBrandLine string
)

const (
	// Envoy fills these in when it answers. The request id is Envoy's own:
	// a client's x-request-id is removed before anything reads it
	// (earlyHeaderSanitizer), so nothing the client sent reaches the page.
	// Cut to the length of a UUID and a little, should that ever change.
	deniedRequestID = "%REQ(X-REQUEST-ID):64%"
	// The module's time format (events::timestamp), in UTC.
	deniedTime = "%START_TIME(%Y-%m-%dT%H:%M:%S.%3fZ)%"
)

var deniedColor = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// The format commands the page reads to show the text it was sent for:
// the status Envoy answers with, and which catch-all route answered, if
// one did: "n" for a host nothing serves, "w" for a gateway with no site
// yet, "-" otherwise. The route's own name is never written: it would tell
// any visitor the namespace and route behind a site. Both commands give
// only digits or one of those letters, so neither can put a quote or a tag
// into the attribute it is written in.
const (
	pageStatus = "%RESPONSE_CODE%"
	pageRoute  = "%CEL(xds.route_name == '" + noSiteRoute + "' ? 'n' : xds.route_name == '" + welcomeRoute + "' ? 'w' : '-')%"

	pageNoSite  = "n"
	pageWelcome = "w"
)

// pageRules show the text of the answer at hand and hide the others.
var pageRules = map[appearance.Page]string{
	appearance.PageDenied:      `[data-s="403"] .mx-v-denied`,
	appearance.PageNotFound:    `[data-s="404"] .mx-v-notFound`,
	appearance.PageBadGateway:  `[data-s="502"] .mx-v-badGateway`,
	appearance.PageUnavailable: `[data-s="503"] .mx-v-unavailable`,
	appearance.PageTimeout:     `[data-s="504"] .mx-v-timeout`,
	appearance.PageNoSite:      `[data-r="` + pageNoSite + `"] .mx-v-noSite`,
	appearance.PageWelcome:     `[data-r="` + pageWelcome + `"] .mx-v-welcome`,
}

// visitorPage is the page for the gateway's own answers to a browser (an
// access list's refusal, a missing site, a backend that cannot be reached),
// as an Envoy format string, and the content-security-policy it is sent
// with. One page holds the texts of all the answers given in pages, each
// shown by a style rule on the status and route Envoy writes into it: a
// listener carries some 14 KB once, not for each answer.
//
// Every fixed part is HTML-escaped where it is text and has its "%"
// doubled, so only the commands above are read as commands: an
// administrator's text with a "%" in it is shown as written.
func visitorPage(look appearance.Settings, pages []appearance.Page) (format, csp string) {
	return renderVisitorPage(look, pages, 0)
}

// ErrorPageDefault is the page the gateway answers a browser with for one
// of ErrorPageStatuses when no page of its own is set, as a plain body: the
// start an administrator edits from. An error page is sent as written, not
// read for commands, so the request id and time, which only Envoy can fill
// in, are left out, card and all.
func ErrorPageDefault(look appearance.Settings, status uint32) (string, bool) {
	for _, d := range defaultErrorPages {
		if d.status == status {
			page, _ := renderVisitorPage(look, []appearance.Page{d.page}, status)
			return page, true
		}
	}
	return "", false
}

// renderVisitorPage builds visitorPage, or, given a status, the plain page
// for that status alone (ErrorPageDefault).
func renderVisitorPage(look appearance.Settings, pages []appearance.Page, static uint32) (format, csp string) {
	color := look.Color()
	if !deniedColor.MatchString(color) {
		color = appearance.DefaultBrandColor
	}
	var rules strings.Builder
	rules.WriteString("\n.mx-v{display:none}\n")
	for i, k := range pages {
		if i > 0 {
			rules.WriteByte(',')
		}
		rules.WriteString(pageRules[k])
	}
	rules.WriteString("{display:inline}\n")
	// The catch-all's 404 is the missing site's, not a missing page's.
	rules.WriteString(`[data-r="` + pageNoSite + `"] .mx-v-notFound{display:none}` + "\n")
	if static != 0 {
		rules.WriteString(".mx-card{display:none}\n")
	}
	style := ":root{--mx-brand:" + color + "}\n" + deniedStyle + rules.String()
	sum := sha256.Sum256([]byte(style))
	csp = "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

	var b strings.Builder
	fixed := func(s string) { b.WriteString(strings.ReplaceAll(s, "%", "%%")) }
	if static != 0 {
		fixed = func(s string) { b.WriteString(s) }
	}
	text := func(s string) { fixed(htmlEscape(s)) }
	each := func(field func(appearance.PageText) string) {
		for _, k := range pages {
			fixed(`<span class="mx-v mx-v-` + string(k) + `">`)
			text(field(look.PageText(k)))
			fixed("</span>")
		}
	}
	rest := deniedTemplate
	// One pass, as the module does: a value is never read for placeholders.
	for {
		at := strings.Index(rest, "{{")
		if at < 0 {
			break
		}
		end := strings.Index(rest[at+2:], "}}")
		if end < 0 {
			break
		}
		head := rest[:at]
		if i := strings.Index(head, "<body>"); i >= 0 {
			fixed(head[:i])
			if static != 0 {
				fmt.Fprintf(&b, `<body data-s="%d" data-r="-">`, static)
			} else {
				fixed(`<body data-s="`)
				b.WriteString(pageStatus)
				fixed(`" data-r="`)
				b.WriteString(pageRoute)
				fixed(`">`)
			}
			head = head[i+len("<body>"):]
		}
		fixed(head)
		switch name := rest[at+2 : at+2+end]; name {
		case "STYLE":
			fixed(style)
		case "TITLE":
			// The tab's title cannot be switched by a style: the site's
			// name, or the product's.
			if strings.HasSuffix(head, "<title>") {
				if look.SiteName != "" {
					text(look.SiteName)
				} else {
					fixed("MXWAF")
				}
			} else {
				each(func(t appearance.PageText) string { return t.Title })
			}
		case "MESSAGE":
			each(func(t appearance.PageText) string { return t.Message })
		case "BRAND":
			if look.SiteName != "" {
				fixed(`<div class="mx-site">`)
				text(look.SiteName)
				fixed("</div>\n")
			}
		case "BRAND_LINE":
			if look.ShowPoweredBy() {
				fixed(deniedBrandLine)
			}
		case "REQUEST_ID":
			if static == 0 {
				b.WriteString(deniedRequestID)
			}
		case "TIME":
			if static == 0 {
				b.WriteString(deniedTime)
			}
		default:
			fixed(rest[at : at+2+end+2])
		}
		rest = rest[at+2+end+2:]
	}
	fixed(rest)
	return b.String(), csp
}

// htmlEscape is the module's escape (block_page::escape).
func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}
