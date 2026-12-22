// Package appearance is the look of the pages visitors are shown: the block
// page the WAF module answers with, and the challenge service's challenge
// and waiting pages. One set of settings for the whole installation, kept in
// a ConfigMap of the control plane's own namespace and written through the
// management API (docs/design/management-api.md).
//
// The checks are the WAF module's own (crates/envoy-module/src/block_page.rs
// and the line reading of config.rs): what passes here the module loads, so
// that a setting can never make a gateway refuse its whole configuration.
package appearance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Key is the ConfigMap key the settings are kept under, as one JSON object:
// the kubelet and the API swap it whole, never one field of it.
const Key = "appearance.json"

// Characters, not bytes, as the module counts them.
const (
	MaxTitle       = 80
	MaxDescription = 400
	MaxSiteName    = 80
)

// MaxPageMessage bounds a page's text; the pages the gateway answers by
// itself explain more than the block page does (a missing site, say).
const MaxPageMessage = 800

// maxStored bounds what is read back: a few short texts, a colour and the
// texts of the gateway's own pages, three bytes a character at most.
const maxStored = 48 << 10

// Defaults are what the pages show with nothing set, as the module has them.
const (
	DefaultTitle       = "请求已被拦截 · Request blocked"
	DefaultDescription = "出于安全原因，这次请求没有送达网站。\nThis request was stopped for security reasons and did not reach the site."
	DefaultBrandColor  = "#165DFF"
)

// Settings are what may be set. An empty text is unset and leaves the
// default; PoweredBy nil is on.
type Settings struct {
	// Title and Description are the block page's.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	// BrandColor is #RRGGBB, the main colour of every page.
	BrandColor string `json:"brandColor,omitempty"`
	// SiteName is shown at the top of every page; empty shows none.
	SiteName string `json:"siteName,omitempty"`
	// PoweredBy false leaves out the footer line naming MXWAF.
	PoweredBy *bool `json:"poweredBy,omitempty"`
	// Pages are the texts of the pages the gateway answers by itself, in
	// the same look; an empty text is the built-in one.
	Pages *Pages `json:"pages,omitempty"`
}

// PageText is one page's title and text.
type PageText struct {
	Title   string `json:"title,omitempty"`
	Message string `json:"message,omitempty"`
}

// Pages names the gateway's own answers a browser is shown a page for.
type Pages struct {
	// Denied: 403, an access list refuses the client.
	Denied *PageText `json:"denied,omitempty"`
	// NotFound: 404, nothing at that path of a site.
	NotFound *PageText `json:"notFound,omitempty"`
	// BadGateway: 502, the backend answered wrongly or broke off.
	BadGateway *PageText `json:"badGateway,omitempty"`
	// Unavailable: 503, no backend could be reached.
	Unavailable *PageText `json:"unavailable,omitempty"`
	// Timeout: 504, the backend did not answer in time.
	Timeout *PageText `json:"timeout,omitempty"`
	// NoSite: 404, a host no site is set up for.
	NoSite *PageText `json:"noSite,omitempty"`
	// Welcome: 200, a listener with no site yet.
	Welcome *PageText `json:"welcome,omitempty"`
}

// Page names one of Pages.
type Page string

const (
	PageDenied      Page = "denied"
	PageNotFound    Page = "notFound"
	PageBadGateway  Page = "badGateway"
	PageUnavailable Page = "unavailable"
	PageTimeout     Page = "timeout"
	PageNoSite      Page = "noSite"
	PageWelcome     Page = "welcome"
)

// AllPages lists them in a fixed order.
var AllPages = []Page{PageDenied, PageNotFound, PageBadGateway, PageUnavailable, PageTimeout, PageNoSite, PageWelcome}

func (p *Pages) slot(k Page) **PageText {
	switch k {
	case PageDenied:
		return &p.Denied
	case PageNotFound:
		return &p.NotFound
	case PageBadGateway:
		return &p.BadGateway
	case PageUnavailable:
		return &p.Unavailable
	case PageTimeout:
		return &p.Timeout
	case PageNoSite:
		return &p.NoSite
	case PageWelcome:
		return &p.Welcome
	}
	panic("appearance: unknown page " + string(k))
}

// Set sets one page's text.
func (p *Pages) Set(k Page, t *PageText) { *p.slot(k) = t }

// DefaultPages are the built-in texts, bilingual as the block page's.
var DefaultPages = Pages{
	Denied: &PageText{
		Title:   "访问被拒绝 · Access denied",
		Message: "你所在的网络不在这个网站允许访问的范围内。如需访问，请联系网站管理员。\nYour network is not allowed to reach this site. Ask the site owner if you need access.",
	},
	NotFound: &PageText{
		Title:   "页面不存在 · Page not found",
		Message: "这个网站上没有你要找的地址，请检查链接是否正确。\nThere is nothing at this address on the site. Check that the link is right.",
	},
	BadGateway: &PageText{
		Title:   "网站暂时出错 · Bad gateway",
		Message: "网站的后端服务没有正常响应，请稍后再试。如果一直这样，请联系网站管理员。\nThe site's backend did not answer properly. Try again later, and ask the site owner if it goes on.",
	},
	Unavailable: &PageText{
		Title:   "服务暂时不可用 · Service unavailable",
		Message: "网站的后端服务暂时连不上，请稍后再试。如果一直这样，请联系网站管理员。\nThe site's backend cannot be reached for now. Try again later, and ask the site owner if it goes on.",
	},
	Timeout: &PageText{
		Title:   "网站响应超时 · Gateway timeout",
		Message: "网站的后端服务长时间没有响应，请稍后再试。\nThe site's backend took too long to answer. Try again later.",
	},
	NoSite: &PageText{
		Title: "没有找到站点 · No site here",
		Message: "这个域名还没有在网关上配置站点。\n" +
			"可能的原因：域名解析指向了这台网关，但还没有添加对应的站点；访问时用了 IP 地址或写错了域名；站点刚添加，配置还没生效。\n" +
			"解决办法：网站管理员在控制台「站点」里为这个域名添加站点，保存后几秒内生效。\n" +
			"No site is set up for this host name on the gateway. Its administrator can add one under Sites in the console.",
	},
	Welcome: &PageText{
		Title: "MXWAF 已运行 · MXWAF is running",
		Message: "网关已经正常运行，但还没有配置站点。\n" +
			"在控制台「站点」里添加第一个站点，保存后这里就会转发到你的网站，并由 WAF 保护。\n" +
			"The gateway is up and has no site yet. Add one under Sites in the console and this address will lead to it.",
	},
}

// PageText returns the text a page is shown with: what is set, the
// built-in text where it is not.
func (s Settings) PageText(k Page) PageText {
	out := **DefaultPages.slot(k)
	if s.Pages != nil {
		if set := *s.Pages.slot(k); set != nil {
			if set.Title != "" {
				out.Title = set.Title
			}
			if set.Message != "" {
				out.Message = set.Message
			}
		}
	}
	return out
}

// ShowPoweredBy says whether the footer line is shown.
func (s Settings) ShowPoweredBy() bool { return s.PoweredBy == nil || *s.PoweredBy }

// IsZero says nothing is set.
func (s Settings) IsZero() bool {
	return s.Title == "" && s.Description == "" && s.BrandColor == "" && s.SiteName == "" && s.PoweredBy == nil && s.Pages.empty()
}

func (p *Pages) empty() bool {
	if p == nil {
		return true
	}
	for _, k := range AllPages {
		if t := *p.slot(k); t != nil && (t.Title != "" || t.Message != "") {
			return false
		}
	}
	return true
}

var color = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// Refused says whether the module turns a character down in a text.
func Refused(r rune) bool { return refused(r) }

// refused are the characters the module turns down in a text: controls
// (Unicode's Cc, as Rust's char::is_control), and the formatting characters
// that reorder what follows them, which could make a page read other than
// its source.
func refused(r rune) bool {
	switch {
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return true
	case r == 0x061C, r == 0x200E, r == 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x2028, r == 0x2029:
		return true
	}
	return false
}

// text checks one setting; lines allows line breaks, which the module takes
// as an escape.
func text(field, v string, most int, lines bool) []string {
	if v == "" {
		return nil
	}
	if !utf8.ValidString(v) {
		return []string{field + " is not UTF-8"}
	}
	var out []string
	for _, r := range v {
		if r == '\n' && lines {
			continue
		}
		if refused(r) {
			out = append(out, field+" holds a control or bidirectional formatting character")
			break
		}
	}
	// The module trims ASCII blanks around a value: stored and shown must
	// be the same text.
	if strings.TrimLeft(v, " ") != v || strings.TrimRight(v, " ") != v {
		out = append(out, field+" starts or ends with a space")
	}
	if n := utf8.RuneCountInString(v); n > most {
		out = append(out, fmt.Sprintf("%s is at most %d characters, got %d", field, most, n))
	}
	return out
}

// Problems are what is wrong with s, none when the module takes it.
func (s Settings) Problems() []string {
	var out []string
	out = append(out, text("title", s.Title, MaxTitle, false)...)
	out = append(out, text("description", s.Description, MaxDescription, true)...)
	out = append(out, text("siteName", s.SiteName, MaxSiteName, false)...)
	if s.Pages != nil {
		for _, k := range AllPages {
			if t := *s.Pages.slot(k); t != nil {
				out = append(out, text("pages."+string(k)+".title", t.Title, MaxTitle, false)...)
				out = append(out, text("pages."+string(k)+".message", t.Message, MaxPageMessage, true)...)
			}
		}
	}
	if s.BrandColor != "" && !color.MatchString(s.BrandColor) {
		out = append(out, "brandColor is # and six hex digits")
	}
	return out
}

// ErrInvalid is stored settings that do not read or do not pass.
var ErrInvalid = errors.New("the appearance settings are not valid")

// Parse reads stored settings strictly: anything unknown or out of bounds
// is refused whole, never taken in part.
func Parse(data []byte) (Settings, error) {
	var s Settings
	if len(data) > maxStored {
		return s, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxStored)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("%w: not the expected JSON", ErrInvalid)
	}
	if dec.More() {
		return Settings{}, fmt.Errorf("%w: more than one JSON value", ErrInvalid)
	}
	if p := s.Problems(); len(p) > 0 {
		return Settings{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(p, "; "))
	}
	return s, nil
}

// Encode is what is stored for s: nothing for no settings.
func Encode(s Settings) []byte {
	if s.IsZero() {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

// Color is the colour the pages use.
func (s Settings) Color() string {
	if s.BrandColor == "" {
		return DefaultBrandColor
	}
	return s.BrandColor
}
