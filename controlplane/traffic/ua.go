package traffic

import "strings"

// ParseUA names the system and browser of a User-Agent by plain matching of
// common products, with no rule file and no dependency
// (docs/design/traffic-stats.md, section 13). It is an estimate, as the UA
// is whatever the client says; what it does not know is "Other". Matching is
// substring search on a string of at most a few hundred bytes, linear in it.
func ParseUA(ua string) (os, browser string) {
	l := strings.ToLower(ua)
	has := func(s ...string) bool {
		for _, x := range s {
			if strings.Contains(l, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("bot", "spider", "crawl", "slurp"):
		return "Bot", "Bot"
	case has("harmonyos"):
		os = "HarmonyOS"
	case has("iphone", "ipad", "ipod"):
		os = "iOS"
	case has("android"):
		os = "Android"
	case has("cros "):
		os = "ChromeOS"
	case has("windows"):
		os = "Windows"
	case has("mac os x", "macintosh"):
		os = "macOS"
	case has("linux"):
		os = "Linux"
	default:
		os = "Other"
	}
	switch {
	case has("micromessenger"):
		browser = "WeChat"
	case has("edg/", "edge/", "edga/", "edgios/"):
		browser = "Edge"
	case has("opr/", "opera"):
		browser = "Opera"
	case has("samsungbrowser"):
		browser = "Samsung Internet"
	case has("ucbrowser"):
		browser = "UC Browser"
	case has("qqbrowser"):
		browser = "QQ Browser"
	case has("firefox/", "fxios/"):
		browser = "Firefox"
	case has("chrome/", "crios/", "chromium/"):
		browser = "Chrome"
	case has("safari/") && has("version/"):
		browser = "Safari"
	case has("curl/"):
		browser = "curl"
	case has("python-requests", "python-urllib", "go-http-client", "okhttp", "java/", "wget/"):
		browser = "Library"
	default:
		browser = "Other"
	}
	return os, browser
}
