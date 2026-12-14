//! The page a browser is shown when its navigation is blocked.
//!
//! Everything else that is blocked keeps the plain-text answer: API clients
//! and gRPC callers parse what they get, and only a person reads a page. The
//! page says nothing the client sent: the request id, the time and texts from
//! the configuration, each HTML-escaped. Its one style sheet is inline and
//! allowed by its hash, so the page needs no other path and no
//! `'unsafe-inline'`.

use std::time::SystemTime;

use sha2::{Digest, Sha256};

const TEMPLATE: &str = include_str!("block_page/page.html");
const STYLE: &str = include_str!("block_page/page.css");
// Sent whole with every blocked navigation.
const _: () = assert!(TEMPLATE.len() + STYLE.len() <= 64 << 10);

/// Characters, not bytes: the texts are meant to be read, in any script.
pub(crate) const MAX_TITLE: usize = 80;
pub(crate) const MAX_MESSAGE: usize = 400;
pub(crate) const MAX_BRAND: usize = 80;

const DEFAULT_TITLE: &str = "请求已被拦截 · Request blocked";
const DEFAULT_MESSAGE: &str = "出于安全原因，这次请求没有送达网站。\nThis request was stopped for security reasons and did not reach the site.";
const DEFAULT_COLOR: &str = "#165DFF";

const BRAND_LINE: &str = r#"<footer class="mx-foot"><svg viewBox="6 0 107.5 107.5" aria-hidden="true" focusable="false"><path d="M10 26L19 26L45.75 59.4L39.4 67.3L19 41.75L19 90L10 90ZM22 49.9L37 68.6L22 87.25ZM62 61.1L84 88.5L84 90L72.2 90L55.6 69.2ZM75 26L84 26L84 90L75 90L75 41.75L36.4 90L23.8 90Z"/><path class="x" d="M73 45.75L73 59.6L63.32 59.6ZM86 26L92.5 26L92.5 32.5L86 32.5ZM94.5 21.75L101 21.75L101 28.25L94.5 28.25ZM103 17.5L109.5 17.5L109.5 24L103 24ZM86 38.75L92.5 38.75L92.5 45.25L86 45.25ZM94.5 34.5L101 34.5L101 41L94.5 41Z"/></svg><span>安全检测能力由 MXWAF 驱动 · <span lang="en">Security by MXWAF</span></span></footer>
"#;

/// The `block_page_*` settings of the filter's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) title: String,
    pub(crate) message: String,
    /// The site's name; empty leaves the line out.
    pub(crate) brand: String,
    pub(crate) brand_line: bool,
    /// `#RRGGBB`, checked.
    pub(crate) color: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            title: DEFAULT_TITLE.to_string(),
            message: DEFAULT_MESSAGE.to_string(),
            brand: String::new(),
            brand_line: true,
            color: DEFAULT_COLOR.to_string(),
        }
    }
}

/// Characters that are no text of their own: controls, and the formatting
/// characters that reorder what follows them, which could make the page
/// read other than its source.
fn refused(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// A text setting: plain text of at most `most` characters. With `escapes`,
/// `\n` is a line break and `\\` a backslash, and any other backslash is an
/// error rather than kept or dropped.
pub(crate) fn text(name: &str, value: &str, most: usize, escapes: bool) -> Result<String, String> {
    if value.chars().any(refused) {
        return Err(format!(
            "`{name}` holds a control or bidirectional formatting character"
        ));
    }
    let out = if escapes {
        let mut out = String::with_capacity(value.len());
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                _ => {
                    return Err(format!(
                        "`{name}`: a backslash is `\\n` or `\\\\`, nothing else"
                    ))
                }
            }
        }
        out
    } else {
        value.to_string()
    };
    let count = out.chars().count();
    if count > most {
        return Err(format!(
            "`{name}` is at most {most} characters, got {count}"
        ));
    }
    Ok(out)
}

/// `#RRGGBB`, nothing else: it goes into the style sheet as it is.
pub(crate) fn color(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    if bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(u8::is_ascii_hexdigit) {
        Ok(value.to_string())
    } else {
        Err(format!(
            "`block_page_color` is `#` and six hex digits, got `{value}`"
        ))
    }
}

/// How a refusal is answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Answer {
    #[default]
    Plain,
    Page,
}

/// Any `application/grpc` type, `-web` and `+json` included: no gRPC
/// client wants a page, whatever Envoy makes of the type.
fn names_grpc(headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
        .any(|(_, value)| {
            value
                .trim_ascii_start()
                .to_ascii_lowercase()
                .starts_with(b"application/grpc")
        })
}

/// The page only for a browser navigating, as the challenge tells one.
/// Guessing wrong costs a reader the page or a client the plain text, never
/// what is decided.
pub(crate) fn answer(method: &[u8], headers: &[(Vec<u8>, Vec<u8>)]) -> Answer {
    // HEAD too gets the whole page: Envoy keeps the headers of a body it
    // does not send on HEAD, and drops `content-type` with an empty body.
    if names_grpc(headers) || !crate::challenge::is_navigation(method, headers) {
        Answer::Plain
    } else {
        Answer::Page
    }
}

fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

enum Part {
    Fixed(String),
    RequestId,
    Time,
}

/// The page of one configuration: everything but the request id and the
/// time filled in once, at load.
pub(crate) struct BlockPage {
    parts: Vec<Part>,
    csp: Vec<u8>,
}

impl Default for BlockPage {
    fn default() -> Self {
        Self::new(&Settings::default())
    }
}

impl BlockPage {
    pub(crate) fn new(settings: &Settings) -> Self {
        let style = format!(":root{{--mx-brand:{}}}\n{STYLE}", settings.color);
        let csp = format!(
            "default-src 'none'; style-src 'sha256-{}'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            base64(Sha256::digest(style.as_bytes()).as_slice())
        );
        let mut parts = Vec::new();
        let mut fixed = String::with_capacity(TEMPLATE.len() + style.len());
        let mut rest = TEMPLATE;
        // One pass over the template: what a value brings in is never read
        // for placeholders.
        while let Some(at) = rest.find("{{") {
            fixed.push_str(&rest[..at]);
            let after = &rest[at + 2..];
            let Some(end) = after.find("}}") else {
                fixed.push_str(&rest[at..]);
                rest = "";
                break;
            };
            match &after[..end] {
                "STYLE" => fixed.push_str(&style),
                "TITLE" => escape(&mut fixed, &settings.title),
                "MESSAGE" => escape(&mut fixed, &settings.message),
                "BRAND" if settings.brand.is_empty() => {}
                "BRAND" => {
                    fixed.push_str("<div class=\"mx-site\">");
                    escape(&mut fixed, &settings.brand);
                    fixed.push_str("</div>\n");
                }
                "BRAND_LINE" if settings.brand_line => fixed.push_str(BRAND_LINE),
                "BRAND_LINE" => {}
                name @ ("REQUEST_ID" | "TIME") => {
                    parts.push(Part::Fixed(std::mem::take(&mut fixed)));
                    parts.push(if name == "TIME" {
                        Part::Time
                    } else {
                        Part::RequestId
                    });
                }
                // The template's own test keeps this from happening.
                _ => fixed.push_str(&rest[at..at + 2 + end + 2]),
            }
            rest = &after[end + 2..];
        }
        fixed.push_str(rest);
        parts.push(Part::Fixed(fixed));
        Self {
            parts,
            csp: csp.into_bytes(),
        }
    }

    /// The `content-security-policy` the page is sent with.
    pub(crate) fn csp(&self) -> &[u8] {
        &self.csp
    }

    pub(crate) fn render(&self, request_id: &str, now: SystemTime) -> Vec<u8> {
        let size = self
            .parts
            .iter()
            .map(|part| match part {
                Part::Fixed(text) => text.len(),
                _ => 64,
            })
            .sum();
        let mut out = String::with_capacity(size);
        for part in &self.parts {
            match part {
                Part::Fixed(text) => out.push_str(text),
                Part::RequestId if request_id.is_empty() => out.push('-'),
                Part::RequestId => escape(&mut out, request_id),
                Part::Time => escape(&mut out, &crate::events::timestamp(now)),
            }
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        list.iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    }

    fn page(settings: &Settings) -> String {
        String::from_utf8(BlockPage::new(settings).render("id-1", SystemTime::UNIX_EPOCH))
            .expect("UTF-8")
    }

    /// The text between `<style>` and `</style>`, byte for byte.
    fn inline_style(page: &str) -> &str {
        let start = page.find("<style>").expect("a style element") + "<style>".len();
        let end = page.find("</style>").expect("closed");
        &page[start..end]
    }

    #[test]
    fn the_template_has_each_placeholder_where_it_is_expected() {
        let count = |name: &str| TEMPLATE.matches(&format!("{{{{{name}}}}}")).count();
        assert_eq!(count("TITLE"), 2, "in <title> and in <h1>");
        for name in [
            "STYLE",
            "MESSAGE",
            "BRAND",
            "BRAND_LINE",
            "REQUEST_ID",
            "TIME",
        ] {
            assert_eq!(count(name), 1, "{name}");
        }
        assert_eq!(TEMPLATE.matches("{{").count(), 8, "no other placeholder");
        assert_eq!(TEMPLATE.matches("<style").count(), 1);
        assert!(!STYLE.contains('<'), "nothing that could end the element");
        // Nothing the policy would refuse.
        for forbidden in ["style=", "<script", "<img", "<link", "http:", "https:"] {
            assert!(!TEMPLATE.contains(forbidden), "{forbidden}");
            assert!(!BRAND_LINE.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn the_default_page_renders() {
        let page = page(&Settings::default());
        assert!(page.starts_with("<!doctype html>"));
        assert!(page.contains("<title>请求已被拦截 · Request blocked</title>"));
        assert!(page.contains("<h1>请求已被拦截 · Request blocked</h1>"));
        assert!(page.contains(
            "<p class=\"mx-msg\">出于安全原因，这次请求没有送达网站。\nThis request was stopped"
        ));
        assert!(page.contains("<dd>id-1</dd>"));
        assert!(page.contains("<dd>1970-01-01T00:00:00.000Z</dd>"));
        assert!(page.contains("Security by MXWAF"));
        assert!(
            !page.contains("<div class=\"mx-site\""),
            "no brand, no line"
        );
        assert!(inline_style(&page).starts_with(":root{--mx-brand:#165DFF}\n"));
        assert!(!page.contains("{{"));
    }

    #[test]
    fn a_configured_page_says_what_it_was_given() {
        let settings = Settings {
            title: "Access denied".to_string(),
            message: "One\nTwo".to_string(),
            brand: "Example Shop".to_string(),
            brand_line: false,
            color: "#00a870".to_string(),
        };
        let page = page(&settings);
        assert!(page.contains("<title>Access denied</title>"));
        assert!(page.contains("<p class=\"mx-msg\">One\nTwo</p>"));
        assert!(page.contains("<div class=\"mx-site\">Example Shop</div>"));
        assert!(!page.contains("MXWAF"));
        assert!(inline_style(&page).starts_with(":root{--mx-brand:#00a870}\n"));
    }

    #[test]
    fn every_placeholder_is_escaped_and_filled_once() {
        let nasty = "<script>alert(1)</script>\"'&{{TIME}}{{REQUEST_ID}}";
        let escaped = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;{{TIME}}{{REQUEST_ID}}";
        let settings = Settings {
            title: nasty.to_string(),
            message: nasty.to_string(),
            brand: nasty.to_string(),
            ..Settings::default()
        };
        let page =
            String::from_utf8(BlockPage::new(&settings).render("<b>\"x'&", SystemTime::UNIX_EPOCH))
                .expect("UTF-8");
        assert!(page.contains(&format!("<title>{escaped}</title>")));
        assert!(page.contains(&format!("<h1>{escaped}</h1>")));
        assert!(page.contains(&format!("<p class=\"mx-msg\">{escaped}</p>")));
        assert!(page.contains(&format!("<div class=\"mx-site\">{escaped}</div>")));
        assert!(page.contains("<dd>&lt;b&gt;&quot;x&#39;&amp;</dd>"));
        assert!(!page.contains("<script"));
        // Values are not read again: the placeholders they carry stay text.
        assert_eq!(page.matches("{{TIME}}").count(), 4);
        assert_eq!(page.matches("1970-01-01T00:00:00.000Z").count(), 1);
    }

    #[test]
    fn no_request_id_shows_a_dash() {
        let page = BlockPage::default().render("", SystemTime::UNIX_EPOCH);
        assert!(String::from_utf8(page)
            .expect("UTF-8")
            .contains("<dd>-</dd>"));
    }

    #[test]
    fn the_policy_allows_exactly_the_inline_style() {
        for color in ["#165DFF", "#abcdef"] {
            let settings = Settings {
                color: color.to_string(),
                ..Settings::default()
            };
            let built = BlockPage::new(&settings);
            let page =
                String::from_utf8(built.render("id", SystemTime::UNIX_EPOCH)).expect("UTF-8");
            let digest = Sha256::digest(inline_style(&page).as_bytes());
            let policy = String::from_utf8(built.csp().to_vec()).expect("ASCII");
            assert_eq!(
                policy,
                format!(
                    "default-src 'none'; style-src 'sha256-{}'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                    base64(digest.as_slice())
                )
            );
            assert!(!policy.contains("unsafe"));
        }
    }

    #[test]
    fn base64_is_the_standard_padded_alphabet() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xfb, 0xff, 0xbf]), "+/+/");
        // SHA-256 of the empty string, as CSP tools print it.
        assert_eq!(
            base64(Sha256::digest(b"").as_slice()),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn the_largest_page_stays_small() {
        let settings = Settings {
            title: "\"".repeat(MAX_TITLE),
            message: "'".repeat(MAX_MESSAGE),
            brand: "&".repeat(MAX_BRAND),
            brand_line: true,
            color: DEFAULT_COLOR.to_string(),
        };
        let page = BlockPage::new(&settings).render(&"a".repeat(64), SystemTime::now());
        assert!(page.len() <= 64 << 10, "{}", page.len());
    }

    #[test]
    fn only_a_browser_navigating_gets_the_page() {
        let navigate = [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ];
        assert_eq!(answer(b"GET", &headers(&navigate)), Answer::Page);
        assert_eq!(answer(b"HEAD", &headers(&navigate)), Answer::Page);
        // An older browser, by what it accepts.
        let accept = [("accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")];
        assert_eq!(answer(b"GET", &headers(&accept)), Answer::Page);
        for (method, list) in [
            // A form posted: a navigation, but not one the challenge takes.
            ("POST", &navigate[..]),
            // A script's fetch.
            (
                "GET",
                &[("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")][..],
            ),
            (
                "GET",
                &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")][..],
            ),
            (
                "GET",
                &[
                    ("accept", "text/html"),
                    ("x-requested-with", "XMLHttpRequest"),
                ][..],
            ),
            ("GET", &[("accept", "application/json")][..]),
            ("GET", &[][..]),
            // Whatever else it says, a gRPC type gets the plain answer.
            (
                "GET",
                &[
                    ("accept", "text/html"),
                    ("content-type", "application/grpc"),
                ][..],
            ),
            (
                "GET",
                &[
                    ("accept", "text/html"),
                    ("content-type", "Application/gRPC-Web+proto"),
                ][..],
            ),
            ("POST", &[("content-type", "application/grpc+proto")][..]),
        ] {
            assert_eq!(
                answer(method.as_bytes(), &headers(list)),
                Answer::Plain,
                "{method} {list:?}"
            );
        }
    }

    #[test]
    fn text_settings_are_checked() {
        assert_eq!(text("t", "Plain", 80, false), Ok("Plain".to_string()));
        assert_eq!(text("t", "拦截", 2, false), Ok("拦截".to_string()));
        assert!(
            text("t", "拦截了", 2, false).is_err(),
            "characters, not bytes"
        );
        assert_eq!(
            text("m", "a\\nb\\\\n", 400, true),
            Ok("a\nb\\n".to_string())
        );
        assert_eq!(text("t", "a\\nb", 80, false), Ok("a\\nb".to_string()));
        // Escapes count once undone.
        assert!(text("m", &"\\n".repeat(400), 400, true).is_ok());
        assert!(text("m", &"\\n".repeat(401), 400, true).is_err());
        for bad in ["a\\tb", "a\\", "\\x41"] {
            assert!(text("m", bad, 400, true).is_err(), "{bad:?}");
        }
        for bad in [
            "a\u{7f}b",
            "a\u{85}b",
            "a\tb",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{2028}b",
        ] {
            assert!(text("t", bad, 80, false).is_err(), "{bad:?}");
        }
        assert_eq!(color("#00aAfF"), Ok("#00aAfF".to_string()));
        for bad in [
            "00aaff",
            "#00aaf",
            "#00aaff0",
            "#00aafg",
            "#00aaff;",
            "red",
            "＃00aaff",
        ] {
            assert!(color(bad).is_err(), "{bad:?}");
        }
    }
}
