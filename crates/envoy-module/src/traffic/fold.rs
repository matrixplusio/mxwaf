//! Folding of the fields the requester chooses (`docs/design/traffic-stats.md`
//! section 4), before they are counted: unfolded they would swamp the top
//! tables and carry query strings into the summaries.

/// Escaped bytes of a requested or referring page.
pub(crate) const MAX_PAGE: usize = 128;
/// Path segments kept of a page.
pub(crate) const MAX_SEGMENTS: usize = 8;
/// Bytes of a host name.
pub(crate) const MAX_HOST: usize = 253;
/// Escaped bytes of a User-Agent.
pub(crate) const MAX_USER_AGENT: usize = 256;
/// What a host that is not a host name is counted as.
pub(crate) const INVALID_HOST: &str = "(invalid)";
/// The mark of a cut, as the JSON escape of U+2026: every string stays
/// printable ASCII.
const CUT: &str = "\\u2026";

/// `bytes` as the event format writes a string's inside: printable ASCII
/// as it is, quotes, backslashes and every other byte as `\u00XX`. At most
/// `most` bytes; a cut falls between escapes, never inside one. Whether
/// anything was cut.
pub(crate) fn escape(bytes: &[u8], most: usize) -> (String, bool) {
    let mut out = String::with_capacity(bytes.len().min(most));
    for &byte in bytes {
        let plain = (b' '..=b'~').contains(&byte) && byte != b'"' && byte != b'\\';
        let width = if plain { 1 } else { 6 };
        if out.len() + width > most {
            return (out, true);
        }
        if plain {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("\\u{byte:04x}"));
        }
    }
    (out, false)
}

/// `escape` that marks a cut with `…`, the mark counted within `most`.
fn escape_marked(bytes: &[u8], most: usize) -> String {
    let (whole, cut) = escape(bytes, most);
    if !cut {
        return whole;
    }
    let (mut shorter, _) = escape(bytes, most.saturating_sub(CUT.len()));
    shorter.push_str(CUT);
    shorter
}

fn all_hex(segment: &[u8]) -> bool {
    segment.iter().all(u8::is_ascii_hexdigit)
}

/// `8-4-4-4-12` hex digits.
fn looks_like_uuid(segment: &[u8]) -> bool {
    let groups: Vec<&[u8]> = segment.split(|&b| b == b'-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length && all_hex(group))
}

fn base64url(segment: &[u8]) -> bool {
    segment
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
}

/// A segment that may be a secret or a person's: an address (`@`), a JWT
/// (three base64url parts), a token mixing cases and digits, or a long run of
/// letters and digits. Summaries are kept for weeks and read with less than
/// the application's own rights, and one request is enough to put a segment
/// in a minute's top, so these never go out as they were sent.
fn secret_like(segment: &[u8]) -> bool {
    if segment.contains(&b'@') {
        return true;
    }
    let parts: Vec<&[u8]> = segment.split(|&b| b == b'.').collect();
    if parts.len() == 3 && parts.iter().all(|part| part.len() >= 8 && base64url(part)) {
        return true;
    }
    if !base64url(segment) {
        return false;
    }
    let upper = segment.iter().any(u8::is_ascii_uppercase);
    let lower = segment.iter().any(u8::is_ascii_lowercase);
    let digit = segment.iter().any(u8::is_ascii_digit);
    // A long one-case run counts only without word separators and with
    // several digits: `autumn-sale-2026-landing` is a slug, not a token.
    let digits = segment.iter().filter(|b| b.is_ascii_digit()).count();
    let words = segment.iter().any(|&b| b == b'-' || b == b'_');
    (segment.len() >= 12 && upper && lower && digit)
        || (segment.len() >= 24 && (upper || lower) && digits >= 4 && !words)
}

/// A requested or referring page: the path without what follows `?` or `#`
/// or each segment's `;`, numbers of 4 digits or more as `{n}`, ids and
/// anything that may be a secret or an address as `{id}`, at most 8 segments
/// and 128 escaped bytes.
pub(crate) fn page(path: &[u8]) -> String {
    let path = path
        .split(|&b| b == b'?' || b == b'#')
        .next()
        .unwrap_or_default();
    let mut folded: Vec<u8> = Vec::with_capacity(path.len().min(MAX_PAGE));
    let mut segments = path.split(|&b| b == b'/');
    // What comes before the first `/`: nothing for a path as proxies give it.
    let first = segments.next().unwrap_or_default();
    let mut more = false;
    let push = |segment: &[u8], folded: &mut Vec<u8>| {
        let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
        if segment.len() >= 4 && segment.iter().all(u8::is_ascii_digit) {
            folded.extend_from_slice(b"{n}");
        } else if looks_like_uuid(segment)
            || (segment.len() >= 16 && all_hex(segment))
            || secret_like(segment)
        {
            folded.extend_from_slice(b"{id}");
        } else {
            folded.extend_from_slice(segment);
        }
    };
    if !first.is_empty() {
        push(first, &mut folded);
    }
    for (kept, segment) in segments.enumerate() {
        if kept == MAX_SEGMENTS {
            more = true;
            break;
        }
        folded.push(b'/');
        push(segment, &mut folded);
    }
    if folded.is_empty() {
        folded.push(b'/');
    }
    if more {
        let mut out = escape_marked(&folded, MAX_PAGE.saturating_sub(CUT.len() + 1));
        if !out.ends_with(CUT) {
            out.push('/');
            out.push_str(CUT);
        }
        return out;
    }
    escape_marked(&folded, MAX_PAGE)
}

/// A host: lower case, without its port, at most 253 bytes; anything that is
/// not a host name, an IPv4 address or a bracketed IPv6 address counts as
/// `(invalid)`.
pub(crate) fn host(raw: &[u8]) -> String {
    let lower = raw.to_ascii_lowercase();
    let name: &[u8] = if lower.first() == Some(&b'[') {
        match lower.iter().position(|&b| b == b']') {
            Some(end) => {
                let rest = &lower[end + 1..];
                let port_ok = rest.is_empty()
                    || (rest[0] == b':' && rest[1..].iter().all(u8::is_ascii_digit));
                let inner = std::str::from_utf8(&lower[1..end]).unwrap_or_default();
                if !port_ok || inner.parse::<std::net::Ipv6Addr>().is_err() {
                    return INVALID_HOST.to_string();
                }
                &lower[..=end]
            }
            None => return INVALID_HOST.to_string(),
        }
    } else {
        match lower.iter().rposition(|&b| b == b':') {
            Some(colon) if lower[colon + 1..].iter().all(u8::is_ascii_digit) => &lower[..colon],
            Some(_) => return INVALID_HOST.to_string(),
            None => &lower,
        }
    };
    if name.first() == Some(&b'[') {
        return String::from_utf8_lossy(name).into_owned();
    }
    let name = name.strip_suffix(b".").unwrap_or(name);
    let valid = !name.is_empty()
        && name.len() <= MAX_HOST
        && name.split(|&b| b == b'.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
        });
    if valid {
        // Only ASCII letters, digits, `-`, `_` and `.` are left.
        String::from_utf8_lossy(name).into_owned()
    } else {
        INVALID_HOST.to_string()
    }
}

/// A `Referer` of the http or https scheme, as its folded host and page;
/// `None` for anything else, which is not counted as a referrer.
pub(crate) fn referer(raw: &[u8]) -> Option<(String, String)> {
    let lower_scheme: Vec<u8> = raw.iter().take(8).map(u8::to_ascii_lowercase).collect();
    let rest = if lower_scheme.starts_with(b"https://") {
        &raw[8..]
    } else if lower_scheme.starts_with(b"http://") {
        &raw[7..]
    } else {
        return None;
    };
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    // Userinfo is credentials and never part of the host.
    let authority = authority.rsplit(|&b| b == b'@').next().unwrap_or_default();
    let path = &rest[end..];
    let path = if path.first() == Some(&b'/') {
        path
    } else {
        b"/".as_slice()
    };
    Some((host(authority), page(path)))
}

/// A User-Agent, cut to its bound.
pub(crate) fn user_agent(raw: &[u8]) -> String {
    escape(raw, MAX_USER_AGENT).0
}

/// The /24 or /48 a source belongs to, for regions.
pub(crate) fn network(address: std::net::IpAddr) -> String {
    match address.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        std::net::IpAddr::V6(v6) => {
            let mut segments = v6.segments();
            for segment in &mut segments[3..] {
                *segment = 0;
            }
            format!("{}/48", std::net::Ipv6Addr::from(segments))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_lose_what_may_be_a_secret_or_an_address() {
        assert_eq!(
            page(b"/password/reset/Zx8Qm2LpT9vR4kWb7nYc"),
            "/password/reset/{id}"
        );
        assert_eq!(page(b"/u/alice.smith@example.com/orders"), "/u/{id}/orders");
        assert_eq!(
            page(b"/api/session/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"),
            "/api/session/{id}"
        );
        assert_eq!(page(b"/dl/abcd1234efgh5678ijkl9012"), "/dl/{id}");
        // Words, slugs and file names stay: they are what the table is for.
        assert_eq!(
            page(b"/promo/autumn-sale-2026-landing"),
            "/promo/autumn-sale-2026-landing"
        );
        assert_eq!(page(b"/static/app.min.js"), "/static/app.min.js");
        assert_eq!(page(b"/api/v2/OrderHistory"), "/api/v2/OrderHistory");
        assert_eq!(page(b"/docs/getting-started"), "/docs/getting-started");
    }

    #[test]
    fn pages_lose_queries_parameters_numbers_and_ids() {
        assert_eq!(page(b"/products/12345?ref=mail"), "/products/{n}");
        assert_eq!(page(b"/a/123/b#top"), "/a/123/b");
        assert_eq!(page(b"/cart;jsessionid=abc/view"), "/cart/view");
        assert_eq!(
            page(b"/u/3f2c4e1a-7b3d-4c60-9f2c-4e1a7b3d5c60/x"),
            "/u/{id}/x"
        );
        assert_eq!(page(b"/t/0123456789abcdef0123"), "/t/{id}");
        assert_eq!(page(b"/t/0123456789abcde"), "/t/0123456789abcde");
        assert_eq!(page(b""), "/");
        assert_eq!(page(b"/"), "/");
        assert_eq!(page(b"/dir/"), "/dir/");
        assert_eq!(page(b"*"), "*");
    }

    #[test]
    fn pages_keep_eight_segments_and_128_escaped_bytes() {
        assert_eq!(page(b"/1/2/3/4/5/6/7/8/9/10"), "/1/2/3/4/5/6/7/8/\\u2026");
        let long = format!("/{}", "z".repeat(300));
        let folded = page(long.as_bytes());
        assert!(folded.len() <= MAX_PAGE, "{}", folded.len());
        assert!(folded.ends_with("\\u2026"));
        // Escapes count, and a cut never splits one.
        let wide = format!("/{}", "\u{e9}".repeat(40));
        let folded = page(wide.as_bytes());
        assert!(folded.len() <= MAX_PAGE);
        let body = folded.strip_suffix("\\u2026").expect("cut");
        assert_eq!((body.len() - 1) % 6, 0, "{folded}");
        assert!(folded.bytes().all(|b| (b' '..=b'~').contains(&b)));
    }

    #[test]
    fn strings_stay_printable_and_quoted_safely() {
        assert_eq!(escape(b"a\"b\\c\n", 64).0, "a\\u0022b\\u005cc\\u000a");
        assert_eq!(escape(b"abc", 2), ("ab".to_string(), true));
        assert_eq!(escape(b"a\n", 6), ("a".to_string(), true));
    }

    #[test]
    fn hosts_are_lower_case_without_port() {
        assert_eq!(host(b"Shop.Example:8443"), "shop.example");
        assert_eq!(host(b"shop.example."), "shop.example");
        assert_eq!(host(b"203.0.113.7:80"), "203.0.113.7");
        assert_eq!(host(b"[2001:DB8::1]:443"), "[2001:db8::1]");
        assert_eq!(host(b"user@shop.example"), INVALID_HOST);
        assert_eq!(host(b"sh op"), INVALID_HOST);
        assert_eq!(host(b""), INVALID_HOST);
        assert_eq!(host(b"[nonsense]"), INVALID_HOST);
        assert_eq!(
            host(format!("{}.example", "a".repeat(250)).as_bytes()),
            INVALID_HOST
        );
        assert_eq!(host("\u{e9}.example".as_bytes()), INVALID_HOST);
    }

    #[test]
    fn referers_are_http_only() {
        assert_eq!(
            referer(b"HTTPS://News.Example:443/a/2026/story?utm=1"),
            Some(("news.example".to_string(), "/a/{n}/story".to_string()))
        );
        assert_eq!(
            referer(b"http://u:p@news.example"),
            Some(("news.example".to_string(), "/".to_string()))
        );
        assert_eq!(referer(b"android-app://com.example"), None);
        assert_eq!(referer(b"/relative"), None);
    }

    #[test]
    fn networks_are_24_and_48() {
        let v4: std::net::IpAddr = "203.0.113.77".parse().expect("address");
        let v6: std::net::IpAddr = "2001:db8:1:2::9".parse().expect("address");
        let mapped: std::net::IpAddr = "::ffff:198.51.100.9".parse().expect("address");
        assert_eq!(network(v4), "203.0.113.0/24");
        assert_eq!(network(v6), "2001:db8:1::/48");
        assert_eq!(network(mapped), "198.51.100.0/24");
    }

    #[test]
    fn user_agents_are_bounded_after_escaping() {
        let ua = user_agent(&[0xff; 100]);
        assert!(ua.len() <= MAX_USER_AGENT);
        assert_eq!(ua.len() % 6, 0);
    }
}
