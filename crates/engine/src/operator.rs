//! Operators: the test a rule applies to each value.
//!
//! The injection detectors are not here yet; a rule that uses an operator
//! missing from this module is reported at load time and does not run.

use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};

use crate::template::Template;

#[derive(Debug, Clone)]
pub(crate) enum Op {
    Eq(Template),
    Ge(Template),
    Gt(Template),
    Le(Template),
    Lt(Template),
    StrEq(Template),
    Contains(Template),
    BeginsWith(Template),
    EndsWith(Template),
    /// The value occurs somewhere in the argument (the reverse of `Contains`).
    Within(Template),
    Rx(Regex),
    /// Any of the phrases occurs in the value, ignoring ASCII case.
    Pm(AhoCorasick),
    IpMatch(Vec<Network>),
    /// The value is SQL injection in some quoting context (libinjection).
    DetectSqli,
    /// The value is an XSS attempt in some HTML context (libinjection).
    DetectXss,
    /// Matches when a byte outside the allowed set is present.
    ValidateByteRange(Box<[bool; 256]>),
    /// Matches when a `%` is not followed by two hex digits.
    ValidateUrlEncoding,
    /// Matches when the value is not valid UTF-8.
    ValidateUtf8Encoding,
    UnconditionalMatch,
    NoMatch,
}

impl Op {
    /// The macro text the operator compares with, if it takes one. Every
    /// operator is named, so that a new one must be decided on here.
    pub(crate) fn template(&self) -> Option<&Template> {
        match self {
            Op::Eq(t)
            | Op::Ge(t)
            | Op::Gt(t)
            | Op::Le(t)
            | Op::Lt(t)
            | Op::StrEq(t)
            | Op::Contains(t)
            | Op::BeginsWith(t)
            | Op::EndsWith(t)
            | Op::Within(t) => Some(t),
            Op::Rx(_)
            | Op::Pm(_)
            | Op::IpMatch(_)
            | Op::DetectSqli
            | Op::DetectXss
            | Op::ValidateByteRange(_)
            | Op::ValidateUrlEncoding
            | Op::ValidateUtf8Encoding
            | Op::UnconditionalMatch
            | Op::NoMatch => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Operator {
    pub(crate) op: Op,
    pub(crate) negated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match prefix {
            None => width,
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse().ok().filter(|&p| p <= width)?
            }
            Some(_) => return None,
        };
        // Addresses are compared as IPv4 whenever they are IPv4-mapped, so a
        // network written in the mapped form has to be stored the same way.
        // One that covers more than the mapped range cannot be expressed.
        match address {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => Some(Self {
                    address: IpAddr::V4(v4),
                    prefix: prefix - 96,
                }),
                Some(_) => None,
                None => Some(Self { address, prefix }),
            },
            IpAddr::V4(_) => Some(Self { address, prefix }),
        }
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        // Bits that differ, shifted so that only the network part remains.
        match (self.address, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let differing = u32::from(net) ^ u32::from(ip);
                differing
                    .checked_shr(32 - u32::from(self.prefix))
                    .unwrap_or(0)
                    == 0
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let differing = u128::from(net) ^ u128::from(ip);
                differing
                    .checked_shr(128 - u32::from(self.prefix))
                    .unwrap_or(0)
                    == 0
            }
            _ => false,
        }
    }
}

/// C `atoi` semantics, saturating: leading blanks, an optional sign, then
/// digits; anything else counts as zero. Rules compare counters and lengths
/// this way, and a non-numeric value must not make the comparison vanish.
pub(crate) fn to_number(text: &[u8]) -> i64 {
    let mut bytes = text
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .peekable();
    let negative = match bytes.peek() {
        Some(b'-') => {
            bytes.next();
            true
        }
        Some(b'+') => {
            bytes.next();
            false
        }
        _ => false,
    };
    let mut value: i64 = 0;
    for byte in bytes.take_while(u8::is_ascii_digit) {
        let digit = i64::from(byte - b'0');
        value = if negative {
            value.saturating_mul(10).saturating_sub(digit)
        } else {
            value.saturating_mul(10).saturating_add(digit)
        };
    }
    value
}

/// Compiles a pattern the way rules expect it to behave.
///
/// Rules are written for PCRE in byte mode. The compiler used here reads most
/// of that syntax the same way, but not all of it, and a pattern that
/// compiles with a different meaning is worse than one that fails: so
/// everything known to differ is refused up front (see [`divergence`]).
///
/// Byte mode: `.` and classes match bytes, not characters, since values are
/// bytes and an attacker is free to send invalid UTF-8. `.` matches a line
/// break.
///
/// What `^` and `$` mean is chosen per use, by [`Anchors`], so that a line
/// break in the value can only ever make a rule inspect more.
///
/// The engine behind this runs in time linear in the input, so a pattern
/// cannot be stalled by a crafted value. The price is that look-around and
/// back-references do not exist; a pattern that needs them fails to compile
/// and the rule is reported instead of run.
pub(crate) fn compile_regex(
    pattern: &str,
    case_insensitive: bool,
    anchors: Anchors,
) -> Result<Regex, String> {
    if let Some(construct) = divergence(pattern) {
        return Err(format!("pattern is not supported: {construct}"));
    }
    RegexBuilder::new(&single_byte_escapes(pattern))
        .unicode(false)
        .dot_matches_new_line(true)
        .multi_line(anchors == Anchors::Lines)
        // A line may end in CR LF as well as in LF.
        .crlf(anchors == Anchors::Lines)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|error| {
            // The full message repeats the pattern over several lines.
            let text = error.to_string();
            let reason = text.lines().last().unwrap_or_default().trim();
            format!("pattern is not supported: {reason}")
        })
}

/// Where `^` and `$` hold.
///
/// Implementations compile patterns with different flags (recalled, not
/// checked against their sources), and either reading can be used against
/// the other kind of rule: with line-wise anchors `!@rx ^[a-z]+$` accepts any
/// value that has one clean line, and with end-only anchors `@rx \.php$`
/// misses `shell.php` followed by a line break. So each use gets the reading
/// under which an added line break cannot reduce what is inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Anchors {
    /// At every line break as well as at the ends. For a match that means
    /// "found something": a detecting `@rx`, a selector naming what to inspect.
    Lines,
    /// Only at the two ends of the value. For a match that means "this is
    /// fine": a negated `@rx`, a selector naming what to leave out.
    Ends,
}

/// The first construct in `pattern` that PCRE and the compiler used here
/// both accept but read differently, if any.
///
/// The list comes from running both on the same inputs. It errs towards
/// refusing: a refused pattern shows up in the load report, a misread one
/// does not show up anywhere.
fn divergence(pattern: &str) -> Option<&'static str> {
    let bytes = pattern.as_bytes();
    if !pattern.is_ascii() {
        // A quantifier after such a character would apply to all of its
        // bytes here and to the last byte only in PCRE.
        return Some("non-ASCII character; write the bytes as \\xHH");
    }
    let mut in_class = false;
    let mut i = 0;
    while i < bytes.len() {
        let next = bytes.get(i + 1).copied();
        match bytes[i] {
            b'\\' => {
                match next {
                    Some(b'<' | b'>') => {
                        return Some("`\\<` or `\\>` (a word boundary here, a literal in PCRE)")
                    }
                    Some(b'v') => return Some("`\\v` (one character here, a class in PCRE)"),
                    Some(b'b' | b'B') if bytes.get(i + 2) == Some(&b'{') => {
                        return Some("`\\b{…}`");
                    }
                    Some(b'x') if bytes.get(i + 2) == Some(&b'{') => {
                        let digits = pattern[i + 3..].split('}').next().unwrap_or_default();
                        let value = u32::from_str_radix(digits, 16).ok();
                        if value.is_none_or(|value| value > 0xff) {
                            return Some("`\\x{…}` above one byte");
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            b'[' if !in_class => {
                in_class = true;
                // A `]` right after the opening (or after `^`) is a literal.
                let mut first = i + 1;
                if bytes.get(first) == Some(&b'^') {
                    first += 1;
                }
                if bytes.get(first) == Some(&b']') {
                    if bytes.get(first + 1) == Some(&b'-') {
                        return Some("a range starting at `]` (three literals here)");
                    }
                    i = first;
                }
            }
            b'[' if next == Some(b':') => {
                // A POSIX class such as `[:alpha:]`: skip to its end.
                if let Some(end) = pattern[i..].find(":]") {
                    i += end + 1;
                }
            }
            b'[' => return Some("`[` inside a character class (a nested class here)"),
            b']' if in_class => in_class = false,
            b'&' | b'-' | b'~' if in_class && next == Some(bytes[i]) => {
                return Some("`&&`, `--` or `~~` inside a character class (a set operation here)");
            }
            b'+' | b'*' | b'?' | b'}' if !in_class && next == Some(b'+') => {
                return Some("possessive quantifier");
            }
            b'(' if !in_class && next == Some(b'?') => {
                let flags = &pattern[i + 2..];
                let end = flags
                    .find(|c: char| !(c.is_ascii_alphabetic() || c == '-'))
                    .unwrap_or(flags.len());
                let is_flag_group = matches!(flags[end..].chars().next(), Some(')' | ':'));
                if is_flag_group && flags[..end].chars().any(|c| !"imsU-".contains(c)) {
                    return Some("inline flag other than i, m, s, U");
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Rewrites `\x{H…}` as `\xHH` when it denotes one byte.
///
/// Rules write a single byte either way. The pattern compiler reads the
/// braced form as a code point: outside a class it would match the UTF-8
/// encoding of that code point instead of the byte. Values above one byte
/// have already been refused.
fn single_byte_escapes(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let byte = tail
            .strip_prefix("\\x{")
            .and_then(|after| after.split_once('}'))
            .and_then(|(digits, _)| Some((digits.len(), u8::from_str_radix(digits, 16).ok()?)))
            .filter(|_| !tail[3..].starts_with(['+', '-']));
        if let Some((length, byte)) = byte {
            out.push_str(&format!("\\x{byte:02x}"));
            rest = &tail[length + 4..];
        } else {
            // Copy the backslash together with what it escapes, so that an
            // escaped backslash is not taken for the start of an escape.
            let length = 1 + tail[1..].chars().next().map_or(0, char::len_utf8);
            out.push_str(&tail[..length]);
            rest = &tail[length..];
        }
    }
    out.push_str(rest);
    out
}

/// The ported detector, plus one deliberate addition.
///
/// The original stops reading attributes at a 0xFF byte on platforms where C
/// `char` is signed, so `<a \xff onclick=…>` goes unseen there, and is seen
/// on platforms where it is unsigned. The port reproduces the signed
/// behaviour, which is what its conformance tests are checked against. A
/// browser does not stop at that byte, so the value is tested again with it
/// read as a blank (where it stands between attributes) and as an ordinary
/// character (where it stands inside an attribute's value, and a blank
/// would swallow the attribute after it): the result can only gain
/// detections.
pub(crate) fn detect_xss(value: &[u8]) -> bool {
    if crate::xss::detect(value) {
        return true;
    }
    if !value.contains(&0xff) {
        return false;
    }
    b" x".iter().any(|&stand_in| {
        let replaced: Vec<u8> = value
            .iter()
            .map(|&b| if b == 0xff { stand_in } else { b })
            .collect();
        crate::xss::detect(&replaced)
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn byte_range(argument: &str) -> Result<Box<[bool; 256]>, String> {
    let mut allowed = Box::new([false; 256]);
    for part in argument.split(',') {
        let part = part.trim_matches(|c| c == ' ' || c == '\t');
        let number = |text: &str| -> Option<usize> {
            (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
                .filter(|&n: &usize| n <= 255)
        };
        let (first, last) = match part.split_once('-') {
            Some((first, last)) => (number(first), number(last)),
            None => (number(part), number(part)),
        };
        match (first, last) {
            (Some(first), Some(last)) if first <= last => {
                allowed[first..=last]
                    .iter_mut()
                    .for_each(|slot| *slot = true);
            }
            _ => return Err(format!("invalid byte range `{part}`")),
        }
    }
    Ok(allowed)
}

/// Phrases for `@pm`, matched without regard to ASCII case.
///
/// One automaton for the whole list: matching takes one pass over the value
/// however many phrases there are. Searching phrase by phrase made a single
/// megabyte value cost seconds against the larger lists.
fn phrases<'a>(items: impl Iterator<Item = &'a [u8]>) -> Result<AhoCorasick, String> {
    let phrases: Vec<&[u8]> = items.filter(|item| !item.is_empty()).collect();
    if phrases.is_empty() {
        // An empty list would never match and never say why.
        return Err("no phrases to match".to_string());
    }
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(phrases)
        .map_err(|error| format!("phrase list cannot be built: {error}"))
}

impl Op {
    /// Builds the operator `name` with `argument`; `negated` says whether the
    /// rule uses it as `!@name`. `data` supplies the content
    /// of a data file by name, for the operators that read their list from one.
    pub(crate) fn compile(
        name: &str,
        argument: &str,
        negated: bool,
        data: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let template = || Template::parse(argument);
        Ok(match name.to_ascii_lowercase().as_str() {
            "rx" => {
                let anchors = if negated {
                    Anchors::Ends
                } else {
                    Anchors::Lines
                };
                Op::Rx(compile_regex(argument, false, anchors)?)
            }
            "eq" => Op::Eq(template()?),
            "ge" => Op::Ge(template()?),
            "gt" => Op::Gt(template()?),
            "le" => Op::Le(template()?),
            "lt" => Op::Lt(template()?),
            "streq" => Op::StrEq(template()?),
            "contains" => Op::Contains(template()?),
            "beginswith" => Op::BeginsWith(template()?),
            "endswith" => Op::EndsWith(template()?),
            "within" => Op::Within(template()?),
            "pm" => Op::Pm(phrases(
                argument.as_bytes().split(|&b| b == b' ' || b == b'\t'),
            )?),
            "pmfromfile" | "pmf" => {
                let content = data(argument)
                    .ok_or_else(|| format!("data file `{argument}` was not supplied"))?;
                let lines = content.split(|&b| b == b'\n').map(|line| {
                    let line = line.trim_ascii();
                    if line.starts_with(b"#") {
                        &[][..]
                    } else {
                        line
                    }
                });
                Op::Pm(phrases(lines).map_err(|e| format!("data file `{argument}`: {e}"))?)
            }
            "ipmatch" => {
                let networks: Option<Vec<Network>> = argument
                    .split(',')
                    .map(|part| Network::parse(part.trim_matches(|c| c == ' ' || c == '\t')))
                    .collect();
                Op::IpMatch(networks.ok_or_else(|| format!("invalid address list `{argument}`"))?)
            }
            "detectsqli" => Op::DetectSqli,
            "detectxss" => Op::DetectXss,
            "validatebyterange" => Op::ValidateByteRange(byte_range(argument)?),
            "validateurlencoding" => Op::ValidateUrlEncoding,
            "validateutf8encoding" => Op::ValidateUtf8Encoding,
            "unconditionalmatch" => Op::UnconditionalMatch,
            "nomatch" => Op::NoMatch,
            _ => return Err(format!("operator `@{name}` is not implemented")),
        })
    }

    fn matches(&self, value: &[u8], expand: &mut dyn FnMut(&Template) -> Vec<u8>) -> bool {
        match self {
            Op::Rx(pattern) => pattern.is_match(value),
            Op::Eq(t) => to_number(value) == to_number(&expand(t)),
            Op::Ge(t) => to_number(value) >= to_number(&expand(t)),
            Op::Gt(t) => to_number(value) > to_number(&expand(t)),
            Op::Le(t) => to_number(value) <= to_number(&expand(t)),
            Op::Lt(t) => to_number(value) < to_number(&expand(t)),
            Op::StrEq(t) => value == expand(t).as_slice(),
            Op::Contains(t) => find(value, &expand(t)),
            Op::BeginsWith(t) => value.starts_with(&expand(t)),
            Op::EndsWith(t) => value.ends_with(&expand(t)),
            Op::Within(t) => find(&expand(t), value),
            Op::Pm(phrases) => phrases.is_match(value),
            Op::IpMatch(networks) => std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse::<IpAddr>().ok())
                // A dual-stack listener reports an IPv4 client as
                // `::ffff:a.b.c.d`; an IPv4 network has to match it.
                .map(|ip| match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
                    IpAddr::V4(_) => ip,
                })
                .is_some_and(|ip| networks.iter().any(|network| network.contains(ip))),
            Op::DetectSqli => crate::sqli::detect_shared(value).is_some(),
            Op::DetectXss => detect_xss(value),
            Op::ValidateByteRange(allowed) => value.iter().any(|&b| !allowed[usize::from(b)]),
            Op::ValidateUrlEncoding => value.iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && !(value.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                        && value.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            }),
            Op::ValidateUtf8Encoding => std::str::from_utf8(value).is_err(),
            Op::UnconditionalMatch => true,
            Op::NoMatch => false,
        }
    }
}

impl Operator {
    pub(crate) fn matches(
        &self,
        value: &[u8],
        expand: &mut dyn FnMut(&Template) -> Vec<u8>,
    ) -> bool {
        self.op.matches(value, expand) != self.negated
    }

    /// What the operator captured in `value`: for a pattern, the whole match
    /// and then groups 1 to 9 (a group that did not take part is empty); for
    /// a phrase list, the phrase as it appears in the value. Nothing for
    /// other operators, and nothing when negated, since a negated operator
    /// matches precisely when there is nothing to capture.
    pub(crate) fn captures(&self, value: &[u8]) -> Vec<Vec<u8>> {
        if self.negated {
            return Vec::new();
        }
        match &self.op {
            Op::Rx(pattern) => pattern.captures(value).map_or_else(Vec::new, |found| {
                found
                    .iter()
                    .take(10)
                    .map(|group| group.map(|m| m.as_bytes().to_vec()).unwrap_or_default())
                    .collect()
            }),
            // What the reference implementations capture: the fingerprint.
            Op::DetectSqli => crate::sqli::detect_shared(value)
                .map(|fingerprint| fingerprint.as_bytes().to_vec())
                .into_iter()
                .collect(),
            Op::Pm(phrases) => phrases
                .find(value)
                .map(|found| value[found.start()..found.end()].to_vec())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(name: &str, argument: &str) -> Op {
        Op::compile(name, argument, false, &|_| None).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn hit(name: &str, argument: &str, value: &[u8]) -> bool {
        // No macros in these tests: a literal expands to itself.
        op(name, argument).matches(value, &mut |_| argument.as_bytes().to_vec())
    }

    #[test]
    fn numbers_follow_atoi() {
        assert_eq!(to_number(b"42"), 42);
        assert_eq!(to_number(b"  -7abc"), -7);
        assert_eq!(to_number(b"+3"), 3);
        assert_eq!(to_number(b""), 0);
        assert_eq!(to_number(b"abc"), 0);
        assert_eq!(to_number(b"1.9"), 1);
        assert_eq!(to_number(b"99999999999999999999999"), i64::MAX);
        assert_eq!(to_number(b"-99999999999999999999999"), i64::MIN);
    }

    #[test]
    fn numeric_comparisons() {
        assert!(hit("eq", "0", b"0"));
        assert!(hit("eq", "0", b"none"));
        assert!(!hit("eq", "0", b"1"));
        assert!(hit("ge", "5", b"5") && hit("ge", "5", b"6") && !hit("ge", "5", b"4"));
        assert!(hit("gt", "5", b"6") && !hit("gt", "5", b"5"));
        assert!(hit("le", "5", b"5") && !hit("le", "5", b"6"));
        assert!(hit("lt", "5", b"4") && !hit("lt", "5", b"5"));
    }

    #[test]
    fn string_comparisons_are_exact_about_case_and_bytes() {
        assert!(hit("streq", "GET", b"GET") && !hit("streq", "GET", b"get"));
        assert!(hit("contains", "..", b"/a/../b") && !hit("contains", "..", b"/a/b"));
        assert!(
            hit("beginsWith", "/admin", b"/admin/x") && !hit("beginsWith", "/admin", b"/Admin")
        );
        assert!(hit("endsWith", ".php", b"x.php") && !hit("endsWith", ".php", b"x.php5"));
        assert!(hit("within", "GET HEAD POST", b"HEAD") && !hit("within", "GET HEAD POST", b"PUT"));
        assert!(hit("contains", "\0", b"a\0b"));
    }

    #[test]
    fn phrase_matching_ignores_case() {
        assert!(hit("pm", "nikto sqlmap", b"Mozilla SQLMap/1.0"));
        assert!(!hit("pm", "nikto sqlmap", b"Mozilla/5.0"));
        assert!(Op::compile("pm", "  ", false, &|_| None).is_err());
    }

    #[test]
    fn phrases_from_a_data_file() {
        let data = |name: &str| {
            (name == "scanners.data").then(|| b"# comment\r\n\r\nNikto\r\n  sql map \n".to_vec())
        };
        let op = Op::compile("pmFromFile", "scanners.data", false, &data).unwrap();
        let mut expand = |_: &Template| Vec::new();
        assert!(op.matches(b"x nikto x", &mut expand));
        assert!(op.matches(b"SQL MAP", &mut expand));
        assert!(!op.matches(b"# comment", &mut expand));
        assert!(!op.matches(b"sqlmap", &mut expand));
        // A missing or empty list must not load as "never matches".
        assert!(Op::compile("pmFromFile", "other.data", false, &data).is_err());
        assert!(Op::compile("pmFromFile", "x", false, &|_| Some(b"# only\n\n".to_vec())).is_err());
    }

    #[test]
    fn address_matching() {
        let list = "192.0.2.0/24, 203.0.113.7,2001:db8::/32";
        assert!(hit("ipMatch", list, b"192.0.2.255"));
        assert!(hit("ipMatch", list, b"203.0.113.7"));
        assert!(hit("ipMatch", list, b"2001:db8:1::1"));
        assert!(hit("ipMatch", list, b"::ffff:203.0.113.7"));
        // A network written in the mapped form matches both spellings.
        assert!(hit("ipMatch", "::ffff:203.0.113.0/120", b"203.0.113.9"));
        assert!(hit("ipMatch", "::ffff:203.0.113.7", b"::ffff:203.0.113.7"));
        assert!(!hit("ipMatch", "::ffff:203.0.113.0/120", b"198.51.100.9"));
        assert!(Op::compile("ipMatch", "::ffff:0.0.0.0/64", false, &|_| None).is_err());
        assert!(!hit("ipMatch", list, b"::ffff:203.0.113.8"));
        assert!(!hit("ipMatch", list, b"198.51.100.1"));
        assert!(!hit("ipMatch", list, b"203.0.113.8"));
        assert!(!hit("ipMatch", list, b"2001:db9::1"));
        assert!(!hit("ipMatch", list, b"not an address"));
        assert!(hit("ipMatch", "0.0.0.0/0", b"203.0.113.9"));
        assert!(!hit("ipMatch", "0.0.0.0/0", b"::1"));
        for bad in [
            "",
            "192.0.2.0/33",
            "192.0.2.0/",
            "192.0.2.0/-1",
            "host",
            "::/129",
            "1.2.3.4,",
        ] {
            assert!(
                Op::compile("ipMatch", bad, false, &|_| None).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn byte_ranges() {
        assert!(!hit("validateByteRange", "32-126", b"plain text"));
        assert!(hit("validateByteRange", "32-126", b"tab\there"));
        assert!(hit("validateByteRange", "1-255", b"nul\0"));
        assert!(!hit(
            "validateByteRange",
            "9,10,13,32-126,128-255",
            b"a\tb\r\n\xff"
        ));
        for bad in ["", "300", "5-1", "a-b", "1-", "1,,2", "-1"] {
            assert!(
                Op::compile("validateByteRange", bad, false, &|_| None).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn encoding_validation() {
        assert!(!hit("validateUrlEncoding", "", b"a%20b%Ff"));
        assert!(hit("validateUrlEncoding", "", b"100%"));
        assert!(hit("validateUrlEncoding", "", b"%2"));
        assert!(hit("validateUrlEncoding", "", b"%zz"));
        assert!(!hit("validateUtf8Encoding", "", "h\u{e9}llo".as_bytes()));
        assert!(hit("validateUtf8Encoding", "", b"\xc0\xaf"));
        assert!(hit("validateUtf8Encoding", "", b"\xff"));
    }

    #[test]
    fn negation_and_the_constant_operators() {
        let mut expand = |_: &Template| Vec::new();
        let never = Operator {
            op: op("noMatch", ""),
            negated: false,
        };
        let always = Operator {
            op: op("unconditionalMatch", ""),
            negated: false,
        };
        let negated = Operator {
            op: op("streq", "GET"),
            negated: true,
        };
        assert!(!never.matches(b"x", &mut expand));
        assert!(always.matches(b"", &mut expand));
        assert!(negated.matches(b"POST", &mut |_| b"GET".to_vec()));
        assert!(!negated.matches(b"GET", &mut |_| b"GET".to_vec()));
    }

    #[test]
    fn braced_single_byte_escapes_are_rewritten_and_nothing_else_is() {
        for (pattern, expected) in [
            (r"\x{bc}[^>\x{be}]", r"\xbc[^>\xbe]"),
            (r"\x{a}\x{0A}", r"\x0a\x0a"),
            (r"\x{00bc}\x{0bc}", r"\xbc\xbc"),
            // An escaped backslash followed by literal text, not an escape.
            (r"\\x{bc}", r"\\x{bc}"),
            (r"\\\x{bc}", r"\\\xbc"),
            (r"plain \d+ \xff", r"plain \d+ \xff"),
            ("trailing\\", "trailing\\"),
        ] {
            assert_eq!(single_byte_escapes(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn patterns_that_would_be_read_differently_are_refused() {
        for pattern in [
            // Possessive quantifiers: a repeated repetition here.
            r"a++",
            r"a*+b",
            r"a?+",
            r"a{2}+",
            r"(?:ab)++",
            // Word boundaries here, literals in PCRE.
            r"\<script",
            r"a\>",
            // Nested classes and set operations here, literals in PCRE.
            r"[[a]b]",
            r"[a&&b]",
            r"[+--]",
            r"[a~~b]",
            r"[[.a.]]",
            r"[[=a=]]",
            r"\x{100}",
            r"\x{}",
            r"\x{zz}",
            r"\x{bc",
            r"\v",
            r"\b{start}",
            r"(?x)[a b]",
            r"(?R)",
            r"(?u)a",
            r"(?ix:a)",
            "\u{e9}+",
            // Never worked in the first place.
            r"(?<=a)b",
            r"(a)\1",
        ] {
            assert!(
                compile_regex(pattern, false, Anchors::Ends).is_err(),
                "{pattern}"
            );
        }
        for pattern in [
            r"a+?",
            r"[a+]+",
            r"[*+]+",
            r"a\++",
            r"\+\+",
            r"a+b+",
            r"[[:alpha:]]+",
            r"[^[:space:]x]",
            r"[]a]",
            r"[^]a]",
            r"[a-z&-]",
            r"[a\[b]",
            r"(?i)a",
            r"a(?i)b",
            r"(?i:a)",
            r"(?s-i:a)",
            r"(?:a|b)",
            r"(?P<n>a)",
            r"(?<n>a)",
            r"\x{bc}",
            r"\xbc",
            r"\bword\b",
            r"a{1,256}",
        ] {
            assert!(
                compile_regex(pattern, false, Anchors::Ends).is_ok(),
                "{pattern}"
            );
        }
    }

    #[test]
    fn a_line_break_never_makes_a_pattern_inspect_less() {
        // "This is fine" patterns: one clean line does not make the value clean.
        let clean = compile_regex(r"^[a-z0-9]+$", false, Anchors::Ends).unwrap();
        assert!(clean.is_match(b"abc"));
        assert!(!clean.is_match(b"abc\n<script>"));
        assert!(!clean.is_match(b"<script>\nabc"));
        assert!(!clean.is_match(b"abc\n"));
        assert!(!compile_regex(r"^$", false, Anchors::Ends)
            .unwrap()
            .is_match(b"x\r\n"));

        // "Found something" patterns: a line break after the payload does not hide it.
        let found = compile_regex(r"\.php$", false, Anchors::Lines).unwrap();
        assert!(found.is_match(b"shell.php"));
        assert!(found.is_match(b"shell.php\n"));
        assert!(found.is_match(b"shell.php\r\n"));
        assert!(found.is_match(b"shell.php\rnext"));
        assert!(found.is_match(b"x\nshell.php\nmore"));
        assert!(!found.is_match(b"shell.php5"));
        let command = compile_regex(r"^(?:id|who)$", false, Anchors::Lines).unwrap();
        assert!(command.is_match(b"harmless\nid"));

        // Either way `.` crosses line breaks.
        for anchors in [Anchors::Ends, Anchors::Lines] {
            assert!(compile_regex(r"^a.b$", false, anchors)
                .unwrap()
                .is_match(b"a\nb"));
        }
        assert!(compile_regex(r"[]-a]", false, Anchors::Ends).is_err());
    }

    #[test]
    fn xss_detection_also_reads_past_a_0xff_byte() {
        assert!(hit("detectXSS", "", b"<script>alert(1)</script>"));
        assert!(hit("detectXSS", "", b"<img src=x onerror=alert(1)>"));
        assert!(!hit("detectXSS", "", b"a plain sentence, 1 < 2"));
        assert!(!hit("detectXSS", "", b"<b>bold</b>"));
        // Unseen by the original where C `char` is signed.
        assert!(!crate::xss::detect(b"<a \xff onclick=alert(1)>"));
        assert!(hit("detectXSS", "", b"<a \xff onclick=alert(1)>"));
        assert!(hit("detectXSS", "", b"<img src=x \xff onerror=alert(1)>"));
        assert!(!hit("detectXSS", "", b"caf\xff au lait"));
    }

    #[test]
    fn sql_injection_detection_and_its_fingerprint() {
        assert!(hit("detectSQLi", "", b"1' OR '1'='1"));
        assert!(hit("detectSQLi", "", b"1 UNION SELECT password FROM users"));
        assert!(!hit("detectSQLi", "", b"a plain sentence about unions"));
        assert!(!hit("detectSQLi", "", b"O'Brien"));
        let operator = Operator {
            op: op("detectSQLi", ""),
            negated: false,
        };
        assert_eq!(operator.captures(b"1 UNION SELECT 1"), [b"1UE1".to_vec()]);
        assert!(operator.captures(b"hello").is_empty());
    }

    #[test]
    fn operators_that_are_not_implemented_are_named() {
        for name in ["geoLookup", "verifyCC", "rbl"] {
            let error = Op::compile(name, "x", false, &|_| None).unwrap_err();
            assert!(error.contains("is not implemented"), "{error}");
        }
    }
}
