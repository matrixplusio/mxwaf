//! The XSS verdict: which tokens of an HTML fragment are dangerous.
//!
//! Ported from libinjection v4.0.0 (commit
//! 211782219663f889f471650150df12b623c5766e), files `src/libinjection_xss.c`
//! and `src/libinjection_xss.h`. BSD-3-Clause.
//!
//! Copyright (c) 2012-2016, Nick Galbreath
//! Copyright (c) 2017-2024, libinjection Contributors
//! All rights reserved.
//!
//! A faithful port: every comparison below behaves as the original does,
//! including the places where that is surprising. They are marked.

use super::html5::{Context, Step, TokenType, Tokenizer};
use super::tables::{AttrKind, ATTRIBUTES, EVENTS, TAGS};

/// `injection_result_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Clean,
    Xss,
    /// The tokenizer reported an internal error.
    Error,
}

/// A decoded value above this makes the entity count as a plain `&`.
const MAX_ENTITY_VALUE: u32 = 0x0010_00FF;

/// `gsHexDecodeMap`, without the table.
fn hex_value(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'a'..=b'f' => Some(u32::from(byte - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(byte - b'A') + 10),
        _ => None,
    }
}

fn decimal_value(byte: u8) -> Option<u32> {
    byte.is_ascii_digit().then(|| u32::from(byte - b'0'))
}

/// `html_decode_char_at`: the character at the start of `src` and the number
/// of bytes it took, decoding a numeric character reference if one is there.
/// Named references are not decoded. `None` only for empty input.
///
/// As upstream, the terminating `;` is optional, and a reference that is
/// malformed or too large is read as a literal `&` of one byte.
fn html_decode_char_at(src: &[u8]) -> Option<(u32, usize)> {
    let first = *src.first()?;
    let (hash, third) = match (src.get(1), src.get(2)) {
        (Some(&hash), Some(&third)) if first == b'&' => (hash, third),
        _ => return Some((u32::from(first), 1)),
    };
    let hex = third == b'x' || third == b'X';
    // The original looks for the `x` before it looks for the `#`, so `&ax`
    // and `&#x` alone, three bytes at the end of the input, come back as
    // `&` either way.
    if hex && src.len() < 4 {
        return Some((u32::from(first), 1));
    }
    let ampersand = Some((u32::from(b'&'), 1));
    if hash != b'#' {
        return ampersand;
    }
    let (digits_from, radix, digit): (usize, u32, fn(u8) -> Option<u32>) = if hex {
        (3, 16, hex_value)
    } else {
        (2, 10, decimal_value)
    };
    let Some(mut value) = src.get(digits_from).copied().and_then(digit) else {
        return ampersand;
    };
    let mut i = digits_from + 1;
    while let Some(&byte) = src.get(i) {
        if byte == b';' {
            return Some((value, i + 1));
        }
        let Some(next) = digit(byte) else {
            return Some((value, i));
        };
        // `value` is at most MAX_ENTITY_VALUE here, so this cannot overflow.
        value = value * radix + next;
        if value > MAX_ENTITY_VALUE {
            return ampersand;
        }
        i += 1;
    }
    Some((value, i))
}

/// `cstrcasecmp_with_null`: whether the first `n` bytes of `b`, with NUL
/// bytes dropped and ASCII lower case raised, spell exactly `a`.
///
/// `a` is a C string upstream; reading one past its end here yields the
/// terminator the original would find, which is what makes a short `b`
/// fail and a long `b` stop at the first surplus byte.
fn eq_ignoring_case_and_nul(a: &[u8], b: &[u8], n: usize) -> bool {
    let terminated = |index: usize| a.get(index).copied().unwrap_or(0);
    let mut ai = 0;
    for &byte in b.iter().take(n) {
        if byte == 0 {
            continue;
        }
        if terminated(ai) != byte.to_ascii_uppercase() {
            return false;
        }
        ai += 1;
    }
    terminated(ai) == 0
}

/// `htmlencode_startswith`: whether `b`, once numeric character references
/// are decoded, starts with the upper-case `prefix`, ignoring case.
fn htmlencode_startswith(prefix: &[u8], b: &[u8]) -> bool {
    let mut expected = prefix;
    let mut rest = b;
    let mut first = true;
    while let Some((decoded, consumed)) = html_decode_char_at(rest) {
        let Some((&want, tail)) = expected.split_first() else {
            return true;
        };
        rest = rest.get(consumed..).unwrap_or_default();
        // Leading white space and control characters are ignored.
        if first && decoded <= 32 {
            continue;
        }
        first = false;
        // NUL anywhere is ignored, and so is a line feed (the original's
        // comment says vertical tab; the value it tests is 10).
        if decoded == 0 || decoded == 10 {
            continue;
        }
        let upper = if (u32::from(b'a')..=u32::from(b'z')).contains(&decoded) {
            decoded - 0x20
        } else {
            decoded
        };
        // The original compares against `(char)cb`: only the low eight bits
        // of the decoded value take part, so `&#x141;` matches `A`.
        if u32::from(want) != upper & 0xFF {
            return false;
        }
        expected = tail;
    }
    expected.is_empty()
}

/// `is_black_tag`.
fn is_black_tag(s: &[u8]) -> bool {
    let Some(head) = s.get(..3) else {
        return false;
    };
    if TAGS
        .iter()
        .any(|tag| eq_ignoring_case_and_nul(tag, s, s.len()))
    {
        return true;
    }
    // Anything SVG or XSL(T) related. Unlike the table lookup this looks at
    // the raw first three bytes, so a NUL among them prevents the match.
    head.eq_ignore_ascii_case(b"svg") || head.eq_ignore_ascii_case(b"xsl")
}

/// `is_black_attr`.
fn is_black_attr(s: &[u8]) -> AttrKind {
    if s.len() < 2 {
        return AttrKind::None;
    }
    if s.len() >= 5 {
        // `on…` event handlers. The comparison covers at most the length of
        // the table entry, so this is a prefix match: `onloadx` is `LOAD`.
        if let Some(after_on) = s
            .get(..2)
            .filter(|head| head.eq_ignore_ascii_case(b"on"))
            .and_then(|_| s.get(2..))
        {
            let is_event = EVENTS.iter().any(|name| {
                eq_ignoring_case_and_nul(name, after_on, after_on.len().min(name.len()))
            });
            if is_event {
                return AttrKind::Black;
            }
        }
        // XMLNS can be used to create arbitrary tags.
        if eq_ignoring_case_and_nul(b"XMLNS", s, 5) || eq_ignoring_case_and_nul(b"XLINK", s, 5) {
            return AttrKind::Black;
        }
    }
    ATTRIBUTES
        .iter()
        .find(|(name, _)| eq_ignoring_case_and_nul(name, s, s.len()))
        .map_or(AttrKind::None, |&(_, kind)| kind)
}

/// `is_black_url`.
fn is_black_url(s: &[u8]) -> bool {
    // Leading white space, control characters and every byte from 127 up
    // are skipped. The original relies on `char` being signed for the high
    // bytes and says so; with an unsigned `char` its `>= 127` test skips
    // the same bytes, so this does not depend on the platform.
    let skipped = s
        .iter()
        .take_while(|&&byte| byte <= 32 || byte >= 127)
        .count();
    let s = s.get(skipped..).unwrap_or_default();
    // JAVA covers `java:` and `javascript:`; no colon is required at all.
    [&b"DATA"[..], b"VIEW-SOURCE", b"JAVA", b"VBSCRIPT"]
        .iter()
        .any(|scheme| htmlencode_startswith(scheme, s))
}

/// What a comment token (which includes `<? … >` and `<% … %>`) may hide.
fn is_black_comment(token: &[u8]) -> bool {
    // IE uses a backtick as a tag ending character.
    if token.contains(&b'`') {
        return true;
    }
    if token.len() > 3 {
        // IE conditional comment, or an XML declaration.
        if token.get(..3).is_some_and(|head| {
            head.eq_ignore_ascii_case(b"[if") || head.eq_ignore_ascii_case(b"xml")
        }) {
            return true;
        }
    }
    // IE `<?import` pseudo tag, and XML entity definitions.
    token.len() > 5
        && (eq_ignoring_case_and_nul(b"IMPORT", token, 6)
            || eq_ignoring_case_and_nul(b"ENTITY", token, 6))
}

/// `libinjection_is_xss`: the verdict for one starting context.
pub(crate) fn is_xss(input: &[u8], context: Context) -> Verdict {
    let mut tokenizer = Tokenizer::new(input, context);
    let mut attr = AttrKind::None;
    loop {
        match tokenizer.advance() {
            Step::Token => {}
            Step::End => return Verdict::Clean,
            Step::Error => return Verdict::Error,
        }
        let token = tokenizer.token();
        match tokenizer.token_type() {
            TokenType::Doctype => return Verdict::Xss,
            TokenType::TagNameOpen => {
                if is_black_tag(token) {
                    return Verdict::Xss;
                }
                attr = AttrKind::None;
            }
            TokenType::AttrName => attr = is_black_attr(token),
            TokenType::AttrValue => {
                let black = match attr {
                    AttrKind::None => false,
                    AttrKind::Black | AttrKind::Style => true,
                    AttrKind::Url => is_black_url(token),
                    // The value names an attribute.
                    AttrKind::Indirect => is_black_attr(token) != AttrKind::None,
                };
                if black {
                    return Verdict::Xss;
                }
                attr = AttrKind::None;
            }
            TokenType::TagComment => {
                if is_black_comment(token) {
                    return Verdict::Xss;
                }
                attr = AttrKind::None;
            }
            TokenType::DataText
            | TokenType::TagNameClose
            | TokenType::TagNameSelfclose
            | TokenType::TagData
            | TokenType::TagClose => attr = AttrKind::None,
        }
    }
}
