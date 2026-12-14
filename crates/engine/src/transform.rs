//! Transformations applied to a value before the operator sees it.
//!
//! Each transformation follows the description in the ModSecurity reference
//! manual. Where the manual leaves an edge open, the choice made here is noted
//! at the function and listed as unverified in the engine design document;
//! differential tests against a reference implementation are what will settle
//! those. A transformation that is not here makes a rule that uses it show up
//! in the load report instead of running without it.
//!
//! Every transformation is a single pass over its input and never produces
//! more than a small constant times the input length.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Transform {
    Base64Decode,
    CmdLine,
    CompressWhitespace,
    CssDecode,
    EscapeSeqDecode,
    HtmlEntityDecode,
    JsDecode,
    NormalizePath,
    NormalizePathWin,
    RemoveCommentsChar,
    ReplaceComments,
    Utf8ToUnicode,
    HexEncode,
    Length,
    Lowercase,
    RemoveNulls,
    RemoveWhitespace,
    ReplaceNulls,
    Trim,
    TrimLeft,
    TrimRight,
    Uppercase,
    UrlDecode,
    UrlDecodeUni,
}

const TABLE: &[(&str, Transform)] = &[
    ("base64Decode", Transform::Base64Decode),
    ("cmdLine", Transform::CmdLine),
    ("compressWhitespace", Transform::CompressWhitespace),
    ("cssDecode", Transform::CssDecode),
    ("escapeSeqDecode", Transform::EscapeSeqDecode),
    ("htmlEntityDecode", Transform::HtmlEntityDecode),
    ("jsDecode", Transform::JsDecode),
    ("normalisePath", Transform::NormalizePath),
    ("normalisePathWin", Transform::NormalizePathWin),
    ("normalizePath", Transform::NormalizePath),
    ("normalizePathWin", Transform::NormalizePathWin),
    ("removeCommentsChar", Transform::RemoveCommentsChar),
    ("replaceComments", Transform::ReplaceComments),
    ("utf8toUnicode", Transform::Utf8ToUnicode),
    ("hexEncode", Transform::HexEncode),
    ("length", Transform::Length),
    ("lowercase", Transform::Lowercase),
    ("removeNulls", Transform::RemoveNulls),
    ("removeWhitespace", Transform::RemoveWhitespace),
    ("replaceNulls", Transform::ReplaceNulls),
    ("trim", Transform::Trim),
    ("trimLeft", Transform::TrimLeft),
    ("trimRight", Transform::TrimRight),
    ("uppercase", Transform::Uppercase),
    ("urlDecode", Transform::UrlDecode),
    ("urlDecodeUni", Transform::UrlDecodeUni),
];

/// C `isspace` plus the no-break space, which is what the reference
/// implementation treats as white space (recalled, not checked against it).
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0xa0)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` and `+`; with `unicode`, also `%uXXXX`.
///
/// An invalid escape is kept as written, so that a later rule can still see
/// the stray `%`. `%uXXXX` becomes the byte a backend with best-fit mapping
/// would read: the reference implementation's table for the US-ASCII code
/// page (U+2019 is an apostrophe, U+00AB a `<`), which is what its
/// recommended configuration selects. A code the table does not list keeps
/// its low byte, with full-width ASCII (U+FF01–U+FF5E) folded onto ASCII, as
/// the reference implementation does.
pub(crate) fn url_decode(input: &[u8], unicode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let byte = input[i];
        if byte == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if byte == b'%' {
            if unicode && matches!(input.get(i + 1), Some(b'u' | b'U')) {
                let digits: Option<Vec<u8>> = input
                    .get(i + 2..i + 6)
                    .map(|four| four.iter().filter_map(|&b| hex(b)).collect());
                if let Some(d) = digits.filter(|d| d.len() == 4) {
                    let (high, low) = (d[0] << 4 | d[1], d[2] << 4 | d[3]);
                    let code = u16::from_be_bytes([high, low]);
                    let table = &crate::unicode_map::BEST_FIT;
                    out.push(
                        match table.binary_search_by_key(&code, |&(listed, _)| listed) {
                            Ok(found) => table[found].1,
                            Err(_) => narrow(high, low),
                        },
                    );
                    i += 6;
                    continue;
                }
            }
            let pair = input
                .get(i + 1)
                .copied()
                .and_then(hex)
                .zip(input.get(i + 2).copied().and_then(hex));
            if let Some((high, low)) = pair {
                out.push(high << 4 | low);
                i += 3;
                continue;
            }
        }
        out.push(byte);
        i += 1;
    }
    out
}

/// The low byte of a two-byte code, with full-width ASCII (U+FF01–U+FF5E)
/// folded onto ASCII, as the manual specifies for `%u` and `\u` escapes.
fn narrow(high: u8, low: u8) -> u8 {
    if high == 0xff && (0x01..=0x5e).contains(&low) {
        low + 0x20
    } else {
        low
    }
}

/// Up to `max` leading bytes of `input` for which `accept` holds.
fn run(input: &[u8], max: usize, accept: impl Fn(u8) -> bool) -> &[u8] {
    let length = input.iter().take(max).take_while(|&&b| accept(b)).count();
    &input[..length]
}

/// Folds digits in `radix` into one byte, keeping the low eight bits: one
/// escape or entity always becomes one byte.
fn low_byte(digits: &[u8], radix: u32) -> u8 {
    digits.iter().fold(0u32, |value, &digit| {
        let digit = char::from(digit).to_digit(radix).unwrap_or(0);
        value.wrapping_mul(radix).wrapping_add(digit) & 0xff
    }) as u8
}

/// Removes what a shell ignores and unifies what it treats alike, so that
/// `c^at /e"t"c/pass\wd` and `CAT,/etc/passwd` read the same: deletes `\`,
/// `"`, `'` and `^`; turns `,`, `;` and white space into one space; drops
/// that space before `/` and `(`; lower-cases.
fn cmd_line(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut space = false;
    for &byte in input {
        match byte {
            b'\\' | b'"' | b'\'' | b'^' => {}
            b',' | b';' => space = true,
            _ if is_space(byte) => space = true,
            b'/' | b'(' => {
                space = false;
                out.push(byte);
            }
            _ => {
                if std::mem::take(&mut space) {
                    out.push(b' ');
                }
                out.push(byte.to_ascii_lowercase());
            }
        }
    }
    if space {
        out.push(b' ');
    }
    out
}

/// `&#xHH;`, `&#DDD;` and the named entities `quot`, `amp`, `lt`, `gt` and
/// `nbsp`, each with or without the final `;`. Anything else is kept.
///
/// The manual names `quot`, `nbsp`, `lt` and `gt`; `amp` is included from
/// memory of the reference implementation.
pub(crate) fn html_entity_decode(input: &[u8]) -> Vec<u8> {
    const NAMED: [(&[u8], u8); 5] = [
        (b"quot", b'"'),
        (b"amp", b'&'),
        (b"lt", b'<'),
        (b"gt", b'>'),
        (b"nbsp", 0xa0),
    ];
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let decoded = if rest.starts_with(b"&#x") || rest.starts_with(b"&#X") {
            let digits = run(&rest[3..], usize::MAX, |b| b.is_ascii_hexdigit());
            (!digits.is_empty()).then(|| (low_byte(digits, 16), 3 + digits.len()))
        } else if rest.starts_with(b"&#") {
            let digits = run(&rest[2..], usize::MAX, |b| b.is_ascii_digit());
            (!digits.is_empty()).then(|| (low_byte(digits, 10), 2 + digits.len()))
        } else if rest.starts_with(b"&") {
            let name = run(&rest[1..], 8, |b| b.is_ascii_alphanumeric());
            NAMED
                .iter()
                .find(|(known, _)| name.eq_ignore_ascii_case(known))
                .map(|&(_, byte)| (byte, 1 + name.len()))
        } else {
            None
        };
        match decoded {
            Some((byte, length)) => {
                out.push(byte);
                i += length;
                if input.get(i) == Some(&b';') {
                    i += 1;
                }
            }
            None => {
                out.push(input[i]);
                i += 1;
            }
        }
    }
    out
}

/// The C-style single-character escapes shared by JavaScript and ANSI C.
fn control_escape(byte: u8) -> Option<u8> {
    Some(match byte {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        _ => return None,
    })
}

/// Up to three octal digits; a three-digit value above 0377 uses two.
fn octal(input: &[u8]) -> Option<(u8, usize)> {
    let mut digits = run(input, 3, |b| (b'0'..=b'7').contains(&b));
    if digits.is_empty() {
        return None;
    }
    if digits.len() == 3 && digits[0] > b'3' {
        digits = &digits[..2];
    }
    Some((low_byte(digits, 8), digits.len()))
}

/// JavaScript escapes: `\uHHHH` (low byte, full-width folded), `\xHH`,
/// octal, the control escapes, and `\c` for any other `c`, which is `c`.
/// An escape that is cut short is kept as written.
fn js_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' || i + 1 == input.len() {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let rest = &input[i + 1..];
        let hex = |from: usize, count: usize| {
            rest.get(from..from + count)
                .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        };
        let (byte, length) = if let Some(d) = hex(1, 4).filter(|_| rest[0] == b'u') {
            (narrow(low_byte(&d[..2], 16), low_byte(&d[2..], 16)), 5)
        } else if let Some(d) = hex(1, 2).filter(|_| rest[0] == b'x') {
            (low_byte(d, 16), 3)
        } else if let Some((byte, length)) = octal(rest) {
            (byte, length)
        } else if let Some(byte) = control_escape(rest[0]) {
            (byte, 1)
        } else {
            (rest[0], 1)
        };
        out.push(byte);
        i += 1 + length;
    }
    out
}

/// ANSI C escapes: the control escapes, `\\`, `\?`, `\'`, `\"`, `\xHH` and
/// octal. Unlike in JavaScript, an unknown escape keeps its backslash.
fn escape_seq_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i + 1..];
        let decoded = if input[i] != b'\\' || rest.is_empty() {
            None
        } else if let Some(byte) = control_escape(rest[0]) {
            Some((byte, 1))
        } else if matches!(rest[0], b'\\' | b'?' | b'\'' | b'"') {
            Some((rest[0], 1))
        } else if rest[0] == b'x' || rest[0] == b'X' {
            rest.get(1..3)
                .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                .map(|digits| (low_byte(digits, 16), 3))
        } else {
            octal(rest)
        };
        match decoded {
            Some((byte, length)) => {
                out.push(byte);
                i += 1 + length;
            }
            None => {
                out.push(input[i]);
                i += 1;
            }
        }
    }
    out
}

/// CSS 2.x escapes: a backslash and one to six hex digits is one byte (the
/// last two digits; full-width folded when there are four or more), and one
/// white-space character after it is swallowed. A backslash before a line
/// break removes both; before anything else it is simply dropped, so that
/// `ja\vascript` reads `javascript`.
fn css_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let rest = &input[i + 1..];
        let digits = run(rest, 6, |b| b.is_ascii_hexdigit());
        i += 1 + digits.len();
        if digits.is_empty() {
            match rest.first() {
                Some(b'\n') => {}
                Some(&byte) => out.push(byte),
                None => {}
            }
            i += usize::from(!rest.is_empty());
            continue;
        }
        let low = low_byte(&digits[digits.len().saturating_sub(2)..], 16);
        let high = if digits.len() >= 4 {
            // The two digits before the low byte; any digits before those
            // must be zero for the code to be in the full-width range.
            let (lead, pair) = digits[..digits.len() - 2].split_at(digits.len() - 4);
            if lead.iter().all(|&b| b == b'0') {
                low_byte(pair, 16)
            } else {
                0
            }
        } else {
            0
        };
        out.push(narrow(high, low));
        if input.get(i).copied().is_some_and(is_space) {
            i += 1;
        }
    }
    out
}

/// Rewrites every two- and three-byte UTF-8 sequence as `%uHHHH`, which
/// `urlDecodeUni` then narrows to one byte. Bytes that are not part of such a
/// sequence, including invalid UTF-8 and four-byte sequences, are kept.
fn utf8_to_unicode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let byte = input[i];
        let length = match byte {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            _ => 1,
        };
        let sequence = input.get(i..i + length).filter(|_| length > 1);
        let code = sequence
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.chars().next());
        match code {
            Some(code) => {
                out.extend_from_slice(format!("%u{:04x}", u32::from(code)).as_bytes());
                i += length;
            }
            None => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

/// Collapses repeated slashes and resolves `.` and `..` segments. A `..`
/// that has nothing before it to cancel is kept, so `../../etc` stays as it
/// is; at the root of an absolute path there is nothing above, and it goes.
fn normalize_path(input: &[u8], windows: bool) -> Vec<u8> {
    let converted: Vec<u8>;
    let input = if windows {
        converted = input
            .iter()
            .map(|&b| if b == b'\\' { b'/' } else { b })
            .collect();
        &converted[..]
    } else {
        input
    };
    if input.is_empty() {
        return Vec::new();
    }
    let absolute = input[0] == b'/';
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut last_is_directory = false;
    for segment in input.split(|&b| b == b'/') {
        last_is_directory = true;
        match segment {
            b"" | b"." => {}
            b".." => match kept.last() {
                Some(&previous) if previous != b".." => {
                    kept.pop();
                }
                None if absolute => {}
                _ => kept.push(segment),
            },
            _ => {
                kept.push(segment);
                last_is_directory = false;
            }
        }
    }
    let mut out = Vec::with_capacity(input.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&kept.join(&b'/'));
    if last_is_directory && !kept.is_empty() {
        out.push(b'/');
    }
    out
}

/// Each `/* … */` becomes one space; so does an unterminated comment, with
/// everything after it. A `*/` on its own is left alone.
fn replace_comments(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(b"/*") {
            out.push(b' ');
            match input[i + 2..].windows(2).position(|pair| pair == b"*/") {
                Some(end) => i += 2 + end + 2,
                None => break,
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Removes the comment markers `/*`, `*/`, `--` and `#`, not what they enclose.
fn remove_comments_char(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        if rest.starts_with(b"/*") || rest.starts_with(b"*/") || rest.starts_with(b"--") {
            i += 2;
        } else if rest[0] == b'#' {
            i += 1;
        } else {
            out.push(rest[0]);
            i += 1;
        }
    }
    out
}

/// Decodes the leading run of Base64 characters and stops at the first byte
/// outside the alphabet, padding included (the forgiving variant that skips
/// such bytes is a separate transformation). Stopping there is recalled from
/// the reference implementation, not stated in the manual.
fn base64_decode(input: &[u8]) -> Vec<u8> {
    let value = |byte: u8| -> Option<u32> {
        Some(u32::from(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for digit in input.iter().map_while(|&byte| value(byte)) {
        buffer = (buffer << 6 | digit) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

impl Transform {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        TABLE
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|&(_, transform)| transform)
    }

    pub(crate) fn apply(self, input: &[u8]) -> Vec<u8> {
        match self {
            Transform::Base64Decode => base64_decode(input),
            Transform::CmdLine => cmd_line(input),
            Transform::CssDecode => css_decode(input),
            Transform::EscapeSeqDecode => escape_seq_decode(input),
            Transform::HtmlEntityDecode => html_entity_decode(input),
            Transform::JsDecode => js_decode(input),
            Transform::NormalizePath => normalize_path(input, false),
            Transform::NormalizePathWin => normalize_path(input, true),
            Transform::RemoveCommentsChar => remove_comments_char(input),
            Transform::ReplaceComments => replace_comments(input),
            Transform::Utf8ToUnicode => utf8_to_unicode(input),
            Transform::CompressWhitespace => {
                let mut out = Vec::with_capacity(input.len());
                let mut in_run = false;
                for &byte in input {
                    if is_space(byte) {
                        if !in_run {
                            out.push(b' ');
                        }
                        in_run = true;
                    } else {
                        out.push(byte);
                        in_run = false;
                    }
                }
                out
            }
            Transform::HexEncode => {
                const DIGITS: &[u8; 16] = b"0123456789abcdef";
                input
                    .iter()
                    .flat_map(|&b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 0x0f)]])
                    .collect()
            }
            Transform::Length => input.len().to_string().into_bytes(),
            Transform::Lowercase => input.to_ascii_lowercase(),
            Transform::Uppercase => input.to_ascii_uppercase(),
            Transform::RemoveNulls => input.iter().copied().filter(|&b| b != 0).collect(),
            Transform::ReplaceNulls => input
                .iter()
                .map(|&b| if b == 0 { b' ' } else { b })
                .collect(),
            Transform::RemoveWhitespace => {
                input.iter().copied().filter(|&b| !is_space(b)).collect()
            }
            Transform::Trim => Transform::TrimLeft.apply(&Transform::TrimRight.apply(input)),
            Transform::TrimLeft => {
                let start = input
                    .iter()
                    .position(|&b| !is_space(b))
                    .unwrap_or(input.len());
                input[start..].to_vec()
            }
            Transform::TrimRight => {
                let end = input
                    .iter()
                    .rposition(|&b| !is_space(b))
                    .map_or(0, |i| i + 1);
                input[..end].to_vec()
            }
            Transform::UrlDecode => url_decode(input, false),
            Transform::UrlDecodeUni => url_decode(input, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(name: &str, input: &[u8]) -> Vec<u8> {
        Transform::from_name(name)
            .unwrap_or_else(|| panic!("{name} is implemented"))
            .apply(input)
    }

    #[test]
    fn names_are_matched_without_regard_to_case() {
        assert_eq!(
            Transform::from_name("URLDECODEUNI"),
            Some(Transform::UrlDecodeUni)
        );
        assert_eq!(Transform::from_name("sha1"), None);
        assert_eq!(Transform::from_name("none"), None);
    }

    #[test]
    fn url_decoding() {
        assert_eq!(run("urlDecode", b"a%20b+c%2Fd%2f"), b"a b c/d/");
        assert_eq!(run("urlDecode", b"%00%ff"), [0x00, 0xff]);
        // Invalid escapes stay visible instead of being dropped.
        assert_eq!(run("urlDecode", b"100%"), b"100%");
        assert_eq!(run("urlDecode", b"%2"), b"%2");
        assert_eq!(run("urlDecode", b"%zz%4"), b"%zz%4");
        assert_eq!(run("urlDecode", b"%%41"), b"%A");
        // Only the Unicode variant reads %u.
        assert_eq!(run("urlDecode", b"%u0041"), b"%u0041");
        assert_eq!(run("urlDecodeUni", b"%u0041%U0042%41"), b"ABA");
        assert_eq!(run("urlDecodeUni", b"%uff1cscript%uFF1E"), b"<script>");
        // The lookup is a binary search.
        let table = &crate::unicode_map::BEST_FIT;
        assert!(table.windows(2).all(|pair| pair[0].0 < pair[1].0));
        // Best-fit mapping: what a lenient backend turns these into.
        assert_eq!(run("urlDecodeUni", b"%u2019 or 1=1"), b"' or 1=1");
        assert_eq!(run("urlDecodeUni", b"%u00abscript%u00BB"), b"<script>");
        // Not in the table: the low byte.
        assert_eq!(run("urlDecodeUni", b"%u4e2d%u0041"), b"\x2dA");
        assert_eq!(run("urlDecodeUni", b"%u00"), b"%u00");
        assert_eq!(run("urlDecodeUni", b"%u00zz"), b"%u00zz");
        assert_eq!(run("urlDecodeUni", b"%u"), b"%u");
        // A double-encoded value is decoded once only.
        assert_eq!(run("urlDecodeUni", b"%2527"), b"%27");
    }

    #[test]
    fn case_and_nulls() {
        assert_eq!(run("lowercase", b"SeLeCT \xc3\x89"), b"select \xc3\x89");
        assert_eq!(run("uppercase", b"select"), b"SELECT");
        assert_eq!(run("removeNulls", b"se\0lect\0"), b"select");
        assert_eq!(run("replaceNulls", b"a\0b"), b"a b");
    }

    #[test]
    fn white_space() {
        assert_eq!(
            run("removeWhitespace", b" a\tb\r\nc\x0b\x0c\xa0d "),
            b"abcd"
        );
        assert_eq!(run("compressWhitespace", b"a \t\n b  c"), b"a b c");
        assert_eq!(run("compressWhitespace", b"  "), b" ");
        assert_eq!(run("trim", b" \t a b \n"), b"a b");
        assert_eq!(run("trimLeft", b"  a "), b"a ");
        assert_eq!(run("trimRight", b"  a "), b"  a");
        assert_eq!(run("trim", b"   "), b"");
        assert_eq!(run("trim", b""), b"");
    }

    #[test]
    fn command_lines_are_flattened() {
        assert_eq!(run("cmdLine", br#"c^at /e"t"c/pass\wd"#), b"cat/etc/passwd");
        assert_eq!(run("cmdLine", b"CAT,/etc/passwd;ID"), b"cat/etc/passwd id");
        assert_eq!(run("cmdLine", b"ls   -la\t\n/tmp"), b"ls -la/tmp");
        assert_eq!(run("cmdLine", b"echo (x)"), b"echo(x)");
        assert_eq!(run("cmdLine", b"a ;, b "), b"a b ");
        assert_eq!(run("cmdLine", b"plain"), b"plain");
        assert_eq!(run("cmdLine", b""), b"");
    }

    #[test]
    fn html_entities() {
        assert_eq!(run("htmlEntityDecode", b"&lt;script&gt;"), b"<script>");
        assert_eq!(run("htmlEntityDecode", b"&LT&gt"), b"<>");
        assert_eq!(run("htmlEntityDecode", b"&#60;&#x3c;&#X3C&#060"), b"<<<<");
        assert_eq!(run("htmlEntityDecode", b"&quot;&amp;&nbsp;"), b"\"&\xa0");
        // One entity, one byte: only the low eight bits survive.
        assert_eq!(run("htmlEntityDecode", b"&#x13c;&#316;"), b"<<");
        // Decoded once, not repeatedly.
        assert_eq!(run("htmlEntityDecode", b"&amp;lt;"), b"&lt;");
        // Not entities: kept as written.
        assert_eq!(
            run("htmlEntityDecode", b"a & b &#; &#x; &copy; &ltx; &"),
            b"a & b &#; &#x; &copy; &ltx; &"
        );
        assert_eq!(run("htmlEntityDecode", b"&#"), b"&#");
    }

    #[test]
    fn javascript_escapes() {
        assert_eq!(run("jsDecode", br"\u003cscript\x3e"), b"<script>");
        assert_eq!(run("jsDecode", br"\uff1c\uFF1E"), b"<>");
        assert_eq!(run("jsDecode", br"\u1234"), b"\x34");
        assert_eq!(run("jsDecode", br"\74\076\1010"), b"<>A0");
        // 0777 does not fit a byte: two digits are used.
        assert_eq!(run("jsDecode", br"\777"), b"\x3f7");
        assert_eq!(run("jsDecode", br"a\tb\nc\\d\'e"), b"a\tb\nc\\d'e");
        assert_eq!(run("jsDecode", br"al\ert"), b"alert");
        // Cut short: the backslash goes, the rest stays.
        assert_eq!(run("jsDecode", br"\u00"), b"u00");
        assert_eq!(run("jsDecode", br"\x4"), b"x4");
        assert_eq!(run("jsDecode", b"end\\"), b"end\\");
    }

    #[test]
    fn c_escapes() {
        assert_eq!(run("escapeSeqDecode", br"\x3c\74\n\?\'"), b"<<\n?'");
        assert_eq!(run("escapeSeqDecode", br#"\"\\"#), b"\"\\");
        // Unknown and incomplete escapes are left in the output.
        assert_eq!(run("escapeSeqDecode", br"\q\x4\8"), br"\q\x4\8");
        assert_eq!(run("escapeSeqDecode", b"end\\"), b"end\\");
    }

    #[test]
    fn css_escapes() {
        assert_eq!(run("cssDecode", br"ja\vascript"), b"javascript");
        assert_eq!(run("cssDecode", br"\6a\61 va"), b"java");
        assert_eq!(run("cssDecode", br"\00006a x"), b"jx");
        assert_eq!(run("cssDecode", br"\ff1c\00ff1e"), b"<>");
        // Six digits at most belong to the escape.
        assert_eq!(run("cssDecode", br"\0000411"), b"A1");
        assert_eq!(run("cssDecode", b"a\\\nb"), b"ab");
        assert_eq!(run("cssDecode", br"a\\b"), br"a\b");
        assert_eq!(run("cssDecode", b"end\\"), b"end");
        assert_eq!(run("cssDecode", b"plain"), b"plain");
    }

    #[test]
    fn utf8_sequences_become_percent_u() {
        assert_eq!(
            run("utf8toUnicode", "\u{ff1c}a\u{e9}".as_bytes()),
            b"%uff1ca%u00e9"
        );
        assert_eq!(run("utf8toUnicode", b"ascii"), b"ascii");
        // Invalid and four-byte sequences are kept as bytes.
        assert_eq!(
            run("utf8toUnicode", b"\xc0\xaf\xff\xe2\x82"),
            b"\xc0\xaf\xff\xe2\x82"
        );
        assert_eq!(
            run("utf8toUnicode", "\u{1f600}".as_bytes()),
            "\u{1f600}".as_bytes()
        );
        // Together with urlDecodeUni this folds full-width characters.
        let folded = Transform::UrlDecodeUni
            .apply(&run("utf8toUnicode", "\u{ff1c}script\u{ff1e}".as_bytes()));
        assert_eq!(folded, b"<script>");
    }

    #[test]
    fn paths_are_normalised() {
        assert_eq!(run("normalizePath", b"/a//b/./c/../d"), b"/a/b/d");
        assert_eq!(
            run("normalizePath", b"/a/b/../../../etc/passwd"),
            b"/etc/passwd"
        );
        assert_eq!(
            run("normalizePath", b"../../etc/passwd"),
            b"../../etc/passwd"
        );
        assert_eq!(run("normalizePath", b"a/../../b"), b"../b");
        assert_eq!(run("normalizePath", b"/a/b/"), b"/a/b/");
        assert_eq!(run("normalizePath", b"/a/b/.."), b"/a/");
        assert_eq!(run("normalizePath", b"/"), b"/");
        assert_eq!(run("normalizePath", b"//"), b"/");
        assert_eq!(run("normalizePath", b"./"), b"");
        assert_eq!(run("normalizePath", b""), b"");
        assert_eq!(run("normalisePath", b"a//b"), b"a/b");
        // Backslashes are separators only for the Windows variant.
        assert_eq!(run("normalizePath", br"a\..\b"), br"a\..\b");
        assert_eq!(
            run("normalizePathWin", br"c:\a\..\windows\\system32"),
            b"c:/windows/system32"
        );
    }

    #[test]
    fn comments() {
        assert_eq!(
            run("replaceComments", b"un/**/ion/* x */select"),
            b"un ion select"
        );
        assert_eq!(run("replaceComments", b"a/* never closed"), b"a ");
        assert_eq!(run("replaceComments", b"a */ b"), b"a */ b");
        assert_eq!(run("replaceComments", b"a/*/b"), b"a ");
        assert_eq!(run("removeCommentsChar", b"un/**/ion--#x */"), b"unionx ");
        assert_eq!(run("removeCommentsChar", b"a-b/c*d"), b"a-b/c*d");
    }

    #[test]
    fn base64() {
        assert_eq!(run("base64Decode", b"PHNjcmlwdD4="), b"<script>");
        assert_eq!(run("base64Decode", b"PHNjcmlwdD4"), b"<script>");
        assert_eq!(run("base64Decode", b"YQ==YQ=="), b"a");
        assert_eq!(run("base64Decode", b"YWJj!ZGVm"), b"abc");
        assert_eq!(run("base64Decode", b""), b"");
        assert_eq!(run("base64Decode", b"****"), b"");
    }

    #[test]
    fn length_and_hex() {
        assert_eq!(run("length", b""), b"0");
        assert_eq!(run("length", b"\0\xff\n"), b"3");
        assert_eq!(run("hexEncode", b"\x00\xffA"), b"00ff41");
    }
}
