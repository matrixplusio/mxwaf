// Ported from libinjection v4.0.0 (commit 211782219663f889f471650150df12b623c5766e),
// file src/libinjection_sqli.c (cstrcasecmp, bsearch_keyword_type and the
// byte-search helpers). BSD-3-Clause; the full licence text is in
// NOTICE-libinjection at the repository root.
//
// Copyright 2012,2016  Nick Galbreath
// nickg@client9.com
//
// Copyright 2021 LibInjection
//
// https://github.com/libinjection/libinjection

//! Keyword lookup and the small byte-string helpers of the original.

use super::data::SQL_KEYWORDS;

/// `cstrcasecmp(a, b, n)` with `b.len()` as `n`: compares an upper-case,
/// NUL-terminated table word `a` with `n` bytes of input, ASCII
/// case-insensitively.
///
/// This is not a general comparison and is ported literally because the
/// binary search and several folding rules depend on its exact results:
/// - the difference is taken on signed `char`s, as on x86-64;
/// - when the word ends exactly where the input has a NUL byte, the result
///   is -1 rather than "equal so far", so an input with an embedded NUL
///   never equals a keyword.
pub(super) fn cstrcasecmp(a: &[u8], b: &[u8]) -> i32 {
    // Reading `a` past its end stands for reading its NUL terminator; the
    // loop returns at that position, as the original does, so it never
    // "reads" further.
    let at = |i: usize| a.get(i).copied().unwrap_or(0);
    for (i, raw) in b.iter().enumerate() {
        let cb = raw.to_ascii_uppercase();
        let ca = at(i);
        if ca != cb {
            return i32::from(i8::from_ne_bytes([ca])) - i32::from(i8::from_ne_bytes([cb]));
        } else if ca == 0 {
            return -1;
        }
    }
    i32::from(at(b.len()) != 0)
}

/// `bsearch_keyword_type` over the built-in table: the type of `key` taken
/// as a keyword (or as a `0`-prefixed fingerprint), or 0 when it is neither.
pub(super) fn lookup_word(key: &[u8]) -> u8 {
    let word = |i: usize| SQL_KEYWORDS.get(i).map_or(&[][..], |entry| entry.0);
    let mut left = 0usize;
    let mut right = SQL_KEYWORDS.len().saturating_sub(1);
    while left < right {
        let pos = (left + right) >> 1;
        if cstrcasecmp(word(pos), key) < 0 {
            left = pos + 1;
        } else {
            right = pos;
        }
    }
    match SQL_KEYWORDS.get(left) {
        Some(entry) if left == right && cstrcasecmp(entry.0, key) == 0 => entry.1,
        _ => 0,
    }
}

/// `strchr(accept, ch) != NULL`. `strchr` also finds the terminator of
/// `accept`, so a NUL byte is a member of every set. The original's span
/// functions therefore let a NUL through `strlenspn` (it counts as a hex or
/// binary digit, for instance) and stop `strlencspn` at it.
fn c_strchr(accept: &[u8], ch: u8) -> bool {
    ch == 0 || accept.contains(&ch)
}

/// `strlenspn`: length of the prefix of `s` made only of bytes in `accept`.
pub(super) fn strlenspn(s: &[u8], accept: &[u8]) -> usize {
    s.iter()
        .position(|&ch| !c_strchr(accept, ch))
        .unwrap_or(s.len())
}

/// `strlencspn`: length of the prefix of `s` with no byte from `accept`.
pub(super) fn strlencspn(s: &[u8], accept: &[u8]) -> usize {
    s.iter()
        .position(|&ch| c_strchr(accept, ch))
        .unwrap_or(s.len())
}

/// `char_is_white`. 0xA0 is the Latin-1 no-break space; NUL is whitespace to
/// Oracle.
pub(super) fn char_is_white(ch: u8) -> bool {
    c_strchr(b" \t\n\x0b\x0c\r\xa0", ch)
}

/// `memchr2`: offset of the first `c0 c1` pair in `haystack`.
pub(super) fn memchr2(haystack: &[u8], c0: u8, c1: u8) -> Option<usize> {
    haystack
        .windows(2)
        .position(|pair| pair == [c0, c1].as_slice())
}

/// `my_memmem`: offset of the first occurrence of `needle` in `haystack`.
pub(super) fn memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
