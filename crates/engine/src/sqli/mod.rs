// Ported from libinjection v4.0.0 (commit 211782219663f889f471650150df12b623c5766e),
// files src/libinjection_sqli.c and src/libinjection_sqli.h. BSD-3-Clause; the
// full licence text is in NOTICE-libinjection at the repository root.
//
// Copyright 2012,2016  Nick Galbreath
// nickg@client9.com
//
// Copyright 2021 LibInjection
//
// https://github.com/libinjection/libinjection

//! SQL injection detection, a port of libinjection's SQLi detector.
//!
//! The port is meant to agree with the original case by case, quirks
//! included, because the Core Rule Set's `@detectSQLi` rules and their
//! regression cases are written against that exact behaviour. Wherever the C
//! code relies on NUL-terminated strings, fixed-size buffers or the signedness
//! of `char`, the same result is reproduced here explicitly and the comment
//! says so. Do not "fix" such a spot without the differential test against
//! the original.
//!
//! The module depends on nothing else in the crate, so that the integration
//! test can compile it on its own.

// Part of the detector's surface exists for the conformance tests, which
// compare tokens and folding with the original's.
#![allow(dead_code)]

mod data;
mod fold;
mod keywords;
mod tokenize;

use keywords::{cstrcasecmp, lookup_word};

pub(crate) const FLAG_QUOTE_NONE: u32 = 1;
pub(crate) const FLAG_QUOTE_SINGLE: u32 = 2;
pub(crate) const FLAG_QUOTE_DOUBLE: u32 = 4;
pub(crate) const FLAG_SQL_ANSI: u32 = 8;
pub(crate) const FLAG_SQL_MYSQL: u32 = 16;

// Token types. They stay plain bytes, as in the original: `parse_char` uses
// the input byte itself as the type, keyword types come straight from the
// data table, and a fingerprint is the sequence of these bytes.
pub(crate) const TYPE_NONE: u8 = 0;
pub(crate) const TYPE_KEYWORD: u8 = b'k';
pub(crate) const TYPE_UNION: u8 = b'U';
pub(crate) const TYPE_GROUP: u8 = b'B';
pub(crate) const TYPE_EXPRESSION: u8 = b'E';
pub(crate) const TYPE_SQLTYPE: u8 = b't';
pub(crate) const TYPE_FUNCTION: u8 = b'f';
pub(crate) const TYPE_BAREWORD: u8 = b'n';
pub(crate) const TYPE_NUMBER: u8 = b'1';
pub(crate) const TYPE_VARIABLE: u8 = b'v';
pub(crate) const TYPE_STRING: u8 = b's';
pub(crate) const TYPE_OPERATOR: u8 = b'o';
pub(crate) const TYPE_LOGIC_OPERATOR: u8 = b'&';
pub(crate) const TYPE_COMMENT: u8 = b'c';
pub(crate) const TYPE_COLLATE: u8 = b'A';
pub(crate) const TYPE_LEFTPARENS: u8 = b'(';
pub(crate) const TYPE_RIGHTPARENS: u8 = b')';
pub(crate) const TYPE_LEFTBRACE: u8 = b'{';
pub(crate) const TYPE_RIGHTBRACE: u8 = b'}';
pub(crate) const TYPE_DOT: u8 = b'.';
pub(crate) const TYPE_COMMA: u8 = b',';
pub(crate) const TYPE_COLON: u8 = b':';
pub(crate) const TYPE_SEMICOLON: u8 = b';';
pub(crate) const TYPE_TSQL: u8 = b'T';
pub(crate) const TYPE_UNKNOWN: u8 = b'?';
pub(crate) const TYPE_EVIL: u8 = b'X';
pub(crate) const TYPE_FINGERPRINT: u8 = b'F';
pub(crate) const TYPE_BACKSLASH: u8 = b'\\';

const CHAR_SINGLE: u8 = b'\'';
const CHAR_DOUBLE: u8 = b'"';
const CHAR_TICK: u8 = b'`';

/// `sizeof(stoken_t.val)` in the original: 31 bytes of value and a NUL.
pub(crate) const TOKEN_SIZE: usize = 32;
/// `LIBINJECTION_SQLI_MAX_TOKENS`: a fingerprint never has more tokens.
pub(crate) const MAX_TOKENS: usize = 5;
/// The original's `tokenvec[8]`; folding uses slots `0..=MAX_TOKENS`.
const TOKENVEC_SIZE: usize = 8;

/// `stoken_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Token {
    /// Offset of the value in the input.
    pub(crate) pos: usize,
    /// Length of the stored value: at most 31, not the length in the input.
    pub(crate) len: usize,
    /// Number of leading `@` of a variable.
    pub(crate) count: u8,
    pub(crate) kind: u8,
    pub(crate) str_open: u8,
    pub(crate) str_close: u8,
    /// The value, truncated to 31 bytes and zero-padded like the C buffer.
    pub(crate) val: [u8; TOKEN_SIZE],
}

impl Token {
    /// `st_assign_char`.
    fn assign_char(&mut self, kind: u8, pos: usize, value: u8) {
        self.kind = kind;
        self.pos = pos;
        self.len = 1;
        self.val[0] = value;
        self.val[1] = 0;
    }

    /// `st_assign`. `value` starts where the C pointer points; `len` is the
    /// length the caller asks for. The original keeps only the first 31
    /// bytes, and records that truncated length as the token's length.
    fn assign(&mut self, kind: u8, pos: usize, len: usize, value: &[u8]) {
        let last = len.min(TOKEN_SIZE - 1).min(value.len());
        self.kind = kind;
        self.pos = pos;
        self.len = last;
        for (dst, src) in self.val.iter_mut().zip(value.iter().take(last)) {
            *dst = *src;
        }
        if let Some(end) = self.val.get_mut(last) {
            *end = 0;
        }
    }

    /// The stored value, `val[..len]`.
    pub(crate) fn value(&self) -> &[u8] {
        self.val.get(..self.len).unwrap_or(&[])
    }

    /// The value as C reads it through a `char *`: up to the first NUL. It
    /// is shorter than [`Token::value`] when the input had a NUL in it.
    pub(crate) fn c_str(&self) -> &[u8] {
        let end = self.val.iter().position(|&b| b == 0).unwrap_or(TOKEN_SIZE);
        self.val.get(..end).unwrap_or(&[])
    }

    /// `cstrcasecmp(word, val, len) == 0`.
    fn is_word(&self, word: &[u8]) -> bool {
        cstrcasecmp(word, self.value()) == 0
    }

    /// `st_is_arithmetic_op`.
    fn is_arithmetic_op(&self) -> bool {
        self.kind == TYPE_OPERATOR
            && self.len == 1
            && matches!(self.val[0], b'*' | b'/' | b'-' | b'+' | b'%')
    }

    /// `st_is_unary_op`.
    fn is_unary_op(&self) -> bool {
        if self.kind != TYPE_OPERATOR {
            return false;
        }
        match self.len {
            1 => matches!(self.val[0], b'+' | b'-' | b'!' | b'~'),
            2 => self.val[0] == b'!' && self.val[1] == b'!',
            3 => self.is_word(b"NOT"),
            _ => false,
        }
    }
}

/// The fingerprint of an input judged to be SQL injection: one type byte per
/// folded token, at most [`MAX_TOKENS`] of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    bytes: [u8; MAX_TOKENS],
    len: usize,
}

impl Fingerprint {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// `struct libinjection_sqli_state`, without the lookup callback (the
/// built-in table is the only one used) and the counters nothing reads.
pub(crate) struct State<'a> {
    s: &'a [u8],
    flags: u32,
    pos: usize,
    tokenvec: [Token; TOKENVEC_SIZE],
    /// The token being produced. The original points `current` into
    /// `tokenvec`; here the folder copies it into the slot after each call,
    /// which leaves the same bytes in the same places.
    current: Token,
    /// NUL-terminated, as in the original; see [`State::fingerprint_bytes`].
    fingerprint: [u8; 8],
    stats_comment_ddx: usize,
    stats_comment_hash: usize,
    stats_tokens: usize,
}

impl<'a> State<'a> {
    /// `libinjection_sqli_init`.
    pub(crate) fn new(s: &'a [u8], flags: u32) -> Self {
        State {
            s,
            flags: if flags == 0 {
                FLAG_QUOTE_NONE | FLAG_SQL_ANSI
            } else {
                flags
            },
            pos: 0,
            tokenvec: [Token::default(); TOKENVEC_SIZE],
            current: Token::default(),
            fingerprint: [0; 8],
            stats_comment_ddx: 0,
            stats_comment_hash: 0,
            stats_tokens: 0,
        }
    }

    /// The token produced by the last [`State::tokenize`] call.
    pub(crate) fn current(&self) -> &Token {
        &self.current
    }

    /// `libinjection_sqli_get_token`: slot `i` after [`State::fold`].
    pub(crate) fn token(&self, i: usize) -> Token {
        self.tokenvec.get(i).copied().unwrap_or_default()
    }

    fn token_mut(&mut self, i: usize) -> Option<&mut Token> {
        self.tokenvec.get_mut(i)
    }

    fn kind(&self, i: usize) -> u8 {
        self.token(i).kind
    }

    fn set_kind(&mut self, i: usize, kind: u8) {
        if let Some(token) = self.token_mut(i) {
            token.kind = kind;
        }
    }

    /// `st_copy(&tokenvec[i], &token)`.
    fn put(&mut self, i: usize, token: Token) {
        if let Some(slot) = self.token_mut(i) {
            *slot = token;
        }
    }

    /// `s[i]`. Every caller has checked the bound exactly where the original
    /// does; where the original reads without a check, the comment at the
    /// call says why the index is inside the input.
    fn byte(&self, i: usize) -> u8 {
        self.s.get(i).copied().unwrap_or(0)
    }

    /// The fingerprint as C sees it: up to the first NUL.
    fn fingerprint_bytes(&self) -> &[u8] {
        let end = self
            .fingerprint
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(MAX_TOKENS);
        self.fingerprint.get(..end).unwrap_or(&[])
    }

    /// `libinjection_sqli_fingerprint`: fingerprints the input in one
    /// context, which is a quoting assumption and a comment dialect.
    pub(crate) fn fingerprint(&mut self, flags: u32) -> &[u8] {
        // libinjection_sqli_reset: everything but the input starts over,
        // including the counters `reparse_as_mysql` and the whitelist read.
        *self = State::new(self.s, flags);

        let tlen = self.fold();

        // PHP runs a backtick-quoted string as a shell command, so an empty,
        // unclosed backtick at the end acts as a comment.
        if tlen > 2 {
            let last = self.token(tlen - 1);
            if last.kind == TYPE_BAREWORD
                && last.str_open == CHAR_TICK
                && last.len == 0
                && last.str_close == 0
            {
                self.set_kind(tlen - 1, TYPE_COMMENT);
            }
        }

        for i in 0..tlen {
            let kind = self.kind(i);
            if let Some(slot) = self.fingerprint.get_mut(i) {
                *slot = kind;
            }
        }
        if let Some(slot) = self.fingerprint.get_mut(tlen) {
            *slot = 0;
        }

        // A token the tokenizer could not classify safely poisons the whole
        // fingerprint: it collapses to "X", which is in the blacklist.
        if self.fingerprint_bytes().contains(&TYPE_EVIL) {
            self.fingerprint = [0; 8];
            self.fingerprint[0] = TYPE_EVIL;
            if let Some(first) = self.token_mut(0) {
                first.val = [0; TOKEN_SIZE];
                first.kind = TYPE_EVIL;
                first.val[0] = TYPE_EVIL;
            }
            self.set_kind(1, TYPE_NONE);
        }

        self.fingerprint_bytes()
    }

    /// `libinjection_sqli_blacklist`: is the fingerprint a known SQLi one.
    fn blacklist(&self) -> bool {
        let fp = self.fingerprint_bytes();
        if fp.is_empty() {
            return false;
        }
        // The table stores fingerprints upper-cased and prefixed with '0'
        // so that they share one sorted array with the keywords.
        let mut key = [0u8; MAX_TOKENS + 1];
        key[0] = b'0';
        for (dst, src) in key.iter_mut().skip(1).zip(fp) {
            *dst = src.to_ascii_uppercase();
        }
        let key = key.get(..fp.len() + 1).unwrap_or(&[]);
        lookup_word(key) == TYPE_FINGERPRINT
    }

    /// `libinjection_sqli_not_whitelist`: given a blacklisted fingerprint,
    /// returns false for the shapes the original excuses as likely benign.
    fn not_whitelist(&self) -> bool {
        let fp = self.fingerprint_bytes();
        let tlen = fp.len();

        if tlen > 1 && fp.last() == Some(&TYPE_COMMENT) && self.contains_sp_password() {
            return true;
        }

        match tlen {
            2 => {
                let t0 = self.token(0);
                let t1 = self.token(1);

                if fp.get(1) == Some(&TYPE_UNION) {
                    // A bare "1 union" is too common in prose; it counts
                    // only when something was folded or skipped to get there.
                    return self.stats_tokens != 2;
                }
                if t1.val[0] == b'#' {
                    return false;
                }
                if t0.kind == TYPE_BAREWORD && t1.kind == TYPE_COMMENT && t1.val[0] != b'/' {
                    return false;
                }
                if t0.kind == TYPE_NUMBER && t1.kind == TYPE_COMMENT && t1.val[0] == b'/' {
                    return true;
                }
                if t0.kind == TYPE_NUMBER && t1.kind == TYPE_COMMENT {
                    if self.stats_tokens > 2 {
                        return true;
                    }
                    // The original looks at the input byte at offset
                    // `tokenvec[0].len`, that is, it assumes the number
                    // starts the input and was not truncated. With exactly
                    // two tokens, a number and a comment of at least two
                    // bytes (or a one-byte '#', which the comparisons below
                    // never look past), both offsets are inside the input.
                    let ch = self.byte(t0.len);
                    // `ch <= 32` on a signed `char`: every byte from 0x80
                    // up counts as whitespace here, as on x86-64.
                    if i8::from_ne_bytes([ch]) <= 32 {
                        return true;
                    }
                    if ch == b'/' && self.byte(t0.len + 1) == b'*' {
                        return true;
                    }
                    if ch == b'-' && self.byte(t0.len + 1) == b'-' {
                        return true;
                    }
                    return false;
                }
                if t1.len > 2 && t1.val[0] == b'-' {
                    return false;
                }
                true
            }
            3 => {
                let t0 = self.token(0);
                let t1 = self.token(1);
                let t2 = self.token(2);

                if fp == b"sos" || fp == b"s&s" {
                    // ...foo' + 'bar...: the input opens inside one string
                    // and ends inside another of the same quote.
                    return t0.str_open == 0 && t2.str_close == 0 && t0.str_close == t2.str_open;
                }
                if matches!(fp, b"s&n" | b"n&1" | b"1&1" | b"1&v" | b"1&s") {
                    // "sexy and 17" is prose; "sexy and 17<18" is not.
                    if self.stats_tokens == 3 {
                        return false;
                    }
                } else if t1.kind == TYPE_KEYWORD {
                    // Only INTO OUTFILE / INTO DUMPFILE are kept. The
                    // original compares the first four bytes against
                    // "INTO" with `cstrcasecmp(.., 4)`, which is zero only
                    // for an exact match of a four-byte string.
                    let head = t1.val.get(..4).unwrap_or(&[]);
                    if t1.len < 5 || cstrcasecmp(b"INTO", head) != 0 {
                        return false;
                    }
                }
                true
            }
            _ => true,
        }
    }

    /// `my_memmem(s, slen, "sp_password", ..)`.
    fn contains_sp_password(&self) -> bool {
        const NEEDLE: &[u8] = b"sp_password";
        self.s.windows(NEEDLE.len()).any(|window| window == NEEDLE)
    }

    /// `libinjection_sqli_check_fingerprint`.
    fn check_fingerprint(&self) -> bool {
        self.blacklist() && self.not_whitelist()
    }

    /// `reparse_as_mysql`: the ANSI pass saw `--x` or `#`, which MySQL reads
    /// differently, so the same quoting context is tried again as MySQL.
    fn reparse_as_mysql(&self) -> bool {
        self.stats_comment_ddx != 0 || self.stats_comment_hash != 0
    }

    fn check_context(&mut self, flags: u32) -> bool {
        self.fingerprint(flags);
        self.check_fingerprint()
    }

    /// `libinjection_is_sqli`. On a hit the fingerprint of the context that
    /// matched is left in the state.
    pub(crate) fn is_sqli(&mut self) -> bool {
        if self.s.is_empty() {
            return false;
        }

        if self.check_context(FLAG_QUOTE_NONE | FLAG_SQL_ANSI) {
            return true;
        }
        if self.reparse_as_mysql() && self.check_context(FLAG_QUOTE_NONE | FLAG_SQL_MYSQL) {
            return true;
        }

        // The input may land inside a quoted string of the query: parse it
        // as if it began right after an opening quote.
        if self.s.contains(&CHAR_SINGLE) {
            if self.check_context(FLAG_QUOTE_SINGLE | FLAG_SQL_ANSI) {
                return true;
            }
            if self.reparse_as_mysql() && self.check_context(FLAG_QUOTE_SINGLE | FLAG_SQL_MYSQL) {
                return true;
            }
        }

        // Only MySQL quotes strings with double quotes, so the original
        // tries this context in MySQL mode alone.
        if self.s.contains(&CHAR_DOUBLE) && self.check_context(FLAG_QUOTE_DOUBLE | FLAG_SQL_MYSQL) {
            return true;
        }

        false
    }
}

/// `libinjection_sqli`: the fingerprint if `input` is SQL injection in any
/// of the quoting contexts and comment dialects, otherwise `None`.
pub(crate) fn detect(input: &[u8]) -> Option<Fingerprint> {
    let mut state = State::new(input, 0);
    if !state.is_sqli() {
        return None;
    }
    let fp = state.fingerprint_bytes();
    let mut bytes = [0u8; MAX_TOKENS];
    for (dst, src) in bytes.iter_mut().zip(fp) {
        *dst = *src;
    }
    Some(Fingerprint {
        bytes,
        len: fp.len().min(MAX_TOKENS),
    })
}

/// Results of [`detect`] shared within one inspection of a request: the
/// rules (`@detectSQLi`) and the semantic layer ask about the same values,
/// and the answer depends on the bytes alone.
struct Shared {
    results: std::collections::HashMap<Vec<u8>, Option<Fingerprint>>,
    /// Bytes kept, counting [`ENTRY_OVERHEAD`] for each entry; past
    /// [`MAX_SHARED_BYTES`] results are not kept.
    bytes: usize,
}

/// What the shared results may hold, keys and overhead together: many
/// short values would otherwise cost far more than their bytes.
const MAX_SHARED_BYTES: usize = 1 << 20;
/// What one entry costs beyond its key (allocation, map slot), rounded up.
const ENTRY_OVERHEAD: usize = 160;
/// Entries the shared results may hold.
const MAX_SHARED_ENTRIES: usize = 8192;

thread_local! {
    static SHARED: std::cell::RefCell<Option<Shared>> = const { std::cell::RefCell::new(None) };
}

/// While this lives, [`detect_shared`] keeps its results on this thread.
/// It is made for one inspection, which runs on one thread from start to
/// end, and dropped with it, panic or not.
pub(crate) struct SharedScope(());

impl SharedScope {
    pub(crate) fn new() -> Self {
        SHARED.with(|shared| {
            *shared.borrow_mut() = Some(Shared {
                results: std::collections::HashMap::new(),
                bytes: 0,
            });
        });
        Self(())
    }
}

impl Drop for SharedScope {
    fn drop(&mut self) {
        SHARED.with(|shared| *shared.borrow_mut() = None);
    }
}

/// [`detect`], answered from the results of this inspection when the same
/// bytes were looked at before; outside a [`SharedScope`], [`detect`].
pub(crate) fn detect_shared(input: &[u8]) -> Option<Fingerprint> {
    let known = SHARED.with(|shared| {
        shared
            .borrow()
            .as_ref()
            .and_then(|shared| shared.results.get(input).copied())
    });
    if let Some(result) = known {
        return result;
    }
    let result = detect(input);
    SHARED.with(|shared| {
        if let Some(shared) = shared.borrow_mut().as_mut() {
            let cost = input.len() + ENTRY_OVERHEAD;
            if shared.bytes + cost <= MAX_SHARED_BYTES && shared.results.len() < MAX_SHARED_ENTRIES
            {
                shared.bytes += cost;
                shared.results.insert(input.to_vec(), result);
            }
        }
    });
    result
}

#[cfg(test)]
mod shared_tests {
    use super::*;

    #[test]
    fn shared_results_are_the_results() {
        let inputs: [&[u8]; 4] = [b"1' OR '1'='1", b"hello", b"1 UNION SELECT a FROM b", b""];
        let direct: Vec<_> = inputs.iter().map(|input| detect(input)).collect();
        {
            let _scope = SharedScope::new();
            for _ in 0..3 {
                let shared: Vec<_> = inputs.iter().map(|input| detect_shared(input)).collect();
                assert_eq!(shared, direct);
            }
            SHARED.with(|shared| {
                assert_eq!(shared.borrow().as_ref().map(|s| s.results.len()), Some(4));
            });
        }
        // Gone with the scope; outside one, nothing is kept.
        SHARED.with(|shared| assert!(shared.borrow().is_none()));
        assert_eq!(detect_shared(inputs[0]), direct[0]);
        SHARED.with(|shared| assert!(shared.borrow().is_none()));
    }

    #[test]
    fn shared_results_are_bounded() {
        let _scope = SharedScope::new();
        let large = vec![b'a'; MAX_SHARED_BYTES / 2 + 1];
        let other = vec![b'b'; MAX_SHARED_BYTES / 2 + 1];
        assert_eq!(detect_shared(&large), detect(&large));
        assert_eq!(detect_shared(&other), detect(&other));
        SHARED.with(|shared| {
            let shared = shared.borrow();
            let shared = shared.as_ref().expect("in scope");
            assert_eq!(shared.results.len(), 1);
            assert!(shared.bytes <= MAX_SHARED_BYTES);
        });
    }

    #[test]
    fn many_short_results_are_bounded_by_count() {
        let _scope = SharedScope::new();
        for n in 0..(MAX_SHARED_ENTRIES as u32 + 100) {
            let input = n.to_be_bytes();
            assert_eq!(detect_shared(&input), detect(&input));
        }
        SHARED.with(|shared| {
            let shared = shared.borrow();
            let shared = shared.as_ref().expect("in scope");
            assert!(shared.results.len() <= MAX_SHARED_ENTRIES);
            assert!(shared.bytes <= MAX_SHARED_BYTES);
        });
    }
}
