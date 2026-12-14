// Ported from libinjection v4.0.0 (commit 211782219663f889f471650150df12b623c5766e),
// file src/libinjection_sqli.c (the parse_* functions and
// libinjection_sqli_tokenize). BSD-3-Clause; the full licence text is in
// NOTICE-libinjection at the repository root.
//
// Copyright 2012,2016  Nick Galbreath
// nickg@client9.com
//
// Copyright 2021 LibInjection
//
// https://github.com/libinjection/libinjection

//! The tokenizer: one `parse_*` routine per class of leading byte.
//!
//! Each routine fills `self.current` (or leaves it untouched to produce no
//! token) and returns the offset to continue from, like the original.

use super::data::CHAR_PARSE_MAP;
use super::keywords::{char_is_white, lookup_word, memchr2, memmem, strlencspn, strlenspn};
use super::{
    State, Token, CHAR_DOUBLE, CHAR_SINGLE, CHAR_TICK, FLAG_QUOTE_DOUBLE, FLAG_QUOTE_SINGLE,
    FLAG_SQL_ANSI, FLAG_SQL_MYSQL, TOKEN_SIZE, TYPE_BACKSLASH, TYPE_BAREWORD, TYPE_COLON,
    TYPE_COMMENT, TYPE_DOT, TYPE_EVIL, TYPE_FUNCTION, TYPE_NONE, TYPE_NUMBER, TYPE_OPERATOR,
    TYPE_STRING, TYPE_UNKNOWN, TYPE_VARIABLE,
};

/// The routine that parses a token starting with a given byte; the entries
/// of `char_parse_map` in the original.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CharParser {
    White,
    Operator1,
    Other,
    Char,
    Hash,
    Dash,
    Slash,
    Backslash,
    Operator2,
    String,
    Word,
    Var,
    Number,
    Tick,
    UString,
    QString,
    NQString,
    XString,
    BString,
    EString,
    BWord,
    Money,
}

const HEX_DIGITS: &[u8] = b"0123456789ABCDEFabcdef";
const BINARY_DIGITS: &[u8] = b"01";

/// `is_backslash_escaped(end, start)`: whether the byte after offset `end`
/// is escaped, that is, whether an odd number of backslashes ends at `end`,
/// looking no further back than `start`. `end` is `None` for the original's
/// pointer one before the buffer, where the count is zero.
fn is_backslash_escaped(s: &[u8], end: Option<usize>, start: usize) -> bool {
    let Some(end) = end else {
        return false;
    };
    if end < start {
        return false;
    }
    let run = s
        .get(start..=end)
        .unwrap_or(&[])
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count();
    run & 1 == 1
}

impl State<'_> {
    /// The input from `from` on; empty when `from` is at or past the end,
    /// where the original would be computing a zero length.
    fn tail(&self, from: usize) -> &[u8] {
        self.s.get(from..).unwrap_or(&[])
    }

    /// Offset of the first `byte` at or after `from`.
    fn find(&self, from: usize, byte: u8) -> Option<usize> {
        self.tail(from)
            .iter()
            .position(|&b| b == byte)
            .map(|offset| from + offset)
    }

    /// `st_assign(current, kind, pos, len, s + pos)`.
    fn assign(&mut self, kind: u8, pos: usize, len: usize) {
        let value = self.s.get(pos..).unwrap_or(&[]);
        self.current.assign(kind, pos, len, value);
    }

    fn parse_white(&mut self) -> usize {
        self.pos + 1
    }

    fn parse_operator1(&mut self) -> usize {
        let pos = self.pos;
        self.current.assign_char(TYPE_OPERATOR, pos, self.byte(pos));
        pos + 1
    }

    fn parse_other(&mut self) -> usize {
        let pos = self.pos;
        self.current.assign_char(TYPE_UNKNOWN, pos, self.byte(pos));
        pos + 1
    }

    /// The byte is its own token type: one of `; , ( ) { }`.
    fn parse_char(&mut self) -> usize {
        let pos = self.pos;
        let ch = self.byte(pos);
        self.current.assign_char(ch, pos, ch);
        pos + 1
    }

    fn parse_eol_comment(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        match self.find(pos, b'\n') {
            None => {
                self.assign(TYPE_COMMENT, pos, slen - pos);
                slen
            }
            Some(end) => {
                self.assign(TYPE_COMMENT, pos, end - pos);
                end + 1
            }
        }
    }

    /// `#` is an operator in ANSI mode and starts a comment in MySQL mode.
    /// Either way it is counted, so that the ANSI pass asks for a MySQL one.
    fn parse_hash(&mut self) -> usize {
        self.stats_comment_hash = self.stats_comment_hash.saturating_add(1);
        if self.flags & FLAG_SQL_MYSQL != 0 {
            self.stats_comment_hash = self.stats_comment_hash.saturating_add(1);
            self.parse_eol_comment()
        } else {
            self.current.assign_char(TYPE_OPERATOR, self.pos, b'#');
            self.pos + 1
        }
    }

    fn parse_dash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        // `--` followed by whitespace or the end is a comment everywhere;
        // `--x` is a comment in ANSI SQL but two unary minuses in MySQL.
        let second_dash = self.byte(pos + 1) == b'-';
        if (pos + 2 < slen && second_dash && char_is_white(self.byte(pos + 2)))
            || (pos + 2 == slen && second_dash)
        {
            self.parse_eol_comment()
        } else if pos + 1 < slen && second_dash && self.flags & FLAG_SQL_ANSI != 0 {
            self.stats_comment_ddx = self.stats_comment_ddx.saturating_add(1);
            self.parse_eol_comment()
        } else {
            self.current.assign_char(TYPE_OPERATOR, pos, b'-');
            pos + 1
        }
    }

    fn parse_slash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 1 == slen || self.byte(pos + 1) != b'*' {
            return self.parse_operator1();
        }

        // Past the opening `/*`.
        let body = self.tail(pos + 2);
        let close = memchr2(body, b'*', b'/');
        let clen = match close {
            None => slen - pos,
            Some(offset) => offset + 4,
        };

        // PostgreSQL nests comments and MySQL runs the inside of `/*!`, so
        // neither can be skipped as a comment: both poison the fingerprint.
        // The original searches for the nested `/*` in a window that reaches
        // one byte into the closing `*/`, hence `offset + 1`.
        let mut kind = TYPE_COMMENT;
        let nested = close.is_some_and(|offset| {
            memchr2(body.get(..offset + 1).unwrap_or(body), b'/', b'*').is_some()
        });
        if nested || (pos + 2 < slen && self.byte(pos + 2) == b'!') {
            kind = TYPE_EVIL;
        }

        self.assign(kind, pos, clen);
        pos + clen
    }

    fn parse_backslash(&mut self) -> usize {
        let pos = self.pos;
        // `\N`, capital only, is MySQL's alias for NULL.
        if pos + 1 < self.s.len() && self.byte(pos + 1) == b'N' {
            self.assign(TYPE_NUMBER, pos, 2);
            pos + 2
        } else {
            self.current
                .assign_char(TYPE_BACKSLASH, pos, self.byte(pos));
            pos + 1
        }
    }

    fn parse_operator2(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;

        if pos + 1 >= slen {
            return self.parse_operator1();
        }

        if pos + 2 < slen
            && self.byte(pos) == b'<'
            && self.byte(pos + 1) == b'='
            && self.byte(pos + 2) == b'>'
        {
            self.assign(TYPE_OPERATOR, pos, 3);
            return pos + 3;
        }

        // The table decides the type: `&&` and `||` are logic operators.
        let kind = lookup_word(self.s.get(pos..pos + 2).unwrap_or(&[]));
        if kind != 0 {
            self.assign(kind, pos, 2);
            return pos + 2;
        }

        if self.byte(pos) == b':' {
            self.assign(TYPE_COLON, pos, 1);
            pos + 1
        } else {
            self.parse_operator1()
        }
    }

    /// `parse_string_core`: a string body starting `offset` bytes after
    /// `pos` and running to the next `delim` that is neither
    /// backslash-escaped nor doubled. `offset` is 0 when the opening quote
    /// is only assumed (the input is taken to start inside a string).
    fn parse_string_core(&mut self, pos: usize, delim: u8, offset: usize) -> usize {
        let slen = self.s.len();
        let start = pos + offset;
        let mut qpos = self.find(start, delim);

        self.current.str_open = if offset > 0 { delim } else { 0 };

        loop {
            let Some(q) = qpos else {
                // No closing quote: the string runs to the end of the input.
                self.assign(TYPE_STRING, start, slen.saturating_sub(start));
                self.current.str_close = 0;
                return slen;
            };
            if is_backslash_escaped(self.s, q.checked_sub(1), start) {
                qpos = self.find(q + 1, delim);
            } else if q + 1 < slen && self.byte(q + 1) == delim {
                qpos = self.find(q + 2, delim);
            } else {
                self.assign(TYPE_STRING, start, q - start);
                self.current.str_close = delim;
                return q + 1;
            }
        }
    }

    fn parse_string(&mut self) -> usize {
        let pos = self.pos;
        self.parse_string_core(pos, self.byte(pos), 1)
    }

    /// `E'...'`, PostgreSQL's escaped string.
    fn parse_estring(&mut self) -> usize {
        let pos = self.pos;
        if pos + 2 >= self.s.len() || self.byte(pos + 1) != CHAR_SINGLE {
            return self.parse_word();
        }
        self.parse_string_core(pos, CHAR_SINGLE, 2)
    }

    /// `U&'...'`, a Unicode string.
    fn parse_ustring(&mut self) -> usize {
        let pos = self.pos;
        if pos + 2 < self.s.len() && self.byte(pos + 1) == b'&' && self.byte(pos + 2) == b'\'' {
            self.pos += 2;
            let next = self.parse_string();
            self.current.str_open = b'u';
            if self.current.str_close == b'\'' {
                self.current.str_close = b'u';
            }
            next
        } else {
            self.parse_word()
        }
    }

    /// Oracle's `q'<delim>...<delim>'`, `offset` bytes after the start of
    /// the token (1 for the `nq'...'` form).
    fn parse_qstring_core(&mut self, offset: usize) -> usize {
        let slen = self.s.len();
        let pos = self.pos + offset;

        if pos >= slen
            || (self.byte(pos) != b'q' && self.byte(pos) != b'Q')
            || pos + 2 >= slen
            || self.byte(pos + 1) != b'\''
        {
            return self.parse_word();
        }

        let mut ch = self.byte(pos + 2);
        // `ch < 33` on a signed `char`: besides controls and the space,
        // every byte from 0x80 up is refused as a delimiter. The original
        // notes that it assumes `char` is signed.
        if i8::from_ne_bytes([ch]) < 33 {
            return self.parse_word();
        }
        ch = match ch {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            other => other,
        };

        match memchr2(self.tail(pos + 3), ch, b'\'') {
            None => {
                self.assign(TYPE_STRING, pos + 3, slen - pos - 3);
                self.current.str_open = b'q';
                self.current.str_close = 0;
                slen
            }
            Some(found) => {
                self.assign(TYPE_STRING, pos + 3, found);
                self.current.str_open = b'q';
                self.current.str_close = b'q';
                pos + 3 + found + 2
            }
        }
    }

    fn parse_qstring(&mut self) -> usize {
        self.parse_qstring_core(0)
    }

    /// MySQL's `N'...'` or Oracle's `nq'...'`.
    fn parse_nqstring(&mut self) -> usize {
        let pos = self.pos;
        if pos + 2 < self.s.len() && self.byte(pos + 1) == CHAR_SINGLE {
            return self.parse_estring();
        }
        self.parse_qstring_core(1)
    }

    /// `b'0101'` and `x'ABCD'` literals. The digit span also takes NUL
    /// bytes; see `c_strchr`.
    fn parse_digit_string(&mut self, digits: &[u8]) -> usize {
        let slen = self.s.len();
        let pos = self.pos;

        if pos + 2 >= slen || self.byte(pos + 1) != b'\'' {
            return self.parse_word();
        }

        let wlen = strlenspn(self.tail(pos + 2), digits);
        if pos + 2 + wlen >= slen || self.byte(pos + 2 + wlen) != b'\'' {
            return self.parse_word();
        }
        self.assign(TYPE_NUMBER, pos, wlen + 3);
        pos + 2 + wlen + 1
    }

    /// SQL Server's `[bracketed name]`.
    fn parse_bword(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        match self.find(pos, b']') {
            None => {
                self.assign(TYPE_BAREWORD, pos, slen - pos);
                slen
            }
            Some(end) => {
                self.assign(TYPE_BAREWORD, pos, end - pos + 1);
                end + 1
            }
        }
    }

    fn parse_word(&mut self) -> usize {
        const DELIMITERS: &[u8] = b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0";
        let pos = self.pos;

        // The one place where this port does not compute what the original
        // computes, although it returns the same thing. The original
        // measures the whole word first, then may split it at a '.' or '`'
        // within the 31 bytes it stored and continue right after that
        // keyword, measuring the rest again for the next token. On
        // `or.1or.1or.1...`, which also keeps folding, that is quadratic in
        // the input. Here the word is first measured only as far as the
        // token buffer reaches; the rest is measured when no split happens,
        // which is the only case where the full length is used, and in that
        // case the whole word is consumed.
        let word = self.tail(pos);
        let head = strlencspn(word.get(..TOKEN_SIZE).unwrap_or(word), DELIMITERS);

        self.assign(TYPE_BAREWORD, pos, head);

        // `SELECT.1` and SELECT`col` are a keyword followed by something
        // else: split at the first '.' or '`' that leaves a known word in
        // front. Only the stored 31 bytes are examined.
        for i in 0..self.current.len {
            let delim = self.current.val.get(i).copied().unwrap_or(0);
            if delim == b'.' || delim == b'`' {
                let kind = lookup_word(self.current.val.get(..i).unwrap_or(&[]));
                if kind != TYPE_NONE && kind != TYPE_BAREWORD {
                    self.current = Token::default();
                    self.assign(kind, pos, i);
                    return pos + i;
                }
            }
        }

        // A word that does not fit in the token buffer is never looked up:
        // it stays a bareword, whatever its first 31 bytes say.
        if head < TOKEN_SIZE {
            let kind = lookup_word(self.current.value());
            self.current.kind = if kind == 0 { TYPE_BAREWORD } else { kind };
            pos + head
        } else {
            pos + head + strlencspn(self.tail(pos + head), DELIMITERS)
        }
    }

    /// MySQL backticks: a quoted identifier, or a function name.
    fn parse_tick(&mut self) -> usize {
        let next = self.parse_string_core(self.pos, CHAR_TICK, 1);
        self.current.kind = if lookup_word(self.current.value()) == TYPE_FUNCTION {
            TYPE_FUNCTION
        } else {
            TYPE_BAREWORD
        };
        next
    }

    fn parse_var(&mut self) -> usize {
        let slen = self.s.len();
        let mut pos = self.pos + 1;

        if pos < slen && self.byte(pos) == b'@' {
            pos += 1;
            self.current.count = 2;
        } else {
            self.current.count = 1;
        }

        // MySQL allows @@`version` and @'name'.
        if pos < slen {
            let ch = self.byte(pos);
            if ch == CHAR_TICK {
                self.pos = pos;
                let next = self.parse_tick();
                self.current.kind = TYPE_VARIABLE;
                return next;
            } else if ch == CHAR_SINGLE || ch == CHAR_DOUBLE {
                self.pos = pos;
                let next = self.parse_string();
                self.current.kind = TYPE_VARIABLE;
                return next;
            }
        }

        let xlen = strlencspn(
            self.tail(pos),
            b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"",
        );
        self.assign(TYPE_VARIABLE, pos, xlen);
        pos + xlen
    }

    fn parse_money(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;

        if pos + 1 == slen {
            self.current.assign_char(TYPE_BAREWORD, pos, b'$');
            return slen;
        }

        // `$1,000.00` or `$1.000,00`; `$....,,,111` passes too.
        let xlen = strlenspn(self.tail(pos + 1), b"0123456789.,");
        if xlen == 0 {
            if self.byte(pos + 1) == b'$' {
                // PostgreSQL `$$ ... $$` string.
                return match memchr2(self.tail(pos + 2), b'$', b'$') {
                    None => {
                        self.assign(TYPE_STRING, pos + 2, slen - (pos + 2));
                        self.current.str_open = b'$';
                        self.current.str_close = 0;
                        slen
                    }
                    Some(found) => {
                        self.assign(TYPE_STRING, pos + 2, found);
                        self.current.str_open = b'$';
                        self.current.str_close = b'$';
                        pos + 2 + found + 2
                    }
                };
            }

            // Maybe a PostgreSQL `$tag$ ... $tag$` string. The accept list
            // is every ASCII letter, in the original's order.
            let xlen = strlenspn(
                self.tail(pos + 1),
                b"abcdefghjiklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            );
            if xlen == 0 {
                self.current.assign_char(TYPE_BAREWORD, pos, b'$');
                return pos + 1;
            }
            if pos + xlen + 1 == slen || self.byte(pos + xlen + 1) != b'$' {
                self.current.assign_char(TYPE_BAREWORD, pos, b'$');
                return pos + 1;
            }

            let body = pos + xlen + 2;
            let tag = self.s.get(pos..body).unwrap_or(&[]);
            match memmem(self.tail(body), tag) {
                None => {
                    self.assign(TYPE_STRING, body, slen - body);
                    self.current.str_open = b'$';
                    self.current.str_close = 0;
                    slen
                }
                Some(found) => {
                    self.assign(TYPE_STRING, body, found);
                    self.current.str_open = b'$';
                    self.current.str_close = b'$';
                    body + found + xlen + 2
                }
            }
        } else if xlen == 1 && self.byte(pos + 1) == b'.' {
            self.parse_word()
        } else {
            self.assign(TYPE_NUMBER, pos, 1 + xlen);
            pos + 1 + xlen
        }
    }

    fn parse_number(&mut self) -> usize {
        let slen = self.s.len();
        let mut pos = self.pos;
        let mut have_e = false;
        let mut have_exp = false;

        if self.byte(pos) == b'0' && pos + 1 < slen {
            let digits = match self.byte(pos + 1) {
                b'X' | b'x' => Some(HEX_DIGITS),
                b'B' | b'b' => Some(BINARY_DIGITS),
                _ => None,
            };
            if let Some(digits) = digits {
                let xlen = strlenspn(self.tail(pos + 2), digits);
                return if xlen == 0 {
                    self.assign(TYPE_BAREWORD, pos, 2);
                    pos + 2
                } else {
                    self.assign(TYPE_NUMBER, pos, 2 + xlen);
                    pos + 2 + xlen
                };
            }
        }

        let start = pos;
        while pos < slen && self.byte(pos).is_ascii_digit() {
            pos += 1;
        }

        if pos < slen && self.byte(pos) == b'.' {
            pos += 1;
            while pos < slen && self.byte(pos).is_ascii_digit() {
                pos += 1;
            }
            if pos - start == 1 {
                self.current.assign_char(TYPE_DOT, start, b'.');
                return pos;
            }
        }

        if pos < slen && matches!(self.byte(pos), b'E' | b'e') {
            have_e = true;
            pos += 1;
            if pos < slen && matches!(self.byte(pos), b'+' | b'-') {
                pos += 1;
            }
            while pos < slen && self.byte(pos).is_ascii_digit() {
                have_exp = true;
                pos += 1;
            }
        }

        // Oracle's float and double suffixes. The suffix is taken only when
        // what follows cannot continue a word, except that `1fUNION` is
        // read as `1f UNION`.
        if pos < slen && matches!(self.byte(pos), b'd' | b'D' | b'f' | b'F') {
            if pos + 1 == slen {
                pos += 1;
            } else {
                let next = self.byte(pos + 1);
                if char_is_white(next) || next == b';' || next == b'u' || next == b'U' {
                    pos += 1;
                }
            }
        }

        // `1.e` with no exponent digits is dropped without producing a
        // token: MySQL ignores it too, so `1.e(1)` must fingerprint as `(1)`.
        if !(have_e && !have_exp) {
            self.assign(TYPE_NUMBER, start, pos - start);
        }
        pos
    }

    /// `libinjection_sqli_tokenize`: produces the next token in
    /// `self.current` and returns true, or returns false at the end.
    pub(crate) fn tokenize(&mut self) -> bool {
        let slen = self.s.len();
        if slen == 0 {
            return false;
        }

        self.current = Token::default();

        // In a quoted context the input is taken to start inside a string.
        if self.pos == 0 && self.flags & (FLAG_QUOTE_SINGLE | FLAG_QUOTE_DOUBLE) != 0 {
            let delim = if self.flags & FLAG_QUOTE_SINGLE != 0 {
                CHAR_SINGLE
            } else {
                CHAR_DOUBLE
            };
            self.pos = self.parse_string_core(0, delim, 0);
            self.stats_tokens = self.stats_tokens.saturating_add(1);
            return true;
        }

        while self.pos < slen {
            let parser = CHAR_PARSE_MAP
                .get(usize::from(self.byte(self.pos)))
                .copied()
                .unwrap_or(CharParser::White);
            self.pos = match parser {
                CharParser::White => self.parse_white(),
                CharParser::Operator1 => self.parse_operator1(),
                CharParser::Other => self.parse_other(),
                CharParser::Char => self.parse_char(),
                CharParser::Hash => self.parse_hash(),
                CharParser::Dash => self.parse_dash(),
                CharParser::Slash => self.parse_slash(),
                CharParser::Backslash => self.parse_backslash(),
                CharParser::Operator2 => self.parse_operator2(),
                CharParser::String => self.parse_string(),
                CharParser::Word => self.parse_word(),
                CharParser::Var => self.parse_var(),
                CharParser::Number => self.parse_number(),
                CharParser::Tick => self.parse_tick(),
                CharParser::UString => self.parse_ustring(),
                CharParser::QString => self.parse_qstring(),
                CharParser::NQString => self.parse_nqstring(),
                CharParser::XString => self.parse_digit_string(HEX_DIGITS),
                CharParser::BString => self.parse_digit_string(BINARY_DIGITS),
                CharParser::EString => self.parse_estring(),
                CharParser::BWord => self.parse_bword(),
                CharParser::Money => self.parse_money(),
            };

            if self.current.kind != TYPE_NONE {
                self.stats_tokens = self.stats_tokens.saturating_add(1);
                return true;
            }
        }
        false
    }
}
