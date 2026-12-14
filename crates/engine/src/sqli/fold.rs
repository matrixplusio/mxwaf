// Ported from libinjection v4.0.0 (commit 211782219663f889f471650150df12b623c5766e),
// file src/libinjection_sqli.c (syntax_merge_words and
// libinjection_sqli_fold). BSD-3-Clause; the full licence text is in
// NOTICE-libinjection at the repository root.
//
// Copyright 2012,2016  Nick Galbreath
// nickg@client9.com
//
// Copyright 2021 LibInjection
//
// https://github.com/libinjection/libinjection

//! Folding: reduces the token stream to at most five tokens by merging
//! multi-word keywords and collapsing sub-expressions, so that equivalent
//! injections share a fingerprint.
//!
//! The rule order and every index adjustment follow the original line by
//! line. The rules are order-dependent and the detector's blacklist was
//! built from this exact reduction, so none of it may be rearranged.

use super::keywords::lookup_word;
use super::{
    State, Token, MAX_TOKENS, TOKEN_SIZE, TYPE_BACKSLASH, TYPE_BAREWORD, TYPE_COLLATE, TYPE_COMMA,
    TYPE_COMMENT, TYPE_DOT, TYPE_EVIL, TYPE_EXPRESSION, TYPE_FUNCTION, TYPE_GROUP, TYPE_KEYWORD,
    TYPE_LEFTBRACE, TYPE_LEFTPARENS, TYPE_LOGIC_OPERATOR, TYPE_NONE, TYPE_NUMBER, TYPE_OPERATOR,
    TYPE_RIGHTBRACE, TYPE_RIGHTPARENS, TYPE_SEMICOLON, TYPE_SQLTYPE, TYPE_STRING, TYPE_TSQL,
    TYPE_UNION, TYPE_VARIABLE,
};

/// Words that are functions when followed by `(` although they also occur
/// as column names or pseudo-variables.
const FUNCTION_LIKE_WORDS: [&[u8]; 11] = [
    b"USER_ID",
    b"USER_NAME",
    b"DATABASE",
    b"PASSWORD",
    b"USER",
    b"CURRENT_USER",
    b"CURRENT_DATE",
    b"CURRENT_TIME",
    b"CURRENT_TIMESTAMP",
    b"LOCALTIME",
    b"LOCALTIMESTAMP",
];

impl State<'_> {
    /// Runs the tokenizer with `tokenvec[slot]` as the original's `current`:
    /// the slot receives the token, or is cleared when there is none.
    fn tokenize_into(&mut self, slot: usize) -> bool {
        let more = self.tokenize();
        // With an empty input the original returns before clearing the
        // slot, and `self.current` is still the cleared initial token.
        let token = self.current;
        self.put(slot, token);
        more
    }

    /// `syntax_merge_words`: merges `tokenvec[left]` and the token after it
    /// when together they form a known phrase, such as `UNION` + `ALL`.
    fn syntax_merge_words(&mut self, left: usize) -> bool {
        let a = self.token(left);
        let b = self.token(left + 1);

        if !matches!(
            a.kind,
            TYPE_KEYWORD
                | TYPE_BAREWORD
                | TYPE_OPERATOR
                | TYPE_UNION
                | TYPE_FUNCTION
                | TYPE_EXPRESSION
                | TYPE_TSQL
                | TYPE_SQLTYPE
        ) {
            return false;
        }
        if !matches!(
            b.kind,
            TYPE_KEYWORD
                | TYPE_BAREWORD
                | TYPE_OPERATOR
                | TYPE_UNION
                | TYPE_FUNCTION
                | TYPE_EXPRESSION
                | TYPE_TSQL
                | TYPE_SQLTYPE
                | TYPE_LOGIC_OPERATOR
        ) {
            return false;
        }

        let sz1 = a.len;
        let sz2 = b.len;
        let sz3 = sz1 + sz2 + 1;
        if sz3 >= TOKEN_SIZE {
            return false;
        }

        let mut tmp = [0u8; TOKEN_SIZE];
        let parts = a.value().iter().chain(b" ").chain(b.value());
        for (dst, src) in tmp.iter_mut().zip(parts) {
            *dst = *src;
        }
        let merged = tmp.get(..sz3).unwrap_or(&[]);

        let kind = lookup_word(merged);
        if kind == 0 {
            return false;
        }
        if let Some(slot) = self.token_mut(left) {
            slot.assign(kind, a.pos, sz3, merged);
        }
        true
    }

    /// One step of the original's "get more tokens" loops: reads tokens
    /// into `tokenvec[pos]` until `want` of them are pending after `left`.
    /// A comment is remembered instead of being kept.
    fn fill(
        &mut self,
        more: &mut bool,
        pos: &mut usize,
        left: usize,
        want: usize,
        last_comment: &mut Token,
    ) {
        // `pos - left` is unsigned in the original; it never goes negative,
        // and wrapping keeps the same result if it ever did.
        while *more && *pos <= MAX_TOKENS && pos.wrapping_sub(left) < want {
            *more = self.tokenize_into(*pos);
            if *more {
                if self.current.kind == TYPE_COMMENT {
                    *last_comment = self.current;
                } else {
                    last_comment.kind = TYPE_NONE;
                    *pos += 1;
                }
            }
        }
    }

    /// The original's special cases for a full window of five tokens:
    /// shapes like `1 , ( 1 )` that say nothing by themselves.
    fn is_noise_window(&self) -> bool {
        let k = [
            self.kind(0),
            self.kind(1),
            self.kind(2),
            self.kind(3),
            self.kind(4),
        ];
        (k[0] == TYPE_NUMBER
            && (k[1] == TYPE_OPERATOR || k[1] == TYPE_COMMA)
            && k[2] == TYPE_LEFTPARENS
            && k[3] == TYPE_NUMBER
            && k[4] == TYPE_RIGHTPARENS)
            || (k[0] == TYPE_BAREWORD
                && k[1] == TYPE_OPERATOR
                && k[2] == TYPE_LEFTPARENS
                && (k[3] == TYPE_BAREWORD || k[3] == TYPE_NUMBER)
                && k[4] == TYPE_RIGHTPARENS)
            || (k[0] == TYPE_NUMBER
                && k[1] == TYPE_RIGHTPARENS
                && k[2] == TYPE_COMMA
                && k[3] == TYPE_LEFTPARENS
                && k[4] == TYPE_NUMBER)
            || (k[0] == TYPE_BAREWORD
                && k[1] == TYPE_RIGHTPARENS
                && k[2] == TYPE_OPERATOR
                && k[3] == TYPE_LEFTPARENS
                && k[4] == TYPE_BAREWORD)
    }

    /// `libinjection_sqli_fold`: tokenizes and folds the input; returns how
    /// many tokens are left in `tokenvec`, at most [`MAX_TOKENS`].
    ///
    /// `pos` is where the next token goes; `left` counts the tokens already
    /// settled. Subtractions on them saturate: the original asserts or
    /// argues that they cannot underflow.
    // One branch per rule of the original, in its order, so that each can be
    // checked against the C source; rules with the same effect stay apart.
    #[allow(clippy::if_same_then_else)]
    pub(crate) fn fold(&mut self) -> usize {
        let mut last_comment = Token::default();
        let mut pos: usize = 0;
        let mut left: usize = 0;
        let mut more = true;

        // Skip leading comments, left parentheses, SQL types and unary
        // operators.
        while more {
            more = self.tokenize_into(0);
            let first = self.token(0);
            if !(first.kind == TYPE_COMMENT
                || first.kind == TYPE_LEFTPARENS
                || first.kind == TYPE_SQLTYPE
                || first.is_unary_op())
            {
                break;
            }
        }

        if !more {
            return 0;
        }
        pos += 1;

        loop {
            if pos >= MAX_TOKENS && self.is_noise_window() {
                if pos > MAX_TOKENS {
                    let extra = self.token(MAX_TOKENS);
                    self.put(1, extra);
                    pos = 2;
                } else {
                    pos = 1;
                }
                left = 0;
            }

            if !more || left >= MAX_TOKENS {
                left = pos;
                break;
            }

            self.fill(&mut more, &mut pos, left, 2, &mut last_comment);
            if pos.wrapping_sub(left) < 2 {
                left = pos;
                continue;
            }

            let a = self.token(left);
            let b = self.token(left + 1);

            if a.kind == TYPE_STRING && b.kind == TYPE_STRING {
                // "foo" "bar" is one string in SQL.
                pos = pos.saturating_sub(1);
                continue;
            } else if a.kind == TYPE_SEMICOLON && b.kind == TYPE_SEMICOLON {
                pos = pos.saturating_sub(1);
                continue;
            } else if (a.kind == TYPE_OPERATOR || a.kind == TYPE_LOGIC_OPERATOR)
                && (b.is_unary_op() || b.kind == TYPE_SQLTYPE)
            {
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_LEFTPARENS && b.is_unary_op() {
                pos = pos.saturating_sub(1);
                left = left.saturating_sub(1);
                continue;
            } else if self.syntax_merge_words(left) {
                pos = pos.saturating_sub(1);
                left = left.saturating_sub(1);
                continue;
            } else if a.kind == TYPE_SEMICOLON
                && b.kind == TYPE_FUNCTION
                && matches!(b.val[0], b'I' | b'i')
                && matches!(b.val[1], b'F' | b'f')
            {
                // After a semicolon, IF is the T-SQL statement rather than
                // the function. The test is on the first two bytes only, as
                // in the original, so any function starting with "IF"
                // (IFNULL, for one) is converted as well.
                self.set_kind(left + 1, TYPE_TSQL);
                continue;
            } else if (a.kind == TYPE_BAREWORD || a.kind == TYPE_VARIABLE)
                && b.kind == TYPE_LEFTPARENS
                && FUNCTION_LIKE_WORDS.iter().any(|word| a.is_word(word))
            {
                self.set_kind(left, TYPE_FUNCTION);
                continue;
            } else if a.kind == TYPE_KEYWORD && (a.is_word(b"IN") || a.is_word(b"NOT IN")) {
                // `IN (` is an operator; a lone IN may yet turn out to be
                // part of `IN BOOLEAN MODE`.
                let kind = if b.kind == TYPE_LEFTPARENS {
                    TYPE_OPERATOR
                } else {
                    TYPE_BAREWORD
                };
                self.set_kind(left, kind);
                continue;
            } else if a.kind == TYPE_OPERATOR && (a.is_word(b"LIKE") || a.is_word(b"NOT LIKE")) {
                if b.kind == TYPE_LEFTPARENS {
                    self.set_kind(left, TYPE_FUNCTION);
                }
            } else if a.kind == TYPE_SQLTYPE
                && matches!(
                    b.kind,
                    TYPE_BAREWORD
                        | TYPE_NUMBER
                        | TYPE_SQLTYPE
                        | TYPE_LEFTPARENS
                        | TYPE_FUNCTION
                        | TYPE_VARIABLE
                        | TYPE_STRING
                )
            {
                self.put(left, b);
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_COLLATE && b.kind == TYPE_BAREWORD {
                // Too many collation names to list: a bareword with an
                // underscore after COLLATE is taken to be one. The original
                // uses `strchr`, which stops at a NUL in the value.
                if b.c_str().contains(&b'_') {
                    self.set_kind(left + 1, TYPE_SQLTYPE);
                    left = 0;
                }
            } else if a.kind == TYPE_BACKSLASH {
                if b.is_arithmetic_op() {
                    // T-SQL reads `\%1` as `0 % 1`.
                    self.set_kind(left, TYPE_NUMBER);
                } else {
                    // ...and `\1` as `1`.
                    self.put(left, b);
                    pos = pos.saturating_sub(1);
                }
                left = 0;
                continue;
            } else if (a.kind == TYPE_LEFTPARENS && b.kind == TYPE_LEFTPARENS)
                || (a.kind == TYPE_RIGHTPARENS && b.kind == TYPE_RIGHTPARENS)
            {
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_LEFTBRACE && b.kind == TYPE_BAREWORD {
                // MySQL accepts `select { ``.``.id }`; an empty bareword
                // after `{` is rare enough to be banned outright.
                if b.len == 0 {
                    self.set_kind(left + 1, TYPE_EVIL);
                    return left + 2;
                }
                // ODBC `{foo expr}` is `expr`: drop the `{ foo` part.
                left = 0;
                pos = pos.saturating_sub(2);
                continue;
            } else if b.kind == TYPE_RIGHTBRACE {
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            }

            // No two-token rule applied: look at three.
            self.fill(&mut more, &mut pos, left, 3, &mut last_comment);
            if pos.wrapping_sub(left) < 3 {
                left = pos;
                continue;
            }

            // The LIKE and COLLATE rules above may have changed a type.
            let a = self.token(left);
            let b = self.token(left + 1);
            let c = self.token(left + 2);

            if a.kind == TYPE_NUMBER && b.kind == TYPE_OPERATOR && c.kind == TYPE_NUMBER {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if a.kind == TYPE_OPERATOR
                && b.kind != TYPE_LEFTPARENS
                && c.kind == TYPE_OPERATOR
            {
                left = 0;
                pos = pos.saturating_sub(2);
                continue;
            } else if a.kind == TYPE_LOGIC_OPERATOR && c.kind == TYPE_LOGIC_OPERATOR {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if a.kind == TYPE_VARIABLE
                && b.kind == TYPE_OPERATOR
                && matches!(c.kind, TYPE_VARIABLE | TYPE_NUMBER | TYPE_BAREWORD)
            {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_BAREWORD | TYPE_NUMBER)
                && b.kind == TYPE_OPERATOR
                && matches!(c.kind, TYPE_NUMBER | TYPE_BAREWORD)
            {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if matches!(
                a.kind,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_VARIABLE | TYPE_STRING
            ) && b.kind == TYPE_OPERATOR
                && b.c_str() == b"::"
                && c.kind == TYPE_SQLTYPE
            {
                // PostgreSQL cast, `expr::type`.
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if matches!(
                a.kind,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_STRING | TYPE_VARIABLE
            ) && b.kind == TYPE_COMMA
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_STRING | TYPE_VARIABLE
                )
            {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_EXPRESSION | TYPE_GROUP | TYPE_COMMA)
                && b.is_unary_op()
                && c.kind == TYPE_LEFTPARENS
            {
                // `SELECT + (`, `LIMIT + (`: drop the unary operator.
                self.put(left + 1, c);
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_KEYWORD | TYPE_EXPRESSION | TYPE_GROUP)
                && b.is_unary_op()
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING | TYPE_FUNCTION
                )
            {
                // `select - 1`: drop the unary operator.
                self.put(left + 1, c);
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_COMMA
                && b.is_unary_op()
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING
                )
            {
                // `, -1` becomes `, 1`, and everything is rescanned from
                // the start so that `1, -1` can fold to `1`.
                self.put(left + 1, c);
                left = 0;
                pos = pos.saturating_sub(3);
                continue;
            } else if a.kind == TYPE_COMMA && b.is_unary_op() && c.kind == TYPE_FUNCTION {
                // `1, -sin(1)` becomes `1, sin(1)`.
                self.put(left + 1, c);
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_BAREWORD && b.kind == TYPE_DOT && c.kind == TYPE_BAREWORD {
                // `database.table`: keep the first name.
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if a.kind == TYPE_EXPRESSION && b.kind == TYPE_DOT && c.kind == TYPE_BAREWORD {
                // select . `foo` is select `foo`.
                self.put(left + 1, c);
                pos = pos.saturating_sub(1);
                left = 0;
                continue;
            } else if a.kind == TYPE_FUNCTION
                && b.kind == TYPE_LEFTPARENS
                && c.kind != TYPE_RIGHTPARENS
                && a.is_word(b"USER")
            {
                // USER() takes no argument, so `user(foo)` is not a call
                // to it.
                self.set_kind(left, TYPE_BAREWORD);
            }

            // Nothing folded: the left-most token is settled.
            left += 1;
        }

        // A trailing comment is part of the fingerprint when there is room.
        if left < MAX_TOKENS && last_comment.kind == TYPE_COMMENT {
            self.put(left, last_comment);
            left += 1;
        }

        // A sixth token is sometimes read to settle the type of the fifth.
        left.min(MAX_TOKENS)
    }
}
