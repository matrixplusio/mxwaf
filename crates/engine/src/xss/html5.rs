//! HTML5 tokenizer used by the XSS detector.
//!
//! Ported from libinjection v4.0.0 (commit
//! 211782219663f889f471650150df12b623c5766e), files
//! `src/libinjection_html5.c` and `src/libinjection_html5.h`. BSD-3-Clause.
//!
//! Copyright (c) 2012-2016, Nick Galbreath
//! Copyright (c) 2017-2024, libinjection Contributors
//! All rights reserved.
//!
//! This is a faithful port, quirks included: the goal is the same token
//! stream as the original for every input, not a better tokenizer. Where the
//! original leans on C semantics (the string terminator, the signedness of
//! `char`), the same result is produced explicitly and the place is marked.
//!
//! Positions never exceed the input length, so `+ 1` on a position cannot
//! overflow; subtractions that the original leaves unchecked saturate here.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenType {
    DataText,
    TagNameOpen,
    TagNameClose,
    TagNameSelfclose,
    /// Declared upstream but never produced by any state.
    TagData,
    TagClose,
    AttrName,
    AttrValue,
    TagComment,
    Doctype,
}

impl TokenType {
    /// The spelling the upstream test driver prints.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::DataText => "DATA_TEXT",
            Self::TagNameOpen => "TAG_NAME_OPEN",
            Self::TagNameClose => "TAG_NAME_CLOSE",
            Self::TagNameSelfclose => "TAG_NAME_SELFCLOSE",
            Self::TagData => "TAG_DATA",
            Self::TagClose => "TAG_CLOSE",
            Self::AttrName => "ATTR_NAME",
            Self::AttrValue => "ATTR_VALUE",
            Self::TagComment => "TAG_COMMENT",
            Self::Doctype => "DOCTYPE",
        }
    }
}

/// Where in a page the input is assumed to land (`enum html5_flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Context {
    Data,
    ValueNoQuote,
    ValueSingleQuote,
    ValueDoubleQuote,
    ValueBackQuote,
}

impl Context {
    /// In the order `libinjection_xss` tries them.
    pub(crate) const ALL: [Self; 5] = [
        Self::Data,
        Self::ValueNoQuote,
        Self::ValueSingleQuote,
        Self::ValueDoubleQuote,
        Self::ValueBackQuote,
    ];
}

/// Result of one step (`injection_result_t` as returned by `libinjection_h5_next`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A token is available.
    Token,
    /// No further token.
    End,
    /// The original's internal consistency check failed.
    Error,
}

#[derive(Clone, Copy)]
enum State {
    Eof,
    Data,
    TagOpen,
    EndTagOpen,
    TagNameClose,
    TagName,
    BeforeAttributeName,
    AttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueQuote(u8),
    AttributeValueNoQuote,
    AfterAttributeValueQuoted,
    SelfClosingStartTag,
    BogusComment,
    BogusComment2,
    MarkupDeclarationOpen,
    Comment,
    Cdata,
    Doctype,
}

/// What a state does next. The original has states call each other directly;
/// here they hand the next one back so that `advance` runs them in a loop.
/// Inputs such as `</></></>…` would otherwise recurse once per repetition.
enum Flow {
    Done(Step),
    Call(State),
}

pub(crate) struct Tokenizer<'a> {
    s: &'a [u8],
    pos: usize,
    is_close: bool,
    state: State,
    token_start: usize,
    token_len: usize,
    token_type: TokenType,
}

/// `h5_is_white`. The original tests `strchr(" \t\n\v\f\r", ch) != NULL`,
/// and `strchr` finds the terminator when asked for NUL, so NUL counts as
/// white space wherever this is used.
fn is_white(ch: u8) -> bool {
    matches!(ch, 0x00 | b' ' | 0x09..=0x0D)
}

impl<'a> Tokenizer<'a> {
    pub(crate) fn new(input: &'a [u8], context: Context) -> Self {
        let state = match context {
            Context::Data => State::Data,
            Context::ValueNoQuote => State::BeforeAttributeName,
            Context::ValueSingleQuote => State::AttributeValueQuote(b'\''),
            Context::ValueDoubleQuote => State::AttributeValueQuote(b'"'),
            Context::ValueBackQuote => State::AttributeValueQuote(b'`'),
        };
        Self {
            s: input,
            pos: 0,
            is_close: false,
            state,
            token_start: 0,
            token_len: 0,
            // What the original's memset leaves there.
            token_type: TokenType::DataText,
        }
    }

    /// `libinjection_h5_next`. After `Step::Token`, the token accessors
    /// describe the token just produced.
    pub(crate) fn advance(&mut self) -> Step {
        // A state reached by a direct call is not stored: the original only
        // changes the stored state where it assigns `hs->state`.
        let mut run = self.state;
        loop {
            let flow = match run {
                State::Eof => Flow::Done(Step::End),
                State::Data => self.data(),
                State::TagOpen => self.tag_open(),
                State::EndTagOpen => self.end_tag_open(),
                State::TagNameClose => self.tag_name_close(),
                State::TagName => self.tag_name(),
                State::BeforeAttributeName => self.before_attribute_name(),
                State::AttributeName => self.attribute_name(),
                State::AfterAttributeName => self.after_attribute_name(),
                State::BeforeAttributeValue => self.before_attribute_value(),
                State::AttributeValueQuote(quote) => self.attribute_value_quote(quote),
                State::AttributeValueNoQuote => self.attribute_value_no_quote(),
                State::AfterAttributeValueQuoted => self.after_attribute_value_quoted(),
                State::SelfClosingStartTag => self.self_closing_start_tag(),
                State::BogusComment => self.bogus_comment(),
                State::BogusComment2 => self.bogus_comment2(),
                State::MarkupDeclarationOpen => self.markup_declaration_open(),
                State::Comment => self.comment(),
                State::Cdata => self.cdata(),
                State::Doctype => self.doctype(),
            };
            match flow {
                Flow::Done(step) => return step,
                Flow::Call(next) => run = next,
            }
        }
    }

    pub(crate) fn token_type(&self) -> TokenType {
        self.token_type
    }

    /// Offset of the current token in the input.
    pub(crate) fn token_start(&self) -> usize {
        self.token_start
    }

    pub(crate) fn token(&self) -> &'a [u8] {
        // Every state sets a range inside the input; the fallback only keeps
        // this free of a panic path.
        self.token_start
            .checked_add(self.token_len)
            .and_then(|end| self.s.get(self.token_start..end))
            .unwrap_or_default()
    }

    fn at(&self, index: usize) -> Option<u8> {
        self.s.get(index).copied()
    }

    /// `memchr` over the rest of the input, as an offset into the input.
    fn find(&self, from: usize, byte: u8) -> Option<usize> {
        let offset = self.s.get(from..)?.iter().position(|&b| b == byte)?;
        Some(from + offset)
    }

    fn set_token(&mut self, token_type: TokenType, start: usize, len: usize) {
        self.token_type = token_type;
        self.token_start = start;
        self.token_len = len;
    }

    /// Input left from `pos`.
    fn remaining(&self) -> usize {
        self.s.len().saturating_sub(self.pos)
    }

    /// `h5_skip_white`: the first byte that is not skipped, `None` at the
    /// end of the input.
    fn skip_white(&mut self) -> Option<u8> {
        while let Some(ch) = self.at(self.pos) {
            match ch {
                0x00 | b' ' | 0x09..=0x0D => self.pos += 1,
                // The original returns the byte as a plain `char` widened to
                // `int` and uses -1 for the end of input. Where `char` is
                // signed (x86-64, and the reference build this port is
                // checked against) byte 0xFF is -1 as well, so it reads as
                // the end of input. Builds with an unsigned `char` (Linux on
                // aarch64) treat it as an ordinary byte instead.
                0xFF => return None,
                _ => return Some(ch),
            }
        }
        None
    }

    fn data(&mut self) -> Flow {
        if self.s.len() < self.pos {
            return Flow::Done(Step::Error);
        }
        match self.find(self.pos, b'<') {
            None => {
                self.set_token(TokenType::DataText, self.pos, self.remaining());
                self.state = State::Eof;
                if self.token_len == 0 {
                    return Flow::Done(Step::End);
                }
            }
            Some(idx) => {
                self.set_token(TokenType::DataText, self.pos, idx.saturating_sub(self.pos));
                self.pos = idx + 1;
                self.state = State::TagOpen;
                if self.token_len == 0 {
                    return Flow::Call(State::TagOpen);
                }
            }
        }
        Flow::Done(Step::Token)
    }

    fn tag_open(&mut self) -> Flow {
        let Some(ch) = self.at(self.pos) else {
            return Flow::Done(Step::End);
        };
        match ch {
            b'!' => {
                self.pos += 1;
                Flow::Call(State::MarkupDeclarationOpen)
            }
            b'/' => {
                self.pos += 1;
                self.is_close = true;
                Flow::Call(State::EndTagOpen)
            }
            b'?' => {
                self.pos += 1;
                Flow::Call(State::BogusComment)
            }
            // Not in the specification: a comment form of old IE and Safari.
            b'%' => {
                self.pos += 1;
                Flow::Call(State::BogusComment2)
            }
            // NUL starts a tag name too: old IE ignored NUL characters.
            b'a'..=b'z' | b'A'..=b'Z' | 0x00 => Flow::Call(State::TagName),
            _ => {
                if self.pos == 0 {
                    return Flow::Call(State::Data);
                }
                // The `<` that brought us here is text after all.
                self.set_token(TokenType::DataText, self.pos.saturating_sub(1), 1);
                self.state = State::Data;
                Flow::Done(Step::Token)
            }
        }
    }

    fn end_tag_open(&mut self) -> Flow {
        let Some(ch) = self.at(self.pos) else {
            return Flow::Done(Step::End);
        };
        match ch {
            // `pos` stays on the `>`, which therefore becomes text.
            b'>' => Flow::Call(State::Data),
            b'a'..=b'z' | b'A'..=b'Z' => Flow::Call(State::TagName),
            _ => {
                self.is_close = false;
                Flow::Call(State::BogusComment)
            }
        }
    }

    fn tag_name_close(&mut self) -> Flow {
        self.is_close = false;
        self.set_token(TokenType::TagNameClose, self.pos, 1);
        self.pos += 1;
        self.state = if self.pos < self.s.len() {
            State::Data
        } else {
            State::Eof
        };
        Flow::Done(Step::Token)
    }

    fn tag_name(&mut self) -> Flow {
        let mut pos = self.pos;
        while let Some(ch) = self.at(pos) {
            if ch == 0 {
                // NUL is allowed inside a tag name; some old browsers
                // ignored it. This is tested before `is_white`, which would
                // otherwise end the name here.
                pos += 1;
            } else if is_white(ch) {
                self.set_token(
                    TokenType::TagNameOpen,
                    self.pos,
                    pos.saturating_sub(self.pos),
                );
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return Flow::Done(Step::Token);
            } else if ch == b'/' {
                self.set_token(
                    TokenType::TagNameOpen,
                    self.pos,
                    pos.saturating_sub(self.pos),
                );
                self.pos = pos + 1;
                self.state = State::SelfClosingStartTag;
                return Flow::Done(Step::Token);
            } else if ch == b'>' {
                let len = pos.saturating_sub(self.pos);
                if self.is_close {
                    self.set_token(TokenType::TagClose, self.pos, len);
                    self.pos = pos + 1;
                    self.is_close = false;
                    self.state = State::Data;
                } else {
                    self.set_token(TokenType::TagNameOpen, self.pos, len);
                    self.pos = pos;
                    self.state = State::TagNameClose;
                }
                return Flow::Done(Step::Token);
            } else {
                pos += 1;
            }
        }
        self.set_token(TokenType::TagNameOpen, self.pos, self.remaining());
        self.state = State::Eof;
        Flow::Done(Step::Token)
    }

    fn before_attribute_name(&mut self) -> Flow {
        loop {
            match self.skip_white() {
                None => return Flow::Done(Step::End),
                Some(b'/') => {
                    self.pos += 1;
                    // The original inlines this part of the self-closing
                    // state to avoid recursing on a run of slashes.
                    if self.at(self.pos).is_some_and(|ch| ch != b'>') {
                        continue;
                    }
                    return Flow::Call(State::SelfClosingStartTag);
                }
                Some(b'>') => {
                    self.state = State::Data;
                    self.set_token(TokenType::TagNameClose, self.pos, 1);
                    self.pos += 1;
                    return Flow::Done(Step::Token);
                }
                Some(_) => return Flow::Call(State::AttributeName),
            }
        }
    }

    fn attribute_name(&mut self) -> Flow {
        // The first byte belongs to the name whatever it is.
        let mut pos = self.pos + 1;
        while let Some(ch) = self.at(pos) {
            let (state, next) = if is_white(ch) {
                (State::AfterAttributeName, pos + 1)
            } else if ch == b'/' {
                (State::SelfClosingStartTag, pos + 1)
            } else if ch == b'=' {
                (State::BeforeAttributeValue, pos + 1)
            } else if ch == b'>' {
                (State::TagNameClose, pos)
            } else {
                pos += 1;
                continue;
            };
            self.set_token(TokenType::AttrName, self.pos, pos.saturating_sub(self.pos));
            self.state = state;
            self.pos = next;
            return Flow::Done(Step::Token);
        }
        self.set_token(TokenType::AttrName, self.pos, self.remaining());
        self.state = State::Eof;
        self.pos = self.s.len();
        Flow::Done(Step::Token)
    }

    fn after_attribute_name(&mut self) -> Flow {
        match self.skip_white() {
            None => Flow::Done(Step::End),
            Some(b'/') => {
                self.pos += 1;
                Flow::Call(State::SelfClosingStartTag)
            }
            Some(b'=') => {
                self.pos += 1;
                Flow::Call(State::BeforeAttributeValue)
            }
            Some(b'>') => Flow::Call(State::TagNameClose),
            Some(_) => Flow::Call(State::AttributeName),
        }
    }

    fn before_attribute_value(&mut self) -> Flow {
        match self.skip_white() {
            None => {
                self.state = State::Eof;
                Flow::Done(Step::End)
            }
            Some(quote @ (b'"' | b'\'' | b'`')) => Flow::Call(State::AttributeValueQuote(quote)),
            Some(_) => Flow::Call(State::AttributeValueNoQuote),
        }
    }

    fn attribute_value_quote(&mut self, quote: u8) -> Flow {
        // Skip the opening quote, except at offset 0: there this is the
        // starting context and the input begins inside the value.
        if self.pos > 0 {
            self.pos += 1;
        }
        match self.find(self.pos, quote) {
            None => {
                self.set_token(TokenType::AttrValue, self.pos, self.remaining());
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(TokenType::AttrValue, self.pos, idx.saturating_sub(self.pos));
                self.state = State::AfterAttributeValueQuoted;
                self.pos = idx + 1;
            }
        }
        Flow::Done(Step::Token)
    }

    fn attribute_value_no_quote(&mut self) -> Flow {
        let mut pos = self.pos;
        while let Some(ch) = self.at(pos) {
            if is_white(ch) {
                self.set_token(TokenType::AttrValue, self.pos, pos.saturating_sub(self.pos));
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return Flow::Done(Step::Token);
            } else if ch == b'>' {
                self.set_token(TokenType::AttrValue, self.pos, pos.saturating_sub(self.pos));
                self.pos = pos;
                self.state = State::TagNameClose;
                return Flow::Done(Step::Token);
            }
            pos += 1;
        }
        self.state = State::Eof;
        self.set_token(TokenType::AttrValue, self.pos, self.remaining());
        Flow::Done(Step::Token)
    }

    fn after_attribute_value_quoted(&mut self) -> Flow {
        let Some(ch) = self.at(self.pos) else {
            return Flow::Done(Step::End);
        };
        if is_white(ch) {
            self.pos += 1;
            Flow::Call(State::BeforeAttributeName)
        } else if ch == b'/' {
            self.pos += 1;
            Flow::Call(State::SelfClosingStartTag)
        } else if ch == b'>' {
            self.set_token(TokenType::TagNameClose, self.pos, 1);
            self.pos += 1;
            self.state = State::Data;
            Flow::Done(Step::Token)
        } else {
            Flow::Call(State::BeforeAttributeName)
        }
    }

    fn self_closing_start_tag(&mut self) -> Flow {
        let Some(ch) = self.at(self.pos) else {
            return Flow::Done(Step::End);
        };
        if ch == b'>' {
            // Every path here has just stepped over a `/`.
            self.set_token(TokenType::TagNameSelfclose, self.pos.saturating_sub(1), 2);
            self.state = State::Data;
            self.pos += 1;
            Flow::Done(Step::Token)
        } else {
            Flow::Call(State::BeforeAttributeName)
        }
    }

    fn bogus_comment(&mut self) -> Flow {
        match self.find(self.pos, b'>') {
            None => {
                self.set_token(TokenType::TagComment, self.pos, self.remaining());
                self.pos = self.s.len();
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(
                    TokenType::TagComment,
                    self.pos,
                    idx.saturating_sub(self.pos),
                );
                self.pos = idx + 1;
                self.state = State::Data;
            }
        }
        Flow::Done(Step::Token)
    }

    /// The `<% … %>` form.
    fn bogus_comment2(&mut self) -> Flow {
        let mut pos = self.pos;
        loop {
            let closing = self
                .find(pos, b'%')
                .and_then(|idx| self.at(idx + 1).map(|next| (idx, next)));
            let Some((idx, next)) = closing else {
                self.set_token(TokenType::TagComment, self.pos, self.remaining());
                self.pos = self.s.len();
                self.state = State::Eof;
                return Flow::Done(Step::Token);
            };
            if next != b'>' {
                pos = idx + 1;
                continue;
            }
            self.set_token(
                TokenType::TagComment,
                self.pos,
                idx.saturating_sub(self.pos),
            );
            self.pos = idx + 2;
            self.state = State::Data;
            return Flow::Done(Step::Token);
        }
    }

    fn markup_declaration_open(&mut self) -> Flow {
        let rest = self.s.get(self.pos..).unwrap_or_default();
        if rest
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"DOCTYPE"))
        {
            Flow::Call(State::Doctype)
        } else if rest.starts_with(b"[CDATA[") {
            // Upper case only, unlike DOCTYPE.
            self.pos += 7;
            Flow::Call(State::Cdata)
        } else if rest.starts_with(b"--") {
            self.pos += 2;
            Flow::Call(State::Comment)
        } else {
            Flow::Call(State::BogusComment)
        }
    }

    /// The rest of the input is one unterminated token.
    fn unterminated(&mut self, token_type: TokenType) -> Flow {
        self.state = State::Eof;
        self.set_token(token_type, self.pos, self.remaining());
        Flow::Done(Step::Token)
    }

    /// A comment ends at `-->` or `-!>`, with any number of NUL bytes
    /// allowed after the first dash, or at the end of the input.
    fn comment(&mut self) -> Flow {
        let end = self.s.len();
        let mut pos = self.pos;
        loop {
            // A dash in the last two bytes cannot start a terminator. Note
            // that `pos` is left where the comment body starts, unlike the
            // bogus comment states.
            let idx = match self.find(pos, b'-') {
                Some(idx) if idx + 3 <= end => idx,
                _ => return self.unterminated(TokenType::TagComment),
            };
            let mut offset = 1;
            while self.at(idx + offset) == Some(0) {
                offset += 1;
            }
            let Some(ch) = self.at(idx + offset) else {
                return self.unterminated(TokenType::TagComment);
            };
            if ch != b'-' && ch != b'!' {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            let Some(ch) = self.at(idx + offset) else {
                return self.unterminated(TokenType::TagComment);
            };
            if ch != b'>' {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            self.set_token(
                TokenType::TagComment,
                self.pos,
                idx.saturating_sub(self.pos),
            );
            self.pos = idx + offset;
            self.state = State::Data;
            return Flow::Done(Step::Token);
        }
    }

    /// The content of a CDATA section is reported as text.
    fn cdata(&mut self) -> Flow {
        let end = self.s.len();
        let mut pos = self.pos;
        loop {
            let idx = match self.find(pos, b']') {
                Some(idx) if idx + 3 <= end => idx,
                _ => return self.unterminated(TokenType::DataText),
            };
            if self.at(idx + 1) == Some(b']') && self.at(idx + 2) == Some(b'>') {
                self.state = State::Data;
                self.set_token(TokenType::DataText, self.pos, idx.saturating_sub(self.pos));
                self.pos = idx + 3;
                return Flow::Done(Step::Token);
            }
            pos = idx + 1;
        }
    }

    fn doctype(&mut self) -> Flow {
        match self.find(self.pos, b'>') {
            None => {
                self.state = State::Eof;
                self.set_token(TokenType::Doctype, self.pos, self.remaining());
            }
            Some(idx) => {
                self.state = State::Data;
                self.set_token(TokenType::Doctype, self.pos, idx.saturating_sub(self.pos));
                self.pos = idx + 1;
            }
        }
        Flow::Done(Step::Token)
    }
}
