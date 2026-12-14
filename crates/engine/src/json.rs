//! A strict JSON reader that flattens a document into named values.
//!
//! The reader exists to answer one question for the rules: what values will
//! the backend see? A lenient backend may accept more than the standard
//! allows, and a WAF that tries to be equally lenient ends up guessing. So
//! this reader accepts what RFC 8259 defines and reports everything else as
//! an error, which the decision layer treats as a finding of its own. It is
//! stricter than the grammar in two places (strings must be valid UTF-8,
//! nesting is bounded) and skips a leading byte-order mark.
//!
//! Every scalar becomes one `(name, value)` pair. The name is the path to it:
//! `json`, then each object key on the way, joined with dots (the elements of
//! an array carry the array's name). A key that
//! occurs twice yields two pairs, so that it does not matter which of them
//! the backend picks. The `json.` prefix follows libmodsecurity; how arrays
//! are named differs between implementations and is not verified.

/// Nesting beyond this is an error. It bounds the recursion, and no
/// legitimate request body comes near it.
const MAX_DEPTH: usize = 64;

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    path: Vec<u8>,
    pairs: Pairs,
    /// Scalars seen, including the ones no longer stored.
    count: usize,
    /// Scalars stored at most; the rest are still validated and counted.
    keep: usize,
    /// Bytes of names and values that may still be stored. Every pair
    /// carries its whole path, so a long key above many values would
    /// otherwise turn a small body into hundreds of megabytes.
    budget: usize,
    over_budget: bool,
    /// Where the string value being read began, and its name, when a cut
    /// document is read: what is there of it is still a value.
    open_value: Option<(usize, Vec<u8>)>,
    tracks_open_value: bool,
}

/// What a document flattens to.
pub(crate) struct Flattened {
    /// At most `keep` pairs.
    pub(crate) pairs: Pairs,
    /// How many pairs the document holds in all.
    pub(crate) count: usize,
    /// The pairs outgrew what a body of this size may expand to; some were
    /// not stored.
    pub(crate) oversized: bool,
}

/// Flattens `input`, storing at most `keep` pairs.
pub(crate) fn flatten(input: &[u8], keep: usize) -> Result<Flattened, String> {
    let mut reader = Reader {
        input,
        at: 0,
        path: b"json".to_vec(),
        pairs: Vec::new(),
        count: 0,
        keep,
        // Ordinary documents expand to a few times their size at most.
        budget: input.len().saturating_mul(8).saturating_add(64 * 1024),
        over_budget: false,
        open_value: None,
        tracks_open_value: false,
    };
    // A byte-order mark is not part of the document; parsers commonly skip it.
    if input.starts_with(b"\xef\xbb\xbf") {
        reader.at = 3;
    }
    reader.blank();
    reader.value(0)?;
    reader.blank();
    if reader.at != input.len() {
        return Err(reader.error("unexpected data after the document"));
    }
    Ok(Flattened {
        pairs: reader.pairs,
        count: reader.count,
        oversized: reader.over_budget,
    })
}

/// How close to the end a parse may stop and still have been stopped by the
/// end: an escape pair or a character cut in half fails a little before it.
const CUT_MARGIN: usize = 16;

/// What can be read of a document cut off at the inspection limit: every value
/// complete before the cut, and the string it fell in. An error is an error in
/// what is there, not the missing end.
pub(crate) fn flatten_prefix(input: &[u8], keep: usize) -> Result<Flattened, String> {
    let mut reader = Reader {
        input,
        at: 0,
        path: b"json".to_vec(),
        pairs: Vec::new(),
        count: 0,
        keep,
        budget: input.len().saturating_mul(8).saturating_add(64 * 1024),
        over_budget: false,
        open_value: None,
        tracks_open_value: true,
    };
    if input.starts_with(b"\xef\xbb\xbf") {
        reader.at = 3;
    }
    reader.blank();
    match reader.value(0) {
        Ok(()) => {
            reader.blank();
            if reader.at != input.len() {
                return Err(reader.error("unexpected data after the document"));
            }
        }
        Err(error) => {
            if reader.at.saturating_add(CUT_MARGIN) < input.len() {
                return Err(error);
            }
            if let Some((start, path)) = reader.open_value.take() {
                let text = unfinished_string(&input[start..]);
                reader.path = path;
                reader.scalar(text);
            }
        }
    }
    Ok(Flattened {
        pairs: reader.pairs,
        count: reader.count,
        oversized: reader.over_budget,
    })
}

/// A string with no end, its opening quote included, decoded as far as its
/// escapes and characters are whole.
fn unfinished_string(raw: &[u8]) -> Vec<u8> {
    for cut in 0..=CUT_MARGIN.min(raw.len().saturating_sub(1)) {
        let mut closed = raw[..raw.len() - cut].to_vec();
        closed.push(b'"');
        let mut reader = Reader {
            input: &closed,
            at: 0,
            path: Vec::new(),
            pairs: Vec::new(),
            count: 0,
            keep: 0,
            budget: 0,
            over_budget: false,
            open_value: None,
            tracks_open_value: false,
        };
        if let Ok(text) = reader.string() {
            if reader.at == closed.len() {
                return text;
            }
        }
    }
    // Not valid as a string, so as it stands: the rules still see the bytes.
    raw[1.min(raw.len())..].to_vec()
}

/// A document as a tree, for checking it against a schema. Numbers keep
/// their text, as written; an object keeps its keys in order, repeated ones
/// included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(Vec<u8>),
    String(Vec<u8>),
    Array(Vec<Value>),
    Object(Vec<(Vec<u8>, Value)>),
}

/// Reads `input` as one document of at most `max_values` values, under the
/// same rules as [`flatten`].
pub(crate) fn parse(input: &[u8], max_values: usize) -> Result<Value, String> {
    let mut reader = Reader {
        input,
        at: 0,
        path: Vec::new(),
        pairs: Vec::new(),
        count: 0,
        keep: max_values,
        budget: 0,
        over_budget: false,
        open_value: None,
        tracks_open_value: false,
    };
    if input.starts_with(b"\xef\xbb\xbf") {
        reader.at = 3;
    }
    reader.blank();
    let value = reader.tree(0)?;
    reader.blank();
    if reader.at != input.len() {
        return Err(reader.error("unexpected data after the document"));
    }
    Ok(value)
}

impl Reader<'_> {
    /// One value and everything in it; `count` counts values against `keep`.
    fn tree(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nested too deeply"));
        }
        self.count += 1;
        if self.count > self.keep {
            return Err(self.error("too many values"));
        }
        let word = |reader: &mut Self, word: &[u8], value: Value| {
            if reader.input[reader.at..].starts_with(word) {
                reader.at += word.len();
                Ok(value)
            } else {
                Err(reader.error("expected a value"))
            }
        };
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut members = Vec::new();
                self.blank();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                    return Ok(Value::Object(members));
                }
                loop {
                    self.blank();
                    if self.peek() != Some(b'"') {
                        return Err(self.error("expected a string key"));
                    }
                    let key = self.string()?;
                    self.blank();
                    self.expect(b':')?;
                    self.blank();
                    members.push((key, self.tree(depth + 1)?));
                    self.blank();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Value::Object(members));
                        }
                        _ => return Err(self.error("expected `,` or `}`")),
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.blank();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    self.blank();
                    items.push(self.tree(depth + 1)?);
                    self.blank();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::Array(items));
                        }
                        _ => return Err(self.error("expected `,` or `]`")),
                    }
                }
            }
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => word(self, b"true", Value::Bool(true)),
            Some(b'f') => word(self, b"false", Value::Bool(false)),
            Some(b'n') => word(self, b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number().map(Value::Number),
            Some(_) => Err(self.error("expected a value")),
            None => Err(self.error("unexpected end")),
        }
    }

    fn error(&self, what: &str) -> String {
        format!("invalid JSON at byte {}: {what}", self.at)
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.at).copied()
    }

    fn blank(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(self.error(&format!("expected `{}`", char::from(byte))))
        }
    }

    fn scalar(&mut self, value: Vec<u8>) {
        self.count += 1;
        if self.pairs.len() >= self.keep {
            return;
        }
        match self.budget.checked_sub(self.path.len() + value.len()) {
            Some(left) => {
                self.budget = left;
                self.pairs.push((self.path.clone(), value));
            }
            None => self.over_budget = true,
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nested too deeply"));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => {
                let start = self.at;
                let text = match self.string() {
                    Ok(text) => text,
                    Err(error) => {
                        // Here and not before the read: a path can be as long
                        // as the body, and a body can hold a value per byte.
                        if self.tracks_open_value {
                            self.open_value = Some((start, self.path.clone()));
                        }
                        return Err(error);
                    }
                };
                self.scalar(text);
                Ok(())
            }
            Some(b't') => self.literal(b"true", b"true"),
            Some(b'f') => self.literal(b"false", b"false"),
            Some(b'n') => self.literal(b"null", b""),
            Some(b'-' | b'0'..=b'9') => {
                let number = self.number()?;
                self.scalar(number);
                Ok(())
            }
            Some(_) => Err(self.error("expected a value")),
            None => Err(self.error("unexpected end")),
        }
    }

    fn literal(&mut self, word: &[u8], value: &[u8]) -> Result<(), String> {
        if !self.input[self.at..].starts_with(word) {
            return Err(self.error("expected a value"));
        }
        self.at += word.len();
        self.scalar(value.to_vec());
        Ok(())
    }

    /// Runs `inner` with `segment` appended to the path.
    fn within(
        &mut self,
        segment: &[u8],
        depth: usize,
        inner: fn(&mut Self, usize) -> Result<(), String>,
    ) -> Result<(), String> {
        let length = self.path.len();
        self.path.push(b'.');
        self.path.extend_from_slice(segment);
        let result = inner(self, depth);
        self.path.truncate(length);
        result
    }

    fn object(&mut self, depth: usize) -> Result<(), String> {
        self.expect(b'{')?;
        self.blank();
        if self.peek() == Some(b'}') {
            self.at += 1;
            // An empty container still has a name, and the name is input.
            self.scalar(Vec::new());
            return Ok(());
        }
        loop {
            self.blank();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected a string key"));
            }
            let key = self.string()?;
            self.blank();
            self.expect(b':')?;
            self.blank();
            self.within(&key, depth + 1, Self::value)?;
            self.blank();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(self.error("expected `,` or `}`")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), String> {
        self.expect(b'[')?;
        self.blank();
        if self.peek() == Some(b']') {
            self.at += 1;
            self.scalar(Vec::new());
            return Ok(());
        }
        loop {
            self.blank();
            // The elements of an array share the array's name: a rule that
            // looks at how a name ends must still see the key.
            self.value(depth + 1)?;
            self.blank();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(self.error("expected `,` or `]`")),
            }
        }
    }

    fn number(&mut self) -> Result<Vec<u8>, String> {
        let start = self.at;
        let digits = |reader: &mut Self| {
            let from = reader.at;
            while reader.peek().is_some_and(|b| b.is_ascii_digit()) {
                reader.at += 1;
            }
            reader.at - from
        };
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        // A leading zero stands alone: `012` is not a number.
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return Err(self.error("expected a digit")),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if digits(self) == 0 {
                return Err(self.error("expected a digit after `.`"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if digits(self) == 0 {
                return Err(self.error("expected a digit in the exponent"));
            }
        }
        Ok(self.input[start..self.at].to_vec())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .input
            .get(self.at..self.at + 4)
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .ok_or_else(|| self.error("expected four hex digits"))?;
        self.at += 4;
        Ok(digits.iter().fold(0, |value, &digit| {
            value << 4 | char::from(digit).to_digit(16).unwrap_or(0)
        }))
    }

    /// A string, with its escapes decoded.
    fn string(&mut self) -> Result<Vec<u8>, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let run = self.at;
            while self
                .peek()
                .is_some_and(|b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.at += 1;
            }
            // The standard requires UTF-8. A parser that tolerates anything
            // else has to guess what the backend will make of it.
            let text = std::str::from_utf8(&self.input[run..self.at]).map_err(|error| {
                format!(
                    "invalid JSON at byte {}: invalid UTF-8",
                    run + error.valid_up_to()
                )
            })?;
            out.extend_from_slice(text.as_bytes());
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    self.escape(&mut out)?;
                }
                Some(_) => return Err(self.error("control character in a string")),
                None => return Err(self.error("unterminated string")),
            }
        }
    }

    fn escape(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        let byte = self
            .peek()
            .ok_or_else(|| self.error("unterminated string"))?;
        self.at += 1;
        let simple = match byte {
            b'"' | b'\\' | b'/' => byte,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let first = self.hex4()?;
                // A surrogate half without its partner is allowed by the
                // grammar and accepted by common parsers; it stands for no
                // character, so it becomes the replacement character.
                let low_half = |reader: &Self| -> Option<u32> {
                    let rest = reader.input.get(reader.at..reader.at + 6)?;
                    let digits = std::str::from_utf8(rest.strip_prefix(b"\\u")?).ok()?;
                    u32::from_str_radix(digits, 16)
                        .ok()
                        .filter(|code| (0xdc00..=0xdfff).contains(code))
                };
                let code = match first {
                    0xd800..=0xdbff => match low_half(self) {
                        Some(second) => {
                            self.at += 6;
                            0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                        }
                        None => 0xfffd,
                    },
                    0xdc00..=0xdfff => 0xfffd,
                    other => other,
                };
                let character = char::from_u32(code).ok_or_else(|| self.error("invalid escape"))?;
                out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                return Ok(());
            }
            _ => return Err(self.error("invalid escape")),
        };
        out.push(simple);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(input: &str) -> Vec<(String, String)> {
        let flat = flatten(input.as_bytes(), usize::MAX).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(flat.pairs.len(), flat.count);
        assert!(!flat.oversized);
        flat.pairs
            .into_iter()
            .map(|(name, value)| {
                (
                    String::from_utf8(name).unwrap(),
                    String::from_utf8(value).unwrap(),
                )
            })
            .collect()
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn scalars_are_named_by_their_path() {
        assert_eq!(
            pairs(r#" {"user": {"name": "a", "roles": ["x", {"id": 7}]}, "ok": true, "n": null} "#),
            [
                pair("json.user.name", "a"),
                pair("json.user.roles", "x"),
                pair("json.user.roles.id", "7"),
                pair("json.ok", "true"),
                pair("json.n", ""),
            ]
        );
        assert_eq!(pairs(r#""top""#), [pair("json", "top")]);
        assert_eq!(pairs("-12.50e+3"), [pair("json", "-12.50e+3")]);
        // An empty container has no value, but its name is still input.
        assert_eq!(pairs("[]"), [pair("json", "")]);
        assert_eq!(
            pairs(r#"{"<script>": {}, "b": []}"#),
            [pair("json.<script>", ""), pair("json.b", "")]
        );
    }

    #[test]
    fn every_value_of_a_repeated_key_is_kept() {
        assert_eq!(
            pairs(r#"{"q": "safe", "q": "<script>"}"#),
            [pair("json.q", "safe"), pair("json.q", "<script>")]
        );
    }

    #[test]
    fn escapes_are_decoded_once() {
        assert_eq!(
            pairs(r#"{"k\u0041": "\u003cscript\u003e\n\/\"\\ \ud83d\ude00 \u00e9"}"#),
            [pair("json.kA", "<script>\n/\"\\ \u{1f600} \u{e9}")]
        );
        // Decoded once: an escaped backslash does not start a second escape.
        assert_eq!(pairs(r#"["\\u003c"]"#), [pair("json", "\\u003c")]);
    }

    #[test]
    fn anything_outside_the_standard_is_an_error() {
        for input in [
            "",
            " ",
            "{",
            "[1,]",
            "[1 2]",
            "{\"a\":1,}",
            "{a:1}",
            "{'a':1}",
            "{\"a\" 1}",
            "{\"a\":}",
            "[1] x",
            "[1][2]",
            "// c\n[1]",
            "[1 /* c */]",
            "01",
            "1.",
            ".5",
            "+1",
            "1e",
            "-",
            "0x10",
            "NaN",
            "Infinity",
            "True",
            "nul",
            "\"a",
            "\"\\x41\"",
            "\"\\u12\"",
            "\"tab\there\"",
            "\"line\nbreak\"",
        ] {
            assert!(flatten(input.as_bytes(), 10).is_err(), "{input:?}");
        }
        assert!(flatten(b"\"\xff\"", 10).is_err());
        assert!(flatten(b"\"\xc0\xaf\"", 10).is_err());
        assert!(flatten(b"[1]\0", 10).is_err());
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        assert!(flatten(nested(MAX_DEPTH).as_bytes(), 10).is_ok());
        assert!(flatten(nested(MAX_DEPTH + 1).as_bytes(), 10).is_err());
        // Far beyond the bound: an error, not a stack overflow.
        assert!(flatten("[".repeat(1_000_000).as_bytes(), 10).is_err());
        assert!(flatten("{\"a\":".repeat(100_000).as_bytes(), 10).is_err());
    }

    #[test]
    fn scalars_beyond_the_limit_are_counted_and_still_validated() {
        let flat = flatten(b"[1,2,3,4,5]", 2).unwrap();
        assert_eq!((flat.pairs.len(), flat.count), (2, 5));
        assert!(flatten(b"[1,2,3,4,}", 2).is_err());
    }

    #[test]
    fn a_long_key_above_many_values_cannot_multiply_the_body() {
        let body = format!("{{\"{}\":[{}1]}}", "k".repeat(100_000), "1,".repeat(999));
        let flat = flatten(body.as_bytes(), usize::MAX).unwrap();
        assert!(flat.oversized);
        assert_eq!(flat.count, 1000);
        let stored: usize = flat
            .pairs
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum();
        assert!(stored <= body.len() * 8 + 64 * 1024, "{stored}");
        // An ordinary document with long paths stays well inside the budget.
        let deep = format!(
            "{}{}{}",
            "{\"configuration\":".repeat(40),
            "[1,2,3]",
            "}".repeat(40)
        );
        assert!(!flatten(deep.as_bytes(), usize::MAX).unwrap().oversized);
    }

    #[test]
    fn a_surrogate_half_and_a_byte_order_mark_are_tolerated() {
        assert_eq!(
            pairs(r#"["\ud83d", "\udc00x", "\ud800\u0041"]"#),
            [
                pair("json", "\u{fffd}"),
                pair("json", "\u{fffd}x"),
                pair("json", "\u{fffd}A"),
            ]
        );
        assert_eq!(pairs("\u{feff}[1]"), [pair("json", "1")]);
    }

    #[test]
    fn a_document_reads_as_a_tree() {
        let value = parse(br#"{"a": [1, "x", true, null], "a": {}}"#, 100).expect("valid");
        assert_eq!(
            value,
            Value::Object(vec![
                (
                    b"a".to_vec(),
                    Value::Array(vec![
                        Value::Number(b"1".to_vec()),
                        Value::String(b"x".to_vec()),
                        Value::Bool(true),
                        Value::Null,
                    ])
                ),
                (b"a".to_vec(), Value::Object(Vec::new())),
            ])
        );
        // The same rules as flattening, and a bound on the values.
        assert!(parse(b"{'a': 1}", 100).is_err());
        assert!(parse(b"[1, 2, 3]", 3).is_err());
        assert!(parse(b"[1, 2]", 3).is_ok());
        assert!(parse(&[b'['; 100], 1000).is_err());
        assert!(parse(b"[1] x", 10).is_err());
    }
}
