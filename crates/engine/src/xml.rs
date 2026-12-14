//! A reader for XML request bodies.
//!
//! Rules look at two things in an XML body: the text it contains and the
//! values of its attributes. This reader extracts exactly those.
//!
//! Whatever would make a real XML parser read different text than this
//! reader does is an error, which the decision layer treats as a finding of
//! its own: a document type with an internal subset (it can declare entities
//! and default attribute values, so the text a backend sees is no longer the
//! text in the document), an encoding other than UTF-8, and anything that is
//! not well formed. Accepting such a document and inspecting what little of
//! it is literal would mean inspecting something the backend never reads.

/// Longer than any reference this reader decodes.
const MAX_CUT_REFERENCE: usize = 16;
/// Nesting beyond this is an error; no legitimate request comes near it.
const MAX_DEPTH: usize = 128;

pub(crate) struct Document {
    /// All character data, in document order.
    pub(crate) text: Vec<u8>,
    /// Where in `text` each run of character data between two element tags
    /// lies. Comments, CDATA sections and processing instructions do not end
    /// a run: a backend reading the element's text gets them joined.
    pub(crate) nodes: Vec<std::ops::Range<usize>>,
    /// Every attribute of every element: name and value.
    pub(crate) attributes: Vec<(Vec<u8>, Vec<u8>)>,
}

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_name_end(byte: u8) -> bool {
    is_space(byte) || matches!(byte, b'/' | b'>' | b'=' | b'<' | b'"' | b'\'')
}

/// A character reference at the start of `raw` (just after the `&`): the
/// character and how many bytes the reference takes, `;` included.
///
/// Numeric references follow the grammar, not an integer parser: digits
/// only, any number of leading zeros, as a real parser accepts them.
fn reference(raw: &[u8]) -> Option<(char, usize)> {
    for (name, character) in [
        ("lt;", '<'),
        ("gt;", '>'),
        ("amp;", '&'),
        ("quot;", '"'),
        ("apos;", '\''),
    ] {
        if raw.starts_with(name.as_bytes()) {
            return Some((character, name.len()));
        }
    }
    let rest = raw.strip_prefix(b"#")?;
    let (radix, digits_from) = match rest.first() {
        Some(b'x') => (16, 2),
        _ => (10, 1),
    };
    let digits = raw.get(digits_from..)?;
    let count = digits
        .iter()
        .take_while(|&&b| char::from(b).is_digit(radix))
        .count();
    if count == 0 || digits.get(count) != Some(&b';') {
        return None;
    }
    // Saturating: a value too large for a character is not one.
    let code = digits[..count].iter().fold(0u32, |value, &digit| {
        value
            .saturating_mul(radix)
            .saturating_add(char::from(digit).to_digit(radix).unwrap_or(0))
    });
    Some((char::from_u32(code)?, digits_from + count + 1))
}

/// Decodes the five predefined entities and numeric character references.
/// Any other `&` is an error: it is either a reference to an entity only a
/// document type could declare, or not well formed.
fn decode(raw: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'&' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let (character, length) =
            reference(&raw[i + 1..]).ok_or("reference to an undeclared entity")?;
        out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        i += 1 + length;
    }
    Ok(())
}

/// Parses `input`, storing at most `max_attributes` attribute values; the
/// second value is how many the document has.
pub(crate) fn parse(input: &[u8], max_attributes: usize) -> Result<(Document, usize), String> {
    read(input, max_attributes, false)
}

/// What can be read of a document cut off at the inspection limit: everything
/// before the cut, its elements left open. An error is an error in what is there.
pub(crate) fn parse_prefix(
    input: &[u8],
    max_attributes: usize,
) -> Result<(Document, usize), String> {
    read(input, max_attributes, true)
}

fn read(input: &[u8], max_attributes: usize, cut: bool) -> Result<(Document, usize), String> {
    let mut reader = Reader { input, at: 0 };
    if input.starts_with(b"\xef\xbb\xbf") {
        reader.at = 3;
    }
    let mut document = Document {
        text: Vec::new(),
        nodes: Vec::new(),
        attributes: Vec::new(),
    };
    let mut node_start = 0;
    let end_node = |document: &mut Document, node_start: &mut usize| {
        if document.text.len() > *node_start {
            document.nodes.push(*node_start..document.text.len());
        }
        *node_start = document.text.len();
    };
    let mut open: Vec<&[u8]> = Vec::new();
    let mut seen_root = false;
    let mut attribute_count = 0usize;
    while reader.at < input.len() {
        if input[reader.at] != b'<' {
            let start = reader.at;
            while reader.at < input.len() && input[reader.at] != b'<' {
                reader.at += 1;
            }
            let mut raw = &input[start..reader.at];
            // A reference cut in half is not one yet. A longer run is no
            // reference at all and is left to fail: it may be text to a
            // lenient backend, and failing sends it to the scan of the bytes.
            if cut && reader.at == input.len() {
                if let Some(amp) = raw.iter().rposition(|b| *b == b'&') {
                    if raw.len() - amp <= MAX_CUT_REFERENCE && !raw[amp..].contains(&b';') {
                        raw = &raw[..amp];
                    }
                }
            }
            if open.is_empty() {
                if !raw.iter().copied().all(is_space) {
                    return Err(reader.error_at(start, "text outside the root element"));
                }
            } else if let Err(what) = decode(raw, &mut document.text) {
                return Err(reader.error_at(start, what));
            }
            continue;
        }
        let rest = &input[reader.at..];
        if cut {
            let unfinished = |end: &[u8]| !rest.windows(end.len()).any(|w| w == end);
            if rest.starts_with(b"<![CDATA[") && unfinished(b"]]>") {
                if !open.is_empty() {
                    document.text.extend_from_slice(&rest[9..]);
                }
                break;
            }
            let end: &[u8] = if rest.starts_with(b"<!--") {
                b"-->"
            } else if rest.starts_with(b"<?") {
                b"?>"
            } else {
                b">"
            };
            if unfinished(end) {
                break;
            }
        }
        if rest.starts_with(b"<!--") {
            reader.skip_past(b"-->", 4, "unterminated comment")?;
        } else if rest.starts_with(b"<![CDATA[") {
            if open.is_empty() {
                return Err(reader.error("character data outside the root element"));
            }
            let start = reader.at + 9;
            reader.skip_past(b"]]>", 9, "unterminated CDATA section")?;
            document
                .text
                .extend_from_slice(&input[start..reader.at - 3]);
        } else if rest.starts_with(b"<?") {
            let start = reader.at;
            reader.skip_past(b"?>", 2, "unterminated processing instruction")?;
            reader.check_declaration(&input[start..reader.at], start)?;
        } else if rest.starts_with(b"<!") {
            if seen_root {
                return Err(reader.error("declaration after the root element"));
            }
            reader.declaration()?;
        } else if rest.starts_with(b"</") {
            end_node(&mut document, &mut node_start);
            reader.at += 2;
            let name = reader.name()?;
            reader.blank();
            reader.expect(b'>')?;
            if open.pop() != Some(name) {
                return Err(reader.error("closing tag does not match"));
            }
        } else {
            if open.is_empty() && seen_root {
                return Err(reader.error("more than one root element"));
            }
            seen_root = true;
            end_node(&mut document, &mut node_start);
            reader.at += 1;
            let name = reader.name()?;
            let self_closing = reader.attributes(
                &mut document.attributes,
                max_attributes,
                &mut attribute_count,
            )?;
            if !self_closing {
                if open.len() >= MAX_DEPTH {
                    return Err(reader.error("nested too deeply"));
                }
                open.push(name);
            }
        }
    }
    if !seen_root && !cut {
        return Err(reader.error("no root element"));
    }
    if !open.is_empty() && !cut {
        return Err(reader.error("unclosed element"));
    }
    end_node(&mut document, &mut node_start);
    Ok((document, attribute_count))
}

impl<'a> Reader<'a> {
    fn error(&self, what: &str) -> String {
        self.error_at(self.at, what)
    }

    fn error_at(&self, at: usize, what: &str) -> String {
        format!("invalid XML at byte {at}: {what}")
    }

    fn blank(&mut self) {
        while self.input.get(self.at).copied().is_some_and(is_space) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.input.get(self.at) == Some(&byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(self.error(&format!("expected `{}`", char::from(byte))))
        }
    }

    /// Moves past the next `end`, starting `skip` bytes in.
    fn skip_past(&mut self, end: &[u8], skip: usize, what: &str) -> Result<(), String> {
        let from = self.at + skip;
        let found = self
            .input
            .get(from..)
            .and_then(|rest| rest.windows(end.len()).position(|window| window == end));
        match found {
            Some(offset) => {
                self.at = from + offset + end.len();
                Ok(())
            }
            None => Err(self.error(what)),
        }
    }

    fn name(&mut self) -> Result<&'a [u8], String> {
        let start = self.at;
        while self.input.get(self.at).is_some_and(|&b| !is_name_end(b)) {
            self.at += 1;
        }
        if self.at == start {
            return Err(self.error("expected a name"));
        }
        Ok(&self.input[start..self.at])
    }

    /// An XML declaration may name an encoding. A parser that honours it
    /// reads the bytes as other characters than the ones inspected here.
    fn check_declaration(&self, instruction: &[u8], at: usize) -> Result<(), String> {
        if !instruction.starts_with(b"<?xml") || !instruction.get(5).is_some_and(|&b| is_space(b)) {
            return Ok(());
        }
        let lower = instruction.to_ascii_lowercase();
        let Some(found) = lower.windows(8).position(|window| window == b"encoding") else {
            return Ok(());
        };
        let value: Vec<u8> = lower[found + 8..]
            .iter()
            .copied()
            .filter(|&b| !is_space(b) && b != b'=')
            .skip_while(|&b| b == b'"' || b == b'\'')
            .take_while(|&b| b != b'"' && b != b'\'')
            .collect();
        if matches!(
            value.as_slice(),
            b"utf-8" | b"utf8" | b"us-ascii" | b"ascii"
        ) {
            Ok(())
        } else {
            Err(self.error_at(at, "declares an encoding other than UTF-8"))
        }
    }

    /// The attributes of a start tag, up to and including its `>`. Returns
    /// whether the tag closes itself.
    fn attributes(
        &mut self,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
        max: usize,
        count: &mut usize,
    ) -> Result<bool, String> {
        // Names seen on this element. An element with more attributes than
        // this is not something a form or an API sends.
        let mut names: Vec<&[u8]> = Vec::new();
        loop {
            self.blank();
            match self.input.get(self.at) {
                Some(b'>') => {
                    self.at += 1;
                    return Ok(false);
                }
                Some(b'/') => {
                    self.at += 1;
                    self.expect(b'>')?;
                    return Ok(true);
                }
                Some(_) => {}
                None => return Err(self.error("unterminated tag")),
            }
            let name = self.name()?;
            if names.contains(&name) {
                return Err(self.error("attribute given twice"));
            }
            if names.len() >= 64 {
                return Err(self.error("too many attributes on one element"));
            }
            names.push(name);
            self.blank();
            self.expect(b'=')?;
            self.blank();
            let quote = match self.input.get(self.at) {
                Some(&quote @ (b'"' | b'\'')) => quote,
                _ => return Err(self.error("expected a quoted attribute value")),
            };
            self.at += 1;
            let start = self.at;
            while self
                .input
                .get(self.at)
                .is_some_and(|&b| b != quote && b != b'<')
            {
                self.at += 1;
            }
            let raw = &self.input[start..self.at];
            self.expect(quote)?;
            let mut value = Vec::with_capacity(raw.len());
            if let Err(what) = decode(raw, &mut value) {
                return Err(self.error_at(start, what));
            }
            *count += 1;
            if out.len() < max {
                out.push((name.to_vec(), value));
            }
        }
    }

    /// A `<!DOCTYPE name>` declaration, skipped. Anything more is an error.
    /// An internal subset has a grammar of its own (declarations, comments,
    /// processing instructions), and reading it slightly wrong would put
    /// this reader and the backend's parser out of step for the rest of the
    /// document. An external identifier (`SYSTEM`, `PUBLIC`) names a
    /// document type definition the backend's parser may go and fetch: a
    /// request it makes on the sender's behalf, and declarations (entities,
    /// attribute defaults) that never pass through here.
    fn declaration(&mut self) -> Result<(), String> {
        if !self.input[self.at..].starts_with(b"<!DOCTYPE") {
            return Err(self.error("unknown declaration"));
        }
        let mut quote: Option<u8> = None;
        while let Some(&byte) = self.input.get(self.at) {
            self.at += 1;
            match (quote, byte) {
                (Some(open), _) if byte == open => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => {
                    return Err(self.error("document type with an external identifier"));
                }
                (None, b'[') => return Err(self.error("document type with an internal subset")),
                (None, b'>') => return Ok(()),
                _ => {}
            }
        }
        Err(self.error("unterminated declaration"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &str) -> (String, Vec<(String, String)>) {
        let (document, count) =
            parse(input.as_bytes(), usize::MAX).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(document.attributes.len(), count);
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        (
            text(document.text),
            document
                .attributes
                .into_iter()
                .map(|(name, value)| (text(name), text(value)))
                .collect(),
        )
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn text_is_split_at_element_tags_only() {
        let input = "<r>a<!-- c -->b<![CDATA[c]]><x/>d<y>e</y>  </r>";
        let (document, _) = parse(input.as_bytes(), usize::MAX).unwrap();
        let nodes: Vec<&[u8]> = document
            .nodes
            .iter()
            .map(|node| &document.text[node.clone()])
            .collect();
        assert_eq!(nodes, [&b"abc"[..], b"d", b"e", b"  "]);
    }

    #[test]
    fn text_and_attributes_are_extracted() {
        let (text, attributes) = read(
            "<?xml version=\"1.0\"?>\n<!-- c --><root a=\"1\" b='two'><x>hello </x><y c=\"3\"/>world<![CDATA[ <raw&> ]]></root>\n",
        );
        assert_eq!(text, "hello world <raw&> ");
        assert_eq!(
            attributes,
            [pair("a", "1"), pair("b", "two"), pair("c", "3")]
        );
        assert_eq!(read("<a/>"), (String::new(), vec![]));
        assert_eq!(read("\u{feff}<a>x</a>").0, "x");
    }

    #[test]
    fn element_names_are_not_values() {
        let (text, attributes) = read("<ProcessBuilder.evil x=\"v\">value</ProcessBuilder.evil>");
        assert_eq!((text.as_str(), attributes), ("value", vec![pair("x", "v")]));
    }

    #[test]
    fn predefined_and_numeric_references_are_decoded_once() {
        let (text, attributes) =
            read("<a v=\"&lt;script&gt; &#60;&#x3c; &quot;&apos;\">&amp;lt; &#x1F600; &amp;</a>");
        // Decoded once: `&amp;lt;` is the text `&lt;`, not `<`.
        assert_eq!(attributes, [pair("v", "<script> << \"'")]);
        assert_eq!(text, "&lt; \u{1f600} &");
    }

    fn refused(input: &str) -> String {
        match parse(input.as_bytes(), usize::MAX) {
            Ok(_) => panic!("{input:?} must be refused"),
            Err(error) => error,
        }
    }

    #[test]
    fn a_document_type_that_can_change_the_text_is_refused() {
        // Each of these reads differently in a real parser than literally.
        for input in [
            "<!DOCTYPE r [<!ENTITY a \"uni\"><!ENTITY b \"on sel\">]><r>1 &a;&b;ect</r>",
            "<!DOCTYPE r [<!ATTLIST r x CDATA \"1 union select\">]><r/>",
            "<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
            // A processing instruction inside the subset once ended the
            // declaration early and hid the real root element.
            "<!DOCTYPE r [<?x >><q/><!-- ?>]><r>payload</r><!-- -->",
            "<!DOCTYPE r []><r/>",
        ] {
            assert!(refused(input).contains("internal subset"), "{input}");
        }
        assert!(refused("<r>&undeclared;</r>").contains("undeclared entity"));
        assert!(refused("<r x=\"&undeclared;\"/>").contains("undeclared entity"));
        assert!(refused("<r>a & b</r>").contains("undeclared entity"));
        assert!(refused("<!ELEMENT r ANY><r/>").contains("unknown declaration"));
        // An external definition can change the text as well, and fetching
        // it is a request the backend makes for the sender.
        for input in [
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \"x>y.dtd\"><r>t</r>",
            "<!DOCTYPE r SYSTEM 'http://192.0.2.1/x.dtd'><r>t</r>",
        ] {
            assert!(refused(input).contains("external identifier"), "{input}");
        }
        // A bare name declares nothing.
        assert_eq!(read("<!DOCTYPE r><r>t</r>").0, "t");
    }

    #[test]
    fn only_utf8_may_be_declared() {
        for input in [
            "<?xml version=\"1.0\" encoding=\"UTF-7\"?><r>+AHU-nion</r>",
            "<?xml version='1.0' encoding='utf-16'?><r/>",
            "<?xml version=\"1.0\" encoding = \"ISO-8859-1\" ?><r/>",
            "<?xml version=\"1.0\" encoding=\"\"?><r/>",
        ] {
            assert!(refused(input).contains("encoding"), "{input}");
        }
        assert_eq!(
            read("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r>t</r>").0,
            "t"
        );
        assert_eq!(
            read("<?xml version='1.0' encoding='utf-8' standalone='yes'?><r>t</r>").0,
            "t"
        );
        assert_eq!(read("<?xml version=\"1.0\"?><r>t</r>").0, "t");
        // Another processing instruction may say what it likes.
        assert_eq!(read("<?other encoding=\"UTF-7\"?><r>t</r>").0, "t");
    }

    #[test]
    fn numeric_references_follow_the_grammar() {
        assert_eq!(
            read("<r>&#x0000000000075;nion &#00000000000115;elect</r>").0,
            "union select"
        );
        for input in [
            "<r>&#+60;</r>",
            "<r>&#x+3c;</r>",
            "<r>&#X3c;</r>",
            "<r>&#;</r>",
            "<r>&#x;</r>",
            "<r>&#60</r>",
            "<r>&#1114112;</r>",
            "<r>&#xD800;</r>",
        ] {
            assert!(refused(input).contains("undeclared entity"), "{input}");
        }
    }

    #[test]
    fn attributes_are_counted_and_cannot_repeat() {
        assert!(refused("<r a=\"1\" a=\"2\"/>").contains("given twice"));
        let many: String = (0..65).map(|i| format!(" a{i}=\"v\"")).collect();
        assert!(refused(&format!("<r{many}/>")).contains("too many attributes"));
        let (document, count) = parse(b"<r a=\"1\"><b c=\"2\" d=\"3\"/></r>", 2).unwrap();
        assert_eq!((document.attributes.len(), count), (2, 3));
    }

    #[test]
    fn documents_that_are_not_well_formed_are_errors() {
        for input in [
            "",
            "   ",
            "text",
            "<a>",
            "<a></b>",
            "</a>",
            "<a><b></a></b>",
            "<a/><b/>",
            "<a/>trailing",
            "leading<a/>",
            "<a b></a>",
            "<a b=c></a>",
            "<a b=\"c></a>",
            "<a b=\"<\"></a>",
            "<a",
            "<a><!-- unterminated</a>",
            "<a><![CDATA[x</a>",
            "<?xml version=\"1.0\"",
            "<!DOCTYPE r [",
            "<a/><!DOCTYPE r>",
            "< a/>",
            "<a></ a>",
        ] {
            assert!(parse(input.as_bytes(), usize::MAX).is_err(), "{input:?}");
        }
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |depth: usize| format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
        assert!(parse(nested(MAX_DEPTH).as_bytes(), 1).is_ok());
        assert!(parse(nested(MAX_DEPTH + 1).as_bytes(), 1).is_err());
        assert!(parse("<a>".repeat(1_000_000).as_bytes(), 1).is_err());
    }
}
