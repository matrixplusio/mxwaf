//! A reader for `multipart/form-data` request bodies.
//!
//! Backends disagree about almost every corner of this format, and that
//! disagreement is what attackers use: a part the WAF reads as a harmless
//! field and the backend reads as an uploaded file, or does not see at all.
//! This reader therefore accepts one plain reading and reports everything
//! else as an error, which the decision layer treats as a finding of its
//! own. It does not try to recover.
//!
//! What rules get: ordinary fields as arguments; for each uploaded file its
//! field name, file name and size (the content is not inspected); and the
//! header lines of every part, so that rules can check what a part declares
//! about itself.

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Debug, Default)]
pub(crate) struct Form {
    /// Parts without a file name: field name and content.
    pub(crate) fields: Pairs,
    /// Parts with a file name: field name and file name.
    pub(crate) files: Pairs,
    /// The summed size of all file contents.
    pub(crate) files_size: usize,
    /// Every header line of every part, keyed by the part's field name.
    pub(crate) part_headers: Pairs,
}

/// The `boundary` parameter of a `Content-Type` header value.
pub(crate) fn boundary(content_type: &[u8]) -> Result<Vec<u8>, String> {
    let mut found: Option<Vec<u8>> = None;
    for parameter in content_type.split(|&b| b == b';').skip(1) {
        let parameter = parameter.trim_ascii();
        let Some(split) = parameter.iter().position(|&b| b == b'=') else {
            continue;
        };
        if !parameter[..split]
            .trim_ascii()
            .eq_ignore_ascii_case(b"boundary")
        {
            continue;
        }
        if found.is_some() {
            // Which one the backend uses decides where the parts are.
            return Err("invalid multipart body: more than one boundary parameter".to_string());
        }
        let malformed = || "invalid multipart body: malformed boundary parameter".to_string();
        let value = parameter[split + 1..].trim_ascii();
        // Only values every backend reads the same way. Without quotes one
        // backend ends the value at a comma or a blank and another does not;
        // inside quotes one treats a backslash as an escape and another does
        // not. Two readings of the boundary are two readings of where the
        // parts are, and a field can hide between them.
        let value = match value {
            [b'"', inner @ .., b'"'] => {
                let allowed =
                    |byte: &u8| byte.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(byte);
                if !inner.iter().all(allowed) || inner.ends_with(b" ") {
                    return Err(malformed());
                }
                inner
            }
            _ => {
                let plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"'+_-.".contains(byte);
                if !value.iter().all(plain) {
                    return Err(malformed());
                }
                value
            }
        };
        found = Some(value.to_vec());
    }
    match found {
        // RFC 2046 allows 1 to 70 characters.
        Some(value) if !value.is_empty() && value.len() <= 70 => Ok(value),
        Some(_) => Err("invalid multipart body: boundary of invalid length".to_string()),
        None => Err("invalid multipart body: no boundary parameter".to_string()),
    }
}

/// Parameters a `Content-Disposition` may carry, and bytes one header line
/// may have. Nothing a browser or an HTTP library sends comes near either.
const MAX_PARAMETERS: usize = 8;
const MAX_HEADER_LINE: usize = 4096;
const MAX_PART_HEADERS: usize = 32;

/// One `name="value"` or `name=value` parameter list, after the first `;`.
///
/// Only the spelling every backend reads the same way is accepted. Blanks
/// around `=`, an unquoted value with anything but plain name characters, a
/// repeated parameter, an extended (`*`) parameter: each is read as a file
/// name by one backend and not by another, which is the difference between
/// an upload whose content is skipped and a field that is inspected.
fn parameters(list: &[u8]) -> Result<Pairs, String> {
    let malformed = || "invalid multipart body: malformed Content-Disposition".to_string();
    let mut out = Pairs::new();
    let mut rest = list;
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return Ok(out);
        }
        let split = rest.iter().position(|&b| b == b'=').ok_or_else(malformed)?;
        let name = rest[..split].to_ascii_lowercase();
        let plain = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
        if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return Err(malformed());
        }
        rest = &rest[split + 1..];
        let value = if rest.first() == Some(&b'"') {
            // A quoted string ends at the next quote that is not escaped.
            // Backslashes are kept: whether a backend treats them as escapes
            // or as path separators differs, and rules look for them.
            let mut value = Vec::new();
            let mut i = 1;
            loop {
                match rest.get(i) {
                    Some(b'"') => break,
                    Some(b'\\') if rest.get(i + 1).is_some() => {
                        value.extend_from_slice(&rest[i..i + 2]);
                        i += 2;
                    }
                    Some(&byte) => {
                        value.push(byte);
                        i += 1;
                    }
                    None => return Err(malformed()),
                }
            }
            rest = &rest[i + 1..];
            value
        } else {
            let end = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
            let value = rest[..end].trim_ascii_end();
            if value.is_empty() || !value.iter().all(plain) {
                return Err(malformed());
            }
            rest = &rest[end..];
            value.to_vec()
        };
        if out.len() >= MAX_PARAMETERS || out.iter().any(|(seen, _)| *seen == name) {
            // A repeated parameter means two readings of the same part.
            return Err(malformed());
        }
        out.push((name, value));
        rest = rest.trim_ascii_start();
        match rest.first() {
            None => return Ok(out),
            Some(b';') => rest = &rest[1..],
            Some(_) => return Err(malformed()),
        }
    }
}

/// How the lines of a body end. It is settled by the first boundary line
/// and must hold for the whole body: where one parser sees a line break and
/// another does not, they disagree about where a part ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineEnd {
    CrLf,
    Lf,
}

impl LineEnd {
    fn bytes(self) -> &'static [u8] {
        match self {
            LineEnd::CrLf => b"\r\n",
            LineEnd::Lf => b"\n",
        }
    }

    /// Whether every line break in `block` is of this kind.
    fn holds_in(self, block: &[u8]) -> bool {
        let mut previous = 0u8;
        block.iter().all(|&byte| {
            let fine = match (self, byte) {
                (LineEnd::CrLf, b'\n') => previous == b'\r',
                (LineEnd::Lf, b'\r') => false,
                _ => true,
            };
            previous = byte;
            fine
        })
    }
}

pub(crate) fn parse(body: &[u8], boundary: &[u8]) -> Result<Form, String> {
    read(body, boundary, false)
}

/// What can be read of a body cut off at the inspection limit: its whole parts,
/// and the one it fell in if that one's headers are there.
pub(crate) fn parse_prefix(body: &[u8], boundary: &[u8]) -> Result<Form, String> {
    read(body, boundary, true)
}

fn read(body: &[u8], boundary: &[u8], cut: bool) -> Result<Form, String> {
    let error = |what: &str| format!("invalid multipart body: {what}");
    let delimiter = [b"--", boundary].concat();
    if cut
        && delimiter.len() + 2 > body.len()
        && delimiter.starts_with(&body[..body.len().min(delimiter.len())])
    {
        return Ok(Form::default());
    }
    if !body.starts_with(&delimiter) {
        return Err(error("does not start with the boundary"));
    }
    let after_first = &body[delimiter.len()..];
    let style = if after_first.starts_with(b"\r\n") {
        LineEnd::CrLf
    } else if after_first.starts_with(b"\n") {
        LineEnd::Lf
    } else if after_first.starts_with(b"--") {
        // A body of the closing boundary alone: no parts.
        return match after_first[2..].trim_ascii() {
            [] => Ok(Form::default()),
            _ => Err(error("data after the closing boundary")),
        };
    } else {
        return Err(error("boundary line with trailing data"));
    };
    // Between parts: a line break, then the delimiter.
    let separator = [style.bytes(), &delimiter].concat();

    let mut form = Form::default();
    let mut rest = &after_first[style.bytes().len()..];
    loop {
        let found = rest.windows(separator.len()).position(|w| w == separator);
        if found.is_none() && !cut {
            return Err(error("missing closing boundary"));
        }
        let part = &rest[..found.unwrap_or(rest.len())];
        if style == LineEnd::CrLf {
            // A bare line feed and the delimiter: a boundary to a backend
            // that accepts either line break, content to this reader. Inside
            // an uploaded file that content is never inspected, so whatever
            // such a backend finds behind it would arrive unseen.
            let bare = [b"\n", &delimiter[..]].concat();
            if part.windows(bare.len()).any(|w| w == bare) {
                return Err(error("mixed line endings"));
            }
        }
        let Some(end) = found else {
            // Cut in the headers: there is no part to read yet.
            let blank = [style.bytes(), style.bytes()].concat();
            if part.windows(blank.len()).any(|w| w == blank) {
                read_part(part, style, &mut form)?;
            }
            return Ok(form);
        };
        read_part(part, style, &mut form)?;
        rest = &rest[end + separator.len()..];
        if cut && rest.is_empty() {
            return Ok(form);
        }
        if let Some(tail) = rest.strip_prefix(b"--") {
            // The closing delimiter. Anything after it would be data that
            // one parser ignores and another may not.
            return if tail.trim_ascii().is_empty() {
                Ok(form)
            } else {
                Err(error("data after the closing boundary"))
            };
        }
        match rest.strip_prefix(style.bytes()) {
            Some(next) => rest = next,
            // A line that merely begins like the delimiter is content for
            // one reader and a boundary for another.
            None => return Err(error("boundary line with trailing data")),
        }
    }
}

fn read_part(part: &[u8], style: LineEnd, form: &mut Form) -> Result<(), String> {
    let error = |what: &str| format!("invalid multipart body: {what}");
    // Headers end at the first empty line.
    let blank = [style.bytes(), style.bytes()].concat();
    let Some(head_end) = part.windows(blank.len()).position(|w| w == blank) else {
        return Err(error("part without a header block"));
    };
    let (head, content) = (&part[..head_end], &part[head_end + blank.len()..]);
    if !style.holds_in(head) {
        return Err(error("mixed line endings"));
    }

    let mut disposition: Option<Pairs> = None;
    let mut header_lines = Vec::new();
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > MAX_HEADER_LINE || header_lines.len() >= MAX_PART_HEADERS {
            return Err(error("part headers too long"));
        }
        if line.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            // A folded header: where it ends is read differently everywhere.
            return Err(error("folded part header"));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(error("part header without a colon"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic()) {
            // The wording of the reference implementation for this condition.
            return Err(error("Invalid part header (contains invalid character)"));
        }
        if name.eq_ignore_ascii_case(b"content-disposition") {
            if disposition.is_some() {
                return Err(error("more than one Content-Disposition"));
            }
            let value = &line[colon + 1..];
            let split = value.iter().position(|&b| b == b';').unwrap_or(value.len());
            if !value[..split]
                .trim_ascii()
                .eq_ignore_ascii_case(b"form-data")
            {
                return Err(error("part that is not form-data"));
            }
            disposition = Some(parameters(value.get(split + 1..).unwrap_or_default())?);
        }
        header_lines.push(line.to_vec());
    }
    let disposition = disposition.ok_or_else(|| error("part without Content-Disposition"))?;
    let parameter = |wanted: &[u8]| {
        disposition
            .iter()
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value.clone())
    };
    let name = parameter(b"name").ok_or_else(|| error("part without a name"))?;
    for line in header_lines {
        form.part_headers.push((name.clone(), line));
    }
    match parameter(b"filename") {
        // An empty file name is what a browser sends for a file input left
        // empty, and some backends read such a part as an ordinary field.
        // Its content is therefore inspected like a field's.
        Some(file_name) if file_name.is_empty() => {
            form.files.push((name.clone(), file_name));
            form.fields.push((name, content.to_vec()));
        }
        Some(file_name) => {
            form.files_size = form.files_size.saturating_add(content.len());
            form.files.push((name, file_name));
        }
        None => form.fields.push((name, content.to_vec())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(pairs: &Pairs) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    String::from_utf8_lossy(name).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect()
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    const BODY: &str = "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n\
                        --B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.php\"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n<?php x ?>\r\n\
                        --B\r\ncontent-disposition: FORM-DATA; name=note\r\n\r\nline one\r\nline two\r\n\
                        --B--\r\n";

    #[test]
    fn fields_files_and_part_headers_are_separated() {
        let form = parse(BODY.as_bytes(), b"B").unwrap();
        assert_eq!(
            text(&form.fields),
            [pair("user", "alice"), pair("note", "line one\r\nline two")]
        );
        assert_eq!(text(&form.files), [pair("doc", "a.php")]);
        assert_eq!(form.files_size, 10);
        assert_eq!(
            text(&form.part_headers),
            [
                pair("user", "Content-Disposition: form-data; name=\"user\""),
                pair(
                    "doc",
                    "Content-Disposition: form-data; name=\"doc\"; filename=\"a.php\""
                ),
                pair("doc", "Content-Type: text/plain; charset=utf-7"),
                pair("note", "content-disposition: FORM-DATA; name=note"),
            ]
        );
    }

    #[test]
    fn one_kind_of_line_break_per_body() {
        // All bare line feeds: read like CR LF throughout.
        let form = parse(BODY.replace("\r\n", "\n").as_bytes(), b"B").unwrap();
        assert_eq!(text(&form.fields)[1], pair("note", "line one\nline two"));
        assert_eq!(text(&form.files), [pair("doc", "a.php")]);

        // Mixed: a bare line feed before a boundary inside a CR LF body is a
        // boundary to some backends. In a field it would at least be
        // inspected as content; in a file it would not be looked at at all.
        let hidden = "--B\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\nx\n--B\nContent-Disposition: form-data; name=\"z\"; filename=\"q\"\n\npayload\r\n--B--\r\n";
        assert!(parse(hidden.as_bytes(), b"B").is_err());
        let hidden = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\njunk\n--B\nContent-Disposition: form-data; name=\"id\"\n\n1' UNION SELECT 1\n--B--\n\r\n--B--\r\n";
        assert!(parse(hidden.as_bytes(), b"B").is_err());
        // A line feed that is not followed by the delimiter is content.
        let plain = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nline\n--Bx is not it\n-- B\r\n--B--\r\n";
        assert!(parse(plain.as_bytes(), b"B").is_err());
        let plain = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nline\n-- B\nmore\r\n--B--\r\n";
        assert!(parse(plain.as_bytes(), b"B").is_ok());

        // Mixed inside a header block is an error.
        let mixed =
            "--B\r\nContent-Disposition: form-data; name=\"a\"\nX-Other: 1\r\n\r\nx\r\n--B--\r\n";
        assert!(parse(mixed.as_bytes(), b"B").is_err());
        let mixed = "--B\nContent-Disposition: form-data; name=\"a\"\r\n\nx\n--B--\n";
        assert!(parse(mixed.as_bytes(), b"B").is_err());
    }

    #[test]
    fn an_empty_file_name_does_not_hide_the_content() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"id\"; filename=\"\"\r\n\r\n1 union select\r\n--B--\r\n";
        let form = parse(body.as_bytes(), b"B").unwrap();
        assert_eq!(text(&form.fields), [pair("id", "1 union select")]);
        assert_eq!(text(&form.files), [pair("id", "")]);
        assert_eq!(parse(b"--B--\r\n", b"B").unwrap().fields.len(), 0);
    }

    #[test]
    fn parameter_lists_are_bounded() {
        let many: String = (0..9).map(|i| format!("; p{i}=v")).collect();
        let body = format!(
            "--B\r\nContent-Disposition: form-data; name=\"a\"{many}\r\n\r\nx\r\n--B--\r\n"
        );
        assert!(parse(body.as_bytes(), b"B").is_err());
        let long = format!(
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX: {}\r\n\r\nx\r\n--B--\r\n",
            "y".repeat(5000)
        );
        assert!(parse(long.as_bytes(), b"B").is_err());
        let lines: String = (0..40).map(|i| format!("X-{i}: v\r\n")).collect();
        let body = format!(
            "--B\r\n{lines}Content-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\n"
        );
        assert!(parse(body.as_bytes(), b"B").is_err());
    }

    #[test]
    fn the_boundary_parameter() {
        assert_eq!(
            boundary(b"multipart/form-data; boundary=abc").unwrap(),
            b"abc"
        );
        assert_eq!(
            boundary(b"multipart/form-data; charset=x; Boundary = \"a b\"").unwrap(),
            b"a b"
        );
        for bad in [
            &b"multipart/form-data"[..],
            b"multipart/form-data; boundary=",
            b"multipart/form-data; boundary=a; boundary=b",
            b"multipart/form-data; boundary=\"a",
            b"multipart/form-data; boundary=a\"b",
        ] {
            assert!(boundary(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(boundary(format!("m; boundary={}", "x".repeat(71)).as_bytes()).is_err());
    }

    #[test]
    fn quoted_names_keep_what_is_inside_the_quotes() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"a;b\"; filename=\"x\\\"y;z.php\"\r\n\r\n1\r\n--B--";
        let form = parse(body.as_bytes(), b"B").unwrap();
        assert_eq!(text(&form.files), [pair("a;b", "x\\\"y;z.php")]);
        let body = "--B\r\nContent-Disposition: form-data; name=\"cv.p\\d\"; filename=\"..\\1.7z\"\r\n\r\n1\r\n--B--";
        let form = parse(body.as_bytes(), b"B").unwrap();
        assert_eq!(text(&form.files), [pair("cv.p\\d", "..\\1.7z")]);
    }

    #[test]
    fn anything_with_two_readings_is_an_error() {
        let part = |headers: &str| format!("--B\r\n{headers}\r\n\r\nx\r\n--B--\r\n");
        for body in [
            String::new(),
            "no boundary at all".to_string(),
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n".to_string(),
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\ntrailing".to_string(),
            "leading\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--".to_string(),
            "--B junk\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--".to_string(),
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n--B--".to_string(),
            part("Content-Type: text/plain"),
            part("Content-Disposition: form-data"),
            part("Content-Disposition: attachment; name=\"a\""),
            part("Content-Disposition: form-data; name=\"a\"; name=\"b\""),
            part("Content-Disposition: form-data; name=\"a\"; filename=\"x\"; filename=\"y.php\""),
            part("Content-Disposition: form-data; name=\"a\"; filename*=UTF-8''y.php"),
            part("Content-Disposition: form-data; name=\"a\"; filename*0=\"x\"; filename*1=\".php\""),
            part("Content-Disposition: form-data; name=\"id\"; filename =\"a\""),
            part("Content-Disposition: form-data; name=\"id\"; filename= \"a\""),
            part("Content-Disposition: form-data; name=\"id\"; x='; filename=\"f\"; y='"),
            part("Content-Disposition: form-data; name=\"id\"; filename="),
            part("Content-Disposition: form-data; name=a b"),
            part("Content-Disposition: form-data; name=\"a"),
            part("Content-Disposition: form-data; name=\"a\" x"),
            part("Content-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\""),
            part("Content-Disposition: form-data;\r\n name=\"a\""),
            part("Content-Disposition: form-data; name=\"a\"\r\nno colon here"),
            part("Content-Disposition: form-data; name=\"a\"\r\nBad Name: x"),
        ] {
            assert!(parse(body.as_bytes(), b"B").is_err(), "{body:?}");
        }
    }

    #[test]
    fn a_line_that_only_resembles_the_boundary_is_content() {
        let body =
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx --B\r\n-B\r\n--C\r\n--B--";
        let form = parse(body.as_bytes(), b"B").unwrap();
        assert_eq!(text(&form.fields), [pair("a", "x --B\r\n-B\r\n--C")]);
    }
}
