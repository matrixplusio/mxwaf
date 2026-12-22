//! What the evaluation tools share: loading the rules, and turning one input
//! line into the request the replay driver would send.
use mxwaf_engine::{Action, Category, Cause, DataFile, Request, RuleSet, SourceFile};
use std::path::PathBuf;

// The proxy module's default (`inspect_body_bytes`), as in the 0.1 round.
pub const INSPECT_BODY_BYTES: usize = 1 << 20;

pub fn compile(prelude: &str, paths: &[PathBuf]) -> RuleSet {
    let mut sources = vec![("prelude.conf".to_string(), prelude.to_string())];
    let mut data = Vec::new();
    for path in paths {
        mxwaf_rules::collect(path, &mut sources, &mut data).expect("rule files");
    }
    let sources: Vec<SourceFile> = sources
        .iter()
        .map(|(name, text)| SourceFile { name, text })
        .collect();
    let data: Vec<DataFile> = data
        .iter()
        .map(|(name, content)| DataFile { name, content })
        .collect();
    RuleSet::compile(&sources, &data).expect("rules load")
}

pub fn unhex(field: &str) -> Vec<u8> {
    (0..field.len() / 2)
        .map(|at| u8::from_str_radix(&field[at * 2..at * 2 + 2], 16).expect("hex"))
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The request as the replay driver puts it on the wire, or `None` for a line
/// the driver does not send: the two must count the same requests.
pub fn request(line: &str) -> Option<Request> {
    let mut fields = line.split(' ');
    let mut next = || fields.next().map(unhex);
    let method = next()?;
    let mut uri = next()?;
    let mut body = next()?;
    if uri.iter().any(|b| matches!(b, b'\r' | b'\n'))
        || method.iter().any(|b| matches!(b, b' ' | b'\r' | b'\n'))
    {
        return None;
    }
    // The driver sends a space in the target encoded.
    if uri.contains(&b' ') {
        uri = uri
            .iter()
            .flat_map(|&b| if b == b' ' { b"%20".to_vec() } else { vec![b] })
            .collect();
    }
    // The recorded framing does not describe this body, and a missing length
    // scores as a protocol anomaly.
    let mut headers = Vec::new();
    for pair in fields.filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once(':')?;
        let (name, value) = (unhex(name), unhex(value));
        if name
            .iter()
            .any(|b| matches!(b, b'\r' | b'\n' | b':' | b' '))
            || value.iter().any(|b| matches!(b, b'\r' | b'\n'))
        {
            return None;
        }
        if name.is_empty()
            || matches!(
                name.to_ascii_lowercase().as_slice(),
                b"connection"
                    | b"keep-alive"
                    | b"proxy-connection"
                    | b"te"
                    | b"transfer-encoding"
                    | b"upgrade"
                    | b"content-length"
                    | b"expect"
            )
        {
            continue;
        }
        headers.push((name, value));
    }
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"host")) {
        headers.push((b"host".to_vec(), b"example.com".to_vec()));
    }
    if !body.is_empty() || matches!(method.as_slice(), b"POST" | b"PUT" | b"PATCH") {
        headers.push((
            b"content-length".to_vec(),
            body.len().to_string().into_bytes(),
        ));
    }
    let body_truncated = body.len() > INSPECT_BODY_BYTES;
    body.truncate(INSPECT_BODY_BYTES);
    Some(Request {
        method,
        uri,
        protocol: b"HTTP/1.1".to_vec(),
        headers,
        body,
        body_truncated,
        ..Request::default()
    })
}

pub fn cause(verdict: Action, cause: Option<&Cause>) -> String {
    if verdict == Action::Allow {
        return "-".to_string();
    }
    match cause {
        Some(Cause::Rule { rule_id }) => format!("rule:{rule_id}"),
        Some(Cause::Semantic { kind }) => format!("semantic:{}", kind.name()),
        Some(other) => format!("{other:?}").replace(['\t', '\n'], " "),
        None => "unknown".to_string(),
    }
}

/// Categories by name, comma-separated; an unknown one stops the run.
pub fn categories(list: &str) -> Vec<Category> {
    list.split(',')
        .filter(|name| !name.is_empty())
        .map(|name| Category::from_name(name).unwrap_or_else(|| panic!("unknown category {name}")))
        .collect()
}
