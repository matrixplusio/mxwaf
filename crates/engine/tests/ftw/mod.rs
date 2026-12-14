//! Loader for the Core Rule Set regression cases (the go-ftw YAML format).
//!
//! The loader is strict on purpose. A case that is read wrongly still runs and
//! still produces a verdict, so a silent misread turns into a pass rate that
//! means nothing. Anything the loader does not understand is an error.

// Shared by several test binaries; each one uses a subset of the model.
#![allow(dead_code)]

use std::fmt;
use std::path::{Path, PathBuf};

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

/// One regression file: every case in it targets `rule_id`.
#[derive(Debug)]
pub struct CaseFile {
    pub rule_id: u32,
    pub cases: Vec<Case>,
}

#[derive(Debug)]
pub struct Case {
    pub test_id: u32,
    pub line: usize,
    pub desc: Option<String>,
    pub stages: Vec<Stage>,
}

#[derive(Debug)]
pub struct Stage {
    pub input: Input,
    pub output: Output,
}

/// The request to send. Absent fields stay `None`: the defaults belong to the
/// runner, where they can be checked against the reference tool.
#[derive(Debug, Default)]
pub struct Input {
    pub dest_addr: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub version: Option<String>,
    pub headers: Vec<(String, String)>,
    pub data: Option<String>,
    /// A complete raw request, base64-encoded; replaces the fields above.
    pub encoded_request: Option<String>,
    pub autocomplete_headers: Option<bool>,
}

#[derive(Debug, Default, Clone)]
pub struct Output {
    pub status: Option<u16>,
    pub expect_error: Option<bool>,
    pub retry_once: Option<bool>,
    pub expect_ids: Vec<u32>,
    pub no_expect_ids: Vec<u32>,
    pub match_regex: Option<String>,
    pub no_match_regex: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LoadError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Directory holding the regression cases of the pinned Core Rule Set.
///
/// A missing corpus fails the test instead of skipping it: a skipped
/// conformance test looks exactly like a passing one.
pub fn regression_dir() -> PathBuf {
    let root = std::env::var_os("MXWAF_CRS_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/coreruleset"),
        PathBuf::from,
    );
    let dir = root.join("tests/regression/tests");
    assert!(
        dir.is_dir(),
        "Core Rule Set regression cases not found at {}; run scripts/fetch-crs.sh",
        dir.display()
    );
    dir
}

/// Every file below `dir`, sorted so that counts and reports are stable.
///
/// All files are returned, not just the ones that look like cases: the caller
/// has to account for each of them, so a case file with an unexpected name
/// cannot drop out of the run unnoticed.
pub fn corpus_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).expect("read regression directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Whether `path` is named like a case file. Both spellings of the extension
/// occur in the corpus.
pub fn is_case_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
}

/// Parses one regression file. Returns every problem found, not just the first.
pub fn load(source: &str) -> Result<CaseFile, Vec<LoadError>> {
    let root = parse_tree(source).map_err(|err| vec![err])?;
    let mut errors = Vec::new();
    let file = case_file(&root, &mut errors);
    match file {
        Some(file) if errors.is_empty() => Ok(file),
        _ => Err(errors),
    }
}

// ---------------------------------------------------------------------------
// YAML to an untyped tree
// ---------------------------------------------------------------------------

/// Scalars keep their source text. Resolving them to YAML types first would
/// rewrite payloads: `data: 0x1F` would reach the engine as `31`.
#[derive(Debug)]
enum Node {
    Scalar {
        text: String,
        plain: bool,
        line: usize,
    },
    Seq {
        items: Vec<Node>,
        line: usize,
    },
    Map {
        entries: Vec<(String, Node)>,
        line: usize,
    },
}

impl Node {
    fn line(&self) -> usize {
        match self {
            Node::Scalar { line, .. } | Node::Seq { line, .. } | Node::Map { line, .. } => *line,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Node::Scalar { .. } => "a scalar",
            Node::Seq { .. } => "a sequence",
            Node::Map { .. } => "a mapping",
        }
    }
}

enum Frame {
    Seq {
        items: Vec<Node>,
        line: usize,
    },
    Map {
        entries: Vec<(String, Node)>,
        key: Option<String>,
        line: usize,
    },
}

#[derive(Default)]
struct TreeBuilder {
    stack: Vec<Frame>,
    root: Option<Node>,
    documents: usize,
    error: Option<LoadError>,
}

impl TreeBuilder {
    fn fail(&mut self, line: usize, message: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(LoadError {
                line,
                message: message.into(),
            });
        }
    }

    /// Anchors and tags change what a node means; none are expected here, so
    /// they are rejected instead of being half-supported.
    fn plain_node(&mut self, anchor: usize, tagged: bool, line: usize) {
        if anchor != 0 {
            self.fail(line, "YAML anchors are not supported");
        }
        if tagged {
            self.fail(line, "YAML tags are not supported");
        }
    }

    fn push(&mut self, node: Node) {
        let line = node.line();
        match self.stack.last_mut() {
            None => {
                if self.root.is_some() {
                    self.fail(line, "more than one top-level value");
                }
                self.root = Some(node);
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map { entries, key, .. }) => match key.take() {
                Some(name) => entries.push((name, node)),
                None => match node {
                    Node::Scalar { text, .. } => {
                        // The last of two equal keys would win silently.
                        if entries.iter().any(|(existing, _)| *existing == text) {
                            self.fail(line, format!("duplicate key `{text}`"));
                        } else {
                            *key = Some(text);
                        }
                    }
                    other => {
                        let kind = other.kind();
                        self.fail(line, format!("mapping key is {kind}, expected a scalar"));
                    }
                },
            },
        }
    }
}

impl MarkedEventReceiver for TreeBuilder {
    fn on_event(&mut self, event: Event, mark: Marker) {
        if self.error.is_some() {
            return;
        }
        let line = mark.line();
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
            Event::DocumentStart => {
                self.documents += 1;
                if self.documents > 1 {
                    self.fail(line, "more than one YAML document");
                }
            }
            Event::Alias(_) => self.fail(line, "YAML aliases are not supported"),
            Event::Scalar(text, style, anchor, tag) => {
                self.plain_node(anchor, tag.is_some(), line);
                let plain = style == TScalarStyle::Plain;
                self.push(Node::Scalar { text, plain, line });
            }
            Event::SequenceStart(anchor, tag) => {
                self.plain_node(anchor, tag.is_some(), line);
                self.stack.push(Frame::Seq {
                    items: Vec::new(),
                    line,
                });
            }
            Event::MappingStart(anchor, tag) => {
                self.plain_node(anchor, tag.is_some(), line);
                self.stack.push(Frame::Map {
                    entries: Vec::new(),
                    key: None,
                    line,
                });
            }
            Event::SequenceEnd | Event::MappingEnd => match self.stack.pop() {
                Some(Frame::Seq { items, line }) => self.push(Node::Seq { items, line }),
                Some(Frame::Map { entries, line, .. }) => self.push(Node::Map { entries, line }),
                None => self.fail(line, "unbalanced YAML structure"),
            },
        }
    }
}

fn parse_tree(source: &str) -> Result<Node, LoadError> {
    let mut builder = TreeBuilder::default();
    Parser::new_from_str(source)
        .load(&mut builder, true)
        .map_err(|err| LoadError {
            line: err.marker().line(),
            message: format!("invalid YAML: {}", err.info()),
        })?;
    if let Some(error) = builder.error {
        return Err(error);
    }
    builder.root.ok_or(LoadError {
        line: 1,
        message: "empty document".into(),
    })
}

// ---------------------------------------------------------------------------
// Untyped tree to the case model
// ---------------------------------------------------------------------------

type Errors = Vec<LoadError>;

fn report(errors: &mut Errors, line: usize, message: String) {
    errors.push(LoadError { line, message });
}

/// The fields of one mapping. Every key must be taken by name before
/// `finish`, which reports the ones nobody asked for.
struct Fields<'a> {
    what: &'static str,
    entries: &'a [(String, Node)],
    taken: Vec<bool>,
    line: usize,
}

impl<'a> Fields<'a> {
    fn new(node: &'a Node, what: &'static str, errors: &mut Errors) -> Option<Self> {
        match node {
            Node::Map { entries, line } => Some(Self {
                what,
                entries,
                taken: vec![false; entries.len()],
                line: *line,
            }),
            other => {
                let kind = other.kind();
                report(
                    errors,
                    other.line(),
                    format!("{what} is {kind}, expected a mapping"),
                );
                None
            }
        }
    }

    fn take(&mut self, key: &str) -> Option<&'a Node> {
        let index = self.entries.iter().position(|(name, _)| name == key)?;
        self.taken[index] = true;
        Some(&self.entries[index].1)
    }

    fn require(&mut self, key: &str, errors: &mut Errors) -> Option<&'a Node> {
        let node = self.take(key);
        if node.is_none() {
            report(errors, self.line, format!("{} has no `{key}`", self.what));
        }
        node
    }

    fn finish(self, errors: &mut Errors) {
        for ((name, node), taken) in self.entries.iter().zip(self.taken) {
            if !taken {
                report(
                    errors,
                    node.line(),
                    format!("unknown key `{name}` in {}", self.what),
                );
            }
        }
    }
}

fn scalar<'a>(node: &'a Node, what: &str, errors: &mut Errors) -> Option<(&'a str, bool)> {
    match node {
        Node::Scalar { text, plain, .. } => Some((text, *plain)),
        other => {
            let kind = other.kind();
            report(
                errors,
                other.line(),
                format!("`{what}` is {kind}, expected a scalar"),
            );
            None
        }
    }
}

fn text(node: &Node, what: &str, errors: &mut Errors) -> Option<String> {
    let (text, plain) = scalar(node, what, errors)?;
    // An unquoted empty value or `null` is YAML null, not a string. Whether the
    // author meant "" or "absent" is not ours to guess.
    if plain && matches!(text, "" | "~" | "null" | "Null" | "NULL") {
        report(
            errors,
            node.line(),
            format!("`{what}` is null; quote it if an empty string is meant"),
        );
        return None;
    }
    Some(text.to_owned())
}

/// A decimal number written the plain way: no sign, no leading zeros, no
/// quotes. Anything else is more likely a typo than an intended spelling.
fn number<T: std::str::FromStr>(node: &Node, what: &str, errors: &mut Errors) -> Option<T> {
    let (text, plain) = scalar(node, what, errors)?;
    let canonical = plain
        && !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    let value = if canonical { text.parse().ok() } else { None };
    if value.is_none() {
        report(
            errors,
            node.line(),
            format!("`{what}` is `{text}`, expected a plain decimal number in range"),
        );
    }
    value
}

fn boolean(node: &Node, what: &str, errors: &mut Errors) -> Option<bool> {
    let (text, plain) = scalar(node, what, errors)?;
    match (plain, text) {
        (true, "true") => Some(true),
        (true, "false") => Some(false),
        _ => {
            report(
                errors,
                node.line(),
                format!("`{what}` is `{text}`, expected true or false"),
            );
            None
        }
    }
}

fn sequence<'a>(node: &'a Node, what: &str, errors: &mut Errors) -> &'a [Node] {
    match node {
        Node::Seq { items, .. } => items,
        other => {
            let kind = other.kind();
            report(
                errors,
                other.line(),
                format!("`{what}` is {kind}, expected a sequence"),
            );
            &[]
        }
    }
}

fn rule_ids(node: Option<&Node>, what: &str, errors: &mut Errors) -> Vec<u32> {
    let Some(node) = node else {
        return Vec::new();
    };
    let items = sequence(node, what, errors);
    if items.is_empty() {
        // An empty list asserts nothing, so the case would pass vacuously.
        report(errors, node.line(), format!("`{what}` is empty"));
    }
    items
        .iter()
        .filter_map(|item| number(item, what, errors))
        .collect()
}

fn case_file(root: &Node, errors: &mut Errors) -> Option<CaseFile> {
    let mut fields = Fields::new(root, "the file", errors)?;
    if let Some(meta) = fields.require("meta", errors) {
        check_meta(meta, errors);
    }
    let rule_id = fields
        .require("rule_id", errors)
        .and_then(|node| number(node, "rule_id", errors));
    let cases: Vec<Case> = fields
        .require("tests", errors)
        .map(|node| sequence(node, "tests", errors))
        .unwrap_or_default()
        .iter()
        .filter_map(|node| case(node, errors))
        .collect();
    let line = fields.line;
    fields.finish(errors);

    if cases.is_empty() {
        report(errors, line, "the file has no test cases".into());
    }
    for (index, case) in cases.iter().enumerate() {
        // Cases are reported as `<rule_id>-<test_id>`; a repeated id would make
        // two results indistinguishable.
        if cases[..index]
            .iter()
            .any(|earlier| earlier.test_id == case.test_id)
        {
            report(
                errors,
                case.line,
                format!("duplicate test_id {}", case.test_id),
            );
        }
    }
    Some(CaseFile {
        rule_id: rule_id?,
        cases,
    })
}

/// `meta` carries nothing the runner needs, but its keys are still checked so
/// that a field added upstream (a per-file switch, say) cannot go unnoticed.
fn check_meta(node: &Node, errors: &mut Errors) {
    let Some(mut fields) = Fields::new(node, "`meta`", errors) else {
        return;
    };
    for key in ["author", "description"] {
        if let Some(value) = fields.take(key) {
            scalar(value, key, errors);
        }
    }
    fields.finish(errors);
}

fn case(node: &Node, errors: &mut Errors) -> Option<Case> {
    let mut fields = Fields::new(node, "a test case", errors)?;
    let test_id = fields
        .require("test_id", errors)
        .and_then(|node| number(node, "test_id", errors));
    let desc = fields
        .take("desc")
        .and_then(|node| text(node, "desc", errors));
    let stages: Vec<Stage> = fields
        .require("stages", errors)
        .map(|node| sequence(node, "stages", errors))
        .unwrap_or_default()
        .iter()
        .filter_map(|node| stage(node, errors))
        .collect();
    let line = fields.line;
    fields.finish(errors);
    if stages.is_empty() {
        report(errors, line, "the test case has no stages".into());
    }
    Some(Case {
        test_id: test_id?,
        line,
        desc,
        stages,
    })
}

fn stage(node: &Node, errors: &mut Errors) -> Option<Stage> {
    let mut fields = Fields::new(node, "a stage", errors)?;
    let input = fields
        .require("input", errors)
        .and_then(|node| input(node, errors));
    let output = fields
        .require("output", errors)
        .and_then(|node| output(node, errors));
    fields.finish(errors);
    Some(Stage {
        input: input?,
        output: output?,
    })
}

fn input(node: &Node, errors: &mut Errors) -> Option<Input> {
    let mut fields = Fields::new(node, "`input`", errors)?;
    let mut string =
        |fields: &mut Fields, key: &str| fields.take(key).and_then(|node| text(node, key, errors));
    let dest_addr = string(&mut fields, "dest_addr");
    let method = string(&mut fields, "method");
    let uri = string(&mut fields, "uri");
    let version = string(&mut fields, "version");
    let data = string(&mut fields, "data");
    let encoded_request = string(&mut fields, "encoded_request");
    let port = fields
        .take("port")
        .and_then(|node| number(node, "port", errors));
    let autocomplete_headers = fields
        .take("autocomplete_headers")
        .and_then(|node| boolean(node, "autocomplete_headers", errors));
    let headers = fields
        .take("headers")
        .map(|node| headers(node, errors))
        .unwrap_or_default();
    fields.finish(errors);
    Some(Input {
        dest_addr,
        port,
        method,
        uri,
        version,
        headers,
        data,
        encoded_request,
        autocomplete_headers,
    })
}

fn headers(node: &Node, errors: &mut Errors) -> Vec<(String, String)> {
    let Some(fields) = Fields::new(node, "`headers`", errors) else {
        return Vec::new();
    };
    fields
        .entries
        .iter()
        .filter_map(|(name, value)| Some((name.clone(), text(value, name, errors)?)))
        .collect()
}

fn output(node: &Node, errors: &mut Errors) -> Option<Output> {
    let mut fields = Fields::new(node, "`output`", errors)?;
    let mut out = Output {
        status: fields
            .take("status")
            .and_then(|node| number(node, "status", errors)),
        expect_error: fields
            .take("expect_error")
            .and_then(|node| boolean(node, "expect_error", errors)),
        retry_once: fields
            .take("retry_once")
            .and_then(|node| boolean(node, "retry_once", errors)),
        ..Output::default()
    };
    if let Some(mut log) = fields
        .take("log")
        .and_then(|node| Fields::new(node, "`log`", errors))
    {
        out.expect_ids = rule_ids(log.take("expect_ids"), "expect_ids", errors);
        out.no_expect_ids = rule_ids(log.take("no_expect_ids"), "no_expect_ids", errors);
        out.match_regex = log
            .take("match_regex")
            .and_then(|node| text(node, "match_regex", errors));
        out.no_match_regex = log
            .take("no_match_regex")
            .and_then(|node| text(node, "no_match_regex", errors));
        log.finish(errors);
    }
    let line = fields.line;
    fields.finish(errors);

    let asserts_something = out.status.is_some()
        || out.expect_error.is_some()
        || !out.expect_ids.is_empty()
        || !out.no_expect_ids.is_empty()
        || out.match_regex.is_some()
        || out.no_match_regex.is_some();
    if !asserts_something {
        // A stage that checks nothing can never fail.
        report(errors, line, "`output` asserts nothing".into());
    }
    Some(out)
}
