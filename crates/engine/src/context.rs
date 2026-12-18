//! The context layer: a request against the interface definition the site
//! gives (OpenAPI 3.0 or 3.1, as JSON).
//!
//! The other layers ask whether a request looks like an attack; this one
//! asks whether it has the shape the interface expects. A definition is
//! read and compiled once; a request is only matched and checked. What the
//! layer cannot check is said when the definition is read and marked as not
//! checked at its place, never taken as "anything goes" or "nothing goes".
//! The design, and what is left for later, is in `docs/design/context.md`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use regex::bytes::{Regex, RegexBuilder};

use crate::json::{self, Value};

/// The largest definition read.
pub const MAX_DEFINITION_BYTES: usize = 4 << 20;
/// Values in a definition at most.
const MAX_VALUES: usize = 1_000_000;
/// `$ref` steps followed for one value. Cycles are found as such; each
/// `$ref` is followed once, so a long chain costs its length once.
const MAX_REF_HOPS: usize = 1024;
/// The compiled size one `pattern` may take. Smaller than for rules: a
/// definition may hold many.
const MAX_PATTERN_SIZE: usize = 64 << 10;
/// Distinct patterns compiled for one definition; past this, a pattern is
/// not checked (and said so), so that a definition cannot take the memory
/// of thousands of compiled expressions.
const MAX_PATTERNS: usize = 1000;
/// Findings reported for one request at most.
const MAX_FINDINGS: usize = 32;
/// Parameters in all operations at most, once references are expanded: a
/// small definition that refers to one large schema many times must not
/// expand without bound.
const MAX_PARAMETERS: usize = 100_000;
/// Diagnostics kept for one definition; the rest are counted.
const MAX_DIAGNOSTICS: usize = 100;
/// Declared parameters one name, as backends may read it, may stand for.
const MAX_ALIASES: usize = 8;
/// Parameters one operation may have: each request to it looks each one
/// up.
const MAX_OPERATION_PARAMETERS: usize = 1000;
/// Bytes one diagnostic may have.
const MAX_DIAGNOSTIC_BYTES: usize = 512;
/// Bytes a parameter's name may have: it goes into findings on requests.
const MAX_NAME_BYTES: usize = 256;
/// Bytes one `$ref` may have.
const MAX_REF_BYTES: usize = 1024;
/// Parts one `allOf` may come to once those within it are counted: each
/// value under it is checked against each part.
const MAX_ALL_PARTS: usize = 64;
/// Schemas one `allOf` may walk through to find its parts: with each `allOf`
/// walked apart, compiling stays in proportion to the definition.
const MAX_ALL_WALK: usize = 1024;
/// Steps of checking one request body against one definition. Each pair of
/// schema and value is looked at once; this bounds what is left, and past it
/// the body is reported, not let through.
const MAX_BODY_STEPS: usize = 1_000_000;
/// Media types one `requestBody` may list and still be checked.
const MAX_MEDIA_TYPES: usize = 256;
/// Keywords not followed that can declare members of an object, which
/// `additionalProperties` then cannot call additional. Those with schemas in
/// them can be read for the names; the others could mean any name.
const DECLARE_MEMBERS: &[&str] = &["oneOf", "anyOf", "if", "then", "else", "dependentSchemas"];
const DECLARE_ANY_MEMBER: &[&str] = &["patternProperties", "$dynamicRef"];
/// Names kept from such keywords for one schema and for a whole definition.
/// Beyond them the object is left open, with a diagnostic.
const MAX_DECLARED_NAMES: usize = 4096;
const MAX_DECLARED_NAMES_TOTAL: usize = 200_000;
/// Schemas followed to tell whether a parameter's is an object.
const MAX_OBJECT_STEPS: usize = 256;
/// Values one request body may hold to be checked.
const MAX_BODY_VALUES: usize = 100_000;
/// Bytes of a JSON pointer written to a finding's location.
const MAX_POINTER_BYTES: usize = 256;
/// Segments one path template may have.
const MAX_SEGMENTS: usize = 64;
/// Bytes one path template may have: it goes into every diagnostic about
/// its path.
const MAX_TEMPLATE_BYTES: usize = 2048;
/// Objects with more members than this are indexed when a key is looked up
/// in them during compiling, so that many references are not quadratic.
const INDEX_FROM: usize = 32;

/// What findings do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextMode {
    /// They are signals and do not change the verdict.
    Record,
    /// They block.
    Block,
}

/// What a query parameter the definition does not declare does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unknown {
    Allow,
    Record,
    Block,
}

/// A request as the layer looks at it. Query values are decoded; cookie
/// values are as sent, less surrounding quotes.
#[derive(Default)]
pub struct Seen<'a> {
    pub method: &'a [u8],
    /// Without the query.
    pub path: &'a [u8],
    pub query: &'a [(Vec<u8>, Vec<u8>)],
    pub headers: &'a [(Vec<u8>, Vec<u8>)],
    pub cookies: &'a [(Vec<u8>, Vec<u8>)],
    /// The body as handed to the engine, and whether it was cut off.
    pub body: &'a [u8],
    pub body_truncated: bool,
}

/// One way the request does not fit the definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// `context-unknown-path`, `context-method-not-allowed`,
    /// `context-missing-parameter`, `context-invalid-parameter` or
    /// `context-unknown-parameter`.
    pub signal: &'static str,
    /// Where, as other signals name it: `ARGS_GET:id`, `REQUEST_HEADERS:x`.
    pub location: String,
    pub message: String,
}

/// A compiled interface definition.
pub struct Definition {
    routes: Vec<Route>,
    /// Body schemas; operations and one another refer to them by place.
    nodes: Vec<Node>,
    /// Routes by their number of segments and their first literal segment,
    /// where it is and in lower case (`None` without one), so that a request
    /// is compared with the routes it could take, not with all of them.
    buckets: HashMap<Bucket, Vec<usize>>,
    /// Leading literal segments all routes share, not used for buckets.
    skip: usize,
    base: Vec<Vec<u8>>,
    diagnostics: Vec<String>,
}

impl std::fmt::Debug for Definition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Definition")
            .field("paths", &self.routes.len())
            .field("diagnostics", &self.diagnostics.len())
            .finish()
    }
}

/// What a route's template segments bound, by name.
type Captures<'a> = Vec<(&'a str, Vec<u8>)>;

/// A route's number of segments and its first literal segment.
type Bucket = (usize, Option<(usize, Vec<u8>)>);

/// What an operation's `requestBody` asks for.
struct Body {
    required: bool,
    /// Media types declared, in lower case, each with its JSON schema when
    /// it is JSON and has one (`*/*` and `type/*` as written).
    media: Vec<(Vec<u8>, Option<NodeId>)>,
}

/// Where a body schema is in [`Definition::nodes`]. Schemas refer to one
/// another by this, so a schema shared or within itself is one node, and
/// how deep a check goes is up to the body (64 levels at most).
type NodeId = usize;
/// The nodes every table starts with.
const ANY: NodeId = 0;
const NEVER: NodeId = 1;

/// A JSON body's schema, compiled.
enum Node {
    /// Not checked.
    Any,
    /// The schema `false`: nothing fits.
    Never,
    /// `allOf`: each part must fit. Parts are not themselves `All` once
    /// compiling ends. Read as the merged object definitions mean and
    /// backends bind: a member one part declares is not "additional" to
    /// another, nor required of a request when one marks it `readOnly`.
    All {
        /// `nullable` beside it: `null` needs no part to fit.
        nullable: bool,
        /// A part is not checked, and may declare any member.
        open: bool,
        parts: Vec<NodeId>,
    },
    Checked(Box<Checked>),
}

struct Checked {
    /// JSON types allowed; empty: any.
    types: Vec<JsonType>,
    /// What a string, number or boolean must meet.
    scalar: Option<Arc<Scalar>>,
    properties: HashMap<Vec<u8>, NodeId>,
    /// The same, by name in another case (and `K`, `ſ` as `k`, `s`): Go
    /// and ASP.NET Core bind members so. All that share a folded name:
    /// which one a backend takes is not guessed.
    folded: HashMap<Vec<u8>, Vec<NodeId>>,
    /// What `enum` and `const` let through, when there is either.
    listed: Option<Listed>,
    /// A keyword not followed sits beside these, and may declare any member.
    open: bool,
    /// Properties marked `readOnly`.
    read_only: HashSet<Vec<u8>>,
    required: Vec<Vec<u8>>,
    additional: Additional,
    items: Option<NodeId>,
    min_items: Option<usize>,
    max_items: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonType {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl JsonType {
    fn name(self) -> &'static str {
        match self {
            JsonType::Null => "null",
            JsonType::Boolean => "boolean",
            JsonType::Integer => "integer",
            JsonType::Number => "number",
            JsonType::String => "string",
            JsonType::Array => "array",
            JsonType::Object => "object",
        }
    }

    fn of(value: &Value) -> Self {
        match value {
            Value::Null => JsonType::Null,
            Value::Bool(_) => JsonType::Boolean,
            Value::Number(raw) if std::str::from_utf8(raw).is_ok_and(is_integer) => {
                JsonType::Integer
            }
            Value::Number(_) => JsonType::Number,
            Value::String(_) => JsonType::String,
            Value::Array(_) => JsonType::Array,
            Value::Object(_) => JsonType::Object,
        }
    }
}

impl Checked {
    /// Whether it asks nothing of a value.
    fn is_empty(&self) -> bool {
        self.types.is_empty()
            && self.scalar.is_none()
            && self.listed.is_none()
            && self.properties.is_empty()
            && self.required.is_empty()
            && matches!(self.additional, Additional::Allowed)
            && self.items.is_none()
            && self.min_items.is_none()
            && self.max_items.is_none()
    }
}

/// A member name as backends that ignore case bind it.
fn folded(name: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(name)
        .chars()
        .map(|c| match c {
            '\u{212a}' => 'k',
            '\u{17f}' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect::<String>()
        .into_bytes()
}

fn fold_all(properties: &HashMap<Vec<u8>, NodeId>) -> HashMap<Vec<u8>, Vec<NodeId>> {
    let mut names: HashMap<Vec<u8>, Vec<NodeId>> = HashMap::new();
    for (name, node) in properties {
        names.entry(folded(name)).or_default().push(*node);
    }
    for nodes in names.values_mut() {
        nodes.sort_unstable();
        nodes.dedup();
    }
    names
}

/// The kinds of value `enum` and `const` list. Scalars are compared by
/// [`Scalar`]; objects and arrays are not compared (with a diagnostic);
/// `null` also passes under `nullable`, as most definitions that write both
/// mean it.
#[derive(Clone, Copy)]
struct Listed {
    scalars: bool,
    null: bool,
    shapes: bool,
}

/// Members an object's `properties` do not name.
enum Additional {
    Allowed,
    Forbidden,
    Schema(NodeId),
}

/// Keywords a body schema may have that are not checked, with a diagnostic;
/// the other keywords beside one are.
const BODY_UNSUPPORTED: &[&str] = &[
    "oneOf",
    "anyOf",
    "not",
    "patternProperties",
    "dependentSchemas",
    "dependentRequired",
    "if",
    "then",
    "else",
    "prefixItems",
    "contains",
    "unevaluatedProperties",
    "unevaluatedItems",
    "propertyNames",
    "$dynamicRef",
];

/// Which route a path takes.
enum Taken<'a> {
    None,
    /// Two routes take it equally: which one the backend means is not
    /// guessed.
    Tie,
    Route(&'a Route, Captures<'a>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Segment {
    Literal(Vec<u8>),
    /// A template segment, by the name it binds.
    Param(String),
    /// A template inside a segment (`{name}.json`): what comes before and
    /// after it, and the name it binds.
    Partial {
        prefix: Vec<u8>,
        name: String,
        suffix: Vec<u8>,
    },
    /// A segment with more than one template: any value, nothing bound.
    Any,
}

impl Segment {
    /// How strongly a segment ties a request to its route: a literal over a
    /// partial template over a whole one over a segment taken as any value,
    /// which ties nothing.
    fn rank(&self) -> u8 {
        match self {
            Segment::Literal(_) => 3,
            Segment::Partial { .. } => 2,
            Segment::Param(_) => 1,
            Segment::Any => 0,
        }
    }

    /// Whether `value` fits; `fold` compares literal parts without regard
    /// to ASCII case, as some backends route.
    fn fits(&self, value: &[u8], fold: bool) -> bool {
        let same = |a: &[u8], b: &[u8]| {
            if fold {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        match self {
            Segment::Literal(text) => same(text, value),
            Segment::Param(_) | Segment::Any => !value.is_empty(),
            Segment::Partial { prefix, suffix, .. } => {
                value.len() > prefix.len() + suffix.len()
                    && same(&value[..prefix.len()], prefix)
                    && same(&value[value.len() - suffix.len()..], suffix)
            }
        }
    }

    /// What `value`, which fits, binds.
    fn fit<'s>(&'s self, value: &[u8]) -> Option<Option<(&'s str, Vec<u8>)>> {
        match self {
            Segment::Literal(text) => (text == value).then_some(None),
            Segment::Param(name) => {
                (!value.is_empty()).then(|| Some((name.as_str(), value.to_vec())))
            }
            Segment::Any => (!value.is_empty()).then_some(None),
            Segment::Partial {
                prefix,
                name,
                suffix,
            } => {
                let fits = value.len() > prefix.len() + suffix.len()
                    && value.starts_with(prefix)
                    && value.ends_with(suffix);
                fits.then(|| {
                    (!name.is_empty()).then(|| {
                        (
                            name.as_str(),
                            value[prefix.len()..value.len() - suffix.len()].to_vec(),
                        )
                    })
                })
            }
        }
    }
}

struct Route {
    template: String,
    segments: Vec<Segment>,
    /// Names its template binds.
    names: HashSet<String>,
    /// `None` when the path item could not be read: any method, nothing
    /// checked, and not an unknown path either. Shared by every path that
    /// refers to the same item.
    operations: Option<Arc<Operations>>,
}

type Operations = Vec<(String, Operation)>;

struct Operation {
    /// `None` when the operation declares no `requestBody`, or it could not
    /// be read (with a diagnostic).
    body: Option<Arc<Body>>,
    /// `None` when they could not be read: the method is still checked,
    /// its parameters are not.
    parameters: Option<Vec<Parameter>>,
    /// Names of the path parameters declared.
    path_names: HashSet<String>,
    /// Names of the query parameters declared.
    query_names: HashSet<Vec<u8>>,
    /// deepObject query parameters: `name[...]` is theirs.
    deep_objects: HashSet<Vec<u8>>,
    /// Declared parameters by the names backends may bind to them, as
    /// indexes into `parameters`.
    query_lowered: HashMap<Vec<u8>, Vec<usize>>,
    /// Header names declared, in lower case; and the parameters by the
    /// names with `_` and `-` read alike.
    header_names: HashSet<Vec<u8>>,
    header_aliases: HashMap<Vec<u8>, Vec<usize>>,
    /// Cookie names declared, and in lower case.
    cookie_names: HashSet<Vec<u8>>,
    cookie_aliases: HashMap<Vec<u8>, Vec<usize>>,
}

impl Operation {
    /// The operation, and whether more parameters than [`MAX_ALIASES`]
    /// shared one name as backends may read it (those past it are not
    /// looked up under other names).
    fn new(parameters: Option<Vec<Parameter>>, body: Option<Arc<Body>>) -> (Self, bool) {
        let mut crowded = false;
        let mut path_names = HashSet::new();
        let mut query_names = HashSet::new();
        let mut query_lowered: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut header_names = HashSet::new();
        let mut deep_objects = HashSet::new();
        let mut header_aliases: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut cookie_names = HashSet::new();
        let mut cookie_aliases: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (at, parameter) in parameters.iter().flatten().enumerate() {
            match parameter.location {
                In::Path => {
                    path_names.insert(parameter.name.clone());
                }
                In::Query => {
                    query_names.insert(parameter.name.as_bytes().to_vec());
                    if parameter.deep {
                        deep_objects.insert(parameter.name.as_bytes().to_vec());
                    }
                    let candidates = query_lowered
                        .entry(parameter.name.to_ascii_lowercase().into_bytes())
                        .or_default();
                    if candidates.len() < MAX_ALIASES {
                        candidates.push(at);
                    } else {
                        crowded = true;
                    }
                }
                In::Header => {
                    header_names.insert(parameter.name.to_ascii_lowercase().into_bytes());
                    let candidates = header_aliases
                        .entry(header_alias(parameter.name.as_bytes()))
                        .or_default();
                    if candidates.len() < MAX_ALIASES {
                        candidates.push(at);
                    } else {
                        crowded = true;
                    }
                }
                In::Cookie => {
                    cookie_names.insert(parameter.name.as_bytes().to_vec());
                    let candidates = cookie_aliases
                        .entry(parameter.name.to_ascii_lowercase().into_bytes())
                        .or_default();
                    if candidates.len() < MAX_ALIASES {
                        candidates.push(at);
                    } else {
                        crowded = true;
                    }
                }
            }
        }
        let operation = Operation {
            body,
            parameters,
            path_names,
            query_names,
            deep_objects,
            query_lowered,
            header_names,
            header_aliases,
            cookie_names,
            cookie_aliases,
        };
        (operation, crowded)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum In {
    Path,
    Query,
    Header,
    Cookie,
}

/// How an array parameter is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    /// Each occurrence is one item (`form`, exploded).
    Each,
    /// Items joined by this byte in one occurrence (`form` unexploded and
    /// `simple` by `,`, `spaceDelimited` by ` `, `pipeDelimited` by `|`).
    Joined(u8),
}

#[derive(Clone)]
struct Parameter {
    name: String,
    location: In,
    required: bool,
    /// `None` when not checked. Shared by every reference to the same
    /// parameter.
    shape: Option<Arc<Shape>>,
    /// Written as `style: deepObject`, so sent as `name[...]`.
    deep: bool,
    /// An object in the query: sent as `name[...]` (deepObject) or as its
    /// properties (form, exploded), never under its own name alone.
    object: bool,
}

#[derive(Clone)]
enum Shape {
    Scalar(Arc<Scalar>),
    Array {
        item: Arc<Scalar>,
        style: Style,
        min_items: Option<usize>,
        max_items: Option<usize>,
        unique: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    String,
    Integer,
    Number,
    Boolean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Int32,
    Int64,
    Uuid,
    Date,
    DateTime,
}

#[derive(Debug, Clone, Copy)]
struct Bound {
    value: f64,
    /// The bound itself, when written as an integer that fits.
    exact: Option<i128>,
    exclusive: bool,
}

struct Scalar {
    /// `None` when the schema gives no type: the constraints that apply to
    /// any text are still checked.
    kind: Option<Kind>,
    choices: Option<Choices>,
    /// `const`, which holds beside `enum` when both are given.
    constant: Option<Choices>,
    lower: Vec<Bound>,
    upper: Vec<Bound>,
    multiple_of: Option<(f64, Option<i128>)>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    pattern: Option<Regex>,
    format: Option<Format>,
}

impl Scalar {
    /// Whether it holds anything beyond a type.
    fn constrains(&self) -> bool {
        self.choices.is_some()
            || self.constant.is_some()
            || !self.lower.is_empty()
            || !self.upper.is_empty()
            || self.multiple_of.is_some()
            || self.min_length.is_some()
            || self.max_length.is_some()
            || self.pattern.is_some()
            || self.format.is_some()
    }
}

/// Listed values (`enum`, `const`), looked up in constant time: a request
/// cannot make each of its values cost the length of the list.
struct Choices {
    texts: HashSet<String>,
    /// Those written as integers, exactly.
    integers: HashSet<i128>,
    /// Those written as integers, as floats.
    integer_floats: HashSet<u64>,
    /// Other numbers, as floats.
    numbers: HashSet<u64>,
}

/// A float's bits, `-0` as `0`.
fn bits(number: f64) -> u64 {
    if number == 0.0 {
        0.0f64.to_bits()
    } else {
        number.to_bits()
    }
}

impl Choices {
    fn new(listed: Vec<String>) -> Self {
        let mut choices = Choices {
            texts: HashSet::new(),
            integers: HashSet::new(),
            integer_floats: HashSet::new(),
            numbers: HashSet::new(),
        };
        for choice in listed {
            if let Ok(integer) = choice.parse::<i128>() {
                choices.integers.insert(integer);
                choices.integer_floats.insert(bits(integer as f64));
            } else if let Ok(number) = choice.parse::<f64>() {
                choices.numbers.insert(bits(number));
            }
            choices.texts.insert(choice);
        }
        choices
    }

    /// Whether `text` (with `numeric`, its value when it is a number) is
    /// listed: as written, integers exactly, other numbers by value
    /// (`1.0` is `1`).
    fn holds(&self, text: &str, numeric: Option<f64>) -> bool {
        if self.texts.contains(text) {
            return true;
        }
        let Some(number) = numeric else {
            return false;
        };
        match text.parse::<i128>() {
            Ok(integer) => self.integers.contains(&integer) || self.numbers.contains(&bits(number)),
            Err(_) => {
                self.numbers.contains(&bits(number)) || self.integer_floats.contains(&bits(number))
            }
        }
    }
}

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Keywords the layer does not check; a schema with one is not checked.
const UNSUPPORTED: &[&str] = &[
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "discriminator",
    "if",
    "then",
    "else",
    "dependentSchemas",
    "patternProperties",
    "prefixItems",
    "contains",
];

/// Text from the definition as a diagnostic shows it: cut short, so that
/// long names and patterns do not make diagnostics large.
fn shown(text: &str) -> String {
    const SHOWN: usize = 64;
    if text.len() <= SHOWN {
        return text.to_string();
    }
    let mut end = SHOWN;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|(name, _)| name == key.as_bytes())
            .map(|(_, value)| value),
        _ => None,
    }
}

fn text(value: &Value) -> Option<&str> {
    match value {
        Value::String(bytes) => std::str::from_utf8(bytes).ok(),
        _ => None,
    }
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(raw) => std::str::from_utf8(raw).ok()?.parse().ok(),
        _ => None,
    }
}

/// A JSON value as a parameter's text would be written.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(bytes) | Value::Number(bytes) => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

/// One round of percent-decoding; a `%` not followed by two hex digits is
/// kept as it is.
fn decoded(segment: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(segment.len());
    let mut at = 0;
    while at < segment.len() {
        if segment[at] == b'%' {
            if let (Some(high), Some(low)) = (
                segment.get(at + 1).copied().and_then(hex),
                segment.get(at + 2).copied().and_then(hex),
            ) {
                out.push((high * 16 + low) as u8);
                at += 3;
                continue;
            }
        }
        out.push(segment[at]);
        at += 1;
    }
    out
}

/// `pattern` with `\d`, `\w`, `\s` (and their negations) and `\b`, `\B`
/// written in ASCII, for a regex compiled by character. Brackets holding
/// what the regex crate reads otherwise than ECMA-262 (`&&`, `--`, `~~`, a
/// nested `[`) are refused, with why.
fn ascii_classes(pattern: &str) -> Result<String, &'static str> {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push(c);
                    break;
                };
                // Inside brackets as POSIX classes, which are ASCII and
                // cannot run into a following `-` as a range would.
                let (inside, outside): (&str, &str) = match next {
                    'd' => ("[:digit:]", "[0-9]"),
                    'w' => ("[:word:]", "[0-9A-Za-z_]"),
                    's' => ("[:space:]", "[\\t\\n\\x0B\\x0C\\r ]"),
                    'D' => ("[:^digit:]", "[^0-9]"),
                    'W' => ("[:^word:]", "[^0-9A-Za-z_]"),
                    'S' => ("[:^space:]", "[^\\t\\n\\x0B\\x0C\\r ]"),
                    'b' if !in_class => ("", "(?-u:\\b)"),
                    'B' if !in_class => ("", "(?-u:\\B)"),
                    other => {
                        out.push('\\');
                        out.push(other);
                        continue;
                    }
                };
                if in_class {
                    out.push_str(inside);
                } else {
                    out.push_str(outside);
                }
            }
            '[' if !in_class => {
                in_class = true;
                out.push(c);
                // ECMA reads `[]` as matching nothing and `[^]` as anything;
                // the regex crate reads the `]` as a literal.
                let mut ahead = chars.clone();
                let next = ahead.next();
                let after = if next == Some('^') {
                    ahead.next()
                } else {
                    next
                };
                if after == Some(']') {
                    return Err("`[]` or `[^]`");
                }
            }
            ']' if in_class => {
                in_class = false;
                out.push(c);
            }
            '[' if in_class && chars.clone().next() == Some(':') => {
                // A POSIX class, `[:alpha:]`, kept as it is; any other `[:`
                // is refused below.
                let rest = chars.as_str();
                let name = rest[1..]
                    .split(":]")
                    .next()
                    .filter(|_| rest[1..].contains(":]"));
                let known = name.is_some_and(|name| {
                    matches!(
                        name.strip_prefix('^').unwrap_or(name),
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "word"
                            | "xdigit"
                    )
                });
                let Some(name) = name.filter(|_| known) else {
                    return Err("a `[` inside brackets");
                };
                out.push('[');
                out.push(':');
                out.push_str(name);
                out.push_str(":]");
                for _ in 0..name.chars().count() + 3 {
                    chars.next();
                }
            }
            '[' => return Err("a `[` inside brackets"),
            '&' | '-' | '~' if in_class && chars.clone().next() == Some(c) => {
                return Err("`&&`, `--` or `~~` inside brackets");
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

/// A cookie name as PHP reads it, in lower case: decoded, with `.`, ` `
/// and an unclosed `[` as `_`, and without its subscripts.
fn cookie_spelling(name: &[u8]) -> Vec<u8> {
    let name = decoded(name);
    // `x[...]` makes `x` an array; a `[` never closed reads as `_`.
    let name = match name.iter().position(|&b| b == b'[') {
        Some(open) if name[open..].contains(&b']') => name[..open].to_vec(),
        _ => name,
    };
    name.iter()
        .map(|&b| match b {
            b'.' | b' ' | b'[' => b'_',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

/// A header name as CGI and the frameworks after it read it: in lower case,
/// with `_` and `-` alike.
fn header_alias(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| {
            if b == b'_' {
                b'-'
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect()
}

/// Other ways a backend may read `path` before routing it, with what each
/// does: none when the path holds nothing read differently.
fn readings(path: &[u8]) -> Vec<Reading> {
    let cut = |path: &[u8]| -> Vec<u8> {
        path.split(|&b| b == b'/')
            .map(|segment| segment.split(|&b| b == b';').next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(&b'/')
    };
    let mut readings = Vec::new();
    let slashed = slashed(path);
    if path.contains(&b';') {
        readings.push(Reading {
            path: cut(path),
            slashes: false,
            why: "Without its `;` parameters",
        });
    }
    if let Some(slashed) = slashed {
        if slashed.contains(&b';') {
            readings.push(Reading {
                path: cut(&slashed),
                slashes: true,
                why: "With encoded slashes taken as `/` and without its `;` parameters",
            });
        }
        readings.push(Reading {
            path: slashed,
            slashes: true,
            why: "With encoded slashes taken as `/`",
        });
    }
    readings
}

/// One way a backend may read a path.
struct Reading {
    path: Vec<u8>,
    /// Whether it takes encoded slashes as `/`.
    slashes: bool,
    why: &'static str,
}

/// `path` with what some backends take as `/` as `/`: `%2F`, `%5C`, `\`,
/// `%u002f`, `%u005c` (IIS), and fullwidth solidus and reverse solidus
/// (NFKC), raw or encoded; `None` when it holds none.
fn slashed(path: &[u8]) -> Option<Vec<u8>> {
    const FORMS: &[&[u8]] = &[
        b"%2f",
        b"%5c",
        b"\\",
        b"%u002f",
        b"%u005c",
        "\u{ff0f}".as_bytes(),
        "\u{ff3c}".as_bytes(),
        b"%ef%bc%8f",
        b"%ef%bc%bc",
    ];
    let mut out = Vec::with_capacity(path.len());
    let mut changed = false;
    let mut at = 0;
    'bytes: while at < path.len() {
        let rest = &path[at..];
        for form in FORMS {
            if rest.len() >= form.len() && rest[..form.len()].eq_ignore_ascii_case(form) {
                out.push(b'/');
                at += form.len();
                changed = true;
                continue 'bytes;
            }
        }
        out.push(path[at]);
        at += 1;
    }
    changed.then_some(out)
}

/// Whether a decoded segment may be taken as `.` or `..` by a backend:
/// some cut a segment at `;` (`..;x`), split it at `\` or at a decoded
/// `/` (`..%2F`), drop trailing spaces and NULs (`..%00`), or decode once
/// more (`%252e%252e`).
fn dotted(segment: &[u8]) -> bool {
    let dot = |form: &[u8]| {
        form.split(|&b| b == b';' || b == b'\\' || b == b'/')
            .any(|part| {
                // Trailing control bytes and spaces go, as Java's `trim` drops
                // them.
                let mut part = part;
                while let [rest @ .., last] = part {
                    if *last > b' ' {
                        break;
                    }
                    part = rest;
                }
                part == b"." || part == b".."
            })
    };
    // `%u002e` (IIS) and a fullwidth full stop (NFKC) read as `.`.
    let plain = dots(segment);
    dot(&plain) || (plain.contains(&b'%') && dot(&dots(&decoded(&plain))))
}

/// `segment` with `%u002e` and a fullwidth full stop (U+FF0E) as `.`.
fn dots(segment: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(segment.len());
    let mut at = 0;
    while at < segment.len() {
        let rest = &segment[at..];
        // Read as `.` (or `..`) by IIS, by NFKC, or as overlong UTF-8; and
        // fullwidth solidi as separators.
        let forms: [(&[u8], &[u8]); 9] = [
            (b"%u002e", b"."),
            (b"%u002f", b"/"),
            (b"%u005c", b"\\"),
            ("\u{ff0e}".as_bytes(), b"."),
            ("\u{2024}".as_bytes(), b"."),
            ("\u{2025}".as_bytes(), b".."),
            ("\u{fe52}".as_bytes(), b"."),
            ("\u{ff0f}".as_bytes(), b"/"),
            (b"\xc0\xae", b"."),
        ];
        if let Some((form, plain)) = forms.iter().find(|(form, _)| {
            rest.len() >= form.len() && rest[..form.len()].eq_ignore_ascii_case(form)
        }) {
            out.extend_from_slice(plain);
            at += form.len();
        } else if rest.starts_with("\u{ff3c}".as_bytes()) {
            out.push(b'\\');
            at += 3;
        } else {
            out.push(segment[at]);
            at += 1;
        }
    }
    out
}

/// A path's segments, decoded one by one: a `%2F` stays within its segment.
fn segments(path: &[u8]) -> Vec<Vec<u8>> {
    path.strip_prefix(b"/")
        .unwrap_or(path)
        .split(|&b| b == b'/')
        .map(decoded)
        .collect()
}

/// Where a schema is, where its parameter is, and the parameter's `style`
/// and `explode`.
type ShapeKey<'a> = (usize, In, Option<&'a str>, Option<bool>);

/// What compiling gathers on the way.
struct Compiler<'a> {
    root: &'a Value,
    diagnostics: Vec<String>,
    /// Compiled patterns by their text: one definition may refer to the same
    /// schema many times.
    patterns: HashMap<String, Option<Regex>>,
    /// Parameters already compiled, by where they are in the document.
    parameters: HashMap<usize, Parameter>,
    /// Shapes already compiled, by where the schema is and by what of the
    /// parameter decides how it is read: many parameters may refer to one
    /// large schema, which is then compiled once, not once for each.
    shapes: HashMap<ShapeKey<'a>, Option<Arc<Shape>>>,
    /// Scalar schemas already compiled, by where they are.
    scalars: HashMap<usize, Option<Arc<Scalar>>>,
    /// Types already found, by where the schema is.
    kinds: HashMap<usize, Option<Typed>>,
    /// `$ref`s whose siblings were already reported.
    siblings: HashSet<usize>,
    /// Where each `$ref` met so far ends, by where it is in the document.
    resolved: HashMap<usize, Result<&'a Value, String>>,
    /// Lists of parameters already compiled, by where they are.
    lists: HashMap<usize, Result<Arc<Vec<Parameter>>, String>>,
    /// Path items already compiled, by where they are in the document.
    items: HashMap<usize, Result<Arc<Operations>, String>>,
    /// Set when a bound that rejects the whole definition was passed.
    over: Option<String>,
    /// Members of large objects, by key, by where the object is.
    indexes: HashMap<usize, HashMap<Vec<u8>, usize>>,
    /// Parameters compiled into operations so far.
    expanded: usize,
    /// Diagnostics past [`MAX_DIAGNOSTICS`].
    left_out: usize,
    /// Body schemas: the table, where each is by where it is in the document,
    /// and those not compiled yet. Worked through as a list, not by recursion:
    /// a chain of references may be as long as the document.
    graph: Vec<Node>,
    graph_places: HashMap<usize, NodeId>,
    graph_pending: Vec<(NodeId, &'a Value, String)>,
    /// Each `requestBody` compiled, by where it is.
    bodies: HashMap<usize, Option<Arc<Body>>>,
    /// Where each `allOf` is, for what is said about it when compiling ends.
    graph_all_at: HashMap<NodeId, String>,
    /// Whether a property's schema is `readOnly`, by where it is.
    read_only_at: HashMap<usize, bool>,
    /// A property marked `readOnly` was met, which requests may still send.
    read_only_seen: bool,
    /// Names copied so far from keywords not followed.
    declared_names: usize,
    /// Whether a parameter's schema is an object, by where it is.
    objects: HashMap<usize, bool>,
}

impl<'a> Compiler<'a> {
    fn note(&mut self, note: String) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            // A definition's text quoted here cannot start a log line or a
            // terminal sequence of its own.
            let mut note: String = note
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
            if note.len() > MAX_DIAGNOSTIC_BYTES {
                let mut end = MAX_DIAGNOSTIC_BYTES;
                while !note.is_char_boundary(end) {
                    end -= 1;
                }
                note.truncate(end);
                note.push_str("...");
            }
            self.diagnostics.push(note);
        } else {
            self.left_out += 1;
        }
    }

    /// `object`'s member `key`; large objects are indexed on first use.
    fn step(&mut self, object: &'a Value, key: &str) -> Option<&'a Value> {
        if let Value::Array(items) = object {
            // A JSON pointer names an item by its index, without a sign or
            // leading zeros.
            let index = (!key.is_empty()
                && key.bytes().all(|b| b.is_ascii_digit())
                && (key == "0" || !key.starts_with('0')))
            .then(|| key.parse::<usize>().ok())
            .flatten()?;
            return items.get(index);
        }
        let Value::Object(members) = object else {
            return None;
        };
        if members.len() <= INDEX_FROM {
            return member(object, key);
        }
        let index = self
            .indexes
            .entry(std::ptr::from_ref(object) as usize)
            .or_insert_with(|| {
                let mut index = HashMap::new();
                for (at, (name, _)) in members.iter().enumerate() {
                    // The first of a repeated key, as `member` takes it.
                    index.entry(name.clone()).or_insert(at);
                }
                index
            });
        index.get(key.as_bytes()).map(|&at| &members[at].1)
    }

    /// `value`, with its `$ref` followed within the document. Siblings of a
    /// `$ref` are not checked, as OpenAPI 3.0 has it; 3.1 lets them add
    /// constraints, so they are reported.
    fn resolve(&mut self, value: &'a Value) -> Result<&'a Value, String> {
        // Each `$ref` is followed once: every one met on the way is kept with
        // where the chain ends, so that many references to a long chain cost
        // its length once, not once each.
        let mut chain = Vec::new();
        let mut value = value;
        let result = loop {
            let place = std::ptr::from_ref(value) as usize;
            if let Some(known) = self.resolved.get(&place) {
                break known.clone();
            }
            if chain.len() >= MAX_REF_HOPS {
                break Err(format!("a `$ref` chain longer than {MAX_REF_HOPS} steps"));
            }
            let Some(reference) = self.step(value, "$ref") else {
                break Ok(value);
            };
            if chain.contains(&place) {
                break Err("a `$ref` cycle".to_string());
            }
            chain.push(place);
            match self.follow(value, reference) {
                Ok(next) => value = next,
                Err(why) => break Err(why),
            }
        };
        // A chain cut at the bound is not known not to end from where it
        // was entered midway: only its start is kept.
        let cut_short = chain.len() >= MAX_REF_HOPS && result.is_err();
        for place in chain
            .into_iter()
            .take(if cut_short { 1 } else { usize::MAX })
        {
            self.resolved.insert(place, result.clone());
        }
        result
    }

    /// Where one `$ref` points.
    fn follow(&mut self, value: &'a Value, reference: &'a Value) -> Result<&'a Value, String> {
        let reference = text(reference).ok_or("a `$ref` that is not a string")?;
        if reference.len() > MAX_REF_BYTES {
            return Err(format!(
                "a `$ref` longer than {MAX_REF_BYTES} bytes ({})",
                shown(reference)
            ));
        }
        if let Value::Object(members) = value {
            let besides = self.siblings.insert(std::ptr::from_ref(value) as usize)
                && members.iter().any(|(name, _)| {
                    !matches!(name.as_slice(), b"$ref" | b"summary" | b"description")
                });
            if besides {
                self.note(format!(
                    "`$ref` {}: the keywords beside it are not checked",
                    shown(reference)
                ));
            }
        }
        let pointer = reference
            .strip_prefix("#/")
            .ok_or_else(|| format!("`$ref` {} points outside the document", shown(reference)))?;
        let mut at = self.root;
        for step in pointer.split('/') {
            // A fragment is percent-encoded first, then a JSON pointer.
            let step = String::from_utf8_lossy(&decoded(step.as_bytes()))
                .replace("~1", "/")
                .replace("~0", "~");
            at = self
                .step(at, &step)
                .ok_or_else(|| format!("`$ref` {} points nowhere", shown(reference)))?;
        }
        Ok(at)
    }

    fn route(&mut self, template: &str, item: &'a Value) -> Result<Route, String> {
        let mut segments = Vec::new();
        if template.len() > MAX_TEMPLATE_BYTES || template[1..].split('/').count() > MAX_SEGMENTS {
            let shown: String = template.chars().take(64).collect();
            return Err(format!(
                "path `{shown}...` has more than {MAX_SEGMENTS} segments or {MAX_TEMPLATE_BYTES} bytes"
            ));
        }
        for segment in template[1..].split('/') {
            if let Some(name) = segment
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .filter(|name| !name.contains(['{', '}']))
            {
                segments.push(Segment::Param(name.to_string()));
            } else if segment.contains('{') || segment.contains('}') {
                let open = segment.find('{');
                let close = segment.rfind('}');
                let single = segment.matches('{').count() == 1 && segment.matches('}').count() == 1;
                match (open, close, single) {
                    (Some(open), Some(close), true) if open < close => {
                        segments.push(Segment::Partial {
                            prefix: decoded(&segment.as_bytes()[..open]),
                            name: segment[open + 1..close].to_string(),
                            suffix: decoded(&segment.as_bytes()[close + 1..]),
                        });
                    }
                    _ => {
                        self.note(format!(
                            "{template}: segment `{segment}` is matched as any segment, its values not checked"
                        ));
                        segments.push(Segment::Any);
                    }
                }
            } else {
                segments.push(Segment::Literal(decoded(segment.as_bytes())));
            }
        }
        let mut names = HashSet::new();
        for segment in &segments {
            let name = match segment {
                Segment::Param(name) | Segment::Partial { name, .. } => name,
                Segment::Literal(_) | Segment::Any => continue,
            };
            if !name.is_empty() && !names.insert(name.clone()) {
                self.note(format!(
                    "{template}: `{name}` appears twice in the path; given twice, it does not fit"
                ));
            }
        }
        let unchecked = |compiler: &mut Self, why: String| {
            compiler.note(format!(
                "{template}: {why}; nothing on this path is checked"
            ));
            Route {
                template: template.to_string(),
                segments: segments.clone(),
                names: names.clone(),
                operations: None,
            }
        };
        let item = match self.resolve(item) {
            Ok(item) => item,
            Err(why) => return Ok(unchecked(self, why)),
        };
        let operations = match self.operations(template, item)? {
            Ok(operations) => operations,
            Err(why) => return Ok(unchecked(self, why)),
        };
        for (method, operation) in operations.iter() {
            if operation.parameters.is_none() {
                continue;
            }
            for segment in &segments {
                if let Segment::Param(name) | Segment::Partial { name, .. } = segment {
                    if !operation.path_names.contains(name) {
                        self.note(format!(
                            "{template} {}: path parameter `{name}` is not declared; its value is not checked",
                            method.to_ascii_uppercase()
                        ));
                    }
                }
            }
            for name in &operation.path_names {
                if !names.contains(name) {
                    self.note(format!(
                        "{template} {}: path parameter `{name}` is not in the template; not required",
                        method.to_ascii_uppercase()
                    ));
                }
            }
        }
        Ok(Route {
            template: template.to_string(),
            segments,
            names,
            operations: Some(operations),
        })
    }

    /// A path item's operations, compiled once however many paths refer to
    /// it. The outer error rejects the whole definition; the inner one
    /// leaves the path unchecked.
    fn operations(
        &mut self,
        template: &str,
        item: &'a Value,
    ) -> Result<Result<Arc<Operations>, String>, String> {
        let place = std::ptr::from_ref(item) as usize;
        if let Some(known) = self.items.get(&place) {
            return Ok(known.clone());
        }
        for key in ["servers", "callbacks"] {
            if self.step(item, key).is_some() {
                self.note(format!(
                    "{template}: `{key}` is not used; paths are taken under `openapi_base`"
                ));
            }
        }
        let list = self.step(item, "parameters");
        let shared = self.parameters(template, list);
        if let Some(why) = self.over.take() {
            return Err(why);
        }
        let shared = match shared {
            Ok(shared) => Some(shared),
            Err(why) => {
                self.note(format!(
                    "{template}: {why}; no parameter on this path is checked"
                ));
                None
            }
        };
        let mut operations = Vec::new();
        for method in METHODS {
            let Some(operation) = self.step(item, method) else {
                continue;
            };
            let at = format!("{template} {}", method.to_ascii_uppercase());
            let body = self.request_body(&at, operation);
            if let Some(why) = self.over.take() {
                return Err(why);
            }
            for key in ["servers", "callbacks"] {
                if self.step(operation, key).is_some() {
                    self.note(format!(
                        "{at}: `{key}` is not used; paths are taken under `openapi_base`"
                    ));
                }
            }
            let list = self.step(operation, "parameters");
            let own = self.parameters(&at, list);
            if let Some(why) = self.over.take() {
                return Err(why);
            }
            let own = match own {
                Ok(own) => Some(own),
                Err(why) => {
                    self.note(format!("{at}: {why}; its parameters are not checked"));
                    None
                }
            };
            let merged = match (&shared, own) {
                (Some(shared), Some(own)) => {
                    if self.expanded + shared.len() + own.len() > MAX_PARAMETERS {
                        return Err(format!(
                            "more than {MAX_PARAMETERS} parameters once references are expanded"
                        ));
                    }
                    // The operation's own win over the path's of the same
                    // name and place.
                    let taken: HashSet<(&str, In)> =
                        own.iter().map(|p| (p.name.as_str(), p.location)).collect();
                    let mut merged: Vec<Parameter> = shared
                        .iter()
                        .filter(|p| !taken.contains(&(p.name.as_str(), p.location)))
                        .cloned()
                        .collect();
                    merged.extend(own.iter().cloned());
                    if merged.len() > MAX_OPERATION_PARAMETERS {
                        return Err(format!(
                            "{at} has more than {MAX_OPERATION_PARAMETERS} parameters"
                        ));
                    }
                    self.expanded += merged.len();
                    Some(merged)
                }
                _ => None,
            };
            let (operation, crowded) = Operation::new(merged, body);
            if crowded {
                self.note(format!(
                    "{at}: more than {MAX_ALIASES} parameters share a name as backends may read it; the rest are not looked up under other names"
                ));
            }
            operations.push((method.to_string(), operation));
        }
        let operations = Ok(Arc::new(operations));
        self.items.insert(place, operations.clone());
        Ok(operations)
    }

    /// Whether a schema is an object: typed so, with properties, or with a
    /// combination (`allOf`, `oneOf`, `anyOf`) one branch of which is.
    fn objectish(&mut self, schema: &'a Value) -> bool {
        // Once for each schema, and walked from it alone, so that the answer
        // does not depend on where a walk came from.
        let place = std::ptr::from_ref(schema) as usize;
        if let Some(known) = self.objects.get(&place) {
            return *known;
        }
        let mut seen = HashSet::new();
        let mut waiting = vec![schema];
        let mut found = false;
        while let Some(schema) = waiting.pop() {
            if !seen.insert(std::ptr::from_ref(schema) as usize) {
                continue;
            }
            if seen.len() > MAX_OBJECT_STEPS {
                break;
            }
            let typed = match self.step(schema, "type") {
                Some(Value::Array(types)) => types.iter().any(|t| text(t) == Some("object")),
                Some(single) => text(single) == Some("object"),
                None => false,
            };
            if typed
                || self.step(schema, "properties").is_some()
                || self.step(schema, "additionalProperties").is_some()
            {
                found = true;
                break;
            }
            for key in ["allOf", "oneOf", "anyOf"] {
                if let Some(Value::Array(branches)) = self.step(schema, key) {
                    let branches = branches.iter().take(MAX_OBJECT_STEPS);
                    waiting.extend(branches.filter_map(|b| self.resolve(b).ok()));
                }
            }
        }
        self.objects.insert(place, found);
        found
    }

    /// Whether a property's schema is `readOnly`, itself or through `allOf`.
    fn is_read_only(&mut self, schema: &'a Value) -> bool {
        let Ok(schema) = self.resolve(schema) else {
            return false;
        };
        let place = std::ptr::from_ref(schema) as usize;
        if let Some(known) = self.read_only_at.get(&place) {
            return *known;
        }
        let mut seen = HashSet::new();
        let mut waiting = vec![schema];
        let mut found = false;
        let mut steps = 0;
        while let Some(schema) = waiting.pop() {
            steps += 1;
            if steps > MAX_OBJECT_STEPS {
                break;
            }
            let Ok(schema) = self.resolve(schema) else {
                continue;
            };
            if !seen.insert(std::ptr::from_ref(schema) as usize) {
                continue;
            }
            if matches!(self.step(schema, "readOnly"), Some(Value::Bool(true))) {
                found = true;
                break;
            }
            if let Some(Value::Array(parts)) = self.step(schema, "allOf") {
                waiting.extend(parts.iter().take(MAX_OBJECT_STEPS));
            }
        }
        self.read_only_at.insert(place, found);
        found
    }

    /// A list of parameters, compiled once however many paths and
    /// operations refer to it.
    fn parameters(
        &mut self,
        at: &str,
        list: Option<&'a Value>,
    ) -> Result<Arc<Vec<Parameter>>, String> {
        let Some(list) = list else {
            return Ok(Arc::default());
        };
        let list = self.resolve(list)?;
        let place = std::ptr::from_ref(list) as usize;
        if let Some(known) = self.lists.get(&place) {
            return known.clone();
        }
        let compiled = self.compile_parameters(at, list).map(Arc::new);
        if self.over.is_none() {
            self.lists.insert(place, compiled.clone());
        }
        compiled
    }

    fn compile_parameters(&mut self, at: &str, list: &'a Value) -> Result<Vec<Parameter>, String> {
        let Value::Array(list) = list else {
            return Err("`parameters` is not a list".to_string());
        };
        if self.expanded + list.len() > MAX_PARAMETERS {
            let why = format!("more than {MAX_PARAMETERS} parameters once references are expanded");
            self.over = Some(why.clone());
            return Err(why);
        }
        let mut out: Vec<Parameter> = Vec::new();
        let mut seen: HashMap<(String, In), usize> = HashMap::new();
        for (index, parameter) in list.iter().enumerate() {
            let compiled = match self.parameter(at, parameter) {
                Ok(compiled) => compiled,
                Err(why) => {
                    if self.over.is_some() {
                        return Err(why);
                    }
                    self.note(format!("{at}: parameter {index}: {why}; it is not checked"));
                    continue;
                }
            };
            // A name listed twice in one place: the last is checked, as a
            // later declaration replaces an earlier one.
            match seen.entry((compiled.name.clone(), compiled.location)) {
                std::collections::hash_map::Entry::Occupied(earlier) => {
                    self.note(format!(
                        "{at}: parameter `{}` is listed twice; the last is checked",
                        compiled.name
                    ));
                    out[*earlier.get()] = compiled;
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(out.len());
                    out.push(compiled);
                }
            }
        }
        Ok(out)
    }

    fn parameter(&mut self, at: &str, parameter: &'a Value) -> Result<Parameter, String> {
        let parameter = self.resolve(parameter)?;
        let place = std::ptr::from_ref(parameter) as usize;
        if let Some(compiled) = self.parameters.get(&place) {
            return Ok(compiled.clone());
        }
        let name = member(parameter, "name")
            .and_then(text)
            .ok_or("a parameter without a name")?;
        if name.len() > MAX_NAME_BYTES {
            return Err(format!(
                "parameter `{}` has a name longer than {MAX_NAME_BYTES} bytes",
                shown(name)
            ));
        }
        let name = name.to_string();
        let location = match member(parameter, "in").and_then(text) {
            Some("path") => In::Path,
            Some("query") => In::Query,
            Some("header") => In::Header,
            Some("cookie") => In::Cookie,
            other => {
                return Err(format!(
                    "parameter `{name}` is in `{}`",
                    shown(other.unwrap_or("?"))
                ))
            }
        };
        let required = location == In::Path
            || matches!(member(parameter, "required"), Some(Value::Bool(true)));
        let here = format!("{at}: parameter `{name}`");
        for (key, fits) in [
            (
                "required",
                member(parameter, "required").is_none_or(|v| matches!(v, Value::Bool(_))),
            ),
            (
                "explode",
                member(parameter, "explode").is_none_or(|v| matches!(v, Value::Bool(_))),
            ),
            (
                "style",
                member(parameter, "style").is_none_or(|v| text(v).is_some()),
            ),
        ] {
            if !fits {
                self.note(format!(
                    "{here}: `{key}` has a value of the wrong type; taken as not given"
                ));
            }
        }
        let shape = match member(parameter, "schema") {
            Some(schema) => self.shape(&here, parameter, location, schema),
            None => {
                self.note(format!("{here} has no `schema`; its value is not checked"));
                None
            }
        };
        let deep = member(parameter, "style").and_then(text) == Some("deepObject");
        let schema = member(parameter, "schema").and_then(|schema| self.resolve(schema).ok());
        // Whether it is an object is all that is asked: its properties
        // are not taken as declared names, whose values would go unchecked.
        let object =
            location == In::Query && (deep || schema.is_some_and(|schema| self.objectish(schema)));
        let compiled = Parameter {
            name,
            location,
            required,
            shape,
            deep,
            object,
        };
        self.parameters.insert(place, compiled.clone());
        Ok(compiled)
    }

    /// The shape a parameter's schema gives, or `None` (and a diagnostic)
    /// where it cannot be checked.
    fn shape(
        &mut self,
        at: &str,
        parameter: &'a Value,
        location: In,
        schema: &'a Value,
    ) -> Option<Arc<Shape>> {
        let schema = match self.resolve(schema) {
            Ok(schema) => schema,
            Err(why) => {
                self.note(format!("{at}: {why}; its value is not checked"));
                return None;
            }
        };
        let explode = match member(parameter, "explode") {
            Some(Value::Bool(explode)) => Some(*explode),
            _ => None,
        };
        let key = (
            std::ptr::from_ref(schema) as usize,
            location,
            member(parameter, "style").and_then(text),
            explode,
        );
        if let Some(shape) = self.shapes.get(&key) {
            let shape = shape.clone();
            if shape.is_none() {
                self.note(format!(
                    "{at}: its schema is not checked, as noted for an earlier parameter"
                ));
            }
            return shape;
        }
        let shape = self
            .compile_shape(at, parameter, location, schema)
            .map(Arc::new);
        self.shapes.insert(key, shape.clone());
        shape
    }

    fn compile_shape(
        &mut self,
        at: &str,
        parameter: &Value,
        location: In,
        schema: &'a Value,
    ) -> Option<Shape> {
        match self.kind_of(at, schema)? {
            Typed::Scalar(kind) => {
                // A single value is written plainly only in the default style
                // of its place; `label` and `matrix` prefix it.
                let style = member(parameter, "style").and_then(text);
                let plain = match location {
                    In::Path | In::Header => style.is_none_or(|s| s == "simple"),
                    In::Query | In::Cookie => style.is_none_or(|s| s == "form"),
                };
                if !plain {
                    self.note(format!(
                        "{at}: style `{}` is not checked",
                        style.unwrap_or_default()
                    ));
                    return None;
                }
                self.shared_scalar(at, schema, kind).map(Shape::Scalar)
            }
            Typed::Array => {
                let style = self.style(at, parameter, location)?;
                let Some(items) = member(schema, "items") else {
                    self.note(format!("{at}: an array without `items`; not checked"));
                    return None;
                };
                let items = match self.resolve(items) {
                    Ok(items) => items,
                    Err(why) => {
                        self.note(format!("{at}: {why}; not checked"));
                        return None;
                    }
                };
                let count = |key: &str| -> Option<usize> {
                    let value = member(schema, key).and_then(number)?;
                    (value >= 0.0 && value.fract() == 0.0).then_some(value as usize)
                };
                match self.kind_of(at, items)? {
                    Typed::Scalar(kind) => {
                        self.shared_scalar(at, items, kind)
                            .map(|item| Shape::Array {
                                item,
                                style,
                                min_items: count("minItems"),
                                max_items: count("maxItems"),
                                unique: matches!(
                                    member(schema, "uniqueItems"),
                                    Some(Value::Bool(true))
                                ),
                            })
                    }
                    Typed::Array => {
                        self.note(format!("{at}: an array of arrays; not checked"));
                        None
                    }
                }
            }
        }
    }

    /// How an array parameter is written, from `style` and `explode`.
    fn style(&mut self, at: &str, parameter: &Value, location: In) -> Option<Style> {
        let style = member(parameter, "style").and_then(text);
        let default = match location {
            In::Query | In::Cookie => "form",
            In::Path | In::Header => "simple",
        };
        let style = style.unwrap_or(default);
        let explode = match member(parameter, "explode") {
            Some(Value::Bool(explode)) => *explode,
            _ => style == "form",
        };
        match (style, explode) {
            ("form", true) if location == In::Query => Some(Style::Each),
            ("form", false) | ("simple", _) => Some(Style::Joined(b',')),
            ("spaceDelimited", false) if location == In::Query => Some(Style::Joined(b' ')),
            ("pipeDelimited", false) if location == In::Query => Some(Style::Joined(b'|')),
            _ => {
                self.note(format!(
                    "{at}: style `{style}` (explode {explode}) is not checked"
                ));
                None
            }
        }
    }

    /// The type a schema gives, or `None` (with a diagnostic) where the
    /// schema cannot be checked.
    fn kind_of(&mut self, at: &str, schema: &Value) -> Option<Typed> {
        let place = std::ptr::from_ref(schema) as usize;
        if let Some(kind) = self.kinds.get(&place) {
            let kind = *kind;
            if kind.is_none() {
                self.note(format!(
                    "{at}: its schema is not checked, as noted for an earlier parameter"
                ));
            }
            return kind;
        }
        let kind = self.find_kind(at, schema);
        self.kinds.insert(place, kind);
        kind
    }

    /// Notes what a schema holds that is not checked: keywords not known,
    /// and known ones whose value has the wrong type. `body` for a schema in
    /// a request body, which has more keywords of its own.
    fn scan_keywords(&mut self, at: &str, schema: &Value, body: bool) {
        let Value::Object(members) = schema else {
            return;
        };
        for (key, value) in members {
            let key = String::from_utf8_lossy(key);
            let fits = match key.as_ref() {
                "minimum" | "maximum" | "multipleOf" => matches!(value, Value::Number(_)),
                "exclusiveMinimum" | "exclusiveMaximum" => {
                    matches!(value, Value::Number(_) | Value::Bool(_))
                }
                "minLength" | "maxLength" | "minItems" | "maxItems" => {
                    number(value).is_some_and(|n| n >= 0.0 && n.fract() == 0.0)
                }
                "enum" => matches!(value, Value::Array(_)),
                "pattern" | "format" => text(value).is_some(),
                "uniqueItems" if body => {
                    self.note(format!("{at}: `uniqueItems` is not checked in a body"));
                    continue;
                }
                "uniqueItems" | "nullable" | "deprecated" | "readOnly" | "writeOnly" => {
                    matches!(value, Value::Bool(_))
                }
                "properties" if body => matches!(value, Value::Object(_)),
                "required" if body => {
                    matches!(value, Value::Array(names) if names.iter().all(|n| matches!(n, Value::String(_))))
                }
                "allOf" if body => matches!(value, Value::Array(_)),
                // Spoken of where the schema is compiled.
                other if body && BODY_UNSUPPORTED.contains(&other) => continue,
                // A hint to tools: what the schema says still holds, but it
                // does not choose among subtypes here.
                "discriminator" if body => {
                    if member(value, "mapping").is_some() {
                        self.note(format!(
                            "{at}: `discriminator` is not followed to its subtypes; only this schema is checked"
                        ));
                    }
                    true
                }
                "type" => match value {
                    Value::Array(names) => names.iter().all(|n| text(n).is_some()),
                    single => text(single).is_some(),
                },
                "additionalProperties" if body => {
                    matches!(value, Value::Object(_) | Value::Bool(_))
                }
                "const" | "items" | "$ref" | "description" | "title" | "example" | "examples"
                | "default" | "externalDocs" | "xml" | "$comment" | "$schema" | "$id"
                | "$anchor" | "summary" => true,
                other if other.starts_with("x-") => true,
                other => {
                    self.note(format!("{at}: keyword `{}` is not checked", shown(other)));
                    continue;
                }
            };
            if !fits {
                self.note(format!(
                    "{at}: `{key}` has a value of the wrong type; not checked against it"
                ));
            }
        }
    }

    fn find_kind(&mut self, at: &str, schema: &Value) -> Option<Typed> {
        if let Some(keyword) = UNSUPPORTED.iter().find(|k| member(schema, k).is_some()) {
            self.note(format!("{at}: `{keyword}` is not supported; not checked"));
            return None;
        }
        self.scan_keywords(at, schema, false);
        let names: Vec<&str> = match member(schema, "type") {
            // No type but `items`: an array, as JSON Schema reads it.
            None if member(schema, "items").is_some() => return Some(Typed::Array),
            // No type: anything, with the constraints that apply to text.
            None => return Some(Typed::Scalar(None)),
            Some(Value::Array(types)) => types
                .iter()
                .filter_map(text)
                .filter(|name| *name != "null")
                .collect(),
            Some(single) => text(single).into_iter().collect(),
        };
        match names.as_slice() {
            ["string"] => Some(Typed::Scalar(Some(Kind::String))),
            ["integer"] => Some(Typed::Scalar(Some(Kind::Integer))),
            ["number"] => Some(Typed::Scalar(Some(Kind::Number))),
            ["boolean"] => Some(Typed::Scalar(Some(Kind::Boolean))),
            ["array"] => Some(Typed::Array),
            other => {
                self.note(format!("{at}: type {other:?} is not checked"));
                None
            }
        }
    }

    /// An operation's `requestBody`, or `None` (with a diagnostic) where it
    /// cannot be read.
    fn request_body(&mut self, at: &str, operation: &'a Value) -> Option<Arc<Body>> {
        let body = self.step(operation, "requestBody")?;
        let body = match self.resolve(body) {
            Ok(body) => body,
            Err(why) => {
                self.note(format!(
                    "{at}: `requestBody`: {why}; the body is not checked"
                ));
                return None;
            }
        };
        // One that many operations refer to is compiled once and shared: it
        // would otherwise cost operations times media types.
        let place = std::ptr::from_ref(body) as usize;
        if let Some(known) = self.bodies.get(&place) {
            return known.clone();
        }
        let compiled = self.compile_request_body(at, body).map(Arc::new);
        self.bodies.insert(place, compiled.clone());
        compiled
    }

    fn compile_request_body(&mut self, at: &str, body: &'a Value) -> Option<Body> {
        let required = matches!(member(body, "required"), Some(Value::Bool(true)));
        let Some(Value::Object(content)) = member(body, "content") else {
            self.note(format!(
                "{at}: `requestBody` has no `content`; the body is not checked"
            ));
            return None;
        };
        // Each request looks through them all.
        if content.len() > MAX_MEDIA_TYPES {
            self.note(format!(
                "{at}: `requestBody` lists more than {MAX_MEDIA_TYPES} media types; the body is not checked"
            ));
            return None;
        }
        let mut media: Vec<(Vec<u8>, Option<NodeId>)> = Vec::new();
        let mut places: HashMap<Vec<u8>, usize> = HashMap::new();
        for (name, entry) in content {
            // Compared as a request's is: without parameters, in lower case.
            let name = String::from_utf8_lossy(name);
            let name = name
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let json = name == "application/json" || name == "text/json" || name.ends_with("+json");
            let entry = match self.resolve(entry) {
                Ok(entry) => Some(entry),
                Err(why) => {
                    self.note(format!(
                        "{at}: `{}`: {why}; the body is not checked",
                        shown(&name)
                    ));
                    None
                }
            };
            let schema = match entry.and_then(|entry| member(entry, "schema")) {
                Some(schema) if json => {
                    let node = self.body_node(&format!("{at}: body"), schema);
                    self.compile_pending();
                    Some(node)
                }
                Some(_) => {
                    self.note(format!(
                        "{at}: bodies of `{}` are only checked for their media type",
                        shown(&name)
                    ));
                    None
                }
                None => {
                    if json {
                        self.note(format!(
                            "{at}: `{}` has no `schema`; its bodies are not checked",
                            shown(&name)
                        ));
                    }
                    None
                }
            };
            let name = name.into_bytes();
            if let Some(&earlier) = places.get(&name) {
                self.note(format!(
                    "{at}: `{}` is declared twice once parameters are left out; the last that has a schema is used",
                    shown(&String::from_utf8_lossy(&name))
                ));
                // One with a schema is not given up for one without.
                let listed = &mut media[earlier].1;
                *listed = schema.or(*listed);
                continue;
            }
            places.insert(name.clone(), media.len());
            media.push((name, schema));
        }
        Some(Body { required, media })
    }

    /// Where a body schema is in the table: found if met before, else given
    /// a place and left to [`Compiler::compile_pending`].
    fn body_node(&mut self, at: &str, schema: &'a Value) -> NodeId {
        let schema = match self.resolve(schema) {
            Ok(schema) => schema,
            Err(why) => {
                self.note(format!("{at}: {why}; not checked"));
                return ANY;
            }
        };
        match schema {
            // The boolean schemas of JSON Schema.
            Value::Bool(true) => return ANY,
            Value::Bool(false) => return NEVER,
            Value::Object(_) => {}
            _ => {
                self.note(format!("{at}: a schema that is not an object; not checked"));
                return ANY;
            }
        }
        let place = std::ptr::from_ref(schema) as usize;
        if let Some(node) = self.graph_places.get(&place) {
            return *node;
        }
        let node = self.graph.len();
        self.graph.push(Node::Any);
        self.graph_places.insert(place, node);
        self.graph_pending.push((node, schema, at.to_string()));
        node
    }

    fn compile_pending(&mut self) {
        while let Some((node, schema, at)) = self.graph_pending.pop() {
            self.graph[node] = self.compile_node(&at, schema);
            if matches!(self.graph[node], Node::All { .. }) {
                self.graph_all_at.insert(node, at);
            }
        }
    }

    /// A place's name for what is under it, kept short: a chain of schemas
    /// may be as long as the document.
    fn under(at: &str, step: &str) -> String {
        if at.len() > 256 {
            at.to_string()
        } else {
            format!("{at}/{step}")
        }
    }

    fn compile_node(&mut self, at: &str, schema: &'a Value) -> Node {
        // What cannot be followed takes nothing else with it: a `oneOf` beside
        // `properties` leaves those checked. It may declare members, though,
        // and only those are not additional: a `oneOf` of `required` lists
        // beside `additionalProperties: false` leaves the object closed.
        let mut open = false;
        let mut declared = HashSet::new();
        let mut or_null = None;
        for keyword in BODY_UNSUPPORTED {
            let Some(value) = member(schema, keyword) else {
                continue;
            };
            if or_null.is_none() && matches!(*keyword, "anyOf" | "oneOf") {
                or_null = self.other_than_null(value);
                if or_null.is_some() {
                    continue;
                }
            }
            if DECLARE_MEMBERS.contains(keyword) && self.names_in(keyword, value, &mut declared) {
                self.note(format!(
                    "{at}: `{keyword}` is not supported and not checked; the members it declares are taken as declared, with their values not checked; the other keywords beside it are"
                ));
            } else if DECLARE_MEMBERS.contains(keyword) || DECLARE_ANY_MEMBER.contains(keyword) {
                open = true;
                self.note(format!(
                    "{at}: `{keyword}` is not supported and not checked, nor is `additionalProperties` beside it or in other parts of an `allOf`; the other keywords beside it are"
                ));
            } else {
                self.note(format!(
                    "{at}: `{keyword}` is not supported and not checked; the other keywords beside it are"
                ));
            }
        }
        self.scan_keywords(at, schema, true);
        let Some(mut own) = self.checked(at, schema) else {
            return Node::Any;
        };
        if open {
            own.open = true;
            own.additional = Additional::Allowed;
        }
        if !declared.is_empty() {
            for name in declared {
                own.properties.entry(name).or_insert(ANY);
            }
            own.folded = fold_all(&own.properties);
        }
        // Beside `prefixItems`, `items` speaks only of the items after them.
        if member(schema, "prefixItems").is_some() {
            own.items = None;
        }
        let parts: &[Value] = match member(schema, "allOf") {
            None if or_null.is_none() => return Node::Checked(Box::new(own)),
            None => &[],
            Some(Value::Array(parts)) => parts,
            Some(_) => {
                self.note(format!(
                    "{at}: `allOf` is not a list; this part of the body is not checked"
                ));
                return Node::Any;
            }
        };
        // `null` passes by the branch only where nothing beside it refuses it.
        let nullable = matches!(member(schema, "nullable"), Some(Value::Bool(true)))
            || (or_null.is_some()
                && member(schema, "allOf").is_none()
                && (own.types.is_empty() || own.types.contains(&JsonType::Null))
                && own.listed.is_none_or(|listed| listed.null));
        // What sits beside `allOf` is one more part, if it asks anything.
        let mut listed = Vec::new();
        if !own.is_empty() || own.open {
            listed.push(self.graph.len());
            self.graph.push(Node::Checked(Box::new(own)));
        }
        // A part listed twice asks nothing more.
        let mut once = HashSet::new();
        for part in parts.iter().chain(or_null) {
            let part = self.body_node(at, part);
            if once.insert(part) {
                listed.push(part);
            }
        }
        Node::All {
            nullable,
            open: false,
            parts: listed,
        }
    }

    /// The member names a keyword not followed can declare, through references
    /// and nested branches. False when some of it cannot be read that way, so
    /// that any name could be meant, or when there are too many to keep.
    fn names_in(&mut self, keyword: &str, value: &'a Value, into: &mut HashSet<Vec<u8>>) -> bool {
        if self.declared_names > MAX_DECLARED_NAMES_TOTAL {
            return false;
        }
        let mut names = HashSet::new();
        let mut waiting: Vec<&'a Value> = match (keyword, value) {
            ("oneOf" | "anyOf", Value::Array(branches)) => branches.iter().collect(),
            ("dependentSchemas", Value::Object(members)) => {
                members.iter().map(|(_, sub)| sub).collect()
            }
            ("if" | "then" | "else", schema) => vec![schema],
            _ => return false,
        };
        let mut seen = HashSet::new();
        let mut steps = 0;
        while let Some(schema) = waiting.pop() {
            steps += 1;
            if steps > MAX_OBJECT_STEPS {
                return false;
            }
            // Beside a `$ref` too: 3.1 allows it, and following one drops it.
            if let Some(Value::Object(members)) = member(schema, "properties") {
                names.extend(members.iter().map(|(name, _)| name.clone()));
            }
            let Ok(schema) = self.resolve(schema) else {
                return false;
            };
            if !seen.insert(std::ptr::from_ref(schema) as usize) {
                continue;
            }
            match schema {
                Value::Bool(_) => continue,
                Value::Object(_) => {}
                _ => return false,
            }
            if DECLARE_ANY_MEMBER
                .iter()
                .any(|k| member(schema, k).is_some())
            {
                return false;
            }
            if let Some(Value::Object(members)) = member(schema, "properties") {
                names.extend(members.iter().map(|(name, _)| name.clone()));
            }
            for key in ["allOf", "oneOf", "anyOf"] {
                match member(schema, key) {
                    Some(Value::Array(branches)) => waiting.extend(branches.iter()),
                    Some(_) => return false,
                    None => {}
                }
            }
            for key in ["if", "then", "else"] {
                waiting.extend(member(schema, key));
            }
            if let Some(Value::Object(members)) = member(schema, "dependentSchemas") {
                waiting.extend(members.iter().map(|(_, sub)| sub));
            }
            if names.len() > MAX_DECLARED_NAMES {
                return false;
            }
        }
        // Each node keeps its own copy: a small definition can reference a
        // long list from many places, so the whole definition has a bound too.
        self.declared_names += names.len();
        if self.declared_names > MAX_DECLARED_NAMES_TOTAL {
            return false;
        }
        into.extend(names);
        true
    }

    /// `X` of the `anyOf: [X, {"type": "null"}]` that typed languages generate
    /// for an optional value, in either order.
    fn other_than_null(&mut self, branches: &'a Value) -> Option<&'a Value> {
        let Value::Array(branches) = branches else {
            return None;
        };
        let [first, second] = branches.as_slice() else {
            return None;
        };
        let is_null = |compiler: &mut Self, branch: &'a Value| {
            compiler
                .resolve(branch)
                .ok()
                .and_then(|branch| member(branch, "type"))
                .and_then(text)
                == Some("null")
        };
        if is_null(self, second) {
            Some(first)
        } else if is_null(self, first) {
            Some(second)
        } else {
            None
        }
    }

    /// A schema's own keywords; `None` (with a diagnostic) for a type not known.
    fn checked(&mut self, at: &str, schema: &'a Value) -> Option<Checked> {
        let mut types = Vec::new();
        let mut names: Vec<&str> = match member(schema, "type") {
            Some(Value::Array(listed)) => listed.iter().filter_map(text).collect(),
            Some(single) => text(single).into_iter().collect(),
            None => Vec::new(),
        };
        let nullable = matches!(member(schema, "nullable"), Some(Value::Bool(true)));
        if nullable && !names.is_empty() {
            names.push("null");
        }
        for name in names {
            types.push(match name {
                "null" => JsonType::Null,
                "boolean" => JsonType::Boolean,
                "integer" => JsonType::Integer,
                "number" => JsonType::Number,
                "string" => JsonType::String,
                "array" => JsonType::Array,
                "object" => JsonType::Object,
                other => {
                    self.note(format!(
                        "{at}: type `{}` is not known; not checked",
                        shown(other)
                    ));
                    return None;
                }
            });
        }
        let scalars: Vec<JsonType> = types
            .iter()
            .copied()
            .filter(|t| {
                matches!(
                    t,
                    JsonType::Boolean | JsonType::Integer | JsonType::Number | JsonType::String
                )
            })
            .collect();
        let lists = member(schema, "enum").is_some() || member(schema, "const").is_some();
        let scalar = if types.is_empty() || !scalars.is_empty() || lists {
            let kind = match scalars.as_slice() {
                [JsonType::Boolean] => Some(Kind::Boolean),
                [JsonType::Integer] => Some(Kind::Integer),
                [JsonType::Number] => Some(Kind::Number),
                [JsonType::String] => Some(Kind::String),
                _ => None,
            };
            self.shared_scalar(at, schema, kind)
                .filter(|scalar| scalar.constrains())
        } else {
            None
        };
        let mut properties = HashMap::new();
        let mut read_only: HashSet<Vec<u8>> = HashSet::new();
        if let Some(Value::Object(members)) = member(schema, "properties") {
            for (name, sub) in members {
                if self.is_read_only(sub) {
                    read_only.insert(name.clone());
                    self.read_only_seen = true;
                }
                let here = Self::under(at, &shown(&String::from_utf8_lossy(name)));
                let node = self.body_node(&here, sub);
                properties.insert(name.clone(), node);
            }
        }
        // `readOnly` properties are required of responses only.
        let mut named = HashSet::new();
        let required = match member(schema, "required") {
            Some(Value::Array(names)) => names
                .iter()
                .filter_map(|name| match name {
                    Value::String(name)
                        if !read_only.contains(name) && named.insert(name.as_slice()) =>
                    {
                        Some(name.clone())
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let additional = match member(schema, "additionalProperties") {
            Some(Value::Bool(false)) => Additional::Forbidden,
            Some(sub @ Value::Object(_)) => {
                Additional::Schema(self.body_node(&Self::under(at, "*"), sub))
            }
            _ => Additional::Allowed,
        };
        let items = match member(schema, "items") {
            Some(Value::Array(_)) => {
                self.note(format!("{at}: `items` as a list is not checked"));
                None
            }
            Some(items) => Some(self.body_node(&Self::under(at, "[]"), items)),
            None => None,
        };
        let count = |key: &str| -> Option<usize> {
            let value = member(schema, key).and_then(number)?;
            (value >= 0.0 && value.fract() == 0.0).then_some(value as usize)
        };
        // Each that is given holds.
        let kinds = |values: &[Value]| Listed {
            scalars: values
                .iter()
                .any(|v| matches!(v, Value::Bool(_) | Value::Number(_) | Value::String(_))),
            null: values.iter().any(|v| matches!(v, Value::Null)),
            shapes: values
                .iter()
                .any(|v| matches!(v, Value::Object(_) | Value::Array(_))),
        };
        let from_enum = match member(schema, "enum") {
            Some(Value::Array(values)) => Some(kinds(values)),
            _ => None,
        };
        let from_const = member(schema, "const").map(|value| kinds(std::slice::from_ref(value)));
        let listed = match (from_enum, from_const) {
            (Some(a), Some(b)) => Some(Listed {
                scalars: a.scalars && b.scalars,
                null: a.null && b.null,
                shapes: a.shapes && b.shapes,
            }),
            (a, b) => a.or(b),
        }
        .map(|listed| Listed {
            null: listed.null || nullable,
            ..listed
        });
        if listed.is_some_and(|listed| listed.shapes) {
            self.note(format!(
                "{at}: objects and arrays in `enum` or `const` are not compared; such values pass it"
            ));
        }
        Some(Checked {
            types,
            scalar,
            folded: fold_all(&properties),
            listed,
            open: false,
            read_only,
            properties,
            required,
            additional,
            items,
            min_items: count("minItems"),
            max_items: count("maxItems"),
        })
    }

    /// The table, with each `allOf` made flat: the parts it comes to through
    /// those within it, each once, so that a value costs each part once
    /// however they nest. More parts than [`MAX_ALL_PARTS`] are not checked.
    fn finish_graph(&mut self) -> Vec<Node> {
        let mut flat = Vec::new();
        for at in 0..self.graph.len() {
            let Node::All {
                parts, nullable, ..
            } = &self.graph[at]
            else {
                continue;
            };
            let mut nullable = *nullable;
            let mut open = false;
            let mut seen = HashSet::from([at]);
            let mut waiting = Vec::new();
            let mut steps = 0;
            let mut too_many = parts.len() > MAX_ALL_WALK;
            if !too_many {
                waiting.extend(parts.iter().copied());
            }
            let mut found = Vec::new();
            let mut within_itself = false;
            while let Some(part) = waiting.pop() {
                steps += 1;
                if steps > MAX_ALL_WALK || found.len() > MAX_ALL_PARTS {
                    too_many = true;
                    break;
                }
                within_itself |= part == at;
                if !seen.insert(part) {
                    continue;
                }
                match &self.graph[part] {
                    // `allOf` wrapped around a nullable one, as a `$ref` given
                    // a description is: `null` is meant to pass.
                    Node::All {
                        parts,
                        nullable: inner,
                        ..
                    } => {
                        nullable |= *inner;
                        if parts.len() > MAX_ALL_WALK {
                            too_many = true;
                            break;
                        }
                        waiting.extend(parts.iter().copied());
                    }
                    // A part not checked may declare anything: none of the
                    // others can call a member additional.
                    Node::Any => open = true,
                    Node::Checked(checked) => {
                        open |= checked.open;
                        found.push(part);
                    }
                    Node::Never => found.push(part),
                }
            }
            flat.push((at, found, nullable, open, within_itself, too_many));
        }
        for (at, found, nullable, open, within_itself, too_many) in flat {
            let place = self.graph_all_at.get(&at).cloned().unwrap_or_default();
            if within_itself && found.is_empty() {
                self.note(format!("{place}: `allOf` only within itself; not checked"));
            }
            self.graph[at] = if too_many {
                self.note(format!(
                    "{place}: `allOf` comes to more than {MAX_ALL_PARTS} parts or {MAX_ALL_WALK} schemas; not checked"
                ));
                Node::Any
            } else {
                Node::All {
                    nullable,
                    open,
                    parts: found,
                }
            };
        }
        if self.read_only_seen {
            self.note(
                "`readOnly` properties are not required of requests, and are not refused when sent"
                    .to_string(),
            );
        }
        std::mem::take(&mut self.graph)
    }

    fn pattern(&mut self, at: &str, pattern: &str) -> Option<Regex> {
        if let Some(compiled) = self.patterns.get(pattern) {
            return compiled.clone();
        }
        if self.patterns.len() >= MAX_PATTERNS {
            self.note(format!(
                "{at}: more than {MAX_PATTERNS} distinct patterns; `{pattern}` is not checked"
            ));
            return None;
        }
        // Not anchored, as JSON Schema has it; by character, as ECMA-262
        // with `u` matches (`.{1,3}` counts characters, not bytes), with
        // `\d`, `\w`, `\s` and `\b` in ASCII, as ECMA has them. One too
        // large by character (Unicode case folding grows it) is matched by
        // byte; one the regex crate would read otherwise than ECMA is not
        // checked against.
        let by_byte = || {
            RegexBuilder::new(pattern)
                .unicode(false)
                .size_limit(MAX_PATTERN_SIZE)
                .build()
                .ok()
        };
        let compiled = match ascii_classes(pattern) {
            Ok(written) => RegexBuilder::new(&written)
                .unicode(true)
                .size_limit(MAX_PATTERN_SIZE)
                .build()
                .ok()
                .or_else(by_byte),
            Err(why) => {
                self.note(format!(
                    "{at}: pattern `{}` holds {why}, read otherwise than ECMA-262; not checked against it",
                    shown(pattern)
                ));
                self.patterns.insert(pattern.to_string(), None);
                return None;
            }
        };
        if compiled.is_none() {
            self.note(format!(
                "{at}: pattern `{pattern}` is not supported; not checked against it"
            ));
        }
        self.patterns.insert(pattern.to_string(), compiled.clone());
        compiled
    }

    /// [`Compiler::scalar`], once for each schema: an array's `items`
    /// referred to by many parameters is not compiled, nor its `enum`
    /// copied, once for each.
    fn shared_scalar(
        &mut self,
        at: &str,
        schema: &Value,
        kind: Option<Kind>,
    ) -> Option<Arc<Scalar>> {
        let place = std::ptr::from_ref(schema) as usize;
        if let Some(known) = self.scalars.get(&place) {
            return known.clone();
        }
        let scalar = self.scalar(at, schema, kind).map(Arc::new);
        self.scalars.insert(place, scalar.clone());
        scalar
    }

    fn scalar(&mut self, at: &str, schema: &Value, kind: Option<Kind>) -> Option<Scalar> {
        // 3.0: `exclusiveMinimum: true` next to `minimum`; 3.1: a number of
        // its own. Both may be given; each holds.
        let exact = |value: Option<&Value>| match value {
            Some(Value::Number(raw)) => std::str::from_utf8(raw)
                .ok()
                .filter(|text| is_integer(text))
                .and_then(|text| text.parse::<i128>().ok()),
            _ => None,
        };
        let bounds = |key: &str, exclusive_key: &str| -> Vec<Bound> {
            let mut bounds = Vec::new();
            let exclusive = member(schema, exclusive_key);
            if let Some(value) = member(schema, key).and_then(number) {
                bounds.push(Bound {
                    value,
                    exact: exact(member(schema, key)),
                    exclusive: matches!(exclusive, Some(Value::Bool(true))),
                });
            }
            if let Some(value) = exclusive.and_then(number) {
                bounds.push(Bound {
                    value,
                    exact: exact(exclusive),
                    exclusive: true,
                });
            }
            bounds
        };
        let length = |key: &str| -> Option<usize> {
            let value = member(schema, key).and_then(number)?;
            (value >= 0.0 && value.fract() == 0.0).then_some(value as usize)
        };
        let choices: Option<Vec<String>> = match member(schema, "enum") {
            Some(Value::Array(items)) => Some(items.iter().filter_map(scalar_text).collect()),
            _ => None,
        };
        let constant = match member(schema, "const") {
            None => None,
            Some(value) => {
                let constant = scalar_text(value);
                if constant.is_none() {
                    self.note(format!(
                        "{at}: `const` is not a string, number or boolean; not checked against it"
                    ));
                }
                constant
            }
        };
        let choices = match choices {
            // Only `null` or objects listed: no text a parameter carries
            // could match, so this is not taken as "nothing goes".
            Some(listed) if listed.is_empty() => {
                self.note(format!(
                    "{at}: `enum` lists no scalar; not checked against it"
                ));
                None
            }
            other => other.map(Choices::new),
        };
        let constant = constant.map(|value| Choices::new(vec![value]));
        let pattern = match member(schema, "pattern").and_then(text) {
            Some(pattern) => self.pattern(at, pattern),
            None => None,
        };
        let format = match member(schema, "format").and_then(text) {
            None => None,
            Some("int32") => Some(Format::Int32),
            Some("int64") => Some(Format::Int64),
            Some("uuid") => Some(Format::Uuid),
            Some("date") => Some(Format::Date),
            Some("date-time") => Some(Format::DateTime),
            Some(other) => {
                self.note(format!("{at}: format `{other}` is not checked"));
                None
            }
        };
        let multiple_of = member(schema, "multipleOf")
            .and_then(number)
            .filter(|m| *m > 0.0)
            .map(|m| (m, exact(member(schema, "multipleOf")).filter(|m| *m > 0)));
        Some(Scalar {
            kind,
            choices,
            constant,
            lower: bounds("minimum", "exclusiveMinimum"),
            upper: bounds("maximum", "exclusiveMaximum"),
            multiple_of,
            min_length: length("minLength"),
            max_length: length("maxLength"),
            pattern,
            format,
        })
    }
}

#[derive(Clone, Copy)]
enum Typed {
    /// `None`: no type given.
    Scalar(Option<Kind>),
    Array,
}

/// One segment as far as which requests it takes: its rank, and the
/// literal parts it requires.
type ShapePart<'a> = (u8, &'a [u8], &'a [u8]);

/// A [`ShapePart`] in lower case.
type FoldedPart = (u8, Vec<u8>, Vec<u8>);

/// A route's segments as far as which requests it takes: two routes with
/// the same shape match the same requests.
fn shape_of(route: &Route) -> Vec<ShapePart<'_>> {
    route
        .segments
        .iter()
        .map(|segment| match segment {
            Segment::Literal(text) => (3, text.as_slice(), &[][..]),
            Segment::Partial { prefix, suffix, .. } => (2, prefix.as_slice(), suffix.as_slice()),
            Segment::Param(_) => (1, &[][..], &[][..]),
            Segment::Any => (0, &[][..], &[][..]),
        })
        .collect()
}

impl Definition {
    /// Reads and compiles a definition. `base` is the path prefix its paths
    /// sit under (`/api`, or empty). An error is returned for a definition
    /// that cannot be used at all; what can be used but not wholly checked
    /// is in [`Definition::diagnostics`].
    pub fn compile(input: &[u8], base: &str) -> Result<Self, String> {
        // Why a definition is refused quotes it: kept to one bounded line,
        // as the diagnostics are, for the logs it goes into.
        Self::compile_unchecked(input, base).map_err(|why| {
            let mut why: String = why
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
            if why.len() > MAX_DIAGNOSTIC_BYTES {
                let mut end = MAX_DIAGNOSTIC_BYTES;
                while !why.is_char_boundary(end) {
                    end -= 1;
                }
                why.truncate(end);
                why.push_str("...");
            }
            why
        })
    }

    fn compile_unchecked(input: &[u8], base: &str) -> Result<Self, String> {
        if input.len() > MAX_DEFINITION_BYTES {
            return Err(format!(
                "the definition is larger than {MAX_DEFINITION_BYTES} bytes"
            ));
        }
        if !base.is_empty() && (!base.starts_with('/') || base.ends_with('/')) {
            return Err(format!(
                "the base path starts with `/` and does not end with one, got `{base}`"
            ));
        }
        let root = json::parse(input, MAX_VALUES)?;
        let version = member(&root, "openapi").and_then(text).unwrap_or_default();
        if !(version.starts_with("3.0.") || version.starts_with("3.1.")) {
            return Err(format!(
                "not an OpenAPI 3.0 or 3.1 definition (`openapi` is `{version}`)"
            ));
        }
        let Some(Value::Object(paths)) = member(&root, "paths") else {
            return Err("the definition has no `paths`".to_string());
        };
        let mut compiler = Compiler {
            root: &root,
            diagnostics: Vec::new(),
            patterns: HashMap::new(),
            parameters: HashMap::new(),
            shapes: HashMap::new(),
            kinds: HashMap::new(),
            scalars: HashMap::new(),
            siblings: HashSet::new(),
            items: HashMap::new(),
            lists: HashMap::new(),
            resolved: HashMap::new(),
            over: None,
            indexes: HashMap::new(),
            expanded: 0,
            left_out: 0,
            graph: vec![Node::Any, Node::Never],
            graph_places: HashMap::new(),
            graph_pending: Vec::new(),
            bodies: HashMap::new(),
            graph_all_at: HashMap::new(),
            read_only_at: HashMap::new(),
            read_only_seen: false,
            declared_names: 0,
            objects: HashMap::new(),
        };
        let mut routes: Vec<Route> = Vec::new();
        for (template, item) in paths {
            let template = String::from_utf8_lossy(template).into_owned();
            if !template.starts_with('/') {
                let shown: String = template.chars().take(64).collect();
                return Err(format!("path `{shown}` does not start with `/`"));
            }
            routes.push(compiler.route(&template, item)?);
        }
        let mut folded: HashMap<Vec<FoldedPart>, &str> = HashMap::new();
        let mut twins = Vec::new();
        for route in &routes {
            let shape = shape_of(route)
                .into_iter()
                .map(|(rank, a, b)| (rank, a.to_ascii_lowercase(), b.to_ascii_lowercase()))
                .collect();
            if let Some(same) = folded.insert(shape, &route.template) {
                twins.push(format!(
                    "paths `{}` and `{}` differ only in case: a request to either is reported as an unknown path",
                    shown(same),
                    shown(&route.template)
                ));
            }
        }
        for twin in twins {
            compiler.note(twin);
        }
        let mut shapes: HashMap<Vec<ShapePart<'_>>, &str> = HashMap::new();
        for route in &routes {
            if let Some(same) = shapes.insert(shape_of(route), &route.template) {
                // Which of them a request means cannot be told.
                return Err(format!(
                    "paths `{same}` and `{}` match the same requests",
                    route.template
                ));
            }
        }
        let nodes = compiler.finish_graph();
        let mut diagnostics = compiler.diagnostics;
        if compiler.left_out > 0 {
            diagnostics.push(format!("and {} more not checked", compiler.left_out));
        }
        let base = if base.is_empty() {
            Vec::new()
        } else {
            segments(base.as_bytes())
        };
        // Literal segments every route begins with (`/api/v1`) tell routes
        // apart not at all: buckets go by the first literal after them.
        let lowered = |segment: &Segment| match segment {
            Segment::Literal(text) => Some(text.to_ascii_lowercase()),
            _ => None,
        };
        let mut skip = routes
            .iter()
            .map(|route| route.segments.len())
            .min()
            .unwrap_or(0);
        if let Some(first) = routes.first() {
            for route in &routes[1..] {
                skip = (0..skip)
                    .find(|&place| {
                        let own = lowered(&route.segments[place]);
                        own.is_none() || own != lowered(&first.segments[place])
                    })
                    .unwrap_or(skip);
            }
            skip = (0..skip)
                .find(|&place| lowered(&first.segments[place]).is_none())
                .unwrap_or(skip);
        }
        let mut buckets: HashMap<Bucket, Vec<usize>> = HashMap::new();
        for (at, route) in routes.iter().enumerate() {
            let first =
                route
                    .segments
                    .iter()
                    .enumerate()
                    .skip(skip)
                    .find_map(|(place, segment)| match segment {
                        Segment::Literal(text) => Some((place, text.to_ascii_lowercase())),
                        _ => None,
                    });
            buckets
                .entry((route.segments.len(), first))
                .or_default()
                .push(at);
        }
        Ok(Self {
            routes,
            nodes,
            buckets,
            skip,
            base,
            diagnostics,
        })
    }

    /// What in the definition is not checked, and why.
    #[must_use]
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    /// The route `path` takes, and what its template segments bound.
    /// `fold` compares literal parts without regard to case.
    fn route(&self, path: &[u8], fold: bool) -> Taken<'_> {
        let mut given = segments(path);
        if given.len() < self.base.len() || given[..self.base.len()] != self.base[..] {
            return Taken::None;
        }
        given.drain(..self.base.len());
        if given.is_empty() {
            given.push(Vec::new());
        }
        if given.len() > MAX_SEGMENTS {
            return Taken::None;
        }
        // The routes it could take: those whose first literal segment is
        // the request's segment at that place, and those with none.
        let mut candidates: Vec<usize> = Vec::new();
        for (place, segment) in given.iter().enumerate().skip(self.skip) {
            let key = (given.len(), Some((place, segment.to_ascii_lowercase())));
            candidates.extend(self.buckets.get(&key).into_iter().flatten());
        }
        candidates.extend(self.buckets.get(&(given.len(), None)).into_iter().flatten());
        let fitting: Vec<(&Route, Vec<u8>)> = candidates
            .into_iter()
            .map(|at| &self.routes[at])
            .filter(|route| {
                route
                    .segments
                    .iter()
                    .zip(&given)
                    .all(|(segment, value)| segment.fits(value, fold))
            })
            .map(|route| (route, route.segments.iter().map(Segment::rank).collect()))
            .collect();
        // A route is taken when it ties the request at least as strongly as
        // every other at every segment: otherwise backends that order
        // routes differently may take another, and none is chosen for them.
        let Some(best) = fitting.iter().max_by(|a, b| a.1.cmp(&b.1)) else {
            return Taken::None;
        };
        let dominates = fitting.iter().all(|(route, rank)| {
            std::ptr::eq(*route, best.0)
                || (rank != &best.1 && rank.iter().zip(&best.1).all(|(other, own)| other <= own))
        });
        if !dominates {
            return Taken::Tie;
        }
        let route = best.0;
        let mut bound = Vec::new();
        for (segment, value) in route.segments.iter().zip(&given) {
            // A segment fitting only without regard to case binds nothing.
            bound.extend(segment.fit(value).flatten());
        }
        Taken::Route(route, bound)
    }

    /// How the request does not fit the definition.
    #[must_use]
    pub fn check(&self, seen: &Seen<'_>, unknown: Unknown) -> Vec<Finding> {
        let mut findings = Vec::new();
        let finding = |signal: &'static str, location: String, message: String| Finding {
            signal,
            location,
            message,
        };
        // A dot segment may take the backend elsewhere than the path reads;
        // which path it means is not guessed.
        if segments(seen.path).iter().any(|segment| dotted(segment)) {
            findings.push(finding(
                "context-unknown-path",
                "REQUEST_FILENAME".to_string(),
                "The path holds a `.` or `..` segment".to_string(),
            ));
            return findings;
        }
        let (route, bound) = match self.route(seen.path, false) {
            Taken::Route(route, bound) => (route, bound),
            Taken::None => {
                findings.push(finding(
                    "context-unknown-path",
                    "REQUEST_FILENAME".to_string(),
                    "The path is not in the interface definition".to_string(),
                ));
                return findings;
            }
            Taken::Tie => {
                findings.push(finding(
                    "context-unknown-path",
                    "REQUEST_FILENAME".to_string(),
                    "The path fits two paths of the interface definition equally".to_string(),
                ));
                return findings;
            }
        };
        // Some backends drop `;...` from each segment before routing, and
        // some take `%2F`, `%5C` or `\` as `/`: read either way, the request
        // must take the same route.
        // Some backends route without regard to case, too, and readings
        // combine. Each must take the same route: one taking none may reach
        // what the definition does not have. A route whose own literal
        // segments hold a slash is not read with encoded slashes as `/`.
        let literal_slash = route.segments.iter().any(|segment| {
            matches!(segment, Segment::Literal(text) if text.contains(&b'/') || text.contains(&b'\\'))
        });
        let mut alternates = vec![Reading {
            path: seen.path.to_vec(),
            slashes: false,
            why: "",
        }];
        alternates.extend(readings(seen.path));
        for (at, reading) in alternates.iter().enumerate() {
            if reading.slashes && literal_slash {
                continue;
            }
            for fold in [false, true] {
                if at == 0 && !fold {
                    continue;
                }
                let moved = match self.route(&reading.path, fold) {
                    Taken::None | Taken::Tie => true,
                    Taken::Route(other, _) => !std::ptr::eq(other, route),
                };
                if moved {
                    let how = match (reading.why, fold) {
                        ("", _) => "Without regard to case".to_string(),
                        (why, false) => why.to_string(),
                        (why, true) => format!("{why}, without regard to case,"),
                    };
                    findings.push(finding(
                        "context-unknown-path",
                        "REQUEST_FILENAME".to_string(),
                        format!("{how} the path takes another route or none"),
                    ));
                    return findings;
                }
            }
        }
        let Some(operations) = &route.operations else {
            return findings;
        };
        // Methods are case-sensitive; the definition names them in lower case.
        let method = if seen.method.iter().all(u8::is_ascii_uppercase) {
            String::from_utf8_lossy(seen.method).to_ascii_lowercase()
        } else {
            String::new()
        };
        // HEAD is GET without the body.
        let find = |method: &str| {
            operations
                .iter()
                .find(|(name, _)| name == method)
                .or_else(|| {
                    (method == "head")
                        .then(|| operations.iter().find(|(name, _)| name == "get"))
                        .flatten()
                })
                .map(|(_, operation)| operation)
        };
        let header = |wanted: &'static [u8]| {
            seen.headers
                .iter()
                .filter(move |(name, _)| header_alias(name) == wanted)
                .map(|(_, value)| value.as_slice())
        };
        // A CORS preflight asks whether the method it names may be sent;
        // a definition seldom lists `options` itself.
        // Its query and path are the request's, and are checked as such.
        let mut preflight = false;
        let mut method = method;
        if method == "options" && find("options").is_none() && header(b"origin").next().is_some() {
            if let Some(asked) = header(b"access-control-request-method").next() {
                let asked = String::from_utf8_lossy(asked.trim_ascii()).to_ascii_lowercase();
                if find(&asked).is_none() {
                    findings.push(finding(
                        "context-method-not-allowed",
                        "REQUEST_METHOD".to_string(),
                        format!(
                            "A preflight for {}, not defined for {}",
                            shown(&asked).to_ascii_uppercase(),
                            route.template
                        ),
                    ));
                    return findings;
                }
                preflight = true;
                method = asked;
            }
        }
        let Some(operation) = find(&method) else {
            let allowed: Vec<String> = operations
                .iter()
                .map(|(name, _)| name.to_ascii_uppercase())
                .collect();
            findings.push(finding(
                "context-method-not-allowed",
                "REQUEST_METHOD".to_string(),
                format!(
                    "{} is not defined for {}; defined: {}",
                    String::from_utf8_lossy(seen.method),
                    route.template,
                    allowed.join(", ")
                ),
            ));
            return findings;
        };
        // Some frameworks take the method from these instead: the method
        // they name must be defined, and its parameters hold too.
        let overrides = [
            &b"x-http-method-override"[..],
            b"x-http-method",
            b"x-method-override",
        ]
        .into_iter()
        .flat_map(header)
        .chain(
            seen.query
                .iter()
                .filter(|(name, _)| name == b"_method")
                .map(|(_, value)| value.as_slice()),
        );
        let mut checked = vec![operation];
        for value in overrides {
            let wanted = String::from_utf8_lossy(value.trim_ascii()).to_ascii_lowercase();
            match find(&wanted) {
                None => {
                    findings.push(finding(
                        "context-method-not-allowed",
                        "REQUEST_METHOD".to_string(),
                        format!(
                            "The method may be overridden to {}, not defined for {}",
                            shown(&wanted).to_ascii_uppercase(),
                            route.template
                        ),
                    ));
                    return findings;
                }
                Some(other) if !checked.iter().any(|known| std::ptr::eq(*known, other)) => {
                    checked.push(other);
                }
                Some(_) => {}
            }
        }
        // Values are checked against every operation the method may be;
        // missing and unknown ones against the request's own only, so that
        // a header the client sends cannot switch those checks off.
        let mut undeclared = Vec::new();
        // Parsed once, however many operations the body is checked against.
        let mut parsed = None;
        for (at, operation) in checked.into_iter().enumerate() {
            let missing = match (at, preflight) {
                (0, true) => Missing::NotSent,
                (0, false) => Missing::All,
                _ => Missing::None,
            };
            let names = self.check_operation(
                operation,
                route,
                &bound,
                seen,
                missing,
                &mut parsed,
                &mut findings,
            );
            if at == 0 {
                undeclared = names;
            }
        }
        if unknown != Unknown::Allow {
            for (collection, name) in undeclared {
                if findings.len() >= MAX_FINDINGS {
                    break;
                }
                let message = if collection == "ARGS_GET" {
                    "The query parameter is not in the interface definition"
                } else {
                    "The cookie's name, decoded or rewritten, is a declared one's"
                };
                findings.push(finding(
                    "context-unknown-parameter",
                    format!("{collection}:{}", String::from_utf8_lossy(name)),
                    message.to_string(),
                ));
            }
        }
        let mut once = HashSet::new();
        findings.retain(|found| {
            once.insert((found.signal, found.location.clone(), found.message.clone()))
        });
        findings.truncate(MAX_FINDINGS);
        findings
    }

    /// How the request does not fit one operation's parameters.
    /// Returns the query names, and the cookie names a backend may decode
    /// or rewrite to a declared one, that this operation does not declare
    /// or bind, with their collections.
    #[allow(clippy::too_many_arguments)]
    fn check_operation<'s>(
        &self,
        operation: &Operation,
        route: &Route,
        bound: &Captures<'_>,
        seen: &'s Seen<'_>,
        missing: Missing,
        parsed: &mut Option<Result<Value, String>>,
        findings: &mut Vec<Finding>,
    ) -> Vec<(&'static str, &'s [u8])> {
        let finding = |signal: &'static str, location: String, message: String| Finding {
            signal,
            location,
            message,
        };
        // The body's findings come after the parameters', so that many of
        // them do not push those past the bound.
        let Some(parameters) = &operation.parameters else {
            if let Some(body) = &operation.body {
                check_body(&self.nodes, body, seen, missing, parsed, findings);
            }
            return Vec::new();
        };
        // Each value found once by name, not once for each parameter.
        let mut query: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
        for (name, value) in seen.query {
            query
                .entry(name.as_slice())
                .or_default()
                .push(value.as_slice());
        }
        let mut headers: HashMap<Vec<u8>, Vec<&[u8]>> = HashMap::new();
        for (name, value) in seen.headers {
            headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.as_slice());
        }
        let mut cookies: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
        for (name, value) in seen.cookies {
            cookies
                .entry(name.as_slice())
                .or_default()
                .push(unquoted(value));
        }
        // Names a backend may bind to a declared parameter (in another case;
        // for headers, `_` for `-`): their values join that parameter's, so
        // that its whole shape (`maxItems`, `uniqueItems`) holds over all.
        // Other rewritings (PHP's `.` for `_`, `id[x]`) are not followed:
        // such names are unknown parameters.
        let mut extra: Aliased<'_> = HashMap::new();
        let mut undeclared = Vec::new();
        let mut reported: HashSet<&[u8]> = HashSet::new();
        let join =
            |candidates: &[usize], name: &'s [u8], value: &'s [u8], extra: &mut Aliased<'s>| {
                for &at in candidates {
                    extra.entry(at).or_default().push((name, value));
                }
            };
        for (name, value) in seen.query {
            if operation.query_names.contains(name.as_slice()) {
                continue;
            }
            match operation.query_lowered.get(&name.to_ascii_lowercase()) {
                Some(candidates) => join(candidates, name, value, &mut extra),
                None => {
                    // A deepObject's own members: not unknown, and not
                    // checked (as the diagnostics say).
                    let base = name.split(|&b| b == b'[').next().unwrap_or_default();
                    let member_of_deep =
                        name.contains(&b'[') && operation.deep_objects.contains(base);
                    if !member_of_deep && reported.insert(name) {
                        undeclared.push(("ARGS_GET", name.as_slice()));
                    }
                }
            }
        }
        for (name, value) in seen.headers {
            if operation.header_names.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            if let Some(candidates) = operation.header_aliases.get(&header_alias(name)) {
                join(candidates, name, value, &mut extra);
            }
        }
        for (name, value) in seen.cookies {
            if operation.cookie_names.contains(name.as_slice()) {
                continue;
            }
            if let Some(candidates) = operation.cookie_aliases.get(&name.to_ascii_lowercase()) {
                join(candidates, name, unquoted(value), &mut extra);
            } else if operation
                .cookie_aliases
                .contains_key(&cookie_spelling(name))
            {
                // PHP decodes cookie names, reads `.` and ` ` as `_` and
                // `x[...]` as `x`:
                // such a name is not followed, but is not unseen either.
                undeclared.push(("REQUEST_COOKIES", name.as_slice()));
            }
        }
        for (at, parameter) in parameters.iter().enumerate() {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            let (collection, mut values): (&str, Vec<&[u8]>) = match parameter.location {
                In::Path => (
                    "PATH",
                    bound
                        .iter()
                        .filter(|(name, _)| *name == parameter.name)
                        .map(|(_, value)| value.as_slice())
                        .collect(),
                ),
                In::Query => (
                    "ARGS_GET",
                    query
                        .get(parameter.name.as_bytes())
                        .cloned()
                        .unwrap_or_default(),
                ),
                In::Header => (
                    "REQUEST_HEADERS",
                    headers
                        .get(parameter.name.to_ascii_lowercase().as_bytes())
                        .cloned()
                        .unwrap_or_default(),
                ),
                In::Cookie => (
                    "REQUEST_COOKIES",
                    cookies
                        .get(parameter.name.as_bytes())
                        .cloned()
                        .unwrap_or_default(),
                ),
            };
            // An array's items join, so that its whole shape holds over all;
            // a single value bound under another name is checked on its own
            // (a backend takes one of them, not all).
            let aliased = extra.remove(&at).unwrap_or_default();
            let array = matches!(parameter.shape.as_deref(), Some(Shape::Array { .. }));
            if array {
                values.extend(aliased.iter().map(|(_, value)| *value));
            }
            // Made only for a finding.
            let location = || format!("{collection}:{}", parameter.name);
            if !array {
                if let Some(shape) = &parameter.shape {
                    // One finding for the parameter, under the first name the
                    // request gave a value that does not fit: many aliases
                    // do not push other findings past the bound.
                    let failing: Vec<(&[u8], String)> = aliased
                        .iter()
                        .filter_map(|(name, value)| shape.problem(&[value]).map(|p| (*name, p)))
                        .collect();
                    if let Some((name, problem)) = failing.first() {
                        findings.push(finding(
                            "context-invalid-parameter",
                            format!("{collection}:{}", String::from_utf8_lossy(name)),
                            format!(
                                "May be bound to `{}`, and does not fit it ({} value(s) under other names): {problem}",
                                parameter.name,
                                failing.len()
                            ),
                        ));
                    }
                }
            }
            if values.is_empty() && aliased.is_empty() {
                let bindable =
                    parameter.location != In::Path || route.names.contains(&parameter.name);
                let reported = match missing {
                    Missing::All => true,
                    Missing::NotSent => !matches!(parameter.location, In::Header | In::Cookie),
                    Missing::None => false,
                };
                // An object is sent as its members or properties: whether
                // they are all there is not judged.
                if parameter.required && bindable && reported && !parameter.object {
                    findings.push(finding(
                        "context-missing-parameter",
                        location(),
                        format!("The required parameter `{}` is missing", parameter.name),
                    ));
                }
                continue;
            }
            let Some(shape) = &parameter.shape else {
                continue;
            };
            if values.is_empty() {
                continue;
            }
            // A header or cookie sent twice (cookies of two paths or
            // domains) is checked value by value, not refused for it.
            // A cookie sent twice (two paths or domains) is checked value by
            // value: a backend takes one. A header sent twice is the same as
            // one joined by `, ` (RFC 9110), as Node and WSGI hand it on:
            // each value and the joined one are checked.
            let scalar = matches!(shape.as_ref(), Shape::Scalar(_));
            let joined = (values.len() > 1 && parameter.location == In::Header)
                .then(|| values.join(&b", "[..]));
            let problem = match (parameter.location, scalar, &joined) {
                (In::Cookie, true, _) => values.iter().find_map(|value| shape.problem(&[value])),
                (In::Header, true, Some(joined)) => values
                    .iter()
                    .find_map(|value| shape.problem(&[value]))
                    .or_else(|| shape.problem(&[joined])),
                (In::Header, false, Some(joined)) => shape.problem(&[joined]),
                _ => shape.problem(&values),
            };
            if let Some(problem) = problem {
                let also = if array && !aliased.is_empty() {
                    let names: Vec<String> = aliased
                        .iter()
                        .take(4)
                        .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
                        .collect();
                    format!(" (with values sent as {})", names.join(", "))
                } else {
                    String::new()
                };
                findings.push(finding(
                    "context-invalid-parameter",
                    location(),
                    format!(
                        "`{}` does not fit the definition{also}: {problem}",
                        parameter.name
                    ),
                ));
            }
        }
        if let Some(body) = &operation.body {
            check_body(&self.nodes, body, seen, missing, parsed, findings);
        } else if (!seen.body.is_empty() || seen.body_truncated)
            && !matches!(missing, Missing::NotSent)
        {
            findings.push(Finding {
                signal: "context-unchecked",
                location: "REQUEST_BODY".to_string(),
                message:
                    "The operation declares no request body that can be checked; this one was not"
                        .to_string(),
            });
        }
        undeclared
    }
}

/// Values sent under other names, with those names, by the declared
/// parameter they may be bound to.
type Aliased<'a> = HashMap<usize, Vec<(&'a [u8], &'a [u8])>>;

/// Which required parameters an operation reports missing.
#[derive(Clone, Copy)]
enum Missing {
    All,
    /// A CORS preflight carries none of the request's headers and cookies.
    NotSent,
    /// An operation checked beside the one the request takes.
    None,
}

/// How the request's body does not fit what the operation asks for.
fn check_body(
    nodes: &[Node],
    body: &Body,
    seen: &Seen<'_>,
    missing: Missing,
    parsed: &mut Option<Result<Value, String>>,
    findings: &mut Vec<Finding>,
) {
    let finding = |signal: &'static str, location: &str, message: String| Finding {
        signal,
        location: location.to_string(),
        message,
    };
    // A CORS preflight carries no body.
    if matches!(missing, Missing::NotSent) {
        return;
    }
    if seen.body.is_empty() && !seen.body_truncated {
        if body.required && matches!(missing, Missing::All) {
            findings.push(finding(
                "context-missing-body",
                "REQUEST_BODY",
                "The required request body is missing".to_string(),
            ));
        }
        return;
    }
    let mut types = seen
        .headers
        .iter()
        .filter(|(name, _)| header_alias(name) == b"content-type")
        .map(|(_, value)| value.as_slice());
    let declared = types.next().unwrap_or_default();
    // Which of several a backend takes is not guessed.
    if types.next().is_some() {
        findings.push(finding(
            "context-unsupported-media-type",
            "REQUEST_HEADERS:Content-Type",
            "More than one `Content-Type`".to_string(),
        ));
        return;
    }
    let media = declared
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii()
        .to_ascii_lowercase();
    // How closely a listed type fits, the closest being the one that holds:
    // as written, then `type/*+json`, then `type/*`, then `*/*`.
    let fit = |listed: &[u8]| -> Option<u8> {
        if listed == media.as_slice() {
            return Some(3);
        }
        if listed == b"*/*" {
            return Some(0);
        }
        if let Some(kind) = listed.strip_suffix(b"*+json") {
            return (kind.ends_with(b"/") && media.starts_with(kind) && media.ends_with(b"+json"))
                .then_some(2);
        }
        let kind = listed.strip_suffix(b"*")?;
        (kind.ends_with(b"/") && media.starts_with(kind)).then_some(1)
    };
    let Some((_, schema)) = body
        .media
        .iter()
        .filter(|(listed, _)| fit(listed).is_some())
        .max_by_key(|(listed, _)| fit(listed))
    else {
        findings.push(finding(
            "context-unsupported-media-type",
            "REQUEST_HEADERS:Content-Type",
            format!(
                "`{}` is not a media type the operation takes",
                shown(&String::from_utf8_lossy(&media))
            ),
        ));
        return;
    };
    let Some(schema) = schema else {
        if !seen.body.is_empty() || seen.body_truncated {
            findings.push(finding(
                "context-unchecked",
                "REQUEST_BODY",
                format!(
                    "`{}` has no schema that can be checked; only the media type was",
                    shown(&String::from_utf8_lossy(&media))
                ),
            ));
        }
        return;
    };
    // Only the part handed over is here: what is not cannot be judged.
    if seen.body_truncated {
        findings.push(finding(
            "context-incomplete",
            "REQUEST_BODY",
            "The body was cut off; it is not checked against the definition".to_string(),
        ));
        return;
    }
    match parsed.get_or_insert_with(|| json::parse(seen.body, MAX_BODY_VALUES)) {
        Ok(value) => Walk {
            nodes,
            seen: HashSet::new(),
            declared: HashMap::new(),
            steps: 0,
            over: false,
            pointer: String::new(),
            findings,
        }
        .walk(*schema, ANY, value),
        Err(why) => findings.push(finding(
            "context-invalid-body",
            "REQUEST_BODY",
            format!(
                "The body is not JSON the definition can be checked against: {}",
                shown(why)
            ),
        )),
    }
}

/// One check of a body against a schema.
struct Walk<'n, 'f> {
    nodes: &'n [Node],
    /// Each schema, within each `allOf`, looks at each value once: schemas
    /// that share others would otherwise cost one visit for each way down,
    /// doubling with each level of the body.
    seen: HashSet<(NodeId, NodeId, *const Value)>,
    declared: HashMap<(NodeId, *const u8), usize>,
    steps: usize,
    over: bool,
    pointer: String,
    findings: &'f mut Vec<Finding>,
}

impl Walk<'_, '_> {
    fn invalid(&mut self, message: String) {
        let mut location = String::from("JSON:");
        let mut end = self.pointer.len().min(MAX_POINTER_BYTES);
        while !self.pointer.is_char_boundary(end) {
            end -= 1;
        }
        location.push_str(if self.pointer.is_empty() {
            "/"
        } else {
            &self.pointer[..end]
        });
        self.findings.push(Finding {
            signal: "context-invalid-body",
            location,
            message,
        });
    }

    /// Counts work done, and says whether the body has taken too much. Past
    /// the bound the body is reported, however far one charge went past it:
    /// what is left of it goes unchecked.
    fn charge(&mut self, work: usize) -> bool {
        self.steps = self.steps.saturating_add(work);
        if self.steps > MAX_BODY_STEPS && !self.over {
            self.over = true;
            self.findings.push(Finding {
                signal: "context-invalid-body",
                location: "REQUEST_BODY".to_string(),
                message: "The body takes too many steps to check against the definition"
                    .to_string(),
            });
        }
        self.over
    }

    /// The other parts of the `allOf` a schema is being read as part of.
    fn siblings(&self, within: NodeId) -> &[NodeId] {
        match &self.nodes[within] {
            Node::All { parts, .. } => parts,
            _ => &[],
        }
    }

    /// How many parts of the `allOf` declare this member, in any case; as
    /// many as there can be when a part not checked may. Once for each member
    /// and `allOf`: every part asks, and a key may be as long as the body.
    fn declared_within(&mut self, within: NodeId, key: &[u8]) -> usize {
        let place = (within, key.as_ptr());
        if let Some(count) = self.declared.get(&place) {
            return *count;
        }
        let name = folded(key);
        let nodes = self.nodes;
        let count = match &nodes[within] {
            Node::All { open: true, .. } => usize::MAX,
            Node::All { parts, .. } => parts
                .iter()
                .filter(|part| {
                    matches!(&nodes[**part], Node::Checked(part)
                        if part.properties.contains_key(key) || part.folded.contains_key(&name))
                })
                .count(),
            _ => 0,
        };
        self.declared.insert(place, count);
        count
    }

    /// How `value`, at the pointer, does not fit `node`, read as a part of
    /// the `allOf` at `within` (or [`ANY`]).
    fn walk(&mut self, node: NodeId, within: NodeId, value: &Value) {
        if self.findings.len() >= MAX_FINDINGS {
            return;
        }
        // Only what goes on: a scalar costs one look and leads nowhere.
        if matches!(value, Value::Object(_) | Value::Array(_))
            && !self.seen.insert((node, within, std::ptr::from_ref(value)))
        {
            return;
        }
        if self.charge(1) {
            return;
        }
        let nodes = self.nodes;
        let checked = match &nodes[node] {
            Node::Any => return,
            Node::Never => {
                self.invalid("is not allowed by the definition".to_string());
                return;
            }
            Node::All {
                nullable, parts, ..
            } => {
                if !(*nullable && matches!(value, Value::Null)) {
                    for part in parts {
                        self.walk(*part, node, value);
                    }
                }
                return;
            }
            Node::Checked(checked) => checked,
        };
        let actual = JsonType::of(value);
        let typed = checked.types.is_empty()
            || checked.types.contains(&actual)
            || (actual == JsonType::Integer && checked.types.contains(&JsonType::Number));
        if !typed {
            let allowed: Vec<&str> = checked.types.iter().map(|t| t.name()).collect();
            self.invalid(format!(
                "is {}, not {}",
                actual.name(),
                allowed.join(" or ")
            ));
            return;
        }
        // Listed values (`enum`, `const`) hold for every kind of value:
        // `{"$ne": null}` is not one of them.
        if let Some(listed) = checked.listed {
            let passes = match value {
                Value::Null => listed.null,
                Value::Object(_) | Value::Array(_) => listed.shapes,
                _ => listed.scalars,
            };
            if !passes {
                self.invalid("not one of the listed values".to_string());
                return;
            }
        }
        match value {
            Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                // A number is read whole at every look, schema or none, and
                // reading one costs far more than scanning text.
                if let Value::Number(raw) = value {
                    if self.charge(raw.len() / 16) {
                        return;
                    }
                }
                if let Some(scalar) = &checked.scalar {
                    let text: &[u8] = match value {
                        Value::Bool(true) => b"true",
                        Value::Bool(false) => b"false",
                        Value::Number(raw) | Value::String(raw) => raw,
                        _ => &[],
                    };
                    // Patterns and lengths read it all.
                    if self.charge(text.len() / 256) {
                        return;
                    }
                    if let Some(problem) = scalar.problem(text) {
                        self.invalid(problem);
                        return;
                    }
                }
                // Overflowing to infinity is not a number, constraints or none.
                if let Value::Number(raw) = value {
                    let finite = std::str::from_utf8(raw)
                        .ok()
                        .and_then(|raw| raw.parse::<f64>().ok())
                        .is_some_and(f64::is_finite);
                    if !finite {
                        self.invalid("out of range".to_string());
                    }
                }
            }
            Value::Object(members) => {
                // What a part asks of an object costs whether or not it finds
                // anything, and `readOnly` is asked of each part.
                let parts = self.siblings(within).len().max(1);
                if self.charge(members.len() + checked.required.len().saturating_mul(parts)) {
                    return;
                }
                let present: HashSet<&[u8]> = if checked.required.is_empty() {
                    HashSet::new()
                } else {
                    members.iter().map(|(key, _)| key.as_slice()).collect()
                };
                for name in &checked.required {
                    if self.findings.len() >= MAX_FINDINGS {
                        return;
                    }
                    let read_only = self.siblings(within).iter().any(|part| {
                        matches!(&nodes[*part], Node::Checked(part) if part.read_only.contains(name))
                    });
                    if !present.contains(name.as_slice()) && !read_only {
                        let at = self.pointer.len();
                        push_pointer(&mut self.pointer, name);
                        self.invalid("is required and missing".to_string());
                        self.pointer.truncate(at);
                    }
                }
                for (key, member) in members {
                    if self.findings.len() >= MAX_FINDINGS {
                        return;
                    }
                    // Keys are looked up whole, by each part: long ones count.
                    if self.charge(key.len() / 256) {
                        return;
                    }
                    let at = self.pointer.len();
                    push_pointer(&mut self.pointer, key);
                    self.member(checked, within, key, member);
                    self.pointer.truncate(at);
                }
            }
            Value::Array(items) => {
                if checked.min_items.is_some_and(|least| items.len() < least) {
                    self.invalid("has fewer items than allowed".to_string());
                }
                if checked.max_items.is_some_and(|most| items.len() > most) {
                    self.invalid("has more items than allowed".to_string());
                }
                if let Some(sub) = checked.items {
                    for (index, item) in items.iter().enumerate() {
                        if self.findings.len() >= MAX_FINDINGS {
                            return;
                        }
                        let at = self.pointer.len();
                        self.pointer.push('/');
                        self.pointer.push_str(&index.to_string());
                        self.walk(sub, ANY, item);
                        self.pointer.truncate(at);
                    }
                }
            }
            Value::Null => {}
        }
    }

    /// One member of an object against the schema that holds it.
    fn member(&mut self, checked: &Checked, within: NodeId, key: &[u8], member: &Value) {
        if let Some(sub) = checked.properties.get(key) {
            self.walk(*sub, ANY, member);
            return;
        }
        let folded_subs = if checked.folded.is_empty() {
            None
        } else {
            checked.folded.get(&folded(key))
        };
        // In another case: some backends bind it to the property, so its
        // value must fit; others keep it as another member, which
        // `additionalProperties` speaks for.
        for sub in folded_subs.into_iter().flatten() {
            self.walk(*sub, ANY, member);
        }
        // Another part declaring it: not additional to this one.
        let own = usize::from(folded_subs.is_some());
        if within != ANY && self.declared_within(within, key) > own {
            return;
        }
        match checked.additional {
            Additional::Schema(sub) => self.walk(sub, ANY, member),
            Additional::Forbidden => {
                self.invalid("is not a property the definition allows".to_string());
            }
            Additional::Allowed => {}
        }
    }
}

/// Appends `/` and `name` as a JSON pointer has it (`~0`, `~1`), its
/// control characters as `?`.
fn push_pointer(pointer: &mut String, name: &[u8]) {
    pointer.push('/');
    for c in String::from_utf8_lossy(name).chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            c if c.is_control() => pointer.push('?'),
            c => pointer.push(c),
        }
    }
}

/// A cookie value without the double quotes RFC 6265 allows around it.
fn unquoted(value: &[u8]) -> &[u8] {
    match value {
        [b'"', inner @ .., b'"'] => inner,
        other => other,
    }
}

impl Shape {
    /// Why the values given do not fit, if they do not.
    fn problem(&self, values: &[&[u8]]) -> Option<String> {
        match self {
            Shape::Scalar(_) if values.len() > 1 => {
                Some(format!("given {} times, defined once", values.len()))
            }
            Shape::Scalar(scalar) => scalar.problem(values[0]),
            Shape::Array {
                item,
                style,
                min_items,
                max_items,
                unique,
            } => {
                let items: Vec<&[u8]> = match style {
                    Style::Each => values.to_vec(),
                    Style::Joined(separator) => {
                        if values.len() > 1 {
                            return Some(format!("given {} times, defined once", values.len()));
                        }
                        values[0]
                            .split(|b| b == separator)
                            .map(|item| {
                                if *separator == b',' {
                                    item.trim_ascii()
                                } else {
                                    item
                                }
                            })
                            .collect()
                    }
                };
                if min_items.is_some_and(|least| items.len() < least) {
                    return Some("fewer items than allowed".to_string());
                }
                if max_items.is_some_and(|most| items.len() > most) {
                    return Some("more items than allowed".to_string());
                }
                if *unique {
                    let mut seen = HashSet::new();
                    if !items.iter().all(|item| seen.insert(*item)) {
                        return Some("an item is repeated".to_string());
                    }
                }
                items.iter().find_map(|value| item.problem(value))
            }
        }
    }
}

fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
}

/// A JSON number: what the definition's numbers are written as.
fn is_number(text: &str) -> bool {
    let rest = text.strip_prefix('-').unwrap_or(text);
    let (int, rest) = rest.split_at(rest.find(['.', 'e', 'E']).unwrap_or(rest.len()));
    if !is_integer(int) || int.starts_with('-') {
        return false;
    }
    let (fraction, exponent) = match rest.find(['e', 'E']) {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let fraction_ok = fraction.is_empty()
        || fraction
            .strip_prefix('.')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let exponent_ok = exponent.is_none_or(|e| {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit())
    });
    fraction_ok && exponent_ok
}

fn digits(text: &str, count: usize) -> bool {
    text.len() == count && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    matches!(parts.as_slice(), [y, m, d]
        if digits(y, 4) && digits(m, 2) && digits(d, 2)
            && (1..=12).contains(&m.parse::<u8>().unwrap_or(0))
            && (1..=31).contains(&d.parse::<u8>().unwrap_or(0)))
}

/// RFC 3339 date-time, by its shape.
fn is_date_time(text: &str) -> bool {
    let Some((date, time)) = text.split_once(['T', 't']) else {
        return false;
    };
    let (clock, zone) = if let Some(clock) = time.strip_suffix(['Z', 'z']) {
        (clock, None)
    } else {
        match time.rfind(['+', '-']) {
            Some(at) => (&time[..at], Some(&time[at + 1..])),
            None => return false,
        }
    };
    let clock = match clock.split_once('.') {
        Some((whole, fraction)) if !fraction.is_empty() && digits(fraction, fraction.len()) => {
            whole
        }
        Some(_) => return false,
        None => clock,
    };
    let hms: Vec<&str> = clock.split(':').collect();
    let clock_ok =
        matches!(hms.as_slice(), [h, m, s] if digits(h, 2) && digits(m, 2) && digits(s, 2));
    let zone_ok = zone.is_none_or(
        |zone| matches!(zone.split_once(':'), Some((h, m)) if digits(h, 2) && digits(m, 2)),
    );
    is_date(date) && clock_ok && zone_ok
}

fn is_uuid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    parts.len() == 5
        && parts.iter().zip(lengths).all(|(part, length)| {
            part.len() == length && part.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// `value` against a bound, exactly where both are integers, as a float
/// otherwise.
fn beyond(value: &str, numeric: f64, bound: Bound, lower: bool) -> bool {
    let exact = is_integer(value)
        .then(|| value.parse::<i128>().ok())
        .flatten()
        .zip(bound.exact);
    let ordering = match exact {
        Some((integer, bound)) => integer.cmp(&bound),
        None => match numeric.partial_cmp(&bound.value) {
            Some(ordering) => ordering,
            None => return true,
        },
    };
    match (lower, ordering) {
        (true, std::cmp::Ordering::Less) | (false, std::cmp::Ordering::Greater) => true,
        (_, std::cmp::Ordering::Equal) => bound.exclusive,
        _ => false,
    }
}

/// Whether `value` is a multiple of the step: exactly for integers, within
/// an absolute tolerance otherwise; past what a float can tell, it is not
/// judged.
fn multiple(value: &str, numeric: f64, step: (f64, Option<i128>)) -> bool {
    if let (Some(integer), Some(exact)) = (
        is_integer(value)
            .then(|| value.parse::<i128>().ok())
            .flatten(),
        step.1,
    ) {
        return integer % exact == 0;
    }
    let ratio = numeric / step.0;
    if !ratio.is_finite() || ratio.abs() > 9_007_199_254_740_992.0 {
        return true;
    }
    (ratio - ratio.round()).abs() < 1e-9
}

impl Scalar {
    /// Why `value` does not fit, if it does not.
    fn problem(&self, value: &[u8]) -> Option<String> {
        let Ok(text) = std::str::from_utf8(value) else {
            return Some("not valid UTF-8".to_string());
        };
        let numeric = match self.kind {
            Some(Kind::Integer) if !is_integer(text) => return Some("not an integer".to_string()),
            Some(Kind::Number) if !is_number(text) => return Some("not a number".to_string()),
            Some(Kind::Boolean) if text != "true" && text != "false" => {
                return Some("not `true` or `false`".to_string())
            }
            Some(Kind::Integer | Kind::Number) => match text.parse::<f64>() {
                Ok(number) if number.is_finite() => Some(number),
                _ => return Some("out of range".to_string()),
            },
            Some(Kind::Boolean | Kind::String) => None,
            // No type: the numeric keywords hold for values that are numbers.
            None => text
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && is_number(text)),
        };
        if let Some(choices) = &self.choices {
            if !choices.holds(text, numeric) {
                return Some("not one of the listed values".to_string());
            }
        }
        if let Some(constant) = &self.constant {
            if !constant.holds(text, numeric) {
                return Some("not the one value allowed".to_string());
            }
        }
        if let Some(number) = numeric {
            if self
                .lower
                .iter()
                .any(|bound| beyond(text, number, *bound, true))
            {
                return Some("below the minimum".to_string());
            }
            if self
                .upper
                .iter()
                .any(|bound| beyond(text, number, *bound, false))
            {
                return Some("above the maximum".to_string());
            }
            if let Some(step) = self.multiple_of {
                if !multiple(text, number, step) {
                    return Some(format!("not a multiple of {}", step.0));
                }
            }
            let fits = match self.format {
                Some(Format::Int32) => text.parse::<i32>().is_ok(),
                Some(Format::Int64) => text.parse::<i64>().is_ok(),
                _ => true,
            };
            if !fits {
                return Some("out of range for its format".to_string());
            }
        }
        // Length, pattern and the string formats apply to strings, and to
        // values of a schema that gives no type.
        if matches!(self.kind, Some(Kind::String) | None) {
            let length = text.chars().count();
            if self.min_length.is_some_and(|least| length < least) {
                return Some("shorter than allowed".to_string());
            }
            if self.max_length.is_some_and(|most| length > most) {
                return Some("longer than allowed".to_string());
            }
            if let Some(pattern) = &self.pattern {
                if !pattern.is_match(value) {
                    return Some("does not match the pattern".to_string());
                }
            }
            let shaped = match self.format {
                Some(Format::Uuid) => is_uuid(text),
                Some(Format::Date) => is_date(text),
                Some(Format::DateTime) => is_date_time(text),
                _ => true,
            };
            if !shaped {
                return Some("not in its format".to_string());
            }
        }
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const DEFINITION: &str = r##"{
      "openapi": "3.0.3",
      "info": {"title": "t", "version": "1"},
      "paths": {
        "/users/{id}": {
          "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}}],
          "get": {
            "parameters": [
              {"name": "fields", "in": "query", "schema": {"type": "array", "items": {"type": "string", "enum": ["name", "email"]}}},
              {"$ref": "#/components/parameters/trace"}
            ]
          },
          "delete": {}
        },
        "/users/me": {"get": {}},
        "/search": {
          "get": {
            "parameters": [
              {"name": "q", "in": "query", "required": true, "schema": {"type": "string", "maxLength": 8, "pattern": "^[a-z]+$"}},
              {"name": "day", "in": "query", "schema": {"type": "string", "format": "date"}},
              {"name": "session", "in": "cookie", "schema": {"type": "string", "format": "uuid"}},
              {"name": "odd", "in": "query", "schema": {"oneOf": [{"type": "string"}]}}
            ]
          }
        }
      },
      "components": {
        "parameters": {
          "trace": {"name": "X-Trace", "in": "header", "schema": {"type": "string", "minLength": 4}}
        }
      }
    }"##;

    fn definition() -> Definition {
        Definition::compile(DEFINITION.as_bytes(), "/api").expect("valid")
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        list.iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn check(
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Vec<(&'static str, String)> {
        let (query, headers, cookies) =
            (pairs(query), pairs(headers), pairs(&[("session", "nope")]));
        definition()
            .check(
                &Seen {
                    method: method.as_bytes(),
                    path: path.as_bytes(),
                    query: &query,
                    headers: &headers,
                    cookies: &cookies,
                    body: &[],
                    body_truncated: false,
                },
                Unknown::Record,
            )
            .into_iter()
            .map(|f| (f.signal, f.location))
            .collect()
    }

    #[test]
    fn paths_and_methods() {
        assert!(check("GET", "/api/users/7", &[], &[]).is_empty());
        assert!(check("GET", "/api/users/me", &[], &[]).is_empty());
        assert!(check("HEAD", "/api/users/7", &[], &[]).is_empty());
        assert!(check("DELETE", "/api/users/7", &[], &[]).is_empty());
        assert_eq!(
            check("PUT", "/api/users/7", &[], &[])[0].0,
            "context-method-not-allowed"
        );
        for unknown in [
            "/api/users",
            "/api/users/7/x",
            "/users/7",
            "/api/other",
            "/api/users/",
        ] {
            assert_eq!(
                check("GET", unknown, &[], &[])[0].0,
                "context-unknown-path",
                "{unknown}"
            );
        }
        // Decoded by segment; read as `/`, an encoded slash takes the
        // request to a path the definition does not have, which is not
        // guessed at.
        assert_eq!(
            check("GET", "/api/users/7%2F8", &[], &[])[0].0,
            "context-unknown-path"
        );
        assert!(check("GET", "/api/%75sers/7", &[], &[]).is_empty());
    }

    #[test]
    fn parameters() {
        assert_eq!(
            check("GET", "/api/users/0", &[], &[]),
            [("context-invalid-parameter", "PATH:id".to_string())]
        );
        assert_eq!(
            check("GET", "/api/users/x", &[], &[]),
            [("context-invalid-parameter", "PATH:id".to_string())]
        );
        assert!(check(
            "GET",
            "/api/users/7",
            &[("fields", "name"), ("fields", "email")],
            &[]
        )
        .is_empty());
        assert_eq!(
            check("GET", "/api/users/7", &[("fields", "password")], &[])[0].1,
            "ARGS_GET:fields"
        );
        assert!(check("GET", "/api/users/7", &[], &[("x-trace", "abcd")]).is_empty());
        assert_eq!(
            check("GET", "/api/users/7", &[], &[("X-Trace", "ab")])[0].1,
            "REQUEST_HEADERS:X-Trace"
        );
        assert_eq!(
            check("GET", "/api/search", &[], &[]),
            [
                ("context-missing-parameter", "ARGS_GET:q".to_string()),
                (
                    "context-invalid-parameter",
                    "REQUEST_COOKIES:session".to_string()
                )
            ]
        );
        let found = check(
            "GET",
            "/api/search",
            &[("q", "abc"), ("day", "2026-13-01"), ("x", "1")],
            &[],
        );
        assert_eq!(
            found,
            [
                ("context-invalid-parameter", "ARGS_GET:day".to_string()),
                (
                    "context-invalid-parameter",
                    "REQUEST_COOKIES:session".to_string()
                ),
                ("context-unknown-parameter", "ARGS_GET:x".to_string()),
            ]
        );
        for bad in ["ABC", "abcdefghi", "a1"] {
            assert_eq!(
                check("GET", "/api/search", &[("q", bad)], &[])[0].1,
                "ARGS_GET:q",
                "{bad}"
            );
        }
        // Given twice where defined once.
        assert_eq!(
            check("GET", "/api/search", &[("q", "a"), ("q", "b")], &[])[0].1,
            "ARGS_GET:q"
        );
        // `oneOf` is not checked, and said so.
        assert!(definition()
            .diagnostics()
            .iter()
            .any(|d| d.contains("`oneOf`")));
        assert!(
            !check("GET", "/api/search", &[("q", "a"), ("odd", "!!")], &[])
                .iter()
                .any(|(_, at)| at == "ARGS_GET:odd")
        );
    }

    #[test]
    fn definitions_that_cannot_be_used_are_refused() {
        for bad in [
            r#"{"openapi": "2.0", "paths": {}}"#,
            r#"{"swagger": "2.0", "paths": {}}"#,
            r#"{"openapi": "3.0.0"}"#,
            r#"{"openapi": "3.0.0", "paths": {"a": {}}}"#,
            r#"{"openapi": "3.0.0", "paths": {"/a/{x}": {}, "/a/{y}": {}}}"#,
            "not json",
        ] {
            assert!(Definition::compile(bad.as_bytes(), "").is_err(), "{bad}");
        }
        assert!(Definition::compile(br#"{"openapi": "3.1.0", "paths": {}}"#, "api").is_err());
        // A reference that leaves the document, or loops, leaves its path
        // unchecked rather than wrong.
        let looping = r##"{"openapi": "3.1.0", "paths": {
            "/a": {"$ref": "#/paths/~1b"}, "/b": {"$ref": "#/paths/~1a"},
            "/c": {"get": {"parameters": [{"$ref": "other.json#/x"}]}}}}"##;
        let compiled = Definition::compile(looping.as_bytes(), "").expect("usable");
        assert_eq!(
            compiled.diagnostics().len(),
            3,
            "{:?}",
            compiled.diagnostics()
        );
        let seen = |path: &'static str| Seen {
            method: b"POST",
            path: path.as_bytes(),
            query: &[],
            headers: &[],
            cookies: &[],
            body: &[],
            body_truncated: false,
        };
        assert!(compiled.check(&seen("/a"), Unknown::Block).is_empty());
        // An unreadable parameter leaves the parameters unchecked, not the
        // methods.
        assert_eq!(
            compiled.check(&seen("/c"), Unknown::Block)[0].signal,
            "context-method-not-allowed"
        );
        let get = Seen {
            method: b"GET",
            ..seen("/c")
        };
        assert!(compiled.check(&get, Unknown::Block).is_empty());
    }

    #[test]
    fn values_by_kind_and_format() {
        assert!(
            is_integer("0")
                && is_integer("-12")
                && !is_integer("01")
                && !is_integer("1.0")
                && !is_integer("")
        );
        assert!(
            is_number("1.5e3")
                && is_number("-0.1")
                && !is_number("1.")
                && !is_number(".5")
                && !is_number("NaN")
        );
        assert!(is_date("2026-10-31") && !is_date("2026-1-31"));
        assert!(
            is_date_time("2026-10-31T23:59:60Z") && is_date_time("2026-10-31t01:02:03.5+08:00")
        );
        assert!(!is_date_time("2026-10-31 01:02:03Z") && !is_date_time("2026-10-31T01:02Z"));
        assert!(
            is_uuid("123e4567-e89b-12d3-a456-426614174000")
                && !is_uuid("123e4567e89b12d3a456426614174000")
        );
    }

    fn one(schema: &str, param: &str) -> Definition {
        let text = format!(
            r#"{{"openapi": "3.1.0", "paths": {{"/x": {{"get": {{"parameters": [{{"name": "v", "in": "query", {param} "schema": {schema}}}]}}}}}}}}"#
        );
        Definition::compile(text.as_bytes(), "").expect("valid")
    }

    fn fits(definition: &Definition, query: &[(&str, &str)]) -> bool {
        let query = pairs(query);
        definition
            .check(
                &Seen {
                    method: b"GET",
                    path: b"/x",
                    query: &query,
                    headers: &[],
                    cookies: &[],
                    body: &[],
                    body_truncated: false,
                },
                Unknown::Allow,
            )
            .is_empty()
    }

    #[test]
    fn ascii_classes_and_case_in_patterns() {
        let digits = one(r#"{"type": "string", "pattern": "^\\d+$"}"#, "");
        assert!(
            digits.diagnostics().is_empty(),
            "{:?}",
            digits.diagnostics()
        );
        assert!(fits(&digits, &[("v", "123")]));
        assert!(!fits(&digits, &[("v", "12a")]));
        // ECMA-262's \d is ASCII: other digits do not count.
        assert!(!fits(&digits, &[("v", "١٢")]));
        let word = one(r#"{"type": "string", "pattern": "(?i)^[\\w.-]{1,8}$"}"#, "");
        assert!(fits(&word, &[("v", "Ab_1.-")]));
        assert!(!fits(&word, &[("v", "a b")]));
    }

    #[test]
    fn schemas_without_a_type_are_still_checked() {
        let listed = one(r#"{"enum": ["a", "b"], "maxLength": 1}"#, "");
        assert!(fits(&listed, &[("v", "a")]));
        assert!(!fits(&listed, &[("v", "zzz")]));
        let constant = one(r#"{"const": "on"}"#, "");
        assert!(fits(&constant, &[("v", "on")]));
        assert!(!fits(&constant, &[("v", "off")]));
        // An enum of nothing a parameter can be is not taken as "nothing goes".
        let nulls = one(r#"{"enum": [null]}"#, "");
        assert!(fits(&nulls, &[("v", "x")]));
        assert!(!nulls.diagnostics().is_empty());
    }

    #[test]
    fn numbers_exactly() {
        let big = one(r#"{"type": "integer", "format": "int64"}"#, "");
        assert!(fits(&big, &[("v", "9223372036854775807")]));
        assert!(!fits(&big, &[("v", "9223372036854775808")]));
        let both = one(
            r#"{"type": "integer", "minimum": 10, "exclusiveMinimum": 0}"#,
            "",
        );
        assert!(!fits(&both, &[("v", "5")]));
        assert!(fits(&both, &[("v", "10")]));
        let huge = one(r#"{"type": "number"}"#, "");
        assert!(!fits(&huge, &[("v", "1e309")]));
        let listed = one(r#"{"type": "number", "enum": [1]}"#, "");
        assert!(fits(&listed, &[("v", "1.0")]));
        let step = one(r#"{"type": "number", "multipleOf": 0.5}"#, "");
        assert!(fits(&step, &[("v", "1.5")]));
        assert!(!fits(&step, &[("v", "1.2")]));
        let exact = one(r#"{"type": "integer", "maximum": 9007199254740993}"#, "");
        assert!(!fits(&exact, &[("v", "9007199254740994")]));
    }

    #[test]
    fn arrays_by_their_style() {
        let items = r#"{"type": "array", "items": {"type": "integer"}, "maxItems": 2, "uniqueItems": true}"#;
        let exploded = one(items, "");
        assert!(fits(&exploded, &[("v", "1"), ("v", "2")]));
        assert!(!fits(&exploded, &[("v", "1"), ("v", "2"), ("v", "3")]));
        assert!(!fits(&exploded, &[("v", "1"), ("v", "1")]));
        let joined = one(items, r#""explode": false,"#);
        assert!(fits(&joined, &[("v", "1,2")]));
        assert!(!fits(&joined, &[("v", "1,x")]));
        let piped = one(items, r#""style": "pipeDelimited", "explode": false,"#);
        assert!(fits(&piped, &[("v", "1|2")]));
        let deep = one(items, r#""style": "deepObject","#);
        assert!(fits(&deep, &[("v", "anything")]));
        assert!(deep.diagnostics().iter().any(|d| d.contains("deepObject")));
    }

    #[test]
    fn compiling_is_bounded() {
        // Many paths compile in linear time.
        let mut text = String::from(r#"{"openapi": "3.0.3", "paths": {"#);
        for n in 0..20_000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(r#""/p{n}/{{id}}": {{"get": {{}}}}"#));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        assert!(Definition::compile(text.as_bytes(), "").is_ok());
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        // One pattern referred to many times is compiled once.
        let mut text = String::from(
            r##"{"openapi": "3.0.3", "components": {"parameters": {"p": {"name": "v", "in": "query", "schema": {"type": "string", "pattern": "[a-z]{1000}"}}}}, "paths": {"##,
        );
        for n in 0..2000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r##""/q{n}": {{"get": {{"parameters": [{{"$ref": "#/components/parameters/p"}}]}}}}"##
            ));
        }
        text.push_str("}}");
        assert!(Definition::compile(text.as_bytes(), "").is_ok());
        // Templates inside segments are told apart by their text.
        let partial = br#"{"openapi": "3.0.3", "paths": {"/f/{a}.json": {"get": {}}, "/f/{b}.xml": {"get": {}}}}"#;
        assert!(Definition::compile(partial, "").is_ok());
        // An encoded pointer resolves.
        let encoded = br##"{"openapi": "3.0.3", "paths": {"/a/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}}, "/b/{id}": {"$ref": "#/paths/~1a~1%7Bid%7D"}}}"##;
        let compiled = Definition::compile(encoded, "").expect("valid");
        assert!(
            compiled.diagnostics().is_empty(),
            "{:?}",
            compiled.diagnostics()
        );
    }

    #[test]
    fn methods_are_case_sensitive_and_cookies_unquoted() {
        assert_eq!(
            check("get", "/api/users/7", &[], &[])[0].0,
            "context-method-not-allowed"
        );
        let definition = definition();
        let cookies = pairs(&[("session", "\"123e4567-e89b-12d3-a456-426614174000\"")]);
        let query = pairs(&[("q", "abc")]);
        assert!(definition
            .check(
                &Seen {
                    method: b"GET",
                    path: b"/api/search",
                    query: &query,
                    headers: &[],
                    cookies: &cookies,
                    body: &[],
                    body_truncated: false,
                },
                Unknown::Allow,
            )
            .is_empty());
    }

    #[test]
    fn dot_segments_are_not_guessed_at() {
        for path in [
            "/api/users/../admin",
            "/api/users/%2e%2e/admin",
            "/api/./users/7",
            "/api/users/..;x/admin",
            "/api/users/..%5cadmin",
            "/api/users/%2e%2e%3b/admin",
            "/api/users/%252e%252e/admin",
        ] {
            assert_eq!(
                check("GET", path, &[], &[])[0].0,
                "context-unknown-path",
                "{path}"
            );
        }
    }

    fn against(
        definition: &Definition,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
    ) -> Vec<&'static str> {
        let query = pairs(query);
        definition
            .check(
                &Seen {
                    method: method.as_bytes(),
                    path: path.as_bytes(),
                    query: &query,
                    headers: &[],
                    cookies: &[],
                    body: &[],
                    body_truncated: false,
                },
                Unknown::Record,
            )
            .into_iter()
            .map(|f| f.signal)
            .collect()
    }

    #[test]
    fn ways_around_a_route_are_not_taken() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
            "/items/{a}.{b}.json": {"delete": {}},
            "/users/admin": {"get": {"parameters": [{"name": "t", "in": "query", "required": true, "schema": {"type": "string"}}]}},
            "/users/{name}": {"delete": {"parameters": [{"name": "name", "in": "path", "schema": {"type": "string"}}]}},
            "/files/{name}": {"get": {"parameters": [{"name": "name", "in": "path", "schema": {"type": "string"}}]}},
            "/q": {"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "integer"}}]}},
            "/r/{a}-{b}": {"get": {}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        // A segment taken as any value ranks below a whole template.
        assert!(against(&definition, "GET", "/items/7", &[]).is_empty());
        assert_eq!(
            against(&definition, "DELETE", "/items/abc", &[]),
            ["context-method-not-allowed"]
        );
        // `;` parameters do not move a request to another route.
        for method in ["GET", "DELETE"] {
            assert_eq!(
                against(&definition, method, "/users/admin;x", &[]),
                ["context-unknown-path"]
            );
        }
        assert_eq!(
            against(&definition, "DELETE", "/users/bob;v=1", &[]),
            Vec::<&str>::new()
        );
        for path in [
            "/files/..%2Fadmin",
            "/files/x%2F..%2F..%2Fetc",
            "/files/%252e%252e%252Fx",
            "/files/..%00",
            "/files/..%20",
        ] {
            assert_eq!(
                against(&definition, "GET", path, &[]),
                ["context-unknown-path"],
                "{path}"
            );
        }
        // A name differing only in case does not get around the checks.
        assert_eq!(
            against(&definition, "GET", "/q", &[("ID", "1 or 1=1")]),
            ["context-invalid-parameter"]
        );
        // `{a}-{b}` is a segment taken as any value, not a parameter `a}-{b`.
        assert!(against(&definition, "GET", "/r/x-y", &[]).is_empty());
    }

    #[test]
    fn readings_and_ties_do_not_choose_a_route() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/{page}": {"get": {"parameters": [{"name": "page", "in": "path", "schema": {"type": "string"}}]}},
            "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
            "/f/{a}.json": {"get": {"parameters": [{"name": "a", "in": "path", "schema": {"type": "string"}}]}},
            "/f/x{b}": {"get": {"parameters": [{"name": "b", "in": "path", "schema": {"type": "integer"}}]}},
            "/u/{id}": {"get": {"parameters": [{"name": "ID", "in": "path", "schema": {"type": "integer"}}]}},
            "/q": {"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "integer"}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        for path in ["/users%2F1x", "/users%5c1x", "/users\\1x"] {
            assert_eq!(
                against(&definition, "GET", path, &[]),
                ["context-unknown-path"],
                "{path}"
            );
        }
        assert_eq!(
            against(&definition, "GET", "/f/xabc.json", &[]),
            ["context-unknown-path"]
        );
        assert!(against(&definition, "GET", "/f/x7", &[]).is_empty());
        // A declared path parameter the template does not bind is not missing.
        assert!(against(&definition, "GET", "/u/5", &[]).is_empty());
        assert!(definition
            .diagnostics()
            .iter()
            .any(|d| d.contains("not in the template")));
        // Undeclared names do not push a blocking finding past the bound.
        let mut query: Vec<(String, &str)> = (0..40).map(|n| (format!("u{n}"), "v")).collect();
        query.push(("ID".to_string(), "1 or 1=1"));
        let query: Vec<(&str, &str)> = query.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        let found = against(&definition, "GET", "/q", &query);
        assert_eq!(found[0], "context-invalid-parameter");
        assert_eq!(found.len(), MAX_FINDINGS);
    }

    #[test]
    fn other_readings_of_case_shape_and_names_are_caught() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/users/me": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "integer"}}]}},
            "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}]}},
            "/a/{x}/c": {"get": {"parameters": [{"name": "x", "in": "path", "schema": {"type": "string"}}]}},
            "/{y}/b/c": {"delete": {"parameters": [{"name": "y", "in": "path", "schema": {"type": "string"}}]}},
            "/files/report": {"get": {}},
            "/files/report{n}": {"get": {"parameters": [{"name": "n", "in": "path", "schema": {"type": "integer"}}]}},
            "/q": {"get": {"parameters": [{"name": "user_id", "in": "query", "schema": {"type": "integer"}}]}}}}"#;
        let definition = Definition::compile(text, "")
            .expect("a literal and a template inside a segment differ");
        assert_eq!(
            against(&definition, "GET", "/users/ME", &[]),
            ["context-unknown-path"]
        );
        assert!(against(&definition, "GET", "/users/bob", &[]).is_empty());
        // Neither route ties `/a/b/c` at least as strongly at every segment.
        assert_eq!(
            against(&definition, "GET", "/a/b/c", &[]),
            ["context-unknown-path"]
        );
        assert!(against(&definition, "GET", "/a/z/c", &[]).is_empty());
        assert!(against(&definition, "GET", "/files/report", &[]).is_empty());
        // Another case is followed; PHP's rewritings are unknown names.
        assert_eq!(
            against(&definition, "GET", "/q", &[("User_Id", "1 or 1")]),
            ["context-invalid-parameter"]
        );
        for name in ["user.id", "user id", "user[id", " user_id", "user_id[]"] {
            assert_eq!(
                against(&definition, "GET", "/q", &[(name, "1 or 1")]),
                ["context-unknown-parameter"],
                "{name}"
            );
        }
        for path in [
            "/users/%u002e%u002e",
            "/users/%EF%BC%8E%EF%BC%8E",
            "/users/..%09",
        ] {
            assert_eq!(
                against(&definition, "GET", path, &[]),
                ["context-unknown-path"],
                "{path}"
            );
        }
    }

    #[test]
    fn readings_reaching_nothing_aliases_and_overrides_are_reported() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/files/{name}": {"get": {"parameters": [
                {"name": "name", "in": "path", "schema": {"type": "string"}},
                {"name": "X-Trace", "in": "header", "schema": {"type": "string", "pattern": "^[a-z0-9]+$"}},
                {"name": "session", "in": "cookie", "schema": {"type": "string", "pattern": "^[a-f0-9]+$"}}]}},
            "/users": {"get": {}}, "/Users": {"get": {}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        assert!(definition
            .diagnostics()
            .iter()
            .any(|d| d.contains("differ only in case")));
        for path in [
            "/files/a%2Fadmin",
            "/files/a%5Cadmin",
            "/files/;x",
            "/files/x%u002fadmin",
        ] {
            assert_eq!(
                against(&definition, "GET", path, &[]),
                ["context-unknown-path"],
                "{path}"
            );
        }
        assert!(against(&definition, "GET", "/files/x;v=1", &[]).is_empty());
        let seen = |headers: &[(&str, &str)], cookies: &[(&str, &str)]| {
            let (headers, cookies) = (pairs(headers), pairs(cookies));
            definition
                .check(
                    &Seen {
                        method: b"GET",
                        path: b"/files/a",
                        query: &[],
                        headers: &headers,
                        cookies: &cookies,
                        body: &[],
                        body_truncated: false,
                    },
                    Unknown::Record,
                )
                .into_iter()
                .map(|f| f.signal)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            seen(&[("x_trace", "' or 1=1--")], &[]),
            ["context-invalid-parameter"]
        );
        // Read as a declared name, a value must fit it; one that fits is
        // not reported (browsers may send cookies differing only in case).
        // An encoded cookie name is not followed, but reported as unknown.
        assert_eq!(
            seen(&[], &[("sess%69on", "' or 1")]),
            ["context-unknown-parameter"]
        );
        // Two cookies of one name (two paths) are checked one by one.
        assert!(seen(&[], &[("session", "abc"), ("session", "def")]).is_empty());
        assert_eq!(
            seen(&[], &[("SESSION", "' or 1")]),
            ["context-invalid-parameter"]
        );
        assert!(seen(&[], &[("SESSION", "abc"), ("session", "def")]).is_empty());
        assert_eq!(
            seen(&[("X-HTTP-Method-Override", "DELETE")], &[]),
            ["context-method-not-allowed"]
        );
        assert!(seen(&[("X-HTTP-Method-Override", "GET")], &[]).is_empty());
    }

    #[test]
    fn preflights_overrides_brackets_and_text_by_character() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/api/v1/i/{id}": {
                "post": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]},
                "patch": {"parameters": [
                    {"name": "id", "in": "path", "schema": {"type": "integer"}},
                    {"name": "v", "in": "query", "schema": {"type": "integer"}}]}},
            "/api/v1/n": {"get": {"parameters": [
                {"name": "name", "in": "query", "schema": {"type": "string", "pattern": "^.{1,4}$"}},
                {"name": "id", "in": "query", "schema": {"type": "integer"}}]},
                "parameters": [{"name": "sid", "in": "cookie", "schema": {"type": "string"}}]}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let with = |method: &str, path: &str, headers: &[(&str, &str)], query: &[(&str, &str)]| {
            let (headers, query) = (pairs(headers), pairs(query));
            definition
                .check(
                    &Seen {
                        method: method.as_bytes(),
                        path: path.as_bytes(),
                        query: &query,
                        headers: &headers,
                        cookies: &[
                            (b"SID".to_vec(), b"x".to_vec()),
                            (b"sid".to_vec(), b"y".to_vec()),
                        ],
                        ..Seen::default()
                    },
                    Unknown::Allow,
                )
                .into_iter()
                .map(|f| f.signal)
                .collect::<Vec<_>>()
        };
        let preflight = |asked: &str| {
            with(
                "OPTIONS",
                "/api/v1/i/1",
                &[
                    ("Origin", "https://a.example"),
                    ("Access-Control-Request-Method", asked),
                ],
                &[],
            )
        };
        assert!(preflight("PATCH").is_empty());
        assert_eq!(preflight("DELETE"), ["context-method-not-allowed"]);
        // Overridden, the method must be defined and its parameters hold.
        assert_eq!(
            with(
                "POST",
                "/api/v1/i/1",
                &[("X_HTTP_METHOD_OVERRIDE", "DELETE")],
                &[]
            ),
            ["context-method-not-allowed"]
        );
        assert_eq!(
            with(
                "POST",
                "/api/v1/i/1",
                &[("X-HTTP-Method-Override", "PATCH")],
                &[("v", "1 or 1=1")]
            ),
            ["context-invalid-parameter"]
        );
        // `id[x]` is an unknown name (not reported under `Unknown::Allow`);
        // `ID` is `id` in another case.
        assert!(with(
            "GET",
            "/api/v1/n",
            &[],
            &[("id", "1"), ("id[x]", "1 union select")]
        )
        .is_empty());
        assert_eq!(
            with("GET", "/api/v1/n", &[], &[("ID", "1 union select")]),
            ["context-invalid-parameter"]
        );
        // Patterns count characters.
        assert!(with("GET", "/api/v1/n", &[], &[("name", "张三李四")]).is_empty());
        assert_eq!(
            with("GET", "/api/v1/n", &[], &[("name", "张三李四五")]),
            ["context-invalid-parameter"]
        );
    }

    #[test]
    fn preflights_overrides_and_aliases_check_values_not_names() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/i/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "schema": {"type": "integer"}},
                {"name": "q", "in": "query", "schema": {"type": "integer"}},
                {"name": "filter", "in": "query", "style": "deepObject", "schema": {"type": "object"}},
                {"name": "page[size]", "in": "query", "schema": {"type": "integer"}},
                {"name": "t", "in": "query", "schema": {"type": "string", "pattern": "^[\\w\\s-.]+$"}}]}},
            "/s": {"post": {"parameters": [{"name": "token", "in": "query", "required": true, "schema": {"type": "string"}}]},
                   "get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let with = |method: &str, path: &str, headers: &[(&str, &str)], query: &[(&str, &str)]| {
            let (headers, query) = (pairs(headers), pairs(query));
            definition
                .check(
                    &Seen {
                        method: method.as_bytes(),
                        path: path.as_bytes(),
                        query: &query,
                        headers: &headers,
                        cookies: &[],
                        body: &[],
                        body_truncated: false,
                    },
                    Unknown::Block,
                )
                .into_iter()
                .map(|f| f.signal)
                .collect::<Vec<_>>()
        };
        // A preflight's query is the request's, and is checked.
        let asking = [
            ("Origin", "https://a.example"),
            ("Access-Control-Request-Method", "GET"),
        ];
        assert_eq!(
            with("OPTIONS", "/i/1", &asking, &[("q", "1 union select")]),
            ["context-invalid-parameter"]
        );
        assert!(with("OPTIONS", "/i/1", &asking, &[("q", "1")]).is_empty());
        // A deepObject's members are its own, not unknown.
        assert!(with("GET", "/i/1", &[], &[("filter[status]", "open")]).is_empty());
        // `page[number]` is another key than the declared `page[size]`.
        assert_eq!(
            with("GET", "/i/1", &[], &[("page[number]", "2")]),
            ["context-unknown-parameter"]
        );
        assert_eq!(
            with("GET", "/i/1", &[], &[("Page[Size]", "two")]),
            ["context-invalid-parameter"]
        );
        // `-` after a class inside brackets is a literal, as ECMA has it.
        assert!(with("GET", "/i/1", &[], &[("t", "a b-c.d")]).is_empty());
        assert_eq!(
            with("GET", "/i/1", &[], &[("t", "a' or '1")]),
            ["context-invalid-parameter"]
        );
        // Overridden to GET, missing and unknown parameters are still the
        // POST's: a header the client sends does not switch them off.
        let get = [("X-HTTP-Method-Override", "GET")];
        assert_eq!(
            with("POST", "/s", &get, &[("q", "x")]),
            ["context-missing-parameter", "context-unknown-parameter"]
        );
        assert_eq!(
            with("POST", "/s", &get, &[("token", "t"), ("q", "x")]),
            ["context-unknown-parameter"]
        );
    }

    #[test]
    fn aliased_array_items_join_and_odd_classes_are_refused() {
        let ids = one(
            r#"{"type": "array", "items": {"type": "integer"}, "maxItems": 2, "uniqueItems": true}"#,
            "",
        );
        assert!(fits(&ids, &[("v", "1"), ("v", "2")]));
        assert!(!fits(&ids, &[("V", "1"), ("V", "2"), ("V", "3")]));
        assert!(!fits(&ids, &[("v", "1"), ("V", "1")]));
        let two = one(
            r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#,
            "",
        );
        assert!(fits(&two, &[("V", "1"), ("V", "2")]));
        for pattern in [r"^[\\w&&a]+$", r"^[\\w--a]+$", r"^[[a-z]]+$"] {
            let text = format!(
                r#"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [{{"name": "v", "in": "query", "schema": {{"type": "string", "pattern": "{pattern}"}}}}]}}}}}}}}"#
            );
            let definition = Definition::compile(text.as_bytes(), "").expect("valid");
            assert!(
                definition
                    .diagnostics()
                    .iter()
                    .any(|d| d.contains("otherwise than ECMA")),
                "{pattern}: {:?}",
                definition.diagnostics()
            );
        }
        let posix = one(r#"{"type": "string", "pattern": "^[[:alpha:]-]+$"}"#, "");
        assert!(posix.diagnostics().is_empty(), "{:?}", posix.diagnostics());
        assert!(fits(&posix, &[("v", "ab-c")]));
    }

    #[test]
    fn bracketed_names_are_matched_whole_and_odd_classes_refused() {
        let text = br#"{"openapi": "3.0.3", "paths": {"/a": {"get": {"parameters": [
            {"name": "ids[]", "in": "query", "schema": {"type": "array", "items": {"type": "integer"}}},
            {"name": "page[size]", "in": "query", "schema": {"type": "integer"}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        assert_eq!(
            against(&definition, "GET", "/a", &[("IDS[]", "1 or 1=1")]),
            ["context-invalid-parameter"]
        );
        assert_eq!(
            against(&definition, "GET", "/a", &[("Page[Size]", "x'")]),
            ["context-invalid-parameter"]
        );
        // Other writings of a bracketed name are unknown, not followed.
        for name in ["ids[0]", "ids", "page[size][]", "page[number]"] {
            assert_eq!(
                against(&definition, "GET", "/a", &[(name, "x")]),
                ["context-unknown-parameter"],
                "{name}"
            );
        }
        for pattern in [
            r"^(?:[^[:]]|x)*$",
            r"^[a[:]\\d]$",
            r"^[[:x]]$",
            r"^[]a]$",
            r"^[^]a]$",
        ] {
            let text = format!(
                r#"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [{{"name": "v", "in": "query", "schema": {{"type": "string", "pattern": "{pattern}"}}}}]}}}}}}}}"#
            );
            let definition = Definition::compile(text.as_bytes(), "").expect("valid");
            assert!(
                definition
                    .diagnostics()
                    .iter()
                    .any(|d| d.contains("otherwise than ECMA")),
                "{pattern}: {:?}",
                definition.diagnostics()
            );
        }
    }

    #[test]
    fn names_in_another_case_bind_and_their_findings_stay_bounded() {
        let mut parameters: Vec<String> = ('a'..='h')
            .map(|c| {
                format!(
                    r#"{{"name": "filter[{c}]", "in": "query", "schema": {{"type": "string"}}}}"#
                )
            })
            .collect();
        parameters.push(
            r#"{"name": "filter[i]", "in": "query", "schema": {"type": "integer"}}"#.to_string(),
        );
        parameters.push(
            r#"{"name": "q", "in": "query", "schema": {"type": "string", "maxLength": 5}}"#
                .to_string(),
        );
        parameters
            .push(r#"{"name": "id", "in": "query", "schema": {"type": "integer"}}"#.to_string());
        let text = format!(
            r#"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [{}]}}}}}}}}"#,
            parameters.join(",")
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(
            definition.diagnostics().is_empty(),
            "{:?}",
            definition.diagnostics()
        );
        for name in ["filter[I]", "Filter[i]"] {
            assert_eq!(
                against(&definition, "GET", "/a", &[(name, "1 or 1=1")]),
                ["context-invalid-parameter"],
                "{name}"
            );
        }
        let mut query: Vec<(String, &str)> = (0..40).map(|_| ("ID".to_string(), "x")).collect();
        query.push(("q".to_string(), "1' union select"));
        let query: Vec<(&str, &str)> = query.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        assert_eq!(
            against(&definition, "GET", "/a", &query),
            ["context-invalid-parameter", "context-invalid-parameter"]
        );
    }

    #[test]
    fn objects_are_not_missing_and_repeated_headers_are_read_joined() {
        let text = br#"{"openapi": "3.0.3", "paths": {"/a": {"get": {"parameters": [
            {"name": "filter", "in": "query", "required": true, "style": "deepObject", "schema": {"type": "object"}},
            {"name": "f", "in": "query", "required": true, "schema": {"type": "object", "properties": {"status": {"type": "string"}}}},
            {"name": "X-Ver", "in": "header", "schema": {"type": "string", "maxLength": 3}},
            {"name": "X-List", "in": "header", "schema": {"type": "array", "items": {"type": "integer"}, "maxItems": 3}},
            {"name": "session_id", "in": "cookie", "schema": {"type": "string", "pattern": "^[a-f0-9]+$"}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let with = |headers: &[(&str, &str)], query: &[(&str, &str)], cookies: &[(&str, &str)]| {
            let (headers, query, cookies) = (pairs(headers), pairs(query), pairs(cookies));
            definition
                .check(
                    &Seen {
                        method: b"GET",
                        path: b"/a",
                        query: &query,
                        headers: &headers,
                        cookies: &cookies,
                        body: &[],
                        body_truncated: false,
                    },
                    Unknown::Record,
                )
                .into_iter()
                .map(|f| f.signal)
                .collect::<Vec<_>>()
        };
        // Neither object is missing; a form object's properties are unknown
        // names (their values are not taken as checked).
        assert_eq!(
            with(&[], &[("filter[status]", "open"), ("status", "open")], &[]),
            ["context-unknown-parameter"]
        );
        assert_eq!(
            with(&[("X-Ver", "abc"), ("X-Ver", "def")], &[], &[]),
            ["context-invalid-parameter"]
        );
        assert!(with(&[("X-List", "1"), ("X-List", "2")], &[], &[]).is_empty());
        for name in ["session[id", "session_id[x]"] {
            assert_eq!(
                with(&[], &[], &[(name, "' or 1")]),
                ["context-unknown-parameter"],
                "{name}"
            );
        }
    }

    fn posted(
        definition: &Definition,
        media: &str,
        body: &str,
        truncated: bool,
    ) -> Vec<(&'static str, String)> {
        let headers = pairs(&[("Content-Type", media)]);
        definition
            .check(
                &Seen {
                    method: b"POST",
                    path: b"/o",
                    headers: &headers,
                    body: body.as_bytes(),
                    body_truncated: truncated,
                    ..Seen::default()
                },
                Unknown::Record,
            )
            .into_iter()
            .map(|f| (f.signal, f.location))
            .collect()
    }

    const ORDERS: &[u8] = br##"{"openapi": "3.0.3",
        "components": {"schemas": {
            "Line": {"type": "object", "required": ["sku", "qty"], "additionalProperties": false, "properties": {
                "sku": {"type": "string", "pattern": "^[A-Z0-9-]{1,16}$"},
                "qty": {"type": "integer", "minimum": 1, "maximum": 99},
                "note": {"type": "string", "nullable": true, "maxLength": 5}}},
            "Node": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}, "n": {"type": "integer"}}}}},
        "paths": {"/o": {"post": {"requestBody": {"required": true, "content": {
            "application/json": {"schema": {"type": "object", "required": ["lines"], "properties": {
                "lines": {"type": "array", "minItems": 1, "maxItems": 3, "items": {"$ref": "#/components/schemas/Line"}},
                "kind": {"type": ["string", "null"], "enum": ["a", "b", null]},
                "amount": {"type": "number"},
                "tree": {"$ref": "#/components/schemas/Node"},
                "both": {"allOf": [{"properties": {"x": {"type": "integer"}}}, {"properties": {"y": {"type": "string"}}, "required": ["y"]}]},
                "odd": {"oneOf": [{"type": "string"}, {"type": "integer"}]}}}},
            "text/plain": {}}}}}}}"##;

    #[test]
    fn json_bodies_are_checked_against_their_schema() {
        let definition = Definition::compile(ORDERS, "").expect("valid");
        let notes = definition.diagnostics().join("\n");
        assert!(notes.contains("`oneOf` is not supported"), "{notes}");
        let json = "application/json; charset=utf-8";
        let good = r#"{"lines": [{"sku": "A-1", "qty": 2, "note": null}], "kind": null, "amount": 3, "both": {"x": 1, "y": "z"}, "odd": [1]}"#;
        assert!(
            posted(&definition, json, good, false).is_empty(),
            "{:?}",
            posted(&definition, json, good, false)
        );
        for (body, location) in [
            (r#"{"lines": []}"#, "JSON:/lines"),
            (
                r#"{"lines": [{"sku": "a b", "qty": 2}]}"#,
                "JSON:/lines/0/sku",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 100}]}"#,
                "JSON:/lines/0/qty",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1.5}]}"#,
                "JSON:/lines/0/qty",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": "1"}]}"#,
                "JSON:/lines/0/qty",
            ),
            (r#"{"lines": [{"sku": "A"}]}"#, "JSON:/lines/0/qty"),
            (
                r#"{"lines": [{"sku": "A", "qty": 1, "admin": true}]}"#,
                "JSON:/lines/0/admin",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1}], "kind": "c"}"#,
                "JSON:/kind",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1}], "amount": "1"}"#,
                "JSON:/amount",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1}], "tree": {"n": "x"}}"#,
                "JSON:/tree/n",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1}], "both": {"x": 1}}"#,
                "JSON:/both/y",
            ),
            (
                r#"{"lines": [{"sku": "A", "qty": 1}], "a/b~c": 1, "lines2": 2}"#,
                "",
            ),
            (r#"[]"#, "JSON:/"),
        ] {
            let found = posted(&definition, json, body, false);
            if location.is_empty() {
                assert!(found.is_empty(), "{body}: {found:?}");
            } else {
                assert!(
                    found.contains(&("context-invalid-body", location.to_string())),
                    "{body}: {found:?}"
                );
            }
        }
        // Not JSON; a media type not declared; one declared without a schema.
        assert_eq!(
            posted(&definition, json, "{", false)[0].0,
            "context-invalid-body"
        );
        assert_eq!(
            posted(&definition, "application/xml", "<a/>", false)[0].0,
            "context-unsupported-media-type"
        );
        assert_eq!(
            posted(&definition, "text/plain", "anything", false)[0].0,
            "context-unchecked"
        );
        // Missing when required; cut off is incomplete, not a misfit.
        assert_eq!(
            posted(&definition, json, "", false)[0].0,
            "context-missing-body"
        );
        assert_eq!(
            posted(&definition, json, "{\"lines\": [", true)[0].0,
            "context-incomplete"
        );
    }

    #[test]
    fn combinations_are_objects_only_by_their_branches_and_items_make_an_array() {
        let text = br##"{"openapi": "3.0.3", "components": {"schemas": {"Id": {"type": "integer"}}},
            "paths": {"/a": {"get": {"parameters": [
                {"name": "id", "in": "query", "required": true, "schema": {"allOf": [{"$ref": "#/components/schemas/Id"}], "description": "x"}},
                {"name": "f", "in": "query", "required": true, "schema": {"oneOf": [{"type": "string"}, {"type": "object"}]}},
                {"name": "ids", "in": "query", "schema": {"items": {"type": "integer"}}}]}}}}"##;
        let definition = Definition::compile(text, "").expect("valid");
        // A scalar written within `allOf` is missing when it is not there; an
        // object among `oneOf`'s branches is not judged missing.
        assert_eq!(
            against(&definition, "GET", "/a", &[]),
            ["context-missing-parameter"]
        );
        // `items` alone makes an array: given twice is no misfit.
        assert!(against(
            &definition,
            "GET",
            "/a",
            &[("id", "1"), ("ids", "1"), ("ids", "2")]
        )
        .is_empty());
        assert_eq!(
            against(&definition, "GET", "/a", &[("id", "1"), ("ids", "x")]),
            ["context-invalid-parameter"]
        );
    }

    fn one_body(schema: &str) -> Definition {
        let text = format!(
            r#"{{"openapi": "3.1.0", "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json; charset=utf-8": {{"schema": {schema}}}}}}}}}}}}}}}"#
        );
        Definition::compile(text.as_bytes(), "").expect("valid")
    }

    #[test]
    fn bodies_are_read_as_backends_bind_them() {
        let json = "application/json";
        // A key in another case binds to the property in Go and ASP.NET Core.
        let roles = one_body(
            r#"{"type": "object", "required": ["role"], "properties": {"role": {"enum": ["user"]}}}"#,
        );
        assert_eq!(
            posted(&roles, json, r#"{"role": "user", "ROLE": "admin"}"#, false)[0].0,
            "context-invalid-body"
        );
        // Go also folds `ſ` into `s` and `K` (U+212A) into `k`.
        let skus = one_body(
            r#"{"type": "object", "properties": {"sku": {"enum": ["a"]}, "kind": {"enum": ["a"]}}}"#,
        );
        for body in [
            "{\"sku\": \"a\", \"\u{17f}ku\": \"b\"}",
            "{\"kind\": \"a\", \"\u{212a}ind\": \"b\"}",
        ] {
            assert_eq!(
                posted(&skus, json, body, false)[0].0,
                "context-invalid-body",
                "{body}"
            );
        }
        // Listed values hold for objects, arrays and `null` as well.
        for body in [
            r#"{"role": {"$ne": null}}"#,
            r#"{"role": ["admin"]}"#,
            r#"{"role": null}"#,
        ] {
            assert_eq!(
                posted(&roles, json, body, false)[0].0,
                "context-invalid-body",
                "{body}"
            );
        }
        assert!(posted(&roles, json, r#"{"role": "user"}"#, false).is_empty());
        // A media type declared with parameters is still JSON, and taken.
        assert_eq!(
            posted(&roles, json, r#"{"role": "x"}"#, false)[0].0,
            "context-invalid-body"
        );
        // The schema `false` takes nothing; several Content-Types are refused.
        let closed = one_body(r#"{"type": "object", "properties": {"admin": false}}"#);
        assert_eq!(
            posted(&closed, json, r#"{"admin": true}"#, false)[0].0,
            "context-invalid-body"
        );
        let headers = pairs(&[("Content-Type", "text/plain"), ("Content-Type", json)]);
        let twice = roles.check(
            &Seen {
                method: b"POST",
                path: b"/o",
                headers: &headers,
                body: b"{}",
                ..Seen::default()
            },
            Unknown::Record,
        );
        assert_eq!(twice[0].signal, "context-unsupported-media-type");
        // `allOf` of scalar parts is not taken for an object.
        let scalars = one_body(
            r#"{"type": "object", "properties": {"p": {"allOf": [{"enum": ["a", "b"]}, {"maxLength": 1}]}}}"#,
        );
        assert!(posted(&scalars, json, r#"{"p": "a"}"#, false).is_empty());
        assert_eq!(posted(&scalars, json, r#"{"p": "b"}"#, false).len(), 0);
        assert_eq!(
            posted(&scalars, json, r#"{"p": "c"}"#, false)[0].0,
            "context-invalid-body"
        );
    }

    #[test]
    fn body_compiling_stays_linear() {
        // Shared branches, many levels deep: whether each is an object is
        // asked once.
        let levels: Vec<String> = (0..30)
            .map(|n| format!(r##""L{n}": {{"anyOf": [{{"$ref": "#/components/schemas/L{m}"}}, {{"$ref": "#/components/schemas/L{m}"}}]}}"##, m = n + 1))
            .collect();
        let text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{{}, "L30": {{"type": "string"}}}}}}, "paths": {{"/a": {{"get": {{"parameters": [{{"name": "q", "in": "query", "required": true, "schema": {{"$ref": "#/components/schemas/L0"}}}}]}}}}}}}}"##,
            levels.join(",")
        );
        let start = std::time::Instant::now();
        Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        // Doubling through `allOf`: parts are not copied, and a value costs
        // each part once.
        let levels: Vec<String> = (1..31)
            .map(|n| format!(r##""M{n}": {{"allOf": [{{"$ref": "#/components/schemas/A{n}"}}, {{"$ref": "#/components/schemas/B{n}"}}]}}, "A{n}": {{"allOf": [{{"$ref": "#/components/schemas/M{m}"}}]}}, "B{n}": {{"allOf": [{{"$ref": "#/components/schemas/M{m}"}}]}}"##, m = n - 1))
            .collect();
        let text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{"M0": {{"required": ["x"]}}, {}}}}}, "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/M30"}}}}}}}}}}}}}}}}"##,
            levels.join(",")
        );
        let start = std::time::Instant::now();
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert_eq!(
            posted(&definition, "application/json", "{}", false).len(),
            1
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn schemas_within_themselves_are_checked_however_they_are_entered() {
        // Both ways round, from either entry: not up to the document's order.
        let text = br##"{"openapi": "3.0.3", "components": {"schemas": {
            "User": {"type": "object", "properties": {"posts": {"type": "array", "items": {"$ref": "#/components/schemas/Post"}}, "age": {"type": "integer"}}},
            "Post": {"type": "object", "properties": {"author": {"$ref": "#/components/schemas/User"}}},
            "Base": {"type": "object", "properties": {"children": {"type": "array", "items": {"$ref": "#/components/schemas/Child"}}, "n": {"type": "integer"}}},
            "Child": {"allOf": [{"$ref": "#/components/schemas/Base"}]}}},
            "paths": {
                "/users": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}},
                "/posts": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Post"}}}}}},
                "/bases": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Base"}}}}}},
                "/children": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Child"}}}}}}}}"##;
        let definition = Definition::compile(text, "").expect("valid");
        let at = |path: &str, body: &str| {
            let headers = pairs(&[("Content-Type", "application/json")]);
            definition
                .check(
                    &Seen {
                        method: b"POST",
                        path: path.as_bytes(),
                        headers: &headers,
                        body: body.as_bytes(),
                        ..Seen::default()
                    },
                    Unknown::Record,
                )
                .into_iter()
                .map(|f| f.location)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            at("/posts", r#"{"author": {"age": "x"}}"#),
            ["JSON:/author/age"]
        );
        assert_eq!(
            at(
                "/users",
                r#"{"posts": [{"author": {"posts": [{"author": {"age": "x"}}]}}]}"#
            ),
            ["JSON:/posts/0/author/posts/0/author/age"]
        );
        assert_eq!(at("/children", r#"{"n": "x"}"#), ["JSON:/n"]);
        assert_eq!(
            at("/bases", r#"{"children": [{"n": "x"}]}"#),
            ["JSON:/children/0/n"]
        );
    }

    #[test]
    fn a_body_costs_each_schema_each_value_once() {
        let json = "application/json";
        let deep = |key: &str, depth: usize| {
            format!(
                "{}1{}",
                format!(r#"{{"{key}": "#).repeat(depth),
                "}".repeat(depth)
            )
        };
        // Both parts of a recursive `allOf` lead to the same schema, as do
        // two names folding alike: doubling with each level unless each pair
        // is looked at once.
        let text = br##"{"openapi": "3.0.3", "components": {"schemas": {
            "T": {"allOf": [{"properties": {"a": {"$ref": "#/components/schemas/T"}}}, {"properties": {"a": {"$ref": "#/components/schemas/T"}}}]},
            "F": {"properties": {"ab": {"$ref": "#/components/schemas/F"}, "AB": {"$ref": "#/components/schemas/F"}}}}},
            "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/T"}}}}}},
                      "/f": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/F"}}}}}}}}"##;
        let definition = Definition::compile(text, "").expect("valid");
        let start = std::time::Instant::now();
        assert!(posted(&definition, json, &deep("a", 60), false).is_empty());
        let headers = pairs(&[("Content-Type", json)]);
        let body = deep("Ab", 60);
        let folded = definition.check(
            &Seen {
                method: b"POST",
                path: b"/f",
                headers: &headers,
                body: body.as_bytes(),
                ..Seen::default()
            },
            Unknown::Record,
        );
        assert!(folded.is_empty(), "{folded:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        // Long `allOf` chains compile in proportion too. Compared against a
        // quarter-length chain rather than a fixed time, so a slow CI runner
        // does not fail it: linear work grows about 4x, quadratic about 16x.
        let chain = |len: usize| {
            let links: Vec<String> = (0..len)
                .map(|n| {
                    format!(
                        r##""C{n}": {{"allOf": [{{"$ref": "#/components/schemas/C{}"}}]}}"##,
                        n + 1
                    )
                })
                .collect();
            format!(
                r##"{{"openapi": "3.0.3", "components": {{"schemas": {{{}, "C{len}": {{"type": "object"}}}}}}, "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/C0"}}}}}}}}}}}}}}}}"##,
                links.join(",")
            )
        };
        let (short, long) = (chain(2000), chain(8000));
        let start = std::time::Instant::now();
        Definition::compile(short.as_bytes(), "").expect("valid");
        let quarter = start.elapsed();
        let start = std::time::Instant::now();
        let definition = Definition::compile(long.as_bytes(), "").expect("valid");
        let whole = start.elapsed();
        assert!(
            whole < std::time::Duration::from_secs(1) || whole < quarter * 8,
            "2000 links {quarter:?}, 8000 links {whole:?}"
        );
        assert!(definition
            .diagnostics()
            .iter()
            .any(|d| d.contains("more than 64 parts") || d.contains("parts; not checked")));
    }

    fn body_under(media: &str, schema: &str) -> Definition {
        let text = format!(
            r#"{{"openapi": "3.1.0", "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"{media}": {{"schema": {schema}}}}}}}}}}}}}}}"#
        );
        Definition::compile(text.as_bytes(), "").expect("valid")
    }

    #[test]
    fn json_is_checked_under_each_media_type_that_means_it() {
        let schema = r#"{"type": "object", "required": ["id"]}"#;
        // `text/json` is no way round the schema.
        let text = body_under("text/json", schema);
        assert_eq!(
            posted(&text, "text/json", "{}", false)[0].0,
            "context-invalid-body"
        );
        // `application/*+json` takes what it says, and checks it.
        let suffixed = body_under("application/*+json", schema);
        assert_eq!(
            posted(&suffixed, "application/merge-patch+json", "{}", false)[0].0,
            "context-invalid-body"
        );
        for other in ["application/json", "text/vnd.a+json"] {
            assert_eq!(
                posted(&suffixed, other, "{}", false)[0].0,
                "context-unsupported-media-type",
                "{other}"
            );
        }
        // The closest listed holds: `+json` before `type/*`, as written first.
        let text = br#"{"openapi": "3.1.0", "paths": {"/o": {"post": {"requestBody": {"content": {
            "application/*": {},
            "application/*+json": {"schema": {"required": ["a"]}},
            "application/x+json": {"schema": {"required": ["b"]}}}}}}}}"#;
        let many = Definition::compile(text, "").expect("valid");
        let message = |media| {
            posted(&many, media, "{}", false)
                .into_iter()
                .map(|(_, location)| location)
                .collect::<Vec<_>>()
        };
        assert_eq!(message("application/y+json"), ["JSON:/a"]);
        assert_eq!(message("application/x+json"), ["JSON:/b"]);
        assert_eq!(message("application/xml"), ["REQUEST_BODY"]);
    }

    #[test]
    fn listed_values_hold_by_the_kind_of_value() {
        let json = "application/json";
        // Only `null` listed: nothing else fits.
        for schema in [r#"{"enum": [null]}"#, r#"{"const": null}"#] {
            let only = one_body(schema);
            assert!(posted(&only, json, "null", false).is_empty(), "{schema}");
            for body in ["1", r#""a""#, "{}", "[]"] {
                assert!(
                    !posted(&only, json, body, false).is_empty(),
                    "{schema} {body}"
                );
            }
        }
        // Shapes are not compared, with a diagnostic; scalars still do not fit.
        let shapes = one_body(r#"{"enum": [{"a": 1}]}"#);
        assert!(posted(&shapes, json, r#"{"a": 2}"#, false).is_empty());
        assert!(!posted(&shapes, json, "1", false).is_empty());
        assert!(!posted(&shapes, json, "null", false).is_empty());
        assert!(shapes
            .diagnostics()
            .iter()
            .any(|d| d.contains("not compared")));
        // Both given: each holds.
        let both = one_body(r#"{"enum": ["a", null], "const": "a"}"#);
        assert!(posted(&both, json, r#""a""#, false).is_empty());
        assert!(!posted(&both, json, "null", false).is_empty());
    }

    #[test]
    fn all_of_calls_additional_only_what_no_part_may_declare() {
        let json = "application/json";
        // In another case and declared by this part alone: bound to the
        // property, and still not one the definition allows.
        let closed = one_body(
            r#"{"allOf": [{"additionalProperties": false, "properties": {"role": {"type": "string"}}}, {"properties": {"id": {"type": "integer"}}}]}"#,
        );
        assert!(!posted(&closed, json, r#"{"ROLE": "a"}"#, false).is_empty());
        assert!(posted(&closed, json, r#"{"role": "a", "id": 1}"#, false).is_empty());
        // A part not checked may declare anything.
        let open = one_body(
            r#"{"allOf": [{"oneOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]}, {"additionalProperties": false, "properties": {"c": {}}}]}"#,
        );
        assert!(posted(&open, json, r#"{"a": 1}"#, false).is_empty());
        // Followed to subtypes it is not; saying so.
        let picked = one_body(
            r##"{"type": "object", "discriminator": {"propertyName": "k", "mapping": {"a": "#/components/schemas/A"}}}"##,
        );
        assert!(picked
            .diagnostics()
            .iter()
            .any(|d| d.contains("`discriminator`")));
    }

    #[test]
    fn a_body_past_the_step_bound_is_reported_however_it_got_there() {
        let json = "application/json";
        // Enough looks at one array to come just under the bound, then a key
        // whose charge goes far past it.
        let parts: Vec<String> = (0..20)
            .map(|n| format!(r#"{{"properties": {{"o": {{"properties": {{"a": {{"items": {{"title": "{n}", "type": "integer"}}}}}}}}}}}}"#))
            .collect();
        let schema = format!(
            r#"{{"properties": {{"b": {{"properties": {{"id": {{"type": "integer"}}}}}}}}, "allOf": [{}]}}"#,
            parts.join(",")
        );
        let definition = one_body(&schema);
        let items = vec!["1"; 49_990].join(",");
        let long = "k".repeat(8000);
        let body = format!(r#"{{"o": {{"a": [{items}]}}, "{long}": 0, "b": {{"id": "x"}}}}"#);
        assert!(!posted(&definition, json, &body, false).is_empty());
    }

    #[test]
    fn a_shared_request_body_is_compiled_once() {
        let media: Vec<String> = (0..200)
            .map(|n| format!(r#""application/x{n}+json": {{"schema": {{"type": "object"}}}}"#))
            .collect();
        let paths: Vec<String> = (0..4000)
            .map(|n| format!(r##""/p{n}": {{"post": {{"requestBody": {{"$ref": "#/components/requestBodies/B"}}}}}}"##))
            .collect();
        let text = format!(
            r#"{{"openapi": "3.0.3", "components": {{"requestBodies": {{"B": {{"content": {{{}}}}}}}}}, "paths": {{{}}}}}"#,
            media.join(","),
            paths.join(",")
        );
        let start = std::time::Instant::now();
        Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // Too many to look through for each request: not checked, and said.
        let media: Vec<String> = (0..=MAX_MEDIA_TYPES)
            .map(|n| format!(r#""application/x{n}+json": {{}}"#))
            .collect();
        let text = format!(
            r#"{{"openapi": "3.0.3", "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{{}}}}}}}}}}}}}"#,
            media.join(",")
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(definition
            .diagnostics()
            .iter()
            .any(|d| d.contains("media types")));
    }

    #[test]
    fn what_is_not_followed_leaves_the_rest_checked() {
        let json = "application/json";
        // Beside `oneOf`: what is written still holds, but not `false` for
        // additional members, which a branch may declare.
        let beside = one_body(
            r#"{"type": "object", "required": ["id"], "additionalProperties": false, "properties": {"id": {"type": "integer"}}, "oneOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]}"#,
        );
        assert!(posted(&beside, json, r#"{"id": 1, "a": 1}"#, false).is_empty());
        assert!(!posted(&beside, json, r#"{"id": "' OR 1=1"}"#, false).is_empty());
        assert!(!posted(&beside, json, r#"{"a": 1}"#, false).is_empty());
        assert!(!posted(&beside, json, "[]", false).is_empty());
        assert!(beside.diagnostics().iter().any(|d| d.contains("`oneOf`")));
        // Under `allOf`, the same goes for the other parts.
        let part = one_body(
            r#"{"allOf": [{"required": ["id"], "anyOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]}, {"additionalProperties": false, "properties": {"id": {}}}]}"#,
        );
        assert!(posted(&part, json, r#"{"id": 1, "a": 1}"#, false).is_empty());
        assert!(!posted(&part, json, r#"{"a": 1}"#, false).is_empty());
        // An optional value, either way round, by `$ref` too.
        for schema in [
            r#"{"anyOf": [{"type": "integer"}, {"type": "null"}]}"#,
            r#"{"oneOf": [{"type": "null"}, {"type": "integer"}]}"#,
        ] {
            let optional = one_body(&format!(r#"{{"properties": {{"id": {schema}}}}}"#));
            assert!(
                posted(&optional, json, r#"{"id": 1}"#, false).is_empty(),
                "{schema}"
            );
            assert!(
                posted(&optional, json, r#"{"id": null}"#, false).is_empty(),
                "{schema}"
            );
            assert!(
                !posted(&optional, json, r#"{"id": "' OR 1=1"}"#, false).is_empty(),
                "{schema}"
            );
            assert!(optional
                .diagnostics()
                .iter()
                .all(|d| !d.contains("not supported")));
        }
        let text = br##"{"openapi": "3.1.0", "components": {"schemas": {"N": {"type": "null"}, "I": {"type": "integer"}}},
            "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"anyOf": [{"$ref": "#/components/schemas/I"}, {"$ref": "#/components/schemas/N"}]}}}}}}}}"##;
        let by_ref = Definition::compile(text, "").expect("valid");
        assert!(posted(&by_ref, json, "null", false).is_empty());
        assert!(!posted(&by_ref, json, r#""x""#, false).is_empty());
        // Keywords that declare no member leave `additionalProperties` alone.
        let closed = one_body(
            r#"{"additionalProperties": false, "properties": {"a": {}}, "not": {"required": ["b"]}}"#,
        );
        assert!(!posted(&closed, json, r#"{"a": 1, "isAdmin": true}"#, false).is_empty());
        // Nor do branches that only ask for members, however they are nested.
        for schema in [
            r#"{"additionalProperties": false, "properties": {"a": {}, "b": {}}, "oneOf": [{"required": ["a"]}, {"required": ["b"]}]}"#,
            r#"{"allOf": [{"additionalProperties": false, "properties": {"a": {}, "b": {}}}, {"anyOf": [{"required": ["a"]}, {"required": ["b"]}]}]}"#,
            r#"{"additionalProperties": false, "properties": {"a": {}}, "unevaluatedProperties": false}"#,
        ] {
            let closed = one_body(schema);
            assert!(
                posted(&closed, json, r#"{"a": 1}"#, false).is_empty(),
                "{schema}"
            );
            assert!(
                !posted(&closed, json, r#"{"a": 1, "isAdmin": true}"#, false).is_empty(),
                "{schema}"
            );
        }
        // Members a branch does declare are not additional, and only those.
        let branches = one_body(
            r#"{"additionalProperties": false, "properties": {"a": {}}, "oneOf": [{"properties": {"b": {}}}, {"if": {"properties": {"c": {}}}}]}"#,
        );
        assert!(posted(&branches, json, r#"{"a": 1, "b": 2, "c": 3}"#, false).is_empty());
        assert!(!posted(&branches, json, r#"{"a": 1, "isAdmin": true}"#, false).is_empty());
        // A map of schemas is read as one, whatever its keys are called, and
        // what is beside a `$ref` counts.
        let dependent = one_body(
            r#"{"additionalProperties": false, "properties": {"a": {}}, "dependentSchemas": {"a": {"properties": {"b": {}}}, "properties": {"required": ["a"], "isAdmin": {}}}}"#,
        );
        assert!(posted(&dependent, json, r#"{"a": 1, "b": 2}"#, false).is_empty());
        assert!(!posted(&dependent, json, r#"{"isAdmin": 1}"#, false).is_empty());
        let text = br##"{"openapi": "3.1.0", "components": {"schemas": {"A": {"properties": {"c": {}}}}},
            "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"additionalProperties": false, "properties": {"x": {}}, "oneOf": [{"$ref": "#/components/schemas/A", "properties": {"b": {}}}]}}}}}}}}"##;
        let beside_ref = Definition::compile(text, "").expect("valid");
        assert!(posted(&beside_ref, json, r#"{"b": 1, "c": 2}"#, false).is_empty());
        assert!(!posted(&beside_ref, json, r#"{"isAdmin": 1}"#, false).is_empty());
        // What could mean any name still leaves it open, and is said so.
        let pattern = one_body(
            r#"{"additionalProperties": false, "properties": {"a": {}}, "oneOf": [{"patternProperties": {"^x": {}}}]}"#,
        );
        assert!(posted(&pattern, json, r#"{"xa": 1}"#, false).is_empty());
        assert!(pattern
            .diagnostics()
            .iter()
            .any(|d| d.contains("nor is `additionalProperties`")));
        // A closed tuple is not read as `items` for all its items.
        let tuple = one_body(
            r#"{"type": "array", "prefixItems": [{"type": "integer"}, {"type": "string"}], "items": false}"#,
        );
        assert!(posted(&tuple, json, r#"[1, "a"]"#, false).is_empty());
        // `null` as what is beside it says.
        let either = one_body(
            r#"{"type": ["object", "null"], "anyOf": [{"type": "object"}, {"type": "null"}]}"#,
        );
        assert!(posted(&either, json, "null", false).is_empty());
        let beside_all_of = one_body(
            r#"{"allOf": [{"type": "object"}], "anyOf": [{"type": "object"}, {"type": "null"}]}"#,
        );
        assert!(!posted(&beside_all_of, json, "null", false).is_empty());
        // A type beside it speaks for itself.
        let typed =
            one_body(r#"{"type": "object", "anyOf": [{"required": ["a"]}, {"type": "null"}]}"#);
        assert!(!posted(&typed, json, "null", false).is_empty());
        assert!(posted(&typed, json, r#"{"a": 1}"#, false).is_empty());
    }

    #[test]
    fn names_copied_from_branches_are_bounded() {
        let names: Vec<String> = (0..2000).map(|n| format!(r#""p{n}": {{}}"#)).collect();
        let users: Vec<String> = (0..500)
            .map(|n| format!(r##""U{n}": {{"oneOf": [{{"$ref": "#/components/schemas/B"}}]}}"##))
            .collect();
        let props: Vec<String> = (0..500)
            .map(|n| format!(r##""u{n}": {{"$ref": "#/components/schemas/U{n}"}}"##))
            .collect();
        let text = format!(
            r##"{{"openapi": "3.1.0", "components": {{"schemas": {{"B": {{"properties": {{{}}}}}, {}}}}},
            "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"properties": {{{}}}}}}}}}}}}}}}}}}}"##,
            names.join(","),
            users.join(","),
            props.join(","),
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        // 500 x 2000 would be a million; past the bound the rest are left open.
        let kept: usize = definition
            .nodes
            .iter()
            .map(|node| match node {
                Node::Checked(checked) => checked.properties.len(),
                _ => 0,
            })
            .sum();
        assert!(kept <= MAX_DECLARED_NAMES_TOTAL + 3000, "{kept}");
        assert!(kept > 100_000, "{kept}");
    }

    #[test]
    fn a_body_passed_without_a_schema_leaves_a_trace() {
        let text = br#"{"openapi": "3.1.0", "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object"}}, "application/xml": {}}}}}, "/n": {"post": {}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let check = |path: &[u8], media: &[u8], body: &[u8]| -> Vec<&'static str> {
            let headers = vec![(b"content-type".to_vec(), media.to_vec())];
            definition
                .check(
                    &Seen {
                        method: b"POST",
                        path,
                        query: &[],
                        headers: &headers,
                        cookies: &[],
                        body,
                        body_truncated: false,
                    },
                    Unknown::Allow,
                )
                .into_iter()
                .map(|found| found.signal)
                .collect()
        };
        assert_eq!(
            check(b"/o", b"application/xml", b"{\"isAdmin\": 1}"),
            ["context-unchecked"]
        );
        assert_eq!(
            check(b"/n", b"application/json", b"{}"),
            ["context-unchecked"]
        );
        assert!(check(b"/n", b"application/json", b"").is_empty());
        assert!(check(b"/o", b"application/json", b"{}").is_empty());
    }

    #[test]
    fn long_keys_and_repeated_parts_stay_linear() {
        let json = "application/json";
        // Every part closed, one long member none declares.
        let parts: Vec<String> = (0..64)
            .map(|n| {
                format!(r#"{{"additionalProperties": false, "properties": {{"p{n}": {{}}}}}}"#)
            })
            .collect();
        let closed = one_body(&format!(r#"{{"allOf": [{}]}}"#, parts.join(",")));
        let body = format!(r#"{{"{}": 1}}"#, "k".repeat(256 * 1024));
        let start = std::time::Instant::now();
        assert!(!posted(&closed, json, &body, false).is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // One schema listed over and over, level after level.
        let levels: Vec<String> = (0..50)
            .map(|n| {
                let part = format!(r##"{{"$ref": "#/components/schemas/L{}"}}"##, n + 1);
                format!(r#""L{n}": {{"allOf": [{}]}}"#, vec![part; 500].join(","))
            })
            .collect();
        let text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{{}, "L50": {{"required": ["x"]}}}}}}, "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"required": ["y"], "properties": {{"y": {{"$ref": "#/components/schemas/L0"}}}}}}}}}}}}}}}}}}}}"##,
            levels.join(",")
        );
        let start = std::time::Instant::now();
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(!posted(&definition, json, r#"{"y": {}}"#, false).is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn all_of_reads_as_the_merged_object_it_means() {
        let json = "application/json";
        // Each part closed, or closed beside `allOf`: what any part declares
        // is not additional; what none declares is.
        for schema in [
            r#"{"allOf": [{"type": "object", "additionalProperties": false, "properties": {"id": {"type": "integer"}}}, {"type": "object", "additionalProperties": false, "properties": {"name": {"type": "string"}}}]}"#,
            r#"{"type": "object", "additionalProperties": false, "allOf": [{"properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}]}"#,
        ] {
            let closed = one_body(schema);
            assert!(
                posted(&closed, json, r#"{"id": 1, "name": "x"}"#, false).is_empty(),
                "{schema}"
            );
            assert!(
                !posted(&closed, json, r#"{"id": 1, "evil": 1}"#, false).is_empty(),
                "{schema}"
            );
            assert!(
                !posted(&closed, json, r#"{"id": "x"}"#, false).is_empty(),
                "{schema}"
            );
        }
        // `readOnly` in one part, `required` in another, or behind `allOf`.
        let split = one_body(
            r#"{"allOf": [{"properties": {"id": {"type": "integer", "readOnly": true}}}, {"required": ["id", "name"], "properties": {"name": {"type": "string"}}}]}"#,
        );
        assert!(posted(&split, json, r#"{"name": "x"}"#, false).is_empty());
        let wrapped = one_body(
            r#"{"type": "object", "required": ["id"], "properties": {"id": {"allOf": [{"type": "integer", "readOnly": true}]}}}"#,
        );
        assert!(posted(&wrapped, json, "{}", false).is_empty());
        // `nullable` through a wrapping `allOf`.
        let text = br##"{"openapi": "3.0.3", "components": {"schemas": {"Addr": {"nullable": true, "allOf": [{"type": "object"}]}}},
            "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"w": {"description": "x", "allOf": [{"$ref": "#/components/schemas/Addr"}]}}}}}}}}}}"##;
        let definition = Definition::compile(text, "").expect("valid");
        assert!(posted(&definition, json, r#"{"w": null}"#, false).is_empty());
        assert!(!posted(&definition, json, r#"{"w": 1}"#, false).is_empty());
    }

    #[test]
    fn what_a_definition_gets_wrong_is_said_and_hints_do_not_turn_checks_off() {
        let json = "application/json";
        let notes = |d: &Definition| d.diagnostics().join("\n");
        let typed = one_body(r#"{"type": 5, "required": ["a", 5]}"#);
        assert!(
            notes(&typed).contains("`type`") && notes(&typed).contains("`required`"),
            "{}",
            notes(&typed)
        );
        let text = br##"{"openapi": "3.0.3", "components": {"schemas": {"A": {"allOf": [{"$ref": "#/components/schemas/B"}]}, "B": {"allOf": [{"$ref": "#/components/schemas/A"}]}}},
            "paths": {"/o": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}}}"##;
        let looped = Definition::compile(text, "").expect("valid");
        assert!(
            notes(&looped).contains("within itself"),
            "{}",
            notes(&looped)
        );
        // A `discriminator` is a hint: the schema beside it still holds.
        let hinted = one_body(
            r#"{"type": "object", "discriminator": {"propertyName": "k"}, "properties": {"n": {"type": "integer"}}}"#,
        );
        assert!(!posted(&hinted, json, r#"{"n": "x"}"#, false).is_empty());
        // Objects in `enum` are not compared: said, and not refused.
        let shaped =
            one_body(r#"{"type": "object", "properties": {"p": {"enum": [{"a": 1}, "x"]}}}"#);
        assert!(posted(&shaped, json, r#"{"p": {"a": 1}}"#, false).is_empty());
        assert!(
            notes(&shaped).contains("not compared"),
            "{}",
            notes(&shaped)
        );
        // A name in another case meets `additionalProperties` as well.
        let extra = one_body(
            r#"{"type": "object", "properties": {"Foo": {"type": "string"}}, "additionalProperties": {"type": "integer"}}"#,
        );
        assert!(!posted(&extra, json, r#"{"foo": "x"}"#, false).is_empty());
    }

    #[test]
    fn read_only_nullable_and_other_case_read_as_definitions_mean() {
        let json = "application/json";
        // `readOnly` is required of responses only, and a note says it is
        // not refused when sent.
        let made = one_body(
            r#"{"type": "object", "required": ["id", "name"], "properties": {"id": {"type": "integer", "readOnly": true}, "name": {"type": "string"}}}"#,
        );
        assert!(posted(&made, json, r#"{"name": "a"}"#, false).is_empty());
        assert_eq!(posted(&made, json, "{}", false)[0].1, "JSON:/name");
        assert_eq!(
            posted(&made, json, r#"{"name": "a", "id": "x"}"#, false)[0].1,
            "JSON:/id"
        );
        assert!(made.diagnostics().iter().any(|d| d.contains("`readOnly`")));
        // `nullable` beside `allOf`, and beside `enum`.
        let open = one_body(
            r##"{"type": "object", "properties": {"o": {"nullable": true, "allOf": [{"type": "object"}]}, "e": {"type": "string", "nullable": true, "enum": ["a"]}}}"##,
        );
        assert!(posted(&open, json, r#"{"o": null, "e": null}"#, false).is_empty());
        assert_eq!(posted(&open, json, r#"{"o": 1}"#, false)[0].1, "JSON:/o");
        // Properties sharing a folded name are each checked, whichever way
        // a map happens to order them.
        let twins = one_body(
            r#"{"type": "object", "properties": {"ID": {"type": "integer"}, "id": {"type": "string"}}}"#,
        );
        for _ in 0..4 {
            assert_eq!(posted(&twins, json, r#"{"Id": "x"}"#, false).len(), 1);
        }
        // `additionalProperties: false` holds for a name in another case.
        let closed = one_body(
            r#"{"type": "object", "additionalProperties": false, "properties": {"role": {"type": "string"}}}"#,
        );
        assert_eq!(
            posted(&closed, json, r#"{"Role": "user"}"#, false)[0].1,
            "JSON:/Role"
        );
        assert_eq!(posted(&closed, json, r#"{"Role": 1}"#, false).len(), 2);
        // An overflowing number is no number; keywords not known are noted.
        let plain = one_body(
            r#"{"type": "object", "requried": ["x"], "properties": {"n": {"type": "number", "maxLength": "5"}}}"#,
        );
        assert_eq!(
            posted(&plain, json, r#"{"n": 1e999}"#, false)[0].1,
            "JSON:/n"
        );
        let notes = plain.diagnostics().join("\n");
        assert!(
            notes.contains("`requried`") && notes.contains("`maxLength`"),
            "{notes}"
        );
    }

    #[test]
    fn a_schema_cut_off_deep_is_checked_whole_where_it_is_shallow() {
        // `S` reached first through a long chain, then used directly.
        let levels: Vec<String> = (0..40)
            .map(|n| format!(r##""L{n}": {{"type": "object", "properties": {{"c": {{"$ref": "#/components/schemas/L{m}"}}}}}}"##, m = n + 1))
            .collect();
        let text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{{}, "L{}": {{"$ref": "#/components/schemas/S"}}, "S": {{"type": "object", "properties": {{"d": {{"type": "object", "properties": {{"e": {{"type": "integer"}}}}}}}}}}}}}}, "paths": {{
                "/a": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/L0"}}}}}}}}}}}},
                "/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/S"}}}}}}}}}}}}}}}}"##,
            levels.join(","),
            40
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert_eq!(
            posted(
                &definition,
                "application/json",
                r#"{"d": {"e": "x"}}"#,
                false
            )[0]
            .0,
            "context-invalid-body"
        );
    }

    #[test]
    fn body_schemas_are_bounded_and_shared() {
        // One schema, many operations: compiled once.
        let mut text = String::from(
            r#"{"openapi": "3.0.3", "components": {"schemas": {"S": {"type": "object", "properties": {"#,
        );
        for n in 0..2000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(r#""p{n}": {{"type": "string"}}"#));
        }
        text.push_str(r#"}}}}, "paths": {"#);
        for n in 0..2000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r##""/o{n}": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/S"}}}}}}}}}}}}"##
            ));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // A chain of schemas, each one level under the one before: checked to
        // its end, as deep as a body can go.
        let levels: Vec<String> = (0..40)
            .map(|n| {
                format!(
                    r##""L{n}": {{"type": "object", "properties": {{"a": {{"$ref": "#/components/schemas/L{}"}}}}}}"##,
                    n + 1
                )
            })
            .collect();
        let text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{{}, "L{}": {{"type": "integer"}}}}}}, "paths": {{"/o": {{"post": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"$ref": "#/components/schemas/L0"}}}}}}}}}}}}}}}}"##,
            levels.join(","),
            40
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        let deep = format!("{}1{}", r#"{"a": "#.repeat(40), "}".repeat(40));
        assert!(posted(&definition, "application/json", &deep, false).is_empty());
        let wrong = format!("{}\"x\"{}", r#"{"a": "#.repeat(40), "}".repeat(40));
        assert_eq!(
            posted(&definition, "application/json", &wrong, false)[0].0,
            "context-invalid-body"
        );
    }

    #[test]
    fn large_enums_cost_constant_time_and_are_shared() {
        let list: Vec<String> = (0..100_000).map(|n| n.to_string()).collect();
        let text = format!(
            r#"{{"openapi": "3.0.3", "paths": {{"/p": {{"get": {{"parameters": [{{"name": "ids", "in": "query", "explode": false, "schema": {{"type": "array", "items": {{"type": "integer", "enum": [{}]}}}}}}]}}}}}}}}"#,
            list.join(",")
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        let value = vec!["99999"; 8000].join(",");
        let start = std::time::Instant::now();
        assert!(against(&definition, "GET", "/p", &[("ids", &value)]).is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(
            against(&definition, "GET", "/p", &[("ids", "1,100000")]),
            ["context-invalid-parameter"]
        );
        // `1.0` is `1`; `-0` is `0`.
        let numbers = one(r#"{"type": "number", "enum": [1, 2.5, 0]}"#, "");
        for (value, fits_it) in [("1.0", true), ("2.50", true), ("-0", true), ("3", false)] {
            assert_eq!(fits(&numbers, &[("v", value)]), fits_it, "{value}");
        }
    }

    #[test]
    fn long_reference_chains_are_followed_once() {
        // A chain of 31 `$ref`s, referred to many times.
        let mut text =
            String::from(r#"{"openapi": "3.0.3", "c": {"c0": {"name": "v", "in": "query"}"#);
        for n in 1..31 {
            text.push_str(&format!(r##", "c{n}": {{"$ref": "#/c/c{}"}}"##, n - 1));
        }
        text.push_str(r#"}, "paths": {"#);
        for n in 0..20_000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r##""/p{n}": {{"get": {{"parameters": [{{"$ref": "#/c/c30"}}]}}}}"##
            ));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // A reference past the bound is not followed.
        let long = format!("#/{}", "x".repeat(MAX_REF_BYTES));
        let text = format!(
            r#"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [{{"$ref": "{long}"}}]}}}}}}}}"#
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("usable");
        assert!(definition.diagnostics()[0].contains("longer than"));
    }

    #[test]
    fn names_and_lists_are_bounded_and_one_bad_item_is_skipped() {
        let long = "n".repeat(MAX_NAME_BYTES + 1);
        let text = format!(
            r##"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [
            {{"name": "{long}", "in": "header", "required": true}},
            {{"$ref": "#/paths/~1a/get/parameters/2"}},
            {{"name": "m", "in": "query", "required": true, "schema": {{"type": "integer"}}}},
            {{"$ref": "#/nowhere"}}]}}}}}}}}"##
        );
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(definition
            .diagnostics()
            .iter()
            .all(|d| d.len() <= MAX_DIAGNOSTIC_BYTES + 3));
        // The bad items are skipped; `m` is still checked, once.
        assert_eq!(
            against(&definition, "GET", "/a", &[("m", "x")]),
            ["context-invalid-parameter"]
        );
        let many: Vec<String> = (0..=MAX_OPERATION_PARAMETERS)
            .map(|n| format!(r#"{{"name": "p{n}", "in": "query"}}"#))
            .collect();
        let text = format!(
            r#"{{"openapi": "3.0.3", "paths": {{"/a": {{"get": {{"parameters": [{}]}}}}}}}}"#,
            many.join(",")
        );
        assert!(Definition::compile(text.as_bytes(), "").is_err());
    }

    #[test]
    fn large_items_and_lists_compile_in_linear_time() {
        // One path item of many members, referred to by many paths.
        let mut text = String::from(r#"{"openapi": "3.0.3", "x": {"get": {}"#);
        for n in 0..50_000 {
            text.push_str(&format!(r#","k{n}": 0"#));
        }
        text.push_str(r#"}, "paths": {"#);
        for n in 0..50_000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(r##""/a{n}": {{"$ref": "#/x"}}"##));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // Lists past the bound reject the definition before they are merged.
        let mut text = String::from(
            r#"{"openapi": "3.0.3", "a": {"name": "a", "in": "query"}, "paths": {"/a": {"parameters": ["#,
        );
        for n in 0..(MAX_PARAMETERS + 1) {
            if n > 0 {
                text.push(',');
            }
            text.push_str(r##"{"$ref": "#/a"}"##);
        }
        text.push_str(r#"], "get": {}}}}"#);
        assert!(Definition::compile(text.as_bytes(), "").is_err());
        // Templates of too many segments are refused.
        let long: String = (0..=MAX_SEGMENTS).map(|n| format!("/{{s{n}}}")).collect();
        let text = format!(r#"{{"openapi": "3.0.3", "paths": {{"{long}": {{}}}}}}"#);
        assert!(Definition::compile(text.as_bytes(), "").is_err());
    }

    #[test]
    fn keywords_of_the_wrong_type_are_reported() {
        let text = br#"{"openapi": "3.1.0", "paths": {"/a": {"get": {"parameters": [
            {"name": "m", "in": "query", "required": "true", "schema": {"maximum": "5", "maxLength": 1.5, "propertyNames": {}}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let notes = definition.diagnostics().join("\n");
        for expected in ["`maximum`", "`maxLength`", "`propertyNames`", "`required`"] {
            assert!(notes.contains(expected), "{expected}: {notes}");
        }
    }

    #[test]
    fn const_and_enum_both_hold_and_unchecked_ones_are_reported() {
        let both = one(
            r#"{"type": "string", "enum": ["a", "b"], "const": "a"}"#,
            "",
        );
        assert!(fits(&both, &[("v", "a")]));
        assert!(!fits(&both, &[("v", "b")]));
        let text = br##"{"openapi": "3.1.0", "components": {"schemas": {"s": {"type": "string"}}}, "paths": {
            "/a": {"get": {"parameters": [
                {"name": "x", "in": "query", "schema": {"const": null}},
                {"name": "y", "in": "query", "schema": {"$ref": "#/components/schemas/s", "maxLength": 3}}]},
                "post": {"requestBody": {"content": {}}}}}}"##;
        let definition = Definition::compile(text, "").expect("valid");
        let notes = definition.diagnostics().join("\n");
        assert!(notes.contains("`const` is not"), "{notes}");
        assert!(notes.contains("beside it"), "{notes}");
    }

    #[test]
    fn templates_inside_segments_bind_and_choose() {
        let text = br#"{"openapi": "3.0.3", "paths": {
            "/f/{name}.json": {"get": {"parameters": [{"name": "name", "in": "path", "schema": {"type": "string", "maxLength": 3}}]}},
            "/f/{other}.xml": {"post": {"parameters": [{"name": "other", "in": "path", "schema": {"type": "string"}}]}}}}"#;
        let definition = Definition::compile(text, "").expect("valid");
        let seen = |method: &'static str, path: &'static str| Seen {
            method: method.as_bytes(),
            path: path.as_bytes(),
            query: &[],
            headers: &[],
            cookies: &[],
            body: &[],
            body_truncated: false,
        };
        assert!(definition
            .check(&seen("GET", "/f/abc.json"), Unknown::Block)
            .is_empty());
        assert!(definition
            .check(&seen("POST", "/f/x.xml"), Unknown::Block)
            .is_empty());
        assert_eq!(
            definition.check(&seen("GET", "/f/abcd.json"), Unknown::Block)[0].signal,
            "context-invalid-parameter"
        );
        assert_eq!(
            definition.check(&seen("GET", "/f/x.txt"), Unknown::Block)[0].signal,
            "context-unknown-path"
        );
        assert_eq!(
            definition.check(&seen("GET", "/f/.json"), Unknown::Block)[0].signal,
            "context-unknown-path"
        );
    }

    #[test]
    fn styles_of_single_values_and_header_lists() {
        let labelled = br#"{"openapi": "3.0.3", "paths": {"/u/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "style": "label", "schema": {"type": "integer"}}]}}}}"#;
        let definition = Definition::compile(labelled, "").expect("valid");
        assert!(definition.diagnostics().iter().any(|d| d.contains("label")));
        let seen = Seen {
            method: b"GET",
            path: b"/u/.5",
            query: &[],
            headers: &[],
            cookies: &[],
            body: &[],
            body_truncated: false,
        };
        assert!(definition.check(&seen, Unknown::Block).is_empty());
        let listed = br#"{"openapi": "3.0.3", "paths": {"/h": {"get": {"parameters": [{"name": "X-Ids", "in": "header", "schema": {"type": "array", "items": {"type": "integer"}}}]}}}}"#;
        let definition = Definition::compile(listed, "").expect("valid");
        let headers = pairs(&[("x-ids", "1, 2,3")]);
        let seen = Seen {
            method: b"GET",
            path: b"/h",
            query: &[],
            headers: &headers,
            cookies: &[],
            body: &[],
            body_truncated: false,
        };
        assert!(definition.check(&seen, Unknown::Block).is_empty());
    }

    #[test]
    fn integers_exactly_and_untyped_numbers() {
        let top = one(r#"{"type": "integer", "maximum": 9223372036854775807}"#, "");
        assert!(fits(&top, &[("v", "9223372036854775807")]));
        assert!(!fits(&top, &[("v", "9223372036854775808")]));
        let tens = one(r#"{"type": "integer", "multipleOf": 10}"#, "");
        assert!(fits(&tens, &[("v", "10000000000")]));
        assert!(!fits(&tens, &[("v", "10000000001")]));
        let twos = one(r#"{"type": "integer", "multipleOf": 2}"#, "");
        assert!(!fits(&twos, &[("v", "100000000000000000001")]));
        let listed = one(r#"{"type": "integer", "enum": [9007199254740993]}"#, "");
        assert!(!fits(&listed, &[("v", "9007199254740992")]));
        assert!(fits(&listed, &[("v", "9007199254740993")]));
        let untyped = one(r#"{"minimum": 5, "format": "int32"}"#, "");
        assert!(!fits(&untyped, &[("v", "1")]));
        assert!(fits(&untyped, &[("v", "7")]));
        assert!(fits(&untyped, &[("v", "text")]));
    }

    #[test]
    fn references_do_not_multiply_memory_or_time() {
        // One large enum referred to many times is compiled once.
        let choices: Vec<String> = (0..20_000).map(|n| format!("\"v{n}\"")).collect();
        let mut text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"parameters": {{"p": {{"name": "v", "in": "query", "schema": {{"type": "string", "enum": [{}]}}}}}}}}, "paths": {{"##,
            choices.join(",")
        );
        for n in 0..4000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r##""/q{n}": {{"get": {{"parameters": [{{"$ref": "#/components/parameters/p"}}]}}, "post": {{"parameters": [{{"$ref": "#/components/parameters/p"}}]}}}}"##
            ));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let shapes: HashSet<*const Shape> = definition
            .routes
            .iter()
            .flat_map(|route| route.operations.iter().flat_map(|ops| ops.iter()))
            .flat_map(|(_, operation)| operation.parameters.iter().flatten())
            .filter_map(|p| p.shape.as_ref().map(Arc::as_ptr))
            .collect();
        assert_eq!(shapes.len(), 1);
        // Distinct parameters referring to one large schema share it too.
        let mut text = format!(
            r##"{{"openapi": "3.0.3", "components": {{"schemas": {{"big": {{"type": "string", "enum": [{}]}}}}}}, "paths": {{"##,
            choices.join(",")
        );
        for n in 0..2000 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r##""/s{n}": {{"get": {{"parameters": [{{"name": "v{n}", "in": "query", "schema": {{"$ref": "#/components/schemas/big"}}}}]}}}}"##
            ));
        }
        text.push_str("}}");
        let start = std::time::Instant::now();
        let definition = Definition::compile(text.as_bytes(), "").expect("valid");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let shapes: HashSet<*const Shape> = definition
            .routes
            .iter()
            .flat_map(|route| route.operations.iter().flat_map(|ops| ops.iter()))
            .flat_map(|(_, operation)| operation.parameters.iter().flatten())
            .filter_map(|p| p.shape.as_ref().map(Arc::as_ptr))
            .collect();
        assert_eq!(shapes.len(), 1);
        // Diagnostics are bounded.
        let mut text = String::from(r#"{"openapi": "3.0.3", "paths": {"#);
        for n in 0..500 {
            if n > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                r#""/d{n}": {{"get": {{"parameters": [{{"name": "x", "in": "query"}}]}}}}"#
            ));
        }
        text.push_str("}}");
        let noisy = Definition::compile(text.as_bytes(), "").expect("valid");
        assert_eq!(noisy.diagnostics().len(), MAX_DIAGNOSTICS + 1);
        assert!(noisy
            .diagnostics()
            .last()
            .is_some_and(|d| d.contains("more")));
    }
}
