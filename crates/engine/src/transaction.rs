//! Runs a rule set against one request.
//!
//! Where the reference implementations are known to differ, or where the
//! behaviour here is recalled rather than checked against their sources, the
//! choice made is the one that inspects more and blocks sooner; each such
//! place says so. The regression and differential tests are what will settle
//! them.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::rc::Rc;

use crate::operator::to_number;
use regex::bytes::Regex;

use crate::json;
use crate::multipart;
use crate::request::{Request, Response};
use crate::ruleset::{
    AllowScope, CompiledRule, Ctl, Disruptive, EngineMode, Item, Link, Member, RuleRef, RuleSet,
    SetValue, SetVar, Target,
};
use crate::template::{Piece, Template};
use crate::transform::{url_decode, Transform};
use crate::variables::Variable;
use crate::xml;

/// The body error that cutting a body cannot be the cause of.
pub(crate) const AMBIGUOUS_CONTENT_TYPE: &str = "ambiguous Content-Type: more than one reading";

/// A request the engine decided must not reach the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interruption {
    pub rule_id: u64,
    pub phase: u8,
    pub status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: u64,
    pub phase: u8,
    pub message: Vec<u8>,
    pub data: Vec<u8>,
    /// 0 (emergency) to 7 (debug).
    pub severity: Option<u8>,
    /// Whether the rule asks for the match to be logged.
    pub logged: bool,
    pub tags: Vec<String>,
    /// Name and value of the last thing the rule matched, such as
    /// `ARGS:id`; empty for a rule that inspects nothing.
    pub location: String,
    pub evidence: Vec<u8>,
    /// Every value the rule matched, in the rule and in its chained links,
    /// each once: a rule scores every value it matched, not only the last.
    pub locations: Vec<String>,
    /// The status the rule denies with, whether or not the engine mode let
    /// it. This is how observe mode knows what block mode would have done.
    /// `None` after a rule has switched this request to detection only.
    pub denies: Option<u16>,
    /// The rule carries `allow`: in block mode, evaluation stops here for
    /// the rest of the phase or of the request.
    pub allows: Option<Allowed>,
}

/// How far an `allow` reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowed {
    Phase,
    Request,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub interruption: Option<Interruption>,
    /// Every rule that matched, in evaluation order.
    pub matches: Vec<RuleMatch>,
    /// The request has a body in a format the engine does not parse yet, so
    /// rules saw it only as raw bytes and not as arguments. Reported so that
    /// "no rule matched" is not mistaken for "the body was inspected".
    pub body_not_parsed: bool,
    /// The body is declared in a format the engine parses, and is not valid
    /// in that format. Nothing of it was inspected as arguments.
    pub body_error: Option<String>,
    /// The request has more arguments than the limit; only the first ones
    /// were inspected.
    pub arguments_over_limit: bool,
    /// The mode evaluation ended in. It differs from the configured mode when
    /// a rule changed it for this request.
    pub mode: Option<EngineMode>,
    /// The body had no type the engine parses and was read as a form because
    /// a rule asked for it. Its real format, whatever the backend takes it
    /// for, was not parsed.
    pub body_read_as_form: bool,
    /// Asked to be read as a form, the body was a JSON object or array and
    /// was read as JSON instead.
    pub body_read_as_json: bool,
    /// A rule switched this request to detection only.
    pub detection_only_by_rule: bool,
}

/// Arguments inspected per request unless the caller says otherwise. Work per
/// request grows with this number, so it must be bounded.
pub const DEFAULT_MAX_ARGUMENTS: usize = 1000;

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// One value a rule looks at, with where it came from.
/// Values longer than this are transformed afresh every time: caching them
/// would hold too much for too little.
const MAX_CACHED_VALUE: usize = 64 << 10;
/// Values shorter than this are transformed afresh too: hashing and looking
/// them up costs more than transforming them.
const MIN_CACHED_VALUE: usize = 48;
/// Bytes one request may keep in each of the two caches, counting a fixed
/// overhead per entry as well as the bytes themselves. Past it, values are
/// transformed or selected afresh, as without the caches.
const MAX_CACHED_BYTES: usize = 4 << 20;
/// What one cache entry costs beyond its bytes (allocations, map slot),
/// rounded up.
const ENTRY_OVERHEAD: usize = 160;
/// Entries one request may keep in the transformation cache.
const MAX_CACHED_ENTRIES: usize = 8192;

/// What a chain of transformations made of a value, kept for the rest of
/// the request. Most rules of a rule set apply one of a few chains to the
/// same values; this is where the time went.
/// Hashes a variable and a member name. Both come from the rule files, not
/// from requests, so there is no one to choose collisions and a keyed hash
/// would only cost time.
#[derive(Default)]
struct NameHasher(u64);

impl Hasher for NameHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(byte)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
    }
}

/// Values by variable and member name.
type Selected<'a> =
    HashMap<(Variable, Option<&'a str>), Rc<[Entry]>, BuildHasherDefault<NameHasher>>;

/// A value, the chain applied to it, and the result.
type Cached = (Vec<u8>, Vec<Transform>, Rc<Vec<u8>>);

#[derive(Default)]
struct TransformCache {
    /// Per process, random: the keys are request data.
    hasher: RandomState,
    entries: HashMap<u64, Vec<Cached>>,
    bytes: usize,
    count: usize,
}

impl TransformCache {
    /// `digest` is the value's hash, kept with the value (see [`Entry`]).
    fn apply(
        &mut self,
        value: &[u8],
        digest: &std::cell::Cell<Option<u64>>,
        chain: &[Transform],
    ) -> Rc<Vec<u8>> {
        let fresh = || {
            let mut current = value.to_vec();
            for transform in chain {
                current = transform.apply(&current);
            }
            current
        };
        if value.len() > MAX_CACHED_VALUE || value.len() < MIN_CACHED_VALUE {
            return Rc::new(fresh());
        }
        let value_hash = match digest.get() {
            Some(known) => known,
            None => {
                let computed = self.hasher.hash_one(value);
                digest.set(Some(computed));
                computed
            }
        };
        let key = self.hasher.hash_one((value_hash, chain));
        // A hash is never taken for equality: the value and the chain are
        // compared in full.
        if let Some(found) = self.entries.get(&key).and_then(|bucket| {
            bucket
                .iter()
                .find(|(input, steps, _)| input.as_slice() == value && steps.as_slice() == chain)
        }) {
            return Rc::clone(&found.2);
        }
        let output = Rc::new(fresh());
        let cost = value.len() + output.len() + chain.len() + ENTRY_OVERHEAD;
        if self.bytes + cost <= MAX_CACHED_BYTES && self.count < MAX_CACHED_ENTRIES {
            self.bytes += cost;
            self.count += 1;
            self.entries.entry(key).or_default().push((
                value.to_vec(),
                chain.to_vec(),
                Rc::clone(&output),
            ));
        }
        output
    }
}

#[derive(Debug, Clone)]
struct Entry {
    var: Variable,
    key: Option<Vec<u8>>,
    value: Vec<u8>,
    /// The value's hash for the transformation cache, worked out the first
    /// time a rule needs it and kept with the value: rules that read the
    /// same value then do not hash it again.
    digest: std::cell::Cell<Option<u64>>,
    /// What each chain of transformations made of the value, by chain
    /// number, for the rules that read the same value after the first one:
    /// most of a rule set applies a few chains to the same values.
    transformed: std::cell::RefCell<Vec<(usize, Rc<Vec<u8>>)>>,
}

impl Entry {
    fn name(&self) -> String {
        match &self.key {
            Some(key) => format!("{}:{}", self.var.name(), String::from_utf8_lossy(key)),
            None => self.var.name().to_string(),
        }
    }
}

/// The query's arguments, decoded, and the cookies, as sent.
pub(crate) type QueryAndCookies<'a> = (&'a [(Vec<u8>, Vec<u8>)], &'a [(Vec<u8>, Vec<u8>)]);

/// What the caller sets for one evaluation.
pub(crate) struct Run<'a> {
    pub(crate) max_arguments: usize,
    /// `TX` variables that exist before the first rule runs.
    pub(crate) variables: &'a [(String, Vec<u8>)],
    /// Inclusive id ranges of rules that do not run.
    pub(crate) excluded_rules: &'a [(u64, u64)],
    /// Values rules leave alone, as if removed by `ctl` before the first rule.
    pub(crate) excluded_targets: &'a [crate::waf::TargetExclusion],
    /// Values the semantic layer does not block on, by kind.
    pub(crate) semantic_exclusions: &'a [crate::waf::SemanticExclusion],
    /// Categories whose rules do not run because the semantic layer decides
    /// them. Unlike `excluded_rules`, this releases no semantic finding.
    pub(crate) unloaded: &'a [crate::category::Category],
}

impl Default for Run<'_> {
    fn default() -> Self {
        Self {
            max_arguments: DEFAULT_MAX_ARGUMENTS,
            variables: &[],
            excluded_rules: &[],
            excluded_targets: &[],
            semantic_exclusions: &[],
            unloaded: &[],
        }
    }
}

/// What became of the request body and of the argument limit.
#[derive(Default)]
struct BodyState {
    not_parsed: bool,
    read_as_form: bool,
    /// Asked to be read as a form, the body was a JSON document and was
    /// read as one.
    read_as_json: bool,
    error: Option<String>,
    over_limit: bool,
}

enum PhaseEnd {
    Continue,
    /// `allow:request`: the request goes through; the response is still
    /// inspected.
    SkipRequestPhases,
    /// Stop evaluating; the request goes through.
    Stop,
    Interrupted(Interruption),
}

struct Transaction<'a> {
    rules: &'a RuleSet,
    request: &'a Request,
    /// Set once the backend has answered.
    response: Option<&'a Response>,
    path: &'a [u8],
    query: &'a [u8],
    request_line: Vec<u8>,
    args_get: Pairs,
    args_post: Pairs,
    /// The body parser that ran, as rules name it; empty if none did.
    processor: &'static str,
    xml: Option<xml::Document>,
    /// A structured parser (JSON, XML, multipart) read the body.
    structured: bool,
    /// The file parts and part headers of a multipart body.
    form: multipart::Form,
    cookies: Pairs,
    tx: BTreeMap<String, Vec<u8>>,
    engine: EngineMode,
    removed: Vec<&'a RuleRef>,
    /// Transformation results, for the rest of the request.
    transformed: TransformCache,
    /// The values a variable, or one named member of it, holds, within one
    /// phase, for the variables no rule changes during a phase. Many rules
    /// read the same ones (`REQUEST_HEADERS:User-Agent`, `ARGS`).
    selected: Selected<'a>,
    /// What `selected` holds, counted like the transformation cache.
    selected_bytes: usize,
    /// What values keep of their transformed forms this phase: each result
    /// and a fixed overhead. Values that are not kept in `selected` count too
    /// though they are dropped soon after, so this over-counts; past the
    /// budget a value only stops keeping results. Reset with `selected`.
    chained_bytes: usize,
    removed_targets: Vec<(&'a RuleRef, &'a Target)>,
    /// What the caller removed for this request, kept apart from what rules
    /// removed because the transaction owns it.
    policy_targets: Vec<(RuleRef, Target)>,
    /// `policy_targets` by [`folded_hash`] of the member each names.
    policy_index: HashMap<u64, Vec<usize>>,
    /// Whether any of `policy_targets` holds for a rule, by rule id.
    policy_rules: std::cell::RefCell<HashMap<u64, bool>>,
    /// The caller's semantic exclusions, and where each is by the
    /// [`folded_hash`] of what it names.
    semantic_exclusions: &'a [crate::waf::SemanticExclusion],
    semantic_index: HashMap<u64, Vec<usize>>,
    /// Name and value of everything the current rule matched so far.
    matched: Vec<(String, Vec<u8>)>,
    /// `ctl` actions of the links matched so far; applied once the whole rule
    /// has matched.
    pending: Vec<&'a Ctl>,
    /// A rule asked for detection only on this request; later denials are
    /// findings, not verdicts.
    detection_only_by_rule: bool,
    /// Rule ids the caller excluded for this request.
    excluded: &'a [(u64, u64)],
    /// Categories whose rules do not run; see [`Run::unloaded`].
    unloaded: &'a [crate::category::Category],
    /// A rule asked for the body to be read as a form.
    form_body: bool,
    /// The evaluation started in detection only, because the policy observes
    /// or the rule files ask for it. A rule may lower the mode further but
    /// not raise it: observing must not turn into blocking, and either side
    /// may hold blocking back without the other forcing it on.
    held_back: bool,
    /// Arguments the request may have before it counts as over the limit.
    max_arguments: usize,
}

/// How charsets start in which ASCII bytes do not mean what they do in ASCII.
const NOT_ASCII_CHARSETS: &[&str] = &[
    "utf-16", "utf16", "utf-32", "utf32", "utf-7", "utf7", "ucs-2", "ucs2", "ucs-4", "ucs4", "ibm",
    "cp037", "cp500", "cp875", "ebcdic", "iso-2022",
];

fn split_once(bytes: &[u8], separator: u8) -> (&[u8], Option<&[u8]>) {
    match bytes.iter().position(|&b| b == separator) {
        Some(at) => (&bytes[..at], Some(&bytes[at + 1..])),
        None => (bytes, None),
    }
}

/// `a=1&b=2`, URL-decoded. A piece without `=` is a name with an empty value.
///
/// At most `limit` are returned: a body of nothing but separators must not
/// be turned into millions of empty arguments before anyone counts them.
fn arguments(encoded: &[u8], limit: usize) -> Pairs {
    encoded
        .split(|&b| b == b'&')
        .filter(|piece| !piece.is_empty())
        .take(limit)
        .map(|piece| {
            let (name, value) = split_once(piece, b'=');
            (
                url_decode(name, false),
                url_decode(value.unwrap_or_default(), false),
            )
        })
        .collect()
}

fn cookies(headers: &[(Vec<u8>, Vec<u8>)]) -> Pairs {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"cookie"))
        .flat_map(|(_, value)| value.split(|&b| b == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = split_once(piece, b'=');
            // Backends differ on blanks around the name; trimmed, a rule
            // written for `sid` also sees `sid =`.
            (
                name.trim_ascii().to_vec(),
                value.unwrap_or_default().to_vec(),
            )
        })
        .collect()
}

fn applies(reference: &RuleRef, rule: &CompiledRule) -> bool {
    match reference {
        RuleRef::Ids(first, last) => (*first..=*last).contains(&rule.id),
        // Exact comparison. Some implementations treat the tag as a pattern;
        // not checked against their sources.
        RuleRef::Tag(tag) => rule.tags.iter().any(|candidate| candidate == tag),
    }
}

/// Which members of a collection to take.
#[derive(Clone, Copy)]
enum Pick<'a> {
    All,
    Key(&'a str),
    Pattern(&'a Regex),
}

impl<'a> Pick<'a> {
    fn of(member: &'a Option<Member>) -> Self {
        match member {
            None => Pick::All,
            Some(Member::Key(key)) => Pick::Key(key),
            Some(Member::Pattern(pattern)) => Pick::Pattern(pattern),
        }
    }

    fn wants(self, name: &[u8]) -> bool {
        match self {
            Pick::All => true,
            Pick::Key(key) => name.eq_ignore_ascii_case(key.as_bytes()),
            Pick::Pattern(pattern) => pattern.is_match(name),
        }
    }
}

/// FNV-1a over a variable and a member name, ignoring ASCII case as member
/// names are compared. It only narrows the search, and every candidate is
/// confirmed with [`selects`]: a name made to collide costs one more
/// comparison, not a wrong answer.
fn folded_hash(var: Variable, name: &[u8]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in (var as u32)
        .to_le_bytes()
        .into_iter()
        .chain(name.iter().map(u8::to_ascii_lowercase))
    {
        hash = (hash ^ u64::from(byte)).wrapping_mul(PRIME);
    }
    hash
}

fn selects(target: &Target, entry: &Entry) -> bool {
    target.var == entry.var
        && match (&target.member, &entry.key) {
            (None, _) => true,
            (member, Some(name)) => Pick::of(member).wants(name),
            (Some(_), None) => false,
        }
}

impl<'a> Transaction<'a> {
    /// Moves the transaction onto `request`, the same request with its body
    /// left out, and lets go of what was parsed from the body. Only once the
    /// request phases are over, and only when no later rule reads the body
    /// (`RuleSet::reads_request_body_late`): for every other rule nothing
    /// changes. `false`, and nothing done, when `request` is not the same
    /// request.
    fn release_request_body(&mut self, request: &'a Request) -> bool {
        let old = self.request;
        if old.method != request.method
            || old.uri != request.uri
            || old.protocol != request.protocol
            || old.headers != request.headers
            || old.remote_addr != request.remote_addr
            || !request.body.is_empty()
        {
            return false;
        }
        let (path, query) = split_once(&request.uri, b'?');
        self.request = request;
        self.path = path;
        self.query = query.unwrap_or_default();
        self.args_post = Pairs::new();
        self.xml = None;
        self.form = multipart::Form::default();
        self.transformed = TransformCache::default();
        self.selected.clear();
        self.selected_bytes = 0;
        self.chained_bytes = 0;
        self.matched.clear();
        true
    }

    fn new(rules: &'a RuleSet, request: &'a Request, max_arguments: usize) -> (Self, BodyState) {
        let (path, query) = split_once(&request.uri, b'?');
        let query = query.unwrap_or_default();
        // With several Content-Type headers there is no telling which one the
        // backend will believe, so the body is not parsed under any of them.
        let mut types = request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"));
        // The media type alone decides the parser: the part before any `;`,
        // compared whole. A prefix or substring test would let a made-up type
        // select a parser the backend will not use.
        let (content_type, several): (&[u8], bool) = match (types.next(), types.next()) {
            (Some((_, value)), None) => (value, false),
            (None, _) => (b"", false),
            (Some(_), Some(_)) => (b"", true),
        };
        let media_type = split_once(content_type, b';')
            .0
            .trim_ascii()
            .to_ascii_lowercase();
        // A type nobody parses is one thing; a declaration that can be read
        // as two different types is another. The second is how a body gets
        // past as "some unknown format" while the backend picks the reading
        // under which it is a form or a JSON document. Backends cut the value
        // at different places (a comma, a blank, the first `;`), and a proxy
        // may already have joined two headers with a comma, so: a comma
        // anywhere outside a quoted parameter is an error whatever the
        // policy says. A single declaration that is merely not `type/subtype`
        // in plain token characters selects no parser and is left to the
        // policy on unparsed bodies, like any type nobody parses.
        let (mut quoted, mut escaped) = (false, false);
        let listed = content_type.iter().any(|&b| {
            if escaped {
                escaped = false;
            } else if quoted && b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = !quoted;
            }
            b == b',' && !quoted
        });
        // A second type among the parameters reads as that type to a backend
        // that looks for it anywhere in the value. A parameter has a `=`.
        let (mut quoted, mut escaped, mut second_type, mut named, mut slash) =
            (false, false, false, false, false);
        // Not every backend honours quotes, so a type behind a `;` inside them
        // counts too. A `/` before it is a value's own (`start-info="text/xml;..."`).
        let mut quoted_cut = false;
        for &b in split_once(content_type, b';').1.unwrap_or_default() {
            match b {
                _ if escaped => escaped = false,
                b'\\' if quoted => escaped = true,
                b'"' => {
                    quoted = !quoted;
                    quoted_cut = false;
                }
                b';' if quoted => quoted_cut = true,
                b'/' if quoted_cut => second_type = true,
                b';' => {
                    second_type |= slash && !named;
                    (named, slash) = (false, false);
                }
                b'=' => named = true,
                b'/' => slash = true,
                _ => {}
            }
        }
        // A quote left open hides the rest from this reading, not from others.
        second_type |= (slash && !named) || quoted;
        // A charset says how a backend turns these bytes into text. Most keep ASCII
        // as it is and change nothing for a rule, known or not; those that do not,
        // or two of them, are a reading this engine does not share.
        let charsets: Vec<Vec<u8>> = split_once(content_type, b';')
            .1
            .unwrap_or_default()
            .split(|b| *b == b';')
            .filter_map(|part| {
                let (name, value) = split_once(part, b'=');
                name.trim_ascii()
                    .eq_ignore_ascii_case(b"charset")
                    .then(|| value.unwrap_or_default().trim_ascii().to_ascii_lowercase())
            })
            .collect();
        let foreign = charsets.len() > 1
            || charsets.iter().any(|name| {
                let name: Vec<u8> = name.iter().copied().filter(|b| *b != b'"').collect();
                NOT_ASCII_CHARSETS
                    .iter()
                    .any(|start| name.starts_with(start.as_bytes()))
            });
        let ambiguous = several || listed || second_type || foreign;
        let mut args_get = arguments(query, max_arguments.saturating_add(1));
        let room = max_arguments.saturating_add(1) - args_get.len();
        let mut state = BodyState::default();
        let mut xml = None;
        let mut form = multipart::Form::default();
        // The two `x-amz-json` types are the ones the rule set itself asks
        // to have read as JSON.
        let is_json = media_type == b"application/json"
            || media_type == b"text/json"
            || media_type == b"application/x-amz-json-1.0"
            || media_type == b"application/x-amz-json-1.1"
            || (media_type.starts_with(b"application/") && media_type.ends_with(b"+json"));
        let is_xml = media_type == b"text/xml"
            || media_type == b"application/xml"
            || (media_type.starts_with(b"application/") && media_type.ends_with(b"+xml"));
        // Which parser a request gets is decided by its media type alone, so
        // that rules can ask for it even when the body is empty.
        let processor = if media_type == b"application/x-www-form-urlencoded" {
            "URLENCODED"
        } else if media_type == b"multipart/form-data" {
            "MULTIPART"
        } else if is_json {
            "JSON"
        } else if is_xml {
            "XML"
        } else {
            ""
        };
        // Only the beginning of a structured body is not a whole document: what
        // is there is read as far as it goes, so that "inspect the beginning"
        // holds for its fields, and its bytes are still offered to the rules.
        let cut_short = request.body_truncated && processor != "URLENCODED";
        let (mut args_post, total_post) =
            // Nothing kept of an ambiguous body, as with no inspection at all,
            // does not make it any less ambiguous.
            if request.body.is_empty()
                && !(cut_short && !processor.is_empty())
                && !(request.body_truncated && ambiguous)
            {
                (Vec::new(), 0)
            } else if ambiguous {
                state.error = Some(AMBIGUOUS_CONTENT_TYPE.to_string());
                (Vec::new(), 0)
            } else if cut_short && processor.is_empty() {
                state.not_parsed = true;
                (Vec::new(), 0)
            } else if crate::waf::is_compressed(request) {
                // Cut as a form or read as a document, it is noise that can read
                // as anything. What the route says of a body not read still holds.
                if processor.is_empty() {
                    state.not_parsed = true;
                } else {
                    state.error = Some("the body is compressed, and was not read".to_string());
                }
                (Vec::new(), 0)
            } else {
                match processor {
                    "URLENCODED" => {
                        let parsed = arguments(&request.body, room);
                        let total = parsed.len();
                        (parsed, total)
                    }
                    "JSON" => match if cut_short {
                        json::flatten_prefix(&request.body, room)
                    } else {
                        json::flatten(&request.body, room)
                    } {
                        // Names that outgrow the body count as more than was inspected.
                        Ok(flat) if flat.oversized => (flat.pairs, usize::MAX),
                        Ok(flat) => (flat.pairs, flat.count),
                        Err(error) => {
                            state.error = Some(error);
                            (Vec::new(), 0)
                        }
                    },
                    "MULTIPART" => {
                        let parsed = multipart::boundary(content_type)
                            .and_then(|boundary| {
                                if cut_short {
                                    multipart::parse_prefix(&request.body, &boundary)
                                } else {
                                    multipart::parse(&request.body, &boundary)
                                }
                            });
                        match parsed {
                            Ok(mut parsed) => {
                                let fields = std::mem::take(&mut parsed.fields);
                                // A file part costs what a field costs: its
                                // names and headers are values rules look at.
                                let total = fields.len().saturating_add(parsed.files.len());
                                form = parsed;
                                (fields, total)
                            }
                            Err(error) => {
                                state.error = Some(error);
                                (Vec::new(), 0)
                            }
                        }
                    }
                    "XML" => match if cut_short {
                        xml::parse_prefix(&request.body, room)
                    } else {
                        xml::parse(&request.body, room)
                    } {
                        // Attribute values count like arguments: each is a value
                        // every rule that reads attributes will look at.
                        Ok((document, attributes)) => {
                            xml = Some(document);
                            (Vec::new(), attributes)
                        }
                        Err(error) => {
                            state.error = Some(error);
                            (Vec::new(), 0)
                        }
                    },
                    _ => {
                        state.not_parsed = true;
                        (Vec::new(), 0)
                    }
                }
            };
        state.over_limit = args_get.len().saturating_add(total_post) > max_arguments;
        args_get.truncate(max_arguments);
        args_post.truncate(max_arguments - args_get.len());
        let request_line =
            [&request.method[..], &request.uri[..], &request.protocol[..]].join(&b' ');
        let transaction = Self {
            rules,
            request,
            response: None,
            path,
            query,
            request_line,
            args_get,
            args_post,
            processor,
            structured: matches!(processor, "JSON" | "XML" | "MULTIPART")
                && !request.body.is_empty()
                && !cut_short
                && state.error.is_none(),
            xml,
            form,
            cookies: cookies(&request.headers),
            tx: BTreeMap::new(),
            engine: rules.engine,
            removed: Vec::new(),
            removed_targets: Vec::new(),
            policy_targets: Vec::new(),
            policy_index: HashMap::new(),
            policy_rules: std::cell::RefCell::default(),
            semantic_exclusions: &[],
            semantic_index: HashMap::new(),
            transformed: TransformCache::default(),
            selected: HashMap::default(),
            selected_bytes: 0,
            chained_bytes: 0,
            matched: Vec::new(),
            pending: Vec::new(),
            detection_only_by_rule: false,
            excluded: &[],
            unloaded: &[],
            form_body: false,
            held_back: false,
            max_arguments,
        };
        (transaction, state)
    }

    /// Carries out `ctl:requestBodyProcessor=URLENCODED`, between the header
    /// phase and the body phase. Only a body no parser was selected for is
    /// re-read: one that has a type the engine parses was parsed as that
    /// type, and a body whose declaration is ambiguous stays an error.
    fn read_body_as_form(&mut self, state: &mut BodyState) {
        if !self.form_body || !state.not_parsed || !self.processor.is_empty() {
            return;
        }
        let room = self.max_arguments.saturating_add(1) - self.args_get.len();
        // A body of no known type that holds a `{` or `[` anywhere may be
        // JSON to a backend: beacons are sent as text/plain, and parsers
        // skip more in front of a document than the standard allows
        // (comments, other blanks, prefixes). Cut at `&` and `=`, its
        // escapes would hide what they spell. So it is read as JSON, and
        // one that does not parse strictly is malformed, as under
        // application/json. Without a bracket, a body that is a JSON string
        // as it stands (`"1'\tor\t'1'='1"`) is read as one too: its escapes
        // would hide the same way. Anything else is cut as a form, as asked:
        // refusing every body with a quote would refuse ordinary text.
        let bracketed = self.request.body.iter().any(|b| matches!(b, b'{' | b'['));
        let document = bracketed
            || (self.request.body.contains(&b'"')
                && json::flatten(&self.request.body, room).is_ok());
        if document {
            self.processor = "JSON";
            state.not_parsed = false;
            state.read_as_json = true;
            let cut = self.request.body_truncated;
            let read = if cut {
                json::flatten_prefix(&self.request.body, room)
            } else {
                json::flatten(&self.request.body, room)
            };
            match read {
                Ok(flat) => {
                    // Parsed: rules see its values, not the raw body, as
                    // under application/json; a malformed or cut one keeps it.
                    self.structured = !cut;
                    let total = if flat.oversized {
                        usize::MAX
                    } else {
                        flat.count
                    };
                    self.args_post = flat.pairs;
                    if self.args_get.len().saturating_add(total) > self.max_arguments {
                        state.over_limit = true;
                        self.args_post
                            .truncate(self.max_arguments - self.args_get.len());
                    }
                }
                Err(error) => state.error = Some(error),
            }
            return;
        }
        self.args_post = arguments(&self.request.body, room);
        if self.args_get.len() + self.args_post.len() > self.max_arguments {
            state.over_limit = true;
            self.args_post
                .truncate(self.max_arguments - self.args_get.len());
        }
        self.processor = "URLENCODED";
        state.not_parsed = false;
        state.read_as_form = true;
    }

    /// What `target` selects, from the cache when its variable cannot change
    /// within the phase. `TX` and the `MATCHED_*` variables change from rule
    /// to rule and are read afresh every time; the others can change only
    /// between phases, when the cache is emptied.
    fn selected_values(&mut self, target: &'a Target) -> Rc<[Entry]> {
        let changing = matches!(
            target.var,
            Variable::Tx
                | Variable::MatchedVar
                | Variable::MatchedVarName
                | Variable::MatchedVars
                | Variable::MatchedVarsNames
        );
        let key = match &target.member {
            None => (target.var, None),
            Some(Member::Key(name)) => (target.var, Some(name.as_str())),
            // A pattern is its own rule's; nothing would share it.
            Some(Member::Pattern(_)) => {
                return Rc::from(self.values(target.var, Pick::of(&target.member)))
            }
        };
        if changing {
            return Rc::from(self.values(target.var, Pick::of(&target.member)));
        }
        if let Some(found) = self.selected.get(&key) {
            return Rc::clone(found);
        }
        let found: Rc<[Entry]> = Rc::from(self.values(target.var, Pick::of(&target.member)));
        let cost: usize = found
            .iter()
            .map(|entry| {
                entry.value.len() + entry.key.as_ref().map_or(0, Vec::len) + ENTRY_OVERHEAD
            })
            .sum();
        if self.selected_bytes + cost <= MAX_CACHED_BYTES {
            self.selected_bytes += cost;
            self.selected.insert(key, Rc::clone(&found));
        }
        found
    }

    /// The values of `var`, or of the members `pick` selects if it is a collection.
    fn values(&self, var: Variable, pick: Pick<'_>) -> Vec<Entry> {
        let wanted = |name: &[u8]| pick.wants(name);
        let pairs = |list: &Pairs, names: bool| -> Vec<Entry> {
            list.iter()
                .filter(|(name, _)| wanted(name))
                .map(|(name, value)| Entry {
                    var,
                    key: Some(name.clone()),
                    value: if names { name.clone() } else { value.clone() },
                    digest: std::cell::Cell::new(None),
                    transformed: std::cell::RefCell::default(),
                })
                .collect()
        };
        let both = |names: bool| {
            let mut all = pairs(&self.args_get, names);
            all.extend(pairs(&self.args_post, names));
            all
        };
        let one = |value: Vec<u8>| {
            vec![Entry {
                var,
                key: None,
                value,
                digest: std::cell::Cell::new(None),
                transformed: std::cell::RefCell::default(),
            }]
        };
        let request = self.request;
        let response = self.response;
        match var {
            Variable::Args => both(false),
            Variable::ArgsNames => both(true),
            Variable::ArgsGet => pairs(&self.args_get, false),
            Variable::ArgsGetNames => pairs(&self.args_get, true),
            Variable::ArgsPost => pairs(&self.args_post, false),
            Variable::ArgsPostNames => pairs(&self.args_post, true),
            Variable::ArgsCombinedSize => {
                let size: usize = self
                    .args_get
                    .iter()
                    .chain(&self.args_post)
                    .map(|(name, value)| name.len() + value.len())
                    .sum();
                one(size.to_string().into_bytes())
            }
            Variable::RequestHeaders => pairs(&request.headers, false),
            Variable::RequestHeadersNames => pairs(&request.headers, true),
            Variable::RequestCookies => pairs(&self.cookies, false),
            Variable::RequestCookiesNames => pairs(&self.cookies, true),
            Variable::RequestMethod => one(request.method.clone()),
            Variable::RequestProtocol => one(request.protocol.clone()),
            Variable::RequestLine => one(self.request_line.clone()),
            // Both are the target as received; nothing is normalised here.
            Variable::RequestUri | Variable::RequestUriRaw => one(request.uri.clone()),
            // The path as a backend resolves it: URL-decoded once. Rules that
            // test it without a decoding step of their own rely on that.
            Variable::RequestFilename => one(url_decode(self.path, false)),
            // Present even when no parser was selected, as an empty value:
            // the rule set tests it with a negated pattern to find exactly
            // those bodies, and a negated test needs a value to look at
            // (behaviour of the reference implementation as the rule set
            // relies on it; not checked against its source).
            Variable::ReqbodyProcessor => one(self.processor.as_bytes().to_vec()),
            Variable::RequestBasename => {
                let path = url_decode(self.path, false);
                let start = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
                one(path[start..].to_vec())
            }
            Variable::QueryString => one(self.query.to_vec()),
            // The raw body is offered only when no structured parser read it.
            // A rule written for form data would otherwise run against the
            // markup of a JSON or XML document: its element names and
            // punctuation, which are not values.
            Variable::RequestBody => {
                if self.structured {
                    Vec::new()
                } else {
                    one(request.body.clone())
                }
            }
            Variable::RequestBodyLength => one(request.body.len().to_string().into_bytes()),
            Variable::ResponseBody => response.map(|r| one(r.body.clone())).unwrap_or_default(),
            Variable::ResponseStatus => response
                .map(|r| one(r.status.to_string().into_bytes()))
                .unwrap_or_default(),
            Variable::ResponseProtocol => response
                .map(|r| one(r.protocol.clone()))
                .unwrap_or_default(),
            Variable::ResponseHeaders => response
                .map(|r| pairs(&r.headers, false))
                .unwrap_or_default(),
            Variable::ResponseHeadersNames => response
                .map(|r| pairs(&r.headers, true))
                .unwrap_or_default(),
            Variable::ResponseContentType | Variable::ResponseContentLength => {
                let wanted: &[u8] = if var == Variable::ResponseContentType {
                    b"content-type"
                } else {
                    b"content-length"
                };
                response
                    .and_then(|r| {
                        r.headers
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                    })
                    .map(|(_, value)| one(value.clone()))
                    .unwrap_or_default()
            }
            Variable::RemoteAddr => request
                .remote_addr
                .map(|address| one(address.to_string().into_bytes()))
                .unwrap_or_default(),
            Variable::Files => pairs(&self.form.files, false),
            Variable::FilesNames => pairs(&self.form.files, true),
            Variable::MultipartPartHeaders => pairs(&self.form.part_headers, false),
            Variable::FilesCombinedSize => one(self.form.files_size.to_string().into_bytes()),
            // The two XPath expressions rules use: all text, all attributes.
            Variable::Xml => match (&self.xml, pick) {
                (Some(document), Pick::Key("/*")) => vec![Entry {
                    var,
                    key: Some(b"/*".to_vec()),
                    value: document.text.clone(),
                    digest: std::cell::Cell::new(None),
                    transformed: std::cell::RefCell::default(),
                }],
                (Some(document), Pick::Key("//@*")) => document
                    .attributes
                    .iter()
                    .map(|(_, value)| Entry {
                        var,
                        key: Some(b"//@*".to_vec()),
                        value: value.clone(),
                        digest: std::cell::Cell::new(None),
                        transformed: std::cell::RefCell::default(),
                    })
                    .collect(),
                _ => Vec::new(),
            },
            // Most rules read one named `TX` member; names are stored and
            // asked for in lower case, so that is one lookup, not a scan.
            Variable::Tx => match pick {
                Pick::Key(key) => self
                    .tx
                    .get_key_value(key)
                    .map(|(name, value)| Entry {
                        var,
                        key: Some(name.clone().into_bytes()),
                        value: value.clone(),
                        digest: std::cell::Cell::new(None),
                        transformed: std::cell::RefCell::default(),
                    })
                    .into_iter()
                    .collect(),
                _ => self
                    .tx
                    .iter()
                    .filter(|(name, _)| wanted(name.as_bytes()))
                    .map(|(name, value)| Entry {
                        var,
                        key: Some(name.clone().into_bytes()),
                        value: value.clone(),
                        digest: std::cell::Cell::new(None),
                        transformed: std::cell::RefCell::default(),
                    })
                    .collect(),
            },
            Variable::MatchedVar => self
                .matched
                .last()
                .map(|(_, value)| one(value.clone()))
                .unwrap_or_default(),
            Variable::MatchedVarName => self
                .matched
                .last()
                .map(|(name, _)| one(name.clone().into_bytes()))
                .unwrap_or_default(),
            Variable::MatchedVars | Variable::MatchedVarsNames => self
                .matched
                .iter()
                .filter(|(name, _)| wanted(name.as_bytes()))
                .map(|(name, value)| Entry {
                    var,
                    key: Some(name.clone().into_bytes()),
                    value: if var == Variable::MatchedVars {
                        value.clone()
                    } else {
                        name.clone().into_bytes()
                    },
                    digest: std::cell::Cell::new(None),
                    transformed: std::cell::RefCell::default(),
                })
                .collect(),
        }
    }

    /// Expands the macros of `template`. A variable with no value expands to
    /// nothing, as in the reference implementations.
    fn expand(&self, template: &Template, rule_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for piece in template.pieces() {
            match piece {
                Piece::Literal(bytes) => out.extend_from_slice(bytes),
                Piece::RuleId => out.extend_from_slice(rule_id.to_string().as_bytes()),
                Piece::Variable { var, key } => {
                    let pick = key.as_deref().map_or(Pick::All, Pick::Key);
                    if let Some(entry) = self.values(*var, pick).first() {
                        out.extend_from_slice(&entry.value);
                    }
                }
            }
        }
        out
    }

    fn excluded(&self, rule: &CompiledRule, link: &Link, by_policy: bool, entry: &Entry) -> bool {
        link.excludes.iter().any(|target| selects(target, entry))
            || self
                .removed_targets
                .iter()
                .any(|(reference, target)| applies(reference, rule) && selects(target, entry))
            || (by_policy && self.excluded_by_policy(rule, entry))
    }

    /// Whether any of the caller's exclusions holds for `rule`, worked out
    /// once per rule and request. Most rules have none, and their values
    /// are then not looked up at all.
    fn policy_applies(&self, rule: &CompiledRule) -> bool {
        if self.policy_targets.is_empty() {
            return false;
        }
        *self
            .policy_rules
            .borrow_mut()
            .entry(rule.id)
            .or_insert_with(|| {
                self.policy_targets
                    .iter()
                    .any(|(reference, _)| applies(reference, rule))
            })
    }

    /// The caller's exclusions are looked up by the member they name rather
    /// than tried in turn: a route may have a thousand, held against a
    /// thousand arguments.
    fn excluded_by_policy(&self, rule: &CompiledRule, entry: &Entry) -> bool {
        let Some(key) = &entry.key else {
            return false;
        };
        self.policy_index
            .get(&folded_hash(entry.var, key))
            .is_some_and(|candidates| {
                candidates.iter().any(|&at| {
                    let (reference, target) = &self.policy_targets[at];
                    applies(reference, rule) && selects(target, entry)
                })
            })
    }

    fn set_variable(&mut self, setvar: &SetVar, rule_id: u64) {
        let name =
            String::from_utf8_lossy(&self.expand(&setvar.name, rule_id)).to_ascii_lowercase();
        let current = self.tx.get(&name).map_or(0, |value| to_number(value));
        let value = match &setvar.value {
            SetValue::Unset => {
                self.tx.remove(&name);
                return;
            }
            SetValue::Set(template) => self.expand(template, rule_id),
            SetValue::Add(template) => current
                .saturating_add(to_number(&self.expand(template, rule_id)))
                .to_string()
                .into_bytes(),
            SetValue::Subtract(template) => current
                .saturating_sub(to_number(&self.expand(template, rule_id)))
                .to_string()
                .into_bytes(),
        };
        self.tx.insert(name, value);
    }

    /// What a link does when it matches. Variables are set at once, so that
    /// later links of the chain can read them. `ctl` waits for the whole rule:
    /// it removes rules or switches the engine off, and half a chain matching
    /// must not be enough to inspect less (the reference implementations are
    /// recalled to differ on this; this is the choice that inspects more).
    fn link_matched(&mut self, rule: &CompiledRule, link: &'a Link) {
        for setvar in &link.setvars {
            self.set_variable(setvar, rule.id);
        }
        // Once per rule, however many values matched: the same action
        // repeated has no further effect and only costs time afterwards.
        for ctl in &link.ctls {
            if !self.pending.iter().any(|queued| std::ptr::eq(*queued, ctl)) {
                self.pending.push(ctl);
            }
        }
    }

    fn apply_pending(&mut self) {
        for ctl in std::mem::take(&mut self.pending) {
            match ctl {
                Ctl::RuleEngine(mode) => {
                    self.engine = match mode {
                        EngineMode::On if self.held_back => EngineMode::DetectionOnly,
                        other => *other,
                    };
                    self.detection_only_by_rule = *mode == EngineMode::DetectionOnly;
                }
                Ctl::RemoveRules(reference) => self.removed.push(reference),
                Ctl::RemoveTarget(reference, target) => {
                    self.removed_targets.push((reference, target));
                }
                Ctl::FormBody => self.form_body = true,
                Ctl::Nothing => {}
            }
        }
    }

    /// `entry` after `link`'s chain of transformations: kept with the entry
    /// by chain number, so the next rule with the same chain takes it as it
    /// is; else from the transformation cache, or worked out.
    fn chain_result(&mut self, entry: &Entry, link: &Link) -> Rc<Vec<u8>> {
        let Some(chain) = link.chain else {
            return self
                .transformed
                .apply(&entry.value, &entry.digest, &link.transforms);
        };
        let kept = entry
            .transformed
            .borrow()
            .iter()
            .find(|(number, _)| *number == chain)
            .map(|(_, result)| Rc::clone(result));
        if let Some(result) = kept {
            return result;
        }
        let result = self
            .transformed
            .apply(&entry.value, &entry.digest, &link.transforms);
        // Long values keep nothing, as in the transformation cache: holding
        // their results would hold too much for too little.
        let cost = result.len() + ENTRY_OVERHEAD;
        if entry.value.len() <= MAX_CACHED_VALUE && self.chained_bytes + cost <= MAX_CACHED_BYTES {
            self.chained_bytes += cost;
            entry
                .transformed
                .borrow_mut()
                .push((chain, Rc::clone(&result)));
        }
        result
    }

    fn link_matches(&mut self, rule: &CompiledRule, link: &'a Link) -> bool {
        let Some(operator) = &link.operator else {
            self.link_matched(rule, link);
            return true;
        };
        let mut groups: Vec<Rc<[Entry]>> = Vec::new();
        let by_policy = self.policy_applies(rule);
        for target in &link.targets {
            let all = self.selected_values(target);
            let found: Rc<[Entry]> = if all
                .iter()
                .any(|entry| self.excluded(rule, link, by_policy, entry))
            {
                all.iter()
                    .filter(|entry| !self.excluded(rule, link, by_policy, entry))
                    .cloned()
                    .collect()
            } else {
                all
            };
            if target.count {
                groups.push(Rc::from(vec![Entry {
                    var: target.var,
                    key: match &target.member {
                        Some(Member::Key(key)) => Some(key.clone().into_bytes()),
                        _ => None,
                    },
                    value: found.len().to_string().into_bytes(),
                    digest: std::cell::Cell::new(None),
                    transformed: std::cell::RefCell::default(),
                }]));
            } else {
                groups.push(found);
            }
        }

        let mut any = false;
        for entry in groups.iter().flat_map(|group| group.iter()) {
            // Without `multiMatch` only the fully transformed value is tested;
            // with it, the original and every intermediate form that differs.
            let mut forms: Vec<Rc<Vec<u8>>> = Vec::new();
            if link.multi_match {
                let mut current = entry.value.clone();
                for transform in &link.transforms {
                    let next = transform.apply(&current);
                    if next != current {
                        forms.push(Rc::new(std::mem::replace(&mut current, next)));
                    } else {
                        current = next;
                    }
                }
                forms.push(Rc::new(current));
            } else {
                forms.push(self.chain_result(entry, link));
            }

            let hit = forms.into_iter().find(|form| {
                operator.matches(form, &mut |template| self.expand(template, rule.id))
            });
            if let Some(value) = hit {
                any = true;
                if link.capture {
                    // Slots the pattern has no group for are cleared, so a
                    // later rule cannot read what an earlier rule captured.
                    let captured = operator.captures(&value);
                    for slot in 0..10 {
                        match captured.get(slot) {
                            Some(group) => self.tx.insert(slot.to_string(), group.clone()),
                            None => self.tx.remove(&slot.to_string()),
                        };
                    }
                }
                self.matched
                    .push((entry.name(), Rc::unwrap_or_clone(value)));
                // Once per matching value, so a score rises with every
                // argument that carries an attack (recalled behaviour of the
                // reference implementations; it errs towards blocking).
                self.link_matched(rule, link);
            }
        }
        any
    }

    fn run_phase(&mut self, phase: u8, matches: &mut Vec<RuleMatch>) -> PhaseEnd {
        // Between phases the request can change under the rules: a rule in
        // the header phase may have had the body read as a form, and the
        // response arrives before phase 3. Values are selected afresh for
        // each phase.
        self.selected.clear();
        self.selected_bytes = 0;
        self.chained_bytes = 0;
        let rules = self.rules;
        let mut skip = 0u32;
        let mut skip_to: Option<&str> = None;
        for item in &rules.items {
            let rule = match item {
                Item::Marker(label) => {
                    if skip_to == Some(label.as_str()) {
                        skip_to = None;
                    }
                    continue;
                }
                Item::Unsupported { phase: other } if *other != phase => continue,
                Item::Rule(index) if rules.rules[*index].phase != phase => continue,
                Item::Unsupported { .. } => None,
                Item::Rule(index) => Some(&rules.rules[*index]),
            };
            if skip_to.is_some() {
                continue;
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let Some(rule) = rule else { continue };
            if rule.removed
                || self
                    .excluded
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(&rule.id))
                || self
                    .unloaded
                    .iter()
                    .any(|category| category.covers(rule.id))
                || self
                    .removed
                    .iter()
                    .any(|reference| applies(reference, rule))
            {
                continue;
            }

            self.matched.clear();
            self.pending.clear();
            if !rule.links.iter().all(|link| self.link_matches(rule, link)) {
                continue;
            }
            self.apply_pending();
            matches.push(RuleMatch {
                rule_id: rule.id,
                phase,
                message: rule
                    .msg
                    .as_ref()
                    .map(|t| self.expand(t, rule.id))
                    .unwrap_or_default(),
                data: rule
                    .logdata
                    .as_ref()
                    .map(|t| self.expand(t, rule.id))
                    .unwrap_or_default(),
                severity: rule.severity,
                logged: rule.log,
                tags: rule.tags.clone(),
                location: self
                    .matched
                    .last()
                    .map(|(name, _)| name.clone())
                    .unwrap_or_default(),
                evidence: self
                    .matched
                    .last()
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default(),
                locations: {
                    let mut seen = std::collections::HashSet::new();
                    self.matched
                        .iter()
                        .filter(|(name, _)| seen.insert(name.as_str()))
                        .map(|(name, _)| name.clone())
                        .collect()
                },
                denies: (rule.disruptive == Disruptive::Deny && !self.detection_only_by_rule)
                    .then_some(rule.status),
                allows: match rule.disruptive {
                    Disruptive::Allow(AllowScope::Phase) => Some(Allowed::Phase),
                    Disruptive::Allow(_) => Some(Allowed::Request),
                    _ => None,
                },
            });
            match self.engine {
                // Switched off by this very rule.
                EngineMode::Off => return PhaseEnd::Stop,
                // Nothing interrupts and nothing is waved through: `allow` is
                // not honoured either, so that everything that would have
                // matched is recorded.
                EngineMode::DetectionOnly => {}
                EngineMode::On => match rule.disruptive {
                    Disruptive::Pass => {}
                    Disruptive::Deny => {
                        return PhaseEnd::Interrupted(Interruption {
                            rule_id: rule.id,
                            phase,
                            status: rule.status,
                        });
                    }
                    Disruptive::Allow(AllowScope::Phase) => return PhaseEnd::Continue,
                    Disruptive::Allow(AllowScope::Request) => {
                        return PhaseEnd::SkipRequestPhases;
                    }
                    Disruptive::Allow(AllowScope::Transaction) => return PhaseEnd::Stop,
                },
            }
            skip = rule.skip;
            skip_to = rule.skip_after.as_deref();
        }
        PhaseEnd::Continue
    }
}

impl RuleSet {
    /// Runs the request phases (headers, then body) and returns the verdict.
    ///
    /// The response and logging phases are not run yet.
    #[must_use]
    pub fn evaluate(&self, request: &Request) -> Outcome {
        self.evaluate_as(request, self.engine, &Run::default())
    }

    /// Like [`RuleSet::evaluate`], starting in `mode` instead of the mode the
    /// rule set was configured with, and with the per-request settings of
    /// `run`. A rule set that is switched off stays off.
    pub(crate) fn evaluate_as(
        &self,
        request: &Request,
        mode: EngineMode,
        run: &Run<'_>,
    ) -> Outcome {
        self.session(request, mode, run).request_phases()
    }

    /// Starts evaluating one request; the response can be handed in later.
    pub(crate) fn session<'a>(
        &'a self,
        request: &'a Request,
        mode: EngineMode,
        run: &Run<'a>,
    ) -> Session<'a> {
        if self.engine == EngineMode::Off || mode == EngineMode::Off {
            return Session {
                transaction: None,
                body: BodyState::default(),
                ended: true,
                logged: false,
            };
        }
        let (mut transaction, body) = Transaction::new(self, request, run.max_arguments);
        transaction.engine = mode;
        transaction.held_back = mode == EngineMode::DetectionOnly;
        transaction.excluded = run.excluded_rules;
        transaction.unloaded = run.unloaded;
        // An exclusion that does not convert is one `Policy::problems`
        // reports, and the request is refused for it; nothing is left out
        // under a guess.
        transaction.policy_targets = run
            .excluded_targets
            .iter()
            .filter_map(|exclusion| {
                let target =
                    crate::ruleset::excluded_target(&exclusion.collection, &exclusion.name)?;
                Some((RuleRef::Ids(exclusion.first, exclusion.last), target))
            })
            .collect();
        for (at, (_, target)) in transaction.policy_targets.iter().enumerate() {
            if let Some(Member::Key(name)) = &target.member {
                transaction
                    .policy_index
                    .entry(folded_hash(target.var, name.as_bytes()))
                    .or_default()
                    .push(at);
            }
        }
        transaction.semantic_exclusions = run.semantic_exclusions;
        for (at, exclusion) in run.semantic_exclusions.iter().enumerate() {
            // One that names no known variable is one `Policy::problems`
            // reports; it leaves nothing out.
            if let Some(var) = Variable::from_name(&exclusion.collection) {
                transaction
                    .semantic_index
                    .entry(folded_hash(var, exclusion.name.as_bytes()))
                    .or_default()
                    .push(at);
            }
        }
        for (name, value) in run.variables {
            transaction
                .tx
                .insert(name.to_ascii_lowercase(), value.clone());
        }
        Session {
            transaction: Some(transaction),
            body,
            ended: false,
            logged: false,
        }
    }
}

/// One request and, later, its response, evaluated against a rule set. The
/// variables rules set while looking at the request are still there when
/// they look at the response.
pub(crate) struct Session<'a> {
    /// `None` when the rule engine is switched off.
    transaction: Option<Transaction<'a>>,
    body: BodyState,
    /// Nothing more is evaluated: the request was interrupted or allowed
    /// outright, or a rule switched the engine off.
    ended: bool,
    /// The logging phase has run.
    logged: bool,
}

impl<'a> Session<'a> {
    /// See `Transaction::release_request_body`. `false` when later rules read
    /// the body, or `request` is not the same request.
    pub(crate) fn release_request_body(&mut self, request: &'a Request) -> bool {
        match &mut self.transaction {
            Some(transaction) if transaction.rules.reads_request_body_late() => false,
            Some(transaction) => transaction.release_request_body(request),
            // The rule engine is off: no rule reads the body.
            None => true,
        }
    }

    fn run(&mut self, phases: &[u8], outcome: &mut Outcome) {
        let Some(transaction) = &mut self.transaction else {
            outcome.mode = Some(EngineMode::Off);
            return;
        };
        if !self.ended {
            for &phase in phases {
                match transaction.run_phase(phase, &mut outcome.matches) {
                    PhaseEnd::Continue => {
                        if phase == 1 {
                            transaction.read_body_as_form(&mut self.body);
                        }
                    }
                    PhaseEnd::SkipRequestPhases => break,
                    PhaseEnd::Stop => {
                        self.ended = true;
                        break;
                    }
                    PhaseEnd::Interrupted(interruption) => {
                        outcome.interruption = Some(interruption);
                        self.ended = true;
                        break;
                    }
                }
            }
        }
        outcome.mode = Some(transaction.engine);
    }

    /// The logging phase. It runs once for every transaction, whatever
    /// happened before it, and nothing it does can end the request.
    fn log_phase(&mut self, outcome: &mut Outcome) {
        if self.logged {
            return;
        }
        self.logged = true;
        if let Some(transaction) = &mut self.transaction {
            if transaction.engine != EngineMode::Off {
                let _ = transaction.run_phase(5, &mut outcome.matches);
            }
        }
    }

    /// The query's arguments and the cookies as decoded for the rules; `None`
    /// when the rule engine is off and nothing was parsed.
    pub(crate) fn query_and_cookies(&self) -> Option<QueryAndCookies<'_>> {
        let t = self.transaction.as_ref()?;
        Some((&t.args_get, &t.cookies))
    }

    /// Kinds whose rules were removed for this request or excluded by the policy.
    pub(crate) fn removed_kinds(&self) -> Vec<crate::semantic::Kind> {
        use crate::semantic::Kind;
        let Some(t) = self.transaction.as_ref() else {
            return Vec::new();
        };
        let kinds_of = |reference: &RuleRef| -> Vec<Kind> {
            t.rules
                .rules
                .iter()
                .filter(|rule| !rule.removed && applies(reference, rule))
                .flat_map(|rule| crate::semantic::released_by(rule.id))
                .collect()
        };
        let mut removed: Vec<Kind> = t.removed.iter().flat_map(|r| kinds_of(r)).collect();
        for &(first, last) in t.excluded {
            removed.extend(kinds_of(&RuleRef::Ids(first, last)));
        }
        removed
    }

    /// The values the semantic layer looks at: every argument name and
    /// value, cookie, document text and attribute value, uploaded file name,
    /// and the request path; and how many text nodes of the document were
    /// left out (its whole text is still looked at). `None` when the rule
    /// engine is off for the whole rule set: nothing was parsed.
    pub(crate) fn inputs(&self) -> Option<(Vec<crate::semantic::Input>, usize)> {
        use crate::semantic::{Input, Kind, Offer};
        let t = self.transaction.as_ref()?;
        let kinds_of = |reference: &RuleRef| -> Vec<Kind> {
            let mut kinds: Vec<Kind> = t
                .rules
                .rules
                .iter()
                .filter(|rule| !rule.removed && applies(reference, rule))
                .flat_map(|rule| crate::semantic::released_by(rule.id))
                .collect();
            kinds.sort_by_key(|kind| Kind::ALL.iter().position(|k| k == kind));
            kinds.dedup();
            kinds
        };
        // Rules removed for this request or excluded by the policy, and
        // values removed from rules: what the rules were told to leave
        // alone, the semantic layer does not block on either.
        let mut removed: Vec<Kind> = t.removed.iter().flat_map(|r| kinds_of(r)).collect();
        for &(first, last) in t.excluded {
            removed.extend(kinds_of(&RuleRef::Ids(first, last)));
        }
        let removed_targets: Vec<(&Target, Vec<Kind>)> = t
            .removed_targets
            .iter()
            .map(|&(reference, target)| (target, kinds_of(reference)))
            .filter(|(_, kinds)| !kinds.is_empty())
            .collect();
        let left_alone = |entries: &[(Variable, Option<&[u8]>)]| -> Vec<Kind> {
            let mut held = Vec::new();
            for (target, kinds) in &removed_targets {
                let selected = entries.iter().any(|(var, key)| {
                    let entry = Entry {
                        var: *var,
                        key: key.map(<[u8]>::to_vec),
                        value: Vec::new(),
                        digest: std::cell::Cell::new(None),
                        transformed: std::cell::RefCell::default(),
                    };
                    selects(target, &entry)
                });
                if selected {
                    held.extend(kinds.iter().copied());
                }
            }
            held
        };
        let excluded = |entries: &[(Variable, Option<&[u8]>)]| -> Vec<Kind> {
            let mut kinds = Vec::new();
            for &(var, key) in entries {
                let Some(key) = key else { continue };
                if let Some(candidates) = t.semantic_index.get(&folded_hash(var, key)) {
                    for &at in candidates {
                        let exclusion = &t.semantic_exclusions[at];
                        if Variable::from_name(&exclusion.collection) == Some(var)
                            && key.eq_ignore_ascii_case(exclusion.name.as_bytes())
                        {
                            kinds.push(exclusion.kind);
                        }
                    }
                }
            }
            kinds
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let mut inputs = Vec::new();
        let mut add = |location: String,
                       value: &[u8],
                       offer: Offer,
                       entries: &[(Variable, Option<&[u8]>)]| {
            if !value.is_empty() {
                inputs.push(Input {
                    location,
                    value: value.to_vec(),
                    offer,
                    removed: removed.clone(),
                    left_alone: left_alone(entries),
                    excluded: excluded(entries),
                });
            }
        };
        add(
            "REQUEST_FILENAME".to_string(),
            &url_decode(t.path, false),
            Offer::PathOnly,
            &[(Variable::RequestFilename, None)],
        );
        for (pairs, collection, values, names) in [
            (
                &t.args_get,
                "ARGS_GET",
                Variable::ArgsGet,
                Variable::ArgsGetNames,
            ),
            (
                &t.args_post,
                "ARGS_POST",
                Variable::ArgsPost,
                Variable::ArgsPostNames,
            ),
        ] {
            for (name, value) in pairs {
                let key = Some(name.as_slice());
                add(
                    format!("{collection}_NAMES:{}", text(name)),
                    name,
                    Offer::All,
                    &[(Variable::ArgsNames, key), (names, key)],
                );
                add(
                    format!("{collection}:{}", text(name)),
                    value,
                    Offer::All,
                    &[(Variable::Args, key), (values, key)],
                );
            }
        }
        for (name, value) in &t.cookies {
            add(
                format!("REQUEST_COOKIES:{}", text(name)),
                value,
                Offer::All,
                &[(Variable::RequestCookies, Some(name.as_slice()))],
            );
        }
        let mut nodes_left_out = 0;
        if let Some(document) = &t.xml {
            let all_text: &[(Variable, Option<&[u8]>)] = &[(Variable::Xml, Some(b"/*"))];
            // Each node on its own, as the backend reads an element; then the
            // whole text, which joins what sits in different elements. The
            // nodes come first: if the budget runs out, it is on the copy.
            let nodes = document
                .nodes
                .iter()
                .map(|node| &document.text[node.clone()])
                .filter(|node| !node.iter().all(u8::is_ascii_whitespace));
            for (index, node) in nodes.enumerate() {
                if index >= t.max_arguments {
                    nodes_left_out += 1;
                    continue;
                }
                // The whole text already is the one node there is.
                if node.len() < document.text.len() {
                    add("XML:/*".to_string(), node, Offer::All, all_text);
                }
            }
            add("XML:/*".to_string(), &document.text, Offer::All, all_text);
            for (name, value) in &document.attributes {
                add(
                    format!("XML://@{}", text(name)),
                    value,
                    Offer::All,
                    &[(Variable::Xml, Some(b"//@*"))],
                );
            }
        }
        for (name, file_name) in &t.form.files {
            add(
                format!("FILES:{}", text(name)),
                file_name,
                Offer::PathOnly,
                &[(Variable::Files, Some(name.as_slice()))],
            );
        }
        Some((inputs, nodes_left_out))
    }

    /// Runs the request phases: headers, then body.
    pub(crate) fn request_phases(&mut self) -> Outcome {
        let mut outcome = Outcome {
            body_not_parsed: self.body.not_parsed,
            body_read_as_form: self.body.read_as_form,
            body_read_as_json: self.body.read_as_json,
            body_error: self.body.error.take(),
            arguments_over_limit: self.body.over_limit,
            ..Outcome::default()
        };
        if self.transaction.is_none() {
            // Nothing was parsed or counted, so nothing can be flagged.
            outcome = Outcome::default();
        }
        self.run(&[1, 2], &mut outcome);
        if self.transaction.is_some() {
            // A rule in the header phase may have had the body read after all.
            outcome.body_not_parsed = self.body.not_parsed;
            outcome.body_read_as_form = self.body.read_as_form;
            outcome.body_read_as_json = self.body.read_as_json;
            // Reading it as JSON may have found it malformed.
            if outcome.body_error.is_none() {
                outcome.body_error = self.body.error.take();
            }
            outcome.arguments_over_limit = self.body.over_limit;
        }
        if let Some(transaction) = &self.transaction {
            outcome.detection_only_by_rule = transaction.detection_only_by_rule;
        }
        if outcome.interruption.is_some() {
            // No response will follow a request that is refused.
            self.log_phase(&mut outcome);
        }
        outcome
    }

    /// Runs the response phases (headers, then body) and the logging phase.
    pub(crate) fn response_phases(&mut self, response: &'a Response) -> Outcome {
        let mut outcome = Outcome::default();
        if let Some(transaction) = &mut self.transaction {
            transaction.response = Some(response);
        }
        self.run(&[3, 4], &mut outcome);
        self.log_phase(&mut outcome);
        if let Some(transaction) = &self.transaction {
            outcome.detection_only_by_rule = transaction.detection_only_by_rule;
        }
        outcome
    }
}
