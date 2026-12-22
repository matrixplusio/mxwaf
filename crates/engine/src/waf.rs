//! The decision layer: detection layers produce signals, this turns them
//! into one verdict and says why.
//!
//! No layer blocks on its own. Each reports what it saw; what to do about it
//! is decided here, once, by policy. That keeps the reasons for a verdict in
//! one place, lets observe mode record exactly what block mode would have
//! done, and gives later layers (semantic, context, behaviour) a place to
//! confirm or outweigh one another instead of each raising its own alarm.

use crate::category::Category;
use crate::request::{Request, Response};
use crate::ruleset::{EngineMode, RuleSet};
use crate::semantic::{Confidence, Held, Kind, Offer};
use crate::transaction::{Allowed, Run, Session, DEFAULT_MAX_ARGUMENTS};

/// Which detection layer a signal comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Body parsing: something could not be read the way it was declared.
    Parser,
    /// The rule engine.
    Rules,
    /// The policy the caller supplied: it is itself at fault, or it switches
    /// off something that enforcement depends on.
    Policy,
    /// The semantic layer: a value works as a fragment of some language.
    Semantic,
    /// The behaviour layer: what the request's source did across requests.
    Behavior,
    /// The context layer: the request does not fit the interface definition.
    Context,
}

/// One observation about a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub layer: Layer,
    /// Stable identifier within the layer: a rule id, or a parser condition.
    pub id: String,
    /// The kind of attack, when the source classifies it (`sqli`, `xss`, …).
    pub category: Option<String>,
    /// 0 (emergency) to 7 (debug).
    pub severity: Option<u8>,
    /// Where in the request, such as `ARGS:id`.
    pub location: String,
    pub evidence: Vec<u8>,
    pub message: Vec<u8>,
    /// What the source chose to log about the match (a rule's `logdata`).
    pub data: Vec<u8>,
    /// How sure the source is, when it says (the semantic layer does).
    pub confidence: Option<Confidence>,
}

/// What the semantic layer's findings do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Semantic {
    /// The layer does not run.
    Off,
    /// Findings are signals; they do not change the verdict.
    Record,
    /// A finding the layer is certain of blocks on its own.
    Block,
    /// A finding blocks when a rule for the same kind of attack matched as
    /// well: anywhere in the request for one the layer is certain of, on the
    /// same value for one it is not. Neither layer's finding alone blocks
    /// here; the rules alone still block as they always do.
    Combine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Detect and record; never interfere with the request.
    Observe,
    Block,
}

/// What to do with a body the engine cannot parse into arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnparsedBody {
    /// Treat it as a finding that blocks. Rules saw only raw bytes, so "no
    /// rule matched" says little about such a body.
    Block,
    /// Record the signal and go on.
    Record,
}

/// What to do with a body that was declared in a way, or written in a way,
/// that it cannot be read for its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFailure {
    /// Treat it as a finding that blocks: a backend may read it otherwise.
    Block,
    /// Record it, and look at its bytes as they are ([`RawScan`]).
    Scan,
}

/// Why a route that asks for the context layer goes without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSkip {
    Unavailable,
    /// The definition failed a check, here or in the control plane.
    Refused,
    /// The check itself could not be run.
    NotChecked,
}

/// How the bytes of a body that could not be read for its fields are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawScan {
    Off,
    /// Cut at what ends a value in the usual formats, and given to the semantic
    /// layer's analyzers. A certain finding blocks in block mode, whatever
    /// `semantic` says: nothing else looked at these values.
    Semantic,
}

/// What to do when the caller hands over only the beginning of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TruncatedBody {
    /// Treat it as a finding that blocks: whatever follows the inspected
    /// part reaches the backend unseen.
    Block,
    /// Inspect the part that is there, record the signal and go on.
    InspectPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    pub unparsed_body: UnparsedBody,
    /// Arguments inspected per request. A request with more is a finding in
    /// itself and blocks: the rest of its arguments were not looked at.
    pub max_arguments: usize,
    pub truncated_body: TruncatedBody,
    /// A body not valid in the format it declares, or nested too deeply.
    pub malformed_body: ReadFailure,
    /// More than one reading of the `Content-Type`.
    pub ambiguous_content_type: ReadFailure,
    /// More arguments than `max_arguments`.
    pub too_many_arguments: ReadFailure,
    /// A body with a `Content-Encoding`, which is not undone. Bytes that are text
    /// are scanned all the same: only the client says it is encoded.
    pub encoded_body: ReadFailure,
    pub raw_scan: RawScan,
    /// The route asks for the context layer but it was skipped, and why: every
    /// request says so, or the gap would not show.
    pub context_skipped: Option<ContextSkip>,
    /// `TX` variables set before the first rule runs. This is how one loaded
    /// rule set serves routes with different settings: the Core Rule Set
    /// reads its paranoia level and score thresholds from such variables and
    /// only fills in a default for those that are not set.
    pub variables: Vec<(String, Vec<u8>)>,
    /// Inclusive id ranges of rules that do not run under this policy.
    /// Excluding a rule that keeps score or decides on blocking switches
    /// blocking off; the caller is expected to refuse that.
    pub excluded_rules: Vec<(u64, u64)>,
    /// Values that rules leave alone under this policy, as if each request
    /// began with `ctl:ruleRemoveTargetById`.
    pub excluded_targets: Vec<TargetExclusion>,
    /// Values the semantic layer does not block on, each for one kind of
    /// attack. Target exclusions do not reach the semantic layer: leaving a
    /// noisy rule's value out must not also give up the layer that is often
    /// the most exact on that value.
    pub semantic_exclusions: Vec<SemanticExclusion>,
    pub semantic: Semantic,
    /// Categories decided by the semantic layer instead of the rule set: their
    /// rules do not run, and a finding of theirs that the layer is certain of
    /// blocks in block mode whatever `semantic` says. Every other category is
    /// decided by the rules, as before. Not an exclusion: removing rules
    /// releases the semantic findings of their kind, leaving them out this way
    /// hands those findings the decision.
    pub semantic_categories: Vec<Category>,
    /// The interface definition requests are checked against, if any.
    pub context: Option<ContextPolicy>,
}

/// The context layer for one policy.
#[derive(Debug, Clone)]
pub struct ContextPolicy {
    pub definition: std::sync::Arc<crate::context::Definition>,
    pub mode: crate::context::ContextMode,
    pub unknown_parameters: crate::context::Unknown,
}

impl PartialEq for ContextPolicy {
    // A compiled definition is equal only to itself: two compiled from the
    // same text are shared by whoever loads them.
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.definition, &other.definition)
            && self.mode == other.mode
            && self.unknown_parameters == other.unknown_parameters
    }
}

impl Eq for ContextPolicy {}

/// One value whose findings of one kind do not block. They are still
/// reported, as held back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticExclusion {
    pub kind: Kind,
    /// `ARGS`, `ARGS_NAMES` or `REQUEST_COOKIES`: the values the semantic
    /// layer reads that have names.
    pub collection: String,
    /// Compared ignoring ASCII case, as for [`TargetExclusion`].
    pub name: String,
}

/// The collections a [`SemanticExclusion`] may name.
pub const SEMANTIC_COLLECTIONS: &[&str] = &["RAW_BODY", "ARGS", "ARGS_NAMES", "REQUEST_COOKIES"];

/// One value an inclusive range of rules does not look at.
///
/// Only named members of the collections a site's own parameters arrive in
/// can be left out: a whole collection, a pattern, or anything a rule keeps
/// score with would take far more out of inspection than one parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetExclusion {
    pub first: u64,
    pub last: u64,
    /// `ARGS`, `ARGS_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` or
    /// `REQUEST_HEADERS`.
    pub collection: String,
    /// The member's name, compared ignoring ASCII case as rules compare it.
    pub name: String,
}

/// Most [`TargetExclusion`]s one policy may have. The control plane holds a
/// route to the same number.
pub const MAX_TARGET_EXCLUSIONS: usize = 1024;

/// Longest `COLLECTION:name` a [`TargetExclusion`] may be.
pub const MAX_TARGET_BYTES: usize = 256;

/// The collections a [`TargetExclusion`] may name.
pub const EXCLUDABLE_COLLECTIONS: &[&str] = &[
    "ARGS",
    "ARGS_NAMES",
    "REQUEST_COOKIES",
    "REQUEST_COOKIES_NAMES",
    "REQUEST_HEADERS",
];

/// What is wrong with one named member an exclusion leaves out, if anything.
fn member_problem(what: &str, allowed: &[&str], collection: &str, name: &str) -> Option<String> {
    if !allowed.contains(&collection) {
        return Some(format!(
            "`{collection}` cannot be excluded by a {what}; only {}",
            allowed.join(", ")
        ));
    }
    if collection == "RAW_BODY" && name != RAW_BODY_WHOLE {
        return Some(format!(
            "{what} `RAW_BODY` takes the name `{RAW_BODY_WHOLE}`"
        ));
    }
    if name.is_empty() {
        // An empty name would read as the whole collection.
        return Some(format!("{what} `{collection}` names no member"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-[]$@~:".contains(&b))
        || name.starts_with('/')
    {
        // Names a site's parameters actually use. `/…/` is a pattern in
        // rule files and a trailing comment is not part of a name; taken
        // literally either would exclude nothing while looking as if it did.
        return Some(format!(
            "{what} `{collection}:{name}` is not one exact name"
        ));
    }
    if collection.len() + 1 + name.len() > MAX_TARGET_BYTES {
        return Some(format!(
            "{what} `{collection}:…` is longer than {MAX_TARGET_BYTES} bytes"
        ));
    }
    if collection.starts_with("ARGS") && name.eq_ignore_ascii_case("json") {
        // A JSON body whose top level is an array or a plain value has
        // every value under this one name: it would leave out the whole body.
        return Some(format!(
            "{what} `{collection}:{name}` would cover a whole JSON body"
        ));
    }
    None
}

impl Policy {
    /// What is wrong with the policy, if anything. A setting that is silently
    /// read as something else is how a strict route ends up unprotected: a
    /// paranoia level of `"x"` counts as 0 and skips every detection rule.
    ///
    /// Callers that hold a policy for many requests should check it once,
    /// when it is loaded, and refuse it; every inspection checks it again.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for (name, value) in &self.variables {
            let plain = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            if !plain {
                // `tx.name` or `TX:name` would create a variable no rule reads.
                problems.push(format!("variable name `{name}` is not a plain TX name"));
            }
            let lower = name.to_ascii_lowercase();
            if seen.contains(&lower) {
                // Variable names ignore case: the later one would win, and
                // which was meant cannot be told.
                problems.push(format!("variable `{name}` is given more than once"));
            }
            let level = lower.ends_with("paranoia_level");
            let numeric = level || lower.ends_with("threshold");
            let digits = !value.is_empty() && value.iter().all(u8::is_ascii_digit);
            // Short enough that no rule's arithmetic can lose it.
            let number = if digits && value.len() <= 9 {
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| text.parse::<u32>().ok())
            } else {
                None
            };
            if numeric && number.is_none() {
                problems.push(format!("variable `{name}` must be a decimal number"));
            } else if level && !matches!(number, Some(1..=4)) {
                // Level 0 runs no detection rule at all.
                problems.push(format!("variable `{name}` must be between 1 and 4"));
            } else if numeric && number == Some(0) {
                problems.push(format!("variable `{name}` must not be 0"));
            }
            seen.push(lower);
        }
        for &(first, last) in &self.excluded_rules {
            if first > last {
                problems.push(format!("excluded rule range {first}-{last} is reversed"));
            }
        }
        for (what, count) in [
            ("excluded targets", self.excluded_targets.len()),
            ("semantic exclusions", self.semantic_exclusions.len()),
        ] {
            if count > MAX_TARGET_EXCLUSIONS {
                problems.push(format!("{count} {what}, more than {MAX_TARGET_EXCLUSIONS}"));
            }
        }
        for exclusion in &self.excluded_targets {
            let TargetExclusion {
                first,
                last,
                collection,
                name,
            } = exclusion;
            if first > last {
                problems.push(format!("excluded target range {first}-{last} is reversed"));
            }
            problems.extend(member_problem(
                "excluded target",
                EXCLUDABLE_COLLECTIONS,
                collection,
                name,
            ));
        }
        for exclusion in &self.semantic_exclusions {
            problems.extend(member_problem(
                "semantic exclusion",
                SEMANTIC_COLLECTIONS,
                &exclusion.collection,
                &exclusion.name,
            ));
        }
        problems.extend(crate::category::problems(&self.semantic_categories));
        problems
    }
}

impl Default for Policy {
    /// The default for a newly protected route: observe first, and do not
    /// wave uninspected bodies through once blocking is switched on. Rules
    /// that look for attacks read arguments; a body nobody parsed has none,
    /// so for it "no rule matched" means next to nothing.
    fn default() -> Self {
        Self {
            mode: Mode::Observe,
            // What cannot be judged passes and is reported: a false refusal
            // costs real users, and the signal keeps it counted.
            unparsed_body: UnparsedBody::Record,
            max_arguments: DEFAULT_MAX_ARGUMENTS,
            truncated_body: TruncatedBody::InspectPrefix,
            malformed_body: ReadFailure::Scan,
            ambiguous_content_type: ReadFailure::Scan,
            too_many_arguments: ReadFailure::Scan,
            encoded_body: ReadFailure::Scan,
            raw_scan: RawScan::Semantic,
            context_skipped: None,
            variables: Vec::new(),
            excluded_rules: Vec::new(),
            excluded_targets: Vec::new(),
            semantic_exclusions: Vec::new(),
            semantic_categories: Vec::new(),
            context: None,
            // Recorded until its findings have been measured against
            // ordinary traffic; until then they inform, they do not decide.
            semantic: Semantic::Record,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block { status: u16 },
}

/// Why the verdict is to block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    Rule {
        rule_id: u64,
    },
    UnparsedBody,
    /// The body is not valid in the format it declares.
    MalformedBody,
    /// The body has a `Content-Encoding` and the route refuses those.
    EncodedBody,
    TooManyArguments,
    /// Only the beginning of the body was handed over for inspection.
    TruncatedBody,
    /// The policy cannot be applied as given; see the signals.
    InvalidPolicy,
    /// The semantic layer is certain a value works as an attack.
    Semantic {
        kind: Kind,
    },
    /// A rule and the semantic layer found the same kind of attack.
    Combined {
        kind: Kind,
        rule_id: u64,
    },
    /// The request has more in its values than the semantic layer looks at,
    /// and the policy blocks what is not inspected whole.
    SemanticIncomplete,
    /// The request's source reached a behaviour threshold that bans it;
    /// `signal` names the threshold. Set by whoever runs the behaviour layer.
    Behavior {
        signal: &'static str,
    },
    /// The request does not fit the interface definition; `signal` says how.
    Context {
        signal: &'static str,
    },
}

/// What one request adds to its source's record in the behaviour layer.
/// Only detection counts, and not what was tuned away: matches of rules the
/// policy excludes never happen; semantic findings held back because a rule
/// or the policy left the value alone, and those of a layer set to `record`,
/// score nothing; a request a rule allowed, or switched off or to detection
/// only, scores nothing. A tuned false positive cannot add up to a ban.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attack {
    /// Points as the Core Rule Set scores anomalies: by severity for each
    /// attack rule that matched (blocking or not), by confidence for each
    /// semantic finding, and 10 more when detection blocked the request; at
    /// most [`MAX_REQUEST_POINTS`].
    pub points: u32,
    /// Ids of the attack rules that matched, each once.
    pub rules: Vec<u64>,
    /// A rule allowed the request, or switched the engine off or to
    /// detection only for it: it was told to be fine, and what its answer
    /// shows does not count either.
    pub held: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What to do with the request, after the policy's mode is applied.
    pub action: Action,
    /// What detection concluded. In block mode this equals `action`. In
    /// observe mode it is what block mode would have done, as far as that
    /// can be told without doing it: `allow` is accounted for, but rules that
    /// block mode would never have reached still run, and what they change
    /// (removing rules, say) is not undone.
    pub verdict: Action,
    pub cause: Option<Cause>,
    /// Everything the layers reported, in order.
    pub signals: Vec<Signal>,
    /// For the behaviour layer. Empty for a response.
    pub attack: Attack,
}

/// Status for a block the decision layer decides on its own.
const BLOCKED: u16 = 403;

pub struct Waf {
    rules: RuleSet,
}

impl Waf {
    pub fn new(rules: RuleSet) -> Self {
        Self { rules }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Inspects a request and returns the decision about it. To inspect
    /// the response as well, use [`Waf::begin`].
    #[must_use]
    pub fn inspect(&self, request: &Request, policy: &Policy) -> Decision {
        self.begin(request, policy).request().0
    }

    /// Starts the inspection of one request and, later, its response, with no
    /// time limit on the detection work.
    pub fn begin<'a>(&'a self, request: &'a Request, policy: &'a Policy) -> Inspection<'a> {
        self.begin_within(request, policy, Deadline::none())
    }

    /// [`Waf::begin`] with a wall-clock deadline for the detection work: past
    /// it, the rest of the request is left uninspected and the overrun
    /// recorded, and the request is let through on that alone.
    pub fn begin_within<'a>(
        &'a self,
        request: &'a Request,
        policy: &'a Policy,
        deadline: Deadline,
    ) -> Inspection<'a> {
        // In observe mode the rules run to the end rather than stopping at
        // the first one that would deny, so the record is complete.
        // Rule files that ask for detection only are honoured even under a
        // blocking policy: either side may hold blocking back, neither can
        // force it on the other.
        let observing =
            policy.mode == Mode::Observe || self.rules.mode() == EngineMode::DetectionOnly;
        let engine = if observing {
            EngineMode::DetectionOnly
        } else {
            EngineMode::On
        };
        let run = Run {
            max_arguments: policy.max_arguments,
            variables: &policy.variables,
            excluded_rules: &policy.excluded_rules,
            excluded_targets: &policy.excluded_targets,
            semantic_exclusions: &policy.semantic_exclusions,
            unloaded: &policy.semantic_categories,
        };
        Inspection {
            waf: self,
            policy,
            request,
            session: self.rules.session(request, engine, &run),
            observing,
            deadline,
        }
    }
}

/// The inspection of one request, before anything has run.
///
/// The steps can only be taken in order and once each: [`Inspection::request`]
/// consumes this and hands back what is needed to inspect the response.
pub struct Inspection<'a> {
    waf: &'a Waf,
    policy: &'a Policy,
    request: &'a Request,
    session: Session<'a>,
    observing: bool,
    deadline: Deadline,
}

/// An inspection whose request has been decided, waiting for the response.
pub struct ResponseInspection<'a> {
    session: Session<'a>,
    observing: bool,
}

fn signal(layer: Layer, id: &str, location: &str, message: &str) -> Signal {
    Signal {
        layer,
        id: id.to_string(),
        category: None,
        severity: None,
        location: location.to_string(),
        evidence: Vec::new(),
        message: message.as_bytes().to_vec(),
        data: Vec::new(),
        confidence: None,
    }
}

/// Shorter pieces cannot hold anything an analyzer looks for, and binary
/// bodies are mostly made of them.
const MIN_RAW_PIECE: usize = 4;

/// A piece as a lenient JSON parser would read it: escapes hide an attack from
/// the analyzers, and a body may be JSON to a backend that this reader refused.
fn unescaped(piece: &[u8]) -> Option<Vec<u8>> {
    if !piece.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(piece.len());
    let mut rest = piece;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let Some((&escape, tail)) = rest.split_first() else {
            break;
        };
        rest = tail;
        match escape {
            b'n' | b'r' | b't' | b'f' | b'b' => out.push(b' '),
            b'u' if rest.len() >= 4 => {
                let code = std::str::from_utf8(&rest[..4])
                    .ok()
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .and_then(char::from_u32);
                if let Some(code) = code {
                    let mut buffer = [0; 4];
                    out.extend_from_slice(code.encode_utf8(&mut buffer).as_bytes());
                    rest = &rest[4..];
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// Text in UTF-16 or UTF-32, which some JSON parsers detect by themselves:
/// between its NULs every ASCII character would be a piece too short to look
/// at. Anywhere in the body, as other characters can fill the beginning.
fn holds_wide_text(body: &[u8]) -> bool {
    body.windows(8)
        .any(|w| w[1] == 0 && w[3] == 0 && w[5] == 0 && w[7] == 0 && w[0] != 0 && w[4] != 0)
}

/// A control no text has: not a blank of any kind.
fn is_control(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) || b == 0x7f
}

/// Far from text, whose only controls are blanks, and from compressed data, about
/// one byte in ten.
fn is_binary(body: &[u8]) -> bool {
    body.iter().filter(|b| is_control(**b)).count() * 20 > body.len() && !mostly_text(body)
}

/// Random and compressed bytes are about 37% printable. Text with controls strewn
/// through it, to cut an attack up, is still text.
fn mostly_text(body: &[u8]) -> bool {
    body.iter().filter(|b| (0x20..0x7f).contains(*b)).count() * 10 > body.len() * 6
}

/// Says so by what it starts with, or says so in a header where the format has no
/// mark (brotli). Sent with no `Content-Encoding` too, for gzip.
fn is_marked_compressed(request: &Request) -> bool {
    let body = &request.body;
    let brotli = request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(b"content-encoding")
            && value.trim_ascii().eq_ignore_ascii_case(b"br")
    });
    let declared = declares_an_encoding(request);
    brotli
        || body.starts_with(&[0x1f, 0x8b, 8])
        || (declared
            && (body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
                || (matches!(body.first(), Some(0x78))
                    && matches!(body.get(1), Some(0x01 | 0x5e | 0x9c | 0xda)))))
}

/// A stretch of plain text this long does not turn up in compressed data, however
/// repetitive what was compressed.
const MAX_RUN_IN_COMPRESSED: usize = 32;

/// A format's mark and no stretch of plain text: a mark alone is a few bytes in
/// front of a form. Without inflating, a short plain text behind a forged mark
/// still passes for it.
pub(crate) fn is_compressed(request: &Request) -> bool {
    is_marked_compressed(request)
        && !mostly_text(&request.body)
        && !text_chunks(&request.body).any(|run| run.len() >= MAX_RUN_IN_COMPRESSED)
}

fn declares_an_encoding(request: &Request) -> bool {
    !request.body.is_empty()
        && request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(b"content-encoding")
                && !value.trim_ascii().eq_ignore_ascii_case(b"identity")
        })
}

/// Runs of text at least this long are what is read in binary: a shorter one turns
/// up by chance in random bytes, and reads as SQL or markup.
const MIN_TEXT_RUN: usize = 16;

/// The stretches of valid UTF-8 between controls. Other characters do not cut an
/// attack apart: to a backend, `é` may sit in a comment in the middle of it.
fn text_chunks(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.utf8_chunks()
        .flat_map(|chunk| chunk.valid().as_bytes().split(|b| is_control(*b)))
}

/// The text in a binary body, its runs kept apart. An attack in plain text behind
/// a binary prefix stays readable, and compressed data has next to none.
fn text_runs(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for run in text_chunks(body).filter(|run| run.len() >= MIN_TEXT_RUN) {
        out.extend_from_slice(run);
        out.push(0);
    }
    out
}

/// What is cut at, in the readings that cut: what ends a value in the usual
/// formats.
fn ends_a_value(b: &u8) -> bool {
    matches!(
        b,
        b'"' | b'&' | b'\n' | b'\r' | b'{' | b'}' | b'[' | b']' | b',' | 0
    )
}

/// What a route said the scan of bytes is to leave alone.
struct RawScope<'a> {
    removed: Vec<Kind>,
    exclusions: &'a [SemanticExclusion],
    /// Declared a form: only then is a piece's `name=` a field's name.
    form: bool,
}

/// The name in `RAW_BODY:all`, the exclusion from the scan of a route's bodies.
/// Bytes have no fields to name, except a form's, by the piece's `name=`.
const RAW_BODY_WHOLE: &str = "all";

impl RawScope<'_> {
    /// `field` is the `name=value` the piece came from, when it came from one.
    fn input(
        &self,
        location: &str,
        value: Vec<u8>,
        offer: Offer,
        field: Option<&[u8]>,
    ) -> crate::semantic::Input {
        let excluded = self
            .exclusions
            .iter()
            .filter(|e| match e.collection.as_str() {
                "RAW_BODY" => location == "RAW_BODY" && e.name == RAW_BODY_WHOLE,
                "ARGS" => field.is_some_and(|field| {
                    let name = field.split(|b| *b == b'=').next().unwrap_or_default();
                    field.len() > name.len()
                        // A backend that also cuts at `;` reads another field.
                        && !field.contains(&b';')
                        && name.trim_ascii().eq_ignore_ascii_case(e.name.as_bytes())
                }),
                _ => false,
            })
            .map(|e| e.kind)
            .collect();
        crate::semantic::Input {
            location: location.to_string(),
            value,
            offer,
            removed: self.removed.clone(),
            left_alone: Vec::new(),
            excluded,
        }
    }
}

/// What all the readings of a request's bytes may take together. Enough for the
/// first 128 KiB in every reading, with the escapes' second copies or wide text's
/// second round; the two crafted together reach about 110 KiB. Content made to be slow took about 100 ms in one
/// measurement, against about 4 ms for the rest of the request. Unauthenticated,
/// on a worker thread.
const RAW_BUDGET: usize = 3 << 19;

/// One ceiling on the bytes any single request may have inspected across the
/// semantic layer and the raw scan together. Each layer keeps its own cap
/// ([`crate::semantic::BUDGET`], [`RAW_BUDGET`]); this bounds their *sum*, so
/// that content split between a parsed body and a raw scan cannot force twice
/// the work of either. Starts at the sum of the two per-layer caps, so the
/// factory behaviour is unchanged (neither layer is ever starved by it); it is
/// the single knob to tighten once the cost is measured on real traffic.
/// Exhausting it is handled as truncation, which is already recorded; the
/// wall-clock deadline is the catch-all for work that stays within the bytes.
const REQUEST_BYTE_BUDGET: usize = RAW_BUDGET + crate::semantic::BUDGET;

/// A wall-clock cut-off for the detection work on one request. The byte
/// budgets bound how much is read; this bounds how long reading it may take,
/// the catch-all for input that stays within the bytes but is slow to inspect.
/// Unset means no cut-off (the default for callers that do not pass one, so
/// the offline tests are unaffected). `now` is read only when a deadline is
/// set, and only at the coarse points the layers check it, so an unset
/// deadline costs nothing.
#[derive(Clone, Copy)]
pub struct Deadline(Option<std::time::Instant>);

impl Deadline {
    /// No cut-off.
    #[must_use]
    pub fn none() -> Self {
        Self(None)
    }

    /// A cut-off `budget` from now. `Duration::ZERO` is a deadline that is
    /// already reached, which is how a test forces the exhausted path.
    #[must_use]
    pub fn after(budget: std::time::Duration) -> Self {
        Self(Some(std::time::Instant::now() + budget))
    }

    fn reached(self) -> bool {
        self.0.is_some_and(|at| std::time::Instant::now() >= at)
    }
}

/// The work one request's inspection may spend: a byte budget shared by the
/// semantic layer and the raw scan, and a wall-clock deadline for all the
/// detection layers. Running past either is not a finding — the request is
/// let through and the overrun recorded, as for any input the WAF cannot
/// judge. A route may still be configured to block instead (handled where the
/// signal is emitted, not here).
struct Budget {
    bytes_left: usize,
    deadline: Deadline,
    /// Set the first time a layer finds the deadline reached, so the overrun
    /// is recorded once however many layers were cut short by it.
    timed_out: bool,
}

impl Budget {
    fn new(deadline: Deadline) -> Self {
        Self {
            bytes_left: REQUEST_BYTE_BUDGET,
            deadline,
            timed_out: false,
        }
    }

    /// Whether the deadline has been reached. Latches `timed_out` on the first
    /// true so later layers stop too and the overrun is recorded once.
    fn out_of_time(&mut self) -> bool {
        if self.timed_out {
            return true;
        }
        if self.deadline.reached() {
            self.timed_out = true;
            true
        } else {
            false
        }
    }
}

/// A word alone is nothing an analyzer looks for, and padding is made of them.
fn worth_a_look(piece: &[u8]) -> bool {
    piece.len() >= MIN_RAW_PIECE
        && piece
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

/// The pieces that fit `budget`, and whether some did not. In a query or a
/// declared form, a piece keeps the field it came from: bytes elsewhere have no
/// fields, and there `q=` is the client's to write.
fn raw_pieces(
    scope: &RawScope,
    query: &[u8],
    body: &[u8],
    cut: fn(&u8) -> bool,
    escaped: bool,
    budget: usize,
) -> (Vec<crate::semantic::Input>, bool) {
    let mut left = budget;
    let mut inputs = Vec::new();
    for (location, bytes, fields) in [("RAW_QUERY", query, true), ("RAW_BODY", body, scope.form)] {
        let parts: Vec<&[u8]> = if fields {
            bytes.split(|b| *b == b'&').collect()
        } else {
            vec![bytes]
        };
        for part in parts {
            let field = fields.then_some(part);
            for piece in part.split(cut).filter(|p| worth_a_look(p)) {
                if left == 0 {
                    return (inputs, true);
                }
                // The beginning of one that does not fit, not nothing.
                let fits = &piece[..piece.len().min(left)];
                left -= fits.len();
                inputs.push(scope.input(location, fits.to_vec(), Offer::All, field));
                if let Some(plain) = unescaped(fits).filter(|_| escaped) {
                    left = left.saturating_sub(plain.len());
                    inputs.push(scope.input(location, plain, Offer::All, field));
                }
                if fits.len() < piece.len() {
                    return (inputs, true);
                }
            }
        }
    }
    (inputs, false)
}

/// How many ways [`raw_reading`] reads the bytes.
const RAW_READINGS: usize = 5;

/// The bytes of a request read in one of the ways that can matter, built only
/// when its turn comes: no format is assumed, and what ends a value in one format
/// is part of an attack in another. A quote or a bracket opens a template and
/// closes a string, `&` and a line break start a command and end an argument, and
/// to SQL a line break is a blank.
fn raw_reading(
    scope: &RawScope,
    request: &Request,
    body: &[u8],
    which: usize,
    budget: usize,
) -> (Vec<crate::semantic::Input>, bool) {
    // Past the argument limit the query's arguments are not read either.
    let query = request
        .uri
        .iter()
        .position(|b| *b == b'?')
        .map_or(&[][..], |at| &request.uri[at + 1..]);
    match which {
        0 => raw_pieces(scope, query, body, ends_a_value, true, budget),
        // Keeps quotes for SQL strings; a `:` keeps a JSON name out of its value.
        1 => raw_pieces(
            scope,
            query,
            body,
            |b| {
                matches!(
                    b,
                    b'&' | b'\n' | b'\r' | b'{' | b'}' | b'[' | b']' | b',' | b':' | 0
                )
            },
            true,
            budget,
        ),
        // The whole text, only to the analyzers that can read it so.
        2 => (
            vec![
                scope.input("RAW_QUERY", query.to_vec(), Offer::CodeOnly, None),
                scope.input("RAW_BODY", body.to_vec(), Offer::CodeOnly, None),
            ],
            false,
        ),
        3 => {
            let blank = |bytes: &[u8]| -> Vec<u8> {
                bytes
                    .iter()
                    .map(|b| if matches!(b, b'\n' | b'\r') { b' ' } else { *b })
                    .collect()
            };
            raw_pieces(
                scope,
                &blank(query),
                &blank(body),
                |b| matches!(b, b'"' | 0),
                true,
                budget,
            )
        }
        // Markup: the text between tags, whose references the analyzers decode.
        // The cuts above take a reference apart at its `&`.
        4 if body.contains(&b'<') => raw_pieces(
            scope,
            &[],
            body,
            |b| matches!(b, b'<' | b'>'),
            false,
            budget,
        ),
        _ => (Vec::new(), false),
    }
}

/// One `Content-Type` that says a form and nothing else: a repeated or unclear one
/// is no promise of which fields a backend reads.
fn declares_a_form(request: &Request) -> bool {
    let mut types = request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"));
    let (Some((_, value)), None) = (types.next(), types.next()) else {
        return false;
    };
    let media = value.split(|b| *b == b';').next().unwrap_or_default();
    !value.contains(&b',')
        && media
            .trim_ascii()
            .eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
}

/// A form by its type and a document by its look: cut as a form, its escapes
/// hide what a backend that ignores the type reads.
fn form_holds_a_document(request: &Request) -> bool {
    let form = declares_a_form(request);
    // Past the marks of a byte order and the NULs of wide text, which readers
    // that detect an encoding skip.
    let start = request.body.iter().position(|b| {
        !matches!(b, 0 | 0xEF | 0xBB | 0xBF | 0xFE | 0xFF) && !b.is_ascii_whitespace()
    });
    form && matches!(
        start.map(|at| request.body[at]),
        Some(b'{' | b'[' | b'"' | b'<')
    )
}

/// Looks at the bytes of a body that could not be read for its fields.
#[allow(clippy::too_many_arguments)]
fn raw_scan_signals(
    request: &Request,
    scope: &RawScope,
    mode: Semantic,
    decides: &[Kind],
    truncated_body: TruncatedBody,
    hold: Option<&str>,
    signals: &mut Vec<Signal>,
    verdict: &mut Action,
    cause: &mut Option<Cause>,
    points: &mut u32,
    budget: &mut Budget,
) {
    let mut findings = Vec::new();
    let (mut truncated, mut undecoded) = (false, None);
    // Both ways for wide text: a NUL may also be what keeps two values apart.
    let narrow: Option<Vec<u8>> = holds_wide_text(&request.body)
        .then(|| request.body.iter().copied().filter(|b| *b != 0).collect());
    let binary = is_binary(narrow.as_deref().unwrap_or(&request.body));
    let runs: Option<Vec<u8>> =
        binary.then(|| text_runs(narrow.as_deref().unwrap_or(&request.body)));
    let bodies: Vec<&[u8]> = match &runs {
        Some(runs) => vec![runs],
        None => std::iter::once(&request.body[..])
            .chain(narrow.as_deref())
            .collect(),
    };
    // Runs put together are no form: what was between them is gone.
    let runs_scope = RawScope {
        removed: scope.removed.clone(),
        exclusions: scope.exclusions,
        form: false,
    };
    let scope = if binary { &runs_scope } else { scope };
    if binary {
        signals.push(signal(
            Layer::Semantic,
            "raw-scan-partial",
            "RAW_BODY",
            "The body is binary: only its runs of text were looked at",
        ));
    }
    // The raw scan keeps its own cap, drawn from the shared request budget so
    // the sum across layers stays bounded. What it does not spend is left for
    // nothing after it, but the subtraction keeps the ceiling honest.
    let mut left = RAW_BUDGET.min(budget.bytes_left);
    let start = left;
    let mut readings_left = bodies.len() * RAW_READINGS;
    // An even share, so that one reading cannot use up the others'; what one
    // leaves goes to the rest.
    'bodies: for body in bodies {
        for which in 0..RAW_READINGS {
            // Checked once per reading: coarse enough to stay cheap, fine
            // enough to bound the overrun to one reading's worth of work.
            if budget.out_of_time() {
                break 'bodies;
            }
            let share = left / readings_left;
            readings_left -= 1;
            let (reading, cut) = raw_reading(scope, request, body, which, share);
            let mut unused = share;
            let report = crate::semantic::analyze_within(&reading, &mut unused);
            left = left.saturating_sub(share - unused);
            truncated |= cut || report.truncated.is_some();
            undecoded = undecoded.or(report.undecoded);
            findings.extend(report.findings);
            // The verdict is made; the rest of the work would change nothing.
            if hold.is_none()
                && findings
                    .iter()
                    .any(|f| f.confidence == Confidence::High && f.held.is_none())
            {
                break 'bodies;
            }
        }
    }
    budget.bytes_left -= start - left;
    // One a route excuses must not stand in for one it does not.
    findings.sort_by_key(|found| (std::cmp::Reverse(found.confidence), found.held.is_some()));
    // A finding per kind and place: the readings overlap.
    let mut seen: Vec<(Kind, String)> = Vec::new();
    findings.retain(|found| {
        let key = (found.kind, found.location.clone());
        let new = !seen.contains(&key);
        if new {
            seen.push(key);
        }
        new
    });
    let mut held_back = false;
    for (index, found) in findings.into_iter().enumerate() {
        let certain = found.confidence == Confidence::High;
        if found.held.is_some() {
            held_back = true;
        } else if hold.is_none() {
            // Behaviour counts what the route asked this layer to judge.
            if matches!(mode, Semantic::Block | Semantic::Combine) || decides.contains(&found.kind)
            {
                *points = points.saturating_add(if certain { 5 } else { 2 });
            }
            if certain && *verdict == Action::Allow {
                *verdict = Action::Block { status: BLOCKED };
                *cause = Some(Cause::Semantic { kind: found.kind });
            }
        }
        if index < crate::semantic::MAX_FINDINGS {
            signals.push(Signal {
                layer: Layer::Semantic,
                id: format!("semantic-{}", found.kind.name()),
                category: Some(found.kind.name().to_string()),
                severity: None,
                location: found.location,
                evidence: found.evidence,
                message: format!("The bytes of the body work as {}", found.kind.name())
                    .into_bytes(),
                data: found.detail.into_bytes(),
                confidence: Some(found.confidence),
            });
        }
    }
    if held_back {
        signals.push(signal(
            Layer::Semantic,
            "semantic-held-back",
            "RAW_BODY",
            "The route excludes what was found in the body's bytes",
        ));
    }
    if let Some((location, count)) = undecoded {
        signals.push(signal(
            Layer::Semantic,
            "semantic-decoding-incomplete",
            &location,
            &format!("{count} value(s) were still encoded after the last round of decoding"),
        ));
    }
    if truncated {
        signals.push(signal(
            Layer::Semantic,
            "raw-scan-truncated",
            "RAW_BODY",
            "Only part of the body's bytes were looked at",
        ));
        // As for the semantic layer's own budget: a route that asks this layer
        // to block asked for what was not looked at too.
        // Not for compressed data, which passes on every route. Text under the
        // same header is text.
        if (matches!(mode, Semantic::Block | Semantic::Combine)
            || (crate::category::reads_values(decides) && truncated_body == TruncatedBody::Block))
            && hold.is_none()
            && *verdict == Action::Allow
            && !is_compressed(request)
        {
            *verdict = Action::Block { status: BLOCKED };
            *cause = Some(Cause::SemanticIncomplete);
        }
    }
}

/// What the semantic layer's verdict depends on besides its own findings.
struct SemanticRun<'a> {
    mode: Semantic,
    /// Why nothing it finds may block this request: the rules were told to
    /// let it through.
    hold: Option<&'a str>,
    /// Rules for a kind of attack that matched, to agree with.
    hits: &'a [RuleHit],
    /// Kinds whose category the semantic layer decides: their certain
    /// findings block whatever `mode` is, and their rules did not run.
    decides: &'a [Kind],
    /// What the policy does with what was not inspected whole, which is what
    /// a category the layer decides goes by when the layer runs out of budget.
    truncated_body: TruncatedBody,
}

/// Adds the semantic layer's findings and works out what they mean for the
/// verdict.
fn semantic_signals(
    inputs: Option<(Vec<crate::semantic::Input>, usize)>,
    run: &SemanticRun<'_>,
    signals: &mut Vec<Signal>,
    verdict: &mut Action,
    cause: &mut Option<Cause>,
    points: &mut u32,
    budget: &mut Budget,
) {
    let SemanticRun {
        mode,
        hold,
        hits,
        decides,
        truncated_body,
    } = *run;
    if mode == Semantic::Off && !crate::category::reads_values(decides) {
        return;
    }
    let Some((inputs, nodes_left_out)) = inputs else {
        // Asked for, and not run: that must not pass for "nothing found".
        signals.push(signal(
            Layer::Semantic,
            "semantic-not-run",
            "",
            "The rule engine is switched off, so nothing was parsed for the semantic layer",
        ));
        return;
    };
    // Out of time before this layer ran: leave the request to be let through
    // and the overrun recorded centrally, rather than start work that cannot
    // finish within the deadline.
    if budget.out_of_time() {
        return;
    }
    // The layer keeps its own cap, but draws it from the shared request
    // budget, so the sum across layers stays bounded.
    let mut layer = crate::semantic::BUDGET.min(budget.bytes_left);
    let before = layer;
    let mut report = crate::semantic::analyze_within(&inputs, &mut layer);
    budget.bytes_left -= before - layer;
    // Switched off for the categories the rules decide; it ran only for the
    // ones it decides.
    if mode == Semantic::Off {
        report
            .findings
            .retain(|found| decides.contains(&found.kind));
    }
    // What each finding means, before any is listed: at most MAX_FINDINGS
    // become signals, and the ones that block must not be among those left
    // out, whatever else the request carries.
    let mut decided: Vec<_> = report
        .findings
        .into_iter()
        .map(|found| {
            // A rule tagged for the same kind: anywhere in the request for a
            // certain finding, on the same value for an uncertain one.
            let agreeing = hits
                .iter()
                .filter(|hit| hit.kinds.contains(&found.kind))
                .find(|hit| found.confidence == Confidence::High || hit.matched(&found.location));
            let blocking = if decides.contains(&found.kind) {
                found.confidence == Confidence::High
            } else {
                match mode {
                    Semantic::Block => found.confidence == Confidence::High,
                    Semantic::Combine => agreeing.is_some(),
                    Semantic::Off | Semantic::Record => false,
                }
            };
            (found, agreeing, blocking)
        })
        .collect();
    decided.sort_by_key(|(found, _, blocking)| {
        (
            !(*blocking && found.held.is_none()),
            std::cmp::Reverse(found.confidence),
            found.held.is_some(),
        )
    });
    let left_out = decided.len().saturating_sub(crate::semantic::MAX_FINDINGS);
    let mut held_back: Option<String> = None;
    for (index, (found, agreeing, blocking)) in decided.into_iter().enumerate() {
        // Findings that only inform (`record`, while the layer's false
        // positives are being measured) do not count either.
        if hold.is_none()
            && found.held.is_none()
            && (mode != Semantic::Record || decides.contains(&found.kind))
        {
            *points = points.saturating_add(match found.confidence {
                Confidence::High => 5,
                Confidence::Medium => 2,
            });
        }
        if blocking {
            if let Some(why) = hold {
                held_back.get_or_insert_with(|| why.to_string());
            } else if let Some(held) = found.held {
                held_back.get_or_insert_with(|| match held {
                    Held::Removed => format!(
                        "The rules for {} were removed for this request or excluded by the policy",
                        found.kind.name()
                    ),
                    Held::LeftAlone => format!(
                        "A rule left {} out of the rules for {}",
                        found.location,
                        found.kind.name()
                    ),
                    Held::Excluded => format!(
                        "The policy leaves {} out of the semantic layer for {}",
                        found.location,
                        found.kind.name()
                    ),
                });
            } else if *verdict == Action::Allow {
                *verdict = Action::Block { status: BLOCKED };
                *cause = Some(match agreeing {
                    Some(hit) if mode == Semantic::Combine => Cause::Combined {
                        kind: found.kind,
                        rule_id: hit.rule_id,
                    },
                    _ => Cause::Semantic { kind: found.kind },
                });
            }
        }
        if index >= crate::semantic::MAX_FINDINGS {
            continue;
        }
        let decoded = match found.decoded {
            0 => String::new(),
            rounds => format!(" after {rounds} round(s) of decoding"),
        };
        let agreement = agreeing.map(|hit| {
            // Reported in every mode, so that a record shows what combining
            // would have done. The rule matched its own pattern; that it is
            // the same kind is read from its tags.
            let at = if hit.matched(&found.location) {
                "on the same value"
            } else {
                "elsewhere in the request"
            };
            Signal {
                layer: Layer::Semantic,
                id: "semantic-agrees".to_string(),
                category: Some(found.kind.name().to_string()),
                severity: None,
                location: found.location.clone(),
                evidence: Vec::new(),
                message: format!(
                    "Rule {}, tagged for {}, also matched, {at}",
                    hit.rule_id,
                    found.kind.name()
                )
                .into_bytes(),
                data: Vec::new(),
                confidence: Some(found.confidence),
            }
        });
        signals.push(Signal {
            layer: Layer::Semantic,
            id: format!("semantic-{}", found.kind.name()),
            category: Some(found.kind.name().to_string()),
            severity: None,
            location: found.location,
            evidence: found.evidence,
            message: format!("The value works as {}{decoded}", found.kind.name()).into_bytes(),
            data: found.detail.into_bytes(),
            confidence: Some(found.confidence),
        });
        signals.extend(agreement);
    }
    if left_out > 0 {
        signals.push(signal(
            Layer::Semantic,
            "semantic-findings-left-out",
            "",
            &format!("{left_out} more semantic findings were not listed"),
        ));
    }
    if let Some((location, count)) = report.truncated {
        // What was not looked at may be anything, and a route that asks this
        // layer to block asked for that. Ordinary traffic does not get here.
        signals.push(signal(
            Layer::Semantic,
            "semantic-value-truncated",
            &location,
            &format!(
                "The request has more than {} bytes of values; {count} value(s) were not analyzed, or not to the end",
                crate::semantic::BUDGET
            ),
        ));
        // Combining needs a finding to agree with, and what was not analyzed
        // has none: it is treated as blocking does. A category the layer
        // decides has no rules looking at the rest, so the policy's answer for
        // what is not inspected whole applies.
        if matches!(mode, Semantic::Block | Semantic::Combine)
            || (crate::category::reads_values(decides) && truncated_body == TruncatedBody::Block)
        {
            if let Some(why) = hold {
                held_back.get_or_insert_with(|| why.to_string());
            } else if *verdict == Action::Allow {
                *verdict = Action::Block { status: BLOCKED };
                *cause = Some(Cause::SemanticIncomplete);
            }
        }
    }
    if let Some((location, count)) = report.undecoded {
        signals.push(signal(
            Layer::Semantic,
            "semantic-decoding-incomplete",
            &location,
            &format!("{count} value(s) were still encoded after the last round of decoding"),
        ));
    }
    if let Some(why) = held_back {
        signals.push(signal(
            Layer::Semantic,
            "semantic-held-back",
            "",
            &format!("{why}; the semantic layer did not block"),
        ));
    }
    if nodes_left_out > 0 {
        signals.push(signal(
            Layer::Semantic,
            "semantic-nodes-left-out",
            "XML:/*",
            &format!(
                "{nodes_left_out} text nodes beyond the argument limit were analyzed only as part of the whole text"
            ),
        ));
    }
}

fn decision(
    observing: bool,
    verdict: Action,
    cause: Option<Cause>,
    signals: Vec<Signal>,
    attack: Attack,
) -> Decision {
    let action = if observing { Action::Allow } else { verdict };
    Decision {
        action,
        verdict,
        cause,
        signals,
        attack,
    }
}

/// The most one request can add to its source's score: a request carrying
/// many attacks at once is still one request, and one should not be enough
/// for a ban at any threshold set for repeated behaviour.
pub const MAX_REQUEST_POINTS: u32 = 20;

/// What a request adds to its source's record: `semantic` is what the
/// semantic layer's findings that were not held back scored.
fn attack_of(signals: &[Signal], verdict: Action, cause: Option<&Cause>, semantic: u32) -> Attack {
    let mut attack = Attack {
        points: semantic,
        rules: Vec::new(),
        held: false,
    };
    // Rules that look for an attack carry its category; the ones that add up
    // the score or decide (949110, say) do not, and are not counted twice.
    for signal in signals
        .iter()
        .filter(|signal| signal.layer == Layer::Rules && signal.category.is_some())
    {
        attack.points = attack.points.saturating_add(match signal.severity {
            Some(0..=2) => 5,
            Some(3) => 4,
            Some(4) => 3,
            Some(5) => 2,
            _ => 0,
        });
        if let Ok(id) = signal.id.parse::<u64>() {
            if !attack.rules.contains(&id) {
                attack.rules.push(id);
            }
        }
    }
    let detected = matches!(
        cause,
        Some(Cause::Rule { .. } | Cause::Semantic { .. } | Cause::Combined { .. })
    );
    if detected && matches!(verdict, Action::Block { .. }) {
        attack.points = attack.points.saturating_add(10);
    }
    attack.points = attack.points.min(MAX_REQUEST_POINTS);
    attack
}

/// Checks the request against the interface definition. A request the rules
/// let through (`held`) is reported, not blocked, as for the semantic layer.
fn context_signals(
    context: &ContextPolicy,
    request: &Request,
    parsed: Option<crate::transaction::QueryAndCookies<'_>>,
    held: Option<&str>,
    signals: &mut Vec<Signal>,
    verdict: &mut Action,
    cause: &mut Option<Cause>,
) {
    use crate::context::{ContextMode, Seen, Unknown};
    let Some((query, cookies)) = parsed else {
        signals.push(signal(
            Layer::Context,
            "context-not-run",
            "",
            "The rule engine is switched off, so nothing was parsed for the context layer",
        ));
        return;
    };
    let path = request.uri.split(|&b| b == b'?').next().unwrap_or_default();
    let findings = context.definition.check(
        &Seen {
            method: &request.method,
            path,
            query,
            headers: &request.headers,
            cookies,
            body: &request.body,
            body_truncated: request.body_truncated,
        },
        context.unknown_parameters,
    );
    let mut held_back = false;
    for found in findings {
        // A body cut off is not a request that does not fit: the engine's
        // `truncated_body` decides what that does.
        let would_block = context.mode == ContextMode::Block
            && found.signal != "context-incomplete"
            && found.signal != "context-unchecked"
            && (found.signal != "context-unknown-parameter"
                || context.unknown_parameters == Unknown::Block);
        held_back |= would_block && held.is_some();
        let blocks = would_block && held.is_none();
        if blocks && *verdict == Action::Allow {
            *verdict = Action::Block { status: BLOCKED };
            *cause = Some(Cause::Context {
                signal: found.signal,
            });
        }
        signals.push(Signal {
            layer: Layer::Context,
            id: found.signal.to_string(),
            category: None,
            severity: None,
            location: found.location,
            evidence: Vec::new(),
            message: found.message.into_bytes(),
            data: Vec::new(),
            confidence: None,
        });
    }
    if let (true, Some(why)) = (held_back, held) {
        signals.push(signal(
            Layer::Context,
            "context-held-back",
            "",
            &format!("{why}; the context layer did not block"),
        ));
    }
}

/// Adds the signals of the rules that matched and works out what they mean
/// for the verdict.
/// Returns whether an `allow` let the rest of the request through.
/// A rule that looks for a kind of attack matched, where block mode reaches
/// it.
struct RuleHit {
    rule_id: u64,
    kinds: Vec<Kind>,
    /// Every value it matched, as [`crate::semantic::value_of`] names them.
    values: std::collections::HashSet<(String, String)>,
}

impl RuleHit {
    fn matched(&self, location: &str) -> bool {
        let (collection, member) = crate::semantic::value_of(location);
        self.values
            .contains(&(collection.to_string(), member.to_string()))
    }
}

/// Also returns the matches of rules for a kind of attack, for the semantic
/// layer to compare with.
fn rule_signals(
    matches: Vec<crate::transaction::RuleMatch>,
    signals: &mut Vec<Signal>,
    verdict: &mut Action,
    cause: &mut Option<Cause>,
) -> (bool, Vec<RuleHit>) {
    let mut hits = Vec::new();
    // Where an `allow` puts later rules out of reach in block mode.
    let mut allowed_phase = None;
    let mut allowed_request = false;
    for matched in matches {
        let reachable = !allowed_request && allowed_phase != Some(matched.phase);
        match matched.allows {
            Some(Allowed::Phase) if reachable => allowed_phase = Some(matched.phase),
            Some(Allowed::Request) if reachable => allowed_request = true,
            _ => {}
        }
        // The logging phase records; it runs after the response has gone out
        // and cannot take it back.
        if *verdict == Action::Allow && reachable && matched.phase != 5 {
            if let Some(status) = matched.denies {
                *verdict = Action::Block { status };
                *cause = Some(Cause::Rule {
                    rule_id: matched.rule_id,
                });
            }
        }
        if reachable && matched.phase != 5 && matched.logged {
            let kinds = crate::semantic::agreeing_with(&matched.tags);
            if !kinds.is_empty() {
                hits.push(RuleHit {
                    rule_id: matched.rule_id,
                    kinds,
                    values: matched
                        .locations
                        .iter()
                        .map(|location| {
                            let (collection, member) = crate::semantic::value_of(location);
                            (collection.to_string(), member.to_string())
                        })
                        .collect(),
                });
            }
        }
        // A rule that asks not to be logged is bookkeeping (setting up
        // variables, steering the flow), not an observation.
        if matched.logged {
            signals.push(Signal {
                layer: Layer::Rules,
                id: matched.rule_id.to_string(),
                category: matched
                    .tags
                    .iter()
                    .find_map(|tag| tag.strip_prefix("attack-"))
                    .map(str::to_string),
                severity: matched.severity,
                location: matched.location,
                evidence: matched.evidence,
                message: matched.message,
                data: matched.data,
                confidence: None,
            });
        }
    }
    (allowed_request, hits)
}

impl<'a> Inspection<'a> {
    /// Runs the request phases and decides about the request.
    #[must_use]
    pub fn request(mut self) -> (Decision, ResponseInspection<'a>) {
        // The rules and the semantic layer ask libinjection about the same
        // values; within this call each value is analysed once.
        let _shared = crate::sqli::SharedScope::new();
        let outcome = self.session.request_phases();
        let policy = self.policy;

        let mut signals = Vec::new();
        let mut verdict = Action::Allow;
        let mut cause = None;
        // A policy that cannot be applied as given protects nothing; the
        // request is refused rather than inspected under a guess.
        for problem in policy.problems() {
            signals.push(signal(Layer::Policy, "policy-invalid", "", &problem));
            verdict = Action::Block { status: BLOCKED };
            cause = Some(Cause::InvalidPolicy);
        }
        let unenforced = self.waf.rules.denying_rules_in(&policy.excluded_rules);
        if !unenforced.is_empty() {
            // Not an error: the caller may mean it. But a route whose
            // blocking rule is switched off must not look like any other.
            let ids: Vec<String> = unenforced.iter().map(u64::to_string).collect();
            signals.push(signal(
                Layer::Policy,
                "blocking-rule-excluded",
                "",
                &format!("The policy excludes rules that block: {}", ids.join(", ")),
            ));
        }
        let steering = self.waf.rules.control_rules_in(&policy.excluded_rules);
        if !steering.is_empty() {
            let ids: Vec<String> = steering.iter().map(u64::to_string).collect();
            signals.push(signal(
                Layer::Policy,
                "control-rule-excluded",
                "",
                &format!(
                    "The policy excludes rules that other rules depend on: {}",
                    ids.join(", ")
                ),
            ));
        }
        if !policy.excluded_targets.is_empty() {
            // A rule that blocks, or that changes how the request is read
            // (`ctl:requestBodyProcessor` on a Content-Type), decides more
            // than its own findings when it stops seeing a value. Control
            // rules read only `TX`, which cannot be excluded, so they are
            // not affected and not reported.
            let ranges: Vec<(u64, u64)> = policy
                .excluded_targets
                .iter()
                .map(|exclusion| (exclusion.first, exclusion.last))
                .collect();
            let ids = self.waf.rules.blocking_or_steering_rules_in(&ranges);
            if !ids.is_empty() {
                let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
                signals.push(signal(
                    Layer::Policy,
                    "steering-rule-target-excluded",
                    "",
                    &format!(
                        "The policy takes values away from rules that block or change how the request is processed: {}",
                        ids.join(", ")
                    ),
                ));
            }
        }
        if !policy.variables.is_empty() {
            let fixed = self
                .waf
                .rules
                .unconditional_variables(&policy.excluded_rules);
            for (name, _) in &policy.variables {
                let lower = name.to_ascii_lowercase();
                if let Some((_, rule)) = fixed.iter().find(|(set, _)| *set == lower) {
                    // The policy's value never takes effect, and nothing
                    // else would say so.
                    signals.push(signal(
                        Layer::Policy,
                        "policy-variable-overridden",
                        "",
                        &format!("Rule {rule} sets `{name}` on every request"),
                    ));
                }
            }
        }
        if outcome.mode == Some(EngineMode::Off) {
            // Either the rule files say so or a rule switched the engine off
            // for this request. An empty result must not pass for a clean one.
            signals.push(signal(
                Layer::Rules,
                "rule-engine-off",
                "",
                "The rule engine is switched off",
            ));
        }
        if policy.mode == Mode::Block && self.waf.rules.mode() == EngineMode::DetectionOnly {
            // The policy asks for blocking and the rule files hold it back;
            // that must not look like an ordinary allowed request.
            signals.push(signal(
                Layer::Rules,
                "rules-detection-only",
                "",
                "The rule files ask for detection only; nothing is blocked",
            ));
        }
        if outcome.detection_only_by_rule {
            // A rule held blocking back for this one request. Its matches
            // would otherwise read like findings that were never serious,
            // in observe mode as much as in block mode.
            signals.push(signal(
                Layer::Rules,
                "detection-only-by-rule",
                "",
                "A rule switched this request to detection only; nothing is blocked",
            ));
        }
        if outcome.body_read_as_form {
            // Not a finding that blocks: a rule asked for it. But what the
            // backend takes the body for was not parsed.
            signals.push(signal(
                Layer::Parser,
                "body-read-as-form",
                "REQUEST_BODY",
                "The request body has no type that is parsed and was read as a form, as a rule asked",
            ));
        }
        if outcome.body_read_as_json {
            // Asked for a form, the body was a JSON document and was read as
            // JSON, like application/json: a backend reading it as a form
            // would see other argument names.
            signals.push(signal(
                Layer::Parser,
                "body-read-as-json",
                "REQUEST_BODY",
                "The request body has no type that is parsed and holds a JSON bracket; it was read as JSON instead of as the form a rule asked for",
            ));
        }
        let mut finding = |id: &str, location: &str, message: &str, blocks: bool, why: Cause| {
            signals.push(signal(Layer::Parser, id, location, message));
            if blocks && verdict == Action::Allow {
                verdict = Action::Block { status: BLOCKED };
                cause = Some(why);
            }
        };
        if outcome.arguments_over_limit {
            finding(
                "too-many-arguments",
                "ARGS",
                "The request has more arguments than are inspected",
                policy.too_many_arguments == ReadFailure::Block,
                Cause::TooManyArguments,
            );
        }
        let encoded = declares_an_encoding(self.request) || is_compressed(self.request);
        if encoded {
            finding(
                "body-encoded",
                "REQUEST_BODY",
                "The request body is encoded, and was not decoded to be inspected",
                policy.encoded_body == ReadFailure::Block,
                Cause::EncodedBody,
            );
        }
        if self.request.body_truncated {
            finding(
                "body-truncated",
                "REQUEST_BODY",
                "Only the beginning of the request body was inspected",
                policy.truncated_body == TruncatedBody::Block,
                Cause::TruncatedBody,
            );
        }
        if let Some(error) = &outcome.body_error {
            // The readers of a cut body forgive the cut, so this is an error
            // in what is there. It is the policy's to say: a backend may read
            // what this reader cannot.
            let ambiguous = error == crate::transaction::AMBIGUOUS_CONTENT_TYPE;
            let refuses = if ambiguous {
                policy.ambiguous_content_type == ReadFailure::Block
            } else {
                policy.malformed_body == ReadFailure::Block
            };
            finding(
                "body-malformed",
                "REQUEST_BODY",
                error,
                refuses,
                Cause::MalformedBody,
            );
        }
        if outcome.body_not_parsed {
            finding(
                "body-not-parsed",
                "REQUEST_BODY",
                "The request body is in a format that is not parsed",
                policy.unparsed_body == UnparsedBody::Block,
                Cause::UnparsedBody,
            );
        }
        let outcome_unreadable =
            outcome.body_not_parsed || outcome.body_error.is_some() || outcome.arguments_over_limit;
        let switched_off = outcome.mode == Some(EngineMode::Off);
        let detection_only = outcome.detection_only_by_rule;
        let (allowed, hits) = rule_signals(outcome.matches, &mut signals, &mut verdict, &mut cause);
        // The semantic layer follows what the rules were told for this
        // request; otherwise its findings could not be tuned away at all.
        let hold = if switched_off {
            Some("A rule switched the rule engine off for this request")
        } else if detection_only {
            Some("A rule switched this request to detection only")
        } else if allowed {
            Some("A rule allowed this request")
        } else {
            None
        };
        // Not collected for a layer that is off; it says nothing then.
        let decides = crate::category::decided_kinds(&policy.semantic_categories);
        let inputs = if policy.semantic == Semantic::Off && !crate::category::reads_values(&decides)
        {
            None
        } else {
            self.session.inputs()
        };
        let unreadable = outcome_unreadable;
        let mut semantic_points = 0;
        // One budget for the detection layers: a byte ceiling shared by the
        // semantic layer and the raw scan, and the request's wall-clock
        // deadline. The two layers draw and check it in turn.
        let mut budget = Budget::new(self.deadline);
        semantic_signals(
            inputs,
            &SemanticRun {
                mode: policy.semantic,
                hold,
                hits: &hits,
                decides: &decides,
                truncated_body: policy.truncated_body,
            },
            &mut signals,
            &mut verdict,
            &mut cause,
            &mut semantic_points,
            &mut budget,
        );
        if (unreadable || encoded || form_holds_a_document(self.request))
            && !is_compressed(self.request)
            && policy.raw_scan == RawScan::Semantic
            && !switched_off
        {
            let scope = RawScope {
                removed: self.session.removed_kinds(),
                exclusions: &policy.semantic_exclusions,
                form: declares_a_form(self.request),
            };
            raw_scan_signals(
                self.request,
                &scope,
                policy.semantic,
                &decides,
                policy.truncated_body,
                hold,
                &mut signals,
                &mut verdict,
                &mut cause,
                &mut semantic_points,
                &mut budget,
            );
        }
        if let Some(skip) = policy.context_skipped {
            let (id, why) = match skip {
                ContextSkip::Unavailable => ("context-unavailable", "could not be had"),
                ContextSkip::Refused => ("context-refused", "was refused"),
                ContextSkip::NotChecked => ("context-not-checked", "could not be checked"),
            };
            signals.push(signal(
                Layer::Context,
                id,
                "",
                &format!("The definition {why}, so the context layer was skipped"),
            ));
        }
        if let Some(context) = &policy.context {
            // Out of time: do not start the context layer. Its own node and
            // value limits bound each run, so the deadline guards the entry
            // rather than threading through it.
            if !budget.out_of_time() {
                context_signals(
                    context,
                    self.request,
                    self.session.query_and_cookies(),
                    hold,
                    &mut signals,
                    &mut verdict,
                    &mut cause,
                );
            }
        }
        // The deadline was reached somewhere above: the rest of the request
        // went uninspected. Record the overrun once. The request is let
        // through on this alone (no verdict change); a route that would rather
        // block is served where this signal is turned into one, later.
        if budget.timed_out {
            // Not a detection layer: the budget ran out, the detection layers
            // did not find this. Marking it `Semantic` would count as a
            // semantic hit a request semantic never judged (and inflate the
            // semantic view on a route whose semantic layer is off). Parser,
            // as `budget-memory` already is: the request was taken in, then
            // inspection was cut short.
            signals.push(signal(
                Layer::Parser,
                "budget-exhausted",
                "",
                "Inspection reached its time budget; the rest of the request was not inspected",
            ));
        }
        let next = ResponseInspection {
            session: self.session,
            observing: self.observing,
        };
        // A request the rules let through, switched off or to detection
        // only was told to be fine: it adds nothing.
        let attack = if hold.is_some() {
            Attack {
                held: true,
                ..Attack::default()
            }
        } else {
            attack_of(&signals, verdict, cause.as_ref(), semantic_points)
        };
        (
            decision(self.observing, verdict, cause, signals, attack),
            next,
        )
    }
}

impl<'a> ResponseInspection<'a> {
    /// Moves the inspection onto `request`, the request it began with with
    /// its body left out ([`Request::without_body`]), and lets go of what was
    /// parsed from the body, so that the body can be freed while the
    /// response is still to come. Only where no rule of the response or
    /// logging phases reads the body ([`RuleSet::reads_request_body_late`]):
    /// `false` otherwise, or when `request` is another request or has a body,
    /// and nothing is changed.
    pub fn release_request_body(&mut self, request: &'a Request) -> bool {
        self.session.release_request_body(request)
    }

    /// Runs the response and logging phases and decides about the response.
    /// What the rules learned from the request is still in effect.
    #[must_use]
    pub fn response(mut self, response: &'a Response) -> Decision {
        let outcome = self.session.response_phases(response);
        let mut signals = Vec::new();
        let mut verdict = Action::Allow;
        let mut cause = None;
        if outcome.mode == Some(EngineMode::Off) {
            signals.push(signal(
                Layer::Rules,
                "rule-engine-off",
                "",
                "The rule engine is switched off",
            ));
        }
        if outcome.detection_only_by_rule {
            signals.push(signal(
                Layer::Rules,
                "detection-only-by-rule",
                "",
                "A rule switched this request to detection only; nothing is blocked",
            ));
        }
        if response.body_truncated {
            signals.push(signal(
                Layer::Parser,
                "response-body-truncated",
                "RESPONSE_BODY",
                "Only the beginning of the response body was inspected",
            ));
        }
        rule_signals(outcome.matches, &mut signals, &mut verdict, &mut cause);
        decision(self.observing, verdict, cause, signals, Attack::default())
    }
}

#[cfg(test)]
mod budget_tests {
    use super::{Budget, Deadline, RAW_BUDGET, REQUEST_BYTE_BUDGET};
    use std::time::Duration;

    // A deadline already reached latches `timed_out` on the first check, so
    // every later layer stops too and the overrun is recorded once.
    #[test]
    fn a_reached_deadline_latches() {
        let mut budget = Budget::new(Deadline::after(Duration::ZERO));
        assert!(budget.out_of_time());
        assert!(budget.timed_out);
        assert!(budget.out_of_time()); // still true, without reading the clock
    }

    // No deadline never trips, whatever the clock does.
    #[test]
    fn no_deadline_never_trips() {
        let mut budget = Budget::new(Deadline::none());
        assert!(!budget.out_of_time());
        assert!(!budget.timed_out);
    }

    // The shared ledger must bound the *sum* the two layers inspect while
    // leaving each its own cap. Locks the composition the layers rely on:
    // a per-layer cap raised above the ceiling, or a dropped `min`, breaks it.
    #[test]
    fn two_layers_share_one_byte_budget() {
        let mut shared = REQUEST_BYTE_BUDGET;

        // Semantic draws first, capped at its own budget.
        let semantic_cap = crate::semantic::BUDGET.min(shared);
        assert!(semantic_cap <= crate::semantic::BUDGET);
        shared -= semantic_cap; // worst case: it spends the whole draw.

        // The raw scan draws from what is left, capped at its own budget.
        let raw_cap = RAW_BUDGET.min(shared);
        assert!(raw_cap <= RAW_BUDGET);

        // Neither layer is starved at the factory ceiling, and the sum the two
        // can ever inspect never exceeds the single ceiling.
        assert_eq!(semantic_cap, crate::semantic::BUDGET);
        assert_eq!(raw_cap, RAW_BUDGET);
        assert!(semantic_cap + raw_cap <= REQUEST_BYTE_BUDGET);
    }
}
