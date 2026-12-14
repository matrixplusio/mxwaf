//! False positives on ordinary traffic: how many requests of a recorded set
//! of ordinary browsing the rules, and the rules with the semantic layer,
//! would block.
//!
//! Not part of the gate: the data set is large and not in the repository.
//! Fetch it (see `docs/design/false-positives.md`), convert it with
//! `scripts/fp-convert.py`, then run in release mode:
//!
//!   MXWAF_FP_REQUESTS=<converted file> \
//!     cargo test --release -p mxwaf-rules --test false_positives -- --ignored --nocapture
//!
//! The data set carries session cookies and real host names. Only counts and
//! rule ids are printed, never a request.
//! 数据集带会话 Cookie 与真实主机名：只打印计数与规则编号，不打印请求。

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use mxwaf_engine::{
    Action, Cause, DataFile, Mode, Policy, Request, RuleSet, Semantic, SourceFile, Waf,
};

/// What the Envoy module inspects of a body by default (`inspect_body_bytes`).
const INSPECT_BODY_BYTES: usize = 1 << 20;
/// Requests handed to the threads at a time.
const BATCH: usize = 20_000;

fn corpus_dir() -> PathBuf {
    let dir = std::env::var_os("MXWAF_CRS_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/coreruleset"),
        PathBuf::from,
    );
    assert!(
        dir.join("rules").is_dir(),
        "Core Rule Set not found at {}; run scripts/fetch-crs.sh",
        dir.display()
    );
    dir
}

/// The rule set the gateway image carries, read the way the module reads it.
fn core_rule_set() -> Waf {
    let dir = corpus_dir();
    let mut sources = Vec::new();
    let mut data = Vec::new();
    let mut paths = vec![dir.join("crs-setup.conf.example"), dir.join("rules")];
    // `MXWAF_FP_EXTRA_RULES=<file>` loads one more file after the rule set,
    // such as an exclusion file.
    if let Some(extra) = std::env::var_os("MXWAF_FP_EXTRA_RULES") {
        paths.push(PathBuf::from(extra));
    }
    for path in paths {
        mxwaf_rules::collect(&path, &mut sources, &mut data).expect("rule files");
    }
    let sources: Vec<SourceFile> = sources
        .iter()
        .map(|(name, text)| SourceFile { name, text })
        .collect();
    let data: Vec<DataFile> = data
        .iter()
        .map(|(name, content)| DataFile { name, content })
        .collect();
    Waf::new(RuleSet::compile(&sources, &data).expect("rules load"))
}

fn unhex(field: &str) -> Vec<u8> {
    assert!(field.len().is_multiple_of(2), "odd hex field");
    (0..field.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&field[at..at + 2], 16).expect("hex"))
        .collect()
}

/// One line of the converted file (see `scripts/fp-convert.py`).
fn request(line: &str) -> Request {
    let mut fields = line.split(' ');
    let mut next = || unhex(fields.next().expect("field"));
    let method = next();
    let uri = next();
    let mut body = next();
    let headers = fields
        .map(|pair| {
            let (name, value) = pair.split_once(':').expect("header pair");
            (unhex(name), unhex(value))
        })
        .collect();
    let body_truncated = body.len() > INSPECT_BODY_BYTES;
    body.truncate(INSPECT_BODY_BYTES);
    Request {
        method,
        uri,
        protocol: b"HTTP/1.1".to_vec(),
        headers,
        body,
        body_truncated,
        ..Request::default()
    }
}

/// Why a request was blocked, as one counting key.
fn reason(cause: Option<&Cause>) -> String {
    match cause {
        None => "none".to_string(),
        Some(Cause::Rule { rule_id }) => format!("rule {rule_id}"),
        Some(Cause::Semantic { kind }) => format!("semantic {}", kind.name()),
        Some(Cause::Combined { kind, rule_id }) => {
            format!("combined {} with rule {rule_id}", kind.name())
        }
        Some(other) => format!("{other:?}"),
    }
}

#[derive(Default)]
struct Tally {
    requests: usize,
    blocked: usize,
    by_reason: BTreeMap<String, usize>,
    /// Requests where a rule for an attack and the semantic layer agreed.
    agreeing: usize,
    /// Requests with a semantic finding of high confidence.
    semantic_high: usize,
    /// For requests the score blocked: each detection rule that added to it.
    scored_by: BTreeMap<u64, usize>,
    /// For requests blocked as unparsed: the media type they declared.
    unparsed_types: BTreeMap<String, usize>,
    /// For requests the score blocked: each scoring rule that matched a
    /// cookie, with the cookie's name (names only, never values).
    cookie_names: BTreeMap<String, usize>,
    /// For requests the score blocked: each scoring rule and where it
    /// matched, as a collection (a header by its name; cookies and arguments
    /// without theirs, which can identify a site or a session).
    scored_at: BTreeMap<String, usize>,
}

impl Tally {
    fn add(&mut self, other: Tally) {
        self.requests += other.requests;
        self.blocked += other.blocked;
        self.agreeing += other.agreeing;
        self.semantic_high += other.semantic_high;
        for (reason, count) in other.by_reason {
            *self.by_reason.entry(reason).or_default() += count;
        }
        for (rule, count) in other.scored_by {
            *self.scored_by.entry(rule).or_default() += count;
        }
        for (kind, count) in other.unparsed_types {
            *self.unparsed_types.entry(kind).or_default() += count;
        }
        for (name, count) in other.cookie_names {
            *self.cookie_names.entry(name).or_default() += count;
        }
        for (place, count) in other.scored_at {
            *self.scored_at.entry(place).or_default() += count;
        }
    }
}

fn tally(waf: &Waf, policy: &Policy, requests: &[Request]) -> Tally {
    let mut tally = Tally::default();
    for request in requests {
        let decision = waf.inspect(request, policy);
        tally.requests += 1;
        if decision.verdict != Action::Allow {
            tally.blocked += 1;
            *tally
                .by_reason
                .entry(reason(decision.cause.as_ref()))
                .or_default() += 1;
            match decision.cause {
                Some(Cause::Rule { .. }) => {
                    // Rules with a severity add to the score; the ones that
                    // add it up and report have none.
                    let mut rules: Vec<u64> = decision
                        .signals
                        .iter()
                        .filter(|s| s.layer == mxwaf_engine::Layer::Rules && s.severity.is_some())
                        .filter_map(|s| s.id.parse().ok())
                        .collect();
                    let mut places: Vec<String> = decision
                        .signals
                        .iter()
                        .filter(|s| s.layer == mxwaf_engine::Layer::Rules && s.severity.is_some())
                        .map(|s| {
                            let (collection, member) =
                                s.location.split_once(':').unwrap_or((&s.location, ""));
                            if collection == "REQUEST_HEADERS" {
                                format!("{} {collection}:{}", s.id, member.to_ascii_lowercase())
                            } else {
                                format!("{} {collection}", s.id)
                            }
                        })
                        .collect();
                    let mut cookies: Vec<String> = decision
                        .signals
                        .iter()
                        .filter(|s| s.layer == mxwaf_engine::Layer::Rules && s.severity.is_some())
                        .filter_map(|s| {
                            s.location
                                .strip_prefix("REQUEST_COOKIES:")
                                .map(|name| format!("{} {name}", s.id))
                        })
                        .collect();
                    cookies.sort();
                    cookies.dedup();
                    for cookie in cookies {
                        *tally.cookie_names.entry(cookie).or_default() += 1;
                    }
                    places.sort();
                    places.dedup();
                    for place in places {
                        *tally.scored_at.entry(place).or_default() += 1;
                    }
                    rules.sort_unstable();
                    rules.dedup();
                    for rule in rules {
                        *tally.scored_by.entry(rule).or_default() += 1;
                    }
                }
                Some(Cause::UnparsedBody) => {
                    // The media type only; parameters can carry boundaries
                    // and identifiers.
                    let kind = request
                        .headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
                        .map(|(_, value)| {
                            let value = String::from_utf8_lossy(value).to_ascii_lowercase();
                            value.split(';').next().unwrap_or("").trim().to_string()
                        })
                        .unwrap_or_else(|| "(none)".to_string());
                    *tally.unparsed_types.entry(kind).or_default() += 1;
                }
                _ => {}
            }
        }
        if decision.signals.iter().any(|s| s.id == "semantic-agrees") {
            tally.agreeing += 1;
        }
        if decision.signals.iter().any(|s| {
            s.layer == mxwaf_engine::Layer::Semantic
                && s.confidence == Some(mxwaf_engine::Confidence::High)
        }) {
            tally.semantic_high += 1;
        }
    }
    tally
}

fn report(name: &str, tally: &Tally) {
    let rate = 100.0 * tally.blocked as f64 / tally.requests.max(1) as f64;
    println!(
        "{name}: {} of {} blocked ({rate:.3}%); semantic high on {}, agreeing on {}",
        tally.blocked, tally.requests, tally.semantic_high, tally.agreeing
    );
    let mut reasons: Vec<_> = tally.by_reason.iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    for (reason, count) in reasons.iter().take(15) {
        println!("    {count:>8}  {reason}");
    }
    let top = |map: &BTreeMap<String, usize>| {
        let mut list: Vec<_> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        list.truncate(12);
        list
    };
    let scored: BTreeMap<String, usize> = tally
        .scored_by
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    if !scored.is_empty() {
        println!("  rules that added to a blocking score:");
        for (rule, count) in top(&scored) {
            println!("    {count:>8}  {rule}");
        }
    }
    if !tally.scored_at.is_empty() {
        println!("  where they matched:");
        for (place, count) in top(&tally.scored_at) {
            println!("    {count:>8}  {place}");
        }
    }
    if !tally.cookie_names.is_empty() && std::env::var_os("MXWAF_FP_COOKIE_NAMES").is_some() {
        println!("  cookies the scoring rules matched, by name:");
        let mut list: Vec<_> = tally.cookie_names.iter().collect();
        list.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (name, count) in list.iter().take(40) {
            println!("    {count:>8}  {name}");
        }
    }
    if !tally.unparsed_types.is_empty() {
        println!("  media types of bodies not parsed:");
        for (kind, count) in top(&tally.unparsed_types) {
            println!("    {count:>8}  {kind}");
        }
    }
}

#[test]
#[ignore = "needs the converted data set; see the module documentation"]
fn false_positives_on_ordinary_browsing() {
    let path = std::env::var_os("MXWAF_FP_REQUESTS").expect("MXWAF_FP_REQUESTS");
    let limit: usize = std::env::var("MXWAF_FP_LIMIT")
        .ok()
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(usize::MAX);
    let waf = core_rule_set();
    let level = |level: &str, semantic: Semantic, form: bool, plain: bool| {
        let mut variables = vec![
            (
                "blocking_paranoia_level".to_string(),
                level.as_bytes().to_vec(),
            ),
            (
                "detection_paranoia_level".to_string(),
                level.as_bytes().to_vec(),
            ),
        ];
        if form {
            // The rule set's own switch: a body of no known type is read as a
            // form, and inspected, instead of refused unread.
            variables.push(("enforce_bodyproc_urlencoded".to_string(), b"1".to_vec()));
        }
        if plain {
            // The rule set's default list of accepted types, with text/plain.
            variables.push((
                "allowed_request_content_type".to_string(),
                b"|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain|".to_vec(),
            ));
        }
        Policy {
            mode: Mode::Block,
            semantic,
            variables,
            // The baseline in docs/design/false-positives.md counts what these
            // refuse: the defaults, which pass them, would count none.
            unparsed_body: mxwaf_engine::UnparsedBody::Block,
            truncated_body: mxwaf_engine::TruncatedBody::Block,
            ..Policy::default()
        }
    };
    // `record` blocks exactly what the rules alone block, so it stands for
    // the rules alone and also counts what the semantic layer saw.
    let all = [
        (
            "pl1",
            "PL1 rules only (semantic record)",
            level("1", Semantic::Record, false, false),
        ),
        (
            "pl1-combine",
            "PL1 semantic combine",
            level("1", Semantic::Combine, false, false),
        ),
        (
            "pl1-block",
            "PL1 semantic block",
            level("1", Semantic::Block, false, false),
        ),
        (
            "pl2",
            "PL2 rules only (semantic record)",
            level("2", Semantic::Record, false, false),
        ),
        (
            "pl2-combine",
            "PL2 semantic combine",
            level("2", Semantic::Combine, false, false),
        ),
        (
            "pl1-form",
            "PL1 rules only, unknown bodies read as forms",
            level("1", Semantic::Record, true, false),
        ),
        (
            "pl1-plain",
            "PL1 rules only, unknown bodies read as forms, text/plain accepted",
            level("1", Semantic::Record, true, true),
        ),
        (
            "pl1-accept-plain",
            "PL1 rules only, text/plain accepted (load mxwaf-defaults.conf with MXWAF_FP_EXTRA_RULES)",
            level("1", Semantic::Record, false, true),
        ),
        (
            "pl1-plain-combine",
            "PL1 semantic combine, unknown bodies read as forms, text/plain accepted",
            level("1", Semantic::Combine, true, true),
        ),
    ];
    // `MXWAF_FP_POLICIES=pl1,pl1-form` runs only those.
    let wanted = std::env::var("MXWAF_FP_POLICIES").ok();
    let policies: Vec<(&str, Policy)> = all
        .into_iter()
        .filter(|(key, _, _)| {
            wanted
                .as_deref()
                .is_none_or(|list| list.split(',').any(|w| w == *key))
        })
        .map(|(_, name, policy)| (name, policy))
        .collect();
    assert!(!policies.is_empty(), "no policy selected");
    let mut totals: Vec<Tally> = policies.iter().map(|_| Tally::default()).collect();
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    let reader = BufReader::new(std::fs::File::open(&path).expect("open requests"));
    let mut lines = reader.lines();
    let mut seen = 0;
    loop {
        let batch: Vec<Request> = lines
            .by_ref()
            .take(BATCH.min(limit - seen))
            .map(|line| request(&line.expect("read line")))
            .collect();
        if batch.is_empty() {
            break;
        }
        seen += batch.len();
        let chunk = batch.len().div_ceil(threads);
        for (index, (_, policy)) in policies.iter().enumerate() {
            let parts: Vec<Tally> = std::thread::scope(|scope| {
                batch
                    .chunks(chunk)
                    .map(|part| scope.spawn(|| tally(&waf, policy, part)))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|handle| handle.join().expect("thread"))
                    .collect()
            });
            for part in parts {
                totals[index].add(part);
            }
        }
        if seen >= limit {
            break;
        }
    }
    for ((name, _), tally) in policies.iter().zip(&totals) {
        report(name, tally);
    }
}
