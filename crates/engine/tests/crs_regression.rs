//! The Core Rule Set's own regression cases, run against the engine.
//!
//! Every case that does not pass is listed, with its reason, in
//! `crs_regression_failures.txt` next to this file. The test compares that
//! list with what actually happens, exactly and in both directions: a case
//! that starts failing fails the test, and so does one that starts passing
//! until its line is removed. The pass rate can therefore only change by
//! editing a file that is under review.
//!
//! What this is not: the upstream test tool drives a whole web server and
//! reads its log. Here the engine is called directly, so cases that depend on
//! the server (a status code it returns, a request it rejects before any rule
//! runs) are counted separately as not applicable rather than as passes.
//!
//! How a case becomes a request follows the upstream tool as far as its
//! documentation goes; the defaults for fields a case leaves out (method
//! `GET`, target `/`, `HTTP/1.1`, and the headers it adds for a body) are
//! recalled from that tool, not checked against its source.

mod ftw;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ftw::{corpus_files, is_case_file, load, regression_dir, Stage};
use mxwaf_engine::{
    DataFile, Decision, Layer, Policy, Request, Response, RuleSet, SourceFile, Waf,
};

fn ledger_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/crs_regression_failures.txt")
}

fn rules_dir() -> PathBuf {
    // The regression cases live in <corpus>/tests/regression/tests.
    regression_dir().join("../../../rules")
}

fn files(dir: &Path, extension: &str) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("read rules directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == extension))
        .map(|path| {
            let name = path
                .file_name()
                .expect("file name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read(&path).expect("read file"))
        })
        .collect();
    found.sort();
    found
}

fn core_rule_set() -> Waf {
    let dir = rules_dir();
    let setup = std::fs::read(dir.join("../crs-setup.conf.example")).expect("read setup file");
    let mut texts = vec![("crs-setup.conf.example".to_string(), setup)];
    texts.extend(files(&dir, "conf"));
    let texts: Vec<(String, String)> = texts
        .into_iter()
        .map(|(name, bytes)| (name, String::from_utf8(bytes).expect("rule file is UTF-8")))
        .collect();
    let sources: Vec<SourceFile> = texts
        .iter()
        .map(|(name, text)| SourceFile { name, text })
        .collect();
    let data_files = files(&dir, "data");
    let data: Vec<DataFile> = data_files
        .iter()
        .map(|(name, content)| DataFile { name, content })
        .collect();
    Waf::new(RuleSet::compile(&sources, &data).expect("the Core Rule Set loads"))
}

/// The settings upstream runs its regression suite with (its
/// `tests/docker-compose.yml`): every paranoia level, detection only, and
/// the argument and file limits some cases are written against.
fn upstream_policy() -> Policy {
    let variable = |name: &str, value: &str| (name.to_string(), value.as_bytes().to_vec());
    Policy {
        variables: vec![
            variable("blocking_paranoia_level", "4"),
            variable("detection_paranoia_level", "4"),
            // These two are not in upstream's compose file: they are the
            // defaults of the container image it runs (recalled, not
            // checked), which two cases rely on. The other four are.
            variable("arg_name_length", "100"),
            variable("max_num_args", "255"),
            variable("arg_length", "400"),
            variable("total_arg_length", "6400"),
            variable("max_file_size", "64100"),
            variable("combined_file_sizes", "65535"),
        ],
        // Counting arguments is the rule set's business in these cases.
        max_arguments: usize::MAX,
        ..Policy::default()
    }
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
    {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6 | u32::from(digit)) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// A request given as raw bytes, split the way a server would split it: the
/// request line, header lines up to the empty line, and the rest as body.
/// Anything a server would have to interpret further (a chunked body, a
/// request line that does not have three parts) is left to the server.
fn raw_request(encoded: &str) -> Option<Request> {
    let raw = base64(encoded)?;
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut lines = raw[..head_end]
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let request_line = lines.next()?;
    let first = request_line.iter().position(|&b| b == b' ')?;
    let last = request_line.iter().rposition(|&b| b == b' ')?;
    if first == last {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        let colon = line.iter().position(|&b| b == b':')?;
        headers.push((
            line[..colon].to_vec(),
            line[colon + 1..].trim_ascii().to_vec(),
        ));
    }
    if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(b"transfer-encoding"))
    {
        return None;
    }
    Some(Request {
        method: request_line[..first].to_vec(),
        uri: request_line[first + 1..last].to_vec(),
        protocol: request_line[last + 1..].to_vec(),
        headers,
        body: raw[head_end + 4..].to_vec(),
        body_truncated: false,
        remote_addr: Some("127.0.0.1".parse().expect("an address")),
    })
}

/// The one template upstream's cases use: `{{ "text" | repeat N }}`.
fn expand_templates(data: &str) -> String {
    let mut out = String::new();
    let mut rest = data;
    while let Some(start) = rest.find("{{") {
        let Some(end) = rest[start..].find("}}") else {
            break;
        };
        let inner = rest[start + 2..start + end].trim();
        let repeated = inner
            .strip_prefix('"')
            .and_then(|after| after.split_once("\" | repeat "))
            .and_then(|(text, count)| Some(text.repeat(count.trim().parse().ok()?)));
        out.push_str(&rest[..start]);
        match repeated {
            Some(text) => out.push_str(&text),
            // Not a template this test knows: keep it as written.
            None => out.push_str(&rest[start..start + end + 2]),
        }
        rest = &rest[start + end + 2..];
    }
    out.push_str(rest);
    out
}

fn request(stage: &Stage) -> Request {
    let input = &stage.input;
    if let Some(request) = input.encoded_request.as_deref().and_then(raw_request) {
        return request;
    }
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = input
        .headers
        .iter()
        .map(|(name, value)| (name.clone().into_bytes(), value.clone().into_bytes()))
        .collect();
    let body = expand_templates(input.data.as_deref().unwrap_or_default()).into_bytes();
    if input.autocomplete_headers != Some(false) {
        let mut add = |name: &str, value: String| {
            if !headers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(name.as_bytes()))
            {
                headers.push((name.as_bytes().to_vec(), value.into_bytes()));
            }
        };
        if input.data.is_some() {
            add(
                "Content-Type",
                "application/x-www-form-urlencoded".to_string(),
            );
        }
        // A POST carries a length even when it carries no body.
        if input.data.is_some() || input.method.as_deref() == Some("POST") {
            add("Content-Length", body.len().to_string());
        }
        add("Connection", "close".to_string());
    }
    Request {
        method: input
            .method
            .clone()
            .unwrap_or_else(|| "GET".to_string())
            .into_bytes(),
        uri: input
            .uri
            .clone()
            .unwrap_or_else(|| "/".to_string())
            .into_bytes(),
        protocol: input
            .version
            .clone()
            .unwrap_or_else(|| "HTTP/1.1".to_string())
            .into_bytes(),
        headers,
        body,
        body_truncated: false,
        remote_addr: Some("127.0.0.1".parse().expect("an address")),
    }
}

/// What the test backend answers. Upstream runs its cases against a small
/// server whose `/reflect` endpoint returns whatever the request body asks
/// for (a status, headers, a body), which is how the response rules get
/// something to look at; any other request gets an empty 200.
fn backend_response(sent: &Request) -> Response {
    use yaml_rust2::{Yaml, YamlLoader};
    let mut response = Response {
        status: 200,
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![(b"Content-Type".to_vec(), b"text/plain".to_vec())],
        body: Vec::new(),
        body_truncated: false,
    };
    let path = sent.uri.split(|&b| b == b'?').next().unwrap_or_default();
    if path != b"/reflect" {
        return response;
    }
    // The instructions are JSON, which a YAML reader reads as well.
    let Ok(text) = std::str::from_utf8(&sent.body) else {
        return response;
    };
    let Some(Yaml::Hash(fields)) = YamlLoader::load_from_str(text)
        .ok()
        .and_then(|mut docs| docs.pop())
    else {
        return response;
    };
    for (key, value) in &fields {
        match (key.as_str(), value) {
            (Some("status"), Yaml::Integer(status)) => {
                response.status = u16::try_from(*status).unwrap_or(200);
            }
            (Some("body"), Yaml::String(body)) => response.body = body.clone().into_bytes(),
            (Some("headers"), Yaml::Hash(headers)) => {
                for (name, value) in headers {
                    if let (Some(name), Some(value)) = (name.as_str(), value.as_str()) {
                        response.headers.retain(|(existing, _)| {
                            !existing.eq_ignore_ascii_case(name.as_bytes())
                        });
                        response
                            .headers
                            .push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
                    }
                }
            }
            _ => {}
        }
    }
    response
}

/// The rule matches as a server would log them, close enough for the
/// patterns the cases apply: one line per match, in the reference
/// implementation's `[key "value"]` form.
fn log_of(decision: &Decision) -> String {
    let mut log = String::new();
    for signal in decision.signals.iter().filter(|s| s.id == "body-malformed") {
        // A body the engine refuses to parse, in the reference
        // implementation's wording, which some cases look for.
        let message = String::from_utf8_lossy(&signal.message);
        if let Some(reason) = message.strip_prefix("invalid multipart body: ") {
            let _ = writeln!(log, "Multipart parsing error: Multipart: {reason}");
        }
    }
    for signal in decision.signals.iter().filter(|s| s.layer == Layer::Rules) {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let _ = writeln!(
            log,
            "ModSecurity: Warning. [id \"{}\"] [msg \"{}\"] [data \"{}\"]",
            signal.id,
            text(&signal.message),
            text(&signal.data),
        );
    }
    log
}

enum Verdict {
    Pass,
    /// The rules behave as the case expects, and on top of that the engine
    /// itself objects to the request (a body it cannot parse, say). Upstream
    /// expects such a request to go through; under the default policy it
    /// would not. Counted on its own, neither as a pass nor as a failure.
    Stricter(String),
    Fail(String),
    NotApplicable(&'static str),
}

/// Cases whose outcome is decided by the HTTP server in front of the rule
/// engine, with the reason. Upstream keeps the same kind of list for every
/// server it tests against; this is the one for a gateway built on Envoy.
const DECIDED_BY_THE_SERVER: [(&str, &str); 3] = [
    (
        "920181-1",
        "Content-Length together with Transfer-Encoding is rejected before any rule runs",
    ),
    (
        "921140-1",
        "a header value with a bare CR is rejected before any rule runs",
    ),
    (
        "920640-5",
        "a body without Content-Length cannot be sent over HTTP/1.1",
    ),
];

/// Cases whose expectation upstream itself overrides for servers that, like
/// ours, hand repeated headers to the engine separately (its
/// `nginx-overrides.yaml`). The case as written describes a server that
/// joins them into one.
const EXPECTED_INSTEAD: [(&str, &[u32]); 1] = [("920620-1", &[920_620])];

fn judge(waf: &Waf, policy: &Policy, stage: &Stage, id: &str) -> Verdict {
    let overridden = EXPECTED_INSTEAD.iter().find(|(listed, _)| *listed == id);
    let mut output = stage.output.clone();
    if let Some((_, expected)) = overridden {
        output.expect_ids = expected.to_vec();
        output.no_expect_ids.clear();
    }
    let output = &output;
    if stage
        .input
        .encoded_request
        .as_deref()
        .is_some_and(|raw| raw_request(raw).is_none())
    {
        return Verdict::NotApplicable("a raw request that only an HTTP server can interpret");
    }
    if output.expect_error == Some(true) {
        return Verdict::NotApplicable("expects the server to refuse the connection");
    }
    let checks_log = !output.expect_ids.is_empty()
        || !output.no_expect_ids.is_empty()
        || output.match_regex.is_some()
        || output.no_match_regex.is_some();
    if !checks_log {
        return Verdict::NotApplicable("only checks the status code the server returns");
    }

    let sent = request(stage);
    let answer = backend_response(&sent);
    let (mut decision, inspection) = waf.begin(&sent, policy).request();
    decision
        .signals
        .extend(inspection.response(&answer).signals);
    let logged: Vec<u32> = decision
        .signals
        .iter()
        .filter(|signal| signal.layer == Layer::Rules)
        .filter_map(|signal| signal.id.parse().ok())
        .collect();
    let missing: Vec<u32> = output
        .expect_ids
        .iter()
        .copied()
        .filter(|id| !logged.contains(id))
        .collect();
    if !missing.is_empty() {
        return Verdict::Fail(format!("expected {missing:?}, logged {logged:?}"));
    }
    let unwanted: Vec<u32> = output
        .no_expect_ids
        .iter()
        .copied()
        .filter(|id| logged.contains(id))
        .collect();
    if !unwanted.is_empty() {
        return Verdict::Fail(format!("must not log {unwanted:?}"));
    }
    let log = log_of(&decision);
    for (pattern, wanted) in [(&output.match_regex, true), (&output.no_match_regex, false)] {
        let Some(pattern) = pattern else { continue };
        // Byte mode, with `.` crossing line breaks: logged data may hold both.
        let compiled = regex::bytes::RegexBuilder::new(pattern)
            .unicode(false)
            .dot_matches_new_line(true)
            .build();
        let Ok(compiled) = compiled else {
            return Verdict::NotApplicable("a log pattern this test cannot compile");
        };
        if compiled.is_match(log.as_bytes()) != wanted {
            let relation = if wanted { "does not match" } else { "matches" };
            return Verdict::Fail(format!("log {relation} `{pattern}`; logged {logged:?}"));
        }
    }
    // Only where the case asserts that nothing is wrong: a case that expects
    // a rule to match is about that rule, whatever else is found.
    let expects_clean = output.expect_ids.is_empty() && output.match_regex.is_none();
    let objection = decision
        .signals
        .iter()
        .find(|signal| signal.layer == Layer::Parser);
    match objection {
        Some(signal) if expects_clean => Verdict::Stricter(signal.id.clone()),
        _ => Verdict::Pass,
    }
}

#[test]
fn core_rule_set_regression() {
    let waf = core_rule_set();
    let policy = upstream_policy();
    let dir = regression_dir();

    let mut passed = 0usize;
    let mut stricter: Vec<String> = Vec::new();
    let mut not_applicable: BTreeMap<&str, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    for path in corpus_files(&dir) {
        if !is_case_file(&path) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("regression file is UTF-8");
        // The one file upstream keeps commented out has no cases.
        let Ok(file) = load(&source) else { continue };
        // Cases are addressed the way upstream does: by the file's name.
        let rule = path
            .file_stem()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        for case in &file.cases {
            // A case passes when every stage does; the first stage that does
            // not decides how it is counted.
            let id = format!("{rule}-{}", case.test_id);
            let mut result = Verdict::Pass;
            for stage in &case.stages {
                match judge(&waf, &policy, stage, &id) {
                    Verdict::Pass => {}
                    other => {
                        result = other;
                        break;
                    }
                }
            }
            if DECIDED_BY_THE_SERVER
                .iter()
                .any(|(listed, _)| *listed == id)
            {
                // The entry excuses a failure and nothing else: a case on
                // this list that passes has outlived its entry.
                result = match result {
                    Verdict::Fail(_) => {
                        Verdict::NotApplicable("decided by the HTTP server in front of the engine")
                    }
                    _ => Verdict::Fail("listed as decided by the server, but it passes".into()),
                };
            }
            if std::env::var("MXWAF_SHOW_CASE").is_ok_and(|wanted| wanted == id) {
                for stage in &case.stages {
                    let sent = request(stage);
                    let answer = backend_response(&sent);
                    let (mut decision, inspection) = waf.begin(&sent, &policy).request();
                    decision
                        .signals
                        .extend(inspection.response(&answer).signals);
                    println!("{id}: {answer:?}\n{}", log_of(&decision));
                    for signal in &decision.signals {
                        let message = String::from_utf8_lossy(&signal.message);
                        println!("  signal {:?} {}: {message}", signal.layer, signal.id);
                    }
                    println!(
                        "  body: {:?}",
                        String::from_utf8_lossy(&sent.body)
                            .chars()
                            .take(300)
                            .collect::<String>()
                    );
                    println!(
                        "  headers: {:?}",
                        sent.headers
                            .iter()
                            .map(|(n, v)| format!(
                                "{}: {}",
                                String::from_utf8_lossy(n),
                                String::from_utf8_lossy(v)
                            ))
                            .filter(|h| h.to_ascii_lowercase().starts_with("content-"))
                            .collect::<Vec<_>>()
                    );
                }
            }
            match result {
                Verdict::Pass => passed += 1,
                Verdict::Stricter(why) => stricter.push(format!("{id}: {why}")),
                Verdict::NotApplicable(why) => *not_applicable.entry(why).or_default() += 1,
                Verdict::Fail(why) => failures.push(format!("{id}: {why}")),
            }
        }
    }
    failures.sort();

    let skipped: usize = not_applicable.values().sum();
    let judged = passed + failures.len();
    println!(
        "regression: {passed} passed, {} failed, {skipped} not applicable; pass rate {:.2}% of {judged}",
        failures.len(),
        100.0 * passed as f64 / judged as f64
    );
    println!(
        "  stricter than the case expects ({}): the rules agree with it, the engine objects to the request",
        stricter.len()
    );
    let mut by_objection: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for entry in &stricter {
        let (case, why) = entry.split_once(": ").unwrap_or((entry, ""));
        by_objection.entry(why).or_default().push(case);
    }
    for (why, cases) in &by_objection {
        println!("    {why} ({}): {}", cases.len(), cases.join(" "));
    }
    for (why, count) in &not_applicable {
        println!("  not applicable ({count}): {why}");
    }
    let mut by_rule: BTreeMap<&str, usize> = BTreeMap::new();
    for failure in &failures {
        *by_rule.entry(&failure[..3]).or_default() += 1;
    }
    println!("  failures by rule file: {by_rule:?}");

    let actual: String = failures.iter().map(|f| format!("{f}\n")).collect();
    if std::env::var_os("MXWAF_UPDATE_LEDGER").is_some() {
        std::fs::write(ledger_path(), &actual).expect("write the ledger");
    }
    // The ledger pins the failures; these pin everything else. A case that
    // slides from "passed" into one of the groups outside the pass rate
    // would otherwise leave the rate where it was.
    assert_eq!(
        (passed, stricter.len(), skipped),
        (5182, 21, 28),
        "passed, stricter than expected, not applicable"
    );
    // An empty ledger and a missing one must not look the same.
    let recorded = std::fs::read_to_string(ledger_path()).expect("read the ledger");
    let recorded: Vec<&str> = recorded.lines().collect();
    let newly_failing: Vec<&String> = failures
        .iter()
        .filter(|f| !recorded.contains(&f.as_str()))
        .collect();
    let no_longer: Vec<&&str> = recorded
        .iter()
        .filter(|r| !failures.iter().any(|f| f == *r))
        .collect();
    assert!(
        newly_failing.is_empty() && no_longer.is_empty(),
        "the ledger of failing cases is out of date.\n\
         failing now but not recorded ({}):\n{}\n\
         recorded but not failing this way any more ({}):\n{}\n\
         If the change is intended, rerun with MXWAF_UPDATE_LEDGER=1 and review the diff.",
        newly_failing.len(),
        newly_failing
            .iter()
            .take(20)
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n"),
        no_longer.len(),
        no_longer
            .iter()
            .take(20)
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

fn decisions_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/crs_decisions.txt")
}

/// Every decision on the regression cases, request and response, under
/// three policies, against those of the engine before attack categories had
/// a source (dev ee4ff67): one FNV-1a digest per rule file and policy, over
/// the verdict, the cause and every signal. With no category switched,
/// nothing the engine decides or reports may differ from that.
/// `MXWAF_WRITE_DECISIONS=1` writes the file instead of comparing.
#[test]
fn decisions_are_those_recorded_before_categories() {
    use mxwaf_engine::{Mode, Semantic};
    let waf = core_rule_set();
    let observe = upstream_policy();
    let block = Policy {
        mode: Mode::Block,
        semantic: Semantic::Block,
        ..upstream_policy()
    };
    let combine = Policy {
        mode: Mode::Block,
        semantic: Semantic::Combine,
        ..upstream_policy()
    };
    let policies = [
        ("observe", &observe),
        ("block", &block),
        ("combine", &combine),
    ];
    let mut out = String::new();
    let mut stages = 0usize;
    for path in corpus_files(&regression_dir()) {
        if !is_case_file(&path) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("regression file is UTF-8");
        let Ok(file) = load(&source) else { continue };
        let rule = path
            .file_stem()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        for (name, policy) in policies {
            let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
            for case in &file.cases {
                for (at, stage) in case.stages.iter().enumerate() {
                    let sent = request(stage);
                    let answer = backend_response(&sent);
                    let (decision, inspection) = waf.begin(&sent, policy).request();
                    let response = inspection.response(&answer);
                    let text = format!(
                        "{} {at} {:?} {:?} {:?} {:?} {:?} {:?}",
                        case.test_id,
                        decision.action,
                        decision.verdict,
                        decision.cause,
                        decision.signals,
                        response.verdict,
                        response.signals
                    );
                    for byte in text.bytes() {
                        digest = (digest ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
                    }
                    stages += 1;
                }
            }
            let _ = writeln!(out, "{rule} {name} {digest:016x}");
        }
    }
    assert!(stages > 1000, "only {stages} stages: is the corpus there?");
    if std::env::var_os("MXWAF_WRITE_DECISIONS").is_some() {
        std::fs::write(decisions_path(), &out).expect("write the decisions");
        return;
    }
    let recorded = std::fs::read_to_string(decisions_path()).expect("read the decisions");
    let differ: Vec<&str> = recorded
        .lines()
        .zip(out.lines())
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a)
        .collect();
    assert!(
        differ.is_empty() && recorded.lines().count() == out.lines().count(),
        "decisions differ from those recorded before categories: {differ:?}"
    );
}
