//! For each request: what the semantic layer alone finds, what the rule set
//! decides, and every scoring match, so that score changes can be simulated
//! offline. One line per request, locations in hex, never a value.
//!
//!   semantic-eval <crs dir> <defaults conf> <parse-only conf> <threads> <in.hexl> <out.tsv>
//!
//! Columns: line, rules verdict (semantic record), semantic layer alone,
//! incomplete, findings, scoring matches, the 0.1 round's verdict (block,
//! semantic block). PL1, threshold 5, 1 MiB inspected. A line the replay
//! driver would not send is written as `unsent`.
use mxwaf_engine::{
    Action, Cause, Confidence, DataFile, Layer, Mode, Policy, Request, RuleSet, Semantic,
    SourceFile, Waf,
};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// The proxy module's default (`inspect_body_bytes`), as in the 0.1 round.
const INSPECT_BODY_BYTES: usize = 1 << 20;

fn compile(prelude: &str, paths: &[PathBuf]) -> RuleSet {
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

fn unhex(field: &str) -> Vec<u8> {
    (0..field.len() / 2)
        .map(|at| u8::from_str_radix(&field[at * 2..at * 2 + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The request as the replay driver puts it on the wire, or `None` for a line
/// the driver does not send: the two must count the same requests.
fn request(line: &str) -> Option<Request> {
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

fn cause(verdict: Action, cause: Option<&Cause>) -> String {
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let crs = Path::new(&args[1]);
    let defaults = PathBuf::from(&args[2]);
    let parse_only = PathBuf::from(&args[3]);
    let threads: usize = args[4].parse().expect("threads");
    let paths = [
        crs.join("crs-setup.conf.example"),
        crs.join("rules"),
        defaults,
    ];
    let variables = vec![
        ("blocking_paranoia_level".to_string(), b"1".to_vec()),
        ("inbound_anomaly_score_threshold".to_string(), b"5".to_vec()),
    ];
    let with_rules = Waf::new(compile("", &paths));
    // The same rules with every match reported: a blocking run stops at the
    // first denial, and a lower score would have gone on to later rules.
    let prelude = "SecRuleEngine DetectionOnly\nSecAction \"id:4290010,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.inbound_anomaly_score_threshold=5\"\n";
    let detection = compile(prelude, &paths);
    let alone = Waf::new(compile("", &[parse_only]));
    let crs_policy = Policy {
        mode: Mode::Block,
        semantic: Semantic::Record,
        variables,
        ..Policy::default()
    };
    // `mode block`, `semantic block`: the 0.1 round's block target.
    let full_policy = Policy {
        semantic: Semantic::Block,
        ..crs_policy.clone()
    };
    let alone_policy = Policy {
        mode: Mode::Block,
        semantic: Semantic::Block,
        ..Policy::default()
    };

    let input = Mutex::new((
        BufReader::with_capacity(1 << 20, std::fs::File::open(&args[5]).expect("input")),
        0u64,
    ));
    let output = Mutex::new(BufWriter::new(
        std::fs::File::create(&args[6]).expect("output"),
    ));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let mut line = String::new();
                let n = {
                    let mut guard = input.lock().expect("input");
                    let (reader, count) = &mut *guard;
                    if reader.read_line(&mut line).expect("read") == 0 {
                        return;
                    }
                    *count += 1;
                    *count
                };
                let Some(req) = request(line.trim_end_matches('\n')) else {
                    let row = format!("{n}\tunsent\tunsent\t\t\t\tunsent\n");
                    output
                        .lock()
                        .expect("output")
                        .write_all(row.as_bytes())
                        .expect("write");
                    continue;
                };
                let by_rules = with_rules.inspect(&req, &crs_policy);
                let by_both = with_rules.inspect(&req, &full_policy);
                let by_semantic = alone.inspect(&req, &alone_policy);
                let mut incomplete = Vec::new();
                let mut found = Vec::new();
                for s in by_semantic
                    .signals
                    .iter()
                    .filter(|s| s.layer == Layer::Semantic)
                {
                    match s.confidence {
                        Some(c) if s.id.starts_with("semantic-") && s.id != "semantic-agrees" => {
                            found.push(format!(
                                "{},{},{}",
                                s.category.as_deref().unwrap_or("?"),
                                if c == Confidence::High {
                                    "high"
                                } else {
                                    "medium"
                                },
                                hex(s.location.as_bytes())
                            ))
                        }
                        None if matches!(
                            s.id.as_str(),
                            "semantic-value-truncated"
                                | "semantic-decoding-incomplete"
                                | "semantic-findings-left-out"
                                | "semantic-nodes-left-out"
                                | "semantic-not-run"
                        ) =>
                        {
                            incomplete.push(s.id.clone())
                        }
                        _ => {}
                    }
                }
                let outcome = detection.evaluate(&req);
                let matches: Vec<String> = outcome
                    .matches
                    .iter()
                    .filter(|m| m.phase <= 2 && m.severity.is_some())
                    .map(|m| {
                        let tags: Vec<&str> = m
                            .tags
                            .iter()
                            .filter(|t| {
                                t.starts_with("attack-") || t.starts_with("paranoia-level/")
                            })
                            .map(String::as_str)
                            .collect();
                        let places: Vec<String> =
                            m.locations.iter().map(|l| hex(l.as_bytes())).collect();
                        format!(
                            "{},{},{},{}",
                            m.rule_id,
                            m.severity.unwrap_or(9),
                            tags.join("|"),
                            places.join("|")
                        )
                    })
                    .collect();
                let row = format!(
                    "{n}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    cause(by_rules.verdict, by_rules.cause.as_ref()),
                    cause(by_semantic.verdict, by_semantic.cause.as_ref()),
                    incomplete.join(","),
                    found.join(";"),
                    matches.join(";"),
                    cause(by_both.verdict, by_both.cause.as_ref())
                );
                output
                    .lock()
                    .expect("output")
                    .write_all(row.as_bytes())
                    .expect("write");
            });
        }
    });
    output.lock().expect("output").flush().expect("flush");
}
