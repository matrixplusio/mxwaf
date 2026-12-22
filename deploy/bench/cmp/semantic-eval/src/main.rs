//! For each request: what the semantic layer alone finds, what the rule set
//! decides, and every scoring match, so that score changes can be simulated
//! offline. One line per request, locations in hex, never a value.
//!
//!   semantic-eval <crs dir> <defaults conf> <parse-only conf> <threads> <in.hexl> <out.tsv> [categories]
//!
//! Columns: line, rules verdict (semantic record), semantic layer alone,
//! incomplete, findings, scoring matches, the 0.1 round's verdict (block,
//! semantic block); then the same with `categories` (comma-separated) decided
//! by the semantic layer, or `-` without them; microseconds the 0.1 verdict
//! and the switched one took; the categories the layer alone found certain
//! findings for, and any findings for. PL1, threshold 5, 1 MiB inspected. A
//! line the replay driver would not send is written as `unsent`.
use mxwaf_engine::{Category, Confidence, Kind, Layer, Mode, Policy, Semantic, Waf};
use semantic_eval::{cause, compile, hex, request};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

/// The categories whose kinds have a finding among `found` (`kind,confidence,…`).
fn categories_found(kinds: &[(String, bool)], certain: bool) -> String {
    Category::ALL
        .into_iter()
        .filter(|category| {
            kinds.iter().any(|(kind, high)| {
                (*high || !certain)
                    && Kind::from_name(kind).is_some_and(|kind| category.kinds().contains(&kind))
            })
        })
        .map(Category::name)
        .collect::<Vec<_>>()
        .join(",")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let crs = Path::new(&args[1]);
    let defaults = PathBuf::from(&args[2]);
    let parse_only = PathBuf::from(&args[3]);
    let threads: usize = args[4].parse().expect("threads");
    let switched = args.get(7).map(|list| semantic_eval::categories(list));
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
    let switched_policy = switched.map(|categories| Policy {
        semantic_categories: categories,
        ..full_policy.clone()
    });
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
                let started = Instant::now();
                let by_both = with_rules.inspect(&req, &full_policy);
                let both_us = started.elapsed().as_micros();
                let by_switched = switched_policy.as_ref().map(|policy| {
                    let started = Instant::now();
                    let decision = with_rules.inspect(&req, policy);
                    (decision, started.elapsed().as_micros())
                });
                let by_semantic = alone.inspect(&req, &alone_policy);
                let mut incomplete = Vec::new();
                let mut found = Vec::new();
                let mut kinds = Vec::new();
                for s in by_semantic
                    .signals
                    .iter()
                    .filter(|s| s.layer == Layer::Semantic)
                {
                    match s.confidence {
                        Some(c) if s.id.starts_with("semantic-") && s.id != "semantic-agrees" => {
                            kinds.push((
                                s.category.clone().unwrap_or_default(),
                                c == Confidence::High,
                            ));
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
                let (switched_cause, switched_us) = match &by_switched {
                    Some((decision, us)) => {
                        (cause(decision.verdict, decision.cause.as_ref()), us.to_string())
                    }
                    None => ("-".to_string(), "-".to_string()),
                };
                let row = format!(
                    "{n}\t{}\t{}\t{}\t{}\t{}\t{}\t{switched_cause}\t{both_us}\t{switched_us}\t{}\t{}\n",
                    cause(by_rules.verdict, by_rules.cause.as_ref()),
                    cause(by_semantic.verdict, by_semantic.cause.as_ref()),
                    incomplete.join(","),
                    found.join(";"),
                    matches.join(";"),
                    cause(by_both.verdict, by_both.cause.as_ref()),
                    categories_found(&kinds, true),
                    categories_found(&kinds, false),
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
