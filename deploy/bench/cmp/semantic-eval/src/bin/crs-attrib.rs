//! Which of the rule set's categories each blocked request was blocked by:
//! for every request the rules alone block, the groups of rules whose
//! removal on their own would let it through. That is the denominator of
//! gate G2 (a category's false positives that the rule set causes).
//!
//!   crs-attrib <crs dir> <defaults conf> <threads> <in.hexl> <out.tsv>
//!   crs-attrib --groups
//!
//! Columns: line, the verdict (block mode, semantic layer recording, PL1,
//! threshold 5, as semantic-eval), the groups with a rule that matched, and
//! the groups whose removal alone lets the request through; `injection`
//! (every category the semantic engine is to take over) and `all` (every
//! detection rule) are listed when theirs does. Requests allowed, or blocked
//! by something other than a rule, have the last two columns empty. A group
//! whose removal lets a request through only because it also releases the
//! raw scan's certain finding is not listed: that finding would block. A line the replay driver would not send
//! is written as `unsent`. `--groups` prints each group's rule ranges.
use mxwaf_engine::{Action, Category, Cause, Confidence, Layer, Mode, Policy, Semantic, Waf};
use semantic_eval::{cause, compile, request};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Rules of the rule set in no category of the engine: they stay loaded
/// whatever is switched (docs/design/crs-coverage.md).
const OTHER: &[(&str, &[(u64, u64)])] = &[("ldap", &[(921200, 921200)])];

fn groups() -> Vec<(String, Vec<(u64, u64)>)> {
    let mut groups: Vec<(String, Vec<(u64, u64)>)> = Category::ALL
        .into_iter()
        .filter(|category| !category.rules().is_empty())
        .map(|category| (category.name().to_string(), category.rules().to_vec()))
        .collect();
    groups.extend(
        OTHER
            .iter()
            .map(|(name, ranges)| (name.to_string(), ranges.to_vec())),
    );
    groups
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let groups = groups();
    if args.get(1).map(String::as_str) == Some("--groups") {
        for (name, ranges) in &groups {
            let ranges: Vec<String> = ranges.iter().map(|(a, b)| format!("{a}-{b}")).collect();
            println!("{name}\t{}", ranges.join(","));
        }
        return;
    }
    let crs = Path::new(&args[1]);
    let paths = [
        crs.join("crs-setup.conf.example"),
        crs.join("rules"),
        PathBuf::from(&args[2]),
    ];
    let threads: usize = args[3].parse().expect("threads");
    let waf = Waf::new(compile("", &paths));
    let base = Policy {
        mode: Mode::Block,
        semantic: Semantic::Record,
        variables: vec![
            ("blocking_paranoia_level".to_string(), b"1".to_vec()),
            ("inbound_anomaly_score_threshold".to_string(), b"5".to_vec()),
        ],
        ..Policy::default()
    };
    // The categories the semantic engine is to take over: all but the three
    // that are not injection.
    let injection: Vec<(u64, u64)> = Category::ALL
        .into_iter()
        .filter(|c| {
            !matches!(
                c,
                Category::Protocol | Category::Scanner | Category::SessionFixation
            )
        })
        .flat_map(|category| category.rules().iter().copied())
        .collect();
    let all: Vec<(u64, u64)> = groups
        .iter()
        .flat_map(|(_, ranges)| ranges.iter().copied())
        .collect();
    let mut variants: Vec<(String, Policy)> = groups
        .iter()
        .map(|(name, ranges)| {
            (
                name.clone(),
                Policy {
                    excluded_rules: ranges.clone(),
                    ..base.clone()
                },
            )
        })
        .collect();
    for (name, ranges) in [("injection", injection), ("all", all)] {
        variants.push((
            name.to_string(),
            Policy {
                excluded_rules: ranges,
                ..base.clone()
            },
        ));
    }

    let input = Mutex::new((
        BufReader::with_capacity(1 << 20, std::fs::File::open(&args[4]).expect("input")),
        0u64,
    ));
    let output = Mutex::new(BufWriter::new(
        std::fs::File::create(&args[5]).expect("output"),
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
                let row = match request(line.trim_end_matches('\n')) {
                    None => format!("{n}\tunsent\t\t\n"),
                    Some(req) => {
                        let decision = waf.inspect(&req, &base);
                        let (mut matched, mut released) = (Vec::new(), Vec::new());
                        // Only what the rules blocked: the scan of unreadable
                        // bodies blocks without them, and leaving rules out
                        // releases its findings of their kind, which would
                        // pass for the rules' doing.
                        if decision.verdict != Action::Allow
                            && matches!(decision.cause, Some(Cause::Rule { .. }))
                        {
                            for (name, ranges) in &groups {
                                let hit = decision.signals.iter().any(|s| {
                                    s.layer == Layer::Rules
                                        && s.id.parse::<u64>().is_ok_and(|id| {
                                            ranges.iter().any(|&(a, b)| (a..=b).contains(&id))
                                        })
                                });
                                if hit {
                                    matched.push(name.as_str());
                                }
                            }
                            for (name, policy) in &variants {
                                let variant = waf.inspect(&req, policy);
                                // Leaving rules out also releases the raw
                                // scan's findings of their kind; one it was
                                // certain of would still have blocked, so the
                                // rules alone did not cause this block.
                                let scan_held = variant.signals.iter().any(|s| {
                                    s.layer == Layer::Semantic
                                        && s.confidence == Some(Confidence::High)
                                        && s.location.starts_with("RAW_")
                                });
                                if variant.verdict == Action::Allow && !scan_held {
                                    released.push(name.as_str());
                                }
                            }
                        }
                        format!(
                            "{n}\t{}\t{}\t{}\n",
                            cause(decision.verdict, decision.cause.as_ref()),
                            matched.join(","),
                            released.join(",")
                        )
                    }
                };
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
