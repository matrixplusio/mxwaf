//! Per-request cost of the engine under the full Core Rule Set.
//!
//! Not part of the gate: timings depend on the machine and on what else it
//! is doing, so nothing here is asserted. Run on purpose, in release mode:
//!
//!   cargo test --release -p mxwaf-engine --test bench -- --ignored --nocapture
//!
//! One thread, one request at a time: this measures the engine, not a
//! proxy. Each case is run many times after a warm-up, and the median, the
//! 99th percentile and the mean are printed in microseconds.

use std::path::{Path, PathBuf};
use std::time::Instant;

use mxwaf_engine::{
    DataFile, Kind, Mode, Policy, Request, RuleSet, SemanticExclusion, SourceFile, TargetExclusion,
    Waf,
};

const WARM_UP: usize = 200;

/// Runs per case; `MXWAF_BENCH_RUNS` changes it, for profiling.
fn runs() -> usize {
    std::env::var("MXWAF_BENCH_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(2000)
}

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

fn files(dir: &Path, extension: &str) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.join("rules"))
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
    let dir = corpus_dir();
    let setup = std::fs::read(dir.join("crs-setup.conf.example")).expect("read setup file");
    let mut texts = vec![("crs-setup.conf.example".to_string(), setup)];
    texts.extend(files(&dir, "conf"));
    let texts: Vec<(String, String)> = texts
        .into_iter()
        .map(|(name, bytes)| (name, String::from_utf8(bytes).expect("UTF-8")))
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

fn request(method: &str, uri: &str, content_type: Option<&str>, body: Vec<u8>) -> Request {
    let mut headers = vec![
        (b"Host".to_vec(), b"example.com".to_vec()),
        (
            b"User-Agent".to_vec(),
            b"Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0".to_vec(),
        ),
        (
            b"Accept".to_vec(),
            b"text/html,application/json;q=0.9".to_vec(),
        ),
        (b"Accept-Language".to_vec(), b"en-US,en;q=0.5".to_vec()),
        (b"Cookie".to_vec(), b"session=abc123; theme=dark".to_vec()),
    ];
    if let Some(content_type) = content_type {
        headers.push((b"Content-Type".to_vec(), content_type.as_bytes().to_vec()));
        headers.push((
            b"Content-Length".to_vec(),
            body.len().to_string().into_bytes(),
        ));
    }
    Request {
        method: method.as_bytes().to_vec(),
        uri: uri.as_bytes().to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers,
        body,
        remote_addr: "203.0.113.10".parse().ok(),
        ..Request::default()
    }
}

fn json_body(fields: usize, value_len: usize) -> Vec<u8> {
    let value = "x".repeat(value_len);
    let items: Vec<String> = (0..fields)
        .map(|i| format!("\"field{i}\": \"{value}\""))
        .collect();
    format!("{{{}}}", items.join(", ")).into_bytes()
}

fn form_body(fields: usize, value_len: usize) -> Vec<u8> {
    let value = "x".repeat(value_len);
    (0..fields)
        .map(|i| format!("field{i}={value}"))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

/// Median, 99th percentile and mean, in microseconds.
fn measure(waf: &Waf, request: &Request, policy: &Policy) -> (f64, f64, f64) {
    for _ in 0..WARM_UP {
        std::hint::black_box(waf.inspect(request, policy));
    }
    let mut times: Vec<f64> = (0..runs())
        .map(|_| {
            let start = Instant::now();
            std::hint::black_box(waf.inspect(request, policy));
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    times.sort_by(f64::total_cmp);
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    (times[times.len() / 2], times[times.len() * 99 / 100], mean)
}

#[test]
#[ignore = "timings; run on purpose in release mode"]
fn per_request_cost_under_the_core_rule_set() {
    let start = Instant::now();
    let waf = core_rule_set();
    println!(
        "rule set compiled in {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );

    let cases: Vec<(&str, Request)> = vec![
        ("GET, no query", request("GET", "/", None, Vec::new())),
        (
            "GET, 5 query arguments",
            request(
                "GET",
                "/search?q=rust+waf&page=2&sort=asc&lang=en&v=3",
                None,
                Vec::new(),
            ),
        ),
        (
            "GET, SQL injection",
            request(
                "GET",
                "/item?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-",
                None,
                Vec::new(),
            ),
        ),
        (
            "POST form, 20 fields x 50 B",
            request(
                "POST",
                "/submit",
                Some("application/x-www-form-urlencoded"),
                form_body(20, 50),
            ),
        ),
        (
            "POST JSON, 20 fields x 50 B",
            request("POST", "/api", Some("application/json"), json_body(20, 50)),
        ),
        (
            "POST JSON, 100 fields x 1 KB",
            request(
                "POST",
                "/api",
                Some("application/json"),
                json_body(100, 1000),
            ),
        ),
    ];
    for (paranoia, label) in [("1", "PL1"), ("4", "PL4")] {
        let policy = Policy {
            mode: Mode::Block,
            variables: vec![
                (
                    "blocking_paranoia_level".to_string(),
                    paranoia.as_bytes().to_vec(),
                ),
                (
                    "detection_paranoia_level".to_string(),
                    paranoia.as_bytes().to_vec(),
                ),
            ],
            ..Policy::default()
        };
        println!("\n{label}: median / p99 / mean, microseconds");
        // `MXWAF_BENCH_ONLY` keeps the cases whose name contains it.
        let only = std::env::var("MXWAF_BENCH_ONLY").unwrap_or_default();
        for (name, request) in cases.iter().filter(|(name, _)| name.contains(&only)) {
            let (median, p99, mean) = measure(&waf, request, &policy);
            println!("  {name:<32} {median:>9.1} {p99:>9.1} {mean:>9.1}");
        }
    }
}

/// What a route's target exclusions cost at the most a route may have, on a
/// request with as many arguments as a policy inspects by default.
#[test]
#[ignore = "timings; run on purpose in release mode"]
fn cost_of_many_target_exclusions() {
    let waf = core_rule_set();
    let ids: Vec<u64> = waf.rules().inventory().iter().map(|rule| rule.id).collect();
    let request = request(
        "POST",
        "/submit",
        Some("application/x-www-form-urlencoded"),
        form_body(990, 10),
    );
    let base = Policy {
        mode: Mode::Block,
        ..Policy::default()
    };
    // Names no argument has: the cost of looking, not of leaving out.
    let names = |i: usize| format!("f{i}");
    let spread = Policy {
        // One rule each, across the whole rule set.
        excluded_targets: (0..1024)
            .map(|i| TargetExclusion {
                first: ids[i % ids.len()],
                last: ids[i % ids.len()],
                collection: "ARGS".to_string(),
                name: names(i),
            })
            .collect(),
        ..base.clone()
    };
    let wide = Policy {
        // Every rule, the widest a range can be.
        excluded_targets: (0..1024)
            .map(|i| TargetExclusion {
                first: 1,
                last: u64::MAX,
                collection: "ARGS".to_string(),
                name: names(i),
            })
            .collect(),
        ..base.clone()
    };
    let semantic = Policy {
        semantic_exclusions: (0..1024)
            .map(|i| SemanticExclusion {
                kind: Kind::ALL_NAMES
                    .get(i % 6)
                    .and_then(|name| Kind::from_name(name))
                    .expect("a kind"),
                collection: "ARGS".to_string(),
                name: names(i),
            })
            .collect(),
        ..base.clone()
    };
    for (label, policy) in [
        ("no exclusions", &base),
        ("1024 exclusions, one rule each", &spread),
        ("1024 exclusions, all rules", &wide),
        ("1024 semantic exclusions", &semantic),
    ] {
        let (median, p99, mean) = measure(&waf, &request, policy);
        println!("{label:<34} median {median:>9.0} us  p99 {p99:>9.0} us  mean {mean:>9.0} us");
    }
}

/// What the behaviour layer's table costs a request: one ban lookup and one
/// count, from several threads at once, over many sources. Once with the
/// gateway's scope alone (the network and the address looked up), once with
/// a route's scope as well (both keys in both scopes, the counts in the
/// route's).
#[test]
#[ignore = "timings; run on purpose in release mode"]
fn cost_of_the_behavior_table() {
    use mxwaf_engine::behavior::{Act, Client, Network, Scope, Settings, Threshold, Tracker};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    let gateway = Settings {
        score: Some(Threshold {
            limit: 1_000_000,
            act: Act::Ban(Duration::from_secs(60)),
        }),
        ..Settings::default()
    };
    let routed = Settings {
        scope: Scope::of_route("shop/web"),
        ..gateway.clone()
    };
    let attack = mxwaf_engine::Attack {
        points: 5,
        rules: vec![942100],
        held: false,
    };
    // 50 000 networks fit; 200 000 keep the table full, every new source
    // evicting the oldest of its shard. Filled, the lists hold 20 000 bans in
    // each scope, of networks and addresses the requests do not come from,
    // so that lookups go through tables that are not empty.
    let runs = [
        (&gateway, 50_000usize, 1usize),
        (&gateway, 50_000, 4),
        (&gateway, 50_000, 8),
        (&gateway, 200_000, 1),
        (&gateway, 200_000, 4),
        (&gateway, 200_000, 8),
        (&routed, 50_000, 1),
        (&routed, 50_000, 4),
        (&routed, 50_000, 8),
        (&routed, 200_000, 1),
        (&routed, 200_000, 4),
        (&routed, 200_000, 8),
    ];
    for (filled, (settings, sources, threads)) in [false, true]
        .into_iter()
        .flat_map(|filled| runs.iter().map(move |run| (filled, *run)))
    {
        let tracker = Tracker::new(Duration::from_secs(60), 100_000, 100_000);
        if filled {
            let now = Instant::now();
            for n in 0..20_000u32 {
                let elsewhere = IpAddr::V4(Ipv4Addr::from(0xc000_0000 | (n << 8) | 1));
                tracker.start(
                    &Scope::Gateway,
                    Network::of(elsewhere).into(),
                    Some(Duration::from_secs(600)),
                    false,
                    true,
                    now,
                );
                tracker.start(
                    &routed.scope,
                    mxwaf_engine::behavior::Holder::of(
                        elsewhere,
                        mxwaf_engine::behavior::rate::Per::Address,
                    ),
                    Some(Duration::from_secs(600)),
                    false,
                    true,
                    now,
                );
            }
        }
        let per_thread = 400_000usize;
        let start = Instant::now();
        std::thread::scope(|scope| {
            for t in 0..threads {
                let (tracker, attack) = (&tracker, &attack);
                scope.spawn(move || {
                    for i in 0..per_thread {
                        let n = (t * per_thread + i) % sources;
                        let address = IpAddr::V4(Ipv4Addr::from(((n as u32) << 8) | 1));
                        let source = Network::of(address);
                        let now = Instant::now();
                        std::hint::black_box(tracker.banned(
                            Client::of(address),
                            &settings.scope,
                            now,
                        ));
                        std::hint::black_box(tracker.observe(source, settings, attack, true, now));
                    }
                });
            }
        });
        let total = start.elapsed().as_secs_f64();
        println!(
            "{} scope, lists {}, {sources} sources, {threads} thread(s): {:.2} us per request (wall time / requests per thread)",
            settings.scope,
            if filled { "filled" } else { "empty" },
            total * 1e6 / per_thread as f64
        );
    }
}

fn rate_rules(count: usize) -> Vec<mxwaf_engine::behavior::rate::Rule> {
    use mxwaf_engine::behavior::rate::{normalise, PathMatch, Per, RateAct, Rule};
    (0..count)
        .map(|n| {
            let name = format!("rule-{n}");
            Rule {
                identity: Rule::identity_of("bench", "route", &name, Per::Address),
                name,
                per: Per::Address,
                matching: PathMatch::Prefix,
                path: normalise(b"/api/"),
                methods: None,
                threshold: 1_000_000,
                window_seconds: 60,
                act: RateAct::Limit,
            }
        })
        .collect()
}

fn address(n: usize) -> std::net::IpAddr {
    std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n as u32))
}

/// What the rate rules cost a request: normalising its path once, then for
/// each rule matching it and counting it, from several threads at once.
/// "full" is a table already holding its 200 000 entries, all over their
/// threshold, so that every measured request looks at the most candidates,
/// finds none to evict and is not counted.
#[test]
#[ignore = "timings; run on purpose in release mode"]
fn cost_of_the_rate_table() {
    use mxwaf_engine::behavior::rate::{RequestPath, Table};
    for rules in [1usize, 16] {
        let rules = rate_rules(rules);
        for full in [false, true] {
            for threads in [1usize, 4] {
                let table = Table::new(200_000);
                let base = if full {
                    // Entries over their threshold, which never give way: the
                    // worst case, each new source looking at the most
                    // candidates and finding none.
                    let mut held = rate_rules(1).remove(0);
                    held.threshold = 1;
                    let now = Instant::now();
                    let mut n = 0;
                    // Shards fill unevenly: keep adding until the table stops growing.
                    while n < 2_000_000 && (n % 10_000 != 0 || table.len() < 200_000) {
                        table.hit(address(n), &held, now);
                        table.hit(address(n), &held, now);
                        n += 1;
                    }
                    n
                } else {
                    0
                };
                // Sources that fit: 10 000 times 16 rules is 160 000 entries.
                let sources = 10_000usize;
                let per_thread = 200_000usize;
                let start = Instant::now();
                std::thread::scope(|scope| {
                    for t in 0..threads {
                        let (table, rules) = (&table, &rules);
                        scope.spawn(move || {
                            for i in 0..per_thread {
                                let source = address(base + (t * per_thread + i) % sources);
                                let path = RequestPath::of(b"/api/v1/orders/42?expand=items");
                                let now = Instant::now();
                                for rule in rules {
                                    if rule.applies(b"GET", &path) {
                                        std::hint::black_box(table.hit(source, rule, now));
                                    }
                                }
                            }
                        });
                    }
                });
                let total = start.elapsed().as_secs_f64();
                println!(
                    "{} rule(s), table {} ({} entries), {threads} thread(s): {:.2} us per request (wall time / requests per thread)",
                    rules.len(),
                    if full { "full" } else { "with room" },
                    table.len(),
                    total * 1e6 / per_thread as f64
                );
            }
        }
    }
}

/// The resident memory of this process, in KiB, as `ps` reports it.
fn resident_kib() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps runs");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("ps prints a number")
}

/// The memory a full rate table holds: the growth of the process's resident
/// set while filling one of 200 000 entries. Run alone (`--test-threads 1`
/// and only this test), or other tests' memory is counted with it.
#[test]
#[ignore = "measurement; run on purpose in release mode"]
fn memory_of_a_full_rate_table() {
    use mxwaf_engine::behavior::rate::Table;
    let rules = rate_rules(1);
    let before = resident_kib();
    let table = Table::new(200_000);
    let now = Instant::now();
    let mut n = 0;
    while n < 2_000_000 && (n % 10_000 != 0 || table.len() < 200_000) {
        table.hit(address(n), &rules[0], now);
        n += 1;
    }
    let after = resident_kib();
    let entries = table.len();
    println!(
        "{entries} entries after {n} sources: resident set grew by {} KiB, {:.0} bytes per entry",
        after.saturating_sub(before),
        (after.saturating_sub(before) * 1024) as f64 / entries as f64
    );
    std::hint::black_box(&table);
}
