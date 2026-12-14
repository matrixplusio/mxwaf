//! The semantic layer against public corpora: libinjection's list of
//! strings that are not attacks, and its collections of SQL injection and
//! XSS payloads. The counts are pinned, so that a change in what the layer
//! finds shows up here and has to be looked at.
//!
//! The corpus is fetched by `scripts/fetch-libinjection.sh`;
//! `MXWAF_LIBINJECTION_DIR` points elsewhere if it lives outside the tree.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mxwaf_engine::{Layer, Mode, Policy, Request, RuleSet, Semantic, SourceFile, Waf};

fn corpus_dir() -> PathBuf {
    let dir = match std::env::var_os("MXWAF_LIBINJECTION_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/libinjection"),
    };
    assert!(
        dir.join("data").is_dir(),
        "libinjection corpus missing at {}; run scripts/fetch-libinjection.sh",
        dir.display()
    );
    dir
}

fn lines(name: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read(corpus_dir().join("data").join(name)).expect("read corpus file");
    text.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec())
        .filter(|line| !line.is_empty() && !line.starts_with(b"#"))
        .collect()
}

/// A request whose one argument is `value`, percent-encoded so that the
/// argument holds exactly these bytes.
fn request(value: &[u8]) -> Request {
    let mut uri = b"/?q=".to_vec();
    for &byte in value {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            uri.push(byte);
        } else {
            uri.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    Request {
        method: b"GET".to_vec(),
        uri,
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
        ..Request::default()
    }
}

/// How many values the semantic layer flags, by finding.
fn flagged(values: &[Vec<u8>]) -> BTreeMap<String, usize> {
    let rules = RuleSet::compile(
        &[SourceFile {
            name: "none.conf",
            text: "SecRuleEngine On\n",
        }],
        &[],
    )
    .expect("loads");
    let waf = Waf::new(rules);
    let policy = Policy {
        mode: Mode::Block,
        semantic: Semantic::Record,
        ..Policy::default()
    };
    let mut counts = BTreeMap::new();
    for value in values {
        let decision = waf.inspect(&request(value), &policy);
        for signal in decision
            .signals
            .iter()
            .filter(|signal| signal.layer == Layer::Semantic)
        {
            // Findings that needed decoding are the layer's own; the others
            // are what its analyzers say about the value as given.
            let decoded = String::from_utf8_lossy(&signal.message).contains("decoding");
            let key = if decoded {
                format!("{} (decoded)", signal.id)
            } else {
                signal.id.clone()
            };
            if decoded && std::env::var_os("MXWAF_SHOW_DECODED").is_some() {
                println!("decoded finding: {:?}", String::from_utf8_lossy(value));
            }
            *counts.entry(key).or_default() += 1;
        }
    }
    counts
}

#[test]
fn strings_that_are_not_attacks() {
    let values = lines("false_positives.txt");
    let counts = flagged(&values);
    println!("{} values: {counts:?}", values.len());
    // Every one of these is a finding on a string a person wrote as text,
    // all from the SQL detector, which is libinjection's: the list records
    // what it still gets wrong. The 8 "decoded" ones are written encoded in
    // the file (`80%25 ACRYLIC`, `%3CA HREF…`) and read the same once
    // decoded. The analyzers written here (paths, commands) flag none.
    let expected: BTreeMap<String, usize> = [
        ("semantic-sqli".to_string(), 13),
        ("semantic-sqli (decoded)".to_string(), 8),
    ]
    .into();
    assert_eq!(counts, expected);
}

#[test]
fn payload_collections() {
    let mut results = Vec::new();
    for (prefix, finding) in [("sqli-", "semantic-sqli"), ("xss-", "semantic-xss")] {
        let mut names: Vec<String> = std::fs::read_dir(corpus_dir().join("data"))
            .expect("list corpus")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(prefix))
            .collect();
        names.sort();
        let values: Vec<Vec<u8>> = names.iter().flat_map(|name| lines(name)).collect();
        let counts = flagged(&values);
        // Most lines in these files are percent-encoded, so most findings
        // come after a round of decoding.
        let found = counts.get(finding).copied().unwrap_or_default()
            + counts
                .get(&format!("{finding} (decoded)"))
                .copied()
                .unwrap_or_default();
        println!(
            "{prefix}*: {} payloads, {found} found ({:.2}%), all: {counts:?}",
            values.len(),
            100.0 * found as f64 / values.len() as f64
        );
        results.push((prefix, values.len(), found));
    }
    assert_eq!(
        results,
        [("sqli-", 85_802, 85_787), ("xss-", 81_417, 81_399)]
    );
}
