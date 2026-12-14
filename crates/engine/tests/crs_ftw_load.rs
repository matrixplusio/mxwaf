//! Every regression case of the pinned Core Rule Set must load, and the
//! loader must refuse what it does not understand.

mod ftw;

use std::collections::BTreeMap;

use ftw::{corpus_files, is_case_file, load, regression_dir, LoadError};

/// Files in the regression directory that are not case files.
const NOT_CASES: [&str; 3] = [
    "base_positive_rules.py",
    "positivetest-light.yaml.skeleton",
    "positivetest.yaml.skeleton",
];

/// A case file that upstream keeps fully commented out.
const EMPTY_CASE_FILE: &str = "REQUEST-920-PROTOCOL-ENFORCEMENT/920539.yaml";

/// An upstream typo: the file is named after rule 933200 and its cases expect
/// 933200, but its `rule_id` has an extra digit. Listed so that the check
/// below stays exact for every other file.
const MISNUMBERED: (&str, u32) = ("REQUEST-933-APPLICATION-ATTACK-PHP/933200.yaml", 9_331_200);

#[test]
fn every_regression_case_loads() {
    let dir = regression_dir();
    let mut failures = Vec::new();
    let mut not_cases = Vec::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut count = |key, present: bool| *seen.entry(key).or_default() += usize::from(present);

    for path in corpus_files(&dir) {
        let name = path
            .strip_prefix(&dir)
            .expect("file is below the regression directory")
            .to_str()
            .expect("file name is UTF-8")
            .to_owned();
        if !is_case_file(&path) {
            not_cases.push(name);
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("regression file is UTF-8");
        let file = match load(&source) {
            Ok(file) => file,
            Err(errors) if name == EMPTY_CASE_FILE => {
                assert_eq!(
                    errors,
                    [LoadError {
                        line: 1,
                        message: "empty document".into()
                    }]
                );
                continue;
            }
            Err(errors) => {
                failures.extend(errors.iter().map(|error| format!("{name}: {error}")));
                continue;
            }
        };

        // The file name is how upstream addresses a rule's cases; a mismatch
        // means the file or the loader is confused about which rule is tested.
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        let consistent = if name == MISNUMBERED.0 {
            file.rule_id == MISNUMBERED.1
        } else {
            stem == Some(file.rule_id.to_string().as_str())
        };
        if !consistent {
            failures.push(format!("{name}: rule_id is {}", file.rule_id));
        }

        count("files", true);
        for case in &file.cases {
            count("cases", true);
            count("desc", case.desc.is_some());
            for stage in &case.stages {
                let (input, output) = (&stage.input, &stage.output);
                count("stages", true);
                count("dest_addr", input.dest_addr.is_some());
                count("port", input.port.is_some());
                count("method", input.method.is_some());
                count("uri", input.uri.is_some());
                count("version", input.version.is_some());
                count("headers", !input.headers.is_empty());
                count("data", input.data.is_some());
                count("encoded_request", input.encoded_request.is_some());
                count("autocomplete_headers", input.autocomplete_headers.is_some());
                count("status", output.status.is_some());
                count("expect_error", output.expect_error.is_some());
                count("retry_once", output.retry_once.is_some());
                count("expect_ids", !output.expect_ids.is_empty());
                count("no_expect_ids", !output.no_expect_ids.is_empty());
                count("match_regex", output.match_regex.is_some());
                count("no_match_regex", output.no_match_regex.is_some());
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} load errors:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(not_cases, NOT_CASES);

    println!("regression corpus: {seen:#?}");
    // Exact figures for the pinned corpus, cross-checked against a plain text
    // count of each key. A lower bound would not notice cases going missing.
    let expected = [
        ("files", 326),
        ("cases", 5231),
        ("stages", 5237),
        ("desc", 4991),
        ("dest_addr", 5237),
        ("port", 5183),
        ("method", 5044),
        ("uri", 5185),
        ("version", 5090),
        ("headers", 5227),
        ("data", 2928),
        ("encoded_request", 10),
        ("autocomplete_headers", 19),
        ("status", 29),
        ("expect_error", 1),
        ("retry_once", 5),
        ("expect_ids", 4126),
        ("no_expect_ids", 1041),
        ("match_regex", 12),
        ("no_match_regex", 38),
    ];
    assert_eq!(seen, BTreeMap::from(expected));
}

/// The smallest file the loader accepts; the tests below each break one thing.
const MINIMAL: &str = r#"
meta:
  author: "someone"
rule_id: 920100
tests:
  - test_id: 1
    stages:
      - input:
          uri: "/"
        output:
          log:
            expect_ids: [920100]
"#;

fn error_of(source: &str) -> String {
    let errors = load(source).expect_err("the file must be rejected");
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

fn rejected(from: &str, to: &str) -> String {
    assert!(
        MINIMAL.contains(from),
        "`{from}` is not in the minimal file"
    );
    error_of(&MINIMAL.replacen(from, to, 1))
}

#[test]
fn minimal_file_loads() {
    let file = load(MINIMAL).expect("minimal file loads");
    assert_eq!(file.rule_id, 920_100);
    assert_eq!(file.cases.len(), 1);
    assert_eq!(file.cases[0].test_id, 1);
    let stage = &file.cases[0].stages[0];
    assert_eq!(stage.input.uri.as_deref(), Some("/"));
    assert_eq!(stage.input.method, None);
    assert_eq!(stage.output.expect_ids, [920_100]);
    assert!(stage.output.no_expect_ids.is_empty());
}

#[test]
fn payloads_keep_their_source_text() {
    // Each of these is a non-string in YAML's core schema; resolving it would
    // send a different payload than the one the case author wrote.
    for raw in ["0x1F", "007", "1e3", "+5", "true", "1_000", "0o17", ".5"] {
        let source = MINIMAL.replacen("uri: \"/\"", &format!("data: {raw}"), 1);
        let file = load(&source).expect("file loads");
        assert_eq!(file.cases[0].stages[0].input.data.as_deref(), Some(raw));
    }
}

#[test]
fn quoted_and_block_scalars_are_decoded() {
    let source = MINIMAL.replacen(
        "uri: \"/\"",
        "uri: '/a''b'\n          version: \"HTTP/1.1\\r\"\n          data: |\n            a=1\n            b=2",
        1,
    );
    let input = &load(&source).expect("file loads").cases[0].stages[0].input;
    assert_eq!(input.uri.as_deref(), Some("/a'b"));
    assert_eq!(input.version.as_deref(), Some("HTTP/1.1\r"));
    assert_eq!(input.data.as_deref(), Some("a=1\nb=2\n"));
}

#[test]
fn header_order_is_kept() {
    let source = MINIMAL.replacen(
        "uri: \"/\"",
        "headers:\n            Zeta: \"1\"\n            Alpha: 2\n            Host: \"\"",
        1,
    );
    let input = &load(&source).expect("file loads").cases[0].stages[0].input;
    let headers: Vec<(&str, &str)> = input
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    assert_eq!(headers, [("Zeta", "1"), ("Alpha", "2"), ("Host", "")]);
}

#[test]
fn unknown_keys_are_rejected_at_every_level() {
    assert!(rejected("rule_id:", "extra: 1\nrule_id:").contains("unknown key `extra` in the file"));
    assert!(rejected("author:", "enabled: false\n  author:").contains("unknown key `enabled`"));
    assert!(rejected("    stages:", "    skip: true\n    stages:").contains("unknown key `skip`"));
    assert!(rejected("uri:", "url:").contains("unknown key `url` in `input`"));
    assert!(rejected("log:", "logs:").contains("unknown key `logs` in `output`"));
    assert!(rejected("expect_ids:", "expect_id:").contains("unknown key `expect_id` in `log`"));
    assert!(
        rejected("        output:", "        extra: 1\n        output:")
            .contains("unknown key `extra` in a stage")
    );
}

#[test]
fn duplicate_keys_are_rejected() {
    let error = rejected("uri: \"/\"", "uri: \"/\"\n          uri: \"/admin\"");
    assert!(error.contains("duplicate key `uri`"), "{error}");
    let error = rejected(
        "expect_ids: [920100]",
        "expect_ids: [920100]\n            expect_ids: [1]",
    );
    assert!(error.contains("duplicate key `expect_ids`"), "{error}");
}

#[test]
fn duplicate_test_ids_are_rejected() {
    let second = "  - test_id: 1\n    stages:\n      - input:\n          uri: \"/\"\n        output:\n          status: 200\n";
    let error = error_of(&format!("{MINIMAL}{second}"));
    assert!(error.contains("duplicate test_id 1"), "{error}");
}

#[test]
fn missing_required_fields_are_rejected() {
    assert!(rejected("rule_id: 920100\n", "").contains("the file has no `rule_id`"));
    assert!(rejected("  - test_id: 1\n", "  - desc: x\n").contains("a test case has no `test_id`"));
    assert!(
        rejected("      - input:\n          uri: \"/\"\n", "      -\n")
            .contains("a stage has no `input`")
    );
    assert!(error_of("meta: {}\nrule_id: 1\ntests: []\n").contains("the file has no test cases"));
    let no_stages = "meta: {}\nrule_id: 1\ntests:\n  - test_id: 1\n    stages: []\n";
    assert!(error_of(no_stages).contains("the test case has no stages"));
}

#[test]
fn stages_that_assert_nothing_are_rejected() {
    let error = rejected(
        "          log:\n            expect_ids: [920100]\n",
        "          {}\n",
    );
    assert!(error.contains("`output` asserts nothing"), "{error}");
    let error = rejected("expect_ids: [920100]", "expect_ids: []");
    assert!(error.contains("`expect_ids` is empty"), "{error}");
}

#[test]
fn numbers_must_be_plain_decimals() {
    for bad in [
        "\"920100\"",
        "0920100",
        "+920100",
        "0xE09C4",
        "920100.0",
        "-1",
        "4294967296",
    ] {
        let error = rejected("rule_id: 920100", &format!("rule_id: {bad}"));
        assert!(
            error.contains("expected a plain decimal number"),
            "{bad}: {error}"
        );
    }
    let error = rejected("expect_ids: [920100]", "expect_ids: [920100, \"920101\"]");
    assert!(error.contains("expected a plain decimal number"), "{error}");
    let error = rejected("uri: \"/\"", "port: 65536");
    assert!(error.contains("`port` is `65536`"), "{error}");
    let error = rejected("log:", "status: 99999\n          log:");
    assert!(error.contains("`status` is `99999`"), "{error}");
}

#[test]
fn booleans_must_be_plain_true_or_false() {
    for bad in ["\"true\"", "yes", "True", "1"] {
        let error = rejected("uri: \"/\"", &format!("autocomplete_headers: {bad}"));
        assert!(error.contains("expected true or false"), "{bad}: {error}");
    }
    let source = MINIMAL.replacen("uri: \"/\"", "autocomplete_headers: false", 1);
    let input = &load(&source).expect("file loads").cases[0].stages[0].input;
    assert_eq!(input.autocomplete_headers, Some(false));
}

#[test]
fn null_is_not_an_empty_string() {
    for null in ["", "~", "null"] {
        let error = rejected("uri: \"/\"", &format!("uri: {null}"));
        assert!(error.contains("`uri` is null"), "{null:?}: {error}");
    }
    let source = MINIMAL.replacen("uri: \"/\"", "uri: \"\"", 1);
    let input = &load(&source).expect("file loads").cases[0].stages[0].input;
    assert_eq!(input.uri.as_deref(), Some(""));
}

#[test]
fn wrong_shapes_are_rejected() {
    assert!(rejected("uri: \"/\"", "uri: [a]").contains("`uri` is a sequence"));
    assert!(rejected("uri: \"/\"", "headers: [a]").contains("`headers` is a sequence"));
    assert!(
        rejected("expect_ids: [920100]", "expect_ids: 920100").contains("`expect_ids` is a scalar")
    );
    assert!(rejected("uri: \"/\"", "data: {a: b}").contains("`data` is a mapping"));
    assert!(error_of("- a\n- b\n").contains("the file is a sequence"));
    assert!(error_of("# only a comment\n").contains("empty document"));
}

#[test]
fn yaml_features_that_change_meaning_are_rejected() {
    assert!(rejected("uri: \"/\"", "uri: &u \"/\"").contains("anchors are not supported"));
    assert!(rejected("uri: \"/\"", "uri: !!binary \"Lw==\"").contains("tags are not supported"));
    let error = rejected("uri: \"/\"", "uri: \"/\"\n          data: *nothing");
    assert!(
        error.contains("invalid YAML") || error.contains("aliases"),
        "{error}"
    );
    assert!(error_of(&format!("{MINIMAL}---\n{MINIMAL}")).contains("more than one YAML document"));
    assert!(rejected("uri: \"/\"", "? [a, b]\n          : c").contains("mapping key is a sequence"));
    assert!(rejected("uri: \"/\"", "uri: \"/").contains("invalid YAML"));
}
