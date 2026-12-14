//! The OWASP Core Rule Set must parse without a single diagnostic.
//!
//! The corpus is fetched by `scripts/fetch-crs.sh` (pinned tag and commit) and
//! is not part of the repository. A missing corpus fails the test instead of
//! skipping it: a skipped conformance test looks exactly like a passing one.
//!
//! Passing this test says nothing about spellings the rule set never uses.
//! Those are pinned one by one in the parser's unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mxwaf_engine::seclang::{parse, Directive, Rule, Selector, VariableSpec};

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

fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for sub in ["rules", "plugins"] {
        for entry in std::fs::read_dir(dir.join(sub)).expect("read corpus directory") {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.ends_with(".conf") || name.ends_with(".conf.example") {
                files.push(path);
            }
        }
    }
    files.push(dir.join("crs-setup.conf.example"));
    files.sort();
    files
}

/// Head rules and their chain links, flattened.
fn all_rules(directives: &[Directive]) -> Vec<&Rule> {
    directives
        .iter()
        .filter_map(|directive| match directive {
            Directive::Rule(rule) => Some(rule),
            _ => None,
        })
        .flat_map(|rule| std::iter::once(rule).chain(rule.chain.iter()))
        .collect()
}

fn regex_selectors(variables: &[VariableSpec]) -> impl Iterator<Item = &str> {
    variables.iter().filter_map(|v| match &v.selector {
        Some(Selector::Regex(pattern)) => Some(pattern.as_str()),
        _ => None,
    })
}

/// Whether a pattern uses a feature that a linear-time regex engine cannot
/// run: look-around, back-references, atomic groups, possessive quantifiers,
/// conditionals, recursion or backtracking control.
///
/// This is a scan, not a regex parser. It errs towards reporting.
fn needs_backtracking(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut in_class = false;
    // True directly after a quantifier, where a `+` would make it possessive.
    let mut after_quantifier = false;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let mut quantifier = false;
        match byte {
            b'\\' => {
                match bytes.get(i + 1) {
                    Some(b'1'..=b'9' | b'g' | b'k' | b'K' | b'G') if !in_class => return true,
                    _ => {}
                }
                // The escaped character is consumed here, so it can never be
                // mistaken for a quantifier or a class bracket.
                i += 1;
            }
            b'[' if !in_class => {
                in_class = true;
                // A `]` directly after `[` or `[^` is a literal member.
                if bytes.get(i + 1) == Some(&b'^') {
                    i += 1;
                }
                if bytes.get(i + 1) == Some(&b']') {
                    i += 1;
                }
            }
            b']' if in_class => in_class = false,
            b'(' if !in_class => {
                let rest = &pattern[i..];
                if [
                    "(?=", "(?!", "(?<=", "(?<!", "(?>", "(?P=", "(?P>", "(?(", "(?R", "(?&", "(*",
                ]
                .iter()
                .any(|prefix| rest.starts_with(prefix))
                    || rest
                        .strip_prefix("(?")
                        .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
                {
                    return true;
                }
            }
            b'+' if !in_class => {
                if after_quantifier {
                    return true;
                }
                quantifier = true;
            }
            b'*' | b'?' | b'}' if !in_class => quantifier = true,
            _ => {}
        }
        after_quantifier = quantifier;
        i += 1;
    }
    false
}

#[test]
fn core_rule_set_parses_without_diagnostics() {
    let dir = corpus_dir();
    let mut problems = Vec::new();
    let mut ids = BTreeSet::new();
    let mut duplicate_ids = Vec::new();
    let mut head_rules = 0usize;
    let mut chain_links = 0usize;
    let mut operators: BTreeMap<String, usize> = BTreeMap::new();
    let mut variables: BTreeMap<String, usize> = BTreeMap::new();
    let mut actions: BTreeMap<String, usize> = BTreeMap::new();
    let mut transformations: BTreeMap<String, usize> = BTreeMap::new();
    let mut directives: BTreeMap<String, usize> = BTreeMap::new();
    let mut patterns = 0usize;
    let mut backtracking = Vec::new();

    for path in rule_files(&dir) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let file = parse(&source);
        for diagnostic in &file.diagnostics {
            problems.push(format!(
                "{name}:{} {:?}: {}",
                diagnostic.line, diagnostic.kind, diagnostic.message
            ));
        }
        let mut check_pattern = |line: u32, pattern: &str| {
            patterns += 1;
            if needs_backtracking(pattern) {
                backtracking.push(format!("{name}:{line}"));
            }
        };
        for directive in &file.directives {
            let kind = match directive {
                Directive::Rule(rule) => {
                    head_rules += 1;
                    chain_links += rule.chain.len();
                    if let Some(id) = rule.id() {
                        if !ids.insert(id) {
                            duplicate_ids.push(format!("{name}:{} id {id}", rule.line));
                        }
                    }
                    continue;
                }
                Directive::Marker { .. } => "SecMarker",
                Directive::DefaultAction { .. } => "SecDefaultAction",
                Directive::UpdateTarget {
                    line,
                    variables,
                    replaced,
                    ..
                } => {
                    for pattern in regex_selectors(variables).chain(regex_selectors(replaced)) {
                        check_pattern(*line, pattern);
                    }
                    "SecRuleUpdateTarget*"
                }
                Directive::UpdateAction { .. } => "SecRuleUpdateActionById",
                Directive::Other { name, .. } => name.as_str(),
            };
            *directives.entry(kind.to_string()).or_default() += 1;
        }
        for rule in all_rules(&file.directives) {
            for variable in &rule.variables {
                *variables.entry(variable.name.clone()).or_default() += 1;
            }
            for pattern in regex_selectors(&rule.variables) {
                check_pattern(rule.line, pattern);
            }
            if let Some(operator) = &rule.operator {
                *operators.entry(operator.name.clone()).or_default() += 1;
                if operator.name == "rx" {
                    check_pattern(rule.line, &operator.argument);
                }
            }
            for action in &rule.actions {
                *actions.entry(action.name.clone()).or_default() += 1;
                if action.name == "t" {
                    let value = action.value.clone().unwrap_or_default();
                    *transformations.entry(value).or_default() += 1;
                }
            }
        }
    }

    // Shown with `cargo test -- --nocapture`; this is the inventory of what the
    // engine has to implement to run the rule set.
    println!("head rules: {head_rules}, chain links: {chain_links}");
    println!("operators: {operators:?}");
    println!("variables: {variables:?}");
    println!("actions: {actions:?}");
    println!("transformations: {transformations:?}");
    println!("other directives: {directives:?}");
    println!(
        "patterns: {patterns}, of which need backtracking features: {} {backtracking:?}",
        backtracking.len()
    );

    assert!(problems.is_empty(), "diagnostics:\n{}", problems.join("\n"));
    assert!(duplicate_ids.is_empty(), "duplicate ids: {duplicate_ids:?}");
    // The corpus is pinned to one commit, so the counts are exact. They were
    // confirmed by an independent count of the directives in the rule files;
    // a parser that loses or merges rules cannot pass by producing fewer.
    assert_eq!((head_rules, chain_links, ids.len()), (628, 73, 628));
    assert_eq!(directives.get("SecRuleUpdateTarget*"), Some(&55));
    assert_eq!(directives.get("SecMarker"), Some(&31));
    // A linear-time regex engine is enough for this rule set. If an update of
    // the corpus breaks this, the engine needs a plan for those patterns first.
    assert!(
        backtracking.is_empty(),
        "patterns need backtracking: {backtracking:?}"
    );
}

#[test]
fn backtracking_detector_recognises_the_relevant_features() {
    for pattern in [
        r"a(?=b)",
        r"a(?!b)",
        r"(?<=a)b",
        r"(?<!a)b",
        r"(a)\1",
        r"(?P<n>a)(?P=n)",
        r"(a)\g{1}",
        r"(?<n>a)\k<n>",
        r"(?>a+)b",
        r"a++b",
        r"a*+b",
        r"a?+b",
        r"a{2}+b",
        r"\\++",
        r"(a)(?(1)b|c)",
        r"(a(?R)?)",
        r"(a)(?1)",
        r"a\Kb",
        r"(*UTF8)a",
        r"[]a]++",
    ] {
        assert!(needs_backtracking(pattern), "{pattern}");
    }
    for pattern in [
        r"(?i)a+b",
        r"(?:a|b)+",
        r"(?<name>a)",
        r"(?P<name>a)",
        r"[+*]+",
        r"a\++",
        r"\*+",
        r"[\1]",
        r"\x5c\d",
        r"a+?b",
        r"[]+]+a",
        r"[^]+]+a",
    ] {
        assert!(!needs_backtracking(pattern), "{pattern}");
    }
}
