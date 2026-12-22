//! The inventory of the pinned Core Rule Set (scripts/fetch-crs.sh). The
//! corpus missing is a failure, not a skip.

use std::path::{Path, PathBuf};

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

/// The line of the inventory that lists rule `id`.
fn rule_line(inventory: &str, id: u64) -> &str {
    let start = format!("{{\"id\":{id},\"phase\"");
    inventory
        .lines()
        .find(|line| line.starts_with(&start))
        .unwrap_or_else(|| panic!("rule {id} not listed"))
}

#[test]
fn the_core_rule_set_inventory() {
    let dir = corpus_dir();
    let setup = dir.join("crs-setup.conf.example");
    let rules = dir.join("rules");
    let paths = [setup.as_path(), rules.as_path()];
    let inventory = mxwaf_rules::inventory(&paths).expect("loads");
    // The same files give the same bytes.
    assert_eq!(inventory, mxwaf_rules::inventory(&paths).expect("loads"));
    assert!(inventory.is_ascii());
    assert!(inventory.starts_with("{\"version\":1,\n\"sources\":["));
    // The digests the module configuration pins (deploy/local/envoy.yaml).
    assert!(inventory.contains(
        "\"sha256\":\"3818cf2a114fc9ac96c184828b8cad20dae78f471edc8cf5b2269a3bc6ee5160\""
    ));
    assert!(inventory.contains(
        "\"sha256\":\"b9ee2dd28979e81ee515c98738a07d5d32919accbe54c35f8cd532fb8107d17c\""
    ));

    // Rules in id order.
    let ids: Vec<u64> = inventory
        .lines()
        .filter_map(|line| line.strip_prefix("{\"id\":"))
        .filter(|rest| rest.contains("\"phase\""))
        .map(|rest| {
            rest[..rest.find(',').expect("id ends")]
                .parse()
                .expect("id")
        })
        .collect();
    assert!(
        ids.windows(2).all(|pair| pair[0] <= pair[1]),
        "not in order"
    );
    // v4.30.0: 626 rules that run, 2 that do not.
    assert_eq!(ids.len(), 626);
    let not_running = inventory
        .lines()
        .filter(|line| line.contains("\"reason\":"))
        .count();
    assert_eq!(not_running, 2);

    // What a policy writer reads from it.
    let sqli = rule_line(&inventory, 942_100);
    assert!(
        sqli.contains("\"releases\":[\"sqli\"],\"agrees\":[\"sqli\"]"),
        "{sqli}"
    );
    // Log4Shell is tagged for remote code execution, but its id is in the
    // template category: excluding it releases template findings, by id,
    // and its match agrees with both kinds, by tag.
    let log4shell = rule_line(&inventory, 944_150);
    assert!(
        log4shell.contains(
            "\"releases\":[\"template-injection\"],\"agrees\":[\"command-injection\",\"template-injection\"]"
        ),
        "{log4shell}"
    );
    // Tagged for remote code execution too, a Java rule: releases nothing.
    let java = rule_line(&inventory, 944_110);
    assert!(java.contains("\"releases\":[]"), "{java}");
    // The rule that adds up the score and blocks.
    let evaluation = rule_line(&inventory, 949_110);
    assert!(evaluation.contains("\"blocks\":true"), "{evaluation}");
    assert!(evaluation.contains("\"releases\":[]"), "{evaluation}");
    // It looks at the request, and excluding it changes what is parsed:
    // with the setting on, it has a body of no known type read as a form.
    let form = rule_line(&inventory, 901_350);
    assert!(form.contains("\"control\":false,\"steers\":true"), "{form}");
}

#[test]
fn a_rule_the_files_remove_does_nothing() {
    let dir = std::env::temp_dir().join(format!("mxwaf-rules-removed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("one.conf");
    std::fs::write(
        &file,
        "SecRule ARGS \"@rx x\" \"id:942901,phase:2,deny,tag:'attack-sqli'\"\n\
         SecRule ARGS \"@rx x\" \"id:942902,phase:2,pass,nolog,tag:'attack-sqli'\"\n\
         SecRule ARGS \"@rx x\" \"id:3,phase:2,pass,nolog,tag:'attack-sqli'\"\n\
         SecRuleRemoveById 942901\n",
    )
    .expect("written");
    let inventory = mxwaf_rules::inventory(&[file.as_path()]).expect("loads");
    std::fs::remove_dir_all(&dir).expect("removed");
    let removed = rule_line(&inventory, 942_901);
    assert!(
        removed.contains("\"blocks\":false,\"control\":false,\"steers\":false,\"removed\":true,\"releases\":[],\"agrees\":[]"),
        "{removed}"
    );
    // Not logged: excluding it releases, but its match agrees with nothing.
    let quiet = rule_line(&inventory, 942_902);
    assert!(
        quiet.contains("\"releases\":[\"sqli\"],\"agrees\":[]"),
        "{quiet}"
    );
    // Its tag says SQL injection, but its id is in no category: it releases
    // nothing.
    let custom = rule_line(&inventory, 3);
    assert!(custom.contains("\"releases\":[]"), "{custom}");
}

#[test]
fn a_missing_path_is_an_error_not_an_empty_inventory() {
    let errors =
        mxwaf_rules::inventory(&[Path::new("/nonexistent/mxwaf-rules")]).expect_err("refused");
    assert_eq!(errors.len(), 1);
}

#[test]
fn text_from_the_rule_files_stays_inside_its_field() {
    let dir = std::env::temp_dir().join(format!("mxwaf-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("one.conf");
    std::fs::write(
        &file,
        "SecRule ARGS \"@rx x\" \"id:1,phase:2,pass,tag:'a\\\"b\u{e9}'\"\n",
    )
    .expect("written");
    let inventory = mxwaf_rules::inventory(&[file.as_path()]).expect("loads");
    std::fs::remove_dir_all(&dir).expect("removed");
    assert!(inventory.is_ascii(), "{inventory}");
    // Escaped by code point: a JSON parser reads the tag back as written.
    assert!(
        inventory.contains("\"tags\":[\"a\\u0022b\\u00e9\"]"),
        "{inventory}"
    );
}
