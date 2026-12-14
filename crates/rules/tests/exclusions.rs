//! `deploy/crs/mxwaf-defaults.conf` loads after the pinned Core Rule Set.
//! It reads text/plain bodies as forms and nothing else, and takes a cookie
//! out of one rule only when the cookie appears once with the value shape it
//! names. The attacks here are the ones its review sent.

use std::path::{Path, PathBuf};

use mxwaf_engine::{Cause, DataFile, Mode, Policy, Request, RuleSet, SourceFile, Waf};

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

fn load(extra: bool) -> Waf {
    let dir = corpus_dir();
    let mut paths = vec![dir.join("crs-setup.conf.example"), dir.join("rules")];
    if extra {
        paths.push(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/crs/mxwaf-defaults.conf"),
        );
    }
    let mut sources = Vec::new();
    let mut data = Vec::new();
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
    let rules = RuleSet::compile(&sources, &data).expect("rules load");
    assert!(
        rules.report().ignored.is_empty(),
        "{:?}",
        rules.report().ignored
    );
    Waf::new(rules)
}

fn policy() -> Policy {
    Policy {
        mode: Mode::Block,
        variables: vec![(
            "allowed_request_content_type".to_string(),
            b"|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain|".to_vec(),
        )],
        // What these tests pin is what refuses a body the engine cannot read.
        unparsed_body: mxwaf_engine::UnparsedBody::Block,
        ..Policy::default()
    }
}

fn request(headers: &[(&str, &str)], body: &str) -> Request {
    let mut all = vec![
        (b"Host".to_vec(), b"example.com".to_vec()),
        (b"User-Agent".to_vec(), b"Mozilla/5.0".to_vec()),
        (b"Accept".to_vec(), b"text/html".to_vec()),
    ];
    for (name, value) in headers {
        all.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    if !body.is_empty() {
        all.push((
            b"Content-Length".to_vec(),
            body.len().to_string().into_bytes(),
        ));
    }
    Request {
        method: if body.is_empty() {
            b"GET".to_vec()
        } else {
            b"POST".to_vec()
        },
        uri: b"/".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: all,
        body: body.as_bytes().to_vec(),
        ..Request::default()
    }
}

fn rules_on(waf: &Waf, cookie: &str) -> Vec<String> {
    waf.inspect(&request(&[("Cookie", cookie)], ""), &policy())
        .signals
        .into_iter()
        .map(|signal| signal.id)
        .collect()
}

fn fires(waf: &Waf, cookie: &str, rule: &str) -> bool {
    rules_on(waf, cookie).iter().any(|id| id == rule)
}

#[test]
fn an_akamai_cookie_of_its_shape_is_out_of_932270_only() {
    let plain = load(false);
    let tuned = load(true);
    let value = "AAQ==~-1~-1|~-1";
    assert!(fires(&plain, &format!("_abck={value}"), "932270"));
    assert!(!fires(&tuned, &format!("_abck={value}"), "932270"));
    // Another cookie with the same value is still inspected.
    assert!(fires(&tuned, &format!("other={value}"), "932270"));
    // Out of shape: inspected.
    assert!(fires(&tuned, "_abck=a$~-1", "932270"));
    // A pipe followed by a command, a path or `~/`: inspected, and the
    // semantic layer still blocks it when asked to.
    let blocking = Policy {
        semantic: mxwaf_engine::Semantic::Block,
        ..policy()
    };
    for value in [
        "x|uname+-a",
        "|wget+-qO-+3232235777|sh",
        "a||id",
        "a|/bin/sh",
        "a|~/x",
    ] {
        // Whatever is decided without the file is decided with it.
        let sent = request(&[("Cookie", &format!("_abck={value}"))], "");
        let with = tuned.inspect(&sent, &blocking);
        let without = plain.inspect(&sent, &blocking);
        assert!(
            !with.signals.iter().any(|s| s.id == "semantic-held-back"),
            "{value}"
        );
        assert_eq!(with.action, without.action, "{value}");
    }
    // Twice: inspected, whichever one has the shape.
    assert!(fires(
        &tuned,
        &format!("_abck={value}; _abck=a$~-1"),
        "932270"
    ));
}

#[test]
fn a_privacy_string_of_its_shape_is_out_of_942100_only() {
    let plain = load(false);
    let tuned = load(true);
    // "1---" (no opt-out signals) reads to libinjection as a number and a
    // comment.
    assert!(fires(&plain, "usprivacy=1---", "942100"));
    assert!(!fires(&tuned, "usprivacy=1---", "942100"));
    let attack = "1' or '1'='1";
    assert!(fires(&tuned, &format!("zz={attack}"), "942100"));
    // The name alone takes nothing out: the value is not a privacy string.
    assert!(fires(&tuned, &format!("usprivacy={attack}"), "942100"));
    assert!(fires(&tuned, &format!("USPRIVACY={attack}"), "942100"));
    // A comma a lenient backend splits on, with a second cookie after it.
    assert!(fires(
        &tuned,
        &format!("usprivacy=a, id={attack}"),
        "942100"
    ));
    assert!(fires(
        &tuned,
        &format!("usprivacy=1YNN; usprivacy={attack}"),
        "942100"
    ));
}

#[test]
fn only_a_text_plain_body_is_read_as_a_form() {
    let tuned = load(true);
    // Another type the engine does not parse is still refused unread.
    let yaml = request(
        &[("Content-Type", "application/x-yaml")],
        "cmd: !!python/object/apply:os.system [\"id\"]",
    );
    assert_eq!(
        tuned.inspect(&yaml, &policy()).cause,
        Some(Cause::UnparsedBody)
    );
    let untyped = request(&[], "cmd=id");
    assert_eq!(
        tuned.inspect(&untyped, &policy()).cause,
        Some(Cause::UnparsedBody)
    );
    let sloppy = request(&[("Content-Type", "text/plainx")], "q=1");
    assert_ne!(
        tuned.inspect(&sloppy, &policy()).action,
        mxwaf_engine::Action::Allow
    );
    // text/plain is read as a form and inspected.
    let plain = request(
        &[("Content-Type", "text/plain; charset=utf-8")],
        "q=1' union select password from users-- -",
    );
    let decision = tuned.inspect(&plain, &policy());
    assert!(
        decision
            .signals
            .iter()
            .any(|s| s.location.starts_with("ARGS_POST:q")),
        "{:?}",
        decision.signals.iter().map(|s| &s.id).collect::<Vec<_>>()
    );
    assert_ne!(decision.cause, Some(Cause::UnparsedBody));
    // A JSON document sent as text/plain is read as JSON: its escapes do
    // not hide what they spell (the payload review sent).
    let escaped = request(
        &[("Content-Type", "text/plain")],
        "{\"id\":\"1'\\tor\\t'a'='a\"}",
    );
    let decision = tuned.inspect(&escaped, &policy());
    assert_ne!(
        decision.action,
        mxwaf_engine::Action::Allow,
        "{:?}",
        decision.signals.iter().map(|s| &s.id).collect::<Vec<_>>()
    );
    // Starting as a JSON document and not parsing as one: refused as
    // malformed, as under application/json, not cut as a form (where its
    // escapes would hide it). The variants review sent.
    let payload = "\"id\":\"1'\\tor\\t'a'='a\"";
    let deep = format!("{}{{{payload}}}{}", "[".repeat(65), "]".repeat(65));
    let mut variants = vec![
        deep,
        format!("{{{payload},}}"),
        format!("{{{payload}}} // comment"),
    ];
    // A byte the strict parser refuses, in another field.
    let mut invalid = format!("{{{payload},\"x\":\"").into_bytes();
    invalid.push(0xff);
    invalid.extend_from_slice(b"\"}");
    for body in variants.drain(..) {
        let sent = request(&[("Content-Type", "text/plain")], &body);
        let decision = tuned.inspect(&sent, &policy());
        assert_ne!(decision.action, mxwaf_engine::Action::Allow, "{body}");
    }
    let mut sent = request(&[("Content-Type", "text/plain")], "");
    sent.body = invalid;
    sent.headers.push((
        b"Content-Length".to_vec(),
        sent.body.len().to_string().into_bytes(),
    ));
    assert_ne!(
        tuned.inspect(&sent, &policy()).action,
        mxwaf_engine::Action::Allow
    );
    // What lenient parsers skip in front of a document (review): refused.
    for prefix in [
        "/**/",
        "\u{c}",
        "\u{b}",
        "\u{a0}",
        "\u{3000}",
        "\u{feff}\u{feff}",
        "#x\n",
        ")]}'\n",
    ] {
        let sent = request(
            &[("Content-Type", "text/plain")],
            &format!("{prefix}{{{payload}}}"),
        );
        let decision = tuned.inspect(&sent, &policy());
        // Not refused for its form any more: its bytes are scanned, and that finds it.
        assert_ne!(decision.action, mxwaf_engine::Action::Allow, "{prefix:?}");
    }
    // A bare JSON string, no bracket: read as JSON, and caught.
    let bare = request(&[("Content-Type", "text/plain")], "\"1'\\tor\\t'a'='a\"");
    assert_ne!(
        tuned.inspect(&bare, &policy()).action,
        mxwaf_engine::Action::Allow
    );
    // A byte-order mark in front: still read as JSON, and caught.
    let mut sent = request(&[("Content-Type", "text/plain")], "");
    sent.body = b"\xef\xbb\xbf".to_vec();
    sent.body
        .extend_from_slice(format!("{{{payload}}}").as_bytes());
    sent.headers.push((
        b"Content-Length".to_vec(),
        sent.body.len().to_string().into_bytes(),
    ));
    assert_ne!(
        tuned.inspect(&sent, &policy()).action,
        mxwaf_engine::Action::Allow
    );
    // Without the rule file, it is refused unread.
    assert_eq!(
        load(false).inspect(&plain, &policy()).cause,
        Some(Cause::UnparsedBody)
    );
}

#[test]
fn a_character_set_outside_the_list_is_flagged() {
    let waf = load(false);
    for charset in ["utf-7", "utf-16"] {
        let sent = request(
            &[(
                "Content-Type",
                &format!("application/x-www-form-urlencoded; charset={charset}"),
            )],
            "a=b",
        );
        let ids: Vec<String> = waf
            .inspect(&sent, &policy())
            .signals
            .into_iter()
            .map(|signal| signal.id)
            .collect();
        assert!(ids.iter().any(|id| id == "920480"), "{charset}: {ids:?}");
    }
}
