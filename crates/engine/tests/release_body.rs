//! Letting the request body go once the request is decided, where no rule of
//! the response or logging phases reads it.

use mxwaf_engine::{Action, Mode, Policy, Request, Response, RuleSet, SourceFile, Waf};

fn waf(text: &str) -> Waf {
    Waf::new(
        RuleSet::compile(
            &[SourceFile {
                name: "t.conf",
                text,
            }],
            &[],
        )
        .expect("rules load"),
    )
}

fn block() -> Policy {
    Policy {
        mode: Mode::Block,
        ..Policy::default()
    }
}

fn post(body: &str) -> Request {
    Request {
        method: b"POST".to_vec(),
        uri: b"/p?q=1".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"host".to_vec(), b"example.com".to_vec()),
            (
                b"content-type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
        ],
        body: body.as_bytes().to_vec(),
        ..Request::default()
    }
}

fn response() -> Response {
    Response {
        status: 200,
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![(b"content-type".to_vec(), b"text/plain".to_vec())],
        ..Response::default()
    }
}

/// Request-phase rules, and response rules on the response and on what the
/// request phases left in TX: none reads the body late.
const EARLY_ONLY: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST:a "@streq seen" "id:1,phase:2,pass,nolog,setvar:tx.saw=1"
SecRule TX:saw "@eq 1" "id:2,phase:3,deny,status:403,chain"
    SecRule RESPONSE_STATUS "@eq 200" "t:none"
SecRule REQUEST_HEADERS:host "@streq example.com" "id:3,phase:5,pass,log,msg:'host %{REQUEST_HEADERS.host}'"
"#;

#[test]
fn rules_reading_the_body_early_only_let_it_go() {
    let waf = waf(EARLY_ONLY);
    assert!(!waf.rules().reads_request_body_late());
    let request = post("a=seen");
    let policy = block();
    let (decision, mut inspection) = waf.begin(&request, &policy).request();
    assert_eq!(decision.action, Action::Allow);
    let lean = request.without_body();
    assert!(inspection.release_request_body(&lean));
    // What the request phases learned still holds: rule 2 denies on TX.
    let decided = inspection.response(&response());
    assert!(
        matches!(decided.action, Action::Block { status: 403 }),
        "{:?}",
        decided.action
    );
}

/// Each way a late rule can read the body keeps it.
#[test]
fn a_late_rule_reading_the_body_keeps_it() {
    for (name, text) in [
        ("target", r#"SecRule ARGS_POST:a "@streq x" "id:9,phase:3,pass""#),
        (
            "chained",
            "SecRule RESPONSE_STATUS \"@eq 200\" \"id:9,phase:4,pass,chain\"\n    SecRule REQUEST_BODY \"@contains x\" \"t:none\"",
        ),
        ("macro", r#"SecRule RESPONSE_STATUS "@eq 200" "id:9,phase:5,pass,logdata:'%{ARGS.a}'""#),
        ("operator", r#"SecRule RESPONSE_STATUS "@streq %{REQUEST_BODY}" "id:9,phase:3,pass""#),
        ("setvar", r#"SecAction "id:9,phase:5,pass,nolog,setvar:tx.len=%{REQUEST_BODY_LENGTH}""#),
        ("files", r#"SecRule FILES_NAMES "@rx ." "id:9,phase:3,pass""#),
        ("xml", r#"SecRule XML:/* "@rx ." "id:9,phase:4,pass""#),
    ] {
        let rules = RuleSet::compile(
            &[SourceFile { name: "t.conf", text: &format!("SecRuleEngine On\n{text}\n") }],
            &[],
        )
        .expect("rules load");
        assert!(rules.reads_request_body_late(), "{name}");
    }
    // A body-reading rule of the request phases is not late.
    let early = RuleSet::compile(
        &[SourceFile {
            name: "t.conf",
            text: "SecRule REQUEST_BODY \"@contains x\" \"id:9,phase:2,pass\"\n",
        }],
        &[],
    )
    .expect("rules load");
    assert!(!early.reads_request_body_late());
}

/// Kept, a late rule on the body still works: release refuses, and the
/// response phase reads the body as before.
#[test]
fn a_late_rule_reading_the_body_still_sees_it() {
    let waf = waf(r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST:a "@streq evil" "id:7,phase:3,deny,status:403"
"#);
    let request = post("a=evil");
    let policy = block();
    let (decision, mut inspection) = waf.begin(&request, &policy).request();
    assert_eq!(decision.action, Action::Allow);
    let lean = request.without_body();
    assert!(
        !inspection.release_request_body(&lean),
        "released though read late"
    );
    let decided = inspection.response(&response());
    assert!(
        matches!(decided.action, Action::Block { status: 403 }),
        "{:?}",
        decided.action
    );
}

/// Only the same request, its body left out, is taken.
#[test]
fn only_the_same_request_without_its_body_is_taken() {
    let waf = waf(EARLY_ONLY);
    let request = post("a=seen");
    let policy = block();
    let (_, mut inspection) = waf.begin(&request, &policy).request();
    let with_body = request.clone();
    assert!(!inspection.release_request_body(&with_body));
    let mut other = request.without_body();
    other.uri = b"/elsewhere".to_vec();
    assert!(!inspection.release_request_body(&other));
    let mut headers = request.without_body();
    headers.headers.push((b"x-extra".to_vec(), b"1".to_vec()));
    assert!(!inspection.release_request_body(&headers));
}
