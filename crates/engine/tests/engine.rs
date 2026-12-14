//! End-to-end behaviour of the engine: rules in, a request in, a verdict out.
//!
//! Every property is tested in both directions: the request that must be
//! caught, and the nearest request that must not be.

use mxwaf_engine::{DataFile, Outcome, Request, RuleSet, SourceFile};

fn load(text: &str) -> RuleSet {
    let sources = [SourceFile {
        name: "test.conf",
        text,
    }];
    match RuleSet::compile(&sources, &[]) {
        Ok(rules) => {
            let report = rules.report();
            assert!(report.unsupported.is_empty(), "{:?}", report.unsupported);
            assert!(report.ignored.is_empty(), "{:?}", report.ignored);
            rules
        }
        Err(errors) => panic!("load failed: {errors:?}"),
    }
}

fn load_errors(text: &str) -> String {
    let sources = [SourceFile {
        name: "test.conf",
        text,
    }];
    let errors = RuleSet::compile(&sources, &[]).expect_err("the load must fail");
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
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

fn with_header(mut request: Request, name: &str, value: &str) -> Request {
    request
        .headers
        .push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    request
}

fn post(uri: &str, content_type: &str, body: &str) -> Request {
    let mut request = with_header(get(uri), "Content-Type", content_type);
    request.method = b"POST".to_vec();
    request.body = body.as_bytes().to_vec();
    request
}

fn matched(outcome: &Outcome) -> Vec<u64> {
    outcome.matches.iter().map(|m| m.rule_id).collect()
}

fn blocked_by(outcome: &Outcome) -> Option<u64> {
    outcome.interruption.as_ref().map(|i| i.rule_id)
}

#[test]
fn a_matching_deny_rule_blocks_and_a_clean_request_passes() {
    let rules = load(
        "SecRule REQUEST_HEADERS:User-Agent \"@pm nikto sqlmap\" \\\n\
         \x20   \"id:100,phase:1,deny,status:403,t:none,msg:'Scanner %{MATCHED_VAR}',logdata:'%{MATCHED_VAR_NAME}',severity:CRITICAL\"\n",
    );
    let outcome = rules.evaluate(&with_header(get("/"), "User-Agent", "SQLMap/1.7"));
    let interruption = outcome.interruption.expect("the scanner is blocked");
    assert_eq!(
        (
            interruption.rule_id,
            interruption.phase,
            interruption.status
        ),
        (100, 1, 403)
    );
    assert_eq!(outcome.matches.len(), 1);
    assert_eq!(outcome.matches[0].message, b"Scanner SQLMap/1.7");
    assert_eq!(outcome.matches[0].data, b"REQUEST_HEADERS:User-Agent");
    assert_eq!(outcome.matches[0].severity, Some(2));
    assert!(outcome.matches[0].logged);

    let outcome = rules.evaluate(&with_header(get("/"), "User-Agent", "Mozilla/5.0"));
    assert_eq!(outcome.interruption, None);
    assert!(outcome.matches.is_empty());
    // A rule about one header does not look at another.
    let outcome = rules.evaluate(&with_header(get("/"), "Referer", "sqlmap"));
    assert_eq!(outcome.interruption, None);
}

const SCORING: &str = "\
SecAction \"id:1,phase:1,pass,nolog,setvar:tx.threshold=5,setvar:tx.score=0\"\n\
SecRule ARGS \"@contains <script\" \"id:10,phase:2,pass,t:none,t:lowercase,setvar:'tx.score=+%{tx.threshold}'\"\n\
SecRule ARGS \"@contains ../\" \"id:11,phase:2,pass,t:none,setvar:tx.score=+3\"\n\
SecRule REQUEST_HEADERS:X-Probe \"@streq 1\" \"id:12,phase:1,pass,t:none,setvar:tx.score=+3\"\n\
SecRule TX:score \"@ge %{tx.threshold}\" \"id:99,phase:2,deny,status:403,msg:'Score %{tx.score}'\"\n";

#[test]
fn scores_accumulate_across_rules_and_phases_until_the_threshold() {
    let rules = load(SCORING);

    let outcome = rules.evaluate(&get("/?q=%3CScRiPt%3Ealert(1)"));
    assert_eq!(matched(&outcome), [1, 10, 99]);
    assert_eq!(blocked_by(&outcome), Some(99));
    assert_eq!(outcome.matches[2].message, b"Score 5");

    // One low-score finding stays under the threshold...
    let outcome = rules.evaluate(&get("/?file=../etc/passwd"));
    assert_eq!(matched(&outcome), [1, 11]);
    assert_eq!(outcome.interruption, None);

    // ...two together reach it, one of them from the header phase.
    let outcome = rules.evaluate(&with_header(get("/?file=../x"), "X-Probe", "1"));
    assert_eq!(matched(&outcome), [1, 12, 11, 99]);
    assert_eq!(outcome.matches[3].message, b"Score 6");
    assert_eq!(blocked_by(&outcome), Some(99));

    let outcome = rules.evaluate(&get("/?q=hello"));
    assert_eq!(matched(&outcome), [1]);
    assert_eq!(outcome.interruption, None);
}

#[test]
fn a_score_rises_once_for_every_value_that_matches() {
    let rules = load(
        "SecRule ARGS \"@contains ../\" \"id:11,phase:2,pass,t:none,setvar:tx.score=+3\"\n\
         SecRule TX:score \"@ge 6\" \"id:99,phase:2,deny\"\n",
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?a=../x&b=../y"))),
        Some(99)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?a=../x&b=y"))), None);
}

#[test]
fn a_chain_matches_only_when_every_link_does() {
    let rules = load(
        "SecRule REQUEST_METHOD \"@streq POST\" \"id:20,phase:2,deny,t:none,chain\"\n\
         \x20   SecRule REQUEST_FILENAME \"@endsWith /login\" \"t:none,chain\"\n\
         \x20   SecRule &ARGS_POST:password \"@eq 0\" \"setvar:tx.seen=1\"\n\
         SecRule TX:seen \"@eq 1\" \"id:21,phase:2,pass\"\n",
    );
    let form = "application/x-www-form-urlencoded";
    assert_eq!(
        matched(&rules.evaluate(&post("/login", form, "user=a"))),
        [20]
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&post("/login", form, "user=a"))),
        Some(20)
    );
    // Each of these breaks exactly one link.
    assert_eq!(matched(&rules.evaluate(&get("/login"))), [] as [u64; 0]);
    assert_eq!(
        matched(&rules.evaluate(&post("/other", form, "user=a"))),
        [] as [u64; 0]
    );
    assert_eq!(
        matched(&rules.evaluate(&post("/login", form, "user=a&password=b"))),
        [] as [u64; 0]
    );
}

#[test]
fn skip_after_jumps_to_the_marker_and_no_further() {
    let rules = load(
        "SecRule REQUEST_HEADERS:X-Trusted \"@streq yes\" \"id:30,phase:1,pass,t:none,skipAfter:END-CHECKS\"\n\
         SecRule REQUEST_URI \"@contains admin\" \"id:31,phase:1,deny,t:none\"\n\
         SecMarker \"END-CHECKS\"\n\
         SecRule REQUEST_URI \"@contains shutdown\" \"id:32,phase:1,deny,t:none\"\n",
    );
    let trusted = |uri| with_header(get(uri), "X-Trusted", "yes");
    assert_eq!(blocked_by(&rules.evaluate(&get("/admin"))), Some(31));
    assert_eq!(blocked_by(&rules.evaluate(&trusted("/admin"))), None);
    // The jump ends at the marker: what follows it still runs.
    assert_eq!(
        blocked_by(&rules.evaluate(&trusted("/admin/shutdown"))),
        Some(32)
    );
}

#[test]
fn skip_counts_rules_of_the_same_phase() {
    let rules = load(
        "SecRule REQUEST_METHOD \"@streq GET\" \"id:40,phase:1,pass,t:none,skip:1\"\n\
         SecRule REQUEST_URI \"@contains a\" \"id:41,phase:2,deny,t:none\"\n\
         SecRule REQUEST_URI \"@contains a\" \"id:42,phase:1,deny,t:none\"\n\
         SecRule REQUEST_URI \"@contains b\" \"id:43,phase:1,deny,t:none\"\n",
    );
    // 42 is the next phase-1 rule and is skipped; 41 belongs to phase 2.
    assert_eq!(blocked_by(&rules.evaluate(&get("/a"))), Some(41));
    assert_eq!(blocked_by(&rules.evaluate(&get("/ab"))), Some(43));
}

#[test]
fn block_takes_its_meaning_from_the_default_action_of_the_phase() {
    let rule = "SecRule REQUEST_URI \"@contains evil\" \"id:50,phase:2,block,t:none\"\n";
    let passing = load(&format!(
        "SecDefaultAction \"phase:2,log,auditlog,pass\"\n{rule}"
    ));
    let outcome = passing.evaluate(&get("/evil"));
    assert_eq!((matched(&outcome), blocked_by(&outcome)), (vec![50], None));

    let denying = load(&format!(
        "SecDefaultAction \"phase:2,log,auditlog,deny,status:406\"\n{rule}"
    ));
    let outcome = denying.evaluate(&get("/evil"));
    assert_eq!(
        outcome.interruption.map(|i| (i.rule_id, i.status)),
        Some((50, 406))
    );
    assert_eq!(blocked_by(&denying.evaluate(&get("/fine"))), None);

    // A default for another phase does not apply.
    let other = load(&format!(
        "SecDefaultAction \"phase:1,log,auditlog,deny\"\n{rule}"
    ));
    assert_eq!(blocked_by(&other.evaluate(&get("/evil"))), None);
}

#[test]
fn detection_only_records_and_never_blocks() {
    let rules = load(
        "SecRuleEngine DetectionOnly\n\
         SecRule REQUEST_URI \"@contains ok\" \"id:59,phase:1,allow,t:none\"\n\
         SecRule REQUEST_URI \"@contains evil\" \"id:60,phase:1,deny,t:none\"\n\
         SecRule REQUEST_URI \"@contains evil\" \"id:61,phase:2,deny,t:none\"\n",
    );
    let outcome = rules.evaluate(&get("/ok/evil"));
    assert_eq!(outcome.interruption, None);
    assert_eq!(matched(&outcome), [59, 60, 61]);

    let off =
        load("SecRuleEngine Off\nSecRule REQUEST_URI \"@contains evil\" \"id:60,phase:1,deny\"\n");
    assert!(off.evaluate(&get("/evil")).matches.is_empty());
}

#[test]
fn allow_ends_evaluation_within_its_scope() {
    let rules = |scope: &str| {
        load(&format!(
            "SecRule REMOTE_ADDR \"@ipMatch 192.0.2.0/24\" \"id:70,phase:1,{scope},t:none\"\n\
             SecRule REQUEST_URI \"@contains evil\" \"id:71,phase:1,deny,t:none\"\n\
             SecRule REQUEST_URI \"@contains evil\" \"id:72,phase:2,deny,t:none\"\n"
        ))
    };
    let from = |address: &str| Request {
        remote_addr: Some(address.parse().unwrap()),
        ..get("/evil")
    };
    assert_eq!(
        blocked_by(&rules("allow").evaluate(&from("192.0.2.9"))),
        None
    );
    assert_eq!(
        blocked_by(&rules("allow").evaluate(&from("198.51.100.9"))),
        Some(71)
    );
    // `allow:phase` only ends the phase it is in.
    assert_eq!(
        blocked_by(&rules("allow:phase").evaluate(&from("192.0.2.9"))),
        Some(72)
    );
    // No address at all is not an allowed address.
    assert_eq!(
        blocked_by(&rules("allow").evaluate(&get("/evil"))),
        Some(71)
    );
}

#[test]
fn exclusions_remove_one_member_and_counts_see_the_rest() {
    let rules = load(
        "SecRule ARGS|!ARGS:Comment \"@contains <\" \"id:80,phase:2,deny,t:none\"\n\
         SecRule &ARGS \"@gt 3\" \"id:81,phase:2,deny,t:none\"\n",
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?comment=a<b"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/?COMMENT=a<b&q=x"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?comment=ok&q=a<b"))),
        Some(80)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?a=1&b=2&c=3"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?a=1&b=2&c=3&d=4"))),
        Some(81)
    );
}

#[test]
fn rules_and_targets_can_be_removed_for_one_request() {
    let rules = load(
        "SecRule REQUEST_FILENAME \"@beginsWith /editor\" \"id:90,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=92;ARGS:html,ctl:ruleRemoveById=93,ctl:ruleRemoveByTag=noisy\"\n\
         SecRule ARGS \"@contains <\" \"id:92,phase:2,deny,t:none\"\n\
         SecRule ARGS:mode \"@streq raw\" \"id:93,phase:2,deny,t:none\"\n\
         SecRule ARGS:mode \"@streq loud\" \"id:94,phase:2,deny,t:none,tag:'noisy'\"\n",
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/editor?html=<b>"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/editor?other=<b>"))),
        Some(92)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/editor?mode=raw"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/editor?mode=loud"))), None);
    // Outside the path that set them, the removals do not exist.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/view?html=<b>"))),
        Some(92)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/view?mode=raw"))),
        Some(93)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/view?mode=loud"))),
        Some(94)
    );
}

#[test]
fn configuration_time_updates_apply_to_rules_already_defined() {
    let rules = load(
        "SecRule ARGS \"@contains <\" \"id:100,phase:2,deny,t:none\"\n\
         SecRule ARGS \"@contains >\" \"id:101,phase:2,deny,t:none\"\n\
         SecRule ARGS \"@contains |\" \"id:102,phase:2,deny,t:none\"\n\
         SecRuleUpdateTargetById 100 \"!ARGS:html\"\n\
         SecRuleUpdateTargetById 101 \"REQUEST_COOKIES\"\n\
         SecRuleRemoveById 102\n",
    );
    assert_eq!(rules.executable_rules(), [100, 101]);
    assert_eq!(blocked_by(&rules.evaluate(&get("/?html=<"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=<"))), Some(100));
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "Cookie", "a=1; b=x>y"))),
        Some(101)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=a|b"))), None);
}

#[test]
fn transformations_run_in_order_and_multi_match_tests_each_form() {
    let rules = load(
        "SecRule ARGS \"@contains select\" \"id:110,phase:2,deny,t:none,t:urlDecodeUni,t:lowercase,t:removeWhitespace\"\n",
    );
    // The query string is decoded once by the engine; the rule decodes again.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?q=%2553e%254cEC+T"))),
        Some(110)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?q=%25u0053elect"))),
        Some(110)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=elect"))), None);

    let plain = "SecRule ARGS \"@contains %27\" \"id:111,phase:2,deny,t:none,t:urlDecode\"\n";
    let multi =
        "SecRule ARGS \"@contains %27\" \"id:111,phase:2,deny,t:none,t:urlDecode,multiMatch\"\n";
    // Decoded once by the engine to `%27`, then by the rule to `'`.
    let request = get("/?q=%2527");
    assert_eq!(blocked_by(&load(plain).evaluate(&request)), None);
    assert_eq!(blocked_by(&load(multi).evaluate(&request)), Some(111));
}

#[test]
fn bodies_are_read_as_arguments_only_when_they_are_forms() {
    let rules = load(
        "SecRule ARGS_POST:cmd \"@contains ;\" \"id:120,phase:2,deny,t:none\"\n\
         SecRule ARGS_GET:cmd \"@contains ;\" \"id:121,phase:2,deny,t:none\"\n\
         SecRule REQUEST_BODY \"@contains DROP TABLE\" \"id:122,phase:2,deny,t:none\"\n",
    );
    let form = "Application/X-WWW-Form-Urlencoded; charset=UTF-8";
    let outcome = rules.evaluate(&post("/", form, "cmd=ls%3Bid"));
    assert_eq!(blocked_by(&outcome), Some(120));
    assert!(!outcome.body_not_parsed);
    assert_eq!(
        blocked_by(&rules.evaluate(&post("/?cmd=a%3Bb", form, "x=1"))),
        Some(121)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&post("/", form, "cmd=ls"))),
        None
    );

    // A body in a format that is not parsed is not split into arguments,
    // and the outcome says so.
    let outcome = rules.evaluate(&post("/", "text/plain", "cmd=ls;id"));
    assert_eq!(blocked_by(&outcome), None);
    assert!(outcome.body_not_parsed);
    // The raw body is still there for rules that read it.
    let outcome = rules.evaluate(&post("/", "text/plain", "x; DROP TABLE x"));
    assert_eq!(blocked_by(&outcome), Some(122));
    // A JSON body is parsed: its values are arguments like any other.
    let outcome = rules.evaluate(&post("/", "application/json", "{\"cmd\":\"ls;id\"}"));
    assert!(!outcome.body_not_parsed);
    assert_eq!(outcome.body_error, None);
    assert_eq!(matched(&outcome), [] as [u64; 0]);
    assert!(!rules.evaluate(&get("/")).body_not_parsed);
}

#[test]
fn request_parts_are_exposed_as_received() {
    let rules = load(
        "SecRule REQUEST_COOKIES:session \"@streq a=b\" \"id:130,phase:1,pass,t:none\"\n\
         SecRule REQUEST_COOKIES_NAMES \"@streq debug\" \"id:131,phase:1,pass,t:none\"\n\
         SecRule REQUEST_BASENAME \"@streq x.php\" \"id:132,phase:1,pass,t:none\"\n\
         SecRule QUERY_STRING \"@streq a=%41\" \"id:133,phase:1,pass,t:none\"\n\
         SecRule REQUEST_LINE \"@streq GET /d/x.php?a=%41 HTTP/1.1\" \"id:134,phase:1,pass,t:none\"\n\
         SecRule ARGS_NAMES \"@streq a\" \"id:135,phase:1,pass,t:none\"\n\
         SecRule ARGS:a \"@streq A\" \"id:136,phase:1,pass,t:none\"\n\
         SecRule REQUEST_HEADERS_NAMES \"@streq Cookie\" \"id:137,phase:1,pass,t:none\"\n\
         SecRule REQUEST_FILENAME \"@streq /d/x.php\" \"id:138,phase:1,pass,t:none\"\n\
         SecRule ARGS_COMBINED_SIZE \"@eq 2\" \"id:139,phase:1,pass,t:none\"\n",
    );
    let request = with_header(get("/d/x.php?a=%41"), "Cookie", "session=a=b; debug");
    assert_eq!(
        matched(&rules.evaluate(&request)),
        [130, 131, 132, 133, 134, 135, 136, 137, 138, 139]
    );
    assert!(matched(&rules.evaluate(&get("/other"))).is_empty());
}

#[test]
fn a_negated_operator_needs_a_value_to_test() {
    let rules = load(
        "SecRule REQUEST_HEADERS:X-Api-Key \"!@streq secret\" \"id:140,phase:1,deny,t:none\"\n\
         SecRule &REQUEST_HEADERS:X-Api-Key \"@eq 0\" \"id:141,phase:1,deny,t:none\"\n",
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "x-api-key", "wrong"))),
        Some(140)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "x-api-key", "secret"))),
        None
    );
    // With the header absent the first rule has nothing to test; the count
    // rule is what catches the missing header.
    assert_eq!(blocked_by(&rules.evaluate(&get("/"))), Some(141));
}

#[test]
fn a_rule_set_that_cannot_be_trusted_does_not_load() {
    assert!(load_errors("SecRul ARGS \"@eq 1\" \"id:1\"\n").contains("test.conf:1"));
    let duplicate = "SecAction \"id:1,pass\"\nSecAction \"id:1,pass\"\n";
    assert!(load_errors(duplicate).contains("rule id 1 is already defined"));
    let jump = "SecAction \"id:1,pass,skipAfter:NOWHERE\"\nSecMarker ELSEWHERE\n";
    assert!(load_errors(jump).contains("skipAfter target `NOWHERE` is not defined"));
    // A marker before the jump is not a target either.
    let backwards = "SecMarker BACK\nSecAction \"id:1,pass,skipAfter:BACK\"\n";
    assert!(load_errors(backwards).contains("is not defined after this rule"));
    assert!(load_errors("SecDefaultAction \"phase:2,pass,t:sha1\"\n").contains("not implemented"));
    assert!(load_errors("SecRuleUpdateTargetById 5 \"!ARGS:a\"\n").contains("no rule with id 5-5"));
    assert!(load_errors("SecRuleRemoveById abc\n").contains("takes rule ids"));
    assert!(load_errors("SecRuleEngine Offf\n").contains("SecRuleEngine takes"));

    // One bad file fails the load even when the others are fine.
    let sources = [
        SourceFile {
            name: "good.conf",
            text: "SecAction \"id:1,pass\"\n",
        },
        SourceFile {
            name: "bad.conf",
            text: "SecAction \"id:2,pass,chain\"\n",
        },
    ];
    let errors = RuleSet::compile(&sources, &[]).expect_err("the load must fail");
    assert!(
        errors.iter().all(|error| error.file == "bad.conf"),
        "{errors:?}"
    );
}

#[test]
fn a_rule_the_engine_cannot_run_is_reported_and_left_out_whole() {
    let sources = [SourceFile {
        name: "test.conf",
        text: "SecRule ARGS \"@rx (?=a)(?i)union\\s+select\" \"id:200,phase:2,deny,t:none,t:sha1\"\n\
               SecRule REQUEST_METHOD \"@streq GET\" \"id:201,phase:2,deny,t:none,chain\"\n\
               \x20   SecRule GEO:COUNTRY_CODE \"@contains x\" \"t:none\"\n\
               SecRule !ARGS \"@contains x\" \"id:202,phase:2,deny,t:none\"\n\
               SecRule REQUEST_URI:foo|ARGS:/^a(?!b)/ \"@eq %{TIME_EPOCH}\" \"id:203,phase:2,pass,setvar:ip.x=1,ctl:requestBodyLimit=1\"\n\
               SecRule REQUEST_URI \"@contains ok\" \"id:204,phase:2,deny,t:none\"\n\
               SecRuleUpdateTargetById 204 \"!ARGS:/^x\\1/\"\n\
               SecRuleUpdateActionById 204 \"pass\"\n\
               SecRequestBodyAccess On\n",
    }];
    let rules = RuleSet::compile(&sources, &[]).expect("unsupported rules do not fail the load");
    assert_eq!(rules.executable_rules(), [204]);

    let report = rules.report();
    let reasons = |id: u64| -> Vec<&str> {
        let rule = report
            .unsupported
            .iter()
            .find(|rule| rule.id == id)
            .expect("reported");
        rule.reasons.iter().map(String::as_str).collect()
    };
    assert_eq!(report.unsupported.len(), 4);
    assert_eq!(
        reasons(200),
        [
            "pattern is not supported: error: look-around, including look-ahead and look-behind, is not supported",
            "transformation `sha1` is not implemented",
        ]
    );
    assert_eq!(reasons(201), ["variable `GEO` is not implemented"]);
    assert_eq!(
        reasons(202),
        ["the rule lists nothing to inspect, only exclusions"]
    );
    assert_eq!(
        reasons(203),
        [
            "`REQUEST_URI` is not a collection and takes no selector",
            "selector of `ARGS`: pattern is not supported: error: look-around, including look-ahead and look-behind, is not supported",
            "macro `%{TIME_EPOCH}` is not implemented",
            "`setvar:ip.x=1` does not set a TX variable",
            "`ctl:requestBodyLimit` is not implemented",
        ]
    );
    let ignored: Vec<(&str, u32)> = report
        .ignored
        .iter()
        .map(|d| (d.name.as_str(), d.line))
        .collect();
    assert_eq!(
        ignored,
        [
            ("SecRuleUpdateTarget", 7),
            ("SecRuleUpdateActionById", 8),
            ("SecRequestBodyAccess", 9)
        ]
    );

    // The chain whose second link cannot run does not degrade into "every GET".
    let outcome = rules.evaluate(&get("/?q=union+select"));
    assert!(outcome.matches.is_empty());
    assert_eq!(blocked_by(&rules.evaluate(&get("/ok"))), Some(204));
}

#[test]
fn phrase_lists_come_from_the_data_files_supplied() {
    let sources = [SourceFile {
        name: "test.conf",
        text: "SecRule REQUEST_HEADERS:User-Agent \"@pmFromFile scanners.data\" \"id:300,phase:1,deny,t:none\"\n",
    }];
    let data = [DataFile {
        name: "rules/scanners.data",
        content: b"# scanners\nnikto\nmasscan\n",
    }];
    let rules = RuleSet::compile(&sources, &data).expect("loads");
    assert!(rules.report().unsupported.is_empty());
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "User-Agent", "Masscan/1.3"))),
        Some(300)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "User-Agent", "curl/8"))),
        None
    );

    // Without the file the rule is reported, not loaded as "never matches".
    let rules = RuleSet::compile(&sources, &[]).expect("loads");
    assert_eq!(rules.report().unsupported.len(), 1);
    assert!(rules.report().unsupported[0].reasons[0].contains("was not supplied"));
}

#[test]
fn the_engine_mode_can_be_changed_for_one_request() {
    let rules = load(
        "SecRule REQUEST_HEADERS:X-Mode \"@streq observe\" \"id:400,phase:1,pass,t:none,ctl:ruleEngine=DetectionOnly\"\n\
         SecRule REQUEST_HEADERS:X-Mode \"@streq off\" \"id:401,phase:1,pass,t:none,ctl:ruleEngine=Off\"\n\
         SecRule REQUEST_URI \"@contains evil\" \"id:402,phase:2,deny,t:none\"\n",
    );
    let mode = |value| with_header(get("/evil"), "X-Mode", value);
    assert_eq!(blocked_by(&rules.evaluate(&get("/evil"))), Some(402));
    let outcome = rules.evaluate(&mode("observe"));
    assert_eq!(
        (matched(&outcome), blocked_by(&outcome)),
        (vec![400, 402], None)
    );
    let outcome = rules.evaluate(&mode("off"));
    assert_eq!((matched(&outcome), blocked_by(&outcome)), (vec![401], None));
}

#[test]
fn patterns_match_bytes_and_capture_groups() {
    let rules = load(
        "SecRule ARGS \"@rx (?i)union\\s+(select)\\b(.*)\" \"id:500,phase:2,pass,t:none,capture,msg:'%{TX.0}|%{TX.1}|%{TX.2}|%{TX.3}'\"\n\
         SecRule REQUEST_URI \"@rx ^/files/[^/]+\\.(php|jsp)$\" \"id:501,phase:1,deny,t:none\"\n\
         SecRule ARGS \"@rx \\x{bc}script|\\xff\" \"id:502,phase:2,deny,t:none\"\n\
         SecRule ARGS \"@rx ^a.c$\" \"id:503,phase:2,deny,t:none\"\n\
         SecRule ARGS:name \"!@rx ^[a-z]+$\" \"id:504,phase:2,deny,t:none\"\n",
    );
    let outcome = rules.evaluate(&get("/?q=1+UNION%0aSELECT+a,b"));
    assert_eq!(matched(&outcome), [500]);
    assert_eq!(
        outcome.matches[0].message,
        b"UNION\nSELECT a,b|SELECT| a,b|"
    );

    assert_eq!(blocked_by(&rules.evaluate(&get("/files/x.php"))), Some(501));
    assert_eq!(blocked_by(&rules.evaluate(&get("/files/x.php.txt"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/files/a/x.php"))), None);

    // Bytes, not characters: a lone 0xBC or 0xFF is matched as such, and `.`
    // matches a byte that is not valid UTF-8, and a line break.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?q=%bcscript"))),
        Some(502)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=a%ff"))), Some(502));
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=%c2script"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=a%80c"))), Some(503));
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=a%0ac"))), Some(503));
    assert_eq!(blocked_by(&rules.evaluate(&get("/?q=abbc"))), None);

    assert_eq!(blocked_by(&rules.evaluate(&get("/?name=Bob1"))), Some(504));
    assert_eq!(blocked_by(&rules.evaluate(&get("/?name=bob"))), None);
}

#[test]
fn captured_values_do_not_leak_from_one_rule_to_the_next() {
    let rules = load(
        "SecRule ARGS:a \"@rx ^(x+)(y+)$\" \"id:510,phase:2,pass,t:none,capture\"\n\
         SecRule ARGS:b \"@rx ^(z+)$\" \"id:511,phase:2,pass,t:none,capture\"\n\
         SecRule ARGS:c \"@pm Needle\" \"id:512,phase:2,pass,t:none,capture\"\n\
         SecRule ARGS:d \"@streq d\" \"id:513,phase:2,pass,t:none,capture\"\n\
         SecRule TX:2 \"@streq yy\" \"id:520,phase:2,deny,t:none\"\n\
         SecRule TX:0 \"@streq nEEdle\" \"id:521,phase:2,deny,t:none\"\n\
         SecRule &TX:0 \"@eq 0\" \"id:522,phase:2,deny,t:none\"\n",
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?a=xyy"))), Some(520));
    // The second capture has one group; the stale second group is gone.
    assert_eq!(matched(&rules.evaluate(&get("/?a=xyy&b=zz"))), [510, 511]);
    // A phrase is captured as it appears in the value.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?c=a+nEEdle+b"))),
        Some(521)
    );
    // An operator with nothing to capture clears the slots.
    assert_eq!(blocked_by(&rules.evaluate(&get("/?a=xyy&d=d"))), Some(522));
}

#[test]
fn members_can_be_selected_by_pattern() {
    let rules = load(
        "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.header_name_a=1,setvar:tx.other=1\"\n\
         SecRule REQUEST_HEADERS:/^X-Debug-/ \"@rx .\" \"id:530,phase:1,deny,t:none\"\n\
         SecRule ARGS|!ARGS:/^utm_/ \"@contains <\" \"id:531,phase:2,deny,t:none\"\n\
         SecRule &TX:/^HEADER_NAME_/ \"@eq 1\" \"id:532,phase:2,pass,t:none\"\n\
         SecRule REQUEST_URI \"@beginsWith /raw\" \"id:533,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=534;ARGS:/^body_/\"\n\
         SecRule ARGS \"@contains >\" \"id:534,phase:2,deny,t:none\"\n\
         SecRuleUpdateTargetById 534 \"!REQUEST_COOKIES:/^_ga(?:_\\w+)?$/\"\n\
         SecRuleUpdateTargetById 534 \"REQUEST_COOKIES\"\n",
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "x-debug-token", "1"))),
        Some(530)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&with_header(get("/"), "x-debugger", "1"))),
        None
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?UTM_source=a<b"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?xutm_source=a<b"))),
        Some(531)
    );
    assert_eq!(matched(&rules.evaluate(&get("/"))), [1, 532]);
    assert_eq!(blocked_by(&rules.evaluate(&get("/raw?body_1=a>b"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/raw?other=a>b"))),
        Some(534)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/view?body_1=a>b"))),
        Some(534)
    );
    let cookie = |value| with_header(get("/"), "Cookie", value);
    assert_eq!(
        blocked_by(&rules.evaluate(&cookie("_ga_AB12=x>y; _ga=x>y"))),
        None
    );
    assert_eq!(blocked_by(&rules.evaluate(&cookie("_gax=x>y"))), Some(534));
}

#[test]
fn xml_and_multipart_bodies_are_read_into_their_own_variables() {
    let rules = load(
        "SecRule XML:/* \"@contains evil\" \"id:540,phase:2,deny,t:none\"\n\
         SecRule XML://@* \"@contains evil\" \"id:541,phase:2,deny,t:none\"\n\
         SecRule FILES \"@endsWith .php\" \"id:542,phase:2,deny,t:none\"\n\
         SecRule FILES_NAMES \"@streq upload\" \"id:543,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_PART_HEADERS:note \"@contains utf-7\" \"id:544,phase:2,deny,t:none\"\n\
         SecRule ARGS_POST:note \"@contains evil\" \"id:545,phase:2,deny,t:none\"\n\
         SecRule REQUEST_BODY \"@contains evil\" \"id:546,phase:2,deny,t:none\"\n\
         SecRule FILES_COMBINED_SIZE \"@gt 5\" \"id:547,phase:2,deny,t:none\"\n",
    );
    let xml = |body: &str| rules.evaluate(&post("/", "application/xml", body));
    assert_eq!(blocked_by(&xml("<a><b>an evil text</b></a>")), Some(540));
    assert_eq!(blocked_by(&xml("<a b=\"evil\"/>")), Some(541));
    // Element and attribute names are structure, not values; and the raw
    // body is not offered once a parser has read it.
    assert_eq!(
        matched(&xml("<evil evil=\"x\">fine</evil>")),
        [] as [u64; 0]
    );
    let broken = xml("<a><b>evil</a>");
    assert!(broken.body_error.is_some());
    // A body that could not be parsed is still looked at as bytes.
    assert_eq!(matched(&broken), [546]);

    let multipart = |parts: &str| {
        let body = format!("{parts}--B--\r\n");
        rules.evaluate(&post("/", "multipart/form-data; boundary=B", &body))
    };
    let part = |disposition: &str, extra: &str, content: &str| {
        format!("--B\r\nContent-Disposition: form-data; {disposition}\r\n{extra}\r\n{content}\r\n")
    };
    let upload = multipart(&part("name=\"upload\"; filename=\"a.php\"", "", "evil"));
    assert_eq!(blocked_by(&upload), Some(542));
    // The content of a file is not inspected; its field name is a value.
    let harmless = multipart(&part("name=\"upload\"; filename=\"a.txt\"", "", "evil"));
    assert_eq!(matched(&harmless), [543]);
    assert_eq!(
        blocked_by(&multipart(&part("name=\"note\"", "", "evil"))),
        Some(545)
    );
    let declared = part(
        "name=\"note\"",
        "Content-Type: text/plain; charset=utf-7\r\n",
        "x",
    );
    assert_eq!(blocked_by(&multipart(&declared)), Some(544));
    let big = part("name=\"f\"; filename=\"a.txt\"", "", "123456");
    assert_eq!(blocked_by(&multipart(&big)), Some(547));
    assert_eq!(
        matched(&multipart(&part("name=\"other\"", "", "fine"))),
        [] as [u64; 0]
    );
    let broken = rules.evaluate(&post(
        "/",
        "multipart/form-data; boundary=B",
        "--B\r\nno end",
    ));
    assert!(broken.body_error.is_some());
}

#[test]
fn half_a_chain_does_not_remove_rules_or_switch_the_engine_off() {
    let rules = load(
        "SecRule REQUEST_HEADERS:X-A \"@streq 1\" \"id:610,phase:1,pass,t:none,ctl:ruleEngine=Off,ctl:ruleRemoveById=612,setvar:tx.seen=1,chain\"\n\
         \x20   SecRule REMOTE_ADDR \"@ipMatch 10.0.0.1\" \"t:none\"\n\
         SecRule REQUEST_URI \"@contains evil\" \"id:612,phase:2,deny,t:none\"\n\
         SecRule TX:seen \"@eq 1\" \"id:613,phase:1,pass,t:none\"\n",
    );
    let from = |address: &str| Request {
        remote_addr: Some(address.parse().unwrap()),
        ..with_header(get("/evil"), "X-A", "1")
    };
    // The head matches, the second link does not: the removal and the switch
    // must not take effect. The variable is set, as later links may need it.
    let outcome = rules.evaluate(&from("203.0.113.5"));
    assert_eq!(matched(&outcome), [613, 612]);
    assert_eq!(blocked_by(&outcome), Some(612));
    // The whole chain matches: evaluation stops right there.
    let outcome = rules.evaluate(&from("10.0.0.1"));
    assert_eq!(matched(&outcome), [610]);
    assert_eq!(blocked_by(&outcome), None);
    assert_eq!(outcome.mode, Some(mxwaf_engine::EngineMode::Off));
}

#[test]
fn cookie_names_are_trimmed() {
    let rules =
        load("SecRule REQUEST_COOKIES:sid \"@contains <\" \"id:620,phase:1,deny,t:none\"\n");
    for cookie in ["sid=<", "a=1; sid =<", "a=1;\tsid\t=<"] {
        let outcome = rules.evaluate(&with_header(get("/"), "Cookie", cookie));
        assert_eq!(blocked_by(&outcome), Some(620), "{cookie:?}");
    }
    let outcome = rules.evaluate(&with_header(get("/"), "Cookie", "sidx=<"));
    assert_eq!(blocked_by(&outcome), None);
}

#[test]
fn a_line_break_does_not_satisfy_an_anchored_rule_or_exclusion() {
    let rules = load(
        "SecRule ARGS:name \"!@rx ^[a-z0-9]+$\" \"id:700,phase:2,deny,t:none\"\n\
         SecRule ARGS|!ARGS:/^id_/|!ARGS:name \"@contains evil\" \"id:701,phase:2,deny,t:none\"\n",
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?name=abc"))), None);
    for uri in [
        "/?name=%3Cscript%3E",
        "/?name=abc%0a%3Cscript%3E",
        "/?name=%3Cscript%3E%0aabc",
        "/?name=abc%0a",
    ] {
        assert_eq!(blocked_by(&rules.evaluate(&get(uri))), Some(700), "{uri}");
    }
    assert_eq!(blocked_by(&rules.evaluate(&get("/?id_1=evil"))), None);
    assert_eq!(blocked_by(&rules.evaluate(&get("/?x=evil"))), Some(701));
    // A name that merely has a line starting with `id_` is not excluded.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?x%0aid_1=evil"))),
        Some(701)
    );
}

#[test]
fn a_repeated_ctl_is_applied_once_per_rule() {
    // Many matching values queue the same removal once, not once each.
    let rules = load(
        "SecRule ARGS \"@rx .\" \"id:710,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=711;ARGS:zz\"\n\
         SecRule ARGS \"@contains evil\" \"id:711,phase:2,deny,t:none\"\n",
    );
    let many: String = (0..500).map(|i| format!("a{i}=1&")).collect();
    assert_eq!(
        blocked_by(&rules.evaluate(&get(&format!("/?{many}zz=evil")))),
        None
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get(&format!("/?{many}q=evil")))),
        Some(711)
    );
}

#[test]
fn a_trailing_line_break_does_not_hide_a_payload_from_an_anchored_rule() {
    let rules = load(
        "SecRule ARGS \"@rx \\.php$\" \"id:720,phase:2,deny,t:none\"\n\
         SecRule ARGS:cmd \"@rx ^(?:id|whoami)$\" \"id:721,phase:2,deny,t:none\"\n\
         SecRule ARGS:/^cmd_/ \"@streq x\" \"id:722,phase:2,deny,t:none\"\n",
    );
    for uri in [
        "/?f=shell.php",
        "/?f=shell.php%0a",
        "/?f=shell.php%0d%0a",
        "/?f=a%0ashell.php%0ab",
    ] {
        assert_eq!(blocked_by(&rules.evaluate(&get(uri))), Some(720), "{uri}");
    }
    assert_eq!(blocked_by(&rules.evaluate(&get("/?f=shell.php5"))), None);
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?cmd=whoami%0a"))),
        Some(721)
    );
    assert_eq!(blocked_by(&rules.evaluate(&get("/?cmd=whoamix"))), None);
    // A selector that names what to inspect reads lines the same way.
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/?a%0acmd_1=x"))),
        Some(722)
    );
}

#[test]
fn the_path_is_decoded_and_the_body_processor_is_named() {
    let rules = load(
        "SecRule REQUEST_FILENAME \"@contains ;id\" \"id:730,phase:1,deny,t:none\"\n\
         SecRule REQUEST_BASENAME \"@streq a b.php\" \"id:731,phase:1,deny,t:none\"\n\
         SecRule REQBODY_PROCESSOR \"@streq JSON\" \"id:732,phase:2,pass,t:none\"\n\
         SecRule REQBODY_PROCESSOR \"@streq URLENCODED\" \"id:733,phase:2,pass,t:none\"\n\
         SecRule REQBODY_PROCESSOR \"!@rx .\" \"id:734,phase:2,pass,t:none\"\n",
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/path/with/%3Bid"))),
        Some(730)
    );
    assert_eq!(
        blocked_by(&rules.evaluate(&get("/dir/a%20b.php?x=1"))),
        Some(731)
    );
    assert_eq!(matched(&rules.evaluate(&get("/plain"))), [734]);
    assert_eq!(
        matched(&rules.evaluate(&post("/", "application/json", "[1]"))),
        [732]
    );
    let form = "application/x-www-form-urlencoded";
    assert_eq!(matched(&rules.evaluate(&post("/", form, "a=1"))), [733]);
    assert_eq!(
        matched(&rules.evaluate(&post("/", "text/plain", "<a/>"))),
        [734]
    );
}
