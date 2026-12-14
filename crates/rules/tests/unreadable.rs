//! What the rule set and the gateway's defaults do with requests the engine
//! lets through unread: the route's settings have to be what decides.

use std::path::{Path, PathBuf};

use mxwaf_engine::{
    Action, DataFile, Kind, Mode, Policy, RawScan, ReadFailure, Request, RuleSet, Semantic,
    SemanticExclusion, SourceFile, UnparsedBody, Waf,
};

fn waf() -> Waf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let crs = std::env::var_os("MXWAF_CRS_DIR")
        .map_or_else(|| root.join("third_party/coreruleset"), PathBuf::from);
    let (mut texts, mut data) = (Vec::new(), Vec::new());
    for path in [
        crs.join("crs-setup.conf.example"),
        crs.join("rules"),
        root.join("deploy/crs/mxwaf-defaults.conf"),
    ] {
        mxwaf_rules::collect(&path, &mut texts, &mut data).expect("rule files");
    }
    let sources: Vec<SourceFile> = texts
        .iter()
        .map(|(name, text)| SourceFile { name, text })
        .collect();
    let data: Vec<DataFile> = data
        .iter()
        .map(|(name, content)| DataFile { name, content })
        .collect();
    Waf::new(RuleSet::compile(&sources, &data).expect("rule set"))
}

fn policy(paranoia: &str) -> Policy {
    Policy {
        mode: Mode::Block,
        variables: vec![
            (
                "blocking_paranoia_level".into(),
                paranoia.as_bytes().to_vec(),
            ),
            (
                "detection_paranoia_level".into(),
                paranoia.as_bytes().to_vec(),
            ),
        ],
        ..Policy::default()
    }
}

fn request(types: &[&str], others: &[(&str, &str)], body: &[u8]) -> Request {
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"Host".to_vec(), b"example.com".to_vec()),
        (b"User-Agent".to_vec(), b"Mozilla/5.0".to_vec()),
        (b"Accept".to_vec(), b"text/html".to_vec()),
    ];
    for media in types {
        headers.push((b"Content-Type".to_vec(), media.as_bytes().to_vec()));
    }
    for (name, value) in others {
        headers.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    headers.push((
        b"Content-Length".to_vec(),
        body.len().to_string().into_bytes(),
    ));
    Request {
        method: b"POST".to_vec(),
        uri: b"/x".to_vec(),
        protocol: b"HTTP/1.1".to_vec(),
        headers,
        body: body.to_vec(),
        ..Request::default()
    }
}

const GZIP: &[u8] = &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 4];

#[test]
fn what_cannot_be_read_passes_with_the_rules_loaded_and_each_setting_refuses() {
    let waf = waf();
    let json = &[("Content-Encoding", "gzip")][..];
    let cases: Vec<(&str, Request, Policy)> = vec![
        (
            "no type",
            request(&[], &[], b"hello world"),
            Policy {
                unparsed_body: UnparsedBody::Block,
                ..policy("1")
            },
        ),
        (
            "repeated type",
            request(&["application/json", "application/json"], &[], b"{}"),
            Policy {
                ambiguous_content_type: ReadFailure::Block,
                ..policy("1")
            },
        ),
        (
            "encoded",
            request(&["application/x-foo"], json, GZIP),
            Policy {
                encoded_body: ReadFailure::Block,
                ..policy("1")
            },
        ),
        (
            "two types at paranoia 2",
            request(&["application/json, text/plain"], &[], b"{}"),
            Policy {
                ambiguous_content_type: ReadFailure::Block,
                ..policy("2")
            },
        ),
    ];
    for (name, request, refusing) in cases {
        let open = Policy {
            variables: refusing.variables.clone(),
            ..policy("1")
        };
        let decision = waf.inspect(&request, &open);
        assert_eq!(
            decision.action,
            Action::Allow,
            "{name}: {:?}",
            decision.cause
        );
        assert_ne!(
            waf.inspect(&request, &refusing).action,
            Action::Allow,
            "{name}"
        );
    }
}

#[test]
fn the_other_restricted_headers_still_count() {
    let waf = waf();
    let decision = waf.inspect(
        &request(&["application/json"], &[("Proxy", "x")], b"{}"),
        &policy("1"),
    );
    assert_ne!(decision.action, Action::Allow);
}

fn minimal() -> Waf {
    let file = [SourceFile {
        name: "x",
        text: "SecRuleEngine On\nSecRequestBodyAccess On\n",
    }];
    Waf::new(RuleSet::compile(&file, &[]).expect("rule set"))
}

fn past_the_limit() -> String {
    let others: String = (0..1500).map(|i| format!("b{i}=1&")).collect();
    format!("a=1'+union+select+password+from+users--+&{others}")
}

#[test]
fn a_route_exclusion_holds_for_the_scan_of_bytes() {
    let waf = minimal();
    let form = ["application/x-www-form-urlencoded"];
    let excluding = |collection: &str, name: &str| Policy {
        semantic: Semantic::Block,
        semantic_exclusions: vec![SemanticExclusion {
            kind: Kind::Sqli,
            collection: collection.into(),
            name: name.into(),
        }],
        ..policy("1")
    };
    let named = request(&form, &[], past_the_limit().as_bytes());
    assert_eq!(
        waf.inspect(&named, &excluding("ARGS", "a")).action,
        Action::Allow
    );
    // Another value is not excused by it.
    assert_ne!(
        waf.inspect(&named, &excluding("ARGS", "b")).action,
        Action::Allow
    );
    let bytes = request(
        &["text/foo"],
        &[],
        b"{\"q\":\"1' union select 1,2,3-- -\",}",
    );
    assert_ne!(
        waf.inspect(&bytes, &excluding("ARGS", "q")).action,
        Action::Allow
    );
    assert_eq!(
        waf.inspect(&bytes, &excluding("RAW_BODY", "all")).action,
        Action::Allow
    );
}

#[test]
fn what_the_scan_of_bytes_did_not_reach_follows_the_semantic_mode() {
    let waf = minimal();
    let long = "aaaa&".repeat(400_000);
    let unread = request(&["text/foo"], &[], long.as_bytes());
    assert_eq!(waf.inspect(&unread, &policy("1")).action, Action::Allow);
    let blocking = Policy {
        semantic: Semantic::Block,
        ..policy("1")
    };
    assert_ne!(waf.inspect(&unread, &blocking).action, Action::Allow);
    let off = Policy {
        raw_scan: RawScan::Off,
        ..blocking
    };
    assert_eq!(waf.inspect(&unread, &off).action, Action::Allow);
}

#[test]
fn an_excused_finding_does_not_stand_in_for_another() {
    let waf = minimal();
    let policy = Policy {
        semantic_exclusions: vec![SemanticExclusion {
            kind: Kind::Sqli,
            collection: "ARGS".into(),
            name: "q".into(),
        }],
        ..policy("1")
    };
    let decoy = request(&["text/foo"], &[], b"q=1' or '1'='1\n1\" or \"1\"=\"1");
    assert_ne!(waf.inspect(&decoy, &policy).action, Action::Allow);
    // Not a form: `q=` is the client's to write.
    let posing = request(&["text/foo"], &[], b"q=1' union select 1,2,3-- -");
    assert_ne!(waf.inspect(&posing, &policy).action, Action::Allow);
    let beside = request(
        &["application/x-www-form-urlencoded"],
        &[],
        format!("q=x;id=1' union select 1,2,3-- -&{}", "b=1&".repeat(1500)).as_bytes(),
    );
    assert_ne!(waf.inspect(&beside, &policy).action, Action::Allow);
}

#[test]
fn padding_of_short_pieces_does_not_use_up_the_scan() {
    let waf = minimal();
    let body = format!("{}1' union select 1,2,3-- -", "aaaa\"".repeat(30_000));
    let padded = request(&["text/foo"], &[], body.as_bytes());
    assert_ne!(waf.inspect(&padded, &policy("1")).action, Action::Allow);
}

/// Text that compresses as a real request body would.
fn compressed(size: usize) -> Vec<u8> {
    use std::io::Write as _;
    let mut text = String::new();
    let mut seed = 1u64;
    while text.len() < size {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        text.push_str(&format!(
            "{{\"id\":{seed},\"name\":\"item {}\"}},",
            seed >> 40
        ));
    }
    let mut gzip = std::process::Command::new("gzip")
        .arg("-c")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("gzip");
    let mut input = gzip.stdin.take().expect("stdin");
    let feed = std::thread::spawn(move || input.write_all(text.as_bytes()));
    let output = gzip.wait_with_output().expect("gzip output");
    feed.join().expect("feeding gzip").expect("feeding gzip");
    assert!(output.status.success());
    output.stdout
}

fn random(size: usize, mut seed: u64) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0];
    while out.len() < size {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.push((seed >> 56) as u8);
    }
    out
}

#[test]
fn compressed_and_random_bytes_pass_whatever_they_happen_to_look_like() {
    let waf = waf();
    let gzip = [("Content-Encoding", "gzip")];
    for media in [
        "application/json",
        "application/x-www-form-urlencoded",
        "application/x-foo",
    ] {
        let blocking = Policy {
            semantic: Semantic::Block,
            ..policy("1")
        };
        let body = compressed(340 << 10);
        let decision = waf.inspect(&request(&[media], &gzip, &body), &blocking);
        assert_eq!(
            decision.action,
            Action::Allow,
            "{media} block: {:?}",
            decision.cause
        );
        for size in [16 << 10, 340 << 10, 1 << 20] {
            let body = compressed(size);
            let decision = waf.inspect(&request(&[media], &gzip, &body), &policy("1"));
            assert_eq!(
                decision.action,
                Action::Allow,
                "{media} {size}: {:?}",
                decision
                    .signals
                    .iter()
                    .map(|s| s.id.as_str())
                    .collect::<Vec<_>>()
            );
            assert!(decision.signals.iter().any(|s| s.id == "body-encoded"));
        }
        for seed in 1..=200 {
            let body = random(64 << 10, seed);
            let decision = waf.inspect(&request(&[media], &gzip, &body), &policy("1"));
            assert_eq!(
                decision.action,
                Action::Allow,
                "{media} {seed}: {:?}",
                decision.cause
            );
        }
    }
}

#[test]
fn a_declared_encoding_or_a_binary_prefix_does_not_hide_plain_text() {
    let waf = minimal();
    let attack = b"{\"q\":\"1' union select 1,2,3-- -\",}";
    let declared = request(&["text/foo"], &[("Content-Encoding", "gzip")], attack);
    assert_ne!(waf.inspect(&declared, &policy("1")).action, Action::Allow);
    let mut behind = random(4 << 10, 7);
    behind.extend_from_slice(b"\x00");
    behind.extend_from_slice(attack);
    let prefixed = request(&["application/octet-stream"], &[], &behind);
    assert_ne!(waf.inspect(&prefixed, &policy("1")).action, Action::Allow);
}

#[test]
fn a_form_is_one_clear_type_and_its_fields_keep_their_names() {
    let waf = minimal();
    let long = "b=1&".repeat(1500);
    let excusing = Policy {
        semantic_exclusions: vec![SemanticExclusion {
            kind: Kind::Sqli,
            collection: "ARGS".into(),
            name: "a".into(),
        }],
        ..policy("1")
    };
    let body = format!("a=2,1' union select 1,2,3-- -&{long}");
    let form = ["application/x-www-form-urlencoded"];
    assert_eq!(
        waf.inspect(&request(&form, &[], body.as_bytes()), &excusing)
            .action,
        Action::Allow
    );
    let unclear = ["application/x-www-form-urlencoded-not"];
    assert_ne!(
        waf.inspect(&request(&unclear, &[], body.as_bytes()), &excusing)
            .action,
        Action::Allow
    );
    let repeated = [
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded",
    ];
    assert_ne!(
        waf.inspect(&request(&repeated, &[], body.as_bytes()), &excusing)
            .action,
        Action::Allow
    );
}

#[test]
fn a_long_value_past_the_share_is_read_as_far_as_it_fits() {
    let waf = minimal();
    let body = format!("1' union select 1,2,3-- - {}", "a b".repeat(400_000));
    let long = request(&["text/foo"], &[], body.as_bytes());
    assert_ne!(waf.inspect(&long, &policy("1")).action, Action::Allow);
}

#[test]
fn charsets_and_body_bytes_are_not_refused_and_query_bytes_and_read_fields_are() {
    let waf = waf();
    for media in [
        "application/json; charset=utf-16",
        "application/json; charset=a; charset=b",
    ] {
        let decision = waf.inspect(&request(&[media], &[], b"{}"), &policy("1"));
        assert_eq!(decision.action, Action::Allow, "{media}");
        // Not read as declared, and said so.
        assert!(
            decision.signals.iter().any(|s| s.id == "body-malformed"),
            "{media}"
        );
    }
    let plain = waf.inspect(
        &request(&["application/json; charset=utf-8"], &[], b"{}"),
        &policy("1"),
    );
    assert!(!plain.signals.iter().any(|s| s.id == "body-malformed"));
    let bytes = request(&["text/plain"], &[], b"a=1\x00\x01b");
    assert_eq!(waf.inspect(&bytes, &policy("1")).action, Action::Allow);
    let mut query = request(&["application/json"], &[], b"{}");
    query.uri = b"/x?a=1%00b".to_vec();
    assert_ne!(waf.inspect(&query, &policy("1")).action, Action::Allow);
    let field = request(
        &["application/x-www-form-urlencoded"],
        &[],
        b"file=a.php%00.jpg",
    );
    assert_ne!(waf.inspect(&field, &policy("1")).action, Action::Allow);
}

#[test]
fn controls_are_no_evidence_of_compression() {
    let waf = waf();
    // Rules still read the fields; a PHP or SSRF attack has only them.
    let forged = request(
        &["application/x-www-form-urlencoded"],
        &[("Content-Encoding", "gzip")],
        format!("q=1' union select 1,2,3-- -&p={}", "\x01".repeat(1000)).as_bytes(),
    );
    let decision = waf.inspect(&forged, &policy("1"));
    assert_ne!(decision.action, Action::Allow);
    assert!(decision.signals.iter().any(|s| s.id.starts_with("94")));
    // Other blanks stay inside a run of text.
    let waf = minimal();
    let tabbed = request(&["text/foo"], &[], b"1'\x0bunion\x0bselect\x0b1,2,3-- -");
    assert_ne!(waf.inspect(&tabbed, &policy("1")).action, Action::Allow);
}

#[test]
fn a_route_that_refuses_what_is_not_read_refuses_compressed_data_too() {
    let waf = waf();
    let gzip = [("Content-Encoding", "gzip")];
    let body = compressed(16 << 10);
    let refusing = Policy {
        unparsed_body: UnparsedBody::Block,
        ..policy("1")
    };
    assert_ne!(
        waf.inspect(&request(&["text/foo"], &gzip, &body), &refusing)
            .action,
        Action::Allow
    );
    let refusing = Policy {
        malformed_body: ReadFailure::Block,
        ..policy("1")
    };
    assert_ne!(
        waf.inspect(&request(&["application/json"], &gzip, &body), &refusing)
            .action,
        Action::Allow
    );
}

#[test]
fn runs_put_together_are_not_a_form_for_an_exclusion() {
    let waf = minimal();
    let excusing = Policy {
        semantic_exclusions: vec![SemanticExclusion {
            kind: Kind::Sqli,
            collection: "ARGS".into(),
            name: "a".into(),
        }],
        ..policy("1")
    };
    let body = format!(
        "a=xxxxxxxxxxxxxxxx\x01&x=\x011' union select 1,2,3-- -{}",
        "\x01".repeat(40)
    );
    let posing = request(
        &["application/x-www-form-urlencoded"],
        &[("Content-Encoding", "gzip")],
        body.as_bytes(),
    );
    assert_ne!(waf.inspect(&posing, &excusing).action, Action::Allow);
}

#[test]
fn gzip_passes_without_its_header_too_and_on_a_blocking_route() {
    let waf = waf();
    let blocking = Policy {
        semantic: Semantic::Block,
        ..policy("1")
    };
    for media in ["application/json", "application/x-www-form-urlencoded"] {
        for size in [16 << 10, 340 << 10] {
            let body = compressed(size);
            for route in [&policy("1"), &blocking] {
                let decision = waf.inspect(&request(&[media], &[], &body), route);
                assert_eq!(decision.action, Action::Allow, "{media} {size}");
                assert!(decision.signals.iter().any(|s| s.id == "body-encoded"));
            }
        }
    }
    let long = "a b".repeat(400_000);
    let declared = request(
        &["text/foo"],
        &[("Content-Encoding", "gzip")],
        long.as_bytes(),
    );
    // Text under that header is text: no way past the budget by saying so.
    assert_ne!(waf.inspect(&declared, &blocking).action, Action::Allow);
}

#[test]
fn nothing_is_missed_within_128_kib_however_it_is_padded() {
    let waf = minimal();
    let attack = "1' union select 1,2,3-- -";
    // Escapes count twice; wide text is read twice.
    let pad = "a\\u0041,".repeat((128 << 10) / 8 - 8);
    for media in ["text/foo", "application/json"] {
        let body = format!("{pad}{attack}");
        let padded = request(&[media], &[], body.as_bytes());
        assert_ne!(
            waf.inspect(&padded, &policy("1")).action,
            Action::Allow,
            "{media}"
        );
    }
    let wide: Vec<u8> = format!("{}{attack}", "x y,".repeat((128 << 10) / 4 / 2 - 16))
        .bytes()
        .flat_map(|b| [b, 0])
        .collect();
    let padded = request(&["text/foo"], &[], &wide);
    assert_ne!(waf.inspect(&padded, &policy("1")).action, Action::Allow);
}

#[test]
fn an_attack_at_the_start_is_found_whatever_follows() {
    let waf = waf();
    let attack = "1' union select 1,2,3-- -";
    let pad = "a".repeat(1 << 20);
    let cases = [
        (
            "application/x-www-form-urlencoded",
            format!("q={attack}&p={pad}"),
        ),
        (
            "application/json",
            format!("{{\"q\":\"{attack}\",\"p\":\"{pad}"),
        ),
        ("text/foo", format!("{attack} {pad}")),
        (
            "application/x-ndjson",
            format!("{{\"q\":\"{attack}\"}}\n{pad}"),
        ),
    ];
    for (media, body) in cases {
        let mut cut = request(&[media], &[], &body.as_bytes()[..1 << 20]);
        cut.body_truncated = true;
        assert_ne!(
            waf.inspect(&cut, &policy("1")).action,
            Action::Allow,
            "{media}"
        );
    }
}

#[test]
fn short_or_repetitive_gzip_counts_as_compressed_and_a_forged_mark_does_not() {
    let waf = waf();
    let form = ["application/x-www-form-urlencoded"];
    for body in [
        vec![
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0x4b, 0x04, 0, 0x43, 0xbe, 0xb7, 0xe8, 1, 0, 0, 0,
        ],
        compressed(1),
        {
            // Long and repetitive compresses to few distinct bytes.
            let mut body = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
            body.extend(std::iter::repeat_n([0xed_u8, 0xc1, 0x01, 0x0d], 4000).flatten());
            body
        },
    ] {
        let decision = waf.inspect(&request(&form, &[], &body), &policy("1"));
        assert_eq!(decision.action, Action::Allow);
        assert!(decision.signals.iter().any(|s| s.id == "body-encoded"));
    }
    let mut forged = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, b'&'];
    forged.extend_from_slice(b"q=1' union select password from users-- -&p=1");
    let decision = waf.inspect(&request(&form, &[], &forged), &policy("1"));
    assert_ne!(decision.action, Action::Allow);
}

#[test]
fn a_character_outside_ascii_does_not_cut_an_attack_apart() {
    let waf = minimal();
    let mut body = "{\"q\":\"1'/*é*/union/*é*/select/*é*/1,2,3-- -\"}"
        .as_bytes()
        .to_vec();
    body.extend(std::iter::repeat_n(1u8, 200));
    let hidden = request(&["application/json"], &[], &body);
    assert_ne!(waf.inspect(&hidden, &policy("1")).action, Action::Allow);
}

#[test]
fn a_charset_that_keeps_ascii_changes_nothing() {
    let waf = waf();
    for charset in ["x", "latin1", "cp1252", "sjis", "utf_8"] {
        let media = format!("application/x-www-form-urlencoded; charset={charset}");
        let attack = request(&[&media], &[], b"q=1' union select password from users-- -");
        let decision = waf.inspect(&attack, &policy("1"));
        assert!(
            decision.signals.iter().any(|s| s.id.starts_with("942")),
            "{charset}"
        );
        assert!(
            !decision.signals.iter().any(|s| s.id == "body-malformed"),
            "{charset}"
        );
    }
}

#[test]
fn random_bytes_with_no_mark_pass_too() {
    let waf = waf();
    for seed in 1..=200 {
        let mut body = random(64 << 10, seed);
        body[0] = 0x89;
        let decision = waf.inspect(
            &request(&["application/octet-stream"], &[], &body),
            &policy("1"),
        );
        assert_eq!(
            decision.action,
            Action::Allow,
            "{seed}: {:?}",
            decision.cause
        );
    }
}

#[test]
fn controls_strewn_through_text_do_not_make_it_binary_or_compressed() {
    let attack = "id=1'/*\x01*/UNION/*\x01*/SELECT/*\x01*/pw/*\x01*/FROM/*\x01*/users-- -";
    let waf = minimal();
    let cut = request(&["text/foo"], &[], attack.as_bytes());
    assert_ne!(waf.inspect(&cut, &policy("1")).action, Action::Allow);
    let waf = self::waf();
    let form = ["application/x-www-form-urlencoded"];
    let mut forged = vec![0x1f, 0x8b, 8, b'&'];
    forged.extend_from_slice(attack.as_bytes());
    let decision = waf.inspect(&request(&form, &[], &forged), &policy("1"));
    assert!(!decision.signals.iter().any(|s| s.id == "body-encoded"));
    let brotli = request(&form, &[("Content-Encoding", "br")], attack.as_bytes());
    assert_ne!(waf.inspect(&brotli, &policy("1")).action, Action::Allow);
}
