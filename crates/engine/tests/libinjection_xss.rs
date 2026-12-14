//! The XSS detector against the corpus of the library it was ported from.
//!
//! The port claims to agree with libinjection v4.0.0 on every input. This
//! file holds the part of the evidence that can live in the repository: the
//! original's own tokenizer cases, its own sample files read the way its own
//! tools read them, and a set of inputs whose verdicts were taken from a
//! build of the original (noted where that is the case).
//!
//! The figures are exact on purpose: a change in any of them means either
//! the corpus or the detector changed, and both need a look.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// The detector is private to the engine until it is wired into an operator,
// so the sources are compiled into this test directly.
#[path = "../src/xss/mod.rs"]
mod xss;

use xss::html5::{Context, Step, TokenType, Tokenizer};
use xss::verdict::{is_xss, Verdict};

fn corpus_dir() -> PathBuf {
    let dir = std::env::var_os("MXWAF_LIBINJECTION_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/libinjection"),
        PathBuf::from,
    );
    assert!(
        dir.join("tests").is_dir() && dir.join("data").is_dir(),
        "libinjection not found at {}; run scripts/fetch-libinjection.sh",
        dir.display()
    );
    dir
}

/// The files of a corpus directory whose name starts with `prefix`, as
/// (name, content), sorted by name.
fn files(dir: &Path, prefix: &str) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("read corpus directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy().into_owned();
            (name.starts_with(prefix) && name.ends_with(".txt"))
                .then(|| (name, std::fs::read(&path).expect("read corpus file")))
        })
        .collect();
    found.sort();
    found
}

/// Every token of `input`, with its content.
fn tokens(input: &[u8], context: Context) -> Vec<(TokenType, Vec<u8>)> {
    let mut tokenizer = Tokenizer::new(input, context);
    let mut found = Vec::new();
    loop {
        match tokenizer.advance() {
            Step::Token => found.push((tokenizer.token_type(), tokenizer.token().to_vec())),
            Step::End => return found,
            Step::Error => panic!("tokenizer error on {:?}", input.escape_ascii().to_string()),
        }
        // No state produces more than one token without consuming input.
        assert!(
            found.len() <= input.len() * 2 + 2,
            "runaway tokenizer on {:?}",
            input.escape_ascii().to_string()
        );
    }
}

/// `modp_rtrim` of the original's test tools.
fn rtrim(mut bytes: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\n' | b'\t' | b'\r', rest)) = bytes.split_last() {
        bytes = rest;
    }
    bytes
}

/// A `--TEST-- / --INPUT-- / --EXPECTED--` file as `read_file` in the
/// original's `testdriver.c` reads it: (input, expected), both right-trimmed.
/// A marker only counts in its turn; anywhere else it is content.
fn parse_case(name: &str, content: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut sections: [Vec<u8>; 3] = Default::default();
    let mut count = 0;
    for line in content.split_inclusive(|&byte| byte == b'\n') {
        let marker: &[u8] = match count {
            0 => b"--TEST--\n",
            1 => b"--INPUT--\n",
            2 => b"--EXPECTED--\n",
            _ => b"",
        };
        if line == marker {
            count += 1;
        } else {
            assert!(count > 0, "{name}: content before the first marker");
            sections[count - 1].extend_from_slice(line);
        }
    }
    assert_eq!(count, 3, "{name}: not all three markers present");
    let [_, input, expected] = sections;
    (rtrim(&input).to_vec(), rtrim(&expected).to_vec())
}

/// What `testdriver.c` prints for an HTML5 case: one `TYPE,length,content`
/// line per token, from the data state. It prints the content as a C
/// string, so it stops at a NUL; the length is the real one.
fn driver_output(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (token_type, content) in tokens(input, Context::Data) {
        let printed = content.split(|&byte| byte == 0).next().unwrap_or_default();
        out.extend_from_slice(format!("{},{},", token_type.name(), content.len()).as_bytes());
        out.extend_from_slice(printed);
        out.push(b'\n');
    }
    rtrim(&out).to_vec()
}

#[test]
fn tokenizer_passes_every_upstream_html5_case() {
    let cases = files(&corpus_dir().join("tests"), "test-html5-");
    assert_eq!(cases.len(), 167, "number of test-html5-*.txt files");
    let mut failures = Vec::new();
    for (name, content) in &cases {
        let (input, expected) = parse_case(name, content);
        let actual = driver_output(&input);
        if actual != expected {
            failures.push(format!(
                "{name}\n  input:    {}\n  expected: {}\n  actual:   {}",
                input.escape_ascii(),
                expected.escape_ascii(),
                actual.escape_ascii()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// `modp_url_decode` of the original's `reader.c`: `+` is a space, `%XX` is
/// a byte, and a `%` that is not followed by two hex digits stays as it is.
fn url_decode(s: &[u8]) -> Vec<u8> {
    fn hex(byte: u8) -> u32 {
        // 256 for a non-digit, so that either bad nibble pushes the
        // combined value out of the byte range.
        char::from(byte).to_digit(16).unwrap_or(256)
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(&byte) = s.get(i) {
        let escape = match (byte, s.get(i + 1), s.get(i + 2)) {
            (b'%', Some(&high), Some(&low)) => u8::try_from((hex(high) << 4) | hex(low)).ok(),
            _ => None,
        };
        match (byte, escape) {
            (_, Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            (b'+', None) => {
                out.push(b' ');
                i += 1;
            }
            (other, None) => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// The sample lines of a data file as `test_positive` in `reader.c` sees
/// them: (line number, decoded input). It reads with `fgets` into an 8192
/// byte buffer and measures with `strlen`, so an over-long line counts as
/// several and a NUL cuts a line short; then it trims the right end, skips
/// empty lines and `#` comments, and URL-decodes the rest.
fn samples(content: &[u8]) -> Vec<(usize, Vec<u8>)> {
    content
        .split_inclusive(|&byte| byte == b'\n')
        .flat_map(|line| line.chunks(8191))
        .enumerate()
        .filter_map(|(index, chunk)| {
            let text = chunk.split(|&byte| byte == 0).next().unwrap_or_default();
            let text = rtrim(text);
            (!text.is_empty() && !text.starts_with(b"#")).then(|| (index + 1, url_decode(text)))
        })
        .collect()
}

/// The sample lines the original itself does not detect, as (file, line).
///
/// Its check (`src/test-samples-xss-positive.sh`: `reader -t -i -x -m 20
/// ../data/xss*`) does not require every line to be detected: it passes as
/// long as no more than 20 are missed, and at v4.0.0 exactly 20 are. This
/// list is the output of that command on a build of the original. A faithful
/// port misses the same lines and no others.
const UNDETECTED_UPSTREAM: &[(&str, usize)] = &[
    ("xss-html5secorg.txt", 153),
    ("xss-html5secorg.txt", 159),
    ("xss-html5secorg.txt", 164),
    ("xss-html5secorg.txt", 171),
    ("xss-html5secorg.txt", 380),
    ("xss-shazzer.txt", 14556),
    ("xss-shazzer.txt", 14557),
    ("xss-shazzer.txt", 49917),
    ("xss-shazzer.txt", 49920),
    ("xss-shazzer.txt", 53830),
    ("xss-shazzer.txt", 53831),
    ("xss-shazzer.txt", 53832),
    ("xss-shazzer.txt", 53833),
    ("xss-shazzer.txt", 53834),
    ("xss-shazzer.txt", 53835),
    ("xss-shazzer.txt", 53836),
    ("xss-shazzer.txt", 53837),
    ("xss-shazzer.txt", 53838),
    ("xss-updates-2025.txt", 349),
    ("xss-updates-2025.txt", 350),
];

/// The threshold of the original's own check (`-m 20`).
const UPSTREAM_MAX_UNDETECTED: usize = 20;

#[test]
fn xss_samples_are_detected_exactly_as_upstream_detects_them() {
    // `xss*`, as the original's script globs: this leaves out the `tbd-`
    // file, which the next test covers.
    let data = files(&corpus_dir().join("data"), "xss");
    assert_eq!(data.len(), 13, "number of data/xss*.txt files");
    let mut tested = 0;
    let mut undetected = Vec::new();
    for (name, content) in &data {
        for (line, input) in samples(content) {
            tested += 1;
            if !xss::detect(&input) {
                undetected.push((name.as_str(), line));
            }
        }
    }
    assert_eq!(tested, 81_417, "number of sample lines");
    assert!(undetected.len() <= UPSTREAM_MAX_UNDETECTED);
    assert_eq!(undetected, UNDETECTED_UPSTREAM);
}

#[test]
fn pending_upstream_sample_is_still_undetected() {
    // Samples the original files as "to be done": its check does not read
    // them, and a build of the original does not detect the one line there
    // is. Should this start to pass, the port has drifted from the original.
    let data = files(&corpus_dir().join("data"), "tbd-xss");
    assert_eq!(data.len(), 1, "number of data/tbd-xss*.txt files");
    let lines: Vec<(usize, Vec<u8>)> = data.iter().flat_map(|(_, c)| samples(c)).collect();
    assert_eq!(lines.len(), 1, "number of pending sample lines");
    for (_, input) in &lines {
        assert!(!xss::detect(input));
    }
}

/// The original ships no negative samples for XSS. Each of these was run
/// through a build of the original, which reports all of them as clean.
const HARMLESS: &[&[u8]] = &[
    b"",
    b"hello world",
    b"The quick brown fox jumps over the lazy dog.",
    b"a < b and b > c",
    b"1 < 2",
    b"3 > 2",
    b"x <= y",
    b"i <3 you",
    b"2 > 1 && 1 < 2",
    b"if (a<b) return;",
    b"Tom & Jerry",
    b"AT&T",
    b"a=1&b=2&c=3",
    b"100% sure",
    b"user@example.com",
    b"https://example.com/path?a=1&b=2",
    b"C:\\Users\\name",
    b"SELECT * FROM t WHERE a < 5",
    b"{\"key\": \"value\"}",
    b"it's 5 o'clock",
    b"say \"hi\"",
    b"`code`",
    b"\xe4\xbd\xa0\xe5\xa5\xbd\xef\xbc\x8c\xe4\xb8\x96\xe7\x95\x8c",
    b"javascript",
    b"alert(1)",
    b"onclick",
    b"on the road again",
    b"style guide",
    b"data:text/plain,hi",
    b"&#106;avascript",
    b"<b>bold</b>",
    b"<p>paragraph</p>",
    b"<br>",
    b"<br/>",
    b"<em>emphasis</em> and <strong>strong</strong>",
    b"<div class=\"note\">text</div>",
    b"<h1 id='title'>Title</h1>",
    b"<span lang=en>hi</span>",
    b"<a name=top>top</a>",
    b"<a title=\"onclick\">x</a>",
    b"<a href=\"https://example.com/\">link</a>",
    b"<a href=/relative/path>x</a>",
    b"<a href=mailto:user@example.com>m</a>",
    b"<img alt=\"logo\" width=10>",
    b"<ul><li>one</li><li>two</li></ul>",
    b"<table><tr><td>1</td></tr></table>",
    b"<input type=text name=q value=hello>",
    b"<form method=post>",
    b"<video controls></video>",
    b"<marquee>hi</marquee>",
    b"<!-- a plain comment -->",
    b"<![CDATA[<script>]]>",
];

#[test]
fn harmless_text_and_markup_is_not_flagged() {
    for input in HARMLESS {
        for context in Context::ALL {
            assert_eq!(
                is_xss(input, context),
                Verdict::Clean,
                "{:?} in {context:?}",
                input.escape_ascii().to_string()
            );
        }
        assert!(
            !xss::detect(input),
            "{:?}",
            input.escape_ascii().to_string()
        );
    }
}

/// Inputs that pin behaviour a reader would not guess, with the verdict a
/// build of the original gives (signed `char`, as on x86-64). Several of
/// the `false` rows are real attacks the original lets through; they are
/// here so that the port stays in step with it, not because the result is
/// right.
const UPSTREAM_VERDICTS: &[(&[u8], bool)] = &[
    // The usual shapes, in the context each one needs.
    (b"<a onclick=alert(1)>", true),
    (b"<script>", true),
    (b"</script", true),
    (b"<a href=java>", true),
    (b"<a to=vbscript:1>", true),
    (b"<a style=x>", true),
    (b"<a filter=x>", true),
    (b"<!DOCTYPE html>", true),
    (b"<!--[if IE]>", true),
    (b"<? a`b >", true),
    (b"<%`%>", true),
    (b"onmouseover=1", true),
    (b"' onmouseover=1 '", true),
    (b"\" onmouseover=1 \"", true),
    (b"` onmouseover=1 `", true),
    (b"\"><x onfocus=1", true),
    (b"href=javascript:1", true),
    // Event names match by prefix; other attribute names in full.
    (b"<a onloadxyz=1>", true),
    (b"<a onloa=1>", false),
    (b"<a xmlnsfoo=1>", true),
    // An attribute named in a value.
    (b"<x attributename=onload>", true),
    (b"<x attributename=href>", true),
    (b"<x attributename=id>", false),
    // NUL is dropped from tag names, but ends an attribute name, and the
    // raw-prefix test for SVG does not drop it.
    (b"<scr\x00ipt>", true),
    (b"<\x00script>", true),
    (b"<s\x00vg>", false),
    (b"<a hr\x00ef=javascript:1>", false),
    (b"<a on\x00load=1>", false),
    (b"<a href\x00=javascript:1>", true),
    (b"<a \x00href=javascript:1>", true),
    (b"<a href=\x00javascript:1>", true),
    // Byte 0xFF between attributes reads as the end of the input.
    (b"<a \xff onclick=alert(1)>", false),
    (b"<img src=x \xff onerror=alert(1)>", false),
    (b"<a x=1 \xff onclick=1>", false),
    (b"<a x\xff=1 onclick=1>", true),
    // Numeric character references in URLs: only the low eight bits of the
    // value are compared, and a value above 0x1000FF is a literal `&`.
    (b"<a href=&#106;ava>", true),
    (b"<a href=&#x6A;ava>", true),
    (b"<a href=&#0000000000000106;ava>", true),
    (b"<a href=&#330;ava>", true),
    (b"<a href=&#x10004A;ava>", true),
    (b"<a href=&#x10014A;ava>", false),
    (b"<a href=&#x141;AVA>", false),
    (b"<a href=&#xx>", false),
    // Leading control and high bytes are skipped before the scheme.
    (b"<a href= \x80\xffjavascript:1>", true),
    // An unquoted value ends at white space, so the scheme is cut in two.
    (b"<a href=j\nava>", false),
    (b"<a href=j\tava>", false),
    // What ends an attribute value and what does not.
    (b"<a b=1/onclick=1>", false),
    (b"<a b=\"1\"onclick=1>", true),
    (b"<a b=\"1\"/onclick=1>", true),
    (b"<a/onclick=1>", true),
    // A comment may close with NUL bytes after its first dash.
    (b"<!-\x00->x<script>", true),
    (b"<!---\x00->x<svg>", true),
    // CDATA is recognised in upper case only; otherwise it is a comment.
    (b"<![cdata[x]]>", false),
    (b"</>x", false),
];

#[test]
fn verdicts_match_upstream_on_its_quirks() {
    for &(input, expected) in UPSTREAM_VERDICTS {
        assert_eq!(
            xss::detect(input),
            expected,
            "{:?}",
            input.escape_ascii().to_string()
        );
    }
}

#[test]
fn tokenizer_starts_in_each_attribute_context_as_upstream_does() {
    use TokenType::{AttrName, AttrValue, DataText, TagNameClose, TagNameOpen};
    let stream = |input: &[u8], context| -> Vec<(TokenType, String)> {
        tokens(input, context)
            .into_iter()
            .map(|(token_type, content)| (token_type, content.escape_ascii().to_string()))
            .collect()
    };
    let own = |expected: &[(TokenType, &str)]| -> Vec<(TokenType, String)> {
        expected.iter().map(|&(t, s)| (t, s.to_string())).collect()
    };

    // Token streams of a build of the original.
    let input = b"\"><b x=1>";
    let tail = [
        (TagNameClose, ">"),
        (TagNameOpen, "b"),
        (AttrName, "x"),
        (AttrValue, "1"),
        (TagNameClose, ">"),
    ];
    assert_eq!(
        stream(input, Context::Data),
        own(&[
            (DataText, "\\\">"),
            (TagNameOpen, "b"),
            (AttrName, "x"),
            (AttrValue, "1"),
            (TagNameClose, ">")
        ])
    );
    assert_eq!(
        stream(input, Context::ValueNoQuote),
        own(&[&[(AttrName, "\\\"")], &tail[..]].concat())
    );
    // The value closes at once; the quote itself is consumed.
    assert_eq!(
        stream(input, Context::ValueDoubleQuote),
        own(&[&[(AttrValue, "")], &tail[..]].concat())
    );
    // No such quote anywhere: the whole input is the value.
    assert_eq!(
        stream(input, Context::ValueSingleQuote),
        own(&[(AttrValue, "\\\"><b x=1>")])
    );
    assert_eq!(
        stream(input, Context::ValueBackQuote),
        own(&[(AttrValue, "\\\"><b x=1>")])
    );

    let input = b"a`b c=d/>e";
    assert_eq!(
        stream(input, Context::ValueBackQuote),
        own(&[
            (AttrValue, "a"),
            (AttrName, "b"),
            (AttrName, "c"),
            (AttrValue, "d/"),
            (TagNameClose, ">"),
            (DataText, "e")
        ])
    );
    assert_eq!(
        stream(input, Context::Data),
        own(&[(DataText, "a`b c=d/>e")])
    );
}

#[test]
fn nothing_shorter_than_three_bytes_is_flagged() {
    // Exhaustive, and true of the original as well.
    assert!(!xss::detect(b""));
    for first in 0..=u8::MAX {
        assert!(!xss::detect(&[first]));
        for second in 0..=u8::MAX {
            assert!(!xss::detect(&[first, second]), "{first:#04x} {second:#04x}");
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic_and_tokens_stay_inside_the_input() {
    // Not valid UTF-8, with NUL and 0xFF in every position the states treat
    // specially. Every token must lie inside the input.
    let pieces: &[&[u8]] = &[
        b"\x00",
        b"\xff",
        b"\x80",
        b"\xc3\x28",
        b"<",
        b">",
        b"/",
        b"=",
        b"\"",
        b"'",
        b"`",
        b"-",
        b"!",
        b"%",
        b"?",
        b" ",
        b"a",
        b"<!--",
        b"<![CDATA[",
        b"]]>",
        b"&#x",
    ];
    let mut seed: u32 = 0x9E37_79B9;
    for _ in 0..20_000 {
        let mut input = Vec::new();
        for _ in 0..12 {
            // A small linear congruential generator: fixed inputs, no
            // dependency.
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let pick = usize::try_from(seed >> 16).unwrap_or(0) % (pieces.len() + 1);
            if let Some(piece) = pieces.get(pick) {
                input.extend_from_slice(piece);
            }
        }
        for context in Context::ALL {
            let mut tokenizer = Tokenizer::new(&input, context);
            let mut steps = 0;
            while tokenizer.advance() == Step::Token {
                let end = tokenizer.token_start() + tokenizer.token().len();
                assert!(end <= input.len());
                steps += 1;
                assert!(steps <= input.len() * 2 + 2);
            }
        }
        // Must not panic; the verdict itself is covered elsewhere.
        let _ = xss::detect(&input);
    }
}

#[test]
fn megabyte_inputs_take_linear_time() {
    const SIZE: usize = 1 << 20;
    let repeat = |prefix: &[u8], unit: &[u8]| -> Vec<u8> {
        prefix
            .iter()
            .chain(unit.iter().cycle())
            .copied()
            .take(SIZE)
            .collect()
    };
    // Each pattern keeps one loop of the tokenizer or of the URL check busy
    // for the whole input. A build of the original reports all of them as
    // clean.
    let inputs = [
        ("less-than signs", repeat(b"", b"<")),
        ("slashes", repeat(b"", b"/")),
        ("empty end tags", repeat(b"", b"</>")),
        ("NUL bytes", repeat(b"", b"\x00")),
        ("0xFF bytes", repeat(b"", b"\xff")),
        ("quotes", repeat(b"", b"'\"`")),
        ("short tags", repeat(b"", b"<b>")),
        ("declarations", repeat(b"", b"<!")),
        ("dashes in a comment", repeat(b"<!--", b"-")),
        ("dash and NUL in a comment", repeat(b"<!--", b"-\x00")),
        ("NUL run in a comment", repeat(b"<!---", b"\x00")),
        ("slashes in a tag", repeat(b"<a ", b"/")),
        ("percent signs", repeat(b"<%", b"%")),
        ("brackets in CDATA", repeat(b"<![CDATA[", b"]")),
        ("unknown event attributes", repeat(b"<a ", b"onx=1 ")),
        ("NUL references in a URL", repeat(b"<a href=", b"&#x0;")),
        ("ampersands in a URL", repeat(b"<a href=", b"&")),
        ("zeros in a reference", repeat(b"<a href=&#", b"0")),
        ("equals signs", repeat(b"<a ", b"=")),
    ];
    // Unoptimised, each takes a small fraction of a second. Quadratic work
    // on a megabyte would take hours, so the limit is generous on purpose.
    let limit = Duration::from_secs(20);
    for (name, input) in &inputs {
        assert_eq!(input.len(), SIZE);
        let started = Instant::now();
        let flagged = xss::detect(input);
        let elapsed = started.elapsed();
        assert!(!flagged, "{name}");
        assert!(elapsed < limit, "{name}: {elapsed:?}");
    }
}
