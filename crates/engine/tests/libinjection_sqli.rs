//! Checks the SQL injection detector against libinjection's own corpus.
//!
//! The corpus is not in this repository. `MXWAF_LIBINJECTION_DIR` points at
//! a checkout of libinjection v4.0.0 (commit
//! 211782219663f889f471650150df12b623c5766e); the default is
//! `third_party/libinjection` at the repository root. A missing corpus fails
//! the tests rather than skipping them: a detector that was not compared with
//! the original must not look verified.
//!
//! The file handling follows the original's drivers, `src/testdriver.c` for
//! `tests/` and `src/reader.c` for `data/`, including their C string
//! semantics, because the expected results were produced through them.

// The detector is not part of the crate's public interface yet, so the test
// compiles the module directly. It has no dependency on the rest of the crate.
#[path = "../src/sqli/mod.rs"]
mod sqli;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sqli::{detect, State, Token, FLAG_QUOTE_NONE, FLAG_SQL_ANSI};

fn corpus_dir() -> PathBuf {
    let dir = match std::env::var_os("MXWAF_LIBINJECTION_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/libinjection"),
    };
    assert!(
        dir.join("src/libinjection_sqli.c").is_file(),
        "libinjection corpus not found at {}; set MXWAF_LIBINJECTION_DIR",
        dir.display()
    );
    dir
}

/// Files in `dir` whose name starts with `prefix` and ends with `.txt`,
/// sorted by name.
fn list(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut files: Vec<PathBuf> = entries
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(prefix) && name.ends_with(".txt"))
        })
        .collect();
    files.sort();
    files
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .expect("file name")
        .to_string_lossy()
        .into_owned()
}

/// Both drivers read with `fgets` into an 8192-byte buffer, which would split
/// a longer line in two. No corpus line is that long; if one ever is, the
/// emulation below is wrong and must say so.
const FGETS_MAX_LINE: usize = 8191;

/// What `fgets` followed by C string functions sees of each line: the line
/// including its newline, cut at the first NUL byte.
fn c_lines(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    content.split_inclusive(|&b| b == b'\n').map(|line| {
        assert!(line.len() <= FGETS_MAX_LINE, "corpus line too long");
        let end = line.iter().position(|&b| b == 0).unwrap_or(line.len());
        &line[..end]
    })
}

/// `modp_rtrim` of both drivers.
fn rtrim(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\n' | b'\t' | b'\r'))
        .map_or(0, |last| last + 1);
    &bytes[..end]
}

fn show(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

// --- tests/: tokenizer, folding and detection cases ------------------------

struct Case {
    input: Vec<u8>,
    expected: Vec<u8>,
}

/// `read_file` of testdriver.c: three sections, each introduced by a marker
/// line that only counts in order.
fn parse_case(content: &[u8]) -> Option<Case> {
    let mut sections: [Vec<u8>; 3] = Default::default();
    let mut count = 0;
    for line in c_lines(content) {
        if count == 0 && line == b"--TEST--\n" {
            count = 1;
        } else if count == 1 && line == b"--INPUT--\n" {
            count = 2;
        } else if count == 2 && line == b"--EXPECTED--\n" {
            count = 3;
        } else {
            // The original asserts that a marker came first.
            sections
                .get_mut(usize::checked_sub(count, 1)?)?
                .extend(line);
        }
    }
    if count != 3 {
        return None;
    }
    let [_, input, expected] = sections;
    Some(Case {
        input: rtrim(&input).to_vec(),
        expected: rtrim(&expected).to_vec(),
    })
}

/// `print_token` of testdriver.c. Values are printed with `%s`, so they end
/// at the first NUL.
fn print_token(out: &mut Vec<u8>, token: &Token) {
    out.push(token.kind);
    out.push(b' ');
    if token.kind == b'v' {
        out.extend(std::iter::repeat_n(b'@', usize::from(token.count.min(2))));
    }
    if matches!(token.kind, b's' | b'v') {
        if token.str_open != 0 {
            out.push(token.str_open);
        }
        out.extend(token.c_str());
        if token.str_close != 0 {
            out.push(token.str_close);
        }
    } else {
        out.extend(token.c_str());
    }
    out.push(b'\n');
}

#[derive(Clone, Copy)]
enum Kind {
    Tokens,
    Folding,
    Sqli,
}

fn run_case(kind: Kind, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match kind {
        Kind::Tokens => {
            let mut state = State::new(input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
            while state.tokenize() {
                print_token(&mut out, state.current());
            }
        }
        Kind::Folding => {
            let mut state = State::new(input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
            for i in 0..state.fold() {
                print_token(&mut out, &state.token(i));
            }
        }
        Kind::Sqli => {
            if let Some(fingerprint) = detect(input) {
                out.extend(fingerprint.as_bytes());
            }
        }
    }
    rtrim(&out).to_vec()
}

/// Runs every `tests/<prefix>*.txt` case and returns how many there were.
fn run_cases(kind: Kind, prefix: &str) -> usize {
    let files = list(&corpus_dir().join("tests"), prefix);
    let mut failures = String::new();
    for path in &files {
        let Some(case) = parse_case(&read(path)) else {
            let _ = writeln!(failures, "{}: malformed case file", file_name(path));
            continue;
        };
        let actual = run_case(kind, &case.input);
        if actual != case.expected {
            let _ = writeln!(
                failures,
                "{}:\n  input:    {}\n  expected: {}\n  actual:   {}",
                file_name(path),
                show(&case.input),
                show(&case.expected),
                show(&actual)
            );
        }
    }
    assert!(
        failures.is_empty(),
        "cases differ from libinjection:\n{failures}"
    );
    files.len()
}

#[test]
fn tokenizer_matches_every_upstream_token_case() {
    assert_eq!(run_cases(Kind::Tokens, "test-tokens-"), 249);
}

#[test]
fn folding_matches_every_upstream_folding_case() {
    assert_eq!(run_cases(Kind::Folding, "test-folding-"), 118);
}

#[test]
fn detection_matches_every_upstream_sqli_case() {
    assert_eq!(run_cases(Kind::Sqli, "test-sqli-"), 50);
}

// --- data/: attack samples and false-positive samples ----------------------

fn url_hex(byte: u8) -> u32 {
    char::from(byte).to_digit(16).unwrap_or(256)
}

/// `modp_url_decode` of reader.c: `+` is a space, and `%XX` is decoded when
/// both digits are present and are hex; otherwise the `%` stays literal.
fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() => {
                let decoded = (url_hex(s[i + 1]) << 4) | url_hex(s[i + 2]);
                if let Ok(byte) = u8::try_from(decoded) {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

struct Sample {
    file: String,
    /// 1-based, counting every line as reader.c does.
    line: usize,
    fingerprint: Option<Vec<u8>>,
}

/// `test_positive` of reader.c: one sample per line, right-trimmed, empty
/// lines and lines starting with `#` skipped, then URL-decoded.
fn run_samples(prefix: &str) -> (usize, Vec<Sample>) {
    let files = list(&corpus_dir().join("data"), prefix);
    let mut samples = Vec::new();
    for path in &files {
        let content = read(path);
        for (index, line) in c_lines(&content).enumerate() {
            let line = rtrim(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let fingerprint = detect(&url_decode(line)).map(|fp| fp.as_bytes().to_vec());
            samples.push(Sample {
                file: file_name(path),
                line: index + 1,
                fingerprint,
            });
        }
    }
    (files.len(), samples)
}

/// Attack samples that libinjection v4.0.0 itself does not detect. Its
/// `src/test-samples-sqli-positive.sh` tolerates up to 18 of them; the
/// reference build misses exactly these 17. A faithful port misses the same
/// ones: detecting any of them would be a difference from the original, as
/// much as missing another sample would.
const UPSTREAM_MISSES: [(&str, usize); 17] = [
    ("sqli-forums.txt", 3091),
    ("sqli-forums.txt", 3275),
    ("sqli-forums.txt", 4652),
    ("sqli-forums.txt", 13862),
    ("sqli-forums.txt", 13878),
    ("sqli-forums.txt", 13954),
    ("sqli-misc.txt", 8),
    ("sqli-misc.txt", 545),
    ("sqli-phpids.txt", 5),
    ("sqli-phpids.txt", 28),
    ("sqli-phpids.txt", 214),
    ("sqli-rsalgado-bhusa2013.txt", 62),
    ("sqli-rsalgado-bhusa2013.txt", 63),
    ("sqli-rsalgado-bhusa2013.txt", 64),
    ("sqli-rsalgado-bhusa2013.txt", 65),
    ("sqli-rsalgado-bhusa2013.txt", 76),
    ("sqli-rsalgado-bhusa2013.txt", 88),
];

/// Benign samples that libinjection v4.0.0 itself flags, with the
/// fingerprint it reports. Its `src/test-samples-sqli-negative.sh` tolerates
/// up to 21; the reference build flags exactly these 21.
const UPSTREAM_FALSE_POSITIVES: [(usize, &str); 21] = [
    (83, "sos"),
    (89, "sos"),
    (154, "sos"),
    (227, "1&1"),
    (228, "1&1"),
    (246, "sos"),
    (247, "sos"),
    (276, "sos"),
    (277, "sos"),
    (283, "sos"),
    (284, "sos"),
    (326, "sos"),
    (327, "sos"),
    (356, "1c"),
    (357, "1c"),
    (369, "sos"),
    (374, "s&s"),
    (404, "1c"),
    (410, "s&s"),
    (412, "Enknk"),
    (413, "nc"),
];

#[test]
fn attack_samples_are_detected_except_the_ones_upstream_misses() {
    let (files, samples) = run_samples("sqli-");
    assert_eq!(files, 34, "number of data/sqli-*.txt files");
    assert_eq!(samples.len(), 85802, "number of attack samples");

    let missed: BTreeSet<(String, usize)> = samples
        .iter()
        .filter(|sample| sample.fingerprint.is_none())
        .map(|sample| (sample.file.clone(), sample.line))
        .collect();
    let expected: BTreeSet<(String, usize)> = UPSTREAM_MISSES
        .iter()
        .map(|&(file, line)| (file.to_owned(), line))
        .collect();
    assert_eq!(missed, expected, "undetected attack samples (file, line)");
    assert_eq!(samples.len() - missed.len(), 85785);
}

#[test]
fn benign_samples_are_not_flagged_except_the_ones_upstream_flags() {
    // The original's script globs `false_*.txt`.
    let (files, samples) = run_samples("false_");
    assert_eq!(files, 1, "number of data/false_*.txt files");
    assert_eq!(samples.len(), 423, "number of benign samples");

    let flagged: BTreeSet<(usize, String)> = samples
        .iter()
        .filter_map(|sample| {
            let fingerprint = sample.fingerprint.as_ref()?;
            Some((sample.line, show(fingerprint)))
        })
        .collect();
    let expected: BTreeSet<(usize, String)> = UPSTREAM_FALSE_POSITIVES
        .iter()
        .map(|&(line, fingerprint)| (line, fingerprint.to_owned()))
        .collect();
    assert_eq!(
        flagged, expected,
        "flagged benign samples (line, fingerprint)"
    );
    assert_eq!(samples.len() - flagged.len(), 402);
}

// --- Behaviour pinned by hand ----------------------------------------------
//
// The expected values below were taken from the original built from source,
// not written from memory.

fn fingerprint(input: &[u8]) -> Option<String> {
    detect(input).map(|fp| show(fp.as_bytes()))
}

fn tokens(input: &[u8]) -> Vec<(char, usize, Vec<u8>)> {
    let mut state = State::new(input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
    let mut out = Vec::new();
    while state.tokenize() {
        let token = state.current();
        out.push((char::from(token.kind), token.pos, token.value().to_vec()));
    }
    out
}

#[test]
fn classic_injections_are_detected_and_plain_text_is_not() {
    assert_eq!(fingerprint(b"1' OR '1'='1").as_deref(), Some("s&sos"));
    assert_eq!(fingerprint(b"1 uNiOn SeLeCt 1").as_deref(), Some("1UE1"));
    assert_eq!(fingerprint(b"1.e(1) or 1.e(1)").as_deref(), Some("1)&(1"));

    assert_eq!(fingerprint(b"hello world"), None);
    assert_eq!(fingerprint(b"select"), None);
    assert_eq!(fingerprint(b"1x--"), None);
}

#[test]
fn empty_input_is_not_an_injection_and_has_no_tokens() {
    assert_eq!(detect(b""), None);
    assert!(!State::new(b"", 0).tokenize());
    assert_eq!(State::new(b"", 0).fold(), 0);
}

#[test]
fn unparsable_comments_collapse_the_fingerprint_to_x() {
    // MySQL runs the inside of `/*! */`; nested comments are PostgreSQL's.
    assert_eq!(fingerprint(b"-1 union/*!select*/1").as_deref(), Some("X"));
    assert_eq!(fingerprint(b"1 /* /* */ x").as_deref(), Some("X"));
    assert_eq!(fingerprint(b"{``.``.id}").as_deref(), Some("X"));
    // A plain comment is not one of them.
    assert_eq!(fingerprint(b"1 /* x */").as_deref(), Some("1c"));
    assert_eq!(
        fingerprint(b"1 /* x */ union select 1 /* y */").as_deref(),
        Some("1UE1c")
    );
}

#[test]
fn a_bare_number_and_union_needs_more_evidence() {
    assert_eq!(fingerprint(b"1 union"), None);
    assert_eq!(fingerprint(b"1 /**/union").as_deref(), Some("1U"));
}

#[test]
fn token_values_are_cut_at_31_bytes_and_long_words_are_never_keywords() {
    let long = [b'a'; 40];
    let mut input = long.to_vec();
    input.extend(b" b");
    assert_eq!(
        tokens(&input),
        vec![('n', 0, long[..31].to_vec()), ('n', 41, b"b".to_vec())]
    );

    // Seven SELECTs glued together are longer than the buffer: no lookup.
    assert_eq!(tokens(b"select")[0].0, 'E');
    assert_eq!(
        tokens(b"selectselectselectselectselectselectselect")[0].0,
        'n'
    );
    assert_eq!(fingerprint(b"1 union select 1").as_deref(), Some("1UE1"));
    assert_eq!(
        fingerprint(b"1 union selectselectselectselectselectselectselect 1"),
        None
    );
}

#[test]
fn nul_bytes_follow_the_c_string_quirks_of_the_original() {
    // A NUL ends a word like whitespace does.
    assert_eq!(tokens(b"select\x00"), vec![('E', 0, b"select".to_vec())]);
    // `strchr` finds the terminator of its set, so a NUL passes as a hex
    // digit and as a money digit.
    assert_eq!(
        tokens(b"x'0\x000' x'0g'"),
        vec![
            ('1', 0, b"x'0\x000'".to_vec()),
            ('n', 7, b"x".to_vec()),
            ('s', 9, b"0g".to_vec()),
        ]
    );
    assert_eq!(
        tokens(b"$\x00 1"),
        vec![('1', 0, b"$\x00".to_vec()), ('1', 3, b"1".to_vec())]
    );
}

#[test]
fn numbers_with_an_empty_exponent_produce_no_token() {
    assert_eq!(tokens(b"1.e 1e 1e5"), vec![('1', 7, b"1e5".to_vec())]);
}

#[test]
fn high_bytes_behave_as_with_a_signed_char() {
    // 0xA0 after the number counts as whitespace in the `1c` whitelist...
    assert_eq!(fingerprint(b"1\xa0--").as_deref(), Some("1c"));
    // ...and a byte from 0x80 up cannot delimit an Oracle q-string.
    assert_eq!(
        tokens(b"q'!a!'"),
        vec![('s', 3, b"a".to_vec())],
        "an ASCII delimiter does"
    );
    assert_eq!(
        tokens(b"q'\xffa\xff'"),
        vec![('n', 0, b"q".to_vec()), ('s', 2, b"\xffa\xff".to_vec())]
    );
}

#[test]
fn any_function_starting_with_if_after_a_semicolon_becomes_tsql() {
    assert_eq!(fingerprint(b"1; ifnull(1,2)").as_deref(), Some("1;T(1"));
}

#[test]
fn every_one_and_two_byte_input_is_handled() {
    let mut detected = 0usize;
    for a in 0..=u8::MAX {
        detected += usize::from(detect(&[a]).is_some());
        for b in 0..=u8::MAX {
            detected += usize::from(detect(&[a, b]).is_some());
        }
    }
    // As in the original over the same 65 792 inputs: no single byte is an
    // injection, and the only pair is the banned `{` + empty backtick name.
    assert_eq!(detected, 1);
    assert_eq!(fingerprint(b"{`").as_deref(), Some("X"));
}

/// Inputs built to make each scanning routine run to the end of the input,
/// over and over if it could: an unterminated or endlessly re-opened quote,
/// comment, bracket, dollar-quote and so on. The detector makes at most five
/// passes, each linear, so a megabyte takes milliseconds; a quadratic path
/// takes minutes and trips the limit however loaded the machine is.
///
/// `or.1` and the other dotted keywords are the case where the original is
/// quadratic (see `parse_word`): one long "word" that is split after each
/// keyword and, for `or.1`, keeps folding to the end of the input.
#[test]
fn megabyte_inputs_finish_in_linear_time() {
    const SIZE: usize = 1 << 20;
    const LIMIT: Duration = Duration::from_secs(20);
    let units: [&[u8]; 44] = [
        b"or.1",
        b"select.",
        b"select`",
        b"union.select.1,",
        b"'",
        b"\"",
        b"`",
        b"\\",
        b"\\'",
        b"\\\\'",
        b"''",
        b"' ",
        b"/*",
        b"*/",
        b"/*/",
        b"/* */",
        b"/*!",
        b"--",
        b"-- \n",
        b"#",
        b"#\n",
        b"[",
        b"[]",
        b"$",
        b"$$",
        b"$a$",
        b"$a",
        b"$ab$x",
        b"x'0",
        b"b'1",
        b"q'(",
        b"nq'(",
        b"u&'",
        b"n'",
        b"e'",
        b"(",
        b"1,",
        b"1.e",
        b"a.",
        b"select.",
        b"@",
        b"\x00",
        b"\xff",
        b"1 or ",
    ];
    for unit in units {
        let input: Vec<u8> = unit.iter().copied().cycle().take(SIZE).collect();
        let started = Instant::now();
        let _ = detect(&input);
        // Detection may stop at five tokens; this reads all of them.
        let mut state = State::new(&input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
        while state.tokenize() {}
        let elapsed = started.elapsed();
        assert!(
            elapsed < LIMIT,
            "1 MiB of {:?} took {elapsed:?}",
            show(unit)
        );
    }
}

#[test]
fn non_utf8_and_binary_inputs_are_handled_as_bytes() {
    assert_eq!(
        fingerprint(b"\xff\xfe' or '\x80'='\x80").as_deref(),
        Some("s&sos")
    );
    assert_eq!(fingerprint(b"\xff\xfe\xfd"), None);
    assert_eq!(fingerprint(&[0u8; 64]), None);
    assert_eq!(
        fingerprint(b"1\x00union\x00select\x001").as_deref(),
        Some("1UE1")
    );
}
