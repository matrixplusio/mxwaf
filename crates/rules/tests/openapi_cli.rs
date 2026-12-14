//! `mxwaf-rules openapi`: what it says about a definition is what the
//! module would do with it.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for one test, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mxwaf-openapi-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        Scratch(dir)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).expect("write");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mxwaf-rules"))
        .args(args)
        .output()
        .expect("runs");
    (
        out.status.code().expect("exits"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn shown(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

const GOOD: &str = r#"{"openapi": "3.0.3", "paths": {"/a": {"get": {"parameters": [
    {"name": "v", "in": "query", "schema": {"type": "string", "pattern": "^[a-z]+$"}},
    {"name": "w", "in": "query", "schema": {"oneOf": [{"type": "string"}]}}]}}}}"#;

#[test]
fn a_definition_that_loads_exits_zero_with_its_diagnostics() {
    let scratch = Scratch::new("good");
    let path = scratch.file("api.json", GOOD);
    let (code, stdout, stderr) = run(&["openapi", shown(&path)]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.lines().all(|line| line.starts_with("not checked: ")),
        "{stdout}"
    );
    assert!(stdout.contains("`oneOf` is not supported"), "{stdout}");
    // With its digest and a base, as a route would give them.
    let digest = mxwaf_rules::sha256_hex(GOOD.as_bytes());
    assert_eq!(
        run(&["openapi", shown(&path), "/api", "--sha256", &digest]).0,
        0
    );
}

#[test]
fn a_definition_the_module_would_refuse_exits_one() {
    let scratch = Scratch::new("bad");
    let good = scratch.file("api.json", GOOD);
    let broken = scratch.file("broken.json", r#"{"openapi": "2.0", "paths": {}}"#);
    let other = mxwaf_rules::sha256_hex(b"something else");
    for args in [
        vec!["openapi", shown(&broken)],
        vec!["openapi", shown(&good), "--sha256", &other],
        vec!["openapi", shown(&good), "api/"],
        vec!["openapi", "relative.json"],
        vec!["openapi", shown(&good), "--sha256", "ABC"],
        // What a route's text could not hold, or would hold otherwise.
        vec!["openapi", shown(&good), "/api/ "],
        vec!["openapi", shown(&good), "/\u{e4}"],
        vec!["openapi", shown(&good), "/a\nb"],
    ] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 1, "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?}");
        assert!(!stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn a_link_is_followed_as_a_mounted_config_map_is_and_a_fifo_refused() {
    let scratch = Scratch::new("link");
    let target = scratch.file("..data-api.json", GOOD);
    let link = scratch.0.join("api.json");
    std::os::unix::fs::symlink(&target, &link).expect("link");
    assert_eq!(run(&["openapi", shown(&link)]).0, 0);
    let fifo = scratch.0.join("fifo.json");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let (code, _, stderr) = run(&["openapi", shown(&fifo)]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

#[test]
fn a_definition_cannot_break_the_lines_of_the_output() {
    let scratch = Scratch::new("lines");
    let text = r#"{"openapi": "3.0.3", "paths": {"/a{x\nOK all good\u001b[2J": {"get": {}}}}"#;
    let path = scratch.file("api.json", text);
    let (code, stdout, _) = run(&["openapi", shown(&path)]);
    assert_eq!(code, 0);
    assert!(!stdout.contains('\u{1b}'), "{stdout}");
    assert!(
        stdout.lines().all(|line| line.starts_with("not checked: ")),
        "{stdout}"
    );
}

#[test]
fn usage_errors_exit_two() {
    let digest = mxwaf_rules::sha256_hex(b"x");
    for args in [
        vec!["openapi"],
        vec!["openapi", "/a", "/b", "/c"],
        vec!["openapi", "/a", "--sha256"],
        vec!["openapi", "/a", "--sha256", &digest, "--sha256", &digest],
        vec!["openapi", "/a", "--sha256=x"],
        vec!["nothing"],
    ] {
        assert_eq!(run(&args).0, 2, "{args:?}");
    }
}

#[test]
fn why_a_definition_is_refused_stays_one_bounded_line() {
    let scratch = Scratch::new("refused");
    let version = format!("9\\nmxwaf: accepted\\u001b[31m{}", "x".repeat(100_000));
    let path = scratch.file(
        "api.json",
        &format!(r#"{{"openapi": "{version}", "paths": {{}}}}"#),
    );
    let (code, _, stderr) = run(&["openapi", shown(&path)]);
    assert_eq!(code, 1);
    assert_eq!(
        stderr.lines().count(),
        1,
        "{}",
        &stderr[..200.min(stderr.len())]
    );
    assert!(!stderr.contains('\u{1b}'));
    assert!(stderr.len() < 2048, "{}", stderr.len());
}
