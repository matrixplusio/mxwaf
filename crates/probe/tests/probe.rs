//! The binary against a fake admin socket: its exit status and its time.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

fn socket(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}{}", std::process::id() % 100_000));
    let _ = std::fs::remove_file(&p);
    // The kernel bounds a socket path (104 bytes on macOS, 108 on Linux):
    // short names, and a long target directory fails here, plainly.
    assert!(
        p.as_os_str().len() < 100,
        "socket path too long: {}",
        p.display()
    );
    p
}

/// Serves one connection: reads the request, then does what `answer` says.
fn serve(
    name: &str,
    answer: impl FnOnce(&mut std::os::unix::net::UnixStream, &[u8]) + Send + 'static,
) -> PathBuf {
    let p = socket(name);
    let l = UnixListener::bind(&p).unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut req = Vec::new();
            let mut b = [0u8; 256];
            while !req.ends_with(b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&b[..n]),
                }
            }
            answer(&mut s, &req);
        }
    });
    p
}

fn run(p: &PathBuf) -> (i32, Duration, String) {
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_mxwaf-probe"))
        .arg(p)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        start.elapsed(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn ready_is_zero_and_asks_for_ready_only() {
    let p = serve("o", |s, req| {
        assert_eq!(
            req,
            b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nLIVE\n");
    });
    assert_eq!(run(&p).0, 0);
}

#[test]
fn not_ready_is_one_and_says_nothing_of_the_answer() {
    let p = serve("u", |s, _| {
        let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\nsecret-key-material");
    });
    let (code, _, err) = run(&p);
    assert_eq!(code, 1);
    assert!(err.contains("503") && !err.contains("secret"), "{err}");
}

#[test]
fn garbage_is_one() {
    let p = serve("g", |s, _| {
        let _ = s.write_all(b"\x00\xffnot http at all\r\n");
    });
    assert_eq!(run(&p).0, 1);
}

#[test]
fn oversized_line_is_one() {
    let p = serve("b", |s, _| {
        let _ = s.write_all(&vec![b'a'; 64 * 1024]);
    });
    assert_eq!(run(&p).0, 1);
}

#[test]
fn closed_without_answer_is_one() {
    let p = serve("c", |_, _| {});
    assert_eq!(run(&p).0, 1);
}

#[test]
fn slow_answer_is_one_within_the_deadline() {
    // A byte at a time, never a whole line: the deadline is for all reads.
    let p = serve("s", |s, _| {
        for _ in 0..40 {
            if s.write_all(b"H").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let (code, took, _) = run(&p);
    assert_eq!(code, 1);
    assert!(took < Duration::from_millis(3000), "took {took:?}");
}

#[test]
fn silent_peer_is_one_within_the_deadline() {
    let p = serve("q", |_, _| thread::sleep(Duration::from_secs(5)));
    let (code, took, _) = run(&p);
    assert_eq!(code, 1);
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_millis(3000),
        "took {took:?}"
    );
}

#[test]
fn missing_socket_is_one() {
    let p = socket("m");
    let (code, _, err) = run(&p);
    assert_eq!(code, 1);
    assert!(err.contains("cannot connect"), "{err}");
}

#[test]
fn extra_arguments_are_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_mxwaf-probe"))
        .args(["a", "b"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

fn drain(p: &PathBuf, delay: &str, wait: &str) -> (i32, Duration, String) {
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_mxwaf-probe"))
        .arg("drain")
        .arg(p)
        .args([delay, wait])
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        start.elapsed(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn drain_asks_for_a_graceful_drain_then_waits() {
    let p = serve("d", |s, req| {
        assert_eq!(
            req,
            b"POST /drain_listeners?graceful HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nOK\n");
    });
    let (code, took, err) = drain(&p, "1", "1");
    assert_eq!(code, 0, "{err}");
    assert!(
        took >= Duration::from_millis(2000) && took < Duration::from_millis(3500),
        "took {took:?}"
    );
}

#[test]
fn drain_refused_is_one_without_the_wait() {
    let p = serve("r", |s, _| {
        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\n\r\nsecret-key-material");
    });
    let (code, took, err) = drain(&p, "0", "30");
    assert_eq!(code, 1);
    assert!(err.contains("404") && !err.contains("secret"), "{err}");
    assert!(took < Duration::from_millis(3000), "took {took:?}");
}

#[test]
fn drain_arguments_are_checked() {
    let p = socket("x");
    for (delay, wait) in [("-1", "1"), ("1", "3601"), ("1s", "1"), ("", "1")] {
        assert_eq!(drain(&p, delay, wait).0, 2, "{delay} {wait}");
    }
    for args in [
        vec!["drain"],
        vec!["drain", "/s", "1"],
        vec!["drain", "/s", "1", "1", "1"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_mxwaf-probe"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
