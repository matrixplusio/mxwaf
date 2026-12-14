//! mxwaf-probe: the gateway's readiness probe and its preStop drain.
//!
//! The kubelet runs it in the proxy's container, as the proxy's user, and
//! it asks Envoy's admin interface over its unix socket for `/ready`, or,
//! as `mxwaf-probe drain`, for a graceful listener drain, and nothing else:
//! the admin interface can dump keys and stop the proxy. No network listener
//! is needed for the probe, so nothing in the cluster can hold the probe's
//! connections. Exit 0 on a 200 status line, 1 otherwise. What the socket
//! answers is not trusted: it is read up to a bound, within a deadline, and
//! never printed.
//!
//! Why the drain: Envoy exits on SIGTERM at once, without its drain period
//! (measured on Envoy 1.39.4), so keep-alive connections lose requests in
//! flight. Draining first makes it answer with `Connection: close` and send
//! HTTP/2 GOAWAY, and clients move to other proxies before SIGTERM.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Where provisioned proxies have the admin socket.
const DEFAULT_SOCKET: &str = "/run/mxwaf/admin/admin.sock";
/// The whole probe, connection to answer. The kubelet's timeout is above it.
const DEADLINE: Duration = Duration::from_secs(2);
/// A status line is short; anything past this is not looked at.
const MAX_READ: usize = 4096;

const READY: &[u8] = b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
/// Listeners keep accepting through Envoy's drain time (--drain-time-s),
/// then close; without `graceful` they would close at once.
const DRAIN: &[u8] = b"POST /drain_listeners?graceful HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// Seconds either wait may take; the control plane allows no more.
const MAX_WAIT: u64 = 3600;

const USAGE: &str = "usage: mxwaf-probe [admin-socket]\n       mxwaf-probe drain admin-socket delay-seconds drain-seconds";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => ready(Path::new(DEFAULT_SOCKET)),
        [cmd, socket, delay, drain] if cmd == "drain" => match (seconds(delay), seconds(drain)) {
            (Some(delay), Some(drain)) => drain_then_wait(Path::new(socket), delay, drain),
            _ => usage(),
        },
        [socket] if socket != "drain" => ready(Path::new(socket)),
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn seconds(arg: &std::ffi::OsStr) -> Option<Duration> {
    let n: u64 = arg.to_str()?.parse().ok()?;
    (n <= MAX_WAIT).then(|| Duration::from_secs(n))
}

fn ready(path: &Path) -> ExitCode {
    match ask_bounded(path, READY) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            // The reason only: never the answer, whatever it holds.
            eprintln!("mxwaf-probe: not ready: {why}");
            ExitCode::FAILURE
        }
    }
}

/// The preStop hook: keep serving for `delay` while load balancers take the
/// pod out, start the drain, then hold the hook for `drain` so that SIGTERM
/// comes only once it is over. The pod's grace period covers both.
fn drain_then_wait(path: &Path, delay: Duration, drain: Duration) -> ExitCode {
    thread::sleep(delay);
    if let Err(why) = ask_bounded(path, DRAIN) {
        // Failing shows as a FailedPreStopHook event; waiting would not
        // drain anything, and SIGTERM then stops the proxy as before.
        eprintln!("mxwaf-probe: drain not started: {why}");
        return ExitCode::FAILURE;
    }
    thread::sleep(drain);
    ExitCode::SUCCESS
}

/// Asks once, within DEADLINE. Connecting has no timeout of its own and can
/// block while the admin socket's backlog is full; the question runs aside so
/// that this process keeps its own bound rather than leaning on the kubelet
/// to kill it.
fn ask_bounded(path: &Path, request: &'static [u8]) -> Result<(), NotReady> {
    let path = path.to_path_buf();
    let (done, outcome) = mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(ask(&path, request, DEADLINE));
    });
    outcome
        .recv_timeout(DEADLINE)
        .unwrap_or(Err(NotReady::TimedOut))
}

/// Why the proxy is not taken as ready.
#[derive(Debug, PartialEq, Eq)]
enum NotReady {
    Connect(ErrorKind),
    Io(ErrorKind),
    TimedOut,
    /// The answer ended or reached the bound before a whole status line.
    NoStatusLine,
    /// A status line, not 200: its code, if it had one.
    Status(Option<u16>),
}

impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotReady::Connect(k) => write!(f, "cannot connect to the admin socket ({k})"),
            NotReady::Io(k) => write!(f, "admin socket error ({k})"),
            NotReady::TimedOut => write!(f, "no answer within {DEADLINE:?}"),
            NotReady::NoStatusLine => write!(f, "no HTTP status line in the answer"),
            NotReady::Status(Some(c)) => write!(f, "status {c}"),
            NotReady::Status(None) => write!(f, "a status line that is not HTTP"),
        }
    }
}

fn ask(path: &Path, request: &[u8], deadline: Duration) -> Result<(), NotReady> {
    let end = Instant::now() + deadline;
    let left = || {
        end.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(NotReady::TimedOut)
    };
    let mut s = UnixStream::connect(path).map_err(|e| NotReady::Connect(e.kind()))?;
    let io = |e: std::io::Error| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => NotReady::TimedOut,
        k => NotReady::Io(k),
    };
    s.set_write_timeout(Some(left()?)).map_err(io)?;
    s.write_all(request).map_err(io)?;
    let mut buf = [0u8; MAX_READ];
    let mut have = 0;
    loop {
        if let Some(line_end) = buf[..have].windows(2).position(|w| w == b"\r\n") {
            return status(&buf[..line_end]);
        }
        if have == buf.len() {
            return Err(NotReady::NoStatusLine);
        }
        // Each read gets what is left of the whole deadline, so a peer
        // trickling bytes cannot stretch it.
        s.set_read_timeout(Some(left()?)).map_err(io)?;
        match s.read(&mut buf[have..]) {
            Ok(0) => return Err(NotReady::NoStatusLine),
            Ok(n) => have += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
}

/// Ready, or drained, on `HTTP/1.x 200` alone.
fn status(line: &[u8]) -> Result<(), NotReady> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(NotReady::Status(None))?;
    let code = rest.get(..3).ok_or(NotReady::Status(None))?;
    if !code.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|&b| b != b' ') {
        return Err(NotReady::Status(None));
    }
    let n = code.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    if n == 200 {
        Ok(())
    } else {
        Err(NotReady::Status(Some(n)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        assert_eq!(status(b"HTTP/1.1 200 OK"), Ok(()));
        assert_eq!(status(b"HTTP/1.1 200"), Ok(()));
        assert_eq!(status(b"HTTP/1.0 200 OK"), Ok(()));
        assert_eq!(
            status(b"HTTP/1.1 503 Service Unavailable"),
            Err(NotReady::Status(Some(503)))
        );
        assert_eq!(status(b"HTTP/1.1 2000 OK"), Err(NotReady::Status(None)));
        assert_eq!(status(b"HTTP/2 200"), Err(NotReady::Status(None)));
        assert_eq!(status(b"HTTP/1.1 20"), Err(NotReady::Status(None)));
        assert_eq!(status(b"200 OK"), Err(NotReady::Status(None)));
        assert_eq!(status(b""), Err(NotReady::Status(None)));
    }
}
