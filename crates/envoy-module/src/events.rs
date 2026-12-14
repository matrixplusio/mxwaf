//! Events: one JSON object per line for every decision, and for every
//! request that was passed or refused without the engine.
//!
//! This is the interface other systems read, so its fields are documented in
//! `docs/design/events.md` and change only with its `version`. Every string
//! is plain ASCII: request bytes outside printable ASCII, quotes and
//! backslashes are written as `\u00XX`, one per byte, so that nothing in a
//! request can end a field, a line or the stream.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mxwaf_engine::{Action, Cause, Confidence, Decision, Layer, Signal};

/// Version of the event format.
const VERSION: u32 = 1;
/// Bytes of the request path written to one event.
const MAX_PATH: usize = 1024;
/// Bytes of the host written to one event.
const MAX_HOST: usize = 1024;
/// Bytes of the method, request id and configuration version written to
/// one event: with the host and path bounded too, an event without signals
/// always fits a datagram, however its bytes are escaped.
const MAX_METHOD: usize = 32;
const MAX_ID: usize = 256;
/// Bytes of a signal's evidence, message or data written with `full`.
const MAX_DETAIL: usize = 512;
/// Signals listed in one event.
const MAX_SIGNALS: usize = 64;
/// Bytes of one datagram: what a UDP payload may hold, so that a receiver
/// sized for it needs no more.
const MAX_DATAGRAM: usize = 65_507;
/// How long a socket that could not be reached is left before trying it
/// again: not once for each event.
const RECONNECT_AFTER: Duration = Duration::from_secs(1);
/// At most one line about dropped events in this long: a receiver that
/// keeps up badly is visible without a line for each event.
const DROP_LOG_EVERY: Duration = Duration::from_secs(10);

/// How much of each signal goes into an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Detail {
    /// Ids, layers, categories and locations.
    Ids,
    /// Also what each signal matched. That quotes the request and may hold
    /// credentials.
    Full,
}

enum Out {
    Lines(Lines),
    Datagram(Datagram),
}

/// Bytes of events waiting for a slow stdout or file before more are dropped.
const MAX_QUEUED: usize = 16 << 20;

/// The writer of one destination, for as long as the process lives. Not one per
/// configuration: on a stuck output the old one's thread could never end, and
/// every reload would add a thread and a queue. Also why the module has to stay
/// loaded (`do_not_close` in the proxy's configuration).
#[derive(Clone)]
struct Writer {
    queue: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    /// Lines the thread could not write, for a worker to count.
    failed: Arc<AtomicUsize>,
}

static WRITERS: Mutex<BTreeMap<String, Writer>> = Mutex::new(BTreeMap::new());

impl Writer {
    fn start(mut to: impl std::io::Write + Send + 'static) -> Result<Self, String> {
        let (queue, waiting) = mpsc::channel::<Vec<u8>>();
        let queued = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicUsize::new(0));
        let (done, lost) = (queued.clone(), failed.clone());
        std::thread::Builder::new()
            .name("mxwaf-events".to_string())
            .spawn(move || {
                for line in waiting {
                    // One write per line, so that lines do not mix with others'.
                    if to.write_all(&line).and_then(|()| to.flush()).is_err() {
                        lost.fetch_add(1, Ordering::Relaxed);
                        // A disk that filled up may have taken half the line:
                        // the next one must not be glued to it.
                        let _ = to.write_all(b"\n");
                    }
                    done.fetch_sub(line.len(), Ordering::Relaxed);
                }
            })
            .map_err(|error| format!("`event_log` writer: {error}"))?;
        Ok(Self {
            queue,
            queued,
            failed,
        })
    }

    /// The writer of `target`, started by `start` the first time it is asked for.
    fn of(target: &str, start: impl FnOnce() -> Result<Self, String>) -> Result<Self, String> {
        let mut writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(writer) = writers.get(target) {
            return Ok(writer.clone());
        }
        let writer = start()?;
        writers.insert(target.to_string(), writer.clone());
        Ok(writer)
    }
}

/// How often the writer looks whether its file is still at its path.
const LOG_FILE_CHECK_EVERY: Duration = Duration::from_secs(1);

/// A file that log rotation may move or delete: what is written after that goes to
/// the path again, on the writer's thread, and a path that cannot be reopened is a
/// failed write.
struct LogFile {
    path: PathBuf,
    file: std::fs::File,
    checked: Instant,
}

impl LogFile {
    fn open(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            file: std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?,
            checked: Instant::now(),
        })
    }

    fn reopen_if_moved(&mut self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        if self.checked.elapsed() < LOG_FILE_CHECK_EVERY {
            return Ok(());
        }
        self.checked = Instant::now();
        let open = self.file.metadata()?;
        let same = std::fs::metadata(&self.path)
            .is_ok_and(|there| there.dev() == open.dev() && there.ino() == open.ino());
        if !same {
            *self = Self::open(&self.path)?;
        }
        Ok(())
    }
}

impl std::io::Write for LogFile {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.reopen_if_moved()?;
        self.file.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// A destination that may block, a full pipe or a stalled disk: workers only
/// queue for its [`Writer`], and drop what does not fit.
struct Lines {
    writer: Writer,
    drops: DropLog,
}

impl Lines {
    fn new(writer: Writer) -> Self {
        Self {
            writer,
            drops: DropLog::default(),
        }
    }

    fn send(&mut self, event: &str) -> (Result<(), Dropped>, Option<DropLine>) {
        // Exact, so that what is counted is what is held.
        let mut line = Vec::with_capacity(event.len() + 1);
        line.extend_from_slice(event.as_bytes());
        line.push(b'\n');
        let size = line.len();
        let writer = &self.writer;
        let result = if writer.queued.fetch_add(size, Ordering::Relaxed) + size > MAX_QUEUED {
            writer.queued.fetch_sub(size, Ordering::Relaxed);
            Err(Dropped::WouldBlock)
        } else if writer.queue.send(line).is_err() {
            writer.queued.fetch_sub(size, Ordering::Relaxed);
            Err(Dropped::WriteFailed)
        } else if writer
            .failed
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            // An earlier line, counted now: the thread has no one to tell.
            Err(Dropped::WriteFailed)
        } else {
            Ok(())
        };
        let note = if result.is_err() || self.drops.would_block > 0 {
            self.drops.record(result, Instant::now())
        } else {
            None
        };
        (result, note)
    }
}

/// A Unix datagram socket another process listens on: one event a
/// datagram, sent without waiting, dropped when it cannot be sent.
struct Datagram {
    path: PathBuf,
    socket: Option<UnixDatagram>,
    /// When to try connecting again after the socket could not be reached.
    retry_at: Instant,
    /// Why the last attempt failed, logged once when it changes.
    last_failure: Option<Dropped>,
    drops: DropLog,
}

/// Events the receiver did not take though it is there. An unreachable
/// socket is logged when that changes; these come one at a time, and the
/// counter for them may not be scraped.
#[derive(Default)]
struct DropLog {
    would_block: u64,
    oversize: u64,
    total: u64,
    next_line: Option<Instant>,
}

/// One line's worth of [`DropLog`].
#[derive(Debug, PartialEq, Eq)]
struct DropLine {
    would_block: u64,
    oversize: u64,
    total: u64,
}

impl DropLog {
    /// Counts what one send came to; the line to log, when one is due. The
    /// first drop is logged at once; what follows waits for a later send,
    /// which reports it even when it succeeds. With no later send it stays
    /// unsaid: the counter has it.
    fn record(&mut self, result: Result<(), Dropped>, now: Instant) -> Option<DropLine> {
        match result {
            Err(Dropped::WouldBlock) => self.would_block = self.would_block.saturating_add(1),
            Err(Dropped::Oversize) => self.oversize = self.oversize.saturating_add(1),
            _ => {}
        }
        if matches!(result, Err(Dropped::WouldBlock | Dropped::Oversize)) {
            self.total = self.total.saturating_add(1);
        }
        if self.would_block == 0 && self.oversize == 0 {
            return None;
        }
        if self.next_line.is_some_and(|next| now < next) {
            return None;
        }
        self.next_line = Some(now + DROP_LOG_EVERY);
        Some(DropLine {
            would_block: std::mem::take(&mut self.would_block),
            oversize: std::mem::take(&mut self.oversize),
            total: self.total,
        })
    }
}

impl Datagram {
    /// Sends one event; also the line about drops that is due, for the
    /// caller to log once it has let go of the lock: a log that blocks must
    /// not hold up every worker that writes an event. The socket's own
    /// warnings stay under the lock, as they come only when its state
    /// changes.
    fn send(&mut self, event: &str) -> (Result<(), Dropped>, Option<DropLine>) {
        let result = self.attempt(event);
        // Only when something is waiting: a clean send reads no extra clock.
        let line = if result.is_err() || self.drops.would_block > 0 || self.drops.oversize > 0 {
            self.drops.record(result, Instant::now())
        } else {
            None
        };
        (result, line)
    }

    fn attempt(&mut self, event: &str) -> Result<(), Dropped> {
        // Cut short, an event would not be JSON: it is dropped whole.
        if event.len() > MAX_DATAGRAM {
            return Err(Dropped::Oversize);
        }
        let now = Instant::now();
        if self.socket.is_none() {
            if now < self.retry_at {
                return Err(Dropped::Unavailable);
            }
            match self.connect() {
                Ok(socket) => {
                    if self.last_failure.take().is_some() {
                        crate::log::line(
                            crate::log::Level::Warn,
                            format!("mxwaf: event socket {} reached", self.path.display()),
                        );
                    }
                    self.socket = Some(socket);
                }
                Err(dropped) => {
                    self.retry_at = now + RECONNECT_AFTER;
                    if self.last_failure != Some(dropped) {
                        crate::log::line(
                            crate::log::Level::Warn,
                            format!(
                                "mxwaf: event socket {}: {}; events are dropped",
                                self.path.display(),
                                dropped.reason()
                            ),
                        );
                        self.last_failure = Some(dropped);
                    }
                    return Err(dropped);
                }
            }
        }
        let socket = self.socket.as_ref().ok_or(Dropped::Unavailable)?;
        match socket.send(event.as_bytes()) {
            Ok(sent) if sent == event.len() => Ok(()),
            Ok(_) => Err(Dropped::Oversize),
            // Linux says `EAGAIN` when the receiver's buffer is full, macOS
            // `ENOBUFS`.
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(NO_BUFFER_SPACE) =>
            {
                Err(Dropped::WouldBlock)
            }
            // `EMSGSIZE`: larger than the system lets a datagram be.
            Err(error) if error.raw_os_error() == Some(MESSAGE_TOO_LONG) => Err(Dropped::Oversize),
            Err(_) => {
                // The receiver went away: connect again, later.
                self.socket = None;
                self.retry_at = now + RECONNECT_AFTER;
                if self.last_failure != Some(Dropped::Unavailable) {
                    crate::log::line(
                        crate::log::Level::Warn,
                        format!(
                            "mxwaf: event socket {} lost; events are dropped",
                            self.path.display()
                        ),
                    );
                    self.last_failure = Some(Dropped::Unavailable);
                }
                Err(Dropped::Unavailable)
            }
        }
    }

    /// Connects to the path, which must be a socket itself, not a link to
    /// one, in a directory others cannot write to: events may quote
    /// requests, and a path another user could replace would take them.
    fn connect(&self) -> Result<UnixDatagram, Dropped> {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
        match std::fs::symlink_metadata(&self.path) {
            Err(_) => return Err(Dropped::Unavailable),
            Ok(meta) if !meta.file_type().is_socket() => return Err(Dropped::Misconfigured),
            Ok(_) => {}
        }
        // The directory itself, not what a link points to, and writable by
        // its owner alone. Its owner and the directories above it are the
        // deployment's to get right: a pod's emptyDir is `0777` and shared
        // only within the pod, so the socket goes in a directory the
        // receiver makes inside it.
        let parent = self.path.parent().ok_or(Dropped::Misconfigured)?;
        let open_to_others = std::fs::symlink_metadata(parent)
            .map(|meta| !meta.is_dir() || meta.permissions().mode() & 0o022 != 0)
            .unwrap_or(true);
        if open_to_others {
            return Err(Dropped::Misconfigured);
        }
        let socket = UnixDatagram::unbound().map_err(|_| Dropped::Unavailable)?;
        socket
            .set_nonblocking(true)
            .map_err(|_| Dropped::Unavailable)?;
        socket.connect(&self.path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                Dropped::Misconfigured
            } else {
                Dropped::Unavailable
            }
        })?;
        Ok(socket)
    }
}

/// `EMSGSIZE` and `ENOBUFS`, which differ between systems and even Linux
/// architectures; where they are not known, neither is matched and such a
/// failure counts as the receiver gone (dropped, connected again later).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MESSAGE_TOO_LONG: i32 = 90;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const NO_BUFFER_SPACE: i32 = 105;
#[cfg(target_os = "macos")]
const MESSAGE_TOO_LONG: i32 = 40;
#[cfg(target_os = "macos")]
const NO_BUFFER_SPACE: i32 = 55;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
const MESSAGE_TOO_LONG: i32 = i32::MIN;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
const NO_BUFFER_SPACE: i32 = i32::MIN;

/// Why an event was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// A file or stdout write failed.
    WriteFailed,
    /// Larger than one datagram.
    Oversize,
    /// No receiver on the socket.
    Unavailable,
    /// The receiver's buffer is full.
    WouldBlock,
    /// The path is not a socket, is a link, sits in a directory others may
    /// write to, or may not be written to.
    Misconfigured,
}

impl Dropped {
    /// The counter's `reason`.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Dropped::WriteFailed => "event-write-failed",
            Dropped::Oversize => "oversize",
            Dropped::Unavailable => "unavailable",
            Dropped::WouldBlock => "would-block",
            Dropped::Misconfigured => "misconfigured",
        }
    }
}

/// Where events go.
pub(crate) struct Sink {
    out: Mutex<Out>,
    pub(crate) detail: Detail,
    /// Bytes one event may have here: one datagram's, for a socket.
    budget: Option<usize>,
    /// Decisions with nothing to say are written too; `event_clean on`.
    pub(crate) clean: bool,
}

impl Sink {
    /// `stdout`; `unix:` and the absolute path of a datagram socket another
    /// process listens on; or an absolute file path, opened for appending.
    pub(crate) fn open(target: &str, detail: Detail) -> Result<Self, String> {
        let out = if target == "stdout" {
            Out::Lines(Lines::new(Writer::of("stdout", || {
                Writer::start(std::io::stdout())
            })?))
        } else if let Some(path) = target.strip_prefix("unix:") {
            if !path.starts_with('/') {
                return Err(format!(
                    "`event_log` unix: takes an absolute path, got `{target}`"
                ));
            }
            // Too long for a socket address, or holding a NUL: never
            // reachable, so refused now rather than dropped for ever.
            std::os::unix::net::SocketAddr::from_pathname(path)
                .map_err(|error| format!("`event_log` {target}: {error}"))?;
            // Not connected here: the receiver may start after the gateway.
            Out::Datagram(Datagram {
                path: PathBuf::from(path),
                socket: None,
                retry_at: Instant::now(),
                last_failure: None,
                drops: DropLog::default(),
            })
        } else if target.starts_with('/') {
            // Refused now if it cannot be opened, also when a writer exists.
            let file = LogFile::open(Path::new(target))
                .map_err(|error| format!("`event_log` {target}: {error}"))?;
            Out::Lines(Lines::new(Writer::of(target, || Writer::start(file))?))
        } else {
            return Err(format!(
                "`event_log` is `stdout`, `unix:` and an absolute path, or an absolute path, got `{target}`"
            ));
        };
        let budget = matches!(out, Out::Datagram(_)).then_some(MAX_DATAGRAM);
        Ok(Self {
            out: Mutex::new(out),
            detail,
            budget,
            clean: false,
        })
    }

    /// Bytes one event may have here: one datagram's, for a socket.
    pub(crate) fn budget(&self) -> Option<usize> {
        self.budget
    }

    /// Writes one event: a line to a file or stdout, a datagram (the same
    /// text without the newline) to a socket. An event that cannot be
    /// written is counted by the caller, never a reason to hold up the
    /// request.
    pub(crate) fn write(&self, event: &str) -> Result<(), Dropped> {
        // Nothing under the lock panics; were it poisoned, the output is
        // still whole.
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let (result, line) = match &mut *out {
            Out::Lines(lines) => lines.send(event),
            Out::Datagram(datagram) => datagram.send(event),
        };
        let name = match &*out {
            Out::Lines(_) => None,
            Out::Datagram(datagram) => line.is_some().then(|| datagram.path.clone()),
        };
        drop(out);
        if let Some(line) = line {
            crate::log::line(crate::log::Level::Warn, format!(
                "mxwaf: event output {}: dropped since the last line: {} would-block, {} oversize; {} in all",
                name.as_deref().map_or_else(|| "stdout or file".to_string(), |path| path.display().to_string()),
                line.would_block,
                line.oversize,
                line.total
            ));
        }
        result
    }
}

/// What every event says about the request.
pub(crate) struct Context<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) config_version: &'a str,
    pub(crate) namespace: &'a str,
    pub(crate) route: &'a str,
    pub(crate) client: Option<IpAddr>,
    pub(crate) method: &'a [u8],
    pub(crate) host: &'a [u8],
    /// The path without its query: query strings carry tokens and search
    /// terms that an event stream has no need of.
    pub(crate) path: &'a [u8],
}

fn string(out: &mut String, bytes: &[u8]) {
    out.push('"');
    for &byte in bytes {
        if (b' '..=b'~').contains(&byte) && byte != b'"' && byte != b'\\' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "\\u{byte:04x}");
        }
    }
    out.push('"');
}

fn field(out: &mut String, name: &str, bytes: &[u8]) {
    let _ = write!(out, ",\"{name}\":");
    string(out, bytes);
}

/// The time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub(crate) fn timestamp(now: SystemTime) -> String {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // Days since 1970-01-01 to a civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        since.subsec_millis()
    )
}

fn head(out: &mut String, kind: &str, context: &Context<'_>, now: SystemTime) {
    let _ = write!(out, "{{\"version\":{VERSION},\"type\":\"{kind}\"");
    field(out, "time", timestamp(now).as_bytes());
    let cut = |bytes: &'_ [u8], most: usize| bytes[..bytes.len().min(most)].to_vec();
    field(
        out,
        "request_id",
        &cut(context.request_id.as_bytes(), MAX_ID),
    );
    field(
        out,
        "config_version",
        &cut(context.config_version.as_bytes(), MAX_ID),
    );
    field(out, "namespace", &cut(context.namespace.as_bytes(), MAX_ID));
    field(out, "route", &cut(context.route.as_bytes(), MAX_ID));
    match context.client {
        Some(client) => field(out, "client", client.to_string().as_bytes()),
        None => out.push_str(",\"client\":null"),
    }
    field(out, "method", &cut(context.method, MAX_METHOD));
    // Userinfo, should a proxy let it through, is credentials.
    let host = context
        .host
        .rsplit(|b| *b == b'@')
        .next()
        .unwrap_or_default();
    field(out, "host", &host[..host.len().min(MAX_HOST)]);
    let path = path_for(context.path);
    let path = &path[..path.len().min(MAX_PATH)];
    field(out, "path", path);
}

fn cause(cause: Option<&Cause>) -> String {
    match cause {
        None => String::new(),
        Some(Cause::Rule { rule_id }) => format!("rule-{rule_id}"),
        Some(Cause::UnparsedBody) => "body-not-parsed".to_string(),
        Some(Cause::MalformedBody) => "body-malformed".to_string(),
        Some(Cause::EncodedBody) => "body-encoded".to_string(),
        Some(Cause::TooManyArguments) => "too-many-arguments".to_string(),
        Some(Cause::TruncatedBody) => "body-truncated".to_string(),
        Some(Cause::InvalidPolicy) => "policy-invalid".to_string(),
        Some(Cause::Semantic { kind }) => format!("semantic-{}", kind.name()),
        Some(Cause::SemanticIncomplete) => "semantic-incomplete".to_string(),
        Some(Cause::Context { signal }) => (*signal).to_string(),
        Some(Cause::Combined { kind, rule_id }) => {
            format!("combined-{}-rule-{rule_id}", kind.name())
        }
        Some(Cause::Behavior { signal }) => (*signal).to_string(),
    }
}

fn status(action: Action) -> Option<u16> {
    match action {
        Action::Allow => None,
        Action::Block { status } => Some(status),
    }
}

/// A name of a query or form parameter is whatever the client sent there, a
/// token or an attack when it has no value (`?SECRET`): under `ids`, only which
/// collection held it.
fn location_for(location: &str, detail: Detail) -> &[u8] {
    match location.split_once(':') {
        Some((collection, name))
            if detail == Detail::Ids
                && (collection.ends_with("_NAMES") || !looks_like_a_name(name)) =>
        {
            collection.as_bytes()
        }
        _ => location.as_bytes(),
    }
}

/// What a site names a parameter. Anything else came from a value: a body read
/// as a form makes a name of what is before its first `=`.
fn looks_like_a_name(name: &str) -> bool {
    name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']'))
}

/// The path for an event: a session id travels in path parameters
/// (`;jsessionid=`), in a segment, and the segments after it are where the
/// request went. Written encoded too, for a backend that decodes first.
fn path_for(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for (at, segment) in path.split(|b| *b == b'/').enumerate() {
        if at > 0 {
            out.push(b'/');
        }
        let end = segment
            .iter()
            .enumerate()
            .find(|(i, b)| {
                **b == b';' || {
                    let rest = &segment[*i..];
                    rest.len() >= 3
                        && (rest[..3].eq_ignore_ascii_case(b"%3b")
                            || rest[..3].eq_ignore_ascii_case(b"%3f"))
                }
            })
            .map_or(segment.len(), |(i, _)| i);
        out.extend_from_slice(&segment[..end]);
    }
    out
}

/// The event for one decision.
pub(crate) fn decision(
    context: &Context<'_>,
    phase: &str,
    outcome: &str,
    decision: &Decision,
    detail: Detail,
    now: SystemTime,
) -> String {
    shaped(
        context,
        phase,
        outcome,
        decision,
        detail,
        MAX_SIGNALS,
        false,
        now,
    )
}

/// [`decision`], made to fit `budget` bytes when there is one: escaping
/// can make an event several times its request's bytes, and one dropped
/// whole would lose the attack it records. Detail goes first, then signals,
/// halved until it fits; `shortened` says so, `signals_left_out` how many.
pub(crate) fn decision_within(
    context: &Context<'_>,
    phase: &str,
    outcome: &str,
    decision: &Decision,
    detail: Detail,
    now: SystemTime,
    budget: Option<usize>,
) -> String {
    let event = self::decision(context, phase, outcome, decision, detail, now);
    let Some(budget) = budget.filter(|budget| event.len() > *budget) else {
        return event;
    };
    let mut limit = MAX_SIGNALS;
    loop {
        let event = shaped(
            context,
            phase,
            outcome,
            decision,
            Detail::Ids,
            limit,
            true,
            now,
        );
        if event.len() <= budget || limit == 0 {
            return event;
        }
        limit /= 2;
    }
}

#[allow(clippy::too_many_arguments)]
fn shaped(
    context: &Context<'_>,
    phase: &str,
    outcome: &str,
    decision: &Decision,
    detail: Detail,
    limit: usize,
    shortened: bool,
    now: SystemTime,
) -> String {
    let mut out = String::new();
    head(&mut out, "decision", context, now);
    field(&mut out, "phase", phase.as_bytes());
    field(&mut out, "outcome", outcome.as_bytes());
    // What block mode does: in observe mode the request went through, and
    // this is what would have happened to it.
    match status(decision.verdict) {
        Some(status) => {
            let _ = write!(out, ",\"verdict_status\":{status}");
        }
        None => out.push_str(",\"verdict_status\":null"),
    }
    field(&mut out, "cause", cause(decision.cause.as_ref()).as_bytes());
    out.push_str(",\"signals\":[");
    // Signals that record why a request was let through unjudged are the only
    // trace of a fail-open in the pass view; order them first so the `limit`
    // (halved to fit a datagram) drops ordinary signals before these. A stable
    // sort keeps each group's own order. Only an allowed decision reads pass
    // reasons from its signals; a blocked one keeps its natural order, so its
    // own attack signals are not the ones a cut drops.
    let mut ordered: Vec<&Signal> = decision.signals.iter().collect();
    if outcome == "allowed" {
        ordered
            .sort_by_key(|signal| !crate::filter::UNJUDGED_SIGNALS.contains(&signal.id.as_str()));
    }
    for (index, signal) in ordered.into_iter().take(limit).enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"id\":");
        string(&mut out, signal.id.as_bytes());
        let layer = match signal.layer {
            Layer::Parser => "parser",
            Layer::Rules => "rules",
            Layer::Policy => "policy",
            Layer::Semantic => "semantic",
            Layer::Behavior => "behavior",
            Layer::Context => "context",
        };
        field(&mut out, "layer", layer.as_bytes());
        match &signal.category {
            Some(category) => field(&mut out, "category", category.as_bytes()),
            None => out.push_str(",\"category\":null"),
        }
        match signal.severity {
            Some(severity) => {
                let _ = write!(out, ",\"severity\":{severity}");
            }
            None => out.push_str(",\"severity\":null"),
        }
        match signal.confidence {
            Some(Confidence::High) => field(&mut out, "confidence", b"high"),
            Some(Confidence::Medium) => field(&mut out, "confidence", b"medium"),
            None => out.push_str(",\"confidence\":null"),
        }
        // A location names a request value (a JSON path, a cookie name) and
        // is as long as the request makes it.
        let location = location_for(&signal.location, detail);
        field(
            &mut out,
            "location",
            &location[..location.len().min(MAX_DETAIL)],
        );
        if detail == Detail::Full {
            let cut = |bytes: &[u8]| bytes[..bytes.len().min(MAX_DETAIL)].to_vec();
            field(&mut out, "message", &cut(&signal.message));
            field(&mut out, "data", &cut(&signal.data));
            field(&mut out, "evidence", &cut(&signal.evidence));
        }
        out.push('}');
    }
    out.push(']');
    let more = decision.signals.len().saturating_sub(limit);
    let _ = write!(out, ",\"signals_left_out\":{more}");
    if shortened {
        out.push_str(",\"shortened\":true");
    }
    out.push('}');
    out
}

/// What an event tells about one rate rule (`docs/design/behavior.md`,
/// section 13): only when the source goes over, stays over for another
/// minute, or comes back under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RateReport {
    pub(crate) rule: String,
    pub(crate) window: u32,
    pub(crate) threshold: u32,
    pub(crate) count: u32,
    /// `over`, `still-over` or `released`.
    pub(crate) state: &'static str,
    /// Requests over the threshold since the last report.
    pub(crate) over: u32,
}

/// `event` with a `rate` array of `reports` (at most 16, a route's most).
/// Names are the route's own, `[a-z0-9-]`, so nothing in them needs escaping;
/// they are written through [`string`] all the same.
pub(crate) fn with_rate(mut event: String, reports: &[RateReport]) -> String {
    if reports.is_empty() || !event.ends_with('}') {
        return event;
    }
    event.pop();
    event.push_str(",\"rate\":[");
    for (index, report) in reports.iter().take(16).enumerate() {
        if index > 0 {
            event.push(',');
        }
        event.push_str("{\"rule\":");
        string(&mut event, report.rule.as_bytes());
        let _ = write!(
            event,
            ",\"window\":{},\"threshold\":{},\"count\":{},\"state\":\"{}\",\"limited\":{}}}",
            report.window, report.threshold, report.count, report.state, report.over
        );
    }
    event.push_str("]}");
    event
}

/// Adds how many events like this one were left unwritten before it.
pub(crate) fn with_skipped(mut event: String, skipped: Option<u64>) -> String {
    let Some(skipped) = skipped else {
        return event;
    };
    if !event.ends_with('}') {
        return event;
    }
    event.pop();
    let _ = write!(event, ",\"skipped\":{skipped}}}");
    event
}

/// The event for a request the filter passed or refused without the engine.
/// `scope` is where the ban or demand for a pass that refused the request
/// holds (`gateway` or `route`), for those refusals alone.
pub(crate) fn uninspected(
    context: &Context<'_>,
    reason: &str,
    scope: Option<&str>,
    status: Option<u16>,
    now: SystemTime,
) -> String {
    let mut out = String::new();
    head(&mut out, "uninspected", context, now);
    field(&mut out, "reason", reason.as_bytes());
    if let Some(scope) = scope {
        field(&mut out, "behavior_scope", scope.as_bytes());
    }
    match status {
        Some(status) => {
            let _ = write!(out, ",\"status\":{status}}}");
        }
        None => out.push_str(",\"status\":null}"),
    }
    out
}

/// The event for a `behavior_release` that lifted bans or demands for a
/// pass: written when a configuration loads, so it has no request. The
/// network is the configuration's own, in the form [`std::fmt::Display`]
/// gives a range, and is written through [`string`] all the same.
pub(crate) fn release(
    network: &str,
    before: u64,
    bans: usize,
    challenges: usize,
    now: SystemTime,
) -> String {
    let mut out = String::new();
    let _ = write!(out, "{{\"version\":{VERSION},\"type\":\"release\"");
    field(&mut out, "time", timestamp(now).as_bytes());
    field(&mut out, "network", network.as_bytes());
    let _ = write!(
        out,
        ",\"before\":{before},\"bans\":{bans},\"challenges\":{challenges}}}"
    );
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mxwaf_engine::Signal;

    use super::*;

    fn context() -> Context<'static> {
        Context {
            request_id: "id-1",
            config_version: "v7",
            namespace: "ns",
            route: "r1",
            client: "203.0.113.9".parse().ok(),
            method: b"POST",
            host: b"example.com",
            path: b"/a\"b\n\xff",
        }
    }

    #[test]
    fn a_release_event_says_what_was_lifted() {
        let now = UNIX_EPOCH + Duration::from_millis(1_762_000_000_123);
        assert_eq!(
            release("198.51.100.0/24", 1_761_999_990, 2, 1, now),
            "{\"version\":1,\"type\":\"release\",\"time\":\"2025-11-01T12:26:40.123Z\",\
             \"network\":\"198.51.100.0/24\",\"before\":1761999990,\"bans\":2,\"challenges\":1}"
        );
    }

    #[test]
    fn time_is_utc_with_milliseconds() {
        let at = |seconds: u64, millis: u64| {
            timestamp(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(millis))
        };
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(at(1_791_986_645, 123), "2026-10-14T14:04:05.123Z");
    }

    #[test]
    fn request_bytes_stay_inside_their_field() {
        let event = uninspected(&context(), "route-off", None, None, UNIX_EPOCH);
        assert!(
            event.contains(r#""path":"/a\u0022b\u000a\u00ff""#),
            "{event}"
        );
        assert!(!event.contains('\n'));
        assert!(event.is_ascii());
        assert!(event.ends_with(r#""reason":"route-off","status":null}"#));
    }

    #[test]
    fn rate_reports_go_into_the_event() {
        let report = |n: u32| RateReport {
            rule: format!("rule-{n}"),
            window: 10,
            threshold: 300,
            count: 312,
            state: "over",
            over: 1,
        };
        let plain = uninspected(
            &context(),
            "behavior-rate-limited",
            None,
            Some(429),
            UNIX_EPOCH,
        );
        assert_eq!(with_rate(plain.clone(), &[]), plain);
        let event = with_rate(plain, &[report(1)]);
        assert!(
            event.ends_with(
                r#""status":429,"rate":[{"rule":"rule-1","window":10,"threshold":300,"count":312,"state":"over","limited":1}]}"#
            ),
            "{event}"
        );
        let many: Vec<RateReport> = (0..20).map(report).collect();
        let event = with_rate(r#"{"a":1}"#.to_string(), &many);
        assert_eq!(event.matches("\"rule\"").count(), 16);
    }

    #[test]
    fn a_decision_lists_its_signals() {
        let signal = Signal {
            layer: Layer::Rules,
            id: "942100".to_string(),
            category: Some("sqli".to_string()),
            severity: Some(2),
            location: "ARGS:id".to_string(),
            evidence: b"1' or '1'='1".to_vec(),
            message: b"SQL Injection".to_vec(),
            data: Vec::new(),
            confidence: None,
        };
        let decision = Decision {
            action: Action::Allow,
            verdict: Action::Block { status: 403 },
            cause: Some(Cause::Rule { rule_id: 949_110 }),
            signals: vec![signal],
            attack: mxwaf_engine::Attack::default(),
        };
        let ids = super::decision(
            &context(),
            "request",
            "flagged",
            &decision,
            Detail::Ids,
            UNIX_EPOCH,
        );
        assert!(ids.starts_with(r#"{"version":1,"type":"decision","time":"1970-01-01T00:00:00.000Z","request_id":"id-1","config_version":"v7","namespace":"ns","route":"r1","client":"203.0.113.9","method":"POST","host":"example.com""#), "{ids}");
        assert!(
            ids.contains(r#""outcome":"flagged","verdict_status":403,"cause":"rule-949110""#),
            "{ids}"
        );
        assert!(ids.contains(r#"{"id":"942100","layer":"rules","category":"sqli","severity":2,"confidence":null,"location":"ARGS:id"}"#), "{ids}");
        // Without `full`, nothing the signal matched.
        assert!(!ids.contains("or '1'"));
        let full = super::decision(
            &context(),
            "request",
            "flagged",
            &decision,
            Detail::Full,
            UNIX_EPOCH,
        );
        assert!(
            full.contains(r#""evidence":"1' or '"#)
                || full.contains(r#""evidence":"1' or '1'='1""#),
            "{full}"
        );
        assert!(ids.ends_with(r#""signals_left_out":0}"#));
    }

    #[test]
    fn a_semantic_signal_carries_its_confidence() {
        let decision = Decision {
            action: Action::Block { status: 403 },
            verdict: Action::Block { status: 403 },
            cause: Some(Cause::Semantic {
                kind: mxwaf_engine::Kind::Sqli,
            }),
            signals: vec![Signal {
                layer: Layer::Semantic,
                id: "semantic-sqli".to_string(),
                category: Some("sqli".to_string()),
                severity: None,
                location: "ARGS:q".to_string(),
                evidence: Vec::new(),
                message: Vec::new(),
                data: Vec::new(),
                confidence: Some(Confidence::High),
            }],
            attack: mxwaf_engine::Attack::default(),
        };
        let event = super::decision(
            &context(),
            "request",
            "blocked",
            &decision,
            Detail::Ids,
            UNIX_EPOCH,
        );
        assert!(event.contains(r#""cause":"semantic-sqli""#), "{event}");
        let mut long = decision.clone();
        long.signals[0].location = "x".repeat(100_000);
        let long_event = super::decision(
            &context(),
            "request",
            "blocked",
            &long,
            Detail::Ids,
            UNIX_EPOCH,
        );
        assert!(long_event.contains(&format!(r#""location":"{}"}}"#, "x".repeat(MAX_DETAIL))));
        assert!(long_event.len() < 2 * MAX_DETAIL + 1024);
        assert!(event.contains(r#"{"id":"semantic-sqli","layer":"semantic","category":"sqli","severity":null,"confidence":"high","location":"ARGS:q"}"#), "{event}");
    }

    struct Stuck(mpsc::Receiver<()>);

    impl std::io::Write for Stuck {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            // A full pipe no one reads.
            let _ = self.0.recv();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_file_moved_away_is_written_again_at_its_path() {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!("mxwaf-rotate-{}.jsonl", std::process::id()));
        let moved = path.with_extension("old");
        let mut file = LogFile::open(&path).expect("opens");
        file.write_all(b"a").expect("writes");
        std::fs::rename(&path, &moved).expect("moves");
        file.checked = Instant::now() - LOG_FILE_CHECK_EVERY;
        file.write_all(b"b").expect("writes");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "b");
        assert_eq!(std::fs::read_to_string(&moved).expect("read"), "a");
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&moved).ok();
    }

    #[test]
    fn a_reload_shares_the_writer_of_its_output() {
        let path = std::env::temp_dir().join(format!("mxwaf-share-{}.jsonl", std::process::id()));
        let target = path.to_str().expect("path");
        let open = || Sink::open(target, Detail::Ids).expect("opens");
        let queued = |sink: &Sink| match &*sink.out.lock().expect("lock") {
            Out::Lines(lines) => lines.writer.queued.clone(),
            Out::Datagram(_) => unreachable!(),
        };
        let (first, second) = (open(), open());
        assert!(Arc::ptr_eq(&queued(&first), &queued(&second)));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_refusal_for_a_hold_says_its_scope() {
        let event = uninspected(
            &context(),
            "behavior-banned",
            Some("route"),
            Some(403),
            UNIX_EPOCH,
        );
        assert!(
            event.contains(
                ",\"reason\":\"behavior-banned\",\"behavior_scope\":\"route\",\"status\":403}"
            ),
            "{event}"
        );
        let plain = uninspected(&context(), "route-off", None, None, UNIX_EPOCH);
        assert!(!plain.contains("behavior_scope"), "{plain}");
    }

    #[test]
    fn a_stuck_output_costs_a_dropped_event_and_never_a_wait() {
        let (_release, stuck) = mpsc::channel();
        let mut lines = Lines::new(Writer::start(Stuck(stuck)).expect("starts"));
        let event = "x".repeat(1 << 16);
        let started = Instant::now();
        let results: Vec<_> = (0..1024).map(|_| lines.send(&event).0).collect();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(results.iter().filter(|r| r.is_ok()).count() <= MAX_QUEUED >> 16);
        assert!(results.contains(&Err(Dropped::WouldBlock)));
    }

    struct Broken;

    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_that_could_not_be_written_is_counted_later() {
        let mut lines = Lines::new(Writer::start(Broken).expect("starts"));
        assert_eq!(lines.send("a").0, Ok(()));
        for _ in 0..500 {
            if lines.writer.failed.load(Ordering::Relaxed) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(lines.send("b").0, Err(Dropped::WriteFailed));
    }

    #[test]
    fn a_name_that_may_be_a_value_stays_out_under_ids() {
        assert_eq!(
            location_for("ARGS_NAMES:SECRET", Detail::Ids),
            b"ARGS_NAMES"
        );
        assert_eq!(
            location_for("ARGS_GET_NAMES:SECRET", Detail::Ids),
            b"ARGS_GET_NAMES"
        );
        assert_eq!(location_for("ARGS:id", Detail::Ids), b"ARGS:id");
        assert_eq!(
            location_for("ARGS_POST:{\"t\":\"abc", Detail::Ids),
            b"ARGS_POST"
        );
        assert_eq!(location_for("ARGS_NAMES:a", Detail::Full), b"ARGS_NAMES:a");
    }

    #[test]
    fn what_is_after_a_semicolon_in_a_path_stays_out() {
        let context = Context {
            path: b"/cart;jsessionid=SECRET/x",
            ..context()
        };
        let event = uninspected(&context, "route-off", None, None, UNIX_EPOCH);
        assert!(event.contains(r#""path":"/cart/x""#), "{event}");
        assert!(!event.contains("SECRET"), "{event}");
        assert_eq!(path_for(b"/a%3Bid=S/b%3fq=S;x"), b"/a/b");
    }

    #[test]
    fn a_sink_needs_stdout_or_an_absolute_path() {
        assert!(Sink::open("events.jsonl", Detail::Ids).is_err());
        assert!(Sink::open("stdout", Detail::Ids).is_ok());
        let path = std::env::temp_dir().join(format!("mxwaf-events-{}.jsonl", std::process::id()));
        let sink = Sink::open(path.to_str().expect("path"), Detail::Ids).expect("opens");
        assert!(sink.write("{\"a\":1}").is_ok());
        assert!(sink.write("{\"b\":2}").is_ok());
        // Its thread writes it.
        let want = "{\"a\":1}\n{\"b\":2}\n";
        for _ in 0..500 {
            if std::fs::read_to_string(&path).expect("read") == want {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(std::fs::read_to_string(&path).expect("read"), want);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn an_event_too_large_for_a_datagram_is_shortened_not_dropped() {
        // Names of quotes are escaped six times over: many of them make an
        // event far larger than its request.
        let signals: Vec<Signal> = (0..64)
            .map(|n| Signal {
                layer: Layer::Rules,
                id: format!("9421{n:02}"),
                category: Some("sqli".to_string()),
                severity: Some(2),
                location: format!("ARGS:{}", "\"".repeat(600)),
                evidence: vec![b'"'; 600],
                message: vec![b'"'; 600],
                data: vec![b'"'; 600],
                confidence: None,
            })
            .collect();
        let decision = Decision {
            action: Action::Block { status: 403 },
            verdict: Action::Block { status: 403 },
            cause: Some(Cause::Rule { rule_id: 949_110 }),
            signals,
            attack: mxwaf_engine::Attack::default(),
        };
        let whole = super::decision(
            &context(),
            "request",
            "blocked",
            &decision,
            Detail::Full,
            UNIX_EPOCH,
        );
        assert!(whole.len() > MAX_DATAGRAM);
        let fitted = decision_within(
            &context(),
            "request",
            "blocked",
            &decision,
            Detail::Full,
            UNIX_EPOCH,
            Some(MAX_DATAGRAM),
        );
        assert!(fitted.len() <= MAX_DATAGRAM, "{}", fitted.len());
        assert!(fitted.contains(r#""request_id":"id-1""#));
        assert!(fitted.contains(r#""cause":"rule-949110""#));
        assert!(
            fitted.ends_with(r#""shortened":true}"#),
            "{}",
            &fitted[fitted.len() - 60..]
        );
        assert!(!fitted.contains(r#""evidence""#));
        // Without a budget, or within it, nothing changes.
        let unbounded = decision_within(
            &context(),
            "request",
            "blocked",
            &decision,
            Detail::Full,
            UNIX_EPOCH,
            None,
        );
        assert_eq!(unbounded, whole);
    }

    #[test]
    fn a_fail_open_reason_survives_the_fit_to_a_datagram() {
        // Many ordinary signals and, last, the one that says the request was
        // let through unjudged. Fitting the event to a datagram drops signals,
        // but that one must stay: it is the only trace of the fail-open in the
        // pass view.
        let mut signals: Vec<Signal> = (0..80)
            .map(|n| Signal {
                layer: Layer::Rules,
                id: format!("9421{n:02}"),
                category: Some("sqli".to_string()),
                severity: Some(2),
                location: format!("ARGS:{}", "x".repeat(200)),
                evidence: Vec::new(),
                message: Vec::new(),
                data: Vec::new(),
                confidence: None,
            })
            .collect();
        signals.push(Signal {
            layer: Layer::Parser,
            id: "budget-exhausted".to_string(),
            category: None,
            severity: None,
            location: String::new(),
            evidence: Vec::new(),
            message: Vec::new(),
            data: Vec::new(),
            confidence: None,
        });
        let decision = Decision {
            action: Action::Allow,
            verdict: Action::Allow,
            cause: None,
            signals,
            attack: mxwaf_engine::Attack::default(),
        };
        let fitted = decision_within(
            &context(),
            "request",
            "allowed",
            &decision,
            Detail::Ids,
            UNIX_EPOCH,
            Some(800),
        );
        assert!(fitted.len() <= 800, "{}", fitted.len());
        assert!(
            fitted.contains(r#""id":"budget-exhausted""#),
            "the fail-open reason was dropped: {fitted}"
        );
        // Ordinary signals were dropped in its place.
        assert!(fitted.contains(r#""signals_left_out":"#));
        assert!(fitted.ends_with(r#""shortened":true}"#));
    }

    #[test]
    fn a_blocked_event_keeps_its_attack_signals_over_a_fail_open_one() {
        // A blocked event is not reordered: a cut must keep its attack signals,
        // not promote a pass-class one (a blocked request has no fail-open to
        // trace, and reads no pass reasons).
        let decision = Decision {
            action: Action::Block { status: 403 },
            verdict: Action::Block { status: 403 },
            cause: Some(Cause::Rule { rule_id: 949_110 }),
            signals: vec![
                Signal {
                    layer: Layer::Rules,
                    id: "949110".to_string(),
                    category: Some("sqli".to_string()),
                    severity: Some(5),
                    location: "ARGS:q".to_string(),
                    evidence: Vec::new(),
                    message: Vec::new(),
                    data: Vec::new(),
                    confidence: None,
                },
                Signal {
                    layer: Layer::Parser,
                    id: "body-truncated".to_string(),
                    category: None,
                    severity: None,
                    location: String::new(),
                    evidence: Vec::new(),
                    message: Vec::new(),
                    data: Vec::new(),
                    confidence: None,
                },
            ],
            attack: mxwaf_engine::Attack::default(),
        };
        // Only one signal fits: the attack one, first, stays; the pass-class
        // one is not promoted ahead of it.
        let event = super::shaped(
            &context(),
            "request",
            "blocked",
            &decision,
            Detail::Ids,
            1,
            true,
            UNIX_EPOCH,
        );
        assert!(event.contains(r#""id":"949110""#), "{event}");
        assert!(!event.contains(r#""id":"body-truncated""#), "{event}");
    }

    /// Removes a test's directory, the test passing or not.
    struct Cleanup(std::path::PathBuf);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_event_without_signals_fits_a_datagram_whatever_its_request() {
        let quotes = vec![b'"'; 70_000];
        let id = "\"".repeat(70_000);
        let context = Context {
            request_id: &id,
            config_version: &id,
            namespace: &id,
            route: &id,
            method: &quotes,
            host: &quotes,
            path: &quotes,
            ..context()
        };
        let decision = Decision {
            action: Action::Block { status: 403 },
            verdict: Action::Block { status: 403 },
            cause: Some(Cause::Rule { rule_id: 949_110 }),
            signals: Vec::new(),
            attack: mxwaf_engine::Attack::default(),
        };
        let event = decision_within(
            &context,
            "request",
            "blocked",
            &decision,
            Detail::Full,
            UNIX_EPOCH,
            Some(MAX_DATAGRAM),
        );
        assert!(event.len() <= MAX_DATAGRAM, "{}", event.len());
        let unread = uninspected(&context, "body-too-large", None, Some(413), UNIX_EPOCH);
        assert!(unread.len() <= MAX_DATAGRAM, "{}", unread.len());
    }

    #[test]
    fn a_datagram_path_that_could_be_taken_over_is_not_used() {
        use std::os::unix::fs::PermissionsExt as _;
        // Too long for a socket address: refused when loaded.
        assert!(Sink::open(&format!("unix:/{}", "a".repeat(200)), Detail::Ids).is_err());
        let dir = std::env::temp_dir().join(format!("mxwaf-dgram-m-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let _cleanup = Cleanup(dir.clone());
        let real = dir.join("real.sock");
        let _receiver = UnixDatagram::bind(&real).expect("bind");
        // A link to a socket, and a file that is not one.
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&real, &link).expect("link");
        let file = dir.join("file.sock");
        std::fs::write(&file, b"").expect("file");
        for path in [&link, &file] {
            let sink = Sink::open(&format!("unix:{}", path.display()), Detail::Ids).expect("opens");
            assert_eq!(
                sink.write("{}"),
                Err(Dropped::Misconfigured),
                "{}",
                path.display()
            );
        }
        // A directory its group or others may write to, or reached by a link.
        for mode in [0o777, 0o770] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).expect("mode");
            let sink = Sink::open(&format!("unix:{}", real.display()), Detail::Ids).expect("opens");
            assert_eq!(sink.write("{}"), Err(Dropped::Misconfigured), "{mode:o}");
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let linked = dir.with_extension("link");
        std::os::unix::fs::symlink(&dir, &linked).expect("dir link");
        let sink = Sink::open(&format!("unix:{}/real.sock", linked.display()), Detail::Ids)
            .expect("opens");
        assert_eq!(sink.write("{}"), Err(Dropped::Misconfigured));
        std::fs::remove_file(&linked).ok();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let sink = Sink::open(&format!("unix:{}", real.display()), Detail::Ids).expect("opens");
        assert_eq!(sink.write("{}"), Ok(()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drops_are_logged_at_most_once_in_a_while_and_none_is_left_uncounted() {
        let mut log = DropLog::default();
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        // Nothing dropped, nothing to say; nor for an unreachable socket,
        // which is logged when that changes.
        assert_eq!(log.record(Ok(()), at(0)), None);
        assert_eq!(log.record(Err(Dropped::Unavailable), at(0)), None);
        // The first drop at once.
        assert_eq!(
            log.record(Err(Dropped::WouldBlock), at(0)),
            Some(DropLine {
                would_block: 1,
                oversize: 0,
                total: 1
            })
        );
        // Then silence for the window, however many.
        for _ in 0..1000 {
            assert_eq!(log.record(Err(Dropped::WouldBlock), at(5)), None);
        }
        assert_eq!(log.record(Err(Dropped::Oversize), at(9)), None);
        // A send that succeeds says what is waiting once the window is over.
        assert_eq!(
            log.record(Ok(()), at(10)),
            Some(DropLine {
                would_block: 1000,
                oversize: 1,
                total: 1002
            })
        );
        // Told once.
        assert_eq!(log.record(Ok(()), at(30)), None);
        assert_eq!(
            log.record(Err(Dropped::Oversize), at(30)),
            Some(DropLine {
                would_block: 0,
                oversize: 1,
                total: 1003
            })
        );
    }

    #[test]
    fn a_datagram_sink_sends_one_event_a_datagram_and_drops_what_it_cannot() {
        assert!(Sink::open("unix:events.sock", Detail::Ids).is_err());
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("mxwaf-dgram-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        // Whatever the umask: a directory its group may write to is refused.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let _cleanup = Cleanup(dir.clone());
        let path = dir.join("events.sock");
        let target = format!("unix:{}", path.display());
        // No receiver yet: dropped, and not tried again at once.
        let sink = Sink::open(&target, Detail::Ids).expect("opens without a receiver");
        assert_eq!(sink.write("{\"a\":1}"), Err(Dropped::Unavailable));
        let receiver = UnixDatagram::bind(&path).expect("bind");
        assert_eq!(sink.write("{\"a\":1}"), Err(Dropped::Unavailable));
        // Once the wait is over, it connects and sends.
        if let Ok(mut out) = sink.out.lock() {
            if let Out::Datagram(datagram) = &mut *out {
                datagram.retry_at = Instant::now();
            }
        }
        assert_eq!(sink.write("{\"a\":1}"), Ok(()));
        assert_eq!(sink.write("{\"b\":2}"), Ok(()));
        let mut buffer = [0u8; 64];
        let n = receiver.recv(&mut buffer).expect("recv");
        assert_eq!(&buffer[..n], b"{\"a\":1}");
        let n = receiver.recv(&mut buffer).expect("recv");
        assert_eq!(&buffer[..n], b"{\"b\":2}");
        // Larger than a datagram: dropped whole, never cut.
        assert_eq!(
            sink.write(&"x".repeat(MAX_DATAGRAM + 1)),
            Err(Dropped::Oversize)
        );
        // A full buffer drops without waiting.
        let mut full = None;
        for _ in 0..100_000 {
            match sink.write("{\"c\":3}") {
                Ok(()) => {}
                Err(dropped) => {
                    full = Some(dropped);
                    break;
                }
            }
        }
        assert_eq!(full, Some(Dropped::WouldBlock));
        // The receiver gone: dropped, and connected again later.
        drop(receiver);
        std::fs::remove_file(&path).ok();
        let mut gone = None;
        for _ in 0..100_000 {
            if let Err(Dropped::Unavailable) = sink.write("{\"d\":4}") {
                gone = Some(());
                break;
            }
        }
        assert!(gone.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }
}
