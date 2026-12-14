//! Log lines from the workers, written by a thread of their own.
//!
//! The proxy's log ends in a stream that may block: with its pipe full, every
//! worker that logs would stop, and attack traffic is what logs most. A line
//! that does not fit is dropped and counted. Envoy's own lines still wait on the
//! same stream, so its reader has to keep reading: that is the deployment's part.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::OnceLock;

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_error, envoy_log_info, envoy_log_warn};

/// Lines waiting before more are dropped, at most some tens of MiB of them.
const MAX_WAITING: usize = 8192;

#[derive(Clone, Copy)]
pub(crate) enum Level {
    Info,
    Warn,
    Error,
}

static DROPPED: AtomicU64 = AtomicU64::new(0);

fn writer() -> Option<&'static SyncSender<(Level, String)>> {
    static WRITER: OnceLock<Option<SyncSender<(Level, String)>>> = OnceLock::new();
    WRITER
        .get_or_init(|| {
            let (queue, waiting) = sync_channel::<(Level, String)>(MAX_WAITING);
            std::thread::Builder::new()
                .name("mxwaf-log".to_string())
                .spawn(move || {
                    for (level, line) in waiting {
                        match level {
                            Level::Info => envoy_log_info!("{}", line),
                            Level::Warn => envoy_log_warn!("{}", line),
                            Level::Error => envoy_log_error!("{}", line),
                        }
                    }
                })
                .ok()?;
            Some(queue)
        })
        .as_ref()
}

/// Lines dropped since last asked, for a worker to count: a log that is stuck
/// could not say so itself.
pub(crate) fn take_dropped() -> u64 {
    DROPPED.swap(0, Ordering::Relaxed)
}

/// Queues a line; never waits.
pub(crate) fn line(level: Level, line: String) {
    let sent = writer().is_some_and(|queue| queue.try_send((level, line)).is_ok());
    if !sent {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}
