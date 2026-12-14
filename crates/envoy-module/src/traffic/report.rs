//! The reporter thread: once a slot it takes every worker's finished state,
//! merges it and sends the messages. It is never on a request's path, so,
//! unlike a worker writing an event, it may wait for a receiver that is
//! briefly full; what is still unsent when its time is up is dropped and
//! counted.
//!
//! A minute's summaries go out spread over the first 45 seconds of the next
//! minute from a random start, so that every proxy's summaries do not land
//! on the receiver's short datagram queue at once (section 5 of the design).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{instance, message, Rates, Table, Traffic, RATE_STEP};
use crate::events::Dropped;

/// Seconds into a minute by which its summaries must have gone.
const SPREAD: u64 = 45;
/// The latest start of the spread: some room is left to send in.
const LATEST_START: u64 = 15;
/// How long a rate message may wait for room: the next slot's comes then.
const RATE_DEADLINE: Duration = Duration::from_secs(RATE_STEP - 1);
/// A receiver that is full is asked again after this long.
const RETRY_AFTER: Duration = Duration::from_millis(20);
/// The longest sleep: settings that changed are seen this soon.
const LONGEST_SLEEP: Duration = Duration::from_millis(250);

/// The `type` label of `mxwaf_events_dropped` for these messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Summary,
    Rate,
}

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Kind::Summary => "summary",
            Kind::Rate => "rate",
        }
    }
}

/// `reason="late"`: still unsent when its time was up.
pub(crate) const LATE: &str = "late";

/// Counts the reporter made, for the next request to add to the counters:
/// it has no stream to count on. (type, reason, count); the folded
/// requests are under ("", "folded").
static DROPS: Mutex<Vec<(&'static str, &'static str, u64)>> = Mutex::new(Vec::new());
static ANY_DROPS: AtomicBool = AtomicBool::new(false);

pub(crate) fn count(kind: &'static str, reason: &'static str, number: u64) {
    if number == 0 {
        return;
    }
    let mut drops = DROPS.lock().unwrap_or_else(PoisonError::into_inner);
    match drops
        .iter_mut()
        .find(|(kept, why, _)| *kept == kind && *why == reason)
    {
        Some((_, _, kept)) => *kept = kept.saturating_add(number),
        None => drops.push((kind, reason, number)),
    }
    drop(drops);
    ANY_DROPS.store(true, Ordering::Release);
}

/// What the reporter counted since last asked.
pub(crate) fn take_counts() -> Vec<(&'static str, &'static str, u64)> {
    // Read first: a swap on every request would write the shared line.
    if !ANY_DROPS.load(Ordering::Relaxed) || !ANY_DROPS.swap(false, Ordering::Acquire) {
        return Vec::new();
    }
    std::mem::take(&mut *DROPS.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The settings the reporter sends under: those of the configuration
/// loaded last. `None` stops it sending.
static CURRENT: Mutex<Option<Arc<Traffic>>> = Mutex::new(None);
static STARTED: Once = Once::new();

/// Makes `traffic` what the reporter sends under, starting it the first
/// time. With `None`, as a configuration without statistics gives, it stops
/// sending; requests of configurations still draining keep being counted
/// and are dropped with the next minute.
pub(crate) fn serve(traffic: Option<Arc<Traffic>>) {
    let on = traffic.is_some();
    *CURRENT.lock().unwrap_or_else(PoisonError::into_inner) = traffic;
    if on {
        STARTED.call_once(|| {
            let spawned = std::thread::Builder::new()
                .name("mxwaf-traffic".to_string())
                .spawn(run);
            if spawned.is_err() {
                crate::log::line(
                    crate::log::Level::Error,
                    "mxwaf: the traffic statistics reporter could not start; no summaries will be sent".to_string(),
                );
            }
        });
    }
}

/// One message waiting to go.
struct Waiting {
    kind: Kind,
    text: String,
    due: SystemTime,
    deadline: SystemTime,
}

/// Sends what is due, in order, and drops what is past its deadline.
/// Stops at the first receiver that is full, to try again later.
fn send_due(queue: &mut VecDeque<Waiting>, traffic: &Traffic, now: SystemTime) {
    while let Some(first) = queue.front_mut() {
        if first.deadline <= now {
            count(first.kind.label(), LATE, 1);
            queue.pop_front();
            continue;
        }
        if first.due > now {
            // Summaries are queued in time order, rates ahead of them.
            break;
        }
        let result = match &traffic.sink {
            Some(sink) => sink.write(&first.text),
            None => Err(Dropped::Unavailable),
        };
        match result {
            Ok(()) => {
                queue.pop_front();
            }
            Err(Dropped::WouldBlock) => {
                first.due = now + RETRY_AFTER;
                break;
            }
            Err(dropped) => {
                count(first.kind.label(), dropped.reason(), 1);
                queue.pop_front();
            }
        }
    }
}

/// Finished minutes and slots, each with its number.
type Finished = (Vec<(u64, Table)>, Vec<(u64, Rates)>);

/// What the workers finished before `now`, merged.
fn collect(now: SystemTime, routes_max: usize) -> Finished {
    let mut minutes: Vec<(u64, Table)> = Vec::new();
    let mut slots: Vec<(u64, Rates)> = Vec::new();
    let mut lost = 0;
    let mut folded = 0;
    for worker in super::workers() {
        let (taken, gone, rates) = {
            let mut worker = worker.lock().unwrap_or_else(PoisonError::into_inner);
            let (taken, gone) = worker.take_minutes(now);
            (taken, gone, worker.take_slots(now))
        };
        lost += gone;
        for (minute, table) in taken {
            match minutes.iter_mut().find(|(kept, _)| *kept == minute) {
                Some((_, kept)) => folded += kept.merge(table, routes_max),
                None => minutes.push((minute, table)),
            }
        }
        for (slot, rate) in rates {
            match slots.iter_mut().find(|(kept, _)| *kept == slot) {
                Some((_, kept)) => kept.merge(rate, routes_max),
                None => slots.push((slot, rate)),
            }
        }
    }
    count(Kind::Summary.label(), LATE, lost);
    count("", "folded", folded);
    minutes.sort_by_key(|(minute, _)| *minute);
    slots.sort_by_key(|(slot, _)| *slot);
    (minutes, slots)
}

/// A number from the instance id and the minute: where in the spread this
/// instance starts. Not for secrets.
fn start_offset(minute: u64) -> Duration {
    let seed = u64::from_str_radix(instance(), 16).unwrap_or(0)
        ^ minute.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mixed = (seed ^ (seed >> 31)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    Duration::from_millis((mixed >> 11) % (LATEST_START * 1000))
}

/// The summaries of `minutes`, spread over the sending window of the minute
/// that follows the last of them; a heartbeat under the gateway itself in
/// each minute that has none.
fn schedule_summaries(
    queue: &mut VecDeque<Waiting>,
    minutes: Vec<(u64, Table)>,
    now_minute: u64,
    part_bytes: usize,
) {
    let mut texts = Vec::new();
    for (minute, mut table) in minutes {
        table
            .routes
            .entry((String::new(), String::new()))
            .or_default();
        let mut routes: Vec<_> = table.routes.into_iter().collect();
        routes.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, stats) in routes {
            let rendered = message::summary(minute, instance(), &key, &stats, part_bytes);
            count(
                Kind::Summary.label(),
                Dropped::Oversize.reason(),
                rendered.oversize,
            );
            texts.extend(rendered.parts);
        }
    }
    let begin = UNIX_EPOCH + Duration::from_secs(now_minute * 60);
    let start = begin + start_offset(now_minute);
    let deadline = begin + Duration::from_secs(SPREAD);
    let window = deadline.duration_since(start).unwrap_or_default();
    let step = window / u32::try_from(texts.len().max(1)).unwrap_or(u32::MAX);
    for (index, text) in texts.into_iter().enumerate() {
        queue.push_back(Waiting {
            kind: Kind::Summary,
            text,
            due: start + step * u32::try_from(index).unwrap_or(u32::MAX),
            deadline,
        });
    }
}

fn run() {
    let mut queue: VecDeque<Waiting> = VecDeque::new();
    let seconds = |now: SystemTime| now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut last_minute = seconds(SystemTime::now()) / 60;
    loop {
        let traffic = CURRENT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let now = SystemTime::now();
        let Some(traffic) = traffic else {
            // Off: what waits is dropped as late, and what the workers hold
            // is taken so that it does not grow.
            for waiting in queue.drain(..) {
                count(waiting.kind.label(), LATE, 1);
            }
            let _ = collect(now, super::DEFAULT_ROUTES_MAX);
            last_minute = seconds(now) / 60;
            std::thread::sleep(LONGEST_SLEEP);
            continue;
        };
        let (minutes, slots) = collect(now, traffic.routes_max);
        let mut rates = VecDeque::new();
        for (slot, rate) in slots {
            let (texts, dropped) = message::rate(slot, instance(), &rate, traffic.part_bytes);
            count(Kind::Rate.label(), Dropped::Oversize.reason(), dropped);
            for text in texts {
                rates.push_back(Waiting {
                    kind: Kind::Rate,
                    text,
                    due: now,
                    deadline: now + RATE_DEADLINE,
                });
            }
        }
        let now_minute = seconds(now) / 60;
        if now_minute != last_minute || !minutes.is_empty() {
            // Every minute that passed has its heartbeat, traffic or none.
            let mut minutes = minutes;
            for minute in last_minute.max(now_minute.saturating_sub(3))..now_minute {
                if !minutes.iter().any(|(kept, _)| *kept == minute) {
                    minutes.push((minute, Table::default()));
                }
            }
            minutes.retain(|(minute, _)| *minute < now_minute);
            minutes.sort_by_key(|(minute, _)| *minute);
            schedule_summaries(&mut queue, minutes, now_minute, traffic.part_bytes);
            last_minute = now_minute;
        }
        // Rates first: they are due now and expire sooner.
        send_due(&mut rates, &traffic, now);
        for waiting in rates.into_iter().rev() {
            queue.push_front(waiting);
        }
        send_due(&mut queue, &traffic, SystemTime::now());
        let next = queue
            .front()
            .map_or(LONGEST_SLEEP, |first| {
                first
                    .due
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
            })
            .min(LONGEST_SLEEP)
            .max(Duration::from_millis(5));
        std::thread::sleep(next);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{sample, traffic};
    use super::super::{Outcome, Worker};
    use super::*;

    #[test]
    fn summaries_are_spread_over_the_first_45_seconds() {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        let minute = 29_883_375u64;
        let at = UNIX_EPOCH + Duration::from_secs(minute * 60);
        for name in ["a", "b", "c"] {
            worker.record(&traffic, &sample("shop", name), at);
        }
        let mut blocked = sample("shop", "a");
        blocked.outcome = Outcome::Blocked;
        worker.record(&traffic, &blocked, at);
        let (minutes, _) = worker.take_minutes(at + Duration::from_secs(60));
        let mut queue = VecDeque::new();
        schedule_summaries(&mut queue, minutes, minute + 1, 60_000);
        // Three routes and the gateway's heartbeat.
        assert_eq!(queue.len(), 4);
        let begin = UNIX_EPOCH + Duration::from_secs((minute + 1) * 60);
        let mut last = begin;
        for waiting in &queue {
            assert!(waiting.due >= last);
            last = waiting.due;
            assert_eq!(waiting.deadline, begin + Duration::from_secs(SPREAD));
            assert!(waiting.due < waiting.deadline);
        }
        assert!(queue[0].due < begin + Duration::from_secs(LATEST_START));
        assert!(queue[0].text.contains(r#""namespace":"","route":"""#));
    }

    #[test]
    fn nothing_to_send_to_is_unavailable_and_late_is_late() {
        let _counts = super::super::tests::counts_lock();
        let mut traffic = traffic(8);
        traffic.sink = None;
        let now = SystemTime::now();
        let mut queue = VecDeque::from([
            Waiting {
                kind: Kind::Rate,
                text: "{}".to_string(),
                due: now,
                deadline: now - Duration::from_secs(1),
            },
            Waiting {
                kind: Kind::Summary,
                text: "{}".to_string(),
                due: now,
                deadline: now + Duration::from_secs(1),
            },
            Waiting {
                kind: Kind::Summary,
                text: "{}".to_string(),
                due: now + Duration::from_secs(5),
                deadline: now + Duration::from_secs(9),
            },
        ]);
        send_due(&mut queue, &traffic, now);
        // The one not yet due waits.
        assert_eq!(queue.len(), 1);
        let counts = take_counts();
        assert!(counts.contains(&("rate", "late", 1)), "{counts:?}");
        assert!(
            counts.contains(&("summary", "unavailable", 1)),
            "{counts:?}"
        );
    }

    #[test]
    fn a_full_receiver_is_asked_again_and_counted_late_at_the_deadline() {
        let _counts = super::super::tests::counts_lock();
        let dir = std::env::temp_dir().join(format!("mxwaf-traffic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        }
        let path = dir.join("events.sock");
        let receiver = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        let mut traffic = traffic(8);
        traffic.sink = Some(
            crate::events::Sink::open(
                &format!("unix:{}", path.display()),
                crate::events::Detail::Ids,
            )
            .expect("sink"),
        );
        let now = SystemTime::now();
        let mut queue: VecDeque<Waiting> = (0..400)
            .map(|n| Waiting {
                kind: Kind::Summary,
                text: format!("{{\"n\":{n},\"pad\":\"{}\"}}", "x".repeat(1000)),
                due: now,
                deadline: now + Duration::from_secs(60),
            })
            .collect();
        send_due(&mut queue, &traffic, now);
        // The receiver reads nothing, so its queue fills and the rest waits.
        assert!(!queue.is_empty(), "the receiver's queue never filled");
        let waiting = queue.len();
        assert!(queue[0].due > now);
        let mut buffer = [0u8; 2048];
        let read = receiver.recv(&mut buffer).expect("one sent");
        assert!(buffer[..read].starts_with(b"{\"n\":0,"));
        // Past the deadline, what waits is dropped as late.
        let _ = take_counts();
        send_due(&mut queue, &traffic, now + Duration::from_secs(61));
        assert!(queue.is_empty());
        assert!(take_counts().contains(&("summary", "late", waiting as u64)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_start_is_within_the_first_15_seconds() {
        for minute in 0..1000 {
            assert!(start_offset(minute) < Duration::from_secs(LATEST_START));
        }
    }
}
