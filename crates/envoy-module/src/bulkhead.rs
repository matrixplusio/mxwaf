//! The bulkhead: how many requests a backend has been sent while their
//! bodies are still arriving, and how many of those come from one client
//! network. Each such request holds one of the backend's connections for as
//! long as its client takes to send: a few HTTP/2 connections carry hundreds
//! of streams, enough to take every connection the proxy may open to a
//! backend, and its other users then wait or are refused. Held to a share
//! of the connections, slow bodies always leave the rest to short requests,
//! and one network is held to a share of that.
//!
//! The control plane names each backend's cluster with its shares on the
//! routes that forward to it. Counts are per process, kept by cluster name:
//! no two backends ever share a count, whoever owns them. Client networks
//! share fixed buckets under a random key: two networks that land in one
//! bucket only hold each other to the one share.
//!
//! A count is given back exactly once, by dropping its [`Slot`]: when the
//! body has all arrived, or with the filter, which the proxy destroys on
//! every stream however it ends, a filter that panicked included.
//!
//! A place is held only at a pace: a body that comes slower than a minimum
//! rate loses it and its request (408), so that many networks cannot hold
//! the share for nothing. Under siege (three quarters held) there is no
//! grace and no trial, and networks cut lately, alone or many of one wider
//! range, get one place: holding the share then costs bandwidth, about the
//! share times the siege rate, not merely networks to reopen from. A stream that sends nothing gets no callback to be
//! judged on, so a thread of the module's own wakes each place's filter when
//! its check is due ([`Timer`]).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilterScheduler;

use mxwaf_engine::behavior::Network;

/// Most backends counted per process. Past it a new backend goes uncounted,
/// counted under `bulkhead-table-full`: never a backend refused for want of
/// a count, nor one counted with another's.
pub(crate) const MAX_BACKENDS: usize = 65_536;
/// Buckets client networks are counted in: 256 KiB.
const SOURCE_BUCKETS: usize = 65_536;
/// Longest cluster name taken.
const MAX_CLUSTER: usize = 512;

/// One `bulkhead` line: a backend's cluster and its two shares.
#[derive(Debug, Clone)]
pub(crate) struct Share {
    pub(crate) cluster: String,
    pub(crate) backend: u32,
    pub(crate) source: u32,
    /// The backend's count, once looked up: kept with the configuration, so
    /// that a request takes no lock to find it. Held, it also keeps the
    /// backend in the table for as long as a configuration names it.
    count: OnceLock<Arc<AtomicU32>>,
}

impl PartialEq for Share {
    fn eq(&self, other: &Self) -> bool {
        (&self.cluster, self.backend, self.source) == (&other.cluster, other.backend, other.source)
    }
}

impl Eq for Share {}

impl Share {
    fn count(&self) -> Option<Arc<AtomicU32>> {
        if let Some(count) = self.count.get() {
            return Some(Arc::clone(count));
        }
        // Not kept when the table is full: the next request looks again.
        let count = backend(&self.cluster)?;
        let _ = self.count.set(Arc::clone(&count));
        Some(count)
    }
}

impl Share {
    /// `bulkhead <cluster> <backend share> <source share>`.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let mut words = value.split_ascii_whitespace();
        let (Some(cluster), Some(backend), Some(source), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(format!(
                "`bulkhead` takes a cluster, a backend share and a source share, got `{value}`"
            ));
        };
        if cluster.len() > MAX_CLUSTER || !cluster.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("`bulkhead` cluster is printable ASCII, at most 512".to_string());
        }
        let number = |text: &str| text.parse::<u32>().ok().filter(|n| *n >= 1);
        let (Some(backend), Some(source)) = (number(backend), number(source)) else {
            return Err(format!(
                "`bulkhead` shares are positive whole numbers, got `{value}`"
            ));
        };
        if source > backend {
            return Err(format!(
                "`bulkhead` source share is over the backend's, got `{value}`"
            ));
        }
        Ok(Self {
            cluster: cluster.to_string(),
            backend,
            source,
            count: OnceLock::new(),
        })
    }
}

/// Why a request was not let on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The backend's share is used up.
    Backend,
    /// The client network's share of it is.
    Source,
}

impl Refused {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Backend => "bulkhead-backend-full",
            Self::Source => "bulkhead-source-full",
        }
    }
}

/// What acquiring came to.
#[derive(Debug)]
pub(crate) enum Acquired {
    Held(Slot),
    Refused(Refused),
    /// The backend table is full: let on, uncounted.
    Uncounted,
}

/// The pace a place is held at. Below it the request loses its place.
/// Ordinary use: a slow mobile upload still sends tens of KiB a second.
const GRACE: Duration = Duration::from_secs(10);
const RATE: u64 = 1024;
/// With the backend's share three quarters used, the share is under siege:
/// a tighter pace, and no grace beyond the first second, so that what holds
/// the share costs bandwidth, not merely networks to open places from: a
/// place that has not sent 16 KiB in its first second goes, whoever holds it.
const PRESSED_GRACE: Duration = Duration::from_secs(1);
const PRESSED_RATE: u64 = 16 * 1024;
/// How long a request over its network's share is let on for, and the rate
/// it must keep in that time to stay: an ordinary upload's, far above the
/// minimum.
const OVER_TRIAL: Duration = Duration::from_secs(1);
const OVER_RATE: u64 = 64 * 1024;
/// How often a held place is checked after its grace.
const WINDOW: Duration = Duration::from_secs(10);
/// A body let on while a copy of it is kept for a later rule, on a route
/// with no bulkhead: not paced (a long gRPC stream is not slow), but cut
/// after this long without a byte.
const IDLE: Duration = Duration::from_secs(60);

/// The share is under siege: three quarters of it held.
fn under_siege(held: u32, share: u32) -> bool {
    u64::from(held) * 4 >= u64::from(share) * 3
}

/// One request's place in its backend's and network's counts. Not `Clone`:
/// one place, given back once, when it is dropped.
#[derive(Debug)]
pub(crate) struct Slot {
    /// The backend's count and the network's bucket: none for a body only
    /// watched ([`Slot::watch`]), which holds no backend connection yet.
    backend: Option<Arc<AtomicU32>>,
    share: u32,
    source: Option<usize>,
    /// For a body collected first ([`Slot::collect`]): the network's bucket
    /// in the strike table, holding no place in its count, and the pool it
    /// is collected in with that pool's size, whose pressure sets its pace.
    mark: Option<usize>,
    pool: Option<(Arc<AtomicUsize>, usize)>,
    /// The network's share of the backend's ([`Share::source`]).
    source_share: u32,
    /// The wider range the network is in ([`coarse`]): its bucket in the
    /// range tables, whose holds count this place when it has a `source`.
    coarse: usize,
    /// Marks the network's entry in the strike table as its own: buckets are
    /// shared by hashing, and another backend's network must not be held to
    /// this one's strikes.
    fp: u16,
    /// The same for the wider range's entries in the range tables.
    range_fp: u16,
    /// Whether this place is counted in its range's holds (not when the
    /// range's bucket was another range's at the time).
    range_counted: bool,
    /// When the body's bytes were last counted from, and how many since.
    since: Instant,
    bytes: u64,
    /// Not yet past its first window, the grace.
    first: bool,
    /// Over its network's share, on trial ([`OVER_TRIAL`]).
    over: bool,
    /// Taken over its network's share (the trial passed): given back when
    /// the share comes under siege ([`Pace::Reclaim`]).
    beyond: bool,
    /// Watched for idleness only ([`Slot::idle`]).
    idle: bool,
    /// The timer entry that wakes this place's filter, once armed.
    timer: Option<u64>,
    /// The network under the process's own key, marked with the backend's
    /// when cut: the WAF's ceiling and the pool of bodies collected first
    /// are every tenant's, so a network cut on one backend is cut for them.
    budget: Option<Mark>,
}

/// What a check of a place's pace came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pace {
    /// On time; check again after this long.
    Again(Duration),
    /// Too slow: the place goes. `true` when the share was under siege.
    Cut(bool),
    /// Over its network's share and not fast enough in the trial: refused,
    /// as if over the share from the start.
    Refuse,
    /// Taken over its network's share before the share came under siege,
    /// the network still over it: given back, the request refused as over
    /// its share. Not a slow body: the network is not marked.
    Reclaim,
}

impl Slot {
    /// A body watched for its pace only: one held back before its request
    /// goes on (inspected, or collected first), which holds no connection to
    /// the backend and so no place in any count. Its pace is the ordinary
    /// one; too slow, it is answered 408 as a place would be.
    pub(crate) fn watch() -> Slot {
        Slot {
            backend: None,
            share: 0,
            source: None,
            mark: None,
            pool: None,
            source_share: 0,
            coarse: 0,
            fp: 0,
            range_fp: 0,
            range_counted: false,
            since: Instant::now(),
            bytes: 0,
            first: true,
            over: false,
            beyond: false,
            idle: false,
            timer: None,
            budget: None,
        }
    }

    /// A body held for inspection from no known address: at the pool's pace
    /// (the WAF's ceiling), with no network to mark.
    pub(crate) fn paced(pool: Arc<AtomicUsize>, max: usize) -> Slot {
        let mut slot = Slot::watch();
        slot.pool = Some((pool, max));
        slot
    }

    /// A body let on while its copy is kept for a later rule, on a route
    /// with no bulkhead: cut only after [`IDLE`] without a byte.
    pub(crate) fn idle() -> Slot {
        let mut slot = Slot::watch();
        slot.idle = true;
        slot
    }

    /// A body collected before its request goes on, in a pool of `pool`'s
    /// bytes: watched as [`Slot::watch`] is, but at the siege's pace while
    /// the pool is under siege (three quarters used), and a network cut is
    /// marked, as for a place: the pool is the backends' safeguard and must
    /// not be held for nothing either.
    pub(crate) fn collect(at: Located, pool: (Arc<AtomicUsize>, usize)) -> Slot {
        let mut slot = Slot::watch();
        slot.mark = Some(at.source);
        slot.budget = Some(at.budget);
        slot.pool = Some(pool);
        slot.coarse = at.range;
        slot.fp = at.fp;
        slot.range_fp = at.range_fp;
        slot
    }

    /// Whether this is a place in the counts, not a body only watched.
    pub(crate) fn placed(&self) -> bool {
        self.backend.is_some()
    }

    /// This place's share, or the pool it is collected in, is under siege.
    fn pressed(&self) -> bool {
        if let Some((pool, max)) = &self.pool {
            return pool_pressed(pool.load(Ordering::Acquire), *max);
        }
        self.backend
            .as_ref()
            .is_some_and(|b| under_siege(b.load(Ordering::Acquire), self.share))
    }

    /// Marks the place's network as cut for a slow body, and counts a newly
    /// cut network against the wider range it is in. A network cut again
    /// soon after waits longer before its next place under siege
    /// ([`cooldown`]). Nothing for a body only watched.
    pub(crate) fn strike(&self) {
        if let Some(source) = self.source.or(self.mark) {
            strike_mark(Mark {
                source,
                fp: self.fp,
                range: self.coarse,
                range_fp: self.range_fp,
            });
        }
        if let Some(budget) = self.budget {
            strike_mark(budget);
        }
    }

    /// Counts body bytes as they arrive.
    pub(crate) fn received(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes as u64);
    }

    /// The first check: after the grace, which is shorter under siege.
    pub(crate) fn first_check(&self) -> Duration {
        if self.idle {
            return IDLE;
        }
        if self.over {
            return OVER_TRIAL;
        }
        if self.pressed() {
            PRESSED_GRACE
        } else {
            GRACE
        }
    }

    /// Judges the pace since the last check, and starts the next window.
    /// The first window is the grace, later ones [`WINDOW`]; a wake-up that
    /// comes before its window is over judges nothing.
    pub(crate) fn check(&mut self, now: Instant) -> Pace {
        if self.idle {
            let elapsed = now.saturating_duration_since(self.since);
            if elapsed < IDLE {
                return Pace::Again(IDLE - elapsed);
            }
            if self.bytes == 0 {
                return Pace::Cut(false);
            }
            self.since = now;
            self.bytes = 0;
            return Pace::Again(IDLE);
        }
        if self.beyond && self.pressed() {
            if let Some(source) = self.source {
                if source_count(source, self.fp) > self.source_share {
                    return Pace::Reclaim;
                }
            }
        }
        if self.over {
            let elapsed = now.saturating_duration_since(self.since);
            if elapsed < OVER_TRIAL {
                return Pace::Again(OVER_TRIAL - elapsed);
            }
            let wanted = OVER_RATE.saturating_mul(elapsed.as_millis() as u64) / 1000;
            if self.bytes < wanted {
                return Pace::Refuse;
            }
            // Fast enough: a place like any other from here, its grace
            // counted from when it came; still beyond its network's share,
            // given back should the share come under siege.
            self.over = false;
            self.beyond = true;
        }
        let pressed = self.pressed();
        let (grace, rate) = if pressed {
            (PRESSED_GRACE, PRESSED_RATE)
        } else {
            (GRACE, RATE)
        };
        let window = if self.first { grace } else { WINDOW };
        let elapsed = now.saturating_duration_since(self.since);
        if elapsed < window {
            return Pace::Again(window - elapsed);
        }
        let wanted = rate.saturating_mul(elapsed.as_millis() as u64) / 1000;
        if self.bytes < wanted {
            return Pace::Cut(pressed);
        }
        self.since = now;
        self.bytes = 0;
        self.first = false;
        Pace::Again(WINDOW)
    }

    /// Too slow for the siege's pace over the part of the window gone so
    /// far, at least a second of it: for a body about to be given back
    /// early, whose window is not over, so that one too slow is cut (and its
    /// network marked) rather than only refused.
    pub(crate) fn slow_so_far(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.since);
        elapsed >= Duration::from_secs(1)
            && self.bytes < PRESSED_RATE.saturating_mul(elapsed.as_millis() as u64) / 1000
    }

    /// Hands the timer this place's wake-up, the first one included. A body
    /// held in a pool (the WAF's ceiling, the pool of bodies collected
    /// first) is woken at once too when the ceiling comes under siege
    /// ([`note_siege`]).
    pub(crate) fn arm(&mut self, scheduler: Box<dyn EnvoyHttpFilterScheduler>, after: Duration) {
        let id = TIMER_IDS.fetch_add(1, Ordering::Relaxed);
        timer().register(id, scheduler, Instant::now() + after, self.pool.is_some());
        self.timer = Some(id);
    }

    /// The next wake-up of an armed place.
    pub(crate) fn rearm(&self, after: Duration) {
        if let Some(id) = self.timer {
            timer().rearm(id, Instant::now() + after);
        }
    }

    /// The event id the timer commits this place's wake-up with.
    pub(crate) fn timer_id(&self) -> Option<u64> {
        self.timer
    }

    /// Moves the place's window back, as if `by` had passed.
    #[cfg(test)]
    pub(crate) fn age(&mut self, by: Duration) {
        self.since -= by;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // First, so that once the place is gone no wake-up for it can come:
        // the filter it belonged to may be going too.
        if let Some(id) = self.timer.take() {
            drop(timer().disarm(id));
        }
        // Never below zero, and never a panic in a drop.
        let down = |n: u32| n.checked_sub(1);
        if let Some(backend) = &self.backend {
            let _ = backend.try_update(Ordering::AcqRel, Ordering::Acquire, down);
        }
        if let Some(source) = self.source {
            source_down(source, self.fp);
        }
        if self.range_counted {
            let _ = range_strikes().3[self.coarse].try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |packed| (packed & 0xffff_ffff != 0).then(|| packed - 1),
            );
        }
    }
}

#[derive(Default)]
struct Backends {
    counts: HashMap<String, Arc<AtomicU32>>,
    swept: Option<Instant>,
}

impl Backends {
    /// Forgets every backend no place holds. A count is cloned only under
    /// the table's lock, and a place gives its count back before letting
    /// go of it: one held by the table alone is at zero, and no one can
    /// reach it again. What is left has a request in flight each, so
    /// backends renamed, removed or added over and over never fill the
    /// table; only as many live at once could.
    fn sweep(&mut self) {
        self.counts.retain(|_, count| Arc::strong_count(count) > 1);
    }
}

/// How often a full table may be swept: a sweep goes through all of it.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

fn backends() -> &'static Mutex<Backends> {
    static BACKENDS: OnceLock<Mutex<Backends>> = OnceLock::new();
    BACKENDS.get_or_init(Default::default)
}

/// How long, past its cooldown, a network cut for a slow body is held to one
/// place of that backend while its share is under siege.
const STRIKE: u64 = 60;
/// Under siege a network just cut gets no place for this long, doubled for
/// each cut that follows soon after, up to [`MAX_COOLDOWN_LEVEL`] doublings:
/// a place reopened at once would hold the share at no cost but the first
/// second of each.
const COOLDOWN: u64 = 10;
const MAX_COOLDOWN_LEVEL: u64 = 4;
const STRIKE_LEVEL_BITS: u32 = 8;
const STRIKE_FP_BITS: u32 = 16;

fn cooldown(level: u64) -> u64 {
    COOLDOWN << level.min(MAX_COOLDOWN_LEVEL)
}

/// A strike: its second, the network's fingerprint, its level.
fn pack_strike(at: u64, fp: u16, level: u64) -> u64 {
    (at << (STRIKE_FP_BITS + STRIKE_LEVEL_BITS)) | (u64::from(fp) << STRIKE_LEVEL_BITS) | level
}

fn unpack_strike(packed: u64) -> (u64, u16, u64) {
    (
        packed >> (STRIKE_FP_BITS + STRIKE_LEVEL_BITS),
        (packed >> STRIKE_LEVEL_BITS) as u16,
        packed & ((1 << STRIKE_LEVEL_BITS) - 1),
    )
}

/// Per source bucket, the second its last place was cut for a slow body
/// (upper bits) and how many cuts came close on each other's heels (lower).
fn strikes() -> &'static [AtomicU64] {
    static STRIKES: OnceLock<Box<[AtomicU64]>> = OnceLock::new();
    STRIKES.get_or_init(|| (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect())
}

/// Whether a network was cut for a slow body lately: within its cooldown
/// and [`STRIKE`] past it.
fn struck(source: usize, fp: u16) -> bool {
    struck_at(strikes()[source].load(Ordering::Acquire), fp, second())
}

fn struck_at(packed: u64, fp: u16, now: u64) -> bool {
    let (at, mark, level) = unpack_strike(packed);
    at != 0 && mark == fp && now.saturating_sub(at) < cooldown(level) + STRIKE
}

/// Whether a network cut for a slow body is still in its cooldown.
fn cooling(source: usize, fp: u16) -> bool {
    cooling_at(strikes()[source].load(Ordering::Acquire), fp, second())
}

fn cooling_at(packed: u64, fp: u16, now: u64) -> bool {
    let (at, mark, level) = unpack_strike(packed);
    at != 0 && mark == fp && now.saturating_sub(at) < cooldown(level)
}

/// Networks of one wider range (IPv4 /16, IPv6 /32) cut within [`STRIKE`]
/// past which the whole range counts as cut: a /16 holds 256 /24s and a /32
/// 65536 /48s, so cutting networks one by one would leave rotating through
/// them free.
const RANGE_STRIKES: u64 = 4;

/// Per range bucket: the seconds its last [`RANGE_STRIKES`] networks were
/// cut, 16 bits each, newest lowest (a window that slides, so no boundary
/// splits a run of cuts); the second until which the range counts as cut
/// ([`STRIKE`] past the cut that made it) with the range's fingerprint; and
/// the places its networks hold with the fingerprint of the range counted
/// (upper 32 bits). Buckets are shared by hashing: an entry is a range's
/// only when its fingerprint is.
type RangeTables = (
    RandomState,
    Box<[AtomicU64]>,
    Box<[AtomicU64]>,
    Box<[AtomicU64]>,
);

fn range_strikes() -> &'static RangeTables {
    static RANGES: OnceLock<RangeTables> = OnceLock::new();
    RANGES.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

/// Per range bucket, the full second of its last cut and the range's
/// fingerprint (the ring's 16-bit seconds wrap in about 18 hours, so a ring
/// last cut longer ago than [`STRIKE`], or another range's, starts afresh).
fn range_last_cut() -> &'static [AtomicU64] {
    static LAST: OnceLock<Box<[AtomicU64]>> = OnceLock::new();
    LAST.get_or_init(|| (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect())
}

/// A second and a fingerprint in one word.
fn pack_at(at: u64, fp: u16) -> u64 {
    (at << 16) | u64::from(fp)
}

fn unpack_at(packed: u64) -> (u64, u16) {
    (packed >> 16, packed as u16)
}

/// Cuts of ranges are rare: one lock, striped, keeps a range's ring, last
/// cut and until together.
fn range_lock(range: usize) -> std::sync::MutexGuard<'static, ()> {
    static LOCKS: OnceLock<Box<[Mutex<()>]>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| (0..64).map(|_| Mutex::new(())).collect());
    locks[range % locks.len()]
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// A second as the ring holds it: never zero, which marks an empty entry.
fn ring_second(now: u64) -> u64 {
    now % 0xffff + 1
}

/// How long ago a second the ring holds was, from `now`'s.
fn ring_age(now: u64, then: u64) -> u64 {
    (ring_second(now) + 0xffff - then) % 0xffff
}

const _: () = assert!(RANGE_STRIKES * 16 <= 64);

/// The ring with a cut at `now` pushed on. A run of cuts ended
/// [`STRIKE`] or more ago is forgotten first, so what is left lies within
/// one recent stretch and its 16-bit seconds compare.
fn push_cut(ring: u64, now: u64) -> u64 {
    let newest = ring & 0xffff;
    let ring = if newest == 0 || ring_age(now, newest) >= STRIKE {
        0
    } else {
        ring
    };
    (ring << 16) | ring_second(now)
}

fn strike_range(range: usize, fp: u16, now: u64) {
    let (_, rings, until, _) = range_strikes();
    let _held = range_lock(range);
    let (last, last_fp) = unpack_at(range_last_cut()[range].load(Ordering::Acquire));
    let stale = last == 0 || last_fp != fp || now.saturating_sub(last) >= STRIKE;
    let ring = push_cut(
        if stale {
            0
        } else {
            rings[range].load(Ordering::Acquire)
        },
        now,
    );
    rings[range].store(ring, Ordering::Release);
    range_last_cut()[range].store(pack_at(now, fp), Ordering::Release);
    // The last RANGE_STRIKES cuts within STRIKE: the range counts as cut
    // for STRIKE from this one.
    let oldest = (ring >> (16 * (RANGE_STRIKES - 1))) & 0xffff;
    if oldest != 0 && ring_age(now, oldest) < STRIKE {
        let (until_at, until_fp) = unpack_at(until[range].load(Ordering::Acquire));
        if until_fp != fp || until_at < now + STRIKE {
            until[range].store(pack_at(now + STRIKE, fp), Ordering::Release);
        }
    }
}

/// Whether enough networks of a range were cut lately for all of it to be.
fn range_struck(range: usize, fp: u16) -> bool {
    let (until, until_fp) = unpack_at(range_strikes().2[range].load(Ordering::Acquire));
    until_fp == fp && second() < until
}

/// The wider range an address is in, IPv4 /16 and IPv6 /32, unwrapped as
/// the behaviour layer's networks are (an IPv4 client mapped into IPv6, or
/// behind NAT64's well-known prefix, is that IPv4 client).
fn coarse(address: IpAddr) -> IpAddr {
    prefix(address, 16, 32)
}

/// The network a client's bodies count under in the WAF's ceiling: an IPv4
/// /24 as elsewhere, but an IPv6 /44, not a /48: one site's allocation is
/// commonly a /48 and an attacker's a /44 or wider, so that sixteen of them
/// would take sixteen shares.
fn budget_network(address: IpAddr) -> IpAddr {
    prefix(address, 24, 44)
}

/// `address` cut to its first `v4` bits, or `v6` bits for an IPv6 address
/// not mapping an IPv4 one (mapped and NAT64 addresses are taken as IPv4).
fn prefix(address: IpAddr, v4: u32, v6: u32) -> IpAddr {
    let cut4 = |a: Ipv4Addr| IpAddr::V4(Ipv4Addr::from(u32::from(a) & (u32::MAX << (32 - v4))));
    match address {
        IpAddr::V4(a) => cut4(a),
        IpAddr::V6(a) => {
            let bits = u128::from(a);
            if let Some(m) = a.to_ipv4_mapped() {
                cut4(m)
            } else if bits >> 32 == 0x0064_ff9b_0000_0000_0000_0000 {
                cut4(Ipv4Addr::from(bits as u32))
            } else {
                IpAddr::V6(Ipv6Addr::from(bits & (u128::MAX << (128 - v6))))
            }
        }
    }
}

/// Places each network holds of a backend, by bucket, with the network's
/// fingerprint (upper 32 bits): a bucket another network holds counts and
/// limits none of this one's places.
fn sources() -> &'static (RandomState, Box<[AtomicU64]>) {
    static SOURCES: OnceLock<(RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    // RandomState is seeded from the system: no client can aim for the
    // bucket of another.
    SOURCES.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

/// What taking a network's place in its bucket came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceTake {
    Taken,
    /// At its limit: nothing counted.
    Over,
    /// The bucket is another network's: nothing counted, nothing limited.
    Foreign,
}

fn unpack_source(packed: u64) -> (u16, u32) {
    ((packed >> 32) as u16, packed as u32)
}

fn pack_source(fp: u16, n: u32) -> u64 {
    if n == 0 {
        0
    } else {
        (u64::from(fp) << 32) | u64::from(n)
    }
}

/// Takes a place in `source` under `limit` (none for `u32::MAX` but the
/// bucket's owner).
fn source_take(source: usize, fp: u16, limit: u32) -> SourceTake {
    let mut out = SourceTake::Taken;
    let _ = sources().1[source].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
        let (holder, n) = unpack_source(packed);
        if n != 0 && holder != fp {
            out = SourceTake::Foreign;
            return None;
        }
        if n >= limit {
            out = SourceTake::Over;
            return None;
        }
        out = SourceTake::Taken;
        Some(pack_source(fp, n + 1))
    });
    out
}

/// The places a network holds in its bucket: none when it is another's.
fn source_count(source: usize, fp: u16) -> u32 {
    let (holder, n) = unpack_source(sources().1[source].load(Ordering::Acquire));
    if holder == fp {
        n
    } else {
        0
    }
}

/// Gives a network's place back, never below zero, never another's.
fn source_down(source: usize, fp: u16) {
    let _ = sources().1[source].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
        let (holder, n) = unpack_source(packed);
        (holder == fp && n != 0).then(|| pack_source(fp, n - 1))
    });
}

fn backend(cluster: &str) -> Option<Arc<AtomicU32>> {
    let mut table = backends().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(count) = table.counts.get(cluster) {
        return Some(Arc::clone(count));
    }
    if table.counts.len() >= MAX_BACKENDS {
        let now = Instant::now();
        if table
            .swept
            .is_none_or(|at| now.duration_since(at) >= SWEEP_EVERY)
        {
            table.swept = Some(now);
            table.sweep();
        }
        if table.counts.len() >= MAX_BACKENDS {
            return None;
        }
    }
    let count = Arc::new(AtomicU32::new(0));
    table.counts.insert(cluster.to_string(), Arc::clone(&count));
    Some(count)
}

/// Takes one under `limit`, or none.
fn take(count: &AtomicU32, limit: u32) -> bool {
    count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < limit).then_some(n + 1)
        })
        .is_ok()
}

/// A place for a request about to be sent to `share`'s backend with its
/// body still to come, from `client`.
/// Marks a network as cut at `at`, and counts a newly cut network against
/// the wider range it is in. A network cut again soon after waits longer
/// before its next place under siege ([`cooldown`]).
fn strike_mark(at: Mark) {
    let now = second();
    let fp = at.fp;
    let before = strikes()[at.source]
        .try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
            let (at, mark, level) = unpack_strike(packed);
            let level =
                if at != 0 && mark == fp && now.saturating_sub(at) < cooldown(level) + STRIKE {
                    (level + 1).min(MAX_COOLDOWN_LEVEL)
                } else {
                    0
                };
            Some(pack_strike(now, fp, level))
        })
        .unwrap_or_else(|packed| packed);
    // Newly cut, by what the update replaced: of cuts of one network at
    // once, only one finds it not cut before, and the range counts the
    // network once.
    if !struck_at(before, fp, now) {
        strike_range(at.range, at.range_fp, now);
    }
}

/// Where a client's network and wider range fall in the tables, for one
/// backend, and (`budget`) under the process's own key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Located {
    source: usize,
    fp: u16,
    range: usize,
    range_fp: u16,
    budget: Mark,
}

/// A network's entries in the strike tables under one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Mark {
    source: usize,
    fp: u16,
    range: usize,
    range_fp: u16,
}

impl Mark {
    fn cooling(self) -> bool {
        cooling(self.source, self.fp)
    }

    fn struck(self) -> bool {
        struck(self.source, self.fp) || range_struck(self.range, self.range_fp)
    }

    fn range_struck(self) -> bool {
        range_struck(self.range, self.range_fp)
    }
}

/// The key strikes are kept under for the WAF's ceiling and the pool of
/// bodies collected first, apart from every backend's (a cluster or route
/// name never starts with a NUL).
const BUDGET_KEY: &str = "\0budget";

/// Where capacity guards count a stream with no client address (a Unix
/// socket, an internal listener): one network for all of them, not none.
pub(crate) const NO_ADDRESS: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

fn mark_of<N: Hash>(cluster: &str, network: &N, client: IpAddr) -> Mark {
    let (key, buckets) = sources();
    let mut hasher = key.build_hasher();
    cluster.hash(&mut hasher);
    network.hash(&mut hasher);
    let hash = hasher.finish();
    let (range_key, ranges, _, _) = range_strikes();
    let mut hasher = range_key.build_hasher();
    cluster.hash(&mut hasher);
    coarse(client).hash(&mut hasher);
    let range_hash = hasher.finish();
    let range_fp = (range_hash >> 48) as u16;
    // Two buckets a range may take, so that a range finding its first taken
    // by another's still has one of its own: the one it holds already, or a
    // free one, or (both another's) the first, shared as before.
    let n = ranges.len() as u64;
    let first = (range_hash % n) as usize;
    let second_bucket = (range_hash
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .rotate_left(29)
        % n) as usize;
    let range = pick_range([first, second_bucket], range_fp, second());
    Mark {
        source: (hash % buckets.len() as u64) as usize,
        fp: (hash >> 48) as u16,
        range,
        range_fp,
    }
}

fn locate(cluster: &str, network: &Network, client: IpAddr) -> Located {
    let own = mark_of(cluster, network, client);
    Located {
        source: own.source,
        fp: own.fp,
        range: own.range,
        range_fp: own.range_fp,
        // By the network the ceiling counts in (an IPv6 /44): a network
        // cooling down cannot shed it by moving to another /48 of the /44.
        budget: mark_of(BUDGET_KEY, &budget_network(client), client),
    }
}

/// Of a range's two buckets: the one it holds, or a free one, or the first.
fn pick_range(buckets: [usize; 2], fp: u16, now: u64) -> usize {
    buckets
        .into_iter()
        .find(|b| range_held_by(*b, fp, now))
        .or_else(|| buckets.into_iter().find(|b| range_free(*b, now)))
        .unwrap_or(buckets[0])
}

/// A range bucket's live entries: its last cut within [`STRIKE`], the range
/// counted as cut, and places held. `Some(fp)` of whoever has any.
fn range_live(bucket: usize, now: u64) -> (Option<u16>, Option<u16>, Option<u16>) {
    let (_, _, until, holds) = range_strikes();
    let (last, last_fp) = unpack_at(range_last_cut()[bucket].load(Ordering::Acquire));
    let (until_at, until_fp) = unpack_at(until[bucket].load(Ordering::Acquire));
    let packed = holds[bucket].load(Ordering::Acquire);
    (
        (last != 0 && now.saturating_sub(last) < STRIKE).then_some(last_fp),
        (now < until_at).then_some(until_fp),
        (packed & 0xffff_ffff != 0).then_some((packed >> 32) as u16),
    )
}

fn range_held_by(bucket: usize, fp: u16, now: u64) -> bool {
    let (cut, until, holds) = range_live(bucket, now);
    [cut, until, holds].contains(&Some(fp))
}

fn range_free(bucket: usize, now: u64) -> bool {
    range_live(bucket, now) == (None, None, None)
}

/// The pool of bodies collected first is under siege: three quarters used.
fn pool_pressed(used: usize, max: usize) -> bool {
    (used as u128) * 4 >= (max as u128) * 3
}

/// Each network's share of the pool of bodies collected first: a 64th, and
/// two of the largest such bodies at least. One network (an IPv4 /24, an
/// IPv6 /48) must not fill the pool for every tenant's routes.
pub(crate) fn pool_share(max: usize, body: usize) -> usize {
    (max / 64).max(2 * body)
}

/// Bytes each network has collected first, by bucket under a random key,
/// with the network's fingerprint (upper 16 bits): a bucket another network
/// holds takes none of this one's, which then goes to the bulkhead as with
/// its share used.
fn collected() -> &'static (RandomState, Box<[AtomicU64]>) {
    static COLLECTED: OnceLock<(RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    COLLECTED.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

const COLLECTED_BYTES: u64 = (1 << 48) - 1;

/// A network's bytes in the pool of bodies collected first, given back once
/// when dropped.
#[derive(Debug)]
pub(crate) struct NetworkHold {
    bucket: usize,
    fp: u16,
    bytes: u64,
}

impl Drop for NetworkHold {
    fn drop(&mut self) {
        let (fp, bytes) = (u64::from(self.fp), self.bytes);
        let _ =
            collected().1[self.bucket].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
                if packed >> 48 != fp {
                    return None;
                }
                let left = (packed & COLLECTED_BYTES).saturating_sub(bytes);
                Some(if left == 0 { 0 } else { (fp << 48) | left })
            });
    }
}

/// Copies of bodies kept after their request was let on, for a rule of a
/// later phase that reads the body: bytes across the process, held to a
/// pool of their own (a quarter of the WAF's ceiling, on top of it), so
/// that copies waiting for a slow backend do not leave the ceiling full for
/// bodies still to be inspected.
pub(crate) fn kept_pool() -> &'static Arc<AtomicUsize> {
    static KEPT: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    KEPT.get_or_init(|| Arc::new(AtomicUsize::new(0)))
}

/// Each network's share of the pool of kept copies: a 64th, and 2 MiB at
/// least. A fixed amount, not one from the route: a tenant's inspection
/// limit must not raise what its clients may keep of a pool every tenant
/// shares.
pub(crate) fn kept_share(max: usize) -> usize {
    (max / 64).max(2 << 20)
}

/// Bytes each network keeps in the pool, by bucket under a random key, with
/// the network's fingerprint (upper 16 bits); a network takes one of two
/// buckets, so that one whose first is another's still counts.
fn kept_table() -> &'static (RandomState, Box<[AtomicU64]>) {
    static KEPT: OnceLock<(RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    KEPT.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

/// A kept copy's bytes in the pool and its network's share, given back once
/// when dropped.
#[derive(Debug)]
pub(crate) struct KeptHold {
    bucket: usize,
    fp: u16,
    pub(crate) bytes: u64,
}

impl Drop for KeptHold {
    fn drop(&mut self) {
        let (fp, bytes) = (u64::from(self.fp), self.bytes);
        let _ = kept_table().1[self.bucket].try_update(Ordering::AcqRel, Ordering::Acquire, |p| {
            if p >> 48 != fp {
                return None;
            }
            let left = (p & COLLECTED_BYTES).saturating_sub(bytes);
            Some(if left == 0 { 0 } else { (fp << 48) | left })
        });
        let _ = kept_pool().try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            Some(n.saturating_sub(self.bytes as usize))
        });
    }
}

/// Takes `bytes` of the pool of kept copies (of `max` bytes) for a copy from
/// `client`'s network: refused, nothing taken, when the pool or the
/// network's share would be over, or both of the network's buckets are other
/// networks'. Done or not, a copy counts whole: one kept while its body is
/// still coming is no cheaper than one whose body is all in.
pub(crate) fn keep(client: IpAddr, bytes: usize, max: usize) -> Result<KeptHold, ()> {
    kept_pool()
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            n.checked_add(bytes).filter(|after| *after <= max)
        })
        .map_err(|_| ())?;
    let (key, buckets) = kept_table();
    let hash = key.hash_one(budget_network(client));
    let fp = (hash >> 48) as u16;
    let n = buckets.len() as u64;
    let pair = [
        (hash % n) as usize,
        (hash.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29) % n) as usize,
    ];
    let limit = (kept_share(max) as u64).min(COLLECTED_BYTES);
    let wanted = bytes as u64;
    // The bucket the network holds already, or else a free one.
    let held = |packed: u64| packed & COLLECTED_BYTES != 0 && (packed >> 48) as u16 == fp;
    let order = if held(buckets[pair[1]].load(Ordering::Acquire)) {
        [pair[1], pair[0]]
    } else {
        pair
    };
    for bucket in order {
        let mut foreign = false;
        let taken = buckets[bucket].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
            let have = packed & COLLECTED_BYTES;
            foreign = have != 0 && (packed >> 48) as u16 != fp;
            if foreign {
                return None;
            }
            let after = have.checked_add(wanted).filter(|a| *a <= limit)?;
            Some((u64::from(fp) << 48) | after)
        });
        if taken.is_ok() {
            return Ok(KeptHold {
                bucket,
                fp,
                bytes: wanted,
            });
        }
        if !foreign {
            // Its own bucket, and its share used.
            break;
        }
    }
    let _ = kept_pool().try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        Some(n.saturating_sub(bytes))
    });
    Err(())
}

/// Why a body was not collected first: it goes on to the bulkhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotCollected {
    /// Its network's share of the pool is used (or its bucket another's).
    Network,
    /// Its network was cut lately and the pool is under siege.
    Struck,
}

/// Takes `bytes` of a network's share of the pool of bodies collected first
/// (`used` of `max` used before this one), for a request to `share`'s
/// backend from `client`. Under the pool's siege a network cut lately for a
/// slow body collects nothing: it goes to the bulkhead, where its strikes
/// hold it.
pub(crate) fn collect(
    share: &Share,
    client: IpAddr,
    bytes: usize,
    used: usize,
    max: usize,
    body: usize,
) -> Result<(Located, NetworkHold), NotCollected> {
    let network = Network::of(client);
    let at = locate(&share.cluster, &network, client);
    if pool_pressed(used, max)
        && (struck(at.source, at.fp) || range_struck(at.range, at.range_fp) || at.budget.struck())
    {
        return Err(NotCollected::Struck);
    }
    let (key, buckets) = collected();
    let hash = key.hash_one(network);
    let bucket = (hash % buckets.len() as u64) as usize;
    let fp = (hash >> 48) as u16;
    let limit = pool_share(max, body) as u64;
    let bytes = bytes as u64;
    buckets[bucket]
        .try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
            let held = packed & COLLECTED_BYTES;
            if held != 0 && (packed >> 48) as u16 != fp {
                return None;
            }
            let after = held
                .checked_add(bytes)
                .filter(|n| *n <= limit.min(COLLECTED_BYTES))?;
            Some((u64::from(fp) << 48) | after)
        })
        .map_err(|_| NotCollected::Network)?;
    Ok((at, NetworkHold { bucket, fp, bytes }))
}

/// Where a client is in the strike tables for the backend `cluster`, for a
/// body held for inspection (see [`Slot::collect`]).
pub(crate) fn locate_client(cluster: &str, client: IpAddr) -> Located {
    locate(cluster, &Network::of(client), client)
}

/// Whether the WAF's request-body ceiling is under siege: `used` of `max`,
/// three quarters or more.
pub(crate) fn budget_pressed(used: usize, max: usize) -> bool {
    pool_pressed(used, max)
}

/// Each network's share of the WAF's request-body ceiling under siege: a
/// 64th, and 256 KiB at least.
pub(crate) fn budget_share(max: usize) -> usize {
    (max / 64).max(256 * 1024)
}

/// What one network may hold of the ceiling when it is not under siege: an
/// eighth. Without it one network could hold up to the siege's threshold
/// before the siege, and a few more fill the rest before it is given back.
/// A network's one body may go past it (an upload as large as the route
/// inspects is not refused for itself); a second may not.
pub(crate) fn budget_calm_cap(max: usize) -> usize {
    (max / 8).max(budget_share(max))
}

/// The second held bodies were last woken for a siege.
static LAST_WAKE: AtomicU64 = AtomicU64::new(0);

/// How long after the ceiling was last under siege bodies over their
/// network's share are still given back: so that giving back the first few
/// (which ends the siege) does not stop the rest of an oversized network's.
const RECLAIM_FOR: u64 = 10;

/// Tells the timer the ceiling is under siege: every held body is woken at
/// once, at most once a second, to give back what its network holds over
/// its share, rather than at its own next check, which may be 10 seconds
/// away while the ceiling is full.
pub(crate) fn note_siege(last: &AtomicU64, pressed: bool) {
    if !pressed {
        return;
    }
    let now = second();
    last.store(now, Ordering::Release);
    if LAST_WAKE.swap(now, Ordering::AcqRel) != now {
        timer().wake_held();
    }
}

/// Whether the ceiling was under siege within the last [`RECLAIM_FOR`]
/// seconds.
pub(crate) fn siege_recent(last: &AtomicU64) -> bool {
    let at = last.load(Ordering::Acquire);
    at != 0 && second().saturating_sub(at) <= RECLAIM_FOR
}

/// Per network bucket, under a random key: the network's fingerprint (upper
/// 16 bits), the bodies it holds for inspection (12 bits) and their bytes in
/// the WAF's ceiling (36 bits).
fn budgets() -> &'static (RandomState, Box<[AtomicU64]>) {
    static BUDGETS: OnceLock<(RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    BUDGETS.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

const BUDGET_BYTES: u64 = (1 << 36) - 1;
const BUDGET_COUNT: u64 = (1 << 12) - 1;

fn unpack_budget(packed: u64) -> (u16, u64, u64) {
    (
        (packed >> 48) as u16,
        (packed >> 36) & BUDGET_COUNT,
        packed & BUDGET_BYTES,
    )
}

fn pack_budget(fp: u16, count: u64, bytes: u64) -> u64 {
    if count == 0 && bytes == 0 {
        return 0;
    }
    (u64::from(fp) << 48) | (count << 36) | bytes
}

/// One held body's part in its network's share of the WAF's ceiling: what it
/// counts there is given back when it is dropped, or as the flow lets bytes
/// go. A bucket another network holds counts and limits none of this one's.
#[derive(Debug)]
pub(crate) struct NetworkBudget {
    client: IpAddr,
    bucket: usize,
    fp: u16,
    /// Where it stands in the strike tables, cut lately or not.
    at: Option<Located>,
    bytes: u64,
    /// Counted in the bucket's bodies (once it held its first bytes there).
    admitted: bool,
    /// Its bucket was another network's when it came: not counted.
    uncounted: bool,
    /// The same bytes in its wider range's (IPv4 /16, IPv6 /32): under the
    /// siege a range many networks of which were cut holds one network's
    /// share in all, as in the bulkhead.
    range_bucket: usize,
    range_fp: u16,
    range_bytes: u64,
    range_uncounted: bool,
    /// The last charge was refused for the count of its network's bodies,
    /// full, not for their bytes.
    count_full: bool,
}

/// Bytes each wider range holds of the WAF's ceiling, by bucket under a
/// random key, with the range's fingerprint (upper 16 bits).
fn range_budgets() -> &'static (RandomState, Box<[AtomicU64]>) {
    static RANGES: OnceLock<(RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    RANGES.get_or_init(|| {
        (
            RandomState::new(),
            (0..SOURCE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        )
    })
}

const RANGE_BUDGET_BYTES: u64 = (1 << 48) - 1;

impl NetworkBudget {
    pub(crate) fn new(client: IpAddr, at: Option<Located>) -> Self {
        let (key, buckets) = budgets();
        let hash = key.hash_one(budget_network(client));
        let (range_key, ranges) = range_budgets();
        let range_hash = range_key.hash_one(coarse(client));
        Self {
            client,
            bucket: (hash % buckets.len() as u64) as usize,
            fp: (hash >> 48) as u16,
            at,
            bytes: 0,
            admitted: false,
            uncounted: false,
            range_bucket: (range_hash % ranges.len() as u64) as usize,
            range_fp: (range_hash >> 48) as u16,
            range_bytes: 0,
            range_uncounted: false,
            count_full: false,
        }
    }

    /// Counts `bytes` in the wider range, held to `share` when `capped`.
    fn range_charge(&mut self, bytes: u64, capped: bool, share: u64) -> bool {
        if self.range_uncounted {
            return true;
        }
        let fp = self.range_fp;
        let mut foreign = false;
        let result = range_budgets().1[self.range_bucket].try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |packed| {
                let (holder, held) = ((packed >> 48) as u16, packed & RANGE_BUDGET_BYTES);
                foreign = false;
                if held != 0 && holder != fp {
                    foreign = true;
                    return None;
                }
                let after = held
                    .checked_add(bytes)
                    .filter(|n| *n <= RANGE_BUDGET_BYTES)?;
                if capped && after > share {
                    return None;
                }
                Some((u64::from(fp) << 48) | after)
            },
        );
        if foreign {
            self.range_uncounted = true;
            return true;
        }
        if result.is_err() {
            return false;
        }
        self.range_bytes += bytes;
        true
    }

    fn range_release(&mut self, bytes: u64) {
        let bytes = bytes.min(self.range_bytes);
        if bytes == 0 || self.range_uncounted {
            return;
        }
        self.range_bytes -= bytes;
        let fp = self.range_fp;
        let _ = range_budgets().1[self.range_bucket].try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |packed| {
                let (holder, held) = ((packed >> 48) as u16, packed & RANGE_BUDGET_BYTES);
                if holder != fp {
                    return None;
                }
                let left = held.saturating_sub(bytes);
                Some(if left == 0 {
                    0
                } else {
                    (u64::from(fp) << 48) | left
                })
            },
        );
    }

    /// Counts `bytes` more for this body. Under the ceiling's siege a network
    /// cooling down after a cut takes none, one cut lately no second body,
    /// and none takes more than `share`; with no siege none takes more than
    /// `cap` once it holds another body besides this one: `false` then,
    /// nothing counted.
    pub(crate) fn charge_capped(&mut self, bytes: u64, siege: bool, share: u64, cap: u64) -> bool {
        // Nothing to count and no siege: nothing to judge. Under the siege a
        // request with no room left is still held to its network's standing,
        // or a network cooling down or over its share would be let through
        // uninspected when the ceiling is full.
        if bytes == 0 && !siege {
            return true;
        }
        // Its standing under the process's key: a network cooling down after
        // a cut on one tenant's backend is cooling for the ceiling too.
        let budget = self.at.map(|at| at.budget);
        let (cooling, struck) = budget.map_or((false, false), |at| (at.cooling(), at.struck()));
        if siege && cooling {
            return false;
        }
        let (fp, admitted) = (self.fp, self.admitted);
        let mut uncounted = false;
        let mut count_full = false;
        // A bucket another network holds counts none of this one's bytes,
        // but its standing and its wider range still hold it (below): one
        // that happens on a taken bucket is not let off the siege's rules.
        let result = if self.uncounted {
            Ok(0)
        } else {
            budgets().1[self.bucket].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
                let (holder, count, held) = unpack_budget(packed);
                uncounted = false;
                if (count != 0 || held != 0) && holder != fp {
                    uncounted = true;
                    return None;
                }
                if siege && struck && !admitted && count >= 1 {
                    return None;
                }
                let after = held.checked_add(bytes).filter(|n| *n <= BUDGET_BYTES)?;
                if siege && after > share {
                    return None;
                }
                // Its other bodies than this one: a network's only body may
                // grow past the cap, a second one may not take it there.
                let others = count.saturating_sub(u64::from(admitted));
                if !siege && after > cap && others > 0 {
                    return None;
                }
                count_full = false;
                let count = if admitted || bytes == 0 {
                    count
                } else if count >= BUDGET_COUNT {
                    count_full = true;
                    // The count is full: refused, never let past it. A count
                    // that stopped going up while bodies still ended would
                    // reach zero with bodies still held, and the network's
                    // next ones would pass as its only one (the calm cap,
                    // one body when struck).
                    return None;
                } else {
                    count + 1
                };
                Some(pack_budget(fp, count, after))
            })
        };
        self.count_full = count_full && result.is_err();
        if uncounted {
            self.uncounted = true;
            // On another's bucket a network cut lately has no count to hold
            // it to one body: under the siege it takes none.
            if siege && struck {
                return false;
            }
        } else if result.is_err() {
            return false;
        } else if !self.uncounted {
            self.bytes += bytes;
            self.admitted = self.admitted || bytes > 0;
        } else if siege && struck {
            return false;
        }
        // Then the wider range: under the siege one many networks of which
        // were cut holds one network's share in all.
        let range_struck = budget.is_some_and(Mark::range_struck);
        if !self.range_charge(bytes, siege && range_struck, share) {
            // The range took none of it: only the network's part goes back.
            if admitted || self.uncounted || bytes == 0 {
                self.release_network(bytes);
            } else {
                self.release_all();
            }
            return false;
        }
        true
    }

    /// Gives back `bytes` of what this body counts.
    pub(crate) fn release(&mut self, bytes: u64) {
        self.range_release(bytes);
        self.release_network(bytes);
    }

    /// The network's part of `release`, the wider range's left alone.
    fn release_network(&mut self, bytes: u64) {
        let bytes = bytes.min(self.bytes);
        if bytes == 0 || self.uncounted {
            return;
        }
        self.bytes -= bytes;
        self.give_back(bytes, false);
    }

    /// Gives back all this body counts, itself included: let on, it holds
    /// nothing more of the ceiling.
    pub(crate) fn release_all(&mut self) {
        self.range_release(self.range_bytes);
        if self.admitted && !self.uncounted {
            self.give_back(self.bytes, true);
        }
        self.bytes = 0;
        self.admitted = false;
    }

    /// Whether the last refused charge was for the network's count of
    /// bodies, full, rather than for its bytes.
    pub(crate) fn count_full(&self) -> bool {
        self.count_full
    }

    /// The client's address the network is of ([`NO_ADDRESS`] for none).
    pub(crate) fn client(&self) -> IpAddr {
        self.client
    }

    /// Whether the network holds more than `share` of the ceiling now.
    pub(crate) fn over(&self, share: u64) -> bool {
        if self.uncounted {
            return false;
        }
        let (holder, _, held) = unpack_budget(budgets().1[self.bucket].load(Ordering::Acquire));
        holder == self.fp && held > share
    }

    fn give_back(&self, bytes: u64, body: bool) {
        let fp = self.fp;
        let _ =
            budgets().1[self.bucket].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
                let (holder, count, held) = unpack_budget(packed);
                if holder != fp {
                    return None;
                }
                let count = if body { count.saturating_sub(1) } else { count };
                Some(pack_budget(fp, count, held.saturating_sub(bytes)))
            });
    }
}

/// What a network counts in the WAF's ceiling: its bodies and bytes.
#[cfg(test)]
pub(crate) fn network_budget_of(client: IpAddr) -> (u64, u64) {
    let (key, buckets) = budgets();
    let hash = key.hash_one(budget_network(client));
    let (holder, count, bytes) =
        unpack_budget(buckets[(hash % buckets.len() as u64) as usize].load(Ordering::Acquire));
    if holder == (hash >> 48) as u16 {
        (count, bytes)
    } else {
        (0, 0)
    }
}

/// What a wider range counts in the WAF's ceiling.
#[cfg(test)]
pub(crate) fn range_budget_of(client: IpAddr) -> u64 {
    let (key, ranges) = range_budgets();
    let hash = key.hash_one(coarse(client));
    let packed = ranges[(hash % ranges.len() as u64) as usize].load(Ordering::Acquire);
    if (packed >> 48) as u16 == (hash >> 48) as u16 {
        packed & RANGE_BUDGET_BYTES
    } else {
        0
    }
}

/// Marks a network as cut for a slow body, as a place cut would.
#[cfg(test)]
pub(crate) fn strike_for_test(cluster: &str, client: IpAddr) -> Located {
    let at = locate_client(cluster, client);
    let mut slot = Slot::watch();
    slot.mark = Some(at.source);
    slot.coarse = at.range;
    slot.fp = at.fp;
    slot.range_fp = at.range_fp;
    slot.budget = Some(at.budget);
    slot.strike();
    at
}

impl Drop for NetworkBudget {
    fn drop(&mut self) {
        self.release_all();
    }
}

pub(crate) fn acquire(share: &Share, client: IpAddr) -> Acquired {
    let network = Network::of(client);
    let Some(count) = share.count() else {
        return Acquired::Uncounted;
    };
    if !take(&count, share.backend) {
        return Acquired::Refused(Refused::Backend);
    }
    let located = locate(&share.cluster, &network, client);
    let Located {
        source,
        fp,
        range,
        range_fp,
        ..
    } = located;
    // Under siege a network gets its share and no more, and one cut lately,
    // or in a range many networks of which were, gets one place: taking the
    // share then takes bandwidth, or very many ranges, not a few networks
    // reopening.
    let siege = under_siege(count.load(Ordering::Acquire), share.backend);
    let limit = if siege && cooling(source, fp) {
        0
    } else if siege && (struck(source, fp) || range_struck(range, range_fp)) {
        1
    } else {
        share.source
    };
    // Over its network's share, a request is let on for a trial rather than
    // refused: a client behind a busy exit, or a burst whose small bodies
    // trail their headers by a moment, is not slow. It keeps its place only
    // by sending fast enough in the trial (`check`); counted all along, so
    // others of its network see the share taken. Not under siege: a trial
    // is a free second, and a stream of new networks would keep the share
    // on trial.
    let down = |n: u32| n.checked_sub(1);
    let taken = source_take(source, fp, limit);
    let over = taken == SourceTake::Over;
    if over {
        if siege {
            let _ = count.try_update(Ordering::AcqRel, Ordering::Acquire, down);
            return Acquired::Refused(Refused::Source);
        }
        // Over, on trial: counted all the same.
        if source_take(source, fp, u32::MAX) != SourceTake::Taken {
            let _ = count.try_update(Ordering::AcqRel, Ordering::Acquire, down);
            return Acquired::Refused(Refused::Source);
        }
    }
    let counted_source = taken != SourceTake::Foreign;
    // Under siege a wider range (IPv4 /16, IPv6 /32) many networks of which
    // were cut lately holds no more than one network's share: holding the
    // share without the bandwidth then takes as many such ranges as the
    // share is networks' shares, not the networks of a few. A range none of
    // whose networks were cut is not held to it: many ordinary users behind
    // one range are not a siege's doing. Counted all the time, so that the
    // siege finds the range's places as they are.
    // The holds are a range's when its fingerprint is in them, or none is
    // counted: in a bucket another range holds, a place is not counted and
    // not held to the cap.
    let capped = siege && range_struck(range, range_fp);
    let (mut counted, mut refused) = (false, false);
    let _ = range_strikes().3[range].try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
        let (holder, n) = ((packed >> 32) as u16, (packed & 0xffff_ffff) as u32);
        (counted, refused) = (false, false);
        if n != 0 && holder != range_fp {
            return None;
        }
        if capped && n >= share.source {
            refused = true;
            return None;
        }
        counted = true;
        Some((u64::from(range_fp) << 32) | u64::from(n + 1))
    });
    if refused {
        if counted_source {
            source_down(source, fp);
        }
        let _ = count.try_update(Ordering::AcqRel, Ordering::Acquire, down);
        return Acquired::Refused(Refused::Source);
    }
    // In a bucket another network holds, the place is not counted there, and
    // the network is marked all the same when cut (`mark`).
    Acquired::Held(Slot {
        backend: Some(count),
        share: share.backend,
        source: counted_source.then_some(source),
        mark: (!counted_source).then_some(source),
        pool: None,
        source_share: share.source,
        coarse: range,
        fp,
        range_fp,
        range_counted: counted,
        since: Instant::now(),
        bytes: 0,
        first: true,
        over,
        beyond: false,
        idle: false,
        timer: None,
        // A place is taken once the body goes on to the backend, which the
        // route's tenant runs: a backend that reads slowly makes a client
        // look slow. Its cuts mark the backend's strikes alone, not the
        // process's, or one tenant could cool a visitor's network for all.
        budget: None,
    })
}

/// Seconds of the process, from one: zero is never a second anything
/// happened in.
pub(crate) fn second() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs() + 1
}

/// The reasons the bulkhead answers or lets requests on with.
/// The bulkhead's refusals, gated. `bulkhead-table-full` is not among them:
/// it lets a request on uncounted, and every such pass is an event.
const REASONS: [&str; 9] = [
    "bulkhead-timer-down",
    "prebuffer-pool-full",
    "budget-network-full",
    "budget-network-count",
    "budget-kept-full",
    "bulkhead-backend-full",
    "bulkhead-source-full",
    "bulkhead-slow-body",
    "bulkhead-slow-body-pressure",
];

/// Gates, by reason and the route's namespace hashed under a random key: one
/// tenant's flood does not swallow another's events (two namespaces that
/// land in one gate share it), and the table is fixed, 64 KiB.
const EVENT_GATES: usize = 4096;

/// Per gate: the second its last event was written in, and the events left
/// unwritten since; under the key the gates are hashed with.
type Gates = (RandomState, Box<[(AtomicU64, AtomicU64)]>);

fn event_gates() -> &'static Gates {
    static GATES: OnceLock<Gates> = OnceLock::new();
    GATES.get_or_init(|| {
        (
            RandomState::new(),
            (0..EVENT_GATES)
                .map(|_| (AtomicU64::new(0), AtomicU64::new(0)))
                .collect(),
        )
    })
}

/// Whether a request answered for `reason` on a route of `namespace` writes
/// its event: a flood would otherwise write one for every request, and the
/// counter has every one already. One a second for each reason and
/// namespace, carrying how many were left unwritten since. `None` for a
/// reason not gated.
pub(crate) fn event_due(reason: &str, namespace: &str) -> Option<Result<u64, ()>> {
    let index = REASONS.iter().position(|known| *known == reason)?;
    let (key, gates) = event_gates();
    let mut hasher = key.build_hasher();
    index.hash(&mut hasher);
    namespace.hash(&mut hasher);
    let second = second();
    let (last, skipped) = &gates[(hasher.finish() % gates.len() as u64) as usize];
    let seen = last.load(Ordering::Acquire);
    if second > seen
        && last
            .compare_exchange(seen, second, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        return Some(Ok(skipped.swap(0, Ordering::AcqRel)));
    }
    skipped.fetch_add(1, Ordering::AcqRel);
    Some(Err(()))
}

static TIMER_IDS: AtomicU64 = AtomicU64::new(1);

/// The timer thread did not start: no place's pace is ever checked.
static TIMER_DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the timer thread is missing, for each place armed to count.
pub(crate) fn timer_down() -> bool {
    TIMER_DOWN.load(Ordering::Acquire)
}

/// The module's one thread: wakes filters whose places are due a check.
///
/// The ABI asks that no thread commit an event once the worker is shutting
/// down. Here a commit happens only under the table's lock, and only for an
/// entry still in it; a place's entry is taken out, under that lock, when
/// the place is dropped, which is with its filter at the latest, and the
/// proxy destroys every filter before its worker's dispatcher. Schedulers
/// are created and deleted on the worker alone: the thread only commits.
pub(crate) struct Timer {
    table: Mutex<Table>,
    wake: Condvar,
}

#[derive(Default)]
struct Table {
    due: BinaryHeap<Reverse<(Instant, u64)>>,
    armed: HashMap<u64, (Instant, Box<dyn EnvoyHttpFilterScheduler>)>,
    /// Entries of bodies held in a pool, woken all at once on a siege.
    held: std::collections::HashSet<u64>,
}

impl Table {
    /// Adds a wake-up, waking the thread only when it comes before every
    /// other: the thread sleeps until the first, and places come with ever
    /// later times, so most need no wake-up (one per request would be a
    /// switch to the thread on every upload).
    fn push(&mut self, at: Instant, id: u64, wake: &Condvar) -> bool {
        let first = self.due.peek().is_none_or(|Reverse((next, _))| at < *next);
        self.due.push(Reverse((at, id)));
        if first {
            wake.notify_one();
        }
        first
    }
}

fn timer() -> &'static Timer {
    static TIMER: OnceLock<&'static Timer> = OnceLock::new();
    TIMER.get_or_init(|| {
        let timer: &'static Timer = Box::leak(Box::new(Timer {
            table: Mutex::new(Table::default()),
            wake: Condvar::new(),
        }));
        // Without the thread no check is ever due: places are still given
        // back when their requests end, as they were before checks.
        let started = std::thread::Builder::new()
            .name("mxwaf-pace".to_string())
            .spawn(move || timer.run());
        if started.is_err() {
            TIMER_DOWN.store(true, Ordering::Release);
            crate::log::line(
                crate::log::Level::Warn,
                "mxwaf: the bulkhead's timer thread did not start; slow bodies are not cut"
                    .to_string(),
            );
        }
        timer
    })
}

impl Timer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(
        &self,
        id: u64,
        scheduler: Box<dyn EnvoyHttpFilterScheduler>,
        at: Instant,
        held: bool,
    ) {
        let mut table = self.lock();
        table.armed.insert(id, (at, scheduler));
        if held {
            table.held.insert(id);
        }
        table.push(at, id, &self.wake);
    }

    /// Makes every held body's entry due now.
    fn wake_held(&self) {
        let mut table = self.lock();
        let now = Instant::now();
        let ids: Vec<u64> = table.held.iter().copied().collect();
        for id in ids {
            if let Some(entry) = table.armed.get_mut(&id) {
                entry.0 = now;
                table.due.push(Reverse((now, id)));
            }
        }
        self.wake.notify_one();
    }

    fn rearm(&self, id: u64, at: Instant) {
        let mut table = self.lock();
        if let Some(entry) = table.armed.get_mut(&id) {
            entry.0 = at;
            table.push(at, id, &self.wake);
        }
    }

    /// Takes a place's entry out; the caller drops the scheduler, on the
    /// worker. Stale heap entries are skipped as they come up.
    fn disarm(&self, id: u64) -> Option<Box<dyn EnvoyHttpFilterScheduler>> {
        let mut table = self.lock();
        table.held.remove(&id);
        table.armed.remove(&id).map(|(_, scheduler)| scheduler)
    }

    fn run(&self) {
        loop {
            // A panic here must not end the checks for good, nor reach the
            // proxy: the thread's own, caught, and the loop goes on.
            let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.turn()));
            if turn.is_err() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Waits for the next due entry and commits it, under the lock.
    fn turn(&self) {
        let mut table = self.lock();
        let now = Instant::now();
        match table.due.peek().copied() {
            None => {
                drop(
                    self.wake
                        .wait(table)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
            Some(Reverse((at, _))) if at > now => {
                drop(
                    self.wake
                        .wait_timeout(table, at - now)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
            Some(Reverse((at, id))) => {
                table.due.pop();
                // Only the entry's current time: a re-armed or gone entry
                // leaves stale times behind.
                if let Some((armed_at, scheduler)) = table.armed.get(&id) {
                    if *armed_at == at {
                        scheduler.commit(id);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn armed(&self, id: u64) -> bool {
        self.lock().armed.contains_key(&id)
    }
}

#[cfg(test)]
pub(crate) fn count_of(cluster: &str) -> u32 {
    let table = backends().lock().unwrap_or_else(PoisonError::into_inner);
    table
        .counts
        .get(cluster)
        .map_or(0, |count| count.load(Ordering::Acquire))
}

#[cfg(test)]
fn known(cluster: &str) -> bool {
    let table = backends().lock().unwrap_or_else(PoisonError::into_inner);
    table.counts.contains_key(cluster)
}

#[cfg(test)]
fn sweep_now() {
    backends()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .sweep();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ceiling's charge with no calm cap, as most tests here want it.
    trait Charge {
        fn charge(&mut self, bytes: u64, siege: bool, share: u64) -> bool;
    }

    impl Charge for NetworkBudget {
        fn charge(&mut self, bytes: u64, siege: bool, share: u64) -> bool {
            self.charge_capped(bytes, siege, share, u64::MAX)
        }
    }

    /// Budget hardening (round 11 M-2): IPv6 networks count in the WAF's
    /// ceiling by /44, so the sixteen /48s of one allocation share one
    /// share; IPv4 by /24 as before.
    #[test]
    fn ipv6_counts_by_44_in_the_ceiling() {
        let share = 256 << 10;
        let mut a = NetworkBudget::new(net("2001:db8:10::1"), None);
        assert!(a.charge(share, true, share));
        // Another /48 of the same /44: the share is taken.
        let mut b = NetworkBudget::new(net("2001:db8:1f::1"), None);
        assert!(!b.charge(1, true, share), "one /44, one share");
        // The next /44 has its own.
        let mut c = NetworkBudget::new(net("2001:db8:20::1"), None);
        assert!(c.charge(1, true, share));
        assert_eq!(budget_network(net("192.0.2.3")), net("192.0.2.0"));
        assert_eq!(budget_network(net("::ffff:192.0.2.3")), net("192.0.2.0"));
    }

    /// Budget hardening (round 11 L-2): a network cooling down after a cut
    /// on one tenant's backend is cooling for the ceiling on every route.
    #[test]
    fn a_cut_on_one_backend_cools_the_network_for_the_ceiling() {
        let ip = net("5.10.1.9");
        strike_for_test("t/tenant-a", ip);
        let elsewhere = locate_client("t/tenant-b", ip);
        let mut b = NetworkBudget::new(ip, Some(elsewhere));
        assert!(!b.charge(1000, true, 1 << 20), "cooling under the siege");
        assert!(b.charge(1000, false, 1 << 20), "no siege: held as any");
        // The backend's own strikes stay the backend's.
        let other = locate_client("t/tenant-b", ip);
        assert!(!cooling(other.source, other.fp));
    }

    /// Budget hardening (round 11 L-1): on a bucket another network holds, a
    /// network's bytes are not counted, but its standing still holds it.
    #[test]
    fn a_taken_bucket_does_not_let_a_cooling_network_off() {
        let ip = net("5.11.1.9");
        let at = strike_for_test("t/taken", ip);
        let mut b = NetworkBudget::new(ip, Some(at));
        b.uncounted = true;
        assert!(!b.charge(1000, true, 1 << 20), "cooling under the siege");
        let mut fresh = NetworkBudget::new(net("5.11.2.9"), None);
        fresh.uncounted = true;
        assert!(
            fresh.charge(1000, true, 1 << 20),
            "not cut: let on uncounted"
        );
    }

    /// Budget hardening (round 11 L-3): streams with no address count as
    /// one network, held to one share.
    #[test]
    fn streams_with_no_address_are_one_network() {
        let share = 256 << 10;
        let mut a = NetworkBudget::new(NO_ADDRESS, None);
        assert!(a.charge(share, true, share));
        let mut b = NetworkBudget::new(NO_ADDRESS, None);
        assert!(!b.charge(1, true, share));
    }

    /// Kept copies: a network keeps its fixed share of the pool and no more;
    /// each copy goes back when dropped; the pool's own size holds too.
    #[test]
    fn kept_copies_are_held_to_a_fixed_share() {
        let max = 64 << 20; // share: 2 MiB
        let ip = net("5.12.1.9");
        let a = keep(ip, 1 << 20, max).expect("first");
        let b = keep(ip, 1 << 20, max).expect("second");
        assert!(keep(ip, 1, max).is_err(), "share used");
        assert!(
            keep(net("5.12.2.9"), 1 << 20, max).is_ok(),
            "another network"
        );
        drop(a);
        let c = keep(ip, 1 << 20, max).expect("given back");
        assert!(keep(net("5.12.3.9"), 1, 1).is_err(), "pool full");
        drop((b, c));
    }

    /// A network cut for a slow body gets one place while the share is
    /// under siege, its share otherwise, and its share again once the
    /// strike is old.
    #[test]
    fn a_struck_network_gets_one_place_under_siege() {
        let s = share("t/strike", 8, 4);
        let a: Vec<Slot> = (0..4).map(|_| held(acquire(&s, net("5.11.0.1")))).collect();
        let b: Vec<Slot> = (0..2).map(|_| held(acquire(&s, net("5.12.0.1")))).collect();
        assert_eq!(count_of("t/strike"), 6, "under siege: 6 of 8");

        let c1 = held(acquire(&s, net("5.13.0.1")));
        c1.strike();
        // Over its one place under siege, struck: no trial, refused.
        assert!(matches!(
            acquire(&s, net("5.13.0.1")),
            Acquired::Refused(Refused::Source)
        ));
        let source = c1.source.expect("placed");
        let fp = c1.fp;
        drop(c1);
        // Just cut: no place at all while it cools down.
        assert!(cooling(source, fp));
        assert!(matches!(
            acquire(&s, net("5.13.0.1")),
            Acquired::Refused(Refused::Source)
        ));
        // Cooled down: struck still, so one place (the process is too young
        // to move its strike back by the cooldown: judged at a later second).
        let packed = strikes()[source].load(Ordering::Acquire);
        let at = unpack_strike(packed).0;
        assert!(!cooling_at(packed, fp, at + COOLDOWN) && struck_at(packed, fp, at + COOLDOWN));
        assert!(!struck_at(packed, fp, at + COOLDOWN + STRIKE));
        // (One place once cooled: the same limit as a range cut, tested in
        // under_siege_no_trial_and_ranges_are_cut_together.)
        strikes()[source].store(0, Ordering::Release);
        let c2 = held(acquire(&s, net("5.13.0.1")));
        assert!(!c2.over);
        // A network not struck is held to its share as always.
        let other = held(acquire(&s, net("5.15.0.1")));
        assert!(!other.over);
        drop(other);
        // Another network is not held back by it.
        let other = held(acquire(&s, net("5.14.0.1")));
        drop(other);

        // No siege: the share it always had.
        drop(a);
        drop(b);
        let more: Vec<Slot> = (0..3).map(|_| held(acquire(&s, net("5.13.0.1")))).collect();
        assert_eq!(count_of("t/strike"), 4);
        drop(more);

        // Under siege again, with the strike old: the share again.
        let a: Vec<Slot> = (0..4).map(|_| held(acquire(&s, net("5.11.0.1")))).collect();
        let b: Vec<Slot> = (0..1).map(|_| held(acquire(&s, net("5.12.0.1")))).collect();
        strikes()[source].store(
            pack_strike(second().saturating_sub(COOLDOWN + STRIKE), fp, 0),
            Ordering::Release,
        );
        assert!(!struck(source, fp));
        let again = held(acquire(&s, net("5.13.0.1")));
        drop((a, b, c2, again));
        assert_eq!(count_of("t/strike"), 0);
    }

    /// A configuration's line keeps its backend's count: the same count for
    /// every request, found without the table, and kept through a sweep.
    #[test]
    fn a_line_keeps_its_count() {
        let s = share("t/kept-line", 4, 4);
        let one = held(acquire(&s, net("10.0.21.1")));
        drop(one);
        sweep_now();
        assert!(known("t/kept-line"), "named by a configuration");
        let two = held(acquire(&s, net("10.0.21.1")));
        assert_eq!(count_of("t/kept-line"), 1);
        drop(two);
    }

    /// A wake-up later than the first wakes no one; an earlier one does.
    #[test]
    fn only_an_earlier_wake_up_wakes_the_thread() {
        let mut table = Table::default();
        let wake = Condvar::new();
        let now = Instant::now();
        assert!(
            table.push(now + Duration::from_secs(10), 1, &wake),
            "the first"
        );
        assert!(
            !table.push(now + Duration::from_secs(20), 2, &wake),
            "a later one"
        );
        assert!(
            table.push(now + Duration::from_secs(5), 3, &wake),
            "an earlier one"
        );
        assert_eq!(table.due.peek().map(|Reverse((_, id))| *id), Some(3));
    }

    /// A flood of one reason writes one event a second, the next one saying
    /// how many were left out; other reasons have their own.
    #[test]
    fn events_are_written_once_a_second() {
        let r = "bulkhead-slow-body-pressure";
        let first = event_due(r, "t-gate-a");
        assert!(matches!(first, Some(Ok(_))), "{first:?}");
        for _ in 0..5 {
            assert_eq!(event_due(r, "t-gate-a"), Some(Err(())));
        }
        assert_eq!(event_due("no-route-policy", "t-gate-a"), None);
        // A pass uncounted is an event every time.
        assert_eq!(event_due("bulkhead-table-full", "t-gate-a"), None);
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(event_due(r, "t-gate-a"), Some(Ok(5)));
        // Another tenant's flood does not swallow this one's (unless their
        // namespaces land in one gate: look for one that does not). Probed
        // last: a probe that shares the gate counts as one left out.
        let other = (0..64)
            .map(|i| format!("t-gate-b{i}"))
            .find(|ns| matches!(event_due(r, ns), Some(Ok(_))));
        assert!(other.is_some(), "every other namespace shares the gate");
    }

    /// Backends come and go, over and over: none is left counted once no
    /// place holds it, and a held one is never forgotten.
    #[test]
    fn the_table_forgets_backends_no_place_holds() {
        let kept = share("t/sweep-kept", 4, 4);
        let Acquired::Held(held) = acquire(&kept, net("10.0.1.1")) else {
            panic!("held");
        };
        for round in 0..1000 {
            let gone = share(&format!("t/sweep-gone-{round}"), 4, 4);
            let Acquired::Held(slot) = acquire(&gone, net("10.0.2.1")) else {
                panic!("held");
            };
            drop(slot);
        }
        sweep_now();
        for round in 0..1000 {
            assert!(!known(&format!("t/sweep-gone-{round}")), "{round}");
        }
        assert!(known("t/sweep-kept"));
        assert_eq!(count_of("t/sweep-kept"), 1);
        // Neither a place nor a configuration names it any more.
        drop(held);
        drop(kept);
        sweep_now();
        assert!(!known("t/sweep-kept"));
    }

    /// A backend removed and made again under the same name: places of
    /// either life give back only what they took, and the count never goes
    /// below zero.
    #[test]
    fn a_rebuilt_backend_never_goes_below_zero() {
        let first = share("t/rebuilt", 4, 4);
        let Acquired::Held(old) = acquire(&first, net("10.0.3.1")) else {
            panic!("held");
        };
        // Rebuilt while a place of the old one is still held: one count.
        let again = share("t/rebuilt", 2, 2);
        let Acquired::Held(new) = acquire(&again, net("10.0.4.1")) else {
            panic!("held");
        };
        assert_eq!(count_of("t/rebuilt"), 2);
        drop(old);
        drop(new);
        assert_eq!(count_of("t/rebuilt"), 0);
        // Gone from every configuration, forgotten and made again: a fresh
        // count, at zero.
        drop((first, again));
        sweep_now();
        assert!(!known("t/rebuilt"));
        let again = share("t/rebuilt", 2, 2);
        let Acquired::Held(third) = acquire(&again, net("10.0.5.1")) else {
            panic!("held");
        };
        assert_eq!(count_of("t/rebuilt"), 1);
        drop(third);
        assert_eq!(count_of("t/rebuilt"), 0);
    }

    fn share(cluster: &str, backend: u32, source: u32) -> Share {
        Share {
            cluster: cluster.to_string(),
            backend,
            source,
            count: OnceLock::new(),
        }
    }
    fn net(ip: &str) -> IpAddr {
        ip.parse().unwrap()
    }
    fn refused(a: Acquired) -> Option<Refused> {
        match a {
            Acquired::Refused(why) => Some(why),
            _ => None,
        }
    }

    fn held(a: Acquired) -> Slot {
        match a {
            Acquired::Held(slot) => slot,
            other => panic!("not held: {other:?}"),
        }
    }

    #[test]
    fn parse() {
        assert_eq!(
            Share::parse("edge/shop.web.80 102 8"),
            Ok(share("edge/shop.web.80", 102, 8))
        );
        for bad in [
            "",
            "c 1",
            "c 0 0",
            "c 2 3",
            "c x 1",
            "c 1 1 1",
            "c\u{e9} 1 1",
        ] {
            assert!(Share::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn backend_share_then_refused_then_given_back() {
        let s = share("t/backend-share", 3, 3);
        let slots: Vec<Slot> = ["10.0.1.1", "10.0.2.1", "10.0.3.1"]
            .iter()
            .map(|ip| held(acquire(&s, net(ip))))
            .collect();
        assert!(matches!(
            acquire(&s, net("10.0.4.1")),
            Acquired::Refused(Refused::Backend)
        ));
        assert_eq!(count_of("t/backend-share"), 3);
        drop(slots);
        assert_eq!(count_of("t/backend-share"), 0);
        let _again = held(acquire(&s, net("10.0.4.1")));
    }

    #[test]
    fn one_network_takes_only_its_share() {
        let s = share("t/source-share", 10, 2);
        let a = held(acquire(&s, net("10.0.19.1")));
        let b = held(acquire(&s, net("10.0.19.2")));
        assert!(!a.over && !b.over);
        // Over the network's share: on trial, and counted meanwhile.
        let c = held(acquire(&s, net("10.0.19.3")));
        assert!(c.over);
        assert_eq!(c.first_check(), OVER_TRIAL);
        assert_eq!(count_of("t/source-share"), 3);
        drop(c);
        assert_eq!(count_of("t/source-share"), 2);
        // Another network is within its own share.
        let d = held(acquire(&s, net("10.0.18.1")));
        assert!(!d.over);
        drop((a, b, d));
    }

    /// On trial, a body as fast as an ordinary upload keeps its place, one
    /// slower is refused, and one done within the trial is simply done.
    #[test]
    fn a_trial_keeps_the_fast_and_refuses_the_slow() {
        let s = share("t/trial", 10, 1);
        let first = held(acquire(&s, net("10.0.29.1")));
        let mut fast = held(acquire(&s, net("10.0.29.2")));
        let mut slow = held(acquire(&s, net("10.0.29.3")));
        assert!(fast.over && slow.over);
        let t0 = fast.since;
        // Within the trial: judged later.
        assert!(matches!(
            fast.check(t0 + Duration::from_millis(500)),
            Pace::Again(_)
        ));
        fast.received(80 * 1024);
        slow.received(1024);
        let at = t0 + OVER_TRIAL;
        assert!(matches!(fast.check(at), Pace::Again(_)), "fast stays");
        assert!(!fast.over, "a place like any other now");
        assert_eq!(slow.check(slow.since + OVER_TRIAL), Pace::Refuse);
        drop((first, fast, slow));
        assert_eq!(count_of("t/trial"), 0);
    }

    #[test]
    fn backends_never_share_a_count() {
        let a = share("tenant-a/web.80", 1, 1);
        let b = share("tenant-b/web.80", 1, 1);
        let _held = held(acquire(&a, net("10.0.11.1")));
        assert!(matches!(
            acquire(&a, net("10.0.12.1")),
            Acquired::Refused(_)
        ));
        let _other = held(acquire(&b, net("10.0.13.1")));
    }

    /// Asked by a review: given back once, however the place ends.
    #[test]
    fn a_place_is_given_back_exactly_once() {
        let s = share("t/once", 5, 5);
        let mut slot = Some(held(acquire(&s, net("10.0.0.1"))));
        // The body's end releases it early...
        drop(slot.take());
        assert_eq!(count_of("t/once"), 0);
        // ...and the filter's own drop later finds nothing to give back.
        drop(slot);
        assert_eq!(count_of("t/once"), 0);
        // Another request's place is not taken from by either.
        let _other = held(acquire(&s, net("10.0.0.2")));
        assert_eq!(count_of("t/once"), 1);
    }

    /// Asked by a review: a panic does not keep a place from coming back.
    #[test]
    fn a_panic_gives_the_place_back() {
        let s = share("t/panic", 5, 5);
        let result = std::panic::catch_unwind(|| {
            let _slot = held(acquire(&s, net("10.0.0.1")));
            panic!("in a callback");
        });
        assert!(result.is_err());
        assert_eq!(count_of("t/panic"), 0);
        // And a place kept past the panic, in something dropped later (the
        // filter, which the proxy destroys poisoned or not), comes back then.
        let kept = std::panic::catch_unwind(|| held(acquire(&s, net("10.0.0.2"))));
        let kept = kept.expect("no panic");
        assert_eq!(count_of("t/panic"), 1);
        drop(kept);
        assert_eq!(count_of("t/panic"), 0);
    }

    #[test]
    fn never_below_zero() {
        let count = Arc::new(AtomicU32::new(0));
        drop(Slot {
            backend: Some(Arc::clone(&count)),
            share: 1,
            source: Some(0),
            mark: None,
            pool: None,
            source_share: 1,
            coarse: 0,
            fp: 0,
            range_fp: 0,
            range_counted: false,
            since: Instant::now(),
            bytes: 0,
            first: true,
            over: false,
            beyond: false,
            idle: false,
            timer: None,
            budget: None,
        });
        assert_eq!(count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_place_is_held_at_a_pace() {
        let s = share("t/pace", 100, 100);
        let mut slot = held(acquire(&s, net("10.0.30.1")));
        let t0 = slot.since;
        assert_eq!(slot.first_check(), GRACE);
        // Before the grace is over nothing is judged.
        assert_eq!(
            slot.check(t0 + Duration::from_secs(4)),
            Pace::Again(Duration::from_secs(6))
        );
        // 10 KiB in the first 10 s is the pace; the window starts again.
        slot.received(10 * 1024);
        assert_eq!(slot.check(t0 + GRACE), Pace::Again(WINDOW));
        // A window with too little loses the place.
        slot.received(9 * 1024);
        assert_eq!(slot.check(t0 + GRACE + WINDOW), Pace::Cut(false));
        // Nothing at all is too little too.
        let mut idle = held(acquire(&s, net("10.0.31.1")));
        let t1 = idle.since;
        assert_eq!(idle.check(t1 + GRACE), Pace::Cut(false));
    }

    #[test]
    fn under_siege_the_pace_tightens() {
        let s = share("t/siege", 4, 4);
        let _a = held(acquire(&s, net("10.0.32.1")));
        let _b = held(acquire(&s, net("10.0.33.1")));
        let mut c = held(acquire(&s, net("10.0.34.1")));
        // Three of four held: three quarters, and no grace past a second.
        assert_eq!(PRESSED_GRACE, Duration::from_secs(1));
        assert_eq!(c.first_check(), PRESSED_GRACE);
        let mut d = held(acquire(&s, net("10.0.35.1")));
        let (t0, t1) = (c.since, d.since);
        // 16 KiB in the first second, or the place goes.
        c.received(8 * 1024);
        assert_eq!(c.check(t0 + PRESSED_GRACE), Pace::Cut(true));
        d.received(16 * 1024);
        assert_eq!(d.check(t1 + PRESSED_GRACE), Pace::Again(WINDOW));
    }

    // The reviewer's H-3: under siege a network gets its share and no trial
    // past it, and networks of a range cut one by one end with the range cut.
    #[test]
    fn under_siege_no_trial_and_ranges_are_cut_together() {
        let s = share("t/siege-range", 16, 2);
        // Twelve of sixteen from other ranges: under siege.
        let _held: Vec<_> = (0..12)
            .map(|i| held(acquire(&s, net(&format!("2.{}.0.1", i + 1)))))
            .collect();
        // One network: its share of two, then refused at once, no trial.
        let a = held(acquire(&s, net("10.0.40.1")));
        let _b = held(acquire(&s, net("10.0.40.2")));
        assert_eq!(
            refused(acquire(&s, net("10.0.40.3"))),
            Some(Refused::Source)
        );
        drop(a);
        // Four networks of 10.0.0.0/16 cut: the fifth, never cut itself, is
        // held to one place under siege.
        for n in 41..45 {
            let cut = held(acquire(&s, net(&format!("10.0.{n}.1"))));
            cut.strike();
        }
        let first = held(acquire(&s, net("10.0.46.1")));
        assert_eq!(
            refused(acquire(&s, net("10.0.46.2"))),
            Some(Refused::Source)
        );
        drop(first);
        // Another range is untouched: its share as before.
        let _c = held(acquire(&s, net("198.51.100.1")));
        let _d = held(acquire(&s, net("198.51.100.2")));
    }

    /// Round 4 H-A: under siege a network cut again soon after waits twice
    /// as long, up to a bound, before it has a place.
    #[test]
    fn a_network_cut_again_cools_down_longer() {
        let s = share("t/cooldown", 8, 4);
        let _siege: Vec<_> = (0..6)
            .map(|i| held(acquire(&s, net(&format!("3.{}.0.1", i + 101)))))
            .collect();
        let slot = held(acquire(&s, net("10.0.71.1")));
        let source = slot.source.expect("placed");
        let fp = slot.fp;
        for level in 0..=MAX_COOLDOWN_LEVEL + 2 {
            slot.strike();
            let (_, _, got) = unpack_strike(strikes()[source].load(Ordering::Acquire));
            assert_eq!(got, level.min(MAX_COOLDOWN_LEVEL), "cut {level}");
        }
        assert_eq!(cooldown(MAX_COOLDOWN_LEVEL), COOLDOWN << MAX_COOLDOWN_LEVEL);
        assert!(cooling(source, fp));
        // Long after the last cut, the next starts again from the shortest.
        strikes()[source].store(
            pack_strike(
                second().saturating_sub(cooldown(MAX_COOLDOWN_LEVEL) + STRIKE),
                fp,
                MAX_COOLDOWN_LEVEL,
            ),
            Ordering::Release,
        );
        slot.strike();
        assert_eq!(
            unpack_strike(strikes()[source].load(Ordering::Acquire)).2,
            0
        );
        // A body only watched marks no network.
        let watched = Slot::watch();
        watched.strike();
        assert!(!watched.placed());
    }

    /// Round 4 M-A: a place taken over its network's share before the siege
    /// is given back once the share comes under siege.
    #[test]
    fn a_place_over_the_share_is_reclaimed_under_siege() {
        let s = share("t/reclaim", 8, 2);
        let own: Vec<_> = (0..2)
            .map(|_| held(acquire(&s, net("10.0.81.1"))))
            .collect();
        let mut over = held(acquire(&s, net("10.0.81.1")));
        assert!(over.over);
        over.received(1 << 20);
        let t0 = over.since;
        assert_eq!(over.check(t0 + OVER_TRIAL), Pace::Again(GRACE - OVER_TRIAL));
        assert!(over.beyond && !over.over);
        // Not under siege: kept.
        assert!(matches!(over.check(t0 + GRACE), Pace::Again(_)));
        // Under siege (6 of 8): given back.
        let _siege: Vec<_> = (0..3)
            .map(|i| held(acquire(&s, net(&format!("4.{}.0.1", i + 1)))))
            .collect();
        over.received(1 << 20);
        assert_eq!(over.check(t0 + GRACE + WINDOW), Pace::Reclaim);
        drop(own);
    }

    /// Round 4 L-A: the range's window slides: four cuts within a minute
    /// count however they fall across a minute's edge, and the range stays
    /// cut for a minute from the fourth.
    #[test]
    fn the_range_window_slides() {
        let mut ring = 0;
        for at in [1000, 1050, 1062, 1070] {
            ring = push_cut(ring, at);
        }
        let oldest = (ring >> (16 * (RANGE_STRIKES - 1))) & 0xffff;
        assert!(
            ring_age(1070, oldest) >= STRIKE,
            "1000 to 1070: not four within a minute"
        );
        let ring2 = push_cut(ring, 1080);
        let oldest = (ring2 >> (16 * (RANGE_STRIKES - 1))) & 0xffff;
        assert_eq!(
            ring_age(1080, oldest),
            30,
            "four within a minute: 1050, 1062, 1070, 1080"
        );
        // A run ended long ago is forgotten.
        assert_eq!(push_cut(ring2, 1080 + STRIKE), ring_second(1080 + STRIKE));
        // Seconds wrap at 16 bits without a false age.
        let r = push_cut(push_cut(0, 0xfffe), 0x1_0003);
        assert_eq!(ring_age(0x1_0003, (r >> 16) & 0xffff), 5);
    }

    /// Round 5 M-2 (as decided): under siege a wider range many networks of
    /// which were cut holds no more than one network's share; one never cut
    /// is not held to it.
    #[test]
    fn under_siege_a_range_holds_one_share() {
        let s = share("t/range-cap", 32, 2);
        let _siege: Vec<_> = (0..24)
            .map(|i| held(acquire(&s, net(&format!("6.{}.0.1", i + 1)))))
            .collect();
        // A range none of whose networks were cut: its networks each hold
        // their share, more than one share in all.
        let fresh: Vec<_> = (1..=3)
            .flat_map(|n| (0..2).map(move |_| n))
            .map(|n| held(acquire(&s, net(&format!("9.0.{n}.1")))))
            .collect();
        assert_eq!(fresh.len(), 6, "six places in an uncut /16");
        drop(fresh);
        // Four networks of 7.0.0.0/16 cut: the range counts as cut.
        for n in 11..15 {
            let cut = held(acquire(&s, net(&format!("7.0.{n}.1"))));
            cut.strike();
        }
        let one = held(acquire(&s, net("7.0.1.1")));
        let two = held(acquire(&s, net("7.0.2.1")));
        assert_eq!(
            refused(acquire(&s, net("7.0.3.1"))),
            Some(Refused::Source),
            "a third network of the cut /16"
        );
        // Another range is not held back.
        let other = held(acquire(&s, net("8.0.1.1")));
        drop((one, two, other));
        // Given back: the range has its share again.
        let again = held(acquire(&s, net("7.0.3.1")));
        drop(again);
    }

    /// Round 5 L-1: a strike is the network's it was made for, not another
    /// that lands in the same bucket.
    #[test]
    fn a_strike_is_its_networks_own() {
        let packed = pack_strike(1000, 0xbeef, 0);
        assert!(struck_at(packed, 0xbeef, 1001) && cooling_at(packed, 0xbeef, 1001));
        assert!(!struck_at(packed, 0xcafe, 1001) && !cooling_at(packed, 0xcafe, 1001));
        assert_eq!(unpack_strike(pack_strike(123_456, 7, 3)), (123_456, 7, 3));
    }

    /// Round 5 L-3: a range last cut longer ago than STRIKE starts its ring
    /// afresh, whatever its 16-bit seconds say after they wrap.
    #[test]
    fn an_old_range_ring_is_forgotten() {
        let (_, rings, _, _) = range_strikes();
        let range = SOURCE_BUCKETS - 7;
        let now = second() + 1_000_000;
        // Three cuts the wrapped seconds make look recent, made long ago.
        rings[range].store(
            (ring_second(now - 2) << 32) | (ring_second(now - 1) << 16) | ring_second(now),
            Ordering::Release,
        );
        range_last_cut()[range].store(pack_at(now - 18 * 3600, 7), Ordering::Release);
        strike_range(range, 7, now);
        assert_eq!(
            rings[range].load(Ordering::Acquire),
            ring_second(now),
            "only the new cut"
        );
    }

    #[test]
    fn ranges_unwrap_as_networks_do() {
        assert_eq!(
            coarse("10.0.40.1".parse().unwrap()),
            "10.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            coarse("::ffff:10.0.40.1".parse().unwrap()),
            "10.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            coarse("64:ff9b::a00:2801".parse().unwrap()),
            "10.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            coarse("2001:db8:1:2::1".parse().unwrap()),
            "2001:db8::".parse::<IpAddr>().unwrap()
        );
    }

    struct Recorder(Arc<Mutex<Vec<u64>>>, bool);
    impl EnvoyHttpFilterScheduler for Recorder {
        fn commit(&self, event_id: u64) {
            assert!(!self.1, "a commit that panics");
            self.0.lock().unwrap().push(event_id);
        }
    }

    fn wait_for(seen: &Arc<Mutex<Vec<u64>>>, id: u64) -> bool {
        for _ in 0..100 {
            if seen.lock().unwrap().contains(&id) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Budget hardening round 2 (H-1): a siege wakes every body held in a
    /// pool at once, not at its own next check; a place not in a pool is
    /// left to its own time.
    #[test]
    fn a_siege_wakes_held_bodies_at_once() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let pool = (Arc::new(AtomicUsize::new(0)), 1 << 20);
        let mut held_body = Slot::collect(locate_client("t/wake", net("5.13.1.9")), pool);
        held_body.arm(
            Box::new(Recorder(Arc::clone(&seen), false)),
            Duration::from_secs(60),
        );
        let s = share("t/wake-place", 10, 10);
        let mut place = held(acquire(&s, net("5.13.2.9")));
        place.arm(
            Box::new(Recorder(Arc::clone(&seen), false)),
            Duration::from_secs(60),
        );
        let (h, p) = (held_body.timer_id().unwrap(), place.timer_id().unwrap());
        let last = AtomicU64::new(0);
        note_siege(&last, true);
        assert!(wait_for(&seen, h), "the held body is woken");
        assert!(
            !seen.lock().unwrap().contains(&p),
            "a place keeps its own time"
        );
        assert!(siege_recent(&last));
        assert!(!siege_recent(&AtomicU64::new(0)));
        drop((held_body, place));
    }

    /// Budget hardening round 2 (H-1, slow first): a body too slow for the
    /// siege's pace over what of its window went by, a second at least.
    #[test]
    fn slow_so_far_judges_the_window_gone_by() {
        let now = Instant::now();
        let mut slot = Slot::watch();
        assert!(!slot.slow_so_far(now), "not a second yet");
        slot.age(Duration::from_secs(2));
        assert!(slot.slow_so_far(Instant::now()), "nothing in two seconds");
        slot.received(64 << 10);
        assert!(!slot.slow_so_far(Instant::now()), "32 KiB a second");
    }

    /// Budget hardening round 3 (M-1): a network's count of bodies never
    /// stops short of its bodies. Past the 4095 the count holds, a new body
    /// is refused, so that bodies ending cannot bring the count to zero with
    /// others still held, and the calm cap still holds after.
    #[test]
    fn a_full_count_refuses_rather_than_lets_past() {
        let (share, cap) = (256 << 10, 1 << 20);
        let ip = net("5.16.1.9");
        let mut held: Vec<NetworkBudget> = (0..BUDGET_COUNT)
            .map(|_| {
                let mut b = NetworkBudget::new(ip, None);
                assert!(b.charge_capped(1, false, share, cap));
                b
            })
            .collect();
        let mut over = NetworkBudget::new(ip, None);
        assert!(
            !over.charge_capped(1, false, share, cap),
            "the count is full"
        );
        assert!(over.count_full(), "refused for the count, not the bytes");
        // Round 3 L-3: the refused one, dropped, takes nothing off.
        drop(over);
        assert_eq!(network_budget_of(ip).0, BUDGET_COUNT, "still full");
        let over = NetworkBudget::new(ip, None);
        // All but one end; that one is still held.
        let last = held.pop().expect("one");
        drop(held);
        assert_eq!(network_budget_of(ip).0, 1, "the one still held is counted");
        let mut next = NetworkBudget::new(ip, None);
        assert!(
            !next.charge_capped(8 << 20, false, share, cap),
            "the calm cap holds"
        );
        drop((last, over));
    }

    /// Budget hardening round 3 (L-3): at the count's edge, bodies racing on
    /// several threads take the last place once between them.
    #[test]
    fn the_last_count_is_taken_once() {
        let (share, cap) = (256 << 10, u64::MAX);
        let ip = net("5.17.1.9");
        let held: Vec<NetworkBudget> = (0..BUDGET_COUNT - 1)
            .map(|_| {
                let mut b = NetworkBudget::new(ip, None);
                assert!(b.charge_capped(1, false, share, cap));
                b
            })
            .collect();
        let won: Vec<NetworkBudget> = std::thread::scope(|scope| {
            let tries: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let mut b = NetworkBudget::new(ip, None);
                        b.charge_capped(1, false, share, cap).then_some(b)
                    })
                })
                .collect();
            tries
                .into_iter()
                .filter_map(|t| t.join().expect("no panic"))
                .collect()
        });
        assert_eq!(won.len(), 1, "one of sixteen");
        assert_eq!(network_budget_of(ip).0, BUDGET_COUNT);
        drop((held, won));
        assert_eq!(network_budget_of(ip), (0, 0));
    }

    /// Budget hardening round 2 (H-1): with no siege a network holds an
    /// eighth of the ceiling at most once it holds another body; its one
    /// body may go past it.
    #[test]
    fn a_network_is_capped_before_the_siege() {
        let (share, cap) = (256 << 10, 1 << 20);
        let mut one = NetworkBudget::new(net("5.14.1.9"), None);
        assert!(
            one.charge_capped(3 << 20, false, share, cap),
            "its one body"
        );
        let mut second = NetworkBudget::new(net("5.14.1.9"), None);
        assert!(
            !second.charge_capped(1, false, share, cap),
            "a second past the cap"
        );
        drop(one);
        assert!(
            second.charge_capped(512 << 10, false, share, cap),
            "alone again"
        );
        let mut third = NetworkBudget::new(net("5.14.1.9"), None);
        assert!(
            third.charge_capped(256 << 10, false, share, cap),
            "within the cap"
        );
        assert!(
            !third.charge_capped(512 << 10, false, share, cap),
            "taken past it"
        );
    }

    /// Budget hardening round 2 (M-1): a place is taken once the body went on
    /// to the tenant's backend; its cut marks that backend's strikes, not the
    /// ceiling's, so a slow backend cannot cool a visitor's network for all.
    #[test]
    fn a_cut_place_does_not_mark_the_ceiling() {
        let ip = net("5.15.1.9");
        let s = share("t/forwarded", 10, 10);
        let place = held(acquire(&s, ip));
        place.strike();
        let at = locate_client("t/forwarded", ip);
        assert!(cooling(at.source, at.fp), "the backend's own strikes");
        let mut b = NetworkBudget::new(ip, Some(locate_client("t/elsewhere", ip)));
        assert!(b.charge(1000, true, 1 << 20), "not cooling for the ceiling");
    }

    /// Budget hardening round 2 (Low): strikes for the ceiling are kept by
    /// /44, as its shares are: another /48 of the /44 is cooling too.
    #[test]
    fn a_cut_cools_the_whole_44_for_the_ceiling() {
        strike_for_test("t/v6", net("2001:db8:50::1"));
        let other = net("2001:db8:5f::1");
        let mut b = NetworkBudget::new(other, Some(locate_client("t/v6-b", other)));
        assert!(!b.charge(1000, true, 1 << 20), "the /44 is cooling");
        let away = net("2001:db8:60::1");
        let mut c = NetworkBudget::new(away, Some(locate_client("t/v6-b", away)));
        assert!(c.charge(1000, true, 1 << 20), "the next /44 is not");
    }

    #[test]
    fn the_timer_wakes_armed_places_only() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = share("t/timer", 10, 10);
        let mut fires = held(acquire(&s, net("10.0.35.1")));
        fires.arm(
            Box::new(Recorder(Arc::clone(&seen), false)),
            Duration::from_millis(50),
        );
        let id = fires.timer_id().unwrap();
        assert!(wait_for(&seen, id), "an armed place is woken");
        // Re-armed, woken again.
        seen.lock().unwrap().clear();
        fires.rearm(Duration::from_millis(30));
        assert!(wait_for(&seen, id));
        // Dropped before its time: the entry goes with it, and no wake-up
        // for it ever comes.
        let mut gone = held(acquire(&s, net("10.0.36.1")));
        gone.arm(
            Box::new(Recorder(Arc::clone(&seen), false)),
            Duration::from_millis(100),
        );
        let gone_id = gone.timer_id().unwrap();
        drop(gone);
        assert!(!timer().armed(gone_id));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!seen.lock().unwrap().contains(&gone_id));
        drop(fires);
        assert!(!timer().armed(id));
    }

    /// Asked by a review: a panic in the thread neither stops the checks
    /// nor reaches the proxy.
    #[test]
    fn the_timer_outlives_a_panic() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = share("t/timer-panic", 10, 10);
        let mut bad = held(acquire(&s, net("10.0.37.1")));
        bad.arm(
            Box::new(Recorder(Arc::clone(&seen), true)),
            Duration::from_millis(10),
        );
        std::thread::sleep(Duration::from_millis(300));
        let mut good = held(acquire(&s, net("10.0.38.1")));
        good.arm(
            Box::new(Recorder(Arc::clone(&seen), false)),
            Duration::from_millis(10),
        );
        assert!(
            wait_for(&seen, good.timer_id().unwrap()),
            "still woken after a panic"
        );
        drop((bad, good));
    }

    /// Round 7 M-1: one network collects no more than its share of the pool
    /// of bodies collected first; another still collects.
    #[test]
    fn one_network_holds_its_share_of_the_pool() {
        let share = Share::parse("t/pool-share 100 50").expect("share");
        let (max, body) = (64 * 32 * 1024, 32 * 1024);
        let one = IpAddr::from([4, 71, 3, 9]);
        let mut held = Vec::new();
        while let Ok((_, hold)) = collect(&share, one, body, 0, max, body) {
            held.push(hold);
            assert!(held.len() <= 64, "no share");
        }
        assert_eq!(
            held.len() * body,
            pool_share(max, body),
            "its share, a 64th"
        );
        // Another address of the same /24 shares it; another /24 does not.
        assert_eq!(
            collect(&share, IpAddr::from([4, 71, 3, 200]), body, 0, max, body).err(),
            Some(NotCollected::Network)
        );
        assert!(collect(&share, IpAddr::from([4, 71, 4, 9]), body, 0, max, body).is_ok());
        drop(held);
        assert!(
            collect(&share, one, body, 0, max, body).is_ok(),
            "given back"
        );
    }

    /// Round 7 M-1: with the pool under siege a body collected first is held
    /// to the siege's pace, and its network, cut, is marked: under the
    /// siege it then collects nothing more.
    #[test]
    fn a_collected_body_cut_under_the_pools_siege_marks_its_network() {
        let share = Share::parse("t/pool-siege 100 50").expect("share");
        let (max, body) = (64 * 32 * 1024, 32 * 1024);
        let client = IpAddr::from([4, 72, 5, 9]);
        let (at, hold) = collect(&share, client, body, 0, max, body).expect("collected");
        let pool = Arc::new(AtomicUsize::new(max * 3 / 4));
        let mut slot = Slot::collect(at, (Arc::clone(&pool), max));
        assert_eq!(slot.first_check(), PRESSED_GRACE);
        slot.age(PRESSED_GRACE);
        assert_eq!(slot.check(Instant::now()), Pace::Cut(true));
        slot.strike();
        assert!(struck(at.source, at.fp));
        drop((slot, hold));
        assert_eq!(
            collect(&share, client, body, max * 3 / 4, max, body).err(),
            Some(NotCollected::Struck)
        );
        // Not under siege: collected as before.
        assert!(collect(&share, client, body, 0, max, body).is_ok());
        // A pool not under siege keeps the ordinary pace.
        pool.store(0, Ordering::Release);
        assert_eq!(Slot::collect(at, (pool, max)).first_check(), GRACE);
    }

    /// Round 7 L-1: one network cut by several requests at once counts once
    /// against its range.
    #[test]
    fn a_network_cut_at_once_counts_once_in_its_range() {
        let share = Share::parse("t/cut-at-once 100 50").expect("share");
        for round in 0..200u32 {
            let client = IpAddr::from([4, 200, (round % 250) as u8, (round / 250) as u8 + 1]);
            let client = if round >= 250 {
                client
            } else {
                IpAddr::from([5, (round % 250) as u8, 7, 1])
            };
            let network = Network::of(client);
            let at = locate(&share.cluster, &network, client);
            let slots: Vec<_> = (0..4)
                .map(|_| {
                    let mut slot = Slot::watch();
                    slot.mark = Some(at.source);
                    slot.coarse = at.range;
                    slot.fp = at.fp;
                    slot.range_fp = at.range_fp;
                    slot
                })
                .collect();
            std::thread::scope(|scope| {
                for slot in &slots {
                    scope.spawn(|| slot.strike());
                }
            });
            let ring = range_strikes().1[at.range].load(Ordering::Acquire);
            let cuts = (0..RANGE_STRIKES)
                .filter(|i| (ring >> (16 * i)) & 0xffff != 0)
                .count();
            assert_eq!(cuts, 1, "round {round}: ring {ring:x}");
            assert!(!range_struck(at.range, at.range_fp), "round {round}");
        }
    }

    /// Round 7 L-2: a range whose first bucket is another's takes its second.
    #[test]
    fn a_range_takes_its_second_bucket_when_the_first_is_taken() {
        let now = second();
        let (a, b) = (SOURCE_BUCKETS - 3, SOURCE_BUCKETS - 4);
        range_last_cut()[a].store(pack_at(now, 0x1111), Ordering::Release);
        assert_eq!(pick_range([a, b], 0x1111, now), a, "its own");
        assert_eq!(pick_range([a, b], 0x2222, now), b, "the free one");
        range_last_cut()[b].store(pack_at(now, 0x3333), Ordering::Release);
        assert_eq!(pick_range([a, b], 0x2222, now), a, "both taken: the first");
        assert_eq!(pick_range([a, b], 0x3333, now), b, "its own, second");
        // A cut older than STRIKE leaves the bucket free again.
        assert_eq!(pick_range([a, b], 0x2222, now + STRIKE), a);
        range_last_cut()[a].store(0, Ordering::Release);
        range_last_cut()[b].store(0, Ordering::Release);
    }

    /// Round 9 ③: a body let on with its copy kept is cut only after a
    /// minute without a byte, whatever its pace.
    #[test]
    fn an_idle_watch_cuts_only_a_stall() {
        let mut slot = Slot::idle();
        assert_eq!(slot.first_check(), IDLE);
        slot.received(1);
        slot.age(IDLE);
        assert_eq!(
            slot.check(Instant::now()),
            Pace::Again(IDLE),
            "one byte a minute is not idle"
        );
        slot.age(IDLE);
        assert_eq!(slot.check(Instant::now()), Pace::Cut(false));
    }

    /// Round 9 M-1: under the ceiling's siege a wider range many networks of
    /// which were cut holds one network's share in all; another range does
    /// not count against it.
    #[test]
    fn a_struck_range_holds_one_share_of_the_ceiling() {
        let share = 256 << 10;
        for i in 1..=4u8 {
            strike_for_test("c-range", IpAddr::from([4, 90, i, 9]));
        }
        let client = |c: u8| IpAddr::from([4, 90, c, 9]);
        let at = |c: u8| Some(locate_client("c-range", client(c)));
        let mut a = NetworkBudget::new(client(20), at(20));
        let mut b = NetworkBudget::new(client(21), at(21));
        assert!(a.charge(200 << 10, true, share));
        assert!(
            !b.charge(100 << 10, true, share),
            "the range is over its share"
        );
        // Not under siege: not held to it.
        assert!(b.charge(100 << 10, false, share));
        let other = IpAddr::from([4, 91, 20, 9]);
        let mut c = NetworkBudget::new(other, Some(locate_client("c-range", other)));
        assert!(c.charge(200 << 10, true, share), "another range");
        drop((a, b, c));
        assert_eq!(network_budget_of(client(20)), (0, 0));
    }

    /// Round 10 L-1: under the siege a request with no room left is still
    /// held to its network's standing: one cooling down, or over its share,
    /// is refused, not let through on nothing.
    #[test]
    fn nothing_to_count_under_siege_is_still_judged() {
        let share = 256 << 10;
        let cooling = IpAddr::from([4, 92, 1, 9]);
        let at = strike_for_test("c-zero", cooling);
        assert!(
            !NetworkBudget::new(cooling, Some(at)).charge(0, true, share),
            "cooling"
        );
        assert!(
            NetworkBudget::new(cooling, Some(at)).charge(0, false, share),
            "no siege"
        );
        let over = IpAddr::from([4, 93, 1, 9]);
        let mut big = NetworkBudget::new(over, None);
        assert!(big.charge(300 << 10, false, share));
        assert!(
            !NetworkBudget::new(over, None).charge(0, true, share),
            "over its share"
        );
        let fine = IpAddr::from([4, 94, 1, 9]);
        let mut zero = NetworkBudget::new(fine, None);
        assert!(zero.charge(0, true, share));
        drop((big, zero));
        assert_eq!(
            network_budget_of(fine),
            (0, 0),
            "nothing counted for nothing"
        );
    }

    /// Round 10 L-2: a body the wider range refuses gives back its network's
    /// part alone, not what the range counted before.
    #[test]
    fn a_range_refusal_gives_back_the_networks_part_alone() {
        let share = 256 << 10;
        for i in 1..=4u8 {
            strike_for_test("c-roll", IpAddr::from([4, 95, i, 9]));
        }
        let client = IpAddr::from([4, 95, 30, 9]);
        let mut a = NetworkBudget::new(client, Some(locate_client("c-roll", client)));
        assert!(a.charge(100 << 10, false, share));
        assert!(
            !a.charge(200 << 10, true, share),
            "the range is over its share"
        );
        assert_eq!(
            range_budget_of(client),
            100 << 10,
            "the range's earlier count stands"
        );
        assert_eq!(network_budget_of(client).1, 100 << 10);
        drop(a);
        assert_eq!(range_budget_of(client), 0);
    }
}
