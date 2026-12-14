//! Request rate rules: how many requests one source sends to some paths in a
//! time, clean or not. The design is section 13 of `docs/design/behavior.md`.
//!
//! The counts are kept apart from the attack table ([`super::Tracker`]):
//! every request makes a record here, and clean traffic must not push out the
//! records of sources that carry attack points.

use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::{decode_lowered, unwrapped, Network};

/// Locks the table is split under, as for the attack table.
const SHARDS: usize = 64;
/// Bounds the route settings are checked against.
pub const MAX_RULES: usize = 16;
pub const MAX_THRESHOLD: u32 = 1_000_000;
pub const MAX_WINDOW_SECONDS: u32 = 3600;
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_NAME_BYTES: usize = 63;
pub const MAX_METHOD_BYTES: usize = 16;
/// How often a (source, rule) that stays over its threshold is reported, and
/// how often a full table is: one event a request would fill the event store
/// under exactly the traffic these rules are for.
const REPORT_EVERY_SECONDS: u32 = 60;

/// What a rule counts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Per {
    /// One address: IPv4 /32, IPv6 /64 (one IPv6 address is too easy to change).
    Address,
    /// A network as the attack table groups them: IPv4 /24, IPv6 /48.
    Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMatch {
    /// The normalised path starts with the rule's, byte for byte.
    Prefix,
    /// The normalised path is the rule's, one trailing `/` aside.
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateAct {
    Record,
    /// 429 while the count is over the threshold.
    Limit,
    Challenge,
    Ban(Duration),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub per: Per,
    pub matching: PathMatch,
    /// Normalised with [`normalise`] when the rule is made.
    pub path: Vec<u8>,
    /// Upper case; `None` for every method.
    pub methods: Option<Vec<Vec<u8>>>,
    pub threshold: u32,
    pub window_seconds: u32,
    pub act: RateAct,
    /// Names the counts: the route and the rule's name and `per`. A rule
    /// whose threshold or window changes keeps its counts; a new name, route
    /// or `per` starts new ones.
    pub identity: u64,
}

/// Seeded at random per process, so that the identities, and so the table's
/// keys, cannot be chosen from outside.
fn identities() -> &'static RandomState {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    SEED.get_or_init(RandomState::new)
}

impl Rule {
    /// The identity of `name` under `per` on the route named by `namespace`
    /// and `route`. Routes without names share it for the same rule name.
    #[must_use]
    pub fn identity_of(namespace: &str, route: &str, name: &str, per: Per) -> u64 {
        identities().hash_one((namespace, route, name, per))
    }

    /// Whether a request with this method and path is the rule's: by either
    /// form of the path (see [`RequestPath`]).
    #[must_use]
    pub fn applies(&self, method: &[u8], path: &RequestPath) -> bool {
        let method_matches = self.methods.as_ref().is_none_or(|methods| {
            // Ignoring case counts more spellings, never fewer.
            methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        });
        method_matches && (self.matches(&path.normalised) || self.matches(&path.raw))
    }

    fn matches(&self, path: &[u8]) -> bool {
        match self.matching {
            PathMatch::Prefix => path.starts_with(&self.path),
            PathMatch::Exact => trimmed(path) == trimmed(&self.path),
        }
    }
}

/// A request path in the two forms rules compare. `normalised` is
/// [`normalise`]: what a backend that decodes and resolves would serve.
/// `raw` is only lower-cased, without `;` parameters and with runs of `/`
/// merged: what a proxy that leaves escapes alone routes on. Decoded
/// separators can take the first out of a prefix (`/api/x%2F..%2F..%2Fy` is
/// `/y`) while the proxy and many backends still take it for `/api/`, so a
/// rule counts a request that either form matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestPath {
    pub normalised: Vec<u8>,
    pub raw: Vec<u8>,
}

impl RequestPath {
    #[must_use]
    pub fn of(target: &[u8]) -> Self {
        Self {
            normalised: normalise(target),
            raw: conservative(target),
        }
    }
}

fn conservative(target: &[u8]) -> Vec<u8> {
    let path = target
        .split(|&b| b == b'?' || b == b'#')
        .next()
        .unwrap_or_default();
    let mut out = Vec::with_capacity(path.len() + 1);
    let mut trailing = false;
    for segment in path.split(|&b| b == b'/') {
        let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
        trailing = segment.is_empty();
        if !segment.is_empty() {
            out.push(b'/');
            out.extend(segment.iter().map(u8::to_ascii_lowercase));
        }
    }
    if out.is_empty() || trailing {
        out.push(b'/');
    }
    out
}

/// `path` without one trailing `/`, the root aside.
fn trimmed(path: &[u8]) -> &[u8] {
    match path {
        [rest @ .., b'/'] if !rest.is_empty() => rest,
        _ => path,
    }
}

/// The request path as rate rules compare it, for matching only: what is
/// forwarded is not changed. Without the query; percent-decoded once; `\` as
/// `/`; runs of `/` merged; each segment without its `;` parameter; `.` and
/// `..` resolved, never above the root; ASCII lower case. A trailing `/` is
/// kept, so that a prefix ending in `/` matches by segment. Each step can only
/// make another spelling of the same resource match, which is the side to err
/// on: a deployment may turn Envoy's own normalisation off.
#[must_use]
pub fn normalise(target: &[u8]) -> Vec<u8> {
    let path = target
        .split(|&b| b == b'?' || b == b'#')
        .next()
        .unwrap_or_default();
    let mut decoded = Vec::with_capacity(path.len());
    decode_lowered(path, &mut decoded);
    let mut segments: Vec<&[u8]> = Vec::new();
    let mut trailing = false;
    for segment in decoded.split(|&b| b == b'/' || b == b'\\') {
        let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
        trailing = true;
        match segment {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            _ => {
                segments.push(segment);
                trailing = false;
            }
        }
    }
    let mut out = Vec::with_capacity(decoded.len() + 1);
    for segment in &segments {
        out.push(b'/');
        out.extend_from_slice(segment);
    }
    if out.is_empty() || trailing {
        out.push(b'/');
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    /// The source, masked, IPv4 as IPv4-mapped IPv6: two words keep the key
    /// at 8-byte alignment, 24 bytes in all.
    high: u64,
    low: u64,
    rule: u64,
}

impl Key {
    /// The source the key counts, as an address: IPv4 back from its mapped
    /// form by [`Network::of`].
    fn source(&self) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::from(
            (u128::from(self.high) << 64) | u128::from(self.low),
        ))
    }
}

fn key(source: IpAddr, rule: &Rule) -> Key {
    let bits = match (unwrapped(source), rule.per) {
        (IpAddr::V4(v4), Per::Address) => u128::from(v4.to_ipv6_mapped()),
        (IpAddr::V6(v6), Per::Address) => u128::from(v6) & !((1u128 << 64) - 1),
        (address, Per::Network) => match Network::of(address).0 {
            IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => u128::from(v6),
        },
    };
    Key {
        high: (bits >> 64) as u64,
        low: bits as u64,
        rule: rule.identity,
    }
}

/// One (source, rule). Seconds and windows are counted from the table's
/// start, in 32 bits: 136 years.
#[derive(Debug, Clone, Copy)]
struct Entry {
    window_seconds: u32,
    /// The rule's threshold when last counted: what "far below it" means
    /// when the entry is a candidate to give way.
    threshold: u32,
    /// The window `current` counts.
    index: u32,
    current: u32,
    previous: u32,
    /// Second from which the entry may give way to a new one: see
    /// [`Entry::evictable`]. Its key in the shard's index.
    evict_at: u32,
    /// Second of the last report while over.
    reported: u32,
    /// Second + 1 of the last `Over` and `Released` reports, 0 for none:
    /// each at most once a minute, so that a source hovering at the
    /// threshold cannot write an event a request.
    over_reported: u32,
    released_reported: u32,
    /// Second of the last request over the threshold.
    last_over: u32,
    /// Requests over the threshold since the last report.
    over_since: u32,
    /// Second + 1 when a request over the threshold last said what it does,
    /// reported or not, 0 for never: an observing route marks its verdict at
    /// least once a minute even while the reports are held back.
    marked: u32,
    /// Over, as reported: entered above the threshold, left only below 90%
    /// of it or after a whole window without a request over it.
    over: bool,
}

impl Entry {
    /// The first second from which the entry may give way to a new one in a
    /// full shard: when its estimate has decayed to a quarter of its
    /// threshold (at least 1), and at the latest two windows after it was
    /// last counted, when both counts are zero. Counts change only when a
    /// request is counted, which works this out anew, and decay is fixed in
    /// between, so the shard's index ordered by it is exact: when its first
    /// entry may not give way yet, none may. An entry near or over its
    /// threshold never gives way; what an ordinary source can lose to
    /// eviction is a quarter of its threshold.
    fn evictable(&self) -> u32 {
        let length = f64::from(self.window_seconds) * 1000.0;
        let start = f64::from(self.index) * length;
        let low = f64::from((self.threshold / 4).max(1));
        let (current, previous) = (f64::from(self.current), f64::from(self.previous));
        // In this window the estimate is current + previous × (1 − x / L);
        // in the next, current × (1 − y / L); after that, zero.
        let at = if current > low {
            start + length + length * (1.0 - low / current)
        } else if current + previous <= low {
            start
        } else {
            start + length * (1.0 - (low - current) / previous)
        };
        // Rounded up: the entry gives way no earlier than its count allows.
        (at / 1000.0).ceil().min(f64::from(u32::MAX)) as u32
    }
}

/// Whether a report of a kind last made at `last` (second + 1, 0 for never)
/// may be made at `second`.
fn due(last: u32, second: u32) -> bool {
    last == 0 || second.saturating_sub(last - 1) >= REPORT_EVERY_SECONDS
}

#[derive(Default)]
struct Shard {
    entries: HashMap<Key, Entry>,
    /// Every entry by when it may be evicted: the first one is the only
    /// candidate, found in logarithmic time.
    expiry: BTreeSet<(u32, Key)>,
}

/// What is to be told about a (source, rule), at most once a minute while it
/// stays over its threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// It has just gone over; `over` requests were over it since the last
    /// report, this one included (more than one when a report was held back).
    Over { over: u32 },
    /// Still over; `over` requests were over it since the last report.
    Still { over: u32 },
    /// Back under; `over` requests were over it since the last report.
    Released { over: u32 },
}

impl Report {
    #[must_use]
    pub fn state(self) -> &'static str {
        match self {
            Self::Over { .. } => "over",
            Self::Still { .. } => "still-over",
            Self::Released { .. } => "released",
        }
    }

    /// Requests over the threshold this report covers, this one included.
    #[must_use]
    pub fn over(self) -> u32 {
        match self {
            Self::Over { over } | Self::Still { over } | Self::Released { over } => over,
        }
    }
}

/// What counting one request under one rule found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// `false` when the table had no room: nothing was counted.
    pub counted: bool,
    /// The count in the window, this request included, as estimated.
    pub count: u32,
    /// The count is over the rule's threshold.
    pub over: bool,
    /// Seconds left in the current window, at least 1.
    pub retry_after: u32,
    pub report: Option<Report>,
    /// The request is over the threshold and says what that does: on every
    /// report, and at least once a minute while the reports are held back.
    pub mark: bool,
}

/// The rate counts of one gateway process, shared by its workers.
pub struct Table {
    epoch: Instant,
    shards: Vec<Mutex<Shard>>,
    /// Seeded at random per process, as the attack table's is.
    hasher: RandomState,
    per_shard: usize,
    /// The second from which a full table may be reported again.
    full_reported: AtomicU64,
}

impl Table {
    /// `max_entries` is at least one per shard.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            epoch: Instant::now(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            hasher: RandomState::new(),
            per_shard: max_entries.div_ceil(SHARDS).max(1),
            full_reported: AtomicU64::new(0),
        }
    }

    fn shard(&self, key: &Key) -> std::sync::MutexGuard<'_, Shard> {
        let at = (self.hasher.hash_one(key) % SHARDS as u64) as usize;
        // Every change under the lock is a whole insert or remove.
        self.shards[at]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a full table is to be said with this request: once a minute.
    /// The counter has every time.
    pub fn report_full(&self, now: Instant) -> bool {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let due = self.full_reported.load(Ordering::Relaxed);
        second >= due
            && self
                .full_reported
                .compare_exchange(
                    due,
                    second + u64::from(REPORT_EVERY_SECONDS),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    /// Counts one request from `source` under `rule`.
    pub fn hit(&self, source: IpAddr, rule: &Rule, now: Instant) -> Hit {
        let key = key(source, rule);
        let elapsed = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let window_seconds = rule.window_seconds.clamp(1, MAX_WINDOW_SECONDS);
        let length = u64::from(window_seconds) * 1000;
        let index = (elapsed / length) as u32;
        let into = elapsed % length;
        let left = 1.0 - into as f64 / length as f64;
        let retry_after = (length - into).div_ceil(1000).max(1) as u32;
        let second = (elapsed / 1000) as u32;
        let mut shard = self.shard(&key);
        let shard = &mut *shard;
        if !shard.entries.contains_key(&key) {
            if shard.entries.len() >= self.per_shard {
                // The entry that may give way first: if not it, none. Only
                // an entry whose count is gone or far below its threshold
                // gives way; pushing out one near it would let the source it
                // counts start over.
                let stale = shard
                    .expiry
                    .first()
                    .copied()
                    .filter(|(at, _)| *at <= second);
                let Some(stale) = stale else {
                    return Hit {
                        counted: false,
                        count: 0,
                        over: false,
                        retry_after,
                        report: None,
                        mark: false,
                    };
                };
                shard.expiry.remove(&stale);
                shard.entries.remove(&stale.1);
            }
            shard.expiry.insert((second, key));
        }
        let entry = shard.entries.entry(key).or_insert(Entry {
            window_seconds,
            threshold: rule.threshold,
            index,
            current: 0,
            previous: 0,
            evict_at: second,
            reported: second,
            over_reported: 0,
            released_reported: 0,
            last_over: 0,
            over_since: 0,
            marked: 0,
            over: false,
        });
        entry.threshold = rule.threshold;
        if entry.window_seconds != window_seconds {
            // A changed window keeps the counts, as the design says; they are
            // read as if they had been counted in windows of the new length.
            entry.window_seconds = window_seconds;
            entry.index = index;
        }
        if index > entry.index {
            entry.previous = if index == entry.index + 1 {
                entry.current
            } else {
                0
            };
            entry.current = 0;
            entry.index = index;
        }
        // A request that read the clock before another and took the lock
        // after it counts in the current window rather than turning it back.
        entry.current = entry.current.saturating_add(1);
        let count = (f64::from(entry.current) + f64::from(entry.previous) * left)
            .min(f64::from(u32::MAX)) as u32;
        let over = count > rule.threshold;
        let evict_at = entry.evictable();
        if evict_at != entry.evict_at {
            // Moved in the index only when the second changes.
            shard.expiry.remove(&(entry.evict_at, key));
            entry.evict_at = evict_at;
            shard.expiry.insert((evict_at, key));
        }
        // Limiting follows the count; the reports follow `entry.over`, which
        // does not flap with a count hovering at the threshold.
        let report = if over {
            entry.last_over = second;
            entry.over_since = entry.over_since.saturating_add(1);
            if !entry.over {
                entry.over = true;
                // A report held back keeps its count for the next one.
                due(entry.over_reported, second).then(|| {
                    entry.over_reported = second + 1;
                    entry.reported = second;
                    Report::Over {
                        over: std::mem::take(&mut entry.over_since),
                    }
                })
            } else {
                (second.saturating_sub(entry.reported) >= REPORT_EVERY_SECONDS).then(|| {
                    entry.reported = second;
                    Report::Still {
                        over: std::mem::take(&mut entry.over_since),
                    }
                })
            }
        } else if entry.over
            && (u64::from(count) * 10 < u64::from(rule.threshold) * 9
                || second.saturating_sub(entry.last_over) >= window_seconds)
        {
            entry.over = false;
            due(entry.released_reported, second).then(|| {
                entry.released_reported = second + 1;
                Report::Released {
                    over: std::mem::take(&mut entry.over_since),
                }
            })
        } else {
            None
        };
        let mark = over && (report.is_some() || due(entry.marked, second));
        if mark {
            entry.marked = second + 1;
        }
        Hit {
            counted: true,
            count,
            over,
            retry_after,
            report,
            mark,
        }
    }

    /// Drops every count of a source inside one of `networks`, under any
    /// rule and either choice of source: a released network's next request
    /// starts from zero rather than going straight back over a threshold.
    /// Returns how many entries went. A limit in force for them ends with
    /// its count, without a `released` report.
    pub fn forget(&self, networks: &BTreeSet<Network>) -> usize {
        if networks.is_empty() {
            return 0;
        }
        let mut dropped = 0;
        for shard in &self.shards {
            // Every change under the lock is a whole insert or remove.
            let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            let shard = &mut *shard;
            let doomed: Vec<Key> = shard
                .entries
                .keys()
                .filter(|key| networks.contains(&Network::of(key.source())))
                .copied()
                .collect();
            for key in doomed {
                if let Some(entry) = shard.entries.remove(&key) {
                    shard.expiry.remove(&(entry.evict_at, key));
                    dropped += 1;
                }
            }
        }
        dropped
    }

    /// Entries held, for tests and measurements.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entries
                    .len()
            })
            .sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    fn rule(name: &str, per: Per, threshold: u32, window_seconds: u32) -> Rule {
        Rule {
            name: name.to_string(),
            per,
            matching: PathMatch::Prefix,
            path: b"/".to_vec(),
            methods: None,
            threshold,
            window_seconds,
            act: RateAct::Limit,
            identity: Rule::identity_of("ns", "route", name, per),
        }
    }

    #[test]
    fn paths_are_normalised_for_matching() {
        for (raw, expected) in [
            (&b"//api/"[..], &b"/api/"[..]),
            (b"/%61pi/", b"/api/"),
            (b"/API/", b"/api/"),
            (b"/login;x=1", b"/login"),
            (b"/a/../login", b"/login"),
            (b"/../../login", b"/login"),
            (b"/%2561", b"/%61"),
            (b"/a\\b", b"/a/b"),
            (b"/a%2Fb", b"/a/b"),
            (b"/a/./b/", b"/a/b/"),
            (b"/a/b/..", b"/a/"),
            (b"/login?x=/admin", b"/login"),
            (b"", b"/"),
            (b"/", b"/"),
            (b"/..", b"/"),
            (b"/x;a/y", b"/x/y"),
        ] {
            assert_eq!(
                String::from_utf8_lossy(&normalise(raw)),
                String::from_utf8_lossy(expected),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn rules_match_by_prefix_exactly_and_by_method() {
        let mut login = rule("login", Per::Address, 1, 60);
        login.matching = PathMatch::Exact;
        login.path = normalise(b"/Login");
        login.methods = Some(vec![b"POST".to_vec()]);
        assert!(login.applies(b"POST", &RequestPath::of(b"/login/")));
        assert!(login.applies(b"post", &RequestPath::of(b"//LOGIN;jsessionid=1")));
        assert!(!login.applies(b"GET", &RequestPath::of(b"/login")));
        assert!(!login.applies(b"POST", &RequestPath::of(b"/login/x")));
        assert!(!login.applies(b"POST", &RequestPath::of(b"/%256Cogin")));
        let mut root = rule("root", Per::Address, 1, 60);
        root.matching = PathMatch::Exact;
        assert!(root.applies(b"GET", &RequestPath::of(b"/")));
        assert!(!root.applies(b"GET", &RequestPath::of(b"/a")));
        let mut api = rule("api", Per::Address, 1, 60);
        api.path = normalise(b"/api/");
        assert!(api.applies(b"GET", &RequestPath::of(b"/%61pi/v1")));
        assert!(!api.applies(b"GET", &RequestPath::of(b"/api")));
        assert!(!api.applies(b"GET", &RequestPath::of(b"/apiv2")));
        api.path = normalise(b"/api");
        assert!(api.applies(b"GET", &RequestPath::of(b"/apiv2")));
    }

    #[test]
    fn a_count_slides_and_a_limit_recovers() {
        let table = Table::new(1000);
        let rule = rule("burst", Per::Address, 3, 10);
        let source = ip("203.0.113.7");
        let start = table.epoch;
        for _ in 0..3 {
            let hit = table.hit(source, &rule, start);
            assert!(hit.counted && !hit.over, "{hit:?}");
        }
        let fourth = table.hit(source, &rule, start + Duration::from_millis(2500));
        assert!(fourth.over);
        assert_eq!(fourth.count, 4);
        assert_eq!(fourth.report, Some(Report::Over { over: 1 }));
        // Seconds left in the window, rounded up.
        assert_eq!(fourth.retry_after, 8);
        // Limited requests count too.
        let fifth = table.hit(source, &rule, start + Duration::from_millis(9999));
        assert!(fifth.over);
        assert_eq!(fifth.report, None);
        assert_eq!(fifth.retry_after, 1);
        // Halfway into the next window, half of the five still counts: 2 + 1.
        // Under the threshold, so not limited; not yet under 90% of it, nor a
        // whole window since the last request over it, so not yet released.
        let half = table.hit(source, &rule, start + Duration::from_secs(15));
        assert_eq!(half.count, 3);
        assert!(!half.over);
        assert_eq!(half.report, None);
        let later = table.hit(source, &rule, start + Duration::from_secs(20));
        assert!(!later.over);
        assert_eq!(later.report, Some(Report::Released { over: 1 }));
        // Another source is not held with it.
        assert!(
            !table
                .hit(ip("198.51.100.7"), &rule, start + Duration::from_secs(1))
                .over
        );
    }

    #[test]
    fn a_count_hovering_at_its_threshold_is_reported_a_few_times_only() {
        // 30 requests a second against 300 in 10 s: the count sits at the
        // threshold and crosses it back and forth.
        let table = Table::new(1000);
        let rule = rule("hover", Per::Address, 300, 10);
        let source = ip("203.0.113.7");
        let start = table.epoch;
        let mut reports = Vec::new();
        let mut limited = 0;
        for n in 0..(30 * 70) {
            let hit = table.hit(source, &rule, start + Duration::from_millis(n * 1000 / 30));
            limited += u32::from(hit.over);
            reports.extend(hit.report);
        }
        assert!(limited > 0, "never over the threshold");
        assert!(reports.len() <= 4, "{} reports: {reports:?}", reports.len());
    }

    #[test]
    fn a_source_kept_over_is_told_once_a_minute() {
        let table = Table::new(1000);
        let rule = rule("burst", Per::Address, 1, 3600);
        let source = ip("203.0.113.7");
        let start = table.epoch;
        table.hit(source, &rule, start);
        assert_eq!(
            table.hit(source, &rule, start).report,
            Some(Report::Over { over: 1 })
        );
        for second in 1..60 {
            let hit = table.hit(source, &rule, start + Duration::from_secs(second));
            assert_eq!(hit.report, None, "{second}");
        }
        let minute = table.hit(source, &rule, start + Duration::from_secs(60));
        assert_eq!(minute.report, Some(Report::Still { over: 60 }));
    }

    #[test]
    fn forgetting_a_network_drops_its_sources_under_every_rule() {
        let table = Table::new(1000);
        let by_address = rule("a", Per::Address, 1, 60);
        let by_network = rule("n", Per::Network, 1, 60);
        let now = Instant::now();
        let released = [
            ip("198.51.100.7"),
            ip("198.51.100.8"),
            ip("::ffff:198.51.100.9"),
            ip("2001:db8:5:1::1"),
            ip("2001:db8:5:2::1"),
        ];
        let kept = [ip("192.168.1.7"), ip("2001:db8:6::1")];
        for address in released.iter().chain(&kept) {
            table.hit(*address, &by_address, now);
            table.hit(*address, &by_network, now);
        }
        let before = table.len();
        let networks = BTreeSet::from([
            Network::of(ip("198.51.100.1")),
            Network::of(ip("2001:db8:5::1")),
        ]);
        // Per address: three IPv4 sources (the mapped one is one) and two
        // /64s; per network: one /24 and one /48.
        let dropped = table.forget(&networks);
        assert_eq!(dropped, 3 + 2 + 2);
        assert_eq!(table.len(), before - dropped);
        // A forgotten source starts again from one; a kept one goes on.
        assert_eq!(table.hit(released[0], &by_address, now).count, 1);
        assert_eq!(table.hit(kept[0], &by_address, now).count, 2);
        assert_eq!(table.forget(&BTreeSet::new()), 0);
    }

    #[test]
    fn addresses_and_networks_count_apart() {
        let table = Table::new(1000);
        let by_address = rule("a", Per::Address, 1, 60);
        let by_network = rule("n", Per::Network, 1, 60);
        let now = table.epoch;
        table.hit(ip("203.0.113.7"), &by_address, now);
        assert!(!table.hit(ip("203.0.113.8"), &by_address, now).over);
        assert!(table.hit(ip("::ffff:203.0.113.7"), &by_address, now).over);
        table.hit(ip("203.0.113.7"), &by_network, now);
        assert!(table.hit(ip("203.0.113.8"), &by_network, now).over);
        // IPv6: /64 by address, /48 by network.
        table.hit(ip("2001:db8:1:2::1"), &by_address, now);
        assert!(table.hit(ip("2001:db8:1:2::ffff"), &by_address, now).over);
        assert!(!table.hit(ip("2001:db8:1:3::1"), &by_address, now).over);
        table.hit(ip("2001:db8:1:2::1"), &by_network, now);
        assert!(table.hit(ip("2001:db8:1:ffff::1"), &by_network, now).over);
        // NAT64's well-known prefix is the IPv4 client.
        table.hit(ip("198.51.100.1"), &by_address, now);
        assert!(table.hit(ip("64:ff9b::c633:6401"), &by_address, now).over);
    }

    #[test]
    fn names_and_routes_count_apart_and_a_new_threshold_keeps_counts() {
        let table = Table::new(1000);
        let now = table.epoch;
        let source = ip("203.0.113.7");
        let first = rule("a", Per::Address, 1, 60);
        table.hit(source, &first, now);
        assert!(!table.hit(source, &rule("b", Per::Address, 1, 60), now).over);
        let mut elsewhere = first.clone();
        elsewhere.identity = Rule::identity_of("ns", "other", "a", Per::Address);
        assert!(!table.hit(source, &elsewhere, now).over);
        let mut changed = first.clone();
        changed.threshold = 2;
        changed.window_seconds = 120;
        assert_eq!(table.hit(source, &changed, now).count, 2);
    }

    /// Sources that land in the shard of `first`, by trying.
    fn same_shard(table: &Table, rule: &Rule, first: IpAddr, count: usize) -> Vec<IpAddr> {
        let at = |source| (table.hasher.hash_one(key(source, rule)) % SHARDS as u64) as usize;
        let wanted = at(first);
        (1..u32::MAX)
            .map(|n| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)))
            .filter(|source| at(*source) == wanted)
            .take(count)
            .collect()
    }

    #[test]
    fn entries_near_their_threshold_are_never_evicted() {
        // One entry per shard; a quarter of the threshold is 2.
        let table = Table::new(SHARDS);
        let rule = rule("burst", Per::Address, 8, 10);
        let start = table.epoch;
        let held = ip("203.0.113.7");
        let newcomer = same_shard(&table, &rule, held, 1)[0];
        for _ in 0..3 {
            table.hit(held, &rule, start);
        }
        for second in [0, 1, 5, 9] {
            let hit = table.hit(newcomer, &rule, start + Duration::from_secs(second));
            assert!(
                !hit.counted,
                "evicted an entry near its threshold at {second} s"
            );
        }
        // An entry over its threshold is not evicted either.
        for _ in 0..10 {
            table.hit(held, &rule, start + Duration::from_secs(9));
        }
        assert!(
            !table
                .hit(newcomer, &rule, start + Duration::from_secs(9))
                .counted
        );
        assert_eq!(
            table.hit(held, &rule, start + Duration::from_secs(9)).count,
            14
        );
        // Two windows after it was last seen, its counts are gone.
        let taken = table.hit(newcomer, &rule, start + Duration::from_secs(29));
        assert!(taken.counted);
        assert_eq!(taken.count, 1);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn one_request_per_source_cannot_fill_the_table() {
        // The cheap fill: the longest window, one request from each of many
        // sources. Every entry stays far below the threshold, so new sources
        // are still counted, and a source over the threshold is still held.
        let table = Table::new(4 * SHARDS);
        let rule = rule("slow", Per::Address, 100, 3600);
        let now = table.epoch;
        for n in 0..20_000u32 {
            table.hit(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + n)), &rule, now);
        }
        assert_eq!(table.len(), 4 * SHARDS);
        let attacker = ip("203.0.113.7");
        for n in 0..100 {
            assert!(table.hit(attacker, &rule, now).counted, "request {n}");
        }
        let over = table.hit(attacker, &rule, now);
        assert!(over.counted && over.over, "{over:?}");
        for n in 0..1000u32 {
            let other = IpAddr::V4(Ipv4Addr::from(0x0c00_0000 + n));
            assert!(table.hit(other, &rule, now).counted, "source {n}");
        }
        // The one over its threshold was not pushed out by them.
        assert!(table.hit(attacker, &rule, now).over);
    }

    #[test]
    fn a_full_table_counts_nothing_and_says_so_once_a_minute() {
        let table = Table::new(SHARDS);
        let rule = rule("burst", Per::Address, 1, 60);
        let now = table.epoch;
        let held = ip("203.0.113.7");
        let others = same_shard(&table, &rule, held, 5);
        // Over its threshold: it does not give way.
        table.hit(held, &rule, now);
        table.hit(held, &rule, now);
        for other in &others {
            for _ in 0..3 {
                let hit = table.hit(*other, &rule, now);
                assert!(!hit.counted && !hit.over);
            }
        }
        assert!(table.hit(held, &rule, now).over);
        assert!(table.report_full(now));
        assert!(!table.report_full(now + Duration::from_secs(59)));
        assert!(table.report_full(now + Duration::from_secs(60)));
    }

    #[test]
    fn a_prefix_is_not_left_by_decoded_separators() {
        let mut api = rule("api", Per::Address, 1, 60);
        api.path = normalise(b"/api/");
        for target in [
            &b"/api/x%2F..%2F..%2Fy"[..],
            b"/api/x\\..\\..\\y",
            b"/API//x;p=1/y",
        ] {
            assert!(
                api.applies(b"GET", &RequestPath::of(target)),
                "{}",
                String::from_utf8_lossy(target)
            );
        }
        assert_eq!(normalise(b"/api/x%2F..%2F..%2Fy"), b"/y");
        assert!(!api.applies(b"GET", &RequestPath::of(b"/other/x")));
    }

    fn rule_named_hour() -> Rule {
        rule("filler", Per::Address, 100, 3600)
    }

    /// Of `count` sources never seen, how many are counted at `now`.
    fn newcomers_counted(table: &Table, rule: &Rule, now: Instant, base: u32, count: u32) -> u32 {
        (0..count)
            .filter(|n| {
                table
                    .hit(IpAddr::V4(Ipv4Addr::from(base + n)), rule, now)
                    .counted
            })
            .count() as u32
    }

    #[test]
    fn sources_held_above_a_quarter_do_not_shut_new_ones_out() {
        // A thousand sources with 26 requests each against 100 an hour sit
        // above a quarter of the threshold for over an hour; the rest of the
        // table is one-request sources. The new ones take those places.
        let table = Table::new(200_000);
        let rule = rule("hour", Per::Address, 100, 3600);
        let start = table.epoch;
        for n in 0..1000u32 {
            for _ in 0..26 {
                table.hit(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + n)), &rule, start);
            }
        }
        // Seen later, so the held ones come first in any order by when they
        // were last seen: more of them per shard than a fixed number of
        // candidates looked at would get past.
        let filled = start + Duration::from_secs(10);
        for n in 0..300_000u32 {
            table.hit(IpAddr::V4(Ipv4Addr::from(0x2000_0000 + n)), &rule, filled);
        }
        assert_eq!(table.len(), 200_000);
        let later = start + Duration::from_secs(20);
        assert_eq!(
            newcomers_counted(&table, &rule, later, 0x4000_0000, 1000),
            1000
        );
    }

    #[test]
    fn sources_kept_over_a_short_rule_do_not_shut_new_ones_out() {
        // A thousand sources at 3 a second against 2 a second: two windows
        // of a second after they were last seen is always the earliest time
        // in the table, ahead of a table full of one-request sources under an
        // hour's rule.
        let table = Table::new(200_000);
        let rule = rule("second", Per::Address, 2, 1);
        let hour = rule_named_hour();
        let start = table.epoch;
        for n in 0..300_000u32 {
            table.hit(IpAddr::V4(Ipv4Addr::from(0x2000_0000 + n)), &hour, start);
        }
        for second in 0..5u64 {
            let now = start + Duration::from_millis(second * 1000 + 100);
            for n in 0..1000u32 {
                for _ in 0..3 {
                    table.hit(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + n)), &rule, now);
                }
            }
        }
        let now = start + Duration::from_millis(4500);
        assert_eq!(
            newcomers_counted(&table, &rule, now, 0x4000_0000, 1000),
            1000
        );
        // Still held back themselves.
        assert!(
            table
                .hit(IpAddr::V4(Ipv4Addr::from(0x0b00_0000)), &rule, now)
                .over
        );
    }

    #[test]
    fn a_report_held_back_keeps_its_count_and_the_minute_is_still_marked() {
        let table = Table::new(1000);
        let rule = rule("flap", Per::Address, 1, 1);
        let source = ip("203.0.113.7");
        let start = table.epoch;
        table.hit(source, &rule, start);
        let over = table.hit(source, &rule, start);
        assert_eq!(over.report, Some(Report::Over { over: 1 }));
        assert!(over.mark);
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(
            table.hit(source, &rule, at(2)).report,
            Some(Report::Released { over: 0 })
        );
        // Over again within the minute: not reported, not marked again.
        let again = table.hit(source, &rule, at(2));
        assert!(again.over);
        assert_eq!(again.report, None);
        assert!(!again.mark);
        // Released again within the minute of the last release: held back.
        assert_eq!(table.hit(source, &rule, at(61)).report, None);
        // The next report carries the request held back with it.
        let next = table.hit(source, &rule, at(61));
        assert_eq!(next.report, Some(Report::Over { over: 2 }));
        assert!(next.mark);
        // Kept over without a report for a minute, a request is marked.
        let mut marked = 0;
        for second in 62..125 {
            for _ in 0..3 {
                let hit = table.hit(source, &rule, at(second));
                marked += u32::from(hit.mark);
                assert!(hit.report.is_none() || hit.mark);
            }
        }
        assert!(marked >= 1, "no request marked in a minute");
    }
}
