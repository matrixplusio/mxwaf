//! Traffic statistics (`docs/design/traffic-stats.md`): every request that
//! ends is counted under its route in the state of the worker that served
//! it; a reporter thread takes each worker's finished minutes and 5-second
//! slots and writes them as `summary` and `rate` messages to the event
//! output. Ordinary requests are never written one by one.
//!
//! The hot path takes only its own worker's lock, which the reporter takes
//! once a slot, and makes bounded updates: every table here has a size
//! limit, and what goes past it is folded or counted as other, never kept.

pub(crate) mod fold;
pub(crate) mod hll;
pub(crate) mod message;
pub(crate) mod report;
pub(crate) mod siphash;
pub(crate) mod top;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hll::Hll;
use siphash::Key;
use top::Top;

/// `traffic_routes_max` by default.
pub(crate) const DEFAULT_ROUTES_MAX: usize = 256;
/// The most `traffic_routes_max` may be: 30 KiB a route and worker.
pub(crate) const MAX_ROUTES_MAX: usize = 4096;
/// `traffic_part_bytes` by default and its bounds: a UDP payload at most,
/// and room for the count units at least.
pub(crate) const DEFAULT_PART_BYTES: usize = 60_000;
pub(crate) const MIN_PART_BYTES: usize = 1024;
pub(crate) const MAX_PART_BYTES: usize = 65_507;
/// Entries of the top tables (section 3 of the design).
pub(crate) const TOP_K: usize = 32;
pub(crate) const NETWORK_K: usize = 64;
/// Status codes, behaviour signals, rate rules and list entries kept apart
/// for one route.
pub(crate) const MAX_CODES: usize = 32;
pub(crate) const MAX_SIGNALS: usize = 32;
pub(crate) const MAX_RATE_RULES: usize = 16;
/// Upper bounds of the time-in-WAF buckets, in microseconds; the last is
/// unbounded. Part of the format: changing them takes a new `version`.
pub(crate) const LATENCY_BOUNDS: [u64; 15] = [
    10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 20_000, 50_000, 100_000, 200_000,
    500_000,
];
/// Seconds of one rate slot.
pub(crate) const RATE_STEP: u64 = 5;
/// Finished minutes and slots a worker holds for the reporter. One that
/// does not keep up loses the oldest, counted.
const KEPT_MINUTES: usize = 3;
const KEPT_SLOTS: usize = 12;

/// The settings of the feature, from the filter's configuration.
pub(crate) struct Traffic {
    pub(crate) key: Key,
    /// The key was drawn by this process: sketches do not merge with other
    /// processes'.
    pub(crate) random_key: bool,
    pub(crate) routes_max: usize,
    pub(crate) part_bytes: usize,
    /// Where messages go: the same destination as `event_log`, with a
    /// sender of its own. `None` without `event_log`, every message then
    /// counted as `unavailable`.
    pub(crate) sink: Option<crate::events::Sink>,
}

/// How a request ended, the strongest kept: a refusal over a recorded match
/// over a pass for want of a judgment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Outcome {
    #[default]
    Clean,
    Unjudged,
    Recorded,
    Blocked,
}

/// What the access list did to a request, read from Envoy's response code
/// details (unverified on a real Envoy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListRefusal {
    /// No allow entry matched.
    AllowMiss,
    /// A deny entry matched; which one is not known yet.
    Other,
}

/// One request, as the statistics see it once it ends.
#[derive(Debug, Default)]
pub(crate) struct Sample {
    pub(crate) namespace: String,
    pub(crate) route: String,
    pub(crate) client: Option<IpAddr>,
    pub(crate) method_get: bool,
    /// Raw, folded when counted.
    pub(crate) host: Vec<u8>,
    pub(crate) path: Vec<u8>,
    pub(crate) referer: Option<Vec<u8>>,
    pub(crate) user_agent: Option<Vec<u8>>,
    pub(crate) status: Option<u16>,
    /// The response's media type is `text/html`.
    pub(crate) html: bool,
    /// The module or the access list answered, not the backend.
    pub(crate) waf_reply: bool,
    pub(crate) outcome: Outcome,
    /// Time spent in the module's callbacks.
    pub(crate) spent: Duration,
    /// Behaviour signals, by id.
    pub(crate) signals: Vec<String>,
    /// Record, challenge, ban.
    pub(crate) actions: [u32; 3],
    /// Asked, passed, invalid or expired.
    pub(crate) challenge: [u32; 3],
    /// Rate rules that answered 429, and those a source began to exceed.
    pub(crate) rate_limited: Vec<String>,
    pub(crate) rate_started: Vec<String>,
    pub(crate) list: Option<ListRefusal>,
}

impl Sample {
    pub(crate) fn mark(&mut self, outcome: Outcome) {
        self.outcome = self.outcome.max(outcome);
    }
}

/// `namespace`, `route`; both empty for the gateway itself.
pub(crate) type RouteKey = (String, String);

/// Responses by status class: `1xx` to `5xx`, then `none`.
pub(crate) type Classes = [u64; 6];

/// One route's minute.
#[derive(Debug, Clone)]
pub(crate) struct RouteStats {
    pub(crate) requests: u64,
    pub(crate) page_views: u64,
    pub(crate) blocked: u64,
    pub(crate) recorded: u64,
    pub(crate) unjudged: u64,
    pub(crate) waf: Classes,
    pub(crate) upstream: Classes,
    /// Asked, passed, invalid.
    pub(crate) challenge: [u64; 3],
    /// Record, challenge, ban.
    pub(crate) actions: [u64; 3],
    pub(crate) allow_miss: u64,
    pub(crate) list_other: u64,
    /// Requests of routes past `traffic_routes_max` counted here.
    pub(crate) folded_routes: u64,
    /// Same-site referrers, kept out of the referring host top.
    pub(crate) referrer_internal: u64,
    /// (code, by the WAF, count), at most [`MAX_CODES`]; the rest in
    /// `codes_other`.
    pub(crate) codes: Vec<(u16, bool, u64)>,
    pub(crate) codes_other: u64,
    pub(crate) latency: [u64; 16],
    pub(crate) signals: Vec<(String, u64)>,
    pub(crate) signals_other: u64,
    /// (rule, limited, started), at most [`MAX_RATE_RULES`]; a route has no
    /// more rules than that.
    pub(crate) rate: Vec<(String, u64, u64)>,
    pub(crate) addresses: Hll,
    pub(crate) visitors: Hll,
    pub(crate) top_user_agent: Top,
    pub(crate) top_referrer_host: Top,
    pub(crate) top_referrer_page: Top,
    pub(crate) top_host: Top,
    pub(crate) top_page: Top,
    pub(crate) networks: Top,
    pub(crate) networks_blocked: Top,
}

impl Default for RouteStats {
    fn default() -> Self {
        Self {
            requests: 0,
            page_views: 0,
            blocked: 0,
            recorded: 0,
            unjudged: 0,
            waf: [0; 6],
            upstream: [0; 6],
            challenge: [0; 3],
            actions: [0; 3],
            allow_miss: 0,
            list_other: 0,
            folded_routes: 0,
            referrer_internal: 0,
            codes: Vec::new(),
            codes_other: 0,
            latency: [0; 16],
            signals: Vec::new(),
            signals_other: 0,
            rate: Vec::new(),
            addresses: Hll::default(),
            visitors: Hll::default(),
            top_user_agent: Top::new(TOP_K),
            top_referrer_host: Top::new(TOP_K),
            top_referrer_page: Top::new(TOP_K),
            top_host: Top::new(TOP_K),
            top_page: Top::new(TOP_K),
            networks: Top::new(NETWORK_K),
            networks_blocked: Top::new(NETWORK_K),
        }
    }
}

/// The latency bucket of `spent`, rounded up to the microsecond so that a
/// bucket's bound is never less than what it holds.
pub(crate) fn latency_bucket(spent: Duration) -> usize {
    let micros = spent.as_nanos().div_ceil(1000);
    LATENCY_BOUNDS
        .iter()
        .position(|&bound| micros <= u128::from(bound))
        .unwrap_or(LATENCY_BOUNDS.len())
}

fn class(status: Option<u16>) -> usize {
    match status {
        Some(code @ 100..=599) => usize::from(code / 100) - 1,
        _ => 5,
    }
}

/// Adds `count` under `name` in a table of at most `most` names, the rest
/// to `other`.
fn bump(table: &mut Vec<(String, u64)>, other: &mut u64, most: usize, name: &str, count: u64) {
    if let Some((_, kept)) = table.iter_mut().find(|(kept, _)| kept == name) {
        *kept = kept.saturating_add(count);
    } else if table.len() < most {
        table.push((name.to_string(), count));
    } else {
        *other = other.saturating_add(count);
    }
}

fn address_bytes(address: IpAddr) -> Vec<u8> {
    match address.to_canonical() {
        IpAddr::V4(v4) => [&[4u8][..], &v4.octets()].concat(),
        IpAddr::V6(v6) => [&[6u8][..], &v6.octets()].concat(),
    }
}

impl RouteStats {
    fn count_code(&mut self, code: u16, waf: bool, count: u64) {
        match self
            .codes
            .iter()
            .position(|(kept, by, _)| *kept == code && *by == waf)
        {
            Some(at) => self.codes[at].2 += count,
            None if self.codes.len() < MAX_CODES => self.codes.push((code, waf, count)),
            None => self.codes_other += count,
        }
    }

    fn record(&mut self, key: Key, sample: &Sample) {
        self.requests += 1;
        let blocked = sample.outcome == Outcome::Blocked;
        match sample.outcome {
            Outcome::Blocked => self.blocked += 1,
            Outcome::Recorded => self.recorded += 1,
            Outcome::Unjudged => self.unjudged += 1,
            Outcome::Clean => {}
        }
        let classes = if sample.waf_reply {
            &mut self.waf
        } else {
            &mut self.upstream
        };
        classes[class(sample.status)] += 1;
        match sample.status {
            Some(code @ 100..=599) => self.count_code(code, sample.waf_reply, 1),
            // Not a status code HTTP knows: the store takes 100 to 599 only,
            // and drops a whole summary naming another.
            Some(_) => self.codes_other += 1,
            None => {}
        }
        if sample.method_get
            && !sample.waf_reply
            && sample.html
            && sample.status.is_some_and(|code| (200..300).contains(&code))
        {
            self.page_views += 1;
        }
        self.latency[latency_bucket(sample.spent)] += 1;
        for (index, count) in sample.challenge.iter().enumerate() {
            self.challenge[index] += u64::from(*count);
        }
        for (index, count) in sample.actions.iter().enumerate() {
            self.actions[index] += u64::from(*count);
        }
        match sample.list {
            Some(ListRefusal::AllowMiss) => self.allow_miss += 1,
            Some(ListRefusal::Other) => self.list_other += 1,
            None => {}
        }
        for signal in &sample.signals {
            bump(
                &mut self.signals,
                &mut self.signals_other,
                MAX_SIGNALS,
                signal,
                1,
            );
        }
        for (names, limited) in [(&sample.rate_limited, true), (&sample.rate_started, false)] {
            for name in names {
                let at = match self.rate.iter().position(|(kept, _, _)| kept == name) {
                    Some(at) => Some(at),
                    None if self.rate.len() < MAX_RATE_RULES => {
                        self.rate.push((name.clone(), 0, 0));
                        Some(self.rate.len() - 1)
                    }
                    None => None,
                };
                if let Some(at) = at {
                    if limited {
                        self.rate[at].1 += 1;
                    } else {
                        self.rate[at].2 += 1;
                    }
                }
            }
        }
        if let Some(address) = sample.client {
            let bytes = address_bytes(address);
            self.addresses.add(siphash::hash(key, &[&bytes]));
            let agent = sample.user_agent.as_deref().unwrap_or_default();
            self.visitors.add(siphash::hash(key, &[&bytes, agent]));
            let network = fold::network(address);
            self.networks.add(&network, false);
            if blocked {
                self.networks_blocked.add(&network, false);
            }
        }
        if let Some(agent) = &sample.user_agent {
            self.top_user_agent.add(&fold::user_agent(agent), false);
        }
        let host = fold::host(&sample.host);
        if let Some((from_host, from_page)) = sample.referer.as_deref().and_then(fold::referer) {
            if from_host == host {
                self.referrer_internal += 1;
            } else {
                self.top_referrer_host.add(&from_host, false);
            }
            self.top_referrer_page.add(&from_page, false);
        }
        self.top_host.add(&host, false);
        self.top_page.add(&fold::page(&sample.path), blocked);
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.requests += other.requests;
        self.page_views += other.page_views;
        self.blocked += other.blocked;
        self.recorded += other.recorded;
        self.unjudged += other.unjudged;
        for (mine, theirs) in self.waf.iter_mut().zip(other.waf) {
            *mine += theirs;
        }
        for (mine, theirs) in self.upstream.iter_mut().zip(other.upstream) {
            *mine += theirs;
        }
        for (mine, theirs) in self.challenge.iter_mut().zip(other.challenge) {
            *mine += theirs;
        }
        for (mine, theirs) in self.actions.iter_mut().zip(other.actions) {
            *mine += theirs;
        }
        self.allow_miss += other.allow_miss;
        self.list_other += other.list_other;
        self.folded_routes += other.folded_routes;
        self.referrer_internal += other.referrer_internal;
        self.codes_other += other.codes_other;
        for &(code, waf, count) in &other.codes {
            self.count_code(code, waf, count);
        }
        for (mine, theirs) in self.latency.iter_mut().zip(other.latency) {
            *mine += theirs;
        }
        self.signals_other += other.signals_other;
        for (name, count) in &other.signals {
            bump(
                &mut self.signals,
                &mut self.signals_other,
                MAX_SIGNALS,
                name,
                *count,
            );
        }
        for (name, limited, started) in &other.rate {
            match self.rate.iter().position(|(kept, _, _)| kept == name) {
                Some(at) => {
                    self.rate[at].1 += limited;
                    self.rate[at].2 += started;
                }
                None if self.rate.len() < MAX_RATE_RULES => {
                    self.rate.push((name.clone(), *limited, *started));
                }
                None => {}
            }
        }
        self.addresses.merge(&other.addresses);
        self.visitors.merge(&other.visitors);
        self.top_user_agent.merge(&other.top_user_agent);
        self.top_referrer_host.merge(&other.top_referrer_host);
        self.top_referrer_page.merge(&other.top_referrer_page);
        self.top_host.merge(&other.top_host);
        self.top_page.merge(&other.top_page);
        self.networks.merge(&other.networks);
        self.networks_blocked.merge(&other.networks_blocked);
    }
}

/// One minute of every route a worker served.
#[derive(Debug, Default)]
pub(crate) struct Table {
    pub(crate) routes: HashMap<RouteKey, Box<RouteStats>>,
}

impl Table {
    /// The stats `key` counts under: its own, or the gateway's once
    /// `routes_max` routes are tracked. Whether it was folded.
    fn entry(&mut self, key: &RouteKey, routes_max: usize) -> (&mut RouteStats, bool) {
        let gateway = key.0.is_empty() && key.1.is_empty();
        let known = self.routes.contains_key(key);
        let folded = !gateway && !known && self.routes.len() >= routes_max;
        if folded {
            let stats = self
                .routes
                .entry((String::new(), String::new()))
                .or_default();
            stats.folded_routes += 1;
            return (stats, true);
        }
        (self.routes.entry(key.clone()).or_default(), false)
    }

    /// Adds `other` route by route, folding routes past `routes_max` into
    /// the gateway's. How many requests were folded here.
    pub(crate) fn merge(&mut self, other: Table, routes_max: usize) -> u64 {
        let mut folded = 0;
        for (key, stats) in other.routes {
            let gateway = key.0.is_empty() && key.1.is_empty();
            if let Some(kept) = self.routes.get_mut(&key) {
                kept.merge(&stats);
            } else if gateway || self.routes.len() < routes_max {
                self.routes.insert(key, stats);
            } else {
                folded += stats.requests;
                let kept = self
                    .routes
                    .entry((String::new(), String::new()))
                    .or_default();
                kept.merge(&stats);
                kept.folded_routes += stats.requests;
            }
        }
        folded
    }
}

/// One 5-second slot: requests and blocks by route.
#[derive(Debug, Default)]
pub(crate) struct Rates {
    pub(crate) routes: HashMap<RouteKey, [u64; 2]>,
    /// Routes past `traffic_routes_max`.
    pub(crate) other: [u64; 2],
}

impl Rates {
    fn slot(&mut self, key: &RouteKey, routes_max: usize) -> &mut [u64; 2] {
        if !self.routes.contains_key(key) {
            if self.routes.len() >= routes_max {
                return &mut self.other;
            }
            self.routes.insert(key.clone(), [0, 0]);
        }
        self.routes.get_mut(key).unwrap_or(&mut self.other)
    }

    fn record(&mut self, key: &RouteKey, blocked: bool, routes_max: usize) {
        let count = self.slot(key, routes_max);
        count[0] += 1;
        count[1] += u64::from(blocked);
    }

    pub(crate) fn merge(&mut self, other: Rates, routes_max: usize) {
        for (key, [requests, blocked]) in other.routes {
            let count = self.slot(&key, routes_max);
            count[0] += requests;
            count[1] += blocked;
        }
        self.other[0] += other.other[0];
        self.other[1] += other.other[1];
    }
}

/// One worker's state: the minute and slot being counted, and the finished
/// ones the reporter has not taken yet.
#[derive(Debug, Default)]
pub(crate) struct Worker {
    minute: u64,
    table: Table,
    finished: Vec<(u64, Table)>,
    slot: u64,
    rates: Rates,
    finished_rates: Vec<(u64, Rates)>,
    /// Routes of finished minutes dropped because the reporter did not
    /// take them in time.
    lost: u64,
}

/// What recording one request came to, for the counters.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) folded: bool,
}

fn seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Worker {
    fn roll(&mut self, now: SystemTime) {
        let secs = seconds(now);
        let (minute, slot) = (secs / 60, secs / RATE_STEP);
        if minute != self.minute {
            let table = std::mem::take(&mut self.table);
            if !table.routes.is_empty() {
                self.finished.push((self.minute, table));
                if self.finished.len() > KEPT_MINUTES {
                    let (_, gone) = self.finished.remove(0);
                    self.lost += gone.routes.len() as u64;
                }
            }
            self.minute = minute;
        }
        if slot != self.slot {
            let rates = std::mem::take(&mut self.rates);
            if !rates.routes.is_empty() || rates.other != [0, 0] {
                self.finished_rates.push((self.slot, rates));
                if self.finished_rates.len() > KEPT_SLOTS {
                    self.finished_rates.remove(0);
                }
            }
            self.slot = slot;
        }
    }

    pub(crate) fn record(
        &mut self,
        traffic: &Traffic,
        sample: &Sample,
        now: SystemTime,
    ) -> Recorded {
        self.roll(now);
        let key = (sample.namespace.clone(), sample.route.clone());
        let (stats, folded) = self.table.entry(&key, traffic.routes_max);
        stats.record(traffic.key, sample);
        self.rates
            .record(&key, sample.outcome == Outcome::Blocked, traffic.routes_max);
        Recorded { folded }
    }

    /// The minutes before `now`'s, and how many routes were lost since last
    /// asked.
    pub(crate) fn take_minutes(&mut self, now: SystemTime) -> (Vec<(u64, Table)>, u64) {
        self.roll(now);
        (
            std::mem::take(&mut self.finished),
            std::mem::take(&mut self.lost),
        )
    }

    /// The slots before `now`'s.
    pub(crate) fn take_slots(&mut self, now: SystemTime) -> Vec<(u64, Rates)> {
        self.roll(now);
        std::mem::take(&mut self.finished_rates)
    }
}

/// Every worker's state, for the reporter to walk.
static WORKERS: Mutex<Vec<Arc<Mutex<Worker>>>> = Mutex::new(Vec::new());

thread_local! {
    static OWN: Arc<Mutex<Worker>> = {
        let worker = Arc::new(Mutex::new(Worker::default()));
        WORKERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&worker));
        worker
    };
}

/// Counts one request in this thread's worker state.
pub(crate) fn record(traffic: &Traffic, sample: &Sample) -> Recorded {
    let now = SystemTime::now();
    OWN.with(|worker| {
        // Nothing under the lock panics; were it poisoned, the counts are
        // still whole.
        worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(traffic, sample, now)
    })
}

pub(crate) fn workers() -> Vec<Arc<Mutex<Worker>>> {
    WORKERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The time of `minute` or a slot's start, as messages write it.
pub(crate) fn whole_seconds(secs: u64) -> String {
    let stamp = crate::events::timestamp(UNIX_EPOCH + Duration::from_secs(secs));
    // `YYYY-MM-DDTHH:MM:SS.mmmZ` without the milliseconds, always zero here.
    format!("{}Z", &stamp[..19])
}

/// Random bytes from the system, for the instance id and a key of the
/// process's own.
pub(crate) fn random_bytes<const N: usize>() -> Option<[u8; N]> {
    use std::io::Read as _;
    let mut bytes = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .ok()?;
    Some(bytes)
}

/// This process's id in messages: 16 hex digits drawn when first asked.
pub(crate) fn instance() -> &'static str {
    static INSTANCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    INSTANCE.get_or_init(|| {
        let bytes: [u8; 8] = random_bytes().unwrap_or_else(|| {
            // No system randomness: the hasher's own seed, drawn from the
            // system by other means, with the clock and process id.
            use std::hash::{BuildHasher as _, Hasher as _};
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u128(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
            );
            hasher.write_u32(std::process::id());
            hasher.finish().to_le_bytes()
        });
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    })
}

/// Takes this thread's finished minutes: what a test recorded through the
/// filter.
#[cfg(test)]
pub(crate) fn take_own(now: SystemTime) -> Vec<(u64, Table)> {
    OWN.with(|worker| {
        worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_minutes(now)
            .0
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Held by tests that read the reporter's counts, which are global.
    pub(crate) fn counts_lock() -> std::sync::MutexGuard<'static, ()> {
        static COUNTS: Mutex<()> = Mutex::new(());
        COUNTS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn traffic(routes_max: usize) -> Traffic {
        Traffic {
            key: Key::from_bytes(*b"0123456789abcdef"),
            random_key: false,
            routes_max,
            part_bytes: DEFAULT_PART_BYTES,
            sink: None,
        }
    }

    pub(crate) fn sample(namespace: &str, route: &str) -> Sample {
        Sample {
            namespace: namespace.to_string(),
            route: route.to_string(),
            client: Some("203.0.113.7".parse().expect("address")),
            method_get: true,
            host: b"Shop.Example:443".to_vec(),
            path: b"/products/12345".to_vec(),
            referer: Some(b"https://news.example/story".to_vec()),
            user_agent: Some(b"Mozilla/5.0".to_vec()),
            status: Some(200),
            html: true,
            spent: Duration::from_micros(42),
            ..Sample::default()
        }
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn counts_what_the_design_lists() {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        let t = 1_800_000_000; // a whole minute
        worker.record(&traffic, &sample("shop", "web"), at(t));
        let mut blocked = sample("shop", "web");
        blocked.outcome = Outcome::Blocked;
        blocked.waf_reply = true;
        blocked.status = Some(403);
        blocked.client = Some("198.51.100.1".parse().expect("address"));
        blocked.spent = Duration::from_micros(2_500);
        worker.record(&traffic, &blocked, at(t + 1));
        let mut gone = sample("shop", "web");
        gone.status = None;
        gone.outcome = Outcome::Unjudged;
        gone.referer = Some(b"https://shop.example/".to_vec());
        worker.record(&traffic, &gone, at(t + 2));
        let (minutes, lost) = worker.take_minutes(at(t + 60));
        assert_eq!(lost, 0);
        assert_eq!(minutes.len(), 1);
        assert_eq!(minutes[0].0, t / 60);
        let stats = &minutes[0].1.routes[&("shop".to_string(), "web".to_string())];
        assert_eq!(stats.requests, 3);
        assert_eq!(stats.page_views, 1);
        assert_eq!((stats.blocked, stats.recorded, stats.unjudged), (1, 0, 1));
        assert_eq!(stats.upstream, [0, 1, 0, 0, 0, 1]);
        assert_eq!(stats.waf, [0, 0, 0, 1, 0, 0]);
        assert_eq!(stats.codes, vec![(200, false, 1), (403, true, 1)]);
        assert_eq!(stats.latency[2], 2);
        assert_eq!(stats.latency[8], 1);
        assert_eq!(stats.referrer_internal, 1);
        assert_eq!(stats.top_referrer_host.total(), 2);
        assert_eq!(stats.top_page.sorted()[0].key, "/products/{n}");
        assert_eq!(stats.top_page.sorted()[0].blocked, 1);
        assert_eq!(stats.top_host.sorted()[0].key, "shop.example");
        assert_eq!(stats.networks.total(), 3);
        assert_eq!(stats.networks_blocked.sorted()[0].key, "198.51.100.0/24");
        assert!((stats.addresses.estimate() - 2.0).abs() < 0.5);
        assert!((stats.visitors.estimate() - 2.0).abs() < 0.5);
        // Taken once.
        assert!(worker.take_minutes(at(t + 61)).0.is_empty());
    }

    #[test]
    fn the_minute_in_progress_is_not_taken() {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        worker.record(&traffic, &sample("shop", "web"), at(600));
        assert!(worker.take_minutes(at(659)).0.is_empty());
        assert_eq!(worker.take_minutes(at(660)).0.len(), 1);
    }

    #[test]
    fn routes_past_the_bound_fold_into_the_gateway() {
        let traffic = traffic(2);
        let mut worker = Worker::default();
        let mut folded = 0;
        for name in ["a", "b", "c", "d"] {
            folded += u32::from(
                worker
                    .record(&traffic, &sample("shop", name), at(600))
                    .folded,
            );
        }
        // The gateway's own requests never fold.
        assert!(!worker.record(&traffic, &sample("", ""), at(600)).folded);
        assert_eq!(folded, 2);
        let (minutes, _) = worker.take_minutes(at(660));
        let table = &minutes[0].1;
        assert_eq!(table.routes.len(), 3);
        let gateway = &table.routes[&(String::new(), String::new())];
        assert_eq!((gateway.requests, gateway.folded_routes), (3, 2));
    }

    #[test]
    fn merging_across_workers_keeps_the_bound() {
        let traffic = traffic(2);
        let mut one = Worker::default();
        let mut two = Worker::default();
        one.record(&traffic, &sample("shop", "a"), at(600));
        one.record(&traffic, &sample("shop", "b"), at(600));
        two.record(&traffic, &sample("shop", "c"), at(600));
        two.record(&traffic, &sample("shop", "a"), at(600));
        let mut merged = Table::default();
        assert_eq!(merged.merge(one.take_minutes(at(660)).0.remove(0).1, 2), 0);
        assert_eq!(merged.merge(two.take_minutes(at(660)).0.remove(0).1, 2), 1);
        assert_eq!(
            merged.routes[&("shop".to_string(), "a".to_string())].requests,
            2
        );
        let gateway = &merged.routes[&(String::new(), String::new())];
        assert_eq!((gateway.requests, gateway.folded_routes), (1, 1));
    }

    #[test]
    fn a_reporter_that_falls_behind_loses_the_oldest_minutes_counted() {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        for minute in 10..15 {
            worker.record(&traffic, &sample("shop", "web"), at(minute * 60));
        }
        let (minutes, lost) = worker.take_minutes(at(15 * 60));
        assert_eq!(minutes.len(), KEPT_MINUTES);
        assert_eq!(lost, 2);
        assert_eq!(minutes[0].0, 12);
    }

    #[test]
    fn slots_count_requests_and_blocks_every_five_seconds() {
        let traffic = traffic(1);
        let mut worker = Worker::default();
        worker.record(&traffic, &sample("shop", "web"), at(600));
        let mut blocked = sample("shop", "web");
        blocked.outcome = Outcome::Blocked;
        worker.record(&traffic, &blocked, at(604));
        worker.record(&traffic, &sample("shop", "api"), at(604));
        worker.record(&traffic, &sample("shop", "web"), at(605));
        let slots = worker.take_slots(at(606));
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].0, 120);
        assert_eq!(
            slots[0].1.routes[&("shop".to_string(), "web".to_string())],
            [2, 1]
        );
        assert_eq!(slots[0].1.other, [1, 0]);
    }

    #[test]
    fn latency_buckets_are_the_designs() {
        let us = Duration::from_micros;
        assert_eq!(latency_bucket(Duration::ZERO), 0);
        assert_eq!(latency_bucket(us(10)), 0);
        assert_eq!(latency_bucket(Duration::from_nanos(10_001)), 1);
        assert_eq!(latency_bucket(us(20)), 1);
        assert_eq!(latency_bucket(us(21)), 2);
        assert_eq!(latency_bucket(us(1_000)), 6);
        assert_eq!(latency_bucket(us(500_000)), 14);
        assert_eq!(latency_bucket(us(500_001)), 15);
        assert_eq!(latency_bucket(Duration::from_secs(30)), 15);
    }

    #[test]
    fn bounded_tables_count_the_rest_as_other() {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        for code in 200..240u16 {
            let mut one = sample("shop", "web");
            one.status = Some(code);
            one.signals = vec![format!("behavior-{code}")];
            one.rate_limited = vec![format!("rule-{code}")];
            worker.record(&traffic, &one, at(600));
        }
        let (minutes, _) = worker.take_minutes(at(660));
        let stats = &minutes[0].1.routes[&("shop".to_string(), "web".to_string())];
        assert_eq!((stats.codes.len(), stats.codes_other), (MAX_CODES, 8));
        assert_eq!((stats.signals.len(), stats.signals_other), (MAX_SIGNALS, 8));
        assert_eq!(stats.rate.len(), MAX_RATE_RULES);
    }

    #[test]
    fn times_are_whole_seconds() {
        assert_eq!(whole_seconds(1_793_002_500), "2026-10-26T08:15:00Z");
    }

    #[test]
    fn the_instance_is_sixteen_hex_digits() {
        let id = instance();
        assert_eq!(id.len(), 16);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(id, instance());
    }

    /// Nanoseconds per request of `record` (the thread's lock, the clock and
    /// every update), over `samples` taken in turn.
    fn cost(traffic: &Traffic, samples: &[Sample], runs: usize) -> f64 {
        // Warm: the tables fill as they would after the first seconds.
        for sample in samples.iter().take(runs.min(samples.len())) {
            record(traffic, sample);
        }
        let started = std::time::Instant::now();
        for run in 0..runs {
            std::hint::black_box(record(traffic, &samples[run % samples.len()]));
        }
        started.elapsed().as_nanos() as f64 / runs as f64
    }

    /// The hot path's cost: run on purpose, in release mode,
    ///
    ///   cargo test --release -p mxwaf-envoy-module traffic::tests::cost -- --ignored --nocapture
    #[test]
    #[ignore = "timings; run on purpose in release mode"]
    fn cost_of_recording_a_request() {
        let traffic = traffic(DEFAULT_ROUTES_MAX);
        let runs = 400_000;
        // Ordinary: a few routes, pages and agents, many addresses.
        let ordinary: Vec<Sample> = (0..20_000u32)
            .map(|n| {
                let mut one = sample("shop", ["web", "api", "static"][n as usize % 3]);
                one.client = Some(IpAddr::from((0x0a00_0000 + n * 7919).to_be_bytes()));
                one.path = format!("/products/{}/view", 1000 + n % 50).into_bytes();
                one.user_agent = Some(
                    format!("Mozilla/5.0 (X11; Linux x86_64) Chrome/{}.0", 100 + n % 20)
                        .into_bytes(),
                );
                one
            })
            .collect();
        // Hostile: every request with a new long agent, page and referrer,
        // so that every top misses and replaces its smallest entry.
        let hostile: Vec<Sample> = (0..20_000u32)
            .map(|n| {
                let mut one = sample("shop", "web");
                one.client = Some(IpAddr::from((0x0a00_0000 + n).to_be_bytes()));
                one.path = format!("/x{n}/{}", "y".repeat(120)).into_bytes();
                one.user_agent = Some(format!("agent-{n}-{}", "z".repeat(240)).into_bytes());
                one.referer =
                    Some(format!("https://r{n}.example/{}", "q".repeat(100)).into_bytes());
                one.host = format!("h{}.example", n % 64).into_bytes();
                one
            })
            .collect();
        // Many routes: every request on one of 256.
        let routes: Vec<Sample> = (0..20_000u32)
            .map(|n| sample("shop", &format!("route-{}", n % 256)))
            .collect();
        let ordinary_ns = cost(&traffic, &ordinary, runs);
        let hostile_ns = cost(&traffic, &hostile, runs);
        let routes_ns = cost(&traffic, &routes, runs);
        let mut hashes = 0u64;
        let started = std::time::Instant::now();
        for n in 0..runs as u64 {
            hashes ^= siphash::hash(traffic.key, &[&n.to_le_bytes(), b"Mozilla/5.0 (X11)"]);
        }
        let hash_ns = started.elapsed().as_nanos() as f64 / runs as f64;
        std::hint::black_box(hashes);
        println!(
            "record per request: ordinary {ordinary_ns:.0} ns, hostile {hostile_ns:.0} ns, 256 routes {routes_ns:.0} ns; one SipHash-2-4 of ~25 bytes {hash_ns:.0} ns"
        );
    }
}
