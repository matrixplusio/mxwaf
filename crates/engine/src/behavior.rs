//! The behaviour layer: what one source has done across requests.
//!
//! The rest of the engine looks at one request and keeps nothing. This keeps
//! counts per client network for a while, fed with what detection found in
//! each request, and says when a source passes a threshold. The design, and
//! what is deliberately left out, is in `docs/design/behavior.md`.

use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::waf::Attack;

pub mod rate;

/// Locks the table is split under, so that workers seldom wait on each other.
const SHARDS: usize = 64;
/// Distinct rules remembered per source and window: past this the count
/// stops growing. It bounds the memory a source can make the table hold.
const MAX_RULES_PER_SOURCE: usize = 32;
/// The highest scan threshold that can be reached.
pub const MAX_SCAN_LIMIT: u32 = MAX_RULES_PER_SOURCE as u32;
/// The longest ban a route may set.
pub const MAX_BAN: Duration = Duration::from_secs(24 * 60 * 60);
/// Bounds on the window a filter may set.
pub const MIN_WINDOW: Duration = Duration::from_secs(1);
pub const MAX_WINDOW: Duration = Duration::from_secs(60 * 60);
/// How long a reached challenge threshold holds at least. A shorter hold than
/// the counts' own two windows would lift the demand while they still stand.
const MIN_CHALLENGE_HOLD: Duration = Duration::from_secs(600);
/// Holds one network may have for single addresses in one scope of one list
/// before the next one becomes a demand for a pass on the whole network
/// (never a ban on it, which would refuse its ordinary users). Lists are
/// sharded by network, so without it one network could rotate addresses
/// (an IPv6 /48 has 65536 of them) and fill its shard, degrading every
/// other network there. A few offenders behind one network are still held
/// one by one, sparing their neighbours; this many is past what one
/// network's ordinary users do, and costs a default-sized shard about 1%.
pub const ADDRESS_HOLDS_PER_NETWORK: usize = 16;

/// What the layer counts by: a client network, IPv4 by /24 and IPv6 by /48.
/// One address would let an attacker spread its count over its neighbours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network(IpAddr);

/// An IPv4 client reached over IPv6 is the same client, mapped or translated
/// (NAT64's well-known prefix): otherwise every IPv4 client behind a
/// translator would share one /48.
fn unwrapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .or_else(|| {
                let bits = u128::from(v6);
                (bits >> 32 == 0x0064_ff9b_0000_0000_0000_0000).then(|| Ipv4Addr::from(bits as u32))
            })
            .map_or(address, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Network {
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        let address = unwrapped(address);
        Self(match address {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & 0xffff_ff00)),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 80) - 1))),
        })
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            IpAddr::V4(v4) => write!(f, "{v4}/24"),
            IpAddr::V6(v6) => write!(f, "{v6}/48"),
        }
    }
}

/// An address range written `address/length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: IpAddr,
    length: u8,
}

impl Cidr {
    /// `None` for anything but an address, a slash and a length that fits;
    /// bits set below the length are refused rather than cleared, since they
    /// usually mean the range is not the one intended.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, length) = text.split_once('/')?;
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let base: IpAddr = address.parse().ok()?;
        // Addresses are compared after IPv4-mapped and NAT64 ones become
        // IPv4, so a range written that way would match nothing.
        if unwrapped(base) != base {
            return None;
        }
        let length: u8 = length.parse().ok()?;
        let cidr = Self { base, length };
        match base {
            IpAddr::V4(_) if length > 32 => None,
            IpAddr::V6(_) if length > 128 => None,
            _ if !cidr.contains(base) || cidr.masked(base) != base => None,
            _ => Some(cidr),
        }
    }

    fn masked(&self, address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V4(v4) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.length))
                    .unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.length))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        // Compared as sources are grouped.
        let address = unwrapped(address);
        address.is_ipv4() == self.base.is_ipv4() && self.masked(address) == self.base
    }

    #[must_use]
    pub fn length(&self) -> u8 {
        self.length
    }

    #[must_use]
    pub fn is_ipv4(&self) -> bool {
        self.base.is_ipv4()
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.length)
    }
}

/// Where a ban or a demand for a pass holds, and whose counts start it.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Every route of the gateway with the layer on.
    #[default]
    Gateway,
    /// One route alone: one tenant's thresholds must not refuse a source on
    /// another tenant's routes.
    Route(RouteScope),
}

/// A route's scope: its identity (`namespace/name`), and a number that is
/// the same for that identity throughout the process. The tables key on the
/// number: a shared string would have every worker touch one reference count
/// on every request.
#[derive(Debug, Clone)]
pub struct RouteScope {
    id: u64,
    name: Arc<str>,
}

impl PartialEq for RouteScope {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for RouteScope {}

impl std::hash::Hash for RouteScope {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl PartialOrd for RouteScope {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RouteScope {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}

/// Every route identity given a number in this process. It only grows, by
/// the routes configurations have named: a few bytes each, and a
/// configuration reloaded with the same routes adds nothing.
fn route_ids() -> &'static Mutex<HashMap<Arc<str>, u64>> {
    static IDS: std::sync::OnceLock<Mutex<HashMap<Arc<str>, u64>>> = std::sync::OnceLock::new();
    IDS.get_or_init(Mutex::default)
}

impl Scope {
    /// The scope of the route `identity` names. Taken when a configuration
    /// loads, not per request: it takes a process-wide lock.
    #[must_use]
    pub fn of_route(identity: &str) -> Self {
        // Every change under the lock is a whole insert.
        let mut ids = route_ids().lock().unwrap_or_else(PoisonError::into_inner);
        // 0 is the gateway's, as the tables key it.
        let next = ids.len() as u64 + 1;
        let (name, id) = match ids.get_key_value(identity) {
            Some((name, id)) => (Arc::clone(name), *id),
            None => {
                let name: Arc<str> = Arc::from(identity);
                ids.insert(Arc::clone(&name), next);
                (name, next)
            }
        };
        Self::Route(RouteScope { id, name })
    }

    /// The route's identity, for a route's scope.
    #[must_use]
    pub fn route(&self) -> Option<&str> {
        match self {
            Self::Gateway => None,
            Self::Route(route) => Some(&route.name),
        }
    }

    /// How the tables key it: 0 for the gateway's.
    fn key(&self) -> u64 {
        match self {
            Self::Gateway => 0,
            Self::Route(route) => route.id,
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gateway => f.write_str("gateway"),
            Self::Route(route) => write!(f, "route {}", route.name),
        }
    }
}

/// One address as a rule counting by address knows it: IPv4 /32, IPv6 /64
/// (one IPv6 address is too easy to change).
fn single(address: IpAddr) -> IpAddr {
    match unwrapped(address) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Who a ban or a demand for a pass is kept for: a whole network, or one
/// address of it, as the count that started it grouped its source. An
/// address rule banning a whole /24 would refuse its neighbours too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    Network(Network),
    /// Masked as [`single`] does.
    Address(IpAddr),
}

impl Holder {
    #[must_use]
    pub fn of(address: IpAddr, per: rate::Per) -> Self {
        match per {
            rate::Per::Network => Self::Network(Network::of(address)),
            rate::Per::Address => Self::Address(single(address)),
        }
    }

    /// The network that holds it: holds are sharded, released and forgotten
    /// by network.
    #[must_use]
    pub fn network(&self) -> Network {
        match self {
            Self::Network(network) => *network,
            Self::Address(address) => Network::of(*address),
        }
    }
}

impl From<Network> for Holder {
    fn from(network: Network) -> Self {
        Self::Network(network)
    }
}

impl std::fmt::Display for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(network) => network.fmt(f),
            Self::Address(IpAddr::V4(v4)) => write!(f, "{v4}/32"),
            Self::Address(IpAddr::V6(v6)) => write!(f, "{v6}/64"),
        }
    }
}

/// A request's source as the lists are looked up by: a hold may have been
/// kept for its network or for its own address, and either refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client {
    network: Network,
    address: Option<IpAddr>,
}

impl Client {
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        Self {
            network: Network::of(address),
            address: Some(single(address)),
        }
    }

    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }
}

impl From<Network> for Client {
    /// The network alone: only holds kept for the whole network match.
    fn from(network: Network) -> Self {
        Self {
            network,
            address: None,
        }
    }
}

/// A ban or a demand for a pass a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// How much longer it holds.
    pub left: Duration,
    pub scope: Scope,
    pub holder: Holder,
}

/// Which bound of a list left no room for a new entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    /// The whole list (`behavior_max_bans`).
    All,
    /// All route scopes together: at most three quarters, so that the
    /// gateway's scope always keeps a quarter.
    Routes,
    /// This route's own share: at most a quarter, so that one route cannot
    /// take every other route's room.
    Route,
}

impl Quota {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::All => "the whole list",
            Self::Routes => "the share of all route scopes",
            Self::Route => "this route's share",
        }
    }
}

/// What a threshold does when a source reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// A signal, nothing more.
    Record,
    /// The source's requests are refused for this long, before inspection.
    Ban(Duration),
    /// The source's requests need a valid pass for a while, on every route
    /// of the scope.
    Challenge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    pub limit: u32,
    pub act: Act,
}

/// One route's settings. A route without any threshold counts nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Attack points in the window (see [`Attack`]).
    pub score: Option<Threshold>,
    /// Distinct attack rules matched in the window.
    pub scan: Option<Threshold>,
    /// Backend answers of 404 or 403 in the window: trying names to see
    /// which exist.
    pub enumeration: Option<Threshold>,
    /// Failed logins in the window.
    pub login: Option<Login>,
    /// Sources not counted and not acted on. Their requests are still
    /// inspected.
    pub exempt: Vec<Cidr>,
    /// Request rate rules, counted apart from the thresholds above
    /// (see [`rate`]).
    pub rate: Vec<rate::Rule>,
    /// Where the bans and demands this route starts hold, and which counts
    /// its thresholds read: a route's scope counts apart from the others.
    pub scope: Scope,
}

impl Settings {
    #[must_use]
    pub fn exempts(&self, address: IpAddr) -> bool {
        self.exempt.iter().any(|cidr| cidr.contains(address))
    }

    /// Whether anything is counted from requests, and from responses.
    #[must_use]
    pub fn counts_requests(&self) -> bool {
        self.score.is_some() || self.scan.is_some()
    }

    #[must_use]
    pub fn counts_responses(&self) -> bool {
        self.enumeration.is_some() || self.login.is_some()
    }
}

/// Which requests are login attempts, and which answers say they failed.
/// Told by the status alone: the body is not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// Upper case, as sent.
    pub method: String,
    /// The request path without its query, compared loosely (see
    /// [`Login::applies`]). Dot segments (`/./`, `/../`) are left to the
    /// proxy's path normalisation.
    pub path: String,
    pub statuses: Vec<u16>,
    pub threshold: Threshold,
}

impl Login {
    /// Whether a request with this method and target is a login attempt.
    /// The path is compared loosely, the way many frameworks route: without
    /// `;parameters`, percent-decoded, with repeated and trailing slashes
    /// dropped, ignoring ASCII case. Counting a variant as the login only
    /// counts more; missing one would let it be tried without limit.
    #[must_use]
    pub fn applies(&self, method: &[u8], target: &[u8]) -> bool {
        let path = target.split(|&b| b == b'?').next().unwrap_or_default();
        method == self.method.as_bytes() && loose_path(path) == loose_path(self.path.as_bytes())
    }
}

/// `path` as compared for logins (see [`Login::applies`]).
fn loose_path(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() + 1);
    for segment in path.split(|&b| b == b'/') {
        let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
        let start = out.len();
        out.push(b'/');
        decode_lowered(segment, &mut out);
        if out.len() == start + 1 {
            // An empty segment, from `//` or a trailing `/`.
            out.truncate(start);
        }
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// One round of percent-decoding into `out`, in ASCII lower case; a `%` not
/// followed by two hex digits is kept as it is.
fn decode_lowered(text: &[u8], out: &mut Vec<u8>) {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut at = 0;
    while at < text.len() {
        if text[at] == b'%' {
            if let (Some(high), Some(low)) = (
                text.get(at + 1).copied().and_then(hex),
                text.get(at + 2).copied().and_then(hex),
            ) {
                out.push(((high * 16 + low) as u8).to_ascii_lowercase());
                at += 3;
                continue;
            }
        }
        out.push(text[at].to_ascii_lowercase());
        at += 1;
    }
}

/// A threshold a source has reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// `behavior-score` or `behavior-scan`.
    pub signal: &'static str,
    /// The count in the window, as estimated.
    pub count: u32,
    pub limit: u32,
    pub act: Act,
}

/// What recording one request found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    pub findings: Vec<Finding>,
    /// A source not seen for the longest was dropped to make room, and its
    /// counts with it.
    pub table_full: bool,
    /// A ban was due and there was no room to keep it, under this bound.
    pub ban_list_full: Option<Quota>,
    /// The source is banned from now on, for this long.
    pub banned: Option<Duration>,
    /// This request is to be challenged: a threshold asks for it, or a ban
    /// was due and the ban list had no room.
    pub challenge: bool,
    /// The challenge list was full under this bound: the entry closest to
    /// its end among those the bound covers gave way, or, with none there,
    /// the demand was not kept.
    pub challenge_list_full: Option<Quota>,
    /// The demand for a pass is in the challenge list (started or renewed):
    /// later lookups find it. Not so when the list had no room for it, so
    /// that the request that called for it has to be asked directly.
    pub challenge_kept: bool,
    /// A ban or a demand due for one address became a demand for a pass on
    /// this network: it had [`ADDRESS_HOLDS_PER_NETWORK`] holds by address
    /// in the scope, or was already asked as a whole. The holds by address
    /// stay as they were.
    pub widened: Option<Network>,
}

/// A count over a window that slides by whole windows: the current one,
/// plus the previous one weighted by what is left of it. Two numbers, and
/// close enough for a threshold.
#[derive(Debug, Clone, Copy, Default)]
struct Count {
    window: u64,
    current: u64,
    previous: u64,
}

impl Count {
    /// Moves on to `window`. A request that reads the clock before another
    /// and takes the lock after it is counted in the current window rather
    /// than turning the window back, which would lose both.
    fn roll(&mut self, window: u64) {
        if window <= self.window {
            return;
        }
        self.previous = if window == self.window + 1 {
            self.current
        } else {
            0
        };
        self.current = 0;
        self.window = window;
    }

    fn estimate(&self, left: f64) -> u32 {
        let total = self.current as f64 + self.previous as f64 * left;
        total.min(f64::from(u32::MAX)) as u32
    }
}

/// The distinct rules of the current and the previous window.
#[derive(Debug, Clone, Default)]
struct Rules {
    window: u64,
    // Rule ids fit 32 bits; one that does not is not counted.
    current: Vec<u32>,
    previous: Vec<u32>,
}

impl Rules {
    fn roll(&mut self, window: u64) {
        if window <= self.window {
            return;
        }
        self.previous = if window == self.window + 1 {
            std::mem::take(&mut self.current)
        } else {
            Vec::new()
        };
        self.current.clear();
        self.window = window;
    }

    fn add(&mut self, rule: u64) {
        let Ok(rule) = u32::try_from(rule) else {
            return;
        };
        if self.current.len() < MAX_RULES_PER_SOURCE && !self.current.contains(&rule) {
            self.current.push(rule);
        }
    }

    fn estimate(&self, left: f64) -> u32 {
        let earlier = self
            .previous
            .iter()
            .filter(|rule| !self.current.contains(rule))
            .count();
        (self.current.len() as f64 + earlier as f64 * left) as u32
    }
}

struct Record {
    last_seen: Instant,
    score: Count,
    rules: Rules,
    enumeration: Count,
    login: Count,
}

/// A ban or a demand for a pass.
#[derive(Debug, Clone, Copy)]
struct Hold {
    /// When it was last started or renewed: a release covers only what
    /// began before it, so that a source that offends again after the
    /// release is not let off by it.
    began: Instant,
    until: Instant,
}

/// How many entries one shard's list may hold, in all and per scope.
#[derive(Debug, Clone, Copy)]
struct Limits {
    all: usize,
    /// Every route scope together.
    routes: usize,
    /// One route scope.
    route: usize,
}

impl Limits {
    /// Rounded down, so that a route scope never holds more than its share:
    /// under four entries a shard keeps no route scope's at all.
    fn of(all: usize) -> Self {
        Self {
            all,
            routes: all * 3 / 4,
            route: all / 4,
        }
    }
}

/// The entry closest to its end among `entries`, each with its scope's key.
fn closest_of<'a>(
    entries: impl Iterator<Item = (u64, &'a Holder, &'a Hold)>,
) -> Option<(u64, Holder)> {
    entries
        .min_by_key(|(_, _, hold)| hold.until)
        .map(|(key, holder, _)| (key, *holder))
}

/// One shard's bans, or its demands for a pass, by scope.
#[derive(Default)]
struct List {
    gateway: HashMap<Holder, Hold>,
    /// By the scope's key; a scope with no entries left is removed.
    routes: HashMap<u64, HashMap<Holder, Hold>>,
    /// The entries of every route scope together.
    in_routes: usize,
    /// The addresses held one by one, by scope and network: how many a
    /// network has is looked up here rather than by a pass over the shard,
    /// which rotating addresses could make on every request.
    addresses: HashMap<(u64, Network), Vec<IpAddr>>,
}

impl List {
    fn len(&self) -> usize {
        self.gateway.len() + self.in_routes
    }

    fn get(&self, key: u64, holder: &Holder) -> Option<Hold> {
        if key == 0 {
            self.gateway.get(holder)
        } else {
            self.routes.get(&key)?.get(holder)
        }
        .copied()
    }

    fn remove(&mut self, key: u64, holder: &Holder) {
        if key == 0 {
            if self.gateway.remove(holder).is_some() {
                self.unindex(key, holder);
            }
            return;
        }
        let Some(holds) = self.routes.get_mut(&key) else {
            return;
        };
        if holds.remove(holder).is_some() {
            self.in_routes -= 1;
            if holds.is_empty() {
                self.routes.remove(&key);
            }
            self.unindex(key, holder);
        }
    }

    fn unindex(&mut self, key: u64, holder: &Holder) {
        let Holder::Address(address) = holder else {
            return;
        };
        let at = (key, holder.network());
        if let Some(addresses) = self.addresses.get_mut(&at) {
            addresses.retain(|held| held != address);
            if addresses.is_empty() {
                self.addresses.remove(&at);
            }
        }
    }

    /// Starts or renews a hold; a renewal only ever extends it. Returns
    /// when the hold ends.
    fn keep(&mut self, key: u64, holder: Holder, now: Instant, until: Instant) -> Instant {
        let holds = if key == 0 {
            &mut self.gateway
        } else {
            self.routes.entry(key).or_default()
        };
        let before = holds.len();
        let kept = holds.entry(holder).or_insert(Hold { began: now, until });
        kept.until = kept.until.max(until);
        kept.began = kept.began.max(now);
        let end = kept.until;
        if holds.len() > before {
            if key != 0 {
                self.in_routes += 1;
            }
            if let Holder::Address(address) = holder {
                self.addresses
                    .entry((key, holder.network()))
                    .or_default()
                    .push(address);
            }
        }
        end
    }

    /// Whether `holder` has a hold in force in the scope `key`.
    fn holds(&self, key: u64, holder: &Holder, now: Instant) -> bool {
        self.get(key, holder).is_some_and(|hold| hold.until > now)
    }

    /// How many addresses of `network` are held one by one in the scope
    /// `key`. Run-out ones are removed on the way, so the index of one
    /// network never grows much past the bound.
    fn by_address(&mut self, key: u64, network: Network, now: Instant) -> usize {
        let Some(addresses) = self.addresses.get(&(key, network)) else {
            return 0;
        };
        let out: Vec<Holder> = addresses
            .iter()
            .map(|address| Holder::Address(*address))
            .filter(|holder| !self.holds(key, holder, now))
            .collect();
        for holder in &out {
            self.remove(key, holder);
        }
        self.addresses.get(&(key, network)).map_or(0, Vec::len)
    }

    fn retain(&mut self, mut keep: impl FnMut(&Holder, &Hold) -> bool) {
        self.gateway.retain(|holder, hold| keep(holder, hold));
        let mut in_routes = 0;
        self.routes.retain(|_, holds| {
            holds.retain(|holder, hold| keep(holder, hold));
            in_routes += holds.len();
            !holds.is_empty()
        });
        self.in_routes = in_routes;
        // Rebuilt rather than kept in step: a retain already passes over
        // every entry.
        self.addresses.clear();
        let gateway = self.gateway.keys().map(|holder| (0, holder));
        let routes = self
            .routes
            .iter()
            .flat_map(|(key, holds)| holds.keys().map(move |holder| (*key, holder)));
        for (key, holder) in gateway.chain(routes) {
            if let Holder::Address(address) = holder {
                self.addresses
                    .entry((key, holder.network()))
                    .or_default()
                    .push(*address);
            }
        }
    }

    /// The bound a new entry in the scope `key` would go over, if any.
    fn full(&self, key: u64, limits: Limits) -> Option<Quota> {
        if key == 0 {
            (self.len() >= limits.all).then_some(Quota::All)
        } else if self.routes.get(&key).map_or(0, HashMap::len) >= limits.route {
            Some(Quota::Route)
        } else if self.in_routes >= limits.routes {
            Some(Quota::Routes)
        } else if self.len() >= limits.all {
            Some(Quota::All)
        } else {
            None
        }
    }

    /// The entry closest to its end among those whose leaving makes room
    /// under `quota` for an entry in the scope `key`: within the route's own
    /// share, within the route scopes, or anywhere.
    fn closest(&self, key: u64, quota: Quota) -> Option<(u64, Holder)> {
        let routes = || {
            self.routes.iter().flat_map(|(key, holds)| {
                holds.iter().map(move |(holder, hold)| (*key, holder, hold))
            })
        };
        match quota {
            Quota::Route if key != 0 => closest_of(
                self.routes
                    .get(&key)?
                    .iter()
                    .map(|(holder, hold)| (key, holder, hold)),
            ),
            Quota::Route | Quota::Routes => closest_of(routes()),
            Quota::All => closest_of(
                self.gateway
                    .iter()
                    .map(|(holder, hold)| (0, holder, hold))
                    .chain(routes()),
            ),
        }
    }

    /// The hold for `client` in the gateway's scope or `scope` that lasts
    /// longest (the gateway's on a tie), removing run-out ones met on the
    /// way.
    fn find(&mut self, client: &Client, scope: &Scope, now: Instant) -> Option<Held> {
        let holders = [
            Some(Holder::Network(client.network)),
            client.address.map(Holder::Address),
        ];
        let mut best: Option<(Instant, u64, Holder)> = None;
        let keys = [0, scope.key()];
        for key in if keys[1] == 0 { &keys[..1] } else { &keys[..] } {
            for holder in holders.iter().flatten() {
                let Some(hold) = self.get(*key, holder) else {
                    continue;
                };
                if hold.until <= now {
                    self.remove(*key, holder);
                    continue;
                }
                if best.is_none_or(|(until, _, _)| hold.until > until) {
                    best = Some((hold.until, *key, *holder));
                }
            }
        }
        let (until, key, holder) = best?;
        Some(Held {
            left: until - now,
            scope: if key == 0 {
                Scope::Gateway
            } else {
                scope.clone()
            },
            holder,
        })
    }
}

/// The counts of one source in one scope, by the scope's key.
type SourceKey = (u64, Network);

#[derive(Default)]
struct Shard {
    /// Each scope counts apart, so that what a source does on one tenant's
    /// routes cannot add up to a ban on another's.
    sources: HashMap<SourceKey, Record>,
    /// Kept apart from `sources`, so that filling the table with new
    /// sources cannot push a ban out.
    bans: List,
    /// Sources that need a pass. Apart for the same reason.
    challenges: List,
    /// Every record in `sources`, by when it was last seen: the next one to
    /// evict comes first.
    order: BTreeSet<(Instant, SourceKey)>,
}

/// What releasing a range cleared from one table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Released {
    /// Bans in force that were lifted.
    pub bans: usize,
    /// Demands for a pass in force that were lifted.
    pub challenges: usize,
    /// The networks either was lifted for.
    pub networks: BTreeSet<Network>,
}

/// The counts of one gateway process, shared by its workers.
pub struct Tracker {
    epoch: Instant,
    window: Duration,
    shards: Vec<Mutex<Shard>>,
    /// Seeded at random per process, so that nobody can choose sources that
    /// all land in one shard.
    hasher: RandomState,
    sources_per_shard: usize,
    /// For bans and demands for a pass alike, each list on its own.
    limits: Limits,
}

impl Tracker {
    /// `window` is clamped to [`MIN_WINDOW`]..=[`MAX_WINDOW`]; each limit is
    /// at least one per shard.
    #[must_use]
    pub fn new(window: Duration, max_sources: usize, max_bans: usize) -> Self {
        Self {
            epoch: Instant::now(),
            window: window.clamp(MIN_WINDOW, MAX_WINDOW),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            hasher: RandomState::new(),
            sources_per_shard: max_sources.div_ceil(SHARDS).max(1),
            limits: Limits::of(max_bans.div_ceil(SHARDS).max(1)),
        }
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    }

    /// By network alone: every scope's counts and holds of one network, by
    /// network or by address, are under one lock, so one lookup covers them.
    fn shard(&self, source: Network) -> std::sync::MutexGuard<'_, Shard> {
        let at = (self.hasher.hash_one(source) % SHARDS as u64) as usize;
        // Every change under the lock is a whole insert or remove, so a
        // poisoned lock still guards a sound table.
        self.shards[at]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The window `now` falls in, and the share of the previous window
    /// still counted.
    fn position(&self, now: Instant) -> (u64, f64) {
        let elapsed = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let length = self.window.as_millis() as u64;
        let into = (elapsed % length) as f64 / length as f64;
        (elapsed / length, 1.0 - into)
    }

    /// The ban `client` is under in the gateway's scope or `scope` (the
    /// request's route's), if any: the one that lasts longest. Another
    /// route's scope is not looked at.
    #[must_use]
    pub fn banned(&self, client: impl Into<Client>, scope: &Scope, now: Instant) -> Option<Held> {
        let client = client.into();
        self.shard(client.network).bans.find(&client, scope, now)
    }

    /// The demand for a pass `client` is under in the gateway's scope or
    /// `scope`, if any.
    #[must_use]
    pub fn challenged(
        &self,
        client: impl Into<Client>,
        scope: &Scope,
        now: Instant,
    ) -> Option<Held> {
        let client = client.into();
        self.shard(client.network)
            .challenges
            .find(&client, scope, now)
    }

    /// Counts what detection found in one request from `source`, in the
    /// scope of `settings`, and says which thresholds it has reached. A ban
    /// is only started when `enforce` is set: a route that observes must not
    /// ban a source for the routes that block.
    pub fn observe(
        &self,
        source: Network,
        settings: &Settings,
        attack: &Attack,
        enforce: bool,
        now: Instant,
    ) -> Observed {
        if !settings.counts_requests() {
            return Observed::default();
        }
        let scored = attack.points > 0;
        let matched = !attack.rules.is_empty();
        self.count(
            &settings.scope,
            source,
            scored || matched,
            true,
            enforce,
            now,
            |record, left| {
                record.score.current = record
                    .score
                    .current
                    .saturating_add(u64::from(attack.points));
                for &rule in &attack.rules {
                    record.rules.add(rule);
                }
                vec![
                    (
                        "behavior-score",
                        settings.score,
                        record.score.estimate(left),
                        scored,
                    ),
                    (
                        "behavior-scan",
                        settings.scan,
                        record.rules.estimate(left),
                        matched,
                    ),
                ]
            },
        )
    }

    /// Counts the backend's answer to a request from `source`. `login` says
    /// whether the request was a login attempt (see [`Login::applies`]).
    pub fn observe_response(
        &self,
        source: Network,
        settings: &Settings,
        status: u16,
        login: bool,
        enforce: bool,
        now: Instant,
    ) -> Observed {
        if !settings.counts_responses() {
            return Observed::default();
        }
        let enumerating = matches!(status, 403 | 404);
        let failed = login
            && settings
                .login
                .as_ref()
                .is_some_and(|login| login.statuses.contains(&status));
        // An answer makes a record only where there is room: ordinary 404s
        // must not push out the sources that carry attack points.
        self.count(
            &settings.scope,
            source,
            enumerating || failed,
            false,
            enforce,
            now,
            |record, left| {
                if enumerating {
                    record.enumeration.current = record.enumeration.current.saturating_add(1);
                }
                if failed {
                    record.login.current = record.login.current.saturating_add(1);
                }
                vec![
                    (
                        "behavior-enumeration",
                        settings.enumeration,
                        record.enumeration.estimate(left),
                        enumerating,
                    ),
                    (
                        "behavior-login-failures",
                        settings.login.as_ref().map(|login| login.threshold),
                        record.login.estimate(left),
                        failed,
                    ),
                ]
            },
        )
    }

    /// Finds or makes `source`'s record in `scope`, rolls its windows to
    /// `now`, lets `add` count into it and name the counts to judge (each
    /// with whether this time added to it), and judges them. `adds` says
    /// whether there is anything to count: without it, a source not in the
    /// table is not put there. `may_evict` says whether a new record may
    /// push an old one out of a full shard.
    #[allow(clippy::too_many_arguments)]
    fn count(
        &self,
        scope: &Scope,
        source: Network,
        adds: bool,
        may_evict: bool,
        enforce: bool,
        now: Instant,
        add: impl FnOnce(&mut Record, f64) -> Vec<(&'static str, Option<Threshold>, u32, bool)>,
    ) -> Observed {
        let mut observed = Observed::default();
        let (window, left) = self.position(now);
        let mut shard = self.shard(source);
        let key = (scope.key(), source);
        let known = shard.sources.contains_key(&key);
        if !known && !adds {
            // Nothing to count and nothing counted before: a clean request
            // makes no record, so ordinary traffic cannot push out the
            // counts of the sources that matter.
            return observed;
        }
        if !known && shard.sources.len() >= self.sources_per_shard {
            // The record not seen the longest, from the shard's order: exact,
            // and logarithmic in the shard's size.
            let oldest = shard.order.first().copied();
            let chosen = oldest.filter(|(last_seen, _)| {
                // An answer may only take the place of a record not seen for
                // two windows, which counts nothing any more: a table filled
                // long ago then does not leave new sources uncounted for
                // good, and records still in their window are kept.
                may_evict || now.saturating_duration_since(*last_seen) >= self.window * 2
            });
            observed.table_full = true;
            match chosen {
                Some(entry) => {
                    shard.sources.remove(&entry.1);
                    shard.order.remove(&entry);
                }
                None => return observed,
            }
        }
        let fresh = Count {
            window,
            ..Count::default()
        };
        let shard = &mut *shard;
        let record = shard.sources.entry(key).or_insert_with(|| Record {
            last_seen: now,
            score: fresh,
            rules: Rules {
                window,
                ..Rules::default()
            },
            enumeration: fresh,
            login: fresh,
        });
        // A request that read the clock before another and took the lock
        // after it does not move its source back in the order.
        if known {
            shard.order.remove(&(record.last_seen, key));
        }
        record.last_seen = record.last_seen.max(now);
        shard.order.insert((record.last_seen, key));
        record.score.roll(window);
        record.rules.roll(window);
        record.enumeration.roll(window);
        record.login.roll(window);
        for (signal, threshold, count, added) in add(record, left) {
            let Some(threshold) = threshold else { continue };
            if count >= threshold.limit {
                observed.findings.push(Finding {
                    signal,
                    count,
                    limit: threshold.limit,
                    // Only what this time added to acts: a count over its
                    // threshold from earlier is reported, and neither refuses
                    // nor renews a ban that has run out.
                    act: if added { threshold.act } else { Act::Record },
                });
            }
        }
        let ban = observed
            .findings
            .iter()
            .filter_map(|finding| match finding.act {
                Act::Ban(length) => Some(length),
                Act::Record | Act::Challenge => None,
            })
            .max();
        let challenge = observed
            .findings
            .iter()
            .any(|finding| finding.act == Act::Challenge);
        self.act(
            shard,
            scope,
            Holder::Network(source),
            ban,
            challenge,
            enforce,
            now,
            &mut observed,
        );
        observed
    }

    /// Starts a ban or a demand for a pass that something other than this
    /// table's counts called for (a rate rule), for `holder` in `scope`,
    /// under the same rules as the thresholds: a ban with no room falls back
    /// to a challenge, and nothing is kept unless `enforce`.
    pub fn start(
        &self,
        scope: &Scope,
        holder: Holder,
        ban: Option<Duration>,
        challenge: bool,
        enforce: bool,
        now: Instant,
    ) -> Observed {
        let mut observed = Observed::default();
        if ban.is_none() && !challenge {
            return observed;
        }
        let mut shard = self.shard(holder.network());
        self.act(
            &mut shard,
            scope,
            holder,
            ban,
            challenge,
            enforce,
            now,
            &mut observed,
        );
        observed
    }

    #[allow(clippy::too_many_arguments)]
    fn act(
        &self,
        shard: &mut Shard,
        scope: &Scope,
        holder: Holder,
        ban: Option<Duration>,
        challenge: bool,
        enforce: bool,
        now: Instant,
        observed: &mut Observed,
    ) {
        let key = scope.key();
        let network = Holder::Network(holder.network());
        // A network with many addresses held one by one is rotating them:
        // past the bound it is asked for a pass as a whole. Never banned as
        // a whole: a ban there would refuse the ordinary users that counting
        // by address was chosen to spare, and a pass lets them through.
        // `demanded`: the network is already asked for a pass in the scope.
        // Then no more of its addresses are held one by one, in either
        // list, which keeps what a network takes bounded and spares a pass
        // over its addresses on every new one.
        let crowded = |list: &mut List, demanded: bool| {
            matches!(holder, Holder::Address(_))
                && list.get(key, &holder).is_none()
                && (demanded
                    || list.by_address(key, holder.network(), now) >= ADDRESS_HOLDS_PER_NETWORK)
        };
        let demanded = shard.challenges.holds(key, &network, now);
        let mut widened = false;
        if ban.is_some() && enforce {
            widened = crowded(&mut shard.bans, demanded);
        }
        if let (Some(length), true, false) = (ban, enforce, widened) {
            let mut full = None;
            if shard.bans.get(key, &holder).is_none() {
                full = shard.bans.full(key, self.limits);
                if full.is_some() {
                    shard.bans.retain(|_, hold| hold.until > now);
                    full = shard.bans.full(key, self.limits);
                }
            }
            match full {
                None => {
                    let until = shard.bans.keep(key, holder, now, now + length.min(MAX_BAN));
                    // A renewal may end later than this ban would.
                    observed.banned = Some(until - now);
                }
                Some(quota) => observed.ban_list_full = Some(quota),
            }
        }
        // A ban with no room falls back to a challenge: the source then still
        // has to do something, rather than passing because the list is full.
        observed.challenge = observed.ban_list_full.is_some() || challenge || widened;
        if observed.challenge && enforce {
            widened = widened || crowded(&mut shard.challenges, demanded);
            let holder = if widened { network } else { holder };
            if widened {
                observed.widened = Some(holder.network());
            }
            let mut room = true;
            if shard.challenges.get(key, &holder).is_none()
                && shard.challenges.full(key, self.limits).is_some()
            {
                shard.challenges.retain(|_, hold| hold.until > now);
                // The newest demand stays: a list filled once must not leave
                // the answers' thresholds, which have no request left to
                // refuse, with no effect at all. Only an entry under the
                // bound that is full gives way, so that a route scope never
                // takes the gateway's quarter, nor one route more than its
                // own quarter. Within those, a route's new demand may push
                // out another route's entry, or the gateway's while the
                // route scopes hold less than three quarters.
                if let Some(quota) = shard.challenges.full(key, self.limits) {
                    observed.challenge_list_full = Some(quota);
                    match shard.challenges.closest(key, quota) {
                        Some((at, holder)) => shard.challenges.remove(at, &holder),
                        None => room = false,
                    }
                }
            }
            if room {
                let until = now + MIN_CHALLENGE_HOLD.max(self.window * 2);
                shard.challenges.keep(key, holder, now, until);
                observed.challenge_kept = true;
            }
        }
    }

    /// Lifts the bans and demands for a pass, in every scope, of every
    /// network `range` shares an address with that began strictly before
    /// `before`, and drops those networks' counts, so that what they had
    /// added up does not start a new ban on the next request. A ban or
    /// demand begun or renewed at `before` or later is kept: sent again on
    /// every reload, a release cannot lift what came after it. Holds already
    /// run out are removed without being counted as lifted.
    pub fn release(&self, range: &Cidr, before: Instant, now: Instant) -> Released {
        self.release_all(&[(*range, before)], now)
            .pop()
            .unwrap_or_default()
    }

    /// [`Tracker::release`] for several ranges in one pass over the lists,
    /// each hold looked up by its network rather than compared with every
    /// range: a configuration may carry a thousand of them, and every
    /// reload applies them all again. A hold more than one range lifts is
    /// counted for the first of them. One result per range, in order.
    pub fn release_all(&self, releases: &[(Cidr, Instant)], now: Instant) -> Vec<Released> {
        let mut results = vec![Released::default(); releases.len()];
        if releases.is_empty() {
            return results;
        }
        // Ranges at least as wide as a network, by masked base and length;
        // narrower ones by the network that holds them.
        let mut wide: HashMap<(IpAddr, u8), Vec<usize>> = HashMap::new();
        let mut narrow: HashMap<Network, Vec<usize>> = HashMap::new();
        let mut lengths: BTreeSet<(bool, u8)> = BTreeSet::new();
        for (index, (range, _)) in releases.iter().enumerate() {
            let network_length = if range.is_ipv4() { 24 } else { 48 };
            if range.length <= network_length {
                wide.entry((range.base, range.length))
                    .or_default()
                    .push(index);
                lengths.insert((range.is_ipv4(), range.length));
            } else {
                narrow
                    .entry(Network::of(range.base))
                    .or_default()
                    .push(index);
            }
        }
        let lifting = |network: Network, began: Instant| -> Option<usize> {
            let v4 = network.0.is_ipv4();
            lengths
                .iter()
                .filter(|(family, _)| *family == v4)
                .filter_map(|(_, length)| {
                    let base = Cidr {
                        base: network.0,
                        length: *length,
                    }
                    .masked(network.0);
                    wide.get(&(base, *length))
                })
                .chain(narrow.get(&network))
                .flatten()
                .copied()
                .filter(|index| began < releases[*index].1)
                .min()
        };
        let mut lifted = BTreeSet::new();
        for shard in &self.shards {
            // Every change under the lock is a whole insert or remove.
            let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            let shard = &mut *shard;
            for (holds, is_ban) in [(&mut shard.bans, true), (&mut shard.challenges, false)] {
                holds.retain(|holder, hold| {
                    // A hold kept for one address goes with its network, as
                    // a range narrower than a network lifts the whole one.
                    let network = holder.network();
                    let Some(index) = lifting(network, hold.began) else {
                        return true;
                    };
                    if hold.until > now {
                        let result = &mut results[index];
                        if is_ban {
                            result.bans += 1;
                        } else {
                            result.challenges += 1;
                        }
                        result.networks.insert(network);
                        lifted.insert(network);
                    }
                    false
                });
            }
        }
        self.forget(&lifted);
        results
    }

    /// Drops the counts of `networks` in every scope: their next request
    /// starts from zero. Bans and demands for a pass are left as they are.
    /// One pass over the table, as releases come only with a reload.
    pub fn forget(&self, networks: &BTreeSet<Network>) {
        if networks.is_empty() {
            return;
        }
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            let shard = &mut *shard;
            shard
                .sources
                .retain(|(_, network), _| !networks.contains(network));
            shard
                .order
                .retain(|(_, (_, network))| !networks.contains(network));
        }
    }

    /// Whether `source` has counts in the table, in any scope, for tests.
    #[must_use]
    pub fn counts(&self, source: Network) -> bool {
        self.shard(source)
            .sources
            .keys()
            .any(|(_, network)| *network == source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    fn attack(points: u32, rules: &[u64]) -> Attack {
        Attack {
            points,
            rules: rules.to_vec(),
            held: false,
        }
    }

    fn scoring(limit: u32, act: Act) -> Settings {
        Settings {
            score: Some(Threshold { limit, act }),
            ..Settings::default()
        }
    }

    #[test]
    fn a_challenge_holds_for_the_source_and_only_what_added_starts_it() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let settings = scoring(10, Act::Challenge);
        let source = Network::of(ip("203.0.113.7"));
        let start = Instant::now();
        let first = tracker.observe(source, &settings, &attack(5, &[]), true, start);
        assert!(!first.challenge);
        assert_eq!(tracker.challenged(source, &Scope::Gateway, start), None);
        let second = tracker.observe(source, &settings, &attack(5, &[]), true, start);
        assert!(second.challenge);
        assert!(tracker.challenged(source, &Scope::Gateway, start).is_some());
        // A clean request over the old count neither asks nor renews.
        let later = start + Duration::from_secs(30);
        let clean = tracker.observe(source, &settings, &attack(0, &[]), true, later);
        assert!(!clean.challenge);
        // It runs out after the hold: 10 minutes, with a window this short.
        assert!(tracker
            .challenged(source, &Scope::Gateway, start + Duration::from_secs(599))
            .is_some());
        assert_eq!(
            tracker.challenged(source, &Scope::Gateway, start + Duration::from_secs(600)),
            None
        );
    }

    #[test]
    fn a_release_lifts_only_what_began_before_it_inside_its_range() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let ban = Some(Duration::from_secs(600));
        let t0 = Instant::now();
        let inside = Network::of(ip("10.0.0.7"));
        let challenged = Network::of(ip("10.0.1.7"));
        let outside = Network::of(ip("192.168.1.7"));
        let later = Network::of(ip("10.0.2.7"));
        tracker.start(&Scope::Gateway, inside.into(), ban, false, true, t0);
        tracker.start(&Scope::Gateway, challenged.into(), None, true, true, t0);
        tracker.start(&Scope::Gateway, outside.into(), ban, true, true, t0);
        tracker.start(
            &Scope::Gateway,
            later.into(),
            ban,
            true,
            true,
            t0 + Duration::from_secs(10),
        );
        let range = Cidr::parse("10.0.0.0/16").expect("range");
        let before = t0 + Duration::from_secs(5);
        let now = t0 + Duration::from_secs(20);
        let released = tracker.release(&range, before, now);
        assert_eq!(released.bans, 1);
        assert_eq!(released.challenges, 1);
        assert_eq!(released.networks, BTreeSet::from([inside, challenged]));
        assert_eq!(tracker.banned(inside, &Scope::Gateway, now), None);
        assert_eq!(tracker.challenged(challenged, &Scope::Gateway, now), None);
        // Outside the range, and begun at or after the time: kept.
        assert!(tracker.banned(outside, &Scope::Gateway, now).is_some());
        assert!(tracker.challenged(outside, &Scope::Gateway, now).is_some());
        assert!(tracker.banned(later, &Scope::Gateway, now).is_some());
        assert!(tracker.challenged(later, &Scope::Gateway, now).is_some());
        // Strictly before: a hold begun at the very time is kept too.
        let at = Network::of(ip("10.0.3.7"));
        tracker.start(&Scope::Gateway, at.into(), ban, false, true, before);
        // Sent again, as every reload does: nothing more.
        assert_eq!(tracker.release(&range, before, now), Released::default());
        assert!(tracker.banned(later, &Scope::Gateway, now).is_some());
        assert!(tracker.banned(at, &Scope::Gateway, now).is_some());
    }

    #[test]
    fn a_renewed_hold_is_one_begun_again() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("10.0.0.7"));
        let t0 = Instant::now();
        tracker.start(
            &Scope::Gateway,
            source.into(),
            Some(Duration::from_secs(600)),
            true,
            true,
            t0,
        );
        // Offending again after the release was asked for.
        let renewed = t0 + Duration::from_secs(10);
        tracker.start(
            &Scope::Gateway,
            source.into(),
            Some(Duration::from_secs(60)),
            true,
            true,
            renewed,
        );
        let range = Cidr::parse("10.0.0.0/24").expect("range");
        let released = tracker.release(&range, t0 + Duration::from_secs(5), renewed);
        assert_eq!(released, Released::default());
        assert!(tracker.banned(source, &Scope::Gateway, renewed).is_some());
        assert!(tracker
            .challenged(source, &Scope::Gateway, renewed)
            .is_some());
    }

    #[test]
    fn a_release_names_networks_by_overlap() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let ban = Some(Duration::from_secs(600));
        let t0 = Instant::now();
        let v4 = Network::of(ip("10.0.0.7"));
        let v6 = Network::of(ip("2001:db8:5:1::1"));
        let other_v6 = Network::of(ip("2001:db8:6::1"));
        for network in [v4, v6, other_v6] {
            tracker.start(&Scope::Gateway, network.into(), ban, false, true, t0);
        }
        let after = t0 + Duration::from_secs(1);
        // One address names the /24 that holds it.
        let one = Cidr::parse("10.0.0.200/32").expect("range");
        assert_eq!(tracker.release(&one, after, after).bans, 1);
        assert_eq!(tracker.banned(v4, &Scope::Gateway, after), None);
        // A /64 inside a /48 names that /48 and no other.
        let narrow = Cidr::parse("2001:db8:5:1::/64").expect("range");
        assert_eq!(tracker.release(&narrow, after, after).bans, 1);
        assert_eq!(tracker.banned(v6, &Scope::Gateway, after), None);
        assert!(tracker.banned(other_v6, &Scope::Gateway, after).is_some());
        // An IPv4 range does not reach IPv6 networks.
        let wide = Cidr::parse("10.0.0.0/8").expect("range");
        assert_eq!(tracker.release(&wide, after, after).bans, 0);
        assert!(tracker.banned(other_v6, &Scope::Gateway, after).is_some());
    }

    #[test]
    fn a_release_drops_the_counts_of_what_it_lifts_and_counts_no_spent_holds() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let settings = scoring(10, Act::Ban(Duration::from_secs(600)));
        let released_one = Network::of(ip("10.0.0.7"));
        let bystander = Network::of(ip("10.0.1.7"));
        let spent = Network::of(ip("10.0.2.7"));
        let t0 = Instant::now();
        for _ in 0..2 {
            tracker.observe(released_one, &settings, &attack(5, &[]), true, t0);
        }
        assert!(tracker.banned(released_one, &Scope::Gateway, t0).is_some());
        // Counted, never banned: a release leaves its counts alone.
        tracker.observe(bystander, &settings, &attack(5, &[]), true, t0);
        tracker.start(
            &Scope::Gateway,
            spent.into(),
            Some(Duration::from_secs(1)),
            false,
            true,
            t0,
        );
        let range = Cidr::parse("10.0.0.0/16").expect("range");
        let now = t0 + Duration::from_secs(2);
        let released = tracker.release(&range, now, now);
        assert_eq!(released.bans, 1);
        assert_eq!(released.networks, BTreeSet::from([released_one]));
        assert!(!tracker.counts(released_one));
        assert!(tracker.counts(bystander));
        // Its count starts from zero: one more request does not ban again.
        let next = tracker.observe(released_one, &settings, &attack(5, &[]), true, now);
        assert_eq!(next.banned, None);
        assert!(tracker.banned(released_one, &Scope::Gateway, now).is_none());
    }

    #[test]
    fn many_ranges_are_released_in_one_pass_each_hold_once() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let ban = Some(Duration::from_secs(600));
        let t0 = Instant::now();
        let first = Network::of(ip("10.0.0.7"));
        let second = Network::of(ip("10.0.1.7"));
        let v6 = Network::of(ip("2001:db8:5:1::1"));
        for network in [first, second, v6] {
            tracker.start(&Scope::Gateway, network.into(), ban, false, true, t0);
        }
        let after = t0 + Duration::from_secs(1);
        let range = |text: &str| Cidr::parse(text).expect("range");
        let results = tracker.release_all(
            &[
                // Too early for anything here.
                (range("10.0.0.0/16"), t0),
                (range("10.0.0.0/24"), after),
                // Also covers the first, which the one before has taken.
                (range("10.0.0.0/23"), after),
                (range("2001:db8:5:1::/64"), after),
                (range("192.168.0.0/16"), after),
            ],
            after,
        );
        let bans: Vec<usize> = results.iter().map(|result| result.bans).collect();
        assert_eq!(bans, [0, 1, 1, 1, 0]);
        assert_eq!(results[2].networks, BTreeSet::from([second]));
        for network in [first, second, v6] {
            assert_eq!(tracker.banned(network, &Scope::Gateway, after), None);
        }
    }

    #[test]
    fn observing_asks_for_a_challenge_and_remembers_nothing() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let settings = scoring(5, Act::Challenge);
        let source = Network::of(ip("203.0.113.7"));
        let now = Instant::now();
        let seen = tracker.observe(source, &settings, &attack(5, &[]), false, now);
        assert!(seen.challenge);
        assert_eq!(tracker.challenged(source, &Scope::Gateway, now), None);
    }

    #[test]
    fn a_ban_with_no_room_falls_back_to_a_challenge() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1);
        let settings = scoring(1, Act::Ban(Duration::from_secs(600)));
        let now = Instant::now();
        // One ban per shard: enough networks land in a shard already holding
        // one, and then the ban has no room.
        let mut fell_back = None;
        for third in 0..=255u8 {
            let source = Network::of(ip(&format!("2001:db8:{third:x}::1")));
            let seen = tracker.observe(source, &settings, &attack(5, &[]), true, now);
            if seen.ban_list_full.is_some() {
                fell_back = Some((source, seen));
                break;
            }
        }
        let (source, seen) = fell_back.expect("two networks share a shard among 256");
        assert!(seen.challenge);
        assert_eq!(seen.banned, None);
        assert_eq!(tracker.banned(source, &Scope::Gateway, now), None);
        assert!(tracker.challenged(source, &Scope::Gateway, now).is_some());
    }

    #[test]
    fn a_full_challenge_list_still_challenges_the_request() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1);
        let settings = scoring(1, Act::Challenge);
        let now = Instant::now();
        let mut full = None;
        for third in 0..=255u8 {
            let source = Network::of(ip(&format!("2001:db8:{third:x}::1")));
            let seen = tracker.observe(source, &settings, &attack(5, &[]), true, now);
            if seen.challenge_list_full.is_some() {
                full = Some((source, seen));
                break;
            }
        }
        let (source, seen) = full.expect("two networks share a shard among 256");
        assert!(seen.challenge);
        assert!(tracker.challenged(source, &Scope::Gateway, now).is_some());
    }

    #[test]
    fn networks_group_addresses() {
        assert_eq!(
            Network::of(ip("203.0.113.7")),
            Network::of(ip("203.0.113.200"))
        );
        assert_ne!(
            Network::of(ip("203.0.113.7")),
            Network::of(ip("198.51.100.7"))
        );
        assert_eq!(
            Network::of(ip("::ffff:203.0.113.7")),
            Network::of(ip("203.0.113.9"))
        );
        assert_eq!(
            Network::of(ip("2001:db8:1:2::1")),
            Network::of(ip("2001:db8:1:ffff::9"))
        );
        assert_ne!(
            Network::of(ip("2001:db8:1::1")),
            Network::of(ip("2001:db8:2::1"))
        );
        assert_eq!(Network::of(ip("203.0.113.7")).to_string(), "203.0.113.0/24");
        assert_eq!(
            Network::of(ip("2001:db8:1:2::1")).to_string(),
            "2001:db8:1::/48"
        );
    }

    #[test]
    fn ranges_are_read_strictly() {
        let range = Cidr::parse("198.51.100.0/24").expect("valid");
        assert!(range.contains(ip("198.51.100.77")));
        assert!(range.contains(ip("::ffff:198.51.100.77")));
        assert!(!range.contains(ip("10.0.0.1")));
        assert!(Cidr::parse("2001:db8::/32")
            .expect("valid")
            .contains(ip("2001:db8:ff::1")));
        assert!(Cidr::parse("0.0.0.0/0")
            .expect("valid")
            .contains(ip("192.0.2.1")));
        for bad in [
            "198.51.100.1/24",
            "198.51.100.0",
            "198.51.100.0/33",
            "x/8",
            "1.2.3.0/+8",
            "1.2.3.0/",
            "::ffff:198.51.100.0/120",
            "64:ff9b::c633:6400/120",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_source_reaches_its_threshold_within_the_window() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = scoring(20, Act::Record);
        let start = tracker.epoch;
        assert!(tracker
            .observe(source, &settings, &attack(10, &[]), true, start)
            .findings
            .is_empty());
        let observed = tracker.observe(source, &settings, &attack(10, &[]), true, start);
        assert_eq!(observed.findings.len(), 1);
        assert_eq!(observed.findings[0].signal, "behavior-score");
        assert_eq!(observed.findings[0].count, 20);
        assert_eq!(observed.banned, None);
        // Two windows on, it has all slid away.
        let later = start + Duration::from_secs(121);
        assert!(tracker
            .observe(source, &settings, &attack(0, &[]), true, later)
            .findings
            .is_empty());
        // Halfway into the next window, half of the previous one still counts.
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let start = tracker.epoch;
        tracker.observe(source, &settings, &attack(30, &[]), true, start);
        // Just into the next window, nearly all of it still counts.
        let early = tracker.observe(
            source,
            &settings,
            &attack(0, &[]),
            true,
            start + Duration::from_secs(61),
        );
        assert_eq!(early.findings.first().map(|f| f.count), Some(29));
        // Halfway in, half of it: 15, under the threshold.
        let half = tracker.observe(
            source,
            &settings,
            &attack(0, &[]),
            true,
            start + Duration::from_secs(90),
        );
        assert!(half.findings.is_empty());
    }

    #[test]
    fn distinct_rules_count_once_each() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = Settings {
            scan: Some(Threshold {
                limit: 3,
                act: Act::Record,
            }),
            ..Settings::default()
        };
        let now = tracker.epoch;
        for _ in 0..5 {
            assert!(tracker
                .observe(source, &settings, &attack(5, &[942100, 942100]), true, now)
                .findings
                .is_empty());
        }
        tracker.observe(source, &settings, &attack(5, &[941100]), true, now);
        let observed = tracker.observe(source, &settings, &attack(5, &[930100]), true, now);
        assert_eq!(observed.findings[0].signal, "behavior-scan");
        assert_eq!(observed.findings[0].count, 3);
    }

    #[test]
    fn a_ban_starts_only_where_it_is_enforced_and_ends_on_time() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = scoring(10, Act::Ban(Duration::from_secs(300)));
        let now = tracker.epoch;
        let observed = tracker.observe(source, &settings, &attack(10, &[]), false, now);
        assert_eq!(observed.findings.len(), 1);
        assert_eq!(observed.banned, None);
        assert_eq!(tracker.banned(source, &Scope::Gateway, now), None);
        let observed = tracker.observe(source, &settings, &attack(10, &[]), true, now);
        assert_eq!(observed.banned, Some(Duration::from_secs(300)));
        assert_eq!(
            tracker
                .banned(source, &Scope::Gateway, now + Duration::from_secs(1))
                .map(|held| held.left),
            Some(Duration::from_secs(299))
        );
        // Another network is not banned with it.
        assert_eq!(
            tracker.banned(Network::of(ip("198.51.100.7")), &Scope::Gateway, now),
            None
        );
        assert_eq!(
            tracker.banned(source, &Scope::Gateway, now + Duration::from_secs(300)),
            None
        );
        // Longer than allowed is cut to the most allowed.
        let long = scoring(1, Act::Ban(Duration::from_secs(10 * 24 * 3600)));
        let other = Network::of(ip("198.51.100.1"));
        assert_eq!(
            tracker
                .observe(other, &long, &attack(1, &[]), true, now)
                .banned,
            Some(MAX_BAN)
        );
    }

    #[test]
    fn a_full_table_drops_the_oldest_and_says_so_but_keeps_bans() {
        // One source per shard: the second source in a shard evicts the first.
        let tracker = Tracker::new(Duration::from_secs(60), 1, 1000);
        let settings = scoring(10, Act::Ban(Duration::from_secs(60)));
        let now = tracker.epoch;
        let first = Network::of(ip("203.0.113.1"));
        tracker.observe(first, &settings, &attack(10, &[]), true, now);
        assert!(tracker.banned(first, &Scope::Gateway, now).is_some());
        let mut evicted = false;
        for third in 0..=255u8 {
            let other = Network::of(IpAddr::V4(Ipv4Addr::new(10, 0, third, 1)));
            evicted |= tracker
                .observe(
                    other,
                    &settings,
                    &attack(1, &[]),
                    true,
                    now + Duration::from_secs(1),
                )
                .table_full;
        }
        assert!(evicted);
        // Its counts may be gone, its ban is not.
        assert!(tracker
            .banned(first, &Scope::Gateway, now + Duration::from_secs(2))
            .is_some());
    }

    #[test]
    fn a_full_ban_list_says_so() {
        let tracker = Tracker::new(Duration::from_secs(60), 100_000, 1);
        let settings = scoring(1, Act::Ban(Duration::from_secs(60)));
        let now = tracker.epoch;
        let mut full = false;
        for third in 0..=255u8 {
            let source = Network::of(IpAddr::V4(Ipv4Addr::new(10, 0, third, 1)));
            let observed = tracker.observe(source, &settings, &attack(1, &[]), true, now);
            full |= observed.ban_list_full.is_some();
            assert!(observed.ban_list_full.is_some() != observed.banned.is_some());
        }
        assert!(full);
    }

    #[test]
    fn nothing_is_counted_without_a_threshold() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let observed = tracker.observe(
            source,
            &Settings::default(),
            &attack(100, &[1]),
            true,
            tracker.epoch,
        );
        assert_eq!(observed, Observed::default());
    }

    #[test]
    fn exempt_ranges_are_matched() {
        let settings = Settings {
            exempt: vec![Cidr::parse("198.51.100.0/24").expect("valid")],
            ..Settings::default()
        };
        assert!(settings.exempts(ip("198.51.100.9")));
        assert!(!settings.exempts(ip("203.0.113.9")));
    }

    #[test]
    fn a_late_request_does_not_turn_the_window_back() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = scoring(90, Act::Record);
        let start = tracker.epoch;
        tracker.observe(
            source,
            &settings,
            &attack(100, &[]),
            true,
            start + Duration::from_secs(30),
        );
        tracker.observe(
            source,
            &settings,
            &attack(1, &[]),
            true,
            start + Duration::from_millis(60_500),
        );
        // Read the clock before the one above, took the lock after it.
        tracker.observe(
            source,
            &settings,
            &attack(1, &[]),
            true,
            start + Duration::from_millis(59_900),
        );
        let observed = tracker.observe(
            source,
            &settings,
            &attack(0, &[1]),
            true,
            start + Duration::from_secs(61),
        );
        assert!(
            observed.findings.first().is_some_and(|f| f.count >= 90),
            "{observed:?}"
        );
    }

    #[test]
    fn clean_requests_make_no_record() {
        // One source per shard: a clean request from a new source must not
        // evict the one that is counted.
        let tracker = Tracker::new(Duration::from_secs(60), 1, 1000);
        let settings = scoring(10, Act::Record);
        let now = tracker.epoch;
        let counted = Network::of(ip("203.0.113.1"));
        tracker.observe(counted, &settings, &attack(5, &[]), true, now);
        for third in 0..=255u8 {
            let clean = Network::of(IpAddr::V4(Ipv4Addr::new(10, 0, third, 1)));
            assert!(
                !tracker
                    .observe(clean, &settings, &attack(0, &[]), true, now)
                    .table_full
            );
        }
        let observed = tracker.observe(counted, &settings, &attack(5, &[]), true, now);
        assert_eq!(observed.findings.first().map(|f| f.count), Some(10));
    }

    #[test]
    fn only_a_request_that_adds_something_starts_a_ban() {
        let tracker = Tracker::new(Duration::from_secs(600), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = scoring(10, Act::Ban(Duration::from_secs(5)));
        let now = tracker.epoch;
        assert!(tracker
            .observe(source, &settings, &attack(10, &[]), true, now)
            .banned
            .is_some());
        // The ban runs out; the count is still over the threshold.
        let later = now + Duration::from_secs(6);
        assert_eq!(tracker.banned(source, &Scope::Gateway, later), None);
        let clean = tracker.observe(source, &settings, &attack(0, &[]), true, later);
        assert_eq!(clean.findings.len(), 1);
        assert_eq!(clean.findings[0].act, Act::Record);
        assert_eq!(clean.banned, None);
        assert_eq!(tracker.banned(source, &Scope::Gateway, later), None);
        // Another attack starts a new one.
        assert!(tracker
            .observe(source, &settings, &attack(5, &[]), true, later)
            .banned
            .is_some());
    }

    #[test]
    fn backend_answers_count_for_enumeration_and_failed_logins() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = Settings {
            enumeration: Some(Threshold {
                limit: 3,
                act: Act::Record,
            }),
            login: Some(Login {
                method: "POST".to_string(),
                path: "/login".to_string(),
                statuses: vec![401],
                threshold: Threshold {
                    limit: 2,
                    act: Act::Ban(Duration::from_secs(60)),
                },
            }),
            ..Settings::default()
        };
        let now = tracker.epoch;
        for status in [200, 404, 403] {
            assert!(tracker
                .observe_response(source, &settings, status, false, true, now)
                .findings
                .is_empty());
        }
        let third = tracker.observe_response(source, &settings, 404, false, true, now);
        assert_eq!(third.findings[0].signal, "behavior-enumeration");
        assert_eq!(third.findings[0].count, 3);
        // A 401 elsewhere is no failed login; on the login it is.
        let other = Network::of(ip("198.51.100.7"));
        tracker.observe_response(other, &settings, 401, false, true, now);
        assert!(tracker
            .observe_response(other, &settings, 200, true, true, now)
            .findings
            .is_empty());
        tracker.observe_response(other, &settings, 401, true, true, now);
        let failed = tracker.observe_response(other, &settings, 401, true, true, now);
        assert_eq!(failed.findings[0].signal, "behavior-login-failures");
        assert_eq!(failed.banned, Some(Duration::from_secs(60)));
        // Requests and responses are counted apart.
        assert!(tracker
            .observe(other, &settings, &attack(100, &[1]), true, now)
            .findings
            .is_empty());
    }

    #[test]
    fn a_login_is_its_method_and_path() {
        let login = Login {
            method: "POST".to_string(),
            path: "/login".to_string(),
            statuses: vec![401],
            threshold: Threshold {
                limit: 1,
                act: Act::Record,
            },
        };
        assert!(login.applies(b"POST", b"/login"));
        assert!(login.applies(b"POST", b"/login?next=/"));
        // The variants a framework would route to the same handler.
        for variant in [
            &b"/login/"[..],
            b"/LOGIN",
            b"/login;jsessionid=x",
            b"/%6Cogin",
            b"//login",
            b"/Login/;x=1",
        ] {
            assert!(
                login.applies(b"POST", variant),
                "{}",
                String::from_utf8_lossy(variant)
            );
        }
        assert!(!login.applies(b"GET", b"/login"));
        assert!(!login.applies(b"POST", b"/login/x"));
        assert!(!login.applies(b"POST", b"/logins"));
        assert!(!login.applies(b"post", b"/login"));
        assert!(!login.applies(b"POST", b"/log%"));
    }

    #[test]
    fn one_count_does_not_renew_another_ones_ban() {
        let tracker = Tracker::new(Duration::from_secs(600), 1000, 1000);
        let source = Network::of(ip("203.0.113.7"));
        let settings = Settings {
            enumeration: Some(Threshold {
                limit: 1000,
                act: Act::Record,
            }),
            login: Some(Login {
                method: "POST".to_string(),
                path: "/login".to_string(),
                statuses: vec![401],
                threshold: Threshold {
                    limit: 1,
                    act: Act::Ban(Duration::from_secs(10)),
                },
            }),
            ..Settings::default()
        };
        let now = tracker.epoch;
        assert!(tracker
            .observe_response(source, &settings, 401, true, true, now)
            .banned
            .is_some());
        let later = now + Duration::from_secs(11);
        let not_found = tracker.observe_response(source, &settings, 404, false, true, later);
        assert_eq!(not_found.banned, None, "{not_found:?}");
        assert_eq!(not_found.findings[0].act, Act::Record);
    }

    #[test]
    fn answers_make_records_only_where_there_is_room() {
        // One source per shard: an answer must not push out a counted one.
        let tracker = Tracker::new(Duration::from_secs(60), 1, 1000);
        let settings = Settings {
            score: Some(Threshold {
                limit: 10,
                act: Act::Record,
            }),
            enumeration: Some(Threshold {
                limit: 100,
                act: Act::Record,
            }),
            ..Settings::default()
        };
        let now = tracker.epoch;
        let counted = Network::of(ip("203.0.113.1"));
        tracker.observe(counted, &settings, &attack(5, &[]), true, now);
        let mut full = false;
        for third in 0..=255u8 {
            let other = Network::of(IpAddr::V4(Ipv4Addr::new(10, 0, third, 1)));
            full |= tracker
                .observe_response(other, &settings, 404, false, true, now)
                .table_full;
        }
        assert!(full);
        let observed = tracker.observe(counted, &settings, &attack(5, &[]), true, now);
        assert_eq!(observed.findings.first().map(|f| f.count), Some(10));
    }

    #[test]
    fn answers_take_the_place_of_records_that_have_run_out() {
        let tracker = Tracker::new(Duration::from_secs(60), 1, 1000);
        let settings = Settings {
            login: Some(Login {
                method: "POST".to_string(),
                path: "/login".to_string(),
                statuses: vec![401],
                threshold: Threshold {
                    limit: 3,
                    act: Act::Ban(Duration::from_secs(60)),
                },
            }),
            ..Settings::default()
        };
        let start = tracker.epoch;
        // Fill every shard with 404s.
        for third in 0..=255u8 {
            let other = Network::of(IpAddr::V4(Ipv4Addr::new(10, 0, third, 1)));
            tracker.observe_response(
                other,
                &Settings {
                    enumeration: Some(Threshold {
                        limit: 100,
                        act: Act::Record,
                    }),
                    ..settings.clone()
                },
                404,
                false,
                true,
                start,
            );
        }
        // A day later, a new source's failed logins are counted again.
        let later = start + Duration::from_secs(24 * 3600);
        let mut banned = false;
        for third in 0..=255u8 {
            let source = Network::of(IpAddr::V4(Ipv4Addr::new(10, 1, third, 1)));
            for _ in 0..3 {
                banned |= tracker
                    .observe_response(source, &settings, 401, true, true, later)
                    .banned
                    .is_some();
            }
        }
        assert!(banned);
    }

    #[test]
    fn an_answer_takes_one_stale_place_and_no_live_one() {
        let tracker = Tracker::new(Duration::from_secs(60), 30 * 64, 1000);
        let scoring = scoring(1000, Act::Record);
        let answers = Settings {
            enumeration: Some(Threshold {
                limit: 1000,
                act: Act::Record,
            }),
            ..Settings::default()
        };
        let start = tracker.epoch;
        let later = start + Duration::from_secs(600);
        // Fill every shard at `start`, then see 9 in 10 again `later`: the
        // rest go stale, an odd number of them per shard.
        let all: Vec<Network> = (0..10_000u32)
            .map(|n| Network::of(IpAddr::V4(Ipv4Addr::from(0x0a00_0001 + (n << 8)))))
            .collect();
        for source in &all {
            tracker.observe(*source, &scoring, &attack(5, &[]), true, start);
        }
        let mut live = Vec::new();
        for shard in &tracker.shards {
            let present: Vec<Network> = shard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sources
                .keys()
                .map(|(_, network)| *network)
                .collect();
            for (n, network) in present.into_iter().enumerate() {
                if n % 10 != 3 {
                    live.push(network);
                }
            }
        }
        for network in &live {
            tracker.observe(*network, &scoring, &attack(1, &[]), true, later);
        }
        let mut counted = 0;
        for n in 0..2000u32 {
            let newcomer = Network::of(IpAddr::V4(Ipv4Addr::from(0x6400_0001 + (n << 8))));
            tracker.observe_response(newcomer, &answers, 404, false, true, later);
            if tracker.shard(newcomer).sources.contains_key(&(0, newcomer)) {
                counted += 1;
            }
        }
        let kept = live
            .iter()
            .filter(|network| {
                tracker
                    .shard(**network)
                    .sources
                    .contains_key(&(0, **network))
            })
            .count();
        assert_eq!(kept, live.len(), "an answer pushed out a live record");
        consistent(&tracker);
        // Every stale place was taken, one answer each.
        let stale = tracker
            .shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .sources
                    .len()
            })
            .sum::<usize>()
            - live.len();
        assert_eq!(counted, stale);
        assert!(counted > 0);
    }

    /// `order` holds exactly the records of `sources`, with their times.
    fn consistent(tracker: &Tracker) {
        for shard in &tracker.shards {
            let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            let from_sources: BTreeSet<(Instant, SourceKey)> = shard
                .sources
                .iter()
                .map(|(key, record)| (record.last_seen, *key))
                .collect();
            assert_eq!(from_sources, shard.order);
        }
    }

    #[test]
    fn requests_evict_the_oldest_exactly() {
        // Four per shard: what stays of a shard is the last four of its
        // sources to arrive.
        let tracker = Tracker::new(Duration::from_secs(60), 4 * 64, 1000);
        let scoring = scoring(1000, Act::Record);
        let start = tracker.epoch;
        let all: Vec<Network> = (0..5000u32)
            .map(|n| Network::of(IpAddr::V4(Ipv4Addr::from(0x0a00_0001 + (n << 8)))))
            .collect();
        for (n, source) in all.iter().enumerate() {
            let when = start + Duration::from_millis(n as u64);
            tracker.observe(*source, &scoring, &attack(5, &[]), true, when);
        }
        consistent(&tracker);
        let mut by_shard: HashMap<usize, Vec<Network>> = HashMap::new();
        for source in &all {
            let at = (tracker.hasher.hash_one(*source) % SHARDS as u64) as usize;
            by_shard.entry(at).or_default().push(*source);
        }
        for (at, arrived) in by_shard {
            let shard = tracker.shards[at]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let kept: HashSet<Network> =
                shard.sources.keys().map(|(_, network)| *network).collect();
            let expected: HashSet<Network> = arrived.iter().rev().take(4).copied().collect();
            assert_eq!(kept, expected, "shard {at}");
        }
    }

    #[test]
    fn an_answer_waits_for_two_whole_windows() {
        let tracker = Tracker::new(Duration::from_secs(60), 64, 1000);
        let scoring = scoring(1000, Act::Record);
        let answers = Settings {
            enumeration: Some(Threshold {
                limit: 1000,
                act: Act::Record,
            }),
            ..Settings::default()
        };
        let start = tracker.epoch;
        let old = Network::of(ip("203.0.113.1"));
        tracker.observe(old, &scoring, &attack(5, &[]), true, start);
        // A newcomer in the same shard, found by trying.
        let newcomer = (0..100_000u32)
            .map(|n| Network::of(IpAddr::V4(Ipv4Addr::from(0x6400_0001 + (n << 8)))))
            .find(|n| {
                tracker.hasher.hash_one(*n) % SHARDS as u64
                    == tracker.hasher.hash_one(old) % SHARDS as u64
            })
            .expect("a newcomer in the same shard");
        let almost = start + Duration::from_secs(120) - Duration::from_millis(1);
        tracker.observe_response(newcomer, &answers, 404, false, true, almost);
        assert!(tracker.shard(old).sources.contains_key(&(0, old)));
        assert!(!tracker.shard(newcomer).sources.contains_key(&(0, newcomer)));
        tracker.observe_response(
            newcomer,
            &answers,
            404,
            false,
            true,
            start + Duration::from_secs(120),
        );
        assert!(!tracker.shard(old).sources.contains_key(&(0, old)));
        assert!(tracker.shard(newcomer).sources.contains_key(&(0, newcomer)));
        consistent(&tracker);
    }

    fn route(id: &str) -> Scope {
        Scope::of_route(id)
    }

    fn in_scope(scope: &Scope, limit: u32, act: Act) -> Settings {
        Settings {
            scope: scope.clone(),
            ..scoring(limit, act)
        }
    }

    #[test]
    fn a_route_scope_holds_on_its_route_alone_and_the_gateway_on_all() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let ban = Act::Ban(Duration::from_secs(600));
        let now = tracker.epoch;
        let shop = route("shop/web");
        let source = Network::of(ip("203.0.113.7"));
        let seen = tracker.observe(source, &in_scope(&shop, 5, ban), &attack(5, &[]), true, now);
        assert!(seen.banned.is_some());
        let held = tracker
            .banned(source, &Scope::of_route("shop/web"), now)
            .expect("banned on its route");
        assert_eq!(held.scope, shop);
        assert_eq!(held.holder, Holder::Network(source));
        assert_eq!(
            tracker.banned(source, &Scope::of_route("blog/web"), now),
            None
        );
        assert_eq!(tracker.banned(source, &Scope::Gateway, now), None);
        // The gateway's scope holds on every route.
        let other = Network::of(ip("198.51.100.7"));
        tracker.observe(other, &scoring(5, ban), &attack(5, &[]), true, now);
        for route in [Scope::Gateway, route("shop/web"), route("blog/web")] {
            let held = tracker
                .banned(other, &route, now)
                .expect("banned everywhere");
            assert_eq!(held.scope, Scope::Gateway);
        }
        // Demands for a pass alike.
        let asked = Network::of(ip("192.0.2.7"));
        tracker.start(&shop, asked.into(), None, true, true, now);
        assert!(tracker
            .challenged(asked, &Scope::of_route("shop/web"), now)
            .is_some());
        assert_eq!(
            tracker.challenged(asked, &Scope::of_route("blog/web"), now),
            None
        );
        assert_eq!(tracker.challenged(asked, &Scope::Gateway, now), None);
    }

    #[test]
    fn each_scope_counts_apart() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let ban = Act::Ban(Duration::from_secs(600));
        let now = tracker.epoch;
        let source = Network::of(ip("203.0.113.7"));
        // 4 points in each of three scopes: none reaches 5.
        for scope in [Scope::Gateway, route("shop/web"), route("blog/web")] {
            let seen = tracker.observe(
                source,
                &in_scope(&scope, 5, ban),
                &attack(4, &[]),
                true,
                now,
            );
            assert!(seen.findings.is_empty(), "{scope}");
        }
        let seen = tracker.observe(
            source,
            &in_scope(&route("shop/web"), 5, ban),
            &attack(1, &[]),
            true,
            now,
        );
        assert_eq!(seen.findings[0].count, 5);
        assert!(tracker
            .banned(source, &Scope::of_route("shop/web"), now)
            .is_some());
        assert_eq!(
            tracker.banned(source, &Scope::of_route("blog/web"), now),
            None
        );
        consistent(&tracker);
    }

    #[test]
    fn the_longest_hold_of_both_scopes_is_found_with_its_scope() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let now = tracker.epoch;
        let shop = route("shop/web");
        let short = Some(Duration::from_secs(60));
        let long = Some(Duration::from_secs(600));
        let first = Network::of(ip("203.0.113.7"));
        tracker.start(&Scope::Gateway, first.into(), short, false, true, now);
        tracker.start(&shop, first.into(), long, false, true, now);
        assert_eq!(
            tracker
                .banned(first, &Scope::of_route("shop/web"), now)
                .map(|held| held.scope),
            Some(shop.clone())
        );
        let second = Network::of(ip("198.51.100.7"));
        tracker.start(&Scope::Gateway, second.into(), long, false, true, now);
        tracker.start(&shop, second.into(), short, false, true, now);
        assert_eq!(
            tracker
                .banned(second, &Scope::of_route("shop/web"), now)
                .map(|held| held.scope),
            Some(Scope::Gateway)
        );
        // One that has run out is passed over, and the other found.
        let later = now + Duration::from_secs(61);
        assert_eq!(
            tracker
                .banned(second, &Scope::of_route("shop/web"), later)
                .map(|held| held.scope),
            Some(Scope::Gateway)
        );
        assert_eq!(
            tracker
                .banned(second, &Scope::Gateway, later)
                .map(|h| h.left),
            Some(Duration::from_secs(539))
        );
    }

    #[test]
    fn a_hold_for_one_address_refuses_that_address_alone() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let now = tracker.epoch;
        let ban = Some(Duration::from_secs(600));
        let shop = route("shop/web");
        let v4 = ip("203.0.113.7");
        tracker.start(
            &shop,
            Holder::of(v4, rate::Per::Address),
            ban,
            false,
            true,
            now,
        );
        let held = tracker
            .banned(Client::of(v4), &Scope::of_route("shop/web"), now)
            .expect("the address");
        assert_eq!(held.holder.to_string(), "203.0.113.7/32");
        // The same client reached over IPv6.
        assert!(tracker
            .banned(
                Client::of(ip("::ffff:203.0.113.7")),
                &Scope::of_route("shop/web"),
                now
            )
            .is_some());
        assert_eq!(
            tracker.banned(
                Client::of(ip("203.0.113.8")),
                &Scope::of_route("shop/web"),
                now
            ),
            None
        );
        assert_eq!(
            tracker.banned(Network::of(v4), &Scope::of_route("shop/web"), now),
            None
        );
        // IPv6 by /64.
        let v6 = ip("2001:db8:1:2::1");
        tracker.start(
            &Scope::Gateway,
            Holder::of(v6, rate::Per::Address),
            None,
            true,
            true,
            now,
        );
        assert!(tracker
            .challenged(Client::of(ip("2001:db8:1:2:ffff::9")), &Scope::Gateway, now)
            .is_some());
        assert_eq!(
            tracker.challenged(Client::of(ip("2001:db8:1:3::1")), &Scope::Gateway, now),
            None
        );
        // A hold for the network covers every address in it.
        tracker.start(
            &shop,
            Holder::of(v4, rate::Per::Network),
            ban,
            false,
            true,
            now,
        );
        assert_eq!(
            tracker
                .banned(
                    Client::of(ip("203.0.113.8")),
                    &Scope::of_route("shop/web"),
                    now
                )
                .map(|held| held.holder),
            Some(Holder::Network(Network::of(v4)))
        );
    }

    #[test]
    fn rotating_banned_addresses_widen_to_a_challenge_for_the_network() {
        // 100 entries a shard: rotated /64s alone would fill it.
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 6400);
        let now = tracker.epoch;
        let ban = Some(Duration::from_secs(600));
        let base: u128 = "2001:db8:7::1".parse::<Ipv6Addr>().expect("v6").into();
        let network = Network::of(IpAddr::V6(base.into()));
        let shard_of = |n: Network| tracker.hasher.hash_one(n) % SHARDS as u64;
        let neighbour = (1..1_000_000u32)
            .map(|n| Network::of(IpAddr::V4(Ipv4Addr::from(0x0a00_0001 + (n << 8)))))
            .find(|n| shard_of(*n) == shard_of(network))
            .expect("a network in the same shard");
        let mut widened = 0;
        for n in 0..500u128 {
            let address = IpAddr::V6(Ipv6Addr::from(base + (n << 64)));
            let holder = Holder::of(address, rate::Per::Address);
            let observed = tracker.start(&Scope::Gateway, holder, ban, false, true, now);
            assert_eq!(observed.ban_list_full, None, "rotation {n}");
            assert_eq!(observed.challenge_list_full, None, "rotation {n}");
            if observed.widened.is_some() {
                assert_eq!(observed.widened, Some(network));
                assert_eq!(observed.banned, None, "rotation {n}");
                assert!(observed.challenge && observed.challenge_kept);
                widened += 1;
            }
            let shard = tracker.shard(network);
            assert!(shard.bans.len() <= ADDRESS_HOLDS_PER_NETWORK);
            assert!(shard.challenges.len() <= 1);
        }
        assert_eq!(widened, 500 - ADDRESS_HOLDS_PER_NETWORK);
        // Another address of the network is asked for a pass, not banned.
        let other = Client::of(ip("2001:db8:7:ffff::1"));
        assert_eq!(tracker.banned(other, &Scope::Gateway, now), None);
        assert_eq!(
            tracker
                .challenged(other, &Scope::Gateway, now)
                .map(|held| held.holder),
            Some(Holder::Network(network))
        );
        // The addresses banned before stay banned, each on its own.
        let first = IpAddr::V6(Ipv6Addr::from(base));
        assert_eq!(
            tracker
                .banned(Client::of(first), &Scope::Gateway, now)
                .map(|held| held.holder),
            Some(Holder::Address(single(first)))
        );
        // Another network of the shard still gets its own ban.
        let other = tracker.start(&Scope::Gateway, neighbour.into(), ban, false, true, now);
        assert!(other.banned.is_some());
        assert_eq!(other.ban_list_full, None);
        assert_eq!(other.widened, None);
        // A whole-network ban is not turned into a challenge by the demand.
        let whole = tracker.start(&Scope::Gateway, network.into(), ban, false, true, now);
        assert!(whole.banned.is_some());
        assert_eq!(whole.widened, None);
        // A different network's addresses are held one by one.
        let elsewhere = ip("2001:db8:8::1");
        let alone = tracker.start(
            &Scope::Gateway,
            Holder::of(elsewhere, rate::Per::Address),
            ban,
            false,
            true,
            now,
        );
        assert_eq!(alone.widened, None);
        assert_eq!(
            tracker
                .banned(Client::of(elsewhere), &Scope::Gateway, now)
                .map(|held| held.holder),
            Some(Holder::Address(single(elsewhere)))
        );
    }

    #[test]
    fn widening_stays_in_its_scope_and_covers_ipv4() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 6400);
        let now = tracker.epoch;
        let shop = route("shop/web");
        let mut kept_last = None;
        for n in 0..=ADDRESS_HOLDS_PER_NETWORK as u8 + 3 {
            let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, n + 1));
            let observed = tracker.start(
                &shop,
                Holder::of(address, rate::Per::Address),
                None,
                true,
                true,
                now,
            );
            assert!(observed.challenge_kept);
            kept_last = observed.widened;
        }
        let network = Network::of(ip("198.51.100.1"));
        assert_eq!(kept_last, Some(network));
        let scope = Scope::of_route("shop/web");
        assert_eq!(
            tracker
                .challenged(Client::of(ip("198.51.100.200")), &scope, now)
                .map(|held| held.holder),
            Some(Holder::Network(network))
        );
        assert_eq!(
            tracker.shard(network).challenges.len(),
            ADDRESS_HOLDS_PER_NETWORK + 1
        );
        // The gateway's scope holds nothing for the network.
        assert_eq!(
            tracker.challenged(Client::of(ip("198.51.100.200")), &Scope::Gateway, now),
            None
        );
        // Below the bound, addresses stay held one by one.
        let one = tracker.start(
            &Scope::Gateway,
            Holder::of(ip("198.51.100.1"), rate::Per::Address),
            Some(Duration::from_secs(600)),
            false,
            true,
            now,
        );
        assert_eq!(one.widened, None);
        assert!(one.banned.is_some());
    }

    /// The index of addresses held one by one, as the list itself says.
    fn index_agrees(list: &List) {
        let mut built: HashMap<(u64, Network), Vec<IpAddr>> = HashMap::new();
        let routes = list
            .routes
            .iter()
            .flat_map(|(key, holds)| holds.keys().map(move |holder| (*key, holder)));
        for (key, holder) in list.gateway.keys().map(|holder| (0, holder)).chain(routes) {
            if let Holder::Address(address) = holder {
                built
                    .entry((key, holder.network()))
                    .or_default()
                    .push(*address);
            }
        }
        let sorted = |map: &HashMap<(u64, Network), Vec<IpAddr>>| {
            let mut all: Vec<_> = map
                .iter()
                .map(|(at, addresses)| {
                    let mut addresses = addresses.clone();
                    addresses.sort();
                    (*at, addresses)
                })
                .collect();
            all.sort();
            all
        };
        assert_eq!(sorted(&list.addresses), sorted(&built));
    }

    #[test]
    fn the_address_index_follows_expiry_release_and_renewal() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 6400);
        let t0 = tracker.epoch;
        let short = Some(Duration::from_secs(60));
        let network = Network::of(ip("192.0.2.1"));
        for n in 0..ADDRESS_HOLDS_PER_NETWORK as u8 {
            let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n + 1));
            let holder = Holder::of(address, rate::Per::Address);
            tracker.start(&Scope::Gateway, holder, short, false, true, t0);
            // A renewal adds no second entry.
            tracker.start(&Scope::Gateway, holder, short, false, true, t0);
        }
        index_agrees(&tracker.shard(network).bans);
        // Renewed for longer: the merged end is what is reported.
        let first = Holder::of(ip("192.0.2.1"), rate::Per::Address);
        tracker.start(
            &Scope::Gateway,
            first,
            Some(Duration::from_secs(600)),
            false,
            true,
            t0,
        );
        let shorter = tracker.start(&Scope::Gateway, first, short, false, true, t0);
        assert_eq!(shorter.banned, Some(Duration::from_secs(600)));
        // Once run out, the old holds no longer count toward the bound.
        let later = t0 + Duration::from_secs(120);
        let next = tracker.start(
            &Scope::Gateway,
            Holder::of(ip("192.0.2.200"), rate::Per::Address),
            short,
            false,
            true,
            later,
        );
        assert_eq!(next.widened, None);
        assert!(next.banned.is_some());
        {
            let shard = tracker.shard(network);
            index_agrees(&shard.bans);
            // The one renewed for longer and the new one.
            assert_eq!(
                shard.bans.addresses.get(&(0, network)).map(Vec::len),
                Some(2)
            );
        }
        // A release clears the index with the holds.
        let range = Cidr::parse("192.0.2.0/24").expect("range");
        tracker.release(&range, later + Duration::from_secs(1), later);
        let shard = tracker.shard(network);
        index_agrees(&shard.bans);
        index_agrees(&shard.challenges);
        assert!(shard.bans.addresses.is_empty());
    }

    /// Networks that all land in one shard of `tracker`.
    fn same_shard(tracker: &Tracker, count: usize) -> Vec<Network> {
        let shard = |n: Network| tracker.hasher.hash_one(n) % SHARDS as u64;
        let first = Network::of(ip("10.0.0.1"));
        let mut found = vec![first];
        for n in 1..1_000_000u32 {
            if found.len() == count {
                break;
            }
            let network = Network::of(IpAddr::V4(Ipv4Addr::from(0x0a00_0001 + (n << 8))));
            if shard(network) == shard(first) {
                found.push(network);
            }
        }
        assert_eq!(found.len(), count);
        found
    }

    #[test]
    fn route_scopes_take_a_quarter_each_and_three_quarters_in_all() {
        // Eight per shard: two per route scope, six for them all.
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 8 * SHARDS);
        let now = tracker.epoch;
        let ban = Some(Duration::from_secs(600));
        let sources = same_shard(&tracker, 12);
        let mut next = sources.iter().copied();
        let mut start = |scope: &Scope| {
            let source = next.next().expect("enough");
            (
                source,
                tracker.start(scope, source.into(), ban, false, true, now),
            )
        };
        for scope in [route("a/r"), route("a/r")] {
            assert!(start(&scope).1.banned.is_some());
        }
        // A third for the same route: its share is full, and it falls back
        // to a demand for a pass in its own scope.
        let (source, seen) = start(&route("a/r"));
        assert_eq!(seen.ban_list_full, Some(Quota::Route));
        assert!(seen.challenge);
        assert!(tracker
            .challenged(source, &Scope::of_route("a/r"), now)
            .is_some());
        assert_eq!(tracker.challenged(source, &Scope::Gateway, now), None);
        for scope in [route("b/r"), route("b/r"), route("c/r"), route("c/r")] {
            assert!(start(&scope).1.banned.is_some());
        }
        // Six in route scopes: a fourth route has no room.
        assert_eq!(start(&route("d/r")).1.ban_list_full, Some(Quota::Routes));
        // The gateway keeps its quarter.
        for _ in 0..2 {
            assert!(start(&Scope::Gateway).1.banned.is_some());
        }
        assert_eq!(start(&Scope::Gateway).1.ban_list_full, Some(Quota::All));
        // A renewal needs no room.
        let renewed = tracker.start(&route("a/r"), sources[0].into(), ban, false, true, now);
        assert!(renewed.banned.is_some());
        // Once bans run out, there is room again.
        let later = now + Duration::from_secs(601);
        let fresh = tracker.start(&route("d/r"), sources[11].into(), ban, false, true, later);
        assert!(fresh.banned.is_some());
    }

    #[test]
    fn a_route_scope_may_fill_what_the_gateway_leaves_but_not_its_quarter() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 8 * SHARDS);
        let now = tracker.epoch;
        let ban = Some(Duration::from_secs(600));
        let sources = same_shard(&tracker, 9);
        for source in &sources[..8] {
            assert!(tracker
                .start(&Scope::Gateway, (*source).into(), ban, false, true, now)
                .banned
                .is_some());
        }
        let seen = tracker.start(&route("a/r"), sources[8].into(), ban, false, true, now);
        assert_eq!(seen.ban_list_full, Some(Quota::All));
    }

    #[test]
    fn a_full_demand_list_gives_way_only_within_the_bound_that_is_full() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 8 * SHARDS);
        let t0 = tracker.epoch;
        let sources = same_shard(&tracker, 12);
        let ask = |scope: &Scope, source: Network, at: u64| {
            tracker.start(
                scope,
                source.into(),
                None,
                true,
                true,
                t0 + Duration::from_secs(at),
            )
        };
        // Two in each of a and b, then the gateway's two, oldest first.
        ask(&route("a/r"), sources[0], 0);
        ask(&route("a/r"), sources[1], 1);
        ask(&route("b/r"), sources[2], 2);
        ask(&route("b/r"), sources[3], 3);
        ask(&Scope::Gateway, sources[4], 4);
        ask(&Scope::Gateway, sources[5], 5);
        let now = t0 + Duration::from_secs(10);
        // A third for b: b's own oldest gives way, not a's older one.
        let seen = ask(&route("b/r"), sources[6], 10);
        assert_eq!(seen.challenge_list_full, Some(Quota::Route));
        assert!(seen.challenge);
        assert_eq!(
            tracker.challenged(sources[2], &Scope::of_route("b/r"), now),
            None
        );
        assert!(tracker
            .challenged(sources[0], &Scope::of_route("a/r"), now)
            .is_some());
        assert!(tracker
            .challenged(sources[6], &Scope::of_route("b/r"), now)
            .is_some());
        ask(&route("c/r"), sources[7], 11);
        ask(&route("c/r"), sources[8], 12);
        // Route scopes hold six: d takes the oldest of theirs, a's, and
        // none of the gateway's, older still.
        let seen = ask(&route("d/r"), sources[9], 13);
        assert_eq!(seen.challenge_list_full, Some(Quota::Routes));
        assert_eq!(
            tracker.challenged(sources[0], &Scope::of_route("a/r"), now),
            None
        );
        assert!(tracker
            .challenged(sources[4], &Scope::Gateway, now)
            .is_some());
        assert!(tracker
            .challenged(sources[9], &Scope::of_route("d/r"), now)
            .is_some());
        // Full: the gateway's newest takes the oldest of all.
        let seen = ask(&Scope::Gateway, sources[10], 14);
        assert_eq!(seen.challenge_list_full, Some(Quota::All));
        assert_eq!(
            tracker.challenged(sources[1], &Scope::of_route("a/r"), now),
            None
        );
        assert!(tracker
            .challenged(sources[10], &Scope::Gateway, now)
            .is_some());
    }

    #[test]
    fn with_under_four_per_shard_a_route_scope_keeps_nothing_and_says_so() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1);
        let now = tracker.epoch;
        let source = Network::of(ip("203.0.113.7"));
        let seen = tracker.start(
            &route("a/r"),
            source.into(),
            Some(Duration::from_secs(60)),
            false,
            true,
            now,
        );
        assert_eq!(seen.ban_list_full, Some(Quota::Route));
        assert_eq!(seen.challenge_list_full, Some(Quota::Route));
        // The request itself is still to be challenged.
        assert!(seen.challenge);
        assert_eq!(
            tracker.challenged(source, &Scope::of_route("a/r"), now),
            None
        );
        // The gateway keeps its one.
        assert!(tracker
            .start(
                &Scope::Gateway,
                source.into(),
                Some(Duration::from_secs(60)),
                false,
                true,
                now
            )
            .banned
            .is_some());
    }

    #[test]
    fn a_release_lifts_every_scope_and_every_holder_of_the_network() {
        let tracker = Tracker::new(Duration::from_secs(60), 1000, 1000);
        let t0 = tracker.epoch;
        let ban = Some(Duration::from_secs(600));
        let address = ip("10.0.0.7");
        let network = Network::of(address);
        tracker.start(&Scope::Gateway, network.into(), ban, false, true, t0);
        tracker.start(&route("a/r"), network.into(), None, true, true, t0);
        tracker.start(
            &route("b/r"),
            Holder::of(address, rate::Per::Address),
            ban,
            false,
            true,
            t0,
        );
        for scope in [Scope::Gateway, route("a/r")] {
            tracker.observe(
                network,
                &in_scope(&scope, 100, Act::Record),
                &attack(5, &[]),
                true,
                t0,
            );
        }
        let after = t0 + Duration::from_secs(1);
        let range = Cidr::parse("10.0.0.0/16").expect("range");
        let released = tracker.release(&range, after, after);
        assert_eq!(released.bans, 2);
        assert_eq!(released.challenges, 1);
        assert_eq!(released.networks, BTreeSet::from([network]));
        for route in [Scope::Gateway, route("a/r"), route("b/r")] {
            assert_eq!(tracker.banned(Client::of(address), &route, after), None);
            assert_eq!(tracker.challenged(Client::of(address), &route, after), None);
        }
        assert!(!tracker.counts(network));
        consistent(&tracker);
    }
}
