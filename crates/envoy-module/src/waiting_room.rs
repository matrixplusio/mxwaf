//! The waiting room: at most so many people on a route at once, the others
//! let in first come, first served. It manages load, not attacks: what it
//! lets in is inspected as usual, and banned or challenged sources are
//! answered before it is consulted. The design is in
//! `docs/design/waiting-room.md`.
//!
//! Each replica counts on its own; the control plane gives it its share of
//! the route's number. Nothing about who waits is kept: a queue ticket
//! carries its own place (the second it was issued) under a MAC, and the
//! replica keeps only how many tickets each second issued and how far it
//! lets them in (the watermark).
//!
//! Tickets and admissions are MACed with the challenge keys, under their own
//! version prefixes and a purpose word, so that no token of one kind is ever
//! taken for another, nor for a challenge pass (which is `v1.`).

use std::collections::{HashMap, HashSet, VecDeque};

use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use mxwaf_engine::behavior::Network;

/// Longest token taken from a request: an admission of the longest route
/// (namespace and name, 317 bytes) and host (253) comes to about 1000 bytes
/// encoded; more than that is no token of ours.
const MAX_TOKEN: usize = 1280;
/// Tokens of each kind checked per request: a client should not be able to
/// buy many MAC computations with one request.
const MAX_CHECKED: usize = 2;
/// Clock skew allowed between replicas, in seconds.
const SKEW: i64 = 30;
/// How long a queue ticket keeps its place, in seconds. Also the number of
/// one-second slots a room keeps, so it is not to be raised lightly.
pub(crate) const TICKET_LIFETIME: i64 = 3600;
/// How long a second the watermark moved past stays reserved for the
/// tickets it lets in, which arrive with their next poll: two polls.
const POLL_GRACE: i64 = 10;
/// How soon after its issue a ticket brought back counts as waiting: the
/// first poll comes after `RETRY_AFTER`, a second or so early at the most.
const COUNTED_AFTER: i64 = RETRY_AFTER as i64 - 1;
/// How long after its second's turn a ticket may still claim a place it was
/// owed: long enough for a tab left in the background a while (browsers
/// throttle its timers) and a poll gone astray, short enough that tickets
/// kept back do not claim at all.
const OWED_FOR: i64 = 12 * RETRY_AFTER as i64;
/// How long a claim, once made, lasts without the ticket coming back: longer
/// than the window, for one that waits a long while for a place and polls
/// only now and then. It holds a free place back only while its holder came
/// within [`LIVE_FOR`] ([`Inner::owed_here`]).
const OWED_KEEP: i64 = 3 * OWED_FOR;
// A ticket let in and then forgotten must not claim a place again: it went
// in no sooner than its turn and is forgotten no sooner than the idle time
// after (Active), the shortest of which is MIN_IDLE, so by the time it can
// come back its turn is at least MIN_IDLE old. That holds only while the
// window is no longer than that.
const _: () = assert!(OWED_FOR <= MIN_IDLE as i64);
/// What a waiting client is told to wait before asking again, in seconds.
pub(crate) const RETRY_AFTER: u32 = 5;
/// Most slots the watermark moves in one decision: a decision costs the same
/// however long the room has been idle.
const MAX_ADVANCE: usize = 600;
/// (network, second) pairs remembered to count a ticket brought back once.
const LIVE_PAIRS: usize = 65_536;
/// A ticket counts as waiting while polled this recently: one brought back
/// once and dropped stops holding anyone up (or any place) after it.
const LIVE_FOR: i64 = 2 * RETRY_AFTER as i64;
/// Seconds of the watermark kept, to tell when a second's turn came: more
/// than [`OWED_FOR`].
const WATERMARKS: usize = 64;
const _: () = assert!(WATERMARKS as i64 > OWED_FOR);
/// Rooms kept per process, those no configuration names given back first;
/// each holds about 58 KiB of slots.
const MAX_ROOMS: usize = 256;

/// How far behind the latest request one may read the clock and still not
/// be taken for a clock gone back ([`Inner::turned_lately`]).
const CLOCK_SLACK: i64 = 2;
// What is noted within the slack of now still names its second.
const _: () = assert!(OWED_FOR + CLOCK_SLACK < WATERMARKS as i64);
/// Highest share a replica can be given; the active table holds twice that.
pub(crate) const MAX_ACTIVE: u32 = 1_000_000;
pub(crate) const MIN_IDLE: u32 = 60;
pub(crate) const MAX_IDLE: u32 = 3600;

pub(crate) const PAGE: &[u8] = b"/.mxwaf/queue";
const COOKIE_ADMIT_HTTPS: &[u8] = b"__Host-mxwaf-admit";
const COOKIE_ADMIT_HTTP: &[u8] = b"mxwaf-admit";
const COOKIE_QUEUE_HTTPS: &[u8] = b"__Host-mxwaf-queue";
const COOKIE_QUEUE_HTTP: &[u8] = b"mxwaf-queue";
pub(crate) const HEADER_ADMIT: &[u8] = b"mxwaf-admit";
pub(crate) const HEADER_TICKET: &[u8] = b"mxwaf-queue-ticket";
/// What a client that is not navigating is answered while it waits.
pub(crate) const WAIT_BODY: &[u8] = br#"{"reason":"waiting-room","retry_after":5}"#;

/// A route's waiting room, as configured: this replica's share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) active: u32,
    pub(crate) idle: u32,
}

impl Settings {
    /// `waiting_room <active> <idle seconds>`.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let mut words = value.split_ascii_whitespace();
        let (Some(active), Some(idle), None) = (words.next(), words.next(), words.next()) else {
            return Err(format!(
                "`waiting_room` takes the active users and the idle seconds, got `{value}`"
            ));
        };
        let active: u32 = active
            .parse()
            .ok()
            .filter(|n| (1..=MAX_ACTIVE).contains(n))
            .ok_or_else(|| {
                format!("`waiting_room` active users are 1 to {MAX_ACTIVE}, got `{active}`")
            })?;
        let idle: u32 = idle
            .parse()
            .ok()
            .filter(|n| (MIN_IDLE..=MAX_IDLE).contains(n))
            .ok_or_else(|| {
                format!("`waiting_room` idle seconds are {MIN_IDLE} to {MAX_IDLE}, got `{idle}`")
            })?;
        Ok(Self { active, idle })
    }
}

/// What signs and checks tokens: a challenge key.
pub(crate) trait Signer {
    fn kid(&self) -> &[u8];
    fn mac(&self, data: &[u8]) -> [u8; 32];
}

impl Signer for crate::challenge::Key {
    fn kid(&self) -> &[u8] {
        self.id()
    }
    fn mac(&self, data: &[u8]) -> [u8; 32] {
        crate::challenge::Key::mac(self, data)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Queue,
    Admit,
}

impl Kind {
    fn version(self) -> &'static [u8] {
        match self {
            Self::Queue => b"q1",
            Self::Admit => b"w1",
        }
    }
    fn word(self) -> &'static [u8] {
        match self {
            Self::Queue => b"queue",
            Self::Admit => b"admit",
        }
    }
}

/// What a token is bound to: the route, the host and the client network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    route: String,
    host: String,
    net: String,
    net_key: u64,
}

impl Binding {
    /// `None` for a route name no configuration can have.
    pub(crate) fn of(route: &str, host: &[u8], source: std::net::IpAddr) -> Option<Self> {
        // A namespace (63) and a name (253), as Kubernetes allows: a longer
        // limit only, never a route of the room going past it unbound.
        if route.is_empty()
            || route.len() > 63 + 1 + 253
            || route.bytes().any(|b| b == b'|' || !b.is_ascii_graphic())
        {
            return None;
        }
        let network = Network::of(source);
        Some(Self {
            route: route.to_string(),
            host: canonical_host(host),
            net: network.to_string(),
            net_key: fold(network.to_string().as_bytes()),
        })
    }
}

/// Lower-cased host without its port. A host of no form this knows (the
/// route's guard lets more through than names and addresses) is bound by a
/// digest of what it is, lower-cased and cut short: it still waits, under a
/// binding of its own, rather than going past the room.
fn canonical_host(host: &[u8]) -> String {
    named_host(host).unwrap_or_else(|| {
        let lower = host.to_ascii_lowercase();
        let mut digest = Sha256::new();
        digest.update(b"mxwaf-room-host\0");
        digest.update(&lower[..lower.len().min(255)]);
        let out = digest.finalize();
        format!(
            "~{}",
            out[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    })
}

fn named_host(host: &[u8]) -> Option<String> {
    if !host.is_ascii() || host.is_empty() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let digits = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    let name: &[u8] = if lower.first() == Some(&b'[') {
        let end = lower.iter().position(|&b| b == b']')?;
        let rest = &lower[end + 1..];
        if !rest.is_empty() && (rest[0] != b':' || !digits(&rest[1..])) {
            return None;
        }
        let inside = std::str::from_utf8(&lower[1..end]).ok()?;
        // `[1.2.3.4]` is the address, as its unbracketed form is.
        if let Ok(v4) = inside.parse::<std::net::Ipv4Addr>() {
            return Some(v4.to_string());
        }
        let address: std::net::Ipv6Addr = inside.parse().ok()?;
        return Some(format!("[{address}]"));
    } else {
        match lower.iter().position(|&b| b == b':') {
            Some(colon) if digits(&lower[colon + 1..]) => &lower[..colon],
            Some(_) => return None,
            None => &lower,
        }
    };
    // As the route's guard (guard.go) lets them: `_` included.
    let allowed =
        |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_');
    if name.is_empty() || name.len() > 253 || !name.iter().all(allowed) {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

/// FNV-1a: spreads what is already unforgeable (a MACed id, a network) over
/// hash buckets. Not a MAC.
fn fold(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
        (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 3);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// Strict unpadded base64url: one spelling per value.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut bits, mut held) = (0u32, 0u32);
    for &byte in text {
        let value = ALPHABET.iter().position(|&a| a == byte)? as u32;
        bits = (bits << 6) | value;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    (bits == 0).then_some(out)
}

/// Equal in time independent of where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

fn sign(kind: Kind, signer: &dyn Signer, fields: &str) -> String {
    let mut signed = Vec::with_capacity(fields.len() * 2);
    signed.extend_from_slice(kind.version());
    signed.push(b'.');
    signed.extend_from_slice(signer.kid());
    signed.push(b'.');
    signed.extend_from_slice(encode(fields.as_bytes()).as_bytes());
    let mac = signer.mac(&signed);
    let mut token = String::from_utf8(signed).unwrap_or_default();
    token.push('.');
    token.push_str(&encode(&mac));
    token
}

/// A checked token's fields after the binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Claims {
    id: u64,
    iat: i64,
    exp: i64,
    /// Which of the keys checked it.
    key: usize,
}

/// Checks a token of `kind`: form, key and MAC first, then the fields.
fn verify(
    kind: Kind,
    token: &[u8],
    keys: &[&dyn Signer],
    binding: &Binding,
    now: i64,
    max_life: i64,
) -> Option<Claims> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let parts: Vec<&[u8]> = token.split(|&b| b == b'.').collect();
    let &[version, kid, encoded, mac] = parts.as_slice() else {
        return None;
    };
    if version != kind.version() {
        return None;
    }
    let index = keys.iter().position(|key| key.kid() == kid)?;
    let key = keys[index];
    let tag = decode(mac)?;
    if !same(&key.mac(&token[..token.len() - mac.len() - 1]), &tag) {
        return None;
    }
    let raw = decode(encoded)?;
    let fields: Vec<&[u8]> = raw.split(|&b| b == b'|').collect();
    let number = |text: &[u8]| -> Option<i64> {
        if text.is_empty() || text.len() > 12 || !text.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(text).ok()?.parse().ok()
    };
    let hex = |text: &[u8]| -> Option<u64> {
        if text.len() != 16 {
            return None;
        }
        u64::from_str_radix(std::str::from_utf8(text).ok()?, 16).ok()
    };
    let (word, route, host, net, id, iat, exp) = match (kind, fields.as_slice()) {
        (Kind::Queue, &[w, r, h, n, i, e]) => (w, r, h, n, 0, number(i)?, number(e)?),
        (Kind::Admit, &[w, r, h, n, id, i, e]) => (w, r, h, n, hex(id)?, number(i)?, number(e)?),
        _ => return None,
    };
    if word != kind.word()
        || route != binding.route.as_bytes()
        || host != binding.host.as_bytes()
        || net != binding.net.as_bytes()
    {
        return None;
    }
    let life = exp.checked_sub(iat)?;
    if !(0..=max_life).contains(&life) || now > exp || iat > now.saturating_add(SKEW) {
        return None;
    }
    Some(Claims {
        id,
        iat,
        exp,
        key: index,
    })
}

fn queue_ticket(signer: &dyn Signer, binding: &Binding, iat: i64) -> String {
    let fields = format!(
        "queue|{}|{}|{}|{iat}|{}",
        binding.route,
        binding.host,
        binding.net,
        iat + TICKET_LIFETIME
    );
    sign(Kind::Queue, signer, &fields)
}

/// Unpredictable to clients without a random source: a MAC under the key
/// of a counter that never repeats within the process.
fn new_id(signer: &dyn Signer) -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    static START: OnceLock<u128> = OnceLock::new();
    let start = START.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    });
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mac = signer.mac(format!("w-id|{start}|{n}").as_bytes());
    u64::from_be_bytes(mac[..8].try_into().unwrap_or_default())
}

/// A ticket's person, and the id of the admission it lets in under: by the
/// route, network and second it was issued in (with the key that checked
/// it), not its bytes or host, so that the same ticket however often it
/// comes back, and tickets of one network and second under different hosts
/// (a route for any host), are one person, one place in the count.
fn ticket_id(signer: &dyn Signer, binding: &Binding, iat: i64) -> u64 {
    let mac = signer.mac(format!("w-id|ticket|{}|{}|{iat}", binding.route, binding.net).as_bytes());
    u64::from_be_bytes(mac[..8].try_into().unwrap_or_default())
}

fn admission(signer: &dyn Signer, binding: &Binding, id: u64, iat: i64, idle: u32) -> String {
    let fields = format!(
        "admit|{}|{}|{}|{id:016x}|{iat}|{}",
        binding.route,
        binding.host,
        binding.net,
        iat + i64::from(idle)
    );
    sign(Kind::Admit, signer, &fields)
}

/// Who is in: ids seen within the idle time, counted in two halves so that
/// counting and forgetting are both constant time.
struct Active {
    current: HashSet<u64>,
    previous: HashSet<u64>,
    /// Ids in both.
    both: usize,
    turned_at: i64,
}

impl Active {
    fn new() -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            both: 0,
            turned_at: 0,
        }
    }

    fn turn(&mut self, now: i64, half: i64) {
        if now - self.turned_at >= half * 2 {
            self.previous.clear();
            self.current.clear();
            self.both = 0;
            self.turned_at = now;
        } else if now - self.turned_at >= half {
            self.previous = std::mem::take(&mut self.current);
            self.both = 0;
            self.turned_at = now;
        }
    }

    fn count(&self) -> usize {
        self.current.len() + self.previous.len() - self.both
    }

    fn contains(&self, id: u64) -> bool {
        self.current.contains(&id) || self.previous.contains(&id)
    }

    /// Returns false when the table is full: the id is not counted then, and
    /// the room is taken for full.
    fn touch(&mut self, id: u64, capacity: usize) -> bool {
        if self.current.contains(&id) {
            return true;
        }
        if self.current.len() >= capacity {
            return false;
        }
        self.current.insert(id);
        if self.previous.contains(&id) {
            self.both += 1;
        }
        true
    }
}

/// One route's room on this replica.
struct Inner {
    active: Active,
    /// Tickets of each second that came back at least once, the second kept
    /// to tell old from new: a ticket taken and never brought back holds no
    /// one up and takes no place.
    slots: Vec<(i64, u32)>,
    /// (network, second) of the tickets counted, with when each was last
    /// polled: counted once, and no longer once it has not been polled for
    /// [`LIVE_FOR`]. In order of when each was put in or last kept.
    live: HashMap<(u64, i64), i64>,
    live_order: VecDeque<((u64, i64), i64)>,
    /// The watermark at each of the last [`WATERMARKS`] seconds, by second.
    watermarks: [(i64, i64); WATERMARKS],
    /// Tickets issued up to here may come in. Always before the current
    /// second.
    watermark: i64,
    /// How many of the second after the watermark may come in: a second
    /// with more tickets than places goes in as places free up, not all at
    /// once, and holds no one up behind it.
    released_next: u32,
    /// Newest second a counted ticket was issued.
    newest: i64,
    /// Places held for the tickets of a second let in, which come with their
    /// next poll: (second, until, places left). In order of second.
    reserved: VecDeque<(i64, i64, u32)>,
    reserved_total: u64,
    /// Tickets whose turn came but whose place was not kept for them (they
    /// polled late, or on another replica): first to every place that frees
    /// up, before any second not yet let in. By id, so that a replay is the
    /// same claim; with when each was last seen.
    owed: HashMap<u64, i64>,
    owed_order: VecDeque<(i64, u64)>,
    /// Of those owed, the ones seen within [`LIVE_FOR`]: only they hold a
    /// free place back from the seconds not yet let in. A claim keeps for
    /// [`OWED_KEEP`], but one whose holder is not around holds no one up.
    owed_here: HashSet<u64>,
    owed_here_order: VecDeque<(i64, u64)>,
}

pub(crate) struct Room {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Room")
    }
}

impl Room {
    fn new(now: i64) -> Self {
        Self {
            inner: Mutex::new(Inner {
                active: Active::new(),
                slots: vec![(i64::MIN, 0); TICKET_LIFETIME as usize],
                live: HashMap::new(),
                live_order: VecDeque::new(),
                watermarks: [(i64::MIN, now - 1); WATERMARKS],
                // Nothing issued yet: a ticket of this very second waits.
                watermark: now - 1,
                released_next: 0,
                newest: i64::MIN,
                reserved: VecDeque::new(),
                reserved_total: 0,
                owed: HashMap::new(),
                owed_order: VecDeque::new(),
                owed_here: HashSet::new(),
                owed_here_order: VecDeque::new(),
            }),
        }
    }
}

/// The room of a route, kept across configuration reloads: a reload must
/// not let everyone in again. Taken by a route's configuration when it is
/// read, and held by it ([`crate::config::RoutePolicy::room`]): the table's
/// own reference aside, a room no configuration holds belongs to a route
/// gone. `None` once the configurations hold `MAX_ROOMS`.
pub(crate) fn room(route: &str, now: i64) -> Option<Arc<Room>> {
    static ROOMS: OnceLock<Rooms> = OnceLock::new();
    room_in(ROOMS.get_or_init(Default::default), route, now)
}

/// A table of rooms by route: the process's one, or a test's own.
pub(crate) type Rooms = Mutex<HashMap<String, Arc<Room>>>;

fn room_in(table: &Rooms, route: &str, now: i64) -> Option<Arc<Room>> {
    let mut rooms = table.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(room) = rooms.get(route) {
        return Some(Arc::clone(room));
    }
    if rooms.len() >= MAX_ROOMS {
        // Rooms no configuration holds any more (the table's is the only
        // reference): one tenant's old routes must not hold every other
        // tenant's new room off, and a room in use is never given back.
        rooms.retain(|_, room| Arc::strong_count(room) > 1);
    }
    if rooms.len() >= MAX_ROOMS {
        return None;
    }
    let room = Arc::new(Room::new(now));
    rooms.insert(route.to_string(), Arc::clone(&room));
    Some(room)
}

/// A route configuration's hold on its room. Envoy reads a new configuration
/// while the old one still lives, and keeps one unchanged without reading it
/// again: a room not to be had when it was read (the table full) is asked
/// for again, at most once a second, rather than missing until the route's
/// configuration next changes.
#[derive(Debug)]
pub(crate) struct RoomSlot {
    route: String,
    held: OnceLock<Arc<Room>>,
    tried: AtomicI64,
}

impl RoomSlot {
    pub(crate) fn new(route: String, now: i64) -> Self {
        let slot = RoomSlot {
            route,
            held: OnceLock::new(),
            tried: AtomicI64::new(i64::MIN),
        };
        let _ = slot.get(now);
        slot
    }

    /// The room, taken now if it was not to be had before.
    pub(crate) fn get(&self, now: i64) -> Option<Arc<Room>> {
        self.get_in(None, now)
    }

    fn get_in(&self, table: Option<&Rooms>, now: i64) -> Option<Arc<Room>> {
        if let Some(room) = self.held.get() {
            return Some(Arc::clone(room));
        }
        let mut last = self.tried.load(Ordering::Relaxed);
        if now < last.saturating_sub(CLOCK_SLACK) {
            // The clock went back past a time read before: asked again now,
            // not only once the clock is past that time again.
            last = now - 1;
            self.tried.store(last, Ordering::Relaxed);
        }
        if now <= last
            || self
                .tried
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        let room = match table {
            Some(table) => room_in(table, &self.route, now),
            None => room(&self.route, now),
        }?;
        // Another thread may have set it first: the table gives both the
        // same room.
        Some(Arc::clone(self.held.get_or_init(|| room)))
    }
}

fn slot_count(inner: &Inner, second: i64) -> u32 {
    let (at, count) = inner.slots[second.rem_euclid(TICKET_LIFETIME) as usize];
    if at == second {
        count
    } else {
        0
    }
}

/// What the room says about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// In already. `Some`: a fresh admission to hand back, the old one being
    /// past half its life.
    In(Option<String>),
    /// Let in just now, with this admission; `true` when on a ticket, which
    /// the client is told to drop.
    Entered(String, bool),
    /// A ticket whose holder is in already, back again: the admission once
    /// more, and the ticket to drop. In, not entered: no place taken.
    Again(String),
    /// To wait, with this ticket, so many ahead.
    Wait { ticket: String, ahead: u64 },
    /// The room could not decide: let through, and told (the reason).
    Unavailable(&'static str),
}

/// The tokens a request came with, off its headers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Tokens {
    pub(crate) admits: Vec<Vec<u8>>,
    pub(crate) tickets: Vec<Vec<u8>>,
}

impl Inner {
    /// Places neither taken nor held for a second let in.
    fn free(&self, cap: u64) -> u64 {
        cap.saturating_sub(self.active.count() as u64 + self.reserved_total)
    }

    /// Free places left once those owed are given theirs: what the seconds
    /// not yet let in may have.
    fn open(&self, cap: u64) -> u64 {
        self.free(cap).saturating_sub(self.owed_here.len() as u64)
    }

    /// A claim settled (its holder in) or dropped.
    fn unowe(&mut self, id: u64) {
        self.owed.remove(&id);
        self.owed_here.remove(&id);
    }

    /// Lets lapsed reservations and claims go. A second whose places lapsed
    /// unused was let in and not come for: the rest of it may come in too,
    /// on free places only, rather than each holding the queue another grace.
    fn prune(&mut self, now: i64) {
        // Tickets not polled lately no longer wait: their seconds count them
        // off, so that no place is held for one gone.
        while let Some(&(key, kept)) = self.live_order.front() {
            if kept > now - LIVE_FOR {
                break;
            }
            self.live_order.pop_front();
            match self.live.get(&key) {
                Some(&seen) if seen > kept => self.live_order.push_back((key, seen)),
                Some(_) => {
                    self.live.remove(&key);
                    let (_, iat) = key;
                    let slot = &mut self.slots[iat.rem_euclid(TICKET_LIFETIME) as usize];
                    if slot.0 == iat {
                        slot.1 = slot.1.saturating_sub(1);
                    }
                    // The second being let in counts those gone off what it
                    // released, never below none left.
                    if iat == self.watermark + 1 {
                        self.released_next = self.released_next.min(slot_count(self, iat));
                    }
                }
                None => {}
            }
        }
        let reserved = std::mem::take(&mut self.reserved);
        for (second, until, left) in reserved {
            if until > now {
                self.reserved.push_back((second, until, left));
                continue;
            }
            self.reserved_total = self.reserved_total.saturating_sub(u64::from(left));
            if left > 0 && second == self.watermark + 1 {
                self.watermark = second;
                self.released_next = 0;
            }
        }
        while let Some(&(seen, id)) = self.owed_order.front() {
            if seen > now - OWED_KEEP {
                break;
            }
            self.owed_order.pop_front();
            match self.owed.get(&id) {
                Some(&last) if last > seen => self.owed_order.push_back((last, id)),
                Some(_) => self.unowe(id),
                None => {}
            }
        }
        while let Some(&(seen, id)) = self.owed_here_order.front() {
            if seen > now - LIVE_FOR {
                break;
            }
            self.owed_here_order.pop_front();
            // Seen again since: a later entry stands for it.
            if !self.owed.get(&id).is_some_and(|&last| last > seen) {
                self.owed_here.remove(&id);
            }
        }
    }

    /// Notes the watermark of this second, for [`Inner::turned_lately`].
    fn keep_watermark(&mut self, now: i64) {
        let entry = &mut self.watermarks[now.rem_euclid(WATERMARKS as i64) as usize];
        *entry = (now, self.watermark);
    }

    /// Whether the turn of `second` came within [`OWED_FOR`]: the watermark
    /// then was still before it. Not noted at that second (no request then),
    /// the latest noted before it stands for it; none at all, a room younger
    /// than that, is lately.
    fn turned_lately(&self, second: i64, now: i64) -> bool {
        let then = now - OWED_FOR;
        // The clock went back: what is noted is later than now, and tells
        // nothing of when a turn came. Not lately, rather than a claim. A
        // second or two is not that: requests read the clock before the
        // room's lock, and one at a second's edge may come in after a later
        // one.
        if self
            .watermarks
            .iter()
            .any(|(at, _)| *at > now + CLOCK_SLACK)
        {
            return false;
        }
        let (at, mark) = self.watermarks[then.rem_euclid(WATERMARKS as i64) as usize];
        if at == then {
            return mark < second;
        }
        // Not noted at that second: the latest noted before it stands for it.
        let before = self
            .watermarks
            .iter()
            .filter(|(at, _)| *at < then)
            .max_by_key(|(at, _)| *at);
        before.is_none_or(|(_, mark)| *mark < second)
    }

    /// Counts a ticket brought back, once per network and second.
    fn count(&mut self, net: u64, iat: i64, now: i64) {
        // A second the watermark is past is let in already: nothing reads its
        // count, and counting it could only fill the table (kept tickets of
        // an hour) and push newer ones out of their order.
        if now - iat < COUNTED_AFTER || iat <= self.watermark {
            return;
        }
        if let Some(seen) = self.live.get_mut(&(net, iat)) {
            *seen = now;
            return;
        }
        // Full: not counted rather than another forgotten, which could then
        // count again (each pair counts once while it is polled).
        if self.live.len() >= LIVE_PAIRS {
            return;
        }
        self.live.insert((net, iat), now);
        self.live_order.push_back(((net, iat), now));
        let slot = &mut self.slots[iat.rem_euclid(TICKET_LIFETIME) as usize];
        *slot = if slot.0 == iat {
            (iat, slot.1.saturating_add(1))
        } else {
            (iat, 1)
        };
        self.newest = self.newest.max(iat);
    }

    /// Keeps a ticket's claim to the next free place.
    fn owe(&mut self, id: u64, now: i64, cap: usize) {
        if let Some(seen) = self.owed.get_mut(&id) {
            if *seen < now {
                *seen = now;
                self.owed_here.insert(id);
                self.owed_here_order.push_back((now, id));
            }
            return;
        }
        if self.owed.len() >= cap * 2 + 64 {
            return;
        }
        self.owed.insert(id, now);
        self.owed_order.push_back((now, id));
        self.owed_here.insert(id);
        self.owed_here_order.push_back((now, id));
    }

    /// How many are ahead of a ticket of `iat` not yet let in.
    fn ahead(&self, iat: i64) -> u64 {
        let waiting: u64 = (self.watermark.max(iat - TICKET_LIFETIME) + 1..iat)
            .take(TICKET_LIFETIME as usize)
            .map(|second| u64::from(slot_count(self, second)))
            .sum();
        // Of the second being let in, those already in are not ahead.
        let gone = if iat > self.watermark + 1 {
            u64::from(self.released_next)
        } else {
            0
        };
        waiting.saturating_sub(gone) + self.owed_here.len() as u64
    }
}

/// Decides one request. `keys`: the current signing key first.
pub(crate) fn decide(
    room: &Room,
    settings: Settings,
    keys: &[&dyn Signer],
    binding: &Binding,
    tokens: &Tokens,
    now: i64,
) -> Verdict {
    let Some(&signer) = keys.first() else {
        return Verdict::Unavailable("waiting-room-no-key");
    };
    let idle = i64::from(settings.idle);
    let admitted = tokens
        .admits
        .iter()
        .take(MAX_CHECKED)
        .find_map(|t| verify(Kind::Admit, t, keys, binding, now, idle));
    let held = if admitted.is_some() {
        None
    } else {
        tokens.tickets.iter().take(MAX_CHECKED).find_map(|t| {
            verify(Kind::Queue, t, keys, binding, now, TICKET_LIFETIME).map(|claims| (claims, t))
        })
    };
    let cap = settings.active as usize;
    let table = cap * 2 + 64;
    let mut inner = room.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let inner = &mut *inner;
    // Ids kept for at least the idle time, as long as an admission lasts:
    // one forgotten sooner would come back over the number.
    inner.active.turn(now, idle.max(1));
    inner.prune(now);
    inner.keep_watermark(now);
    if let Some(claims) = admitted {
        // In stays in, even over the number: the number limits who comes in.
        if !inner.active.touch(claims.id, table) {
            return Verdict::Unavailable("waiting-room-full-table");
        }
        let fresh = (claims.exp - now) * 2 < idle;
        return Verdict::In(
            fresh.then(|| admission(signer, binding, claims.id, now, settings.idle)),
        );
    }
    let cap64 = cap as u64;
    if let Some((claims, token)) = &held {
        // The id from the key that checked the ticket: the same ticket is
        // the same person, across a key rotation too.
        let id = ticket_id(keys[claims.key], binding, claims.iat);
        if inner.active.contains(id) {
            if !inner.active.touch(id, table) {
                return Verdict::Unavailable("waiting-room-full-table");
            }
            return Verdict::Again(admission(signer, binding, id, now, settings.idle));
        }
        inner.count(binding.net_key, claims.iat, now);
        advance(inner, cap64, now);
        let turn = claims.iat <= inner.watermark
            || (claims.iat == inner.watermark + 1 && inner.released_next > 0);
        if turn {
            // A place held for its second; else a free one, owed ones
            // first: one that is owed already may take any free place, a
            // newly late one only what the owed leave.
            let owed = inner.owed.contains_key(&id);
            let reserved = take_reserved(inner, claims.iat);
            // Late to a turn long past (a ticket kept back, or one already in
            // and forgotten, which takes an idle time of a minute at least):
            // no claim to the next place, but a place in the queue now.
            if !reserved && !owed && !inner.turned_lately(claims.iat, now) {
                // As a newcomer is: in on an open place with no one waiting,
                // else a new ticket, at the back.
                let queue_empty = inner.newest <= inner.watermark && inner.owed_here.is_empty();
                if queue_empty && inner.open(cap64) > 0 {
                    if !inner.active.touch(id, table) {
                        return Verdict::Unavailable("waiting-room-full-table");
                    }
                    return Verdict::Entered(
                        admission(signer, binding, id, now, settings.idle),
                        true,
                    );
                }
                return Verdict::Wait {
                    ticket: queue_ticket(signer, binding, now),
                    ahead: inner.ahead(now),
                };
            }
            let place = reserved
                || if owed {
                    inner.free(cap64) > 0
                } else {
                    inner.open(cap64) > 0
                };
            if place {
                if !inner.active.touch(id, table) {
                    return Verdict::Unavailable("waiting-room-full-table");
                }
                inner.unowe(id);
                // In on a free place of the second being let in: one fewer of
                // it for the places to be held for later.
                if !reserved && claims.iat == inner.watermark + 1 {
                    inner.released_next = inner.released_next.saturating_add(1);
                }
                return Verdict::Entered(admission(signer, binding, id, now, settings.idle), true);
            }
            inner.owe(id, now, cap);
            let ahead = inner.owed_here.len().saturating_sub(1) as u64;
            return Verdict::Wait {
                // Checked above, so ASCII.
                ticket: String::from_utf8_lossy(token).into_owned(),
                ahead,
            };
        }
        return Verdict::Wait {
            ticket: String::from_utf8_lossy(token).into_owned(),
            ahead: inner.ahead(claims.iat),
        };
    }
    if inner.open(cap64) > 0 {
        advance(inner, cap64, now);
    }
    let queue_empty = inner.newest <= inner.watermark && inner.owed_here.is_empty();
    if queue_empty && inner.open(cap64) > 0 {
        let id = new_id(signer);
        if !inner.active.touch(id, table) {
            return Verdict::Unavailable("waiting-room-full-table");
        }
        return Verdict::Entered(admission(signer, binding, id, now, settings.idle), false);
    }
    // Not counted until it comes back: a ticket taken and dropped costs the
    // queue nothing.
    Verdict::Wait {
        ticket: queue_ticket(signer, binding, now),
        ahead: inner.ahead(now),
    }
}

/// Lets tickets in, second by second, while places are open: a whole second
/// when it fits, or as many of it as fit, the rest as places free up.
fn advance(inner: &mut Inner, cap: u64, now: i64) {
    // Seconds older than a ticket's life hold nothing that can come in.
    if inner.watermark < now - TICKET_LIFETIME {
        inner.watermark = now - TICKET_LIFETIME;
        inner.released_next = 0;
    }
    let mut steps = 0;
    // Never into the current second: a ticket issued in it later on would
    // find itself let in while the room is full.
    while inner.watermark < now - 1 && steps < MAX_ADVANCE {
        let open = inner.open(cap);
        if open == 0 {
            break;
        }
        let next = inner.watermark + 1;
        let left = u64::from(slot_count(inner, next).saturating_sub(inner.released_next));
        let let_in = left.min(open);
        if let_in > 0 {
            reserve(inner, next, now + POLL_GRACE, let_in as u32);
        }
        if let_in < left {
            inner.released_next += let_in as u32;
            break;
        }
        inner.watermark = next;
        inner.released_next = 0;
        steps += 1;
    }
}

/// Holds places for tickets of `second`, each batch to its own time: places
/// freed for a second later on never put back when the earlier ones lapse,
/// or a second of tickets brought back once and dropped would keep the
/// queue waiting for as long as places keep freeing.
fn reserve(inner: &mut Inner, second: i64, until: i64, places: u32) {
    inner.reserved.push_back((second, until, places));
    inner.reserved_total += u64::from(places);
}

/// Takes a place held for the tickets of `second`, if one is left.
fn take_reserved(inner: &mut Inner, second: i64) -> bool {
    let Some(index) = inner.reserved.iter().position(|r| r.0 == second) else {
        return false;
    };
    let entry = &mut inner.reserved[index];
    entry.2 -= 1;
    inner.reserved_total = inner.reserved_total.saturating_sub(1);
    if entry.2 == 0 {
        inner.reserved.remove(index);
    }
    true
}

/// Reasons the room is let through for that hold as long as a setting does
/// (no key on the gateway, too many rooms in the process): every request
/// would be an event, and one tells it.
const STANDING: [&str; 2] = ["waiting-room-no-key", "waiting-room-too-many-rooms"];
const STANDING_GATES: usize = 4096;

/// Whether a request let through for a standing reason on `route` writes its
/// event: one a minute for each reason and route (two routes hashed into one
/// gate share it); the counter has every one. `true` for any other reason.
pub(crate) fn event_due(reason: &str, route: &str) -> bool {
    let Some(index) = STANDING.iter().position(|known| *known == reason) else {
        return true;
    };
    static GATES: OnceLock<(std::hash::RandomState, Box<[AtomicU64]>)> = OnceLock::new();
    let (key, gates) = GATES.get_or_init(|| {
        (
            std::hash::RandomState::new(),
            (0..STANDING_GATES).map(|_| AtomicU64::new(0)).collect(),
        )
    });
    let mut hasher = std::hash::BuildHasher::build_hasher(key);
    std::hash::Hash::hash(&index, &mut hasher);
    std::hash::Hash::hash(route, &mut hasher);
    let gate = &gates[(std::hash::Hasher::finish(&hasher) % gates.len() as u64) as usize];
    let minute = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 60)
        + 1;
    let seen = gate.load(Ordering::Acquire);
    seen < minute
        && gate
            .compare_exchange(seen, minute, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

/// The waiting room's page: never queued, or it would never load. Its
/// polls go to the address the client came for, on that route.
pub(crate) fn is_reserved(uri: &[u8]) -> bool {
    uri.split(|&b| b == b'?').next().unwrap_or_default() == PAGE
}

fn cookie_name(segment: &[u8]) -> &[u8] {
    segment
        .split(|&b| b == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

/// What taking the tokens off a request changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) tokens: Tokens,
    /// Headers that were there, to be removed.
    pub(crate) headers: Vec<&'static str>,
    /// The `Cookie` header changed. `Some(None)`: nothing is left of it.
    pub(crate) cookie: Option<Option<Vec<u8>>>,
}

/// Takes the waiting room's tokens off `headers`, so that neither the rules
/// nor the backend see them.
pub(crate) fn take(headers: &mut Vec<(Vec<u8>, Vec<u8>)>) -> Taken {
    let mut taken = Taken::default();
    let push = |list: &mut Vec<Vec<u8>>, value: &[u8]| {
        if list.len() < MAX_CHECKED && value.len() <= MAX_TOKEN {
            list.push(value.to_vec());
        }
    };
    let mut cookies = Vec::new();
    let mut changed = false;
    headers.retain(|(name, value)| {
        if name.eq_ignore_ascii_case(HEADER_ADMIT) {
            push(&mut taken.tokens.admits, value.trim_ascii());
            if !taken.headers.contains(&"mxwaf-admit") {
                taken.headers.push("mxwaf-admit");
            }
            return false;
        }
        if name.eq_ignore_ascii_case(HEADER_TICKET) {
            push(&mut taken.tokens.tickets, value.trim_ascii());
            if !taken.headers.contains(&"mxwaf-queue-ticket") {
                taken.headers.push("mxwaf-queue-ticket");
            }
            return false;
        }
        if name.eq_ignore_ascii_case(b"cookie") {
            for segment in value.split(|&b| b == b';') {
                let key = cookie_name(segment);
                let content = || {
                    segment
                        .splitn(2, |&b| b == b'=')
                        .nth(1)
                        .unwrap_or_default()
                        .trim_ascii()
                };
                if key == COOKIE_ADMIT_HTTPS || key == COOKIE_ADMIT_HTTP {
                    push(&mut taken.tokens.admits, content());
                    changed = true;
                } else if key == COOKIE_QUEUE_HTTPS || key == COOKIE_QUEUE_HTTP {
                    push(&mut taken.tokens.tickets, content());
                    changed = true;
                } else if !segment.trim_ascii().is_empty() {
                    cookies.push(segment.trim_ascii().to_vec());
                }
            }
            return false;
        }
        true
    });
    if changed {
        let joined = cookies.join(&b"; "[..]);
        if joined.is_empty() {
            taken.cookie = Some(None);
        } else {
            headers.push((b"cookie".to_vec(), joined.clone()));
            taken.cookie = Some(Some(joined));
        }
    } else if !cookies.is_empty() {
        // Unchanged: put the cookies back as they were.
        headers.push((b"cookie".to_vec(), cookies.join(&b"; "[..])));
    }
    taken
}

/// A `Set-Cookie` value for a token. `__Host-` and `Secure` over HTTPS only:
/// a browser drops a `Secure` cookie over plain HTTP.
pub(crate) fn cookie(admit: bool, token: &str, https: bool, max_age: i64) -> Vec<u8> {
    let name: &[u8] = match (admit, https) {
        (true, true) => COOKIE_ADMIT_HTTPS,
        (true, false) => COOKIE_ADMIT_HTTP,
        (false, true) => COOKIE_QUEUE_HTTPS,
        (false, false) => COOKIE_QUEUE_HTTP,
    };
    let mut out = name.to_vec();
    out.extend_from_slice(
        format!("={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}").as_bytes(),
    );
    if https {
        out.extend_from_slice(b"; Secure");
    }
    out
}

/// Where a waiting navigation is sent, with how many are ahead: the page
/// knows nothing of the room.
pub(crate) fn page_location(uri: &[u8], ahead: u64) -> Vec<u8> {
    let mut out = PAGE.to_vec();
    out.extend_from_slice(&crate::challenge::challenge_location(uri)[b"/.mxwaf/challenge".len()..]);
    out.extend_from_slice(format!("&n={ahead}").as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestKey(&'static [u8], [u8; 32]);
    impl Signer for TestKey {
        fn kid(&self) -> &[u8] {
            self.0
        }
        fn mac(&self, data: &[u8]) -> [u8; 32] {
            use hmac::{Hmac, KeyInit, Mac};
            let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&self.1).unwrap();
            m.update(data);
            m.finalize().into_bytes().into()
        }
    }
    const A: TestKey = TestKey(b"k1", [7; 32]);
    const B: TestKey = TestKey(b"k2", [9; 32]);

    fn bind(ip: &str) -> Binding {
        Binding::of("shop/web", b"Shop.Example:443", ip.parse().unwrap()).unwrap()
    }
    fn settings(active: u32) -> Settings {
        Settings { active, idle: 300 }
    }
    fn admit_of(v: &Verdict) -> Vec<u8> {
        match v {
            Verdict::Entered(t, _) | Verdict::In(Some(t)) => t.as_bytes().to_vec(),
            other => panic!("not admitted: {other:?}"),
        }
    }
    fn ticket_of(v: &Verdict) -> Vec<u8> {
        match v {
            Verdict::Wait { ticket, .. } => ticket.as_bytes().to_vec(),
            other => panic!("not waiting: {other:?}"),
        }
    }
    fn with(admit: Option<Vec<u8>>, ticket: Option<Vec<u8>>) -> Tokens {
        Tokens {
            admits: admit.into_iter().collect(),
            tickets: ticket.into_iter().collect(),
        }
    }

    #[test]
    fn settings_parse() {
        assert_eq!(
            Settings::parse("100 300"),
            Ok(Settings {
                active: 100,
                idle: 300
            })
        );
        for bad in [
            "",
            "0 300",
            "100 59",
            "100 3601",
            "1000001 300",
            "100",
            "100 300 1",
            "x 300",
        ] {
            assert!(Settings::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn base64_round_trip_and_strict() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37) as u8).collect();
            assert_eq!(decode(encode(&data).as_bytes()), Some(data));
        }
        assert_eq!(decode(b"AB"), None, "unused bits set");
        assert_eq!(decode(b"A"), None);
        assert_eq!(decode(b"AA=="), None);
    }

    #[test]
    fn first_come_in_until_full_then_queue_in_order() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(2);
        let mut ins = Vec::new();
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let v = decide(&room, s, &keys, &bind(ip), &Tokens::default(), 1000);
            ins.push(admit_of(&v));
        }
        let waiting = decide(&room, s, &keys, &bind("10.0.3.1"), &Tokens::default(), 1001);
        let t3 = ticket_of(&waiting);
        // Counted once it is brought back, not as it is taken.
        let back = decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &with(None, Some(t3.clone())),
            1006,
        );
        assert!(matches!(back, Verdict::Wait { ahead: 0, .. }), "{back:?}");
        let later = decide(&room, s, &keys, &bind("10.0.4.1"), &Tokens::default(), 1007);
        let t4 = ticket_of(&later);
        assert!(matches!(later, Verdict::Wait { ahead: 1, .. }), "{later:?}");
        // Still full: the ticket waits.
        assert!(matches!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.3.1"),
                &with(None, Some(t3.clone())),
                1010
            ),
            Verdict::Wait { .. }
        ));
        // Those in stay in.
        assert!(matches!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.1.1"),
                &with(Some(ins[0].clone()), None),
                1010
            ),
            Verdict::In(_)
        ));
        // Both idle past the window: room empty, first ticket goes in first.
        let now = 1000 + 2 * 300 + 1;
        assert!(matches!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.3.1"),
                &with(None, Some(t3)),
                now
            ),
            Verdict::Entered(..)
        ));
        // The second ticket fits too (two places).
        assert!(matches!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.4.1"),
                &with(None, Some(t4)),
                now
            ),
            Verdict::Entered(..)
        ));
        // A newcomer waits behind no one but the room is full.
        assert!(matches!(
            decide(&room, s, &keys, &bind("10.0.5.1"), &Tokens::default(), now),
            Verdict::Wait { .. }
        ));
    }

    fn active_of(room: &Room) -> usize {
        room.inner.lock().unwrap().active.count()
    }

    /// One ticket, however often it comes back, is one person in: never
    /// another place, and never past a room that is full.
    #[test]
    fn a_ticket_replayed_lets_one_in() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(2);
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &Tokens::default(),
            1001,
        ));
        // Both inside go idle; the ticket comes back again and again.
        let now = 1000 + 601;
        for n in 0..200 {
            let v = decide(
                &room,
                s,
                &keys,
                &bind("10.0.3.1"),
                &with(None, Some(t.clone())),
                now,
            );
            if n == 0 {
                assert!(matches!(v, Verdict::Entered(_, true)), "{v:?}");
            } else {
                assert!(matches!(v, Verdict::Again(_)), "{v:?}");
            }
        }
        assert_eq!(active_of(&room), 1, "one person in");
        // The other place is a newcomer's, and then the room is full.
        let d = decide(&room, s, &keys, &bind("10.0.4.1"), &Tokens::default(), now);
        assert!(matches!(d, Verdict::Entered(_, false)), "{d:?}");
        let e = decide(&room, s, &keys, &bind("10.0.5.1"), &Tokens::default(), now);
        assert!(matches!(e, Verdict::Wait { .. }), "{e:?}");
        assert_eq!(active_of(&room), 2);
    }

    /// A ticket whose place lapsed, its holder gone idle, waits like anyone
    /// once the room is full: no jumping in on an old ticket.
    #[test]
    fn an_old_ticket_waits_in_a_full_room() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &Tokens::default(),
            1001,
        ));
        let now = 1000 + 601;
        let v = decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &with(None, Some(t.clone())),
            now,
        );
        assert!(matches!(v, Verdict::Entered(_, true)), "{v:?}");
        // Its holder goes idle; a newcomer takes the room.
        let later = now + 601;
        let d = decide(
            &room,
            s,
            &keys,
            &bind("10.0.4.1"),
            &Tokens::default(),
            later,
        );
        assert!(matches!(d, Verdict::Entered(_, false)), "{d:?}");
        let v = decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &with(None, Some(t)),
            later + 1,
        );
        assert!(matches!(v, Verdict::Wait { .. }), "{v:?}");
        assert_eq!(active_of(&room), 1);
    }

    /// A second with more tickets than places goes in as places free up,
    /// with others still inside: it neither holds the queue up nor floods
    /// the room once it empties.
    #[test]
    fn a_crowded_second_goes_in_as_places_free() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 3,
            idle: 60,
        };
        let mut ins: Vec<Vec<u8>> = ["10.0.1.1", "10.0.2.1", "10.0.3.1"]
            .iter()
            .map(|ip| {
                admit_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(ip),
                    &Tokens::default(),
                    1000,
                ))
            })
            .collect();
        let tickets: Vec<(String, Vec<u8>)> = (0..10)
            .map(|n| {
                let ip = format!("10.0.{}.1", 20 + n);
                let t = ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&ip),
                    &Tokens::default(),
                    1001,
                ));
                (ip, t)
            })
            .collect();
        let mut entered_at = vec![None; 10];
        // Two of the three stay until 1400; the third goes idle at once.
        for now in 1006..=1700i64 {
            if now <= 1400 && now % 10 == 0 {
                for (n, admit) in ins.iter_mut().take(2).enumerate() {
                    let ip = ["10.0.1.1", "10.0.2.1"][n];
                    let v = decide(
                        &room,
                        s,
                        &keys,
                        &bind(ip),
                        &with(Some(admit.clone()), None),
                        now,
                    );
                    match v {
                        Verdict::In(Some(fresh)) => *admit = fresh.into_bytes(),
                        Verdict::In(None) => {}
                        other => panic!("{other:?}"),
                    }
                }
            }
            if (now - 1001) % 5 == 0 {
                for (k, (ip, t)) in tickets.iter().enumerate() {
                    if entered_at[k].is_none() {
                        let v = decide(
                            &room,
                            s,
                            &keys,
                            &bind(ip),
                            &with(None, Some(t.clone())),
                            now,
                        );
                        if entered(&v) {
                            entered_at[k] = Some(now);
                        }
                    }
                }
            }
            assert!(active_of(&room) <= 3, "over at {now}");
        }
        // One place while two stay: those let in go one at a time, each
        // after the one before has gone idle.
        let mut busy: Vec<i64> = entered_at
            .iter()
            .flatten()
            .copied()
            .filter(|&t| t <= 1400)
            .collect();
        busy.sort_unstable();
        assert!(!busy.is_empty(), "{entered_at:?}");
        assert!(busy.windows(2).all(|w| w[1] - w[0] >= 60), "{entered_at:?}");
        let after = entered_at.iter().filter(|t| t.is_some()).count();
        assert!(after >= 3, "the room empties, three in: {entered_at:?}");
    }

    // An earlier review's repros, made into assertions.
    fn net4(i: usize) -> String {
        format!("10.{}.{}.1", 100 + i / 256, i % 256)
    }
    fn net6(i: usize) -> String {
        format!("2001:db8:{:x}::1", i + 1)
    }
    fn entered(v: &Verdict) -> bool {
        matches!(v, Verdict::Entered(..))
    }

    /// Many networks take a ticket each in one second and never come back:
    /// the queue behind them does not freeze.
    #[test]
    fn ghost_tickets_do_not_freeze_the_queue() {
        let mut waits = Vec::new();
        for ghosts in [0usize, 1800] {
            let room = Room::new(1000);
            let keys: [&dyn Signer; 1] = [&A];
            let s = Settings {
                active: 10,
                idle: 60,
            };
            for i in 0..10 {
                let ip = format!("10.1.{i}.1");
                let _ = admit_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&ip),
                    &Tokens::default(),
                    1000,
                ));
            }
            for i in 0..ghosts {
                let _ = ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net6(i)),
                    &Tokens::default(),
                    1001,
                ));
            }
            let l = ticket_of(&decide(
                &room,
                s,
                &keys,
                &bind("10.0.250.1"),
                &Tokens::default(),
                1002,
            ));
            let mut l_in = None;
            for now in (1007..=6000i64).step_by(5) {
                let v = decide(
                    &room,
                    s,
                    &keys,
                    &bind("10.0.250.1"),
                    &with(None, Some(l.clone())),
                    now,
                );
                if entered(&v) {
                    l_in = Some(now);
                    break;
                }
            }
            waits.push(l_in.map(|t| t - 1002));
        }
        assert!(waits[1].is_some_and(|w| w <= 130), "{waits:?}");
    }

    /// A day of people coming and going, with or without networks taking a
    /// ticket every second and never coming back. (people, let in, mean wait)
    fn sustained(
        cap: u32,
        ghost_nets: usize,
        arrive_every: i64,
        stay: i64,
        horizon: i64,
    ) -> (usize, usize, f64) {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: cap,
            idle: 60,
        };
        struct P {
            net: usize,
            iat: i64,
            tok: Vec<u8>,
            state: u8,
            at: i64,
        }
        let mut people: Vec<P> = Vec::new();
        let mut waits = Vec::new();
        for now in 1000..1000 + horizon {
            for g in 0..ghost_nets {
                let ip = format!("198.{}.{}.1", 51 + g / 256, g % 256);
                let _ = decide(&room, s, &keys, &bind(&ip), &Tokens::default(), now);
            }
            if (now - 1000) % arrive_every == 0 {
                let net = people.len();
                match decide(&room, s, &keys, &bind(&net4(net)), &Tokens::default(), now) {
                    Verdict::Entered(t, _) => {
                        waits.push(0);
                        people.push(P {
                            net,
                            iat: now,
                            tok: t.into_bytes(),
                            state: 1,
                            at: now,
                        });
                    }
                    Verdict::Wait { ticket, .. } => {
                        people.push(P {
                            net,
                            iat: now,
                            tok: ticket.into_bytes(),
                            state: 0,
                            at: 0,
                        });
                    }
                    _ => {}
                }
            }
            for p in people.iter_mut() {
                match p.state {
                    0 if (now - p.iat) % 5 == 0 => {
                        let v = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(p.net)),
                            &with(None, Some(p.tok.clone())),
                            now,
                        );
                        if let Verdict::Entered(t, _) = v {
                            waits.push(now - p.iat);
                            p.tok = t.into_bytes();
                            p.state = 1;
                            p.at = now;
                        }
                    }
                    1 if now - p.at >= stay => p.state = 2,
                    1 if (now - p.at) % 20 == 0 => {
                        let v = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(p.net)),
                            &with(Some(p.tok.clone()), None),
                            now,
                        );
                        if let Verdict::In(Some(t)) = v {
                            p.tok = t.into_bytes();
                        }
                    }
                    _ => {}
                }
            }
            assert!(
                room.inner.lock().unwrap().active.count() <= cap as usize * 2,
                "far over"
            );
        }
        let mean = if waits.is_empty() {
            0.0
        } else {
            waits.iter().sum::<i64>() as f64 / waits.len() as f64
        };
        (people.len(), waits.len(), mean)
    }

    /// Tickets taken every second and never brought back cost the people
    /// nothing: as many get in, about as soon, as with none.
    #[test]
    fn ghost_tickets_take_no_places() {
        for (cap, ghosts, every) in [(10u32, 1usize, 15i64), (100, 10, 2)] {
            let (_, calm, calm_wait) = sustained(cap, 0, every, 120, 1800);
            let (_, attacked, wait) = sustained(cap, ghosts, every, 120, 1800);
            assert!(
                attacked * 10 >= calm * 9,
                "cap {cap}: {attacked} let in under ghosts, {calm} without"
            );
            // What is left is the known limit: one network's requests with no
            // ticket go straight in whenever the queue is empty and a place
            // is free, and hold it for the idle time.
            assert!(
                wait <= calm_wait + 60.0,
                "cap {cap}: waited {wait:.0}s, {calm_wait:.0}s without"
            );
        }
    }

    /// A ticket whose turn came while its holder was away gets the next free
    /// place, ahead of the seconds after it, and is told how many are ahead.
    #[test]
    fn a_late_ticket_gets_the_next_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let v = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        // Counted at its first poll, then away while the queue moves on.
        let _ = decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &with(None, Some(v.clone())),
            1006,
        );
        let mut q: Vec<(usize, i64, Vec<u8>)> = Vec::new();
        let mut v_in = None;
        for now in 1002..=2800i64 {
            if now % 3 == 0 {
                let i = q.len();
                if let Verdict::Wait { ticket, .. } =
                    decide(&room, s, &keys, &bind(&net4(i)), &Tokens::default(), now)
                {
                    q.push((i, now, ticket.into_bytes()));
                }
            }
            for (i, iat, t) in q.iter_mut() {
                if *iat != 0 && (now - *iat) % 5 == 0 {
                    let w = decide(
                        &room,
                        s,
                        &keys,
                        &bind(&net4(*i)),
                        &with(None, Some(t.clone())),
                        now,
                    );
                    if entered(&w) {
                        *iat = 0;
                    }
                }
            }
            if v_in.is_none() && now >= 1100 && now % 5 == 0 {
                let w = decide(
                    &room,
                    s,
                    &keys,
                    &bind("10.0.9.1"),
                    &with(None, Some(v.clone())),
                    now,
                );
                if entered(&w) {
                    v_in = Some(now);
                }
            }
        }
        assert!(v_in.is_some_and(|t| t <= 1100 + 150), "in at {v_in:?}");
    }

    /// Tickets polled on random replicas, each with its own queue, all get in.
    #[test]
    fn a_ticket_polled_on_another_replica_gets_in() {
        let rooms = [Room::new(1000), Room::new(1000), Room::new(1000)];
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for r in &rooms {
            for ip in ["10.0.1.1", "10.0.2.1"] {
                let _ = admit_of(&decide(r, s, &keys, &bind(ip), &Tokens::default(), 1000));
            }
        }
        let mut vs: Vec<_> = (0..20)
            .map(|k| {
                let ip = format!("10.50.{k}.1");
                ticket_of(&decide(
                    &rooms[0],
                    s,
                    &keys,
                    &bind(&ip),
                    &Tokens::default(),
                    1001 + k as i64,
                ))
            })
            .collect();
        let mut v_in: Vec<Option<i64>> = vec![None; 20];
        let mut qs: Vec<Vec<(usize, i64, Vec<u8>)>> = vec![Vec::new(), Vec::new(), Vec::new()];
        let mut rng: u64 = 12345;
        let mut next = |n: u64| {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (rng >> 33) % n
        };
        for now in 1021..=2800i64 {
            for (r, q) in qs.iter_mut().enumerate() {
                if now % 3 == 0 {
                    let i = 2000 * (r + 1) + q.len();
                    if let Verdict::Wait { ticket, .. } = decide(
                        &rooms[r],
                        s,
                        &keys,
                        &bind(&net4(i)),
                        &Tokens::default(),
                        now,
                    ) {
                        q.push((i, now, ticket.into_bytes()));
                    }
                }
                for (i, iat, t) in q.iter_mut() {
                    if *iat != 0 && (now - *iat) % 5 == 0 {
                        let w = decide(
                            &rooms[r],
                            s,
                            &keys,
                            &bind(&net4(*i)),
                            &with(None, Some(t.clone())),
                            now,
                        );
                        if entered(&w) {
                            *iat = 0;
                        }
                    }
                }
            }
            if now % 5 == 0 {
                for k in 0..20 {
                    if v_in[k].is_none() {
                        let r = next(3) as usize;
                        let ip = format!("10.50.{k}.1");
                        let w = decide(
                            &rooms[r],
                            s,
                            &keys,
                            &bind(&ip),
                            &with(None, Some(vs[k].clone())),
                            now,
                        );
                        // A browser keeps the ticket it is handed back.
                        match w {
                            Verdict::Entered(..) => v_in[k] = Some(now),
                            Verdict::Wait { ticket, .. } => vs[k] = ticket.into_bytes(),
                            _ => {}
                        }
                    }
                }
            }
        }
        assert!(v_in.iter().all(Option::is_some), "{v_in:?}");
    }

    /// A ticket of a crowded second brought back each time it is forgotten
    /// never pushes the rest of its second behind later seconds.
    #[test]
    fn a_replayed_ticket_does_not_push_its_second_back() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let atk = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.1"),
            &Tokens::default(),
            1001,
        ));
        let crowd: Vec<_> = (0..10)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1001,
                ))
            })
            .collect();
        let mut later: Vec<(usize, i64, Vec<u8>)> = Vec::new();
        let mut crowd_in: Vec<Option<i64>> = vec![None; 10];
        let mut later_in: Vec<i64> = Vec::new();
        let mut atk_next = 1005i64;
        for now in 1002..=3000i64 {
            if now % 4 == 0 {
                let i = 1000 + later.len();
                if let Verdict::Wait { ticket, .. } =
                    decide(&room, s, &keys, &bind(&net4(i)), &Tokens::default(), now)
                {
                    later.push((i, now, ticket.into_bytes()));
                }
            }
            if now == atk_next {
                let v = decide(
                    &room,
                    s,
                    &keys,
                    &bind("198.51.100.1"),
                    &with(None, Some(atk.clone())),
                    now,
                );
                atk_next = if entered(&v) { now + 70 } else { now + 5 };
            }
            if now % 5 == 0 {
                for (i, t) in crowd.iter().enumerate() {
                    if crowd_in[i].is_none() {
                        let v = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(i)),
                            &with(None, Some(t.clone())),
                            now,
                        );
                        if entered(&v) {
                            crowd_in[i] = Some(now);
                        }
                    }
                }
                for (i, iat, t) in later.iter_mut() {
                    if *iat != 0 {
                        let v = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(*i)),
                            &with(None, Some(t.clone())),
                            now,
                        );
                        if entered(&v) {
                            *iat = 0;
                            later_in.push(now);
                        }
                    }
                }
            }
        }
        let first_later = later_in.first().copied();
        let behind = crowd_in
            .iter()
            .filter(|c| c.is_none_or(|t| first_later.is_some_and(|l| t > l)))
            .count();
        assert_eq!(behind, 0, "crowd {crowd_in:?}, first later {first_later:?}");
    }

    /// Ids are kept as long as an admission lasts: no second cohort comes in
    /// while the first one's admissions are still good.
    #[test]
    fn a_room_never_holds_two_cohorts() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 10,
            idle: 300,
        };
        room.inner.lock().unwrap().active.turned_at = 1000;
        let a: Vec<_> = (0..10)
            .map(|i| {
                admit_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1149,
                ))
            })
            .collect();
        let b_in = (10..20)
            .filter(|&i| {
                entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1300,
                ))
            })
            .count();
        assert_eq!(b_in, 0, "a second cohort");
        for (i, t) in a.iter().enumerate() {
            let v = decide(
                &room,
                s,
                &keys,
                &bind(&net4(i)),
                &with(Some(t.clone()), None),
                1440,
            );
            assert!(matches!(v, Verdict::In(_)), "{v:?}");
        }
        assert_eq!(active_of(&room), 10);
    }

    /// The same ticket after a key rotation is the same person.
    #[test]
    fn a_rotation_gives_a_ticket_no_second_place() {
        let room = Room::new(1000);
        let one: [&dyn Signer; 1] = [&A];
        let both: [&dyn Signer; 2] = [&B, &A];
        let s = settings(3);
        for ip in ["10.0.1.1", "10.0.2.1", "10.0.3.1"] {
            let _ = admit_of(&decide(&room, s, &one, &bind(ip), &Tokens::default(), 1000));
        }
        let t = ticket_of(&decide(
            &room,
            s,
            &one,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let now = 1000 + 601;
        assert!(entered(&decide(
            &room,
            s,
            &one,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            now
        )));
        let again = decide(
            &room,
            s,
            &both,
            &bind("10.0.9.1"),
            &with(None, Some(t)),
            now,
        );
        assert!(matches!(again, Verdict::Again(_)), "{again:?}");
        assert_eq!(active_of(&room), 1);
    }

    /// A ticket brought back by one who is in is not counted as entering.
    #[test]
    fn a_replay_is_in_not_entered() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let n = (0..50)
            .filter(|_| {
                entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("10.0.9.1"),
                    &with(None, Some(t.clone())),
                    1601,
                ))
            })
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn a_ticket_of_the_current_second_never_finds_itself_in() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        for now in [1000, 1001, 1100] {
            let v = decide(
                &room,
                s,
                &keys,
                &bind("10.0.2.1"),
                &with(None, Some(t.clone())),
                now,
            );
            assert!(matches!(v, Verdict::Wait { .. }), "{now}: {v:?}");
        }
    }

    #[test]
    fn newcomers_do_not_jump_the_queue() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let first = decide(&room, s, &keys, &bind("10.0.1.1"), &Tokens::default(), 1000);
        let _ = admit_of(&first);
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1001,
        ));
        // Polled as a browser does, every few seconds: a ticket that stops
        // being polled stops waiting (round 3, H-1).
        for at in (1006..1600).step_by(5) {
            let _ = decide(
                &room,
                s,
                &keys,
                &bind("10.0.2.1"),
                &with(None, Some(t.clone())),
                at,
            );
        }
        // The one in leaves (idle); a newcomer arrives before the ticket polls.
        let now = 1000 + 601;
        let newcomer = decide(&room, s, &keys, &bind("10.0.3.1"), &Tokens::default(), now);
        assert!(
            matches!(newcomer, Verdict::Wait { .. }),
            "newcomer jumped: {newcomer:?}"
        );
        assert!(matches!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.2.1"),
                &with(None, Some(t)),
                now + 1
            ),
            Verdict::Entered(..)
        ));
    }

    #[test]
    fn same_network_same_second_gets_one_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let a = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        for _ in 0..50 {
            let b = ticket_of(&decide(
                &room,
                s,
                &keys,
                &bind("10.0.9.2"),
                &Tokens::default(),
                1001,
            ));
            assert_eq!(a, b, "same network, same second: one ticket");
        }
        // Brought back by both: counted once.
        for ip in ["10.0.9.1", "10.0.9.2"] {
            let _ = decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &with(None, Some(a.clone())),
                1006,
            );
        }
        let later = decide(&room, s, &keys, &bind("10.0.7.1"), &Tokens::default(), 1007);
        assert!(matches!(later, Verdict::Wait { ahead: 1, .. }), "{later:?}");
    }

    #[test]
    fn tokens_are_bound_and_not_interchangeable() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let admit = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let ticket = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let b = bind("10.0.1.1");
        assert!(verify(Kind::Admit, &admit, &keys, &b, 1000, 300).is_some());
        // Other kind, other network, other host, other route.
        assert!(verify(Kind::Queue, &admit, &keys, &b, 1000, TICKET_LIFETIME).is_none());
        assert!(verify(
            Kind::Admit,
            &ticket,
            &keys,
            &bind("10.0.2.1"),
            1000,
            TICKET_LIFETIME
        )
        .is_none());
        assert!(verify(Kind::Admit, &admit, &keys, &bind("10.0.2.1"), 1000, 300).is_none());
        let other_host =
            Binding::of("shop/web", b"other.example", "10.0.1.1".parse().unwrap()).unwrap();
        assert!(verify(Kind::Admit, &admit, &keys, &other_host, 1000, 300).is_none());
        let other_route =
            Binding::of("shop/api", b"shop.example", "10.0.1.1".parse().unwrap()).unwrap();
        assert!(verify(Kind::Admit, &admit, &keys, &other_route, 1000, 300).is_none());
        // Not a challenge pass, and a pass is not an admission.
        let as_pass = String::from_utf8(admit.clone())
            .unwrap()
            .replacen("w1.", "v1.", 1);
        assert!(verify(Kind::Admit, as_pass.as_bytes(), &keys, &b, 1000, 300).is_none());
        // Expired, from the future, unknown key, tampered.
        assert!(verify(Kind::Admit, &admit, &keys, &b, 1301, 300).is_none());
        assert!(verify(Kind::Admit, &admit, &keys, &b, 1000 - SKEW - 1, 300).is_none());
        let other_keys: [&dyn Signer; 1] = [&B];
        assert!(verify(Kind::Admit, &admit, &other_keys, &b, 1000, 300).is_none());
        let mut tampered = admit.clone();
        let at = tampered.len() - 3;
        tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
        assert!(verify(Kind::Admit, &tampered, &keys, &b, 1000, 300).is_none());
        // A rotated-out key still checks while it is listed.
        let both: [&dyn Signer; 2] = [&B, &A];
        assert!(verify(Kind::Admit, &admit, &both, &b, 1000, 300).is_some());
    }

    #[test]
    fn admission_is_renewed_past_half_its_life() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(5);
        let admit = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        assert_eq!(
            decide(
                &room,
                s,
                &keys,
                &bind("10.0.1.1"),
                &with(Some(admit.clone()), None),
                1100
            ),
            Verdict::In(None)
        );
        let renewed = decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &with(Some(admit), None),
            1200,
        );
        let fresh = admit_of(&renewed);
        assert!(verify(Kind::Admit, &fresh, &keys, &bind("10.0.1.1"), 1450, 300).is_some());
    }

    #[test]
    fn no_key_is_unavailable() {
        let room = Room::new(1000);
        let v = decide(
            &room,
            settings(1),
            &[],
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        );
        assert_eq!(v, Verdict::Unavailable("waiting-room-no-key"));
    }

    #[test]
    fn active_table_has_a_ceiling() {
        let mut active = Active::new();
        for id in 0..100 {
            active.touch(id, 10);
        }
        assert_eq!(active.count(), 10);
        assert!(!active.touch(1000, 10));
    }

    #[test]
    fn take_removes_tokens_and_keeps_other_cookies() {
        let mut headers = vec![
            (
                b"cookie".to_vec(),
                b"a=1; mxwaf-admit=AAA; __Host-mxwaf-queue=QQQ; b=2".to_vec(),
            ),
            (b"Mxwaf-Admit".to_vec(), b"HHH".to_vec()),
            (b"mxwaf-queue-ticket".to_vec(), b"TTT".to_vec()),
            (b"x".to_vec(), b"y".to_vec()),
        ];
        let taken = take(&mut headers);
        assert_eq!(taken.tokens.admits, vec![b"AAA".to_vec(), b"HHH".to_vec()]);
        assert_eq!(taken.tokens.tickets, vec![b"QQQ".to_vec(), b"TTT".to_vec()]);
        assert_eq!(taken.cookie, Some(Some(b"a=1; b=2".to_vec())));
        assert_eq!(taken.headers, vec!["mxwaf-admit", "mxwaf-queue-ticket"]);
        assert!(headers
            .iter()
            .all(|(n, v)| !n.eq_ignore_ascii_case(b"mxwaf-admit")
                && !v.windows(5).any(|w| w == b"mxwaf")));
        let mut only = vec![(b"cookie".to_vec(), b"mxwaf-queue=QQQ".to_vec())];
        assert_eq!(take(&mut only).cookie, Some(None));
    }

    #[test]
    fn reserved_paths_and_location() {
        assert!(is_reserved(b"/.mxwaf/queue?r=/"));
        assert!(!is_reserved(b"/.mxwaf/queue/check"));
        assert!(!is_reserved(b"/.mxwaf/queue/../admin"));
        assert!(!is_reserved(b"/.mxwaf/queuex"));
        assert_eq!(
            page_location(b"/a b?c=d", 3),
            b"/.mxwaf/queue?r=/a%20b%3Fc%3Dd&n=3".to_vec()
        );
    }

    /// What a review asked for: no token here is ever the MAC input of a
    /// challenge pass, so no signature can be carried from one to the other.
    #[test]
    fn never_the_input_of_a_challenge_pass() {
        use crate::challenge::{self, Refusal};
        const T: i64 = 1_800_000_000;
        let file = challenge::tests::key_file("waiting-room", &challenge::tests::good_key_text());
        let ring = challenge::Keyring::open(&file, 3600).expect("keys");
        let (keys, _) = ring.current(std::time::Instant::now());
        let signers: Vec<&dyn Signer> = keys.iter().map(|key| key as &dyn Signer).collect();
        let address: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let ours = bind("203.0.113.7");
        let theirs = challenge::Binding::of(b"shop.example", Network::of(address)).expect("host");
        let admit = admission(signers[0], &ours, 1, T, 300);
        let ticket = queue_ticket(signers[0], &ours, T);
        let payload = format!(
            r#"{{"v":1,"iat":{T},"exp":{},"host":"shop.example","net":"203.0.113.0/24"}}"#,
            T + 600
        );
        let signed = format!("v1.k1.{}", encode(payload.as_bytes()));
        let pass = format!("{signed}.{}", encode(&signers[0].mac(signed.as_bytes())));
        assert_eq!(
            challenge::verify(pass.as_bytes(), &keys, &theirs, T, 3600),
            Ok(()),
            "the pass is good"
        );
        for token in [&admit, &ticket] {
            // The MAC inputs differ in their first byte: `q`/`w` against `v`.
            let input = &token[..token.rfind('.').unwrap()];
            assert!(
                input.starts_with("q1.") || input.starts_with("w1."),
                "{input}"
            );
            assert!(!input.starts_with("v1."));
            assert_eq!(
                challenge::verify(token.as_bytes(), &keys, &theirs, T, 3600),
                Err(Refusal::Form)
            );
            // Relabelled as a pass, its MAC no longer holds.
            let relabelled = format!("v1.{}", &token[3..]);
            assert_eq!(
                challenge::verify(relabelled.as_bytes(), &keys, &theirs, T, 3600),
                Err(Refusal::BadMac)
            );
        }
        // And a pass is neither an admission nor a ticket, relabelled or not.
        for kind in [Kind::Admit, Kind::Queue] {
            assert!(verify(kind, pass.as_bytes(), &signers, &ours, T, TICKET_LIFETIME).is_none());
            let relabelled = format!(
                "{}.{}",
                std::str::from_utf8(kind.version()).unwrap(),
                &pass[3..]
            );
            assert!(verify(
                kind,
                relabelled.as_bytes(),
                &signers,
                &ours,
                T,
                TICKET_LIFETIME
            )
            .is_none());
        }
        // Even with the MAC made right, the purpose word refuses a pass payload.
        for kind in [Kind::Admit, Kind::Queue] {
            let forged = sign(kind, signers[0], &payload);
            assert!(verify(kind, forged.as_bytes(), &signers, &ours, T, TICKET_LIFETIME).is_none());
        }
        // An admission is no ticket and a ticket no admission, even re-signed.
        let as_ticket = sign(
            Kind::Queue,
            signers[0],
            std::str::from_utf8(&decode(admit.split('.').nth(2).unwrap().as_bytes()).unwrap())
                .unwrap(),
        );
        assert!(verify(
            Kind::Queue,
            as_ticket.as_bytes(),
            &signers,
            &ours,
            T,
            TICKET_LIFETIME
        )
        .is_none());
        let as_admit = sign(
            Kind::Admit,
            signers[0],
            std::str::from_utf8(&decode(ticket.split('.').nth(2).unwrap().as_bytes()).unwrap())
                .unwrap(),
        );
        assert!(verify(Kind::Admit, as_admit.as_bytes(), &signers, &ours, T, 300).is_none());
    }

    #[test]
    fn hosts() {
        assert_eq!(canonical_host(b"Shop.Example:8443"), "shop.example");
        assert_eq!(canonical_host(b"[2001:DB8::1]:443"), "[2001:db8::1]");
        // As the route's guard lets them through: `_`, and `[1.2.3.4]`.
        assert_eq!(canonical_host(b"A_B.example"), "a_b.example");
        assert_eq!(canonical_host(b"[192.0.2.4]:80"), "192.0.2.4");
        for bad in [&b""[..], b"a|b", b"a b", b"shop:x", "\u{e9}".as_bytes()] {
            assert_eq!(named_host(bad), None);
        }
    }

    // The reviewer's round 3 H-2: tickets taken every second and kept back,
    // brought out together long after their turns, claim nothing: the owed
    // table stays empty and a ticket that waits is let in in its order.
    #[test]
    fn tickets_kept_back_claim_no_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        // Tickets taken every second and kept back, never polled; one more
        // queues behind them and polls. The one in leaves; the queue goes on
        // past the kept seconds, and the one who polls comes in and stays.
        let kept: Vec<_> = (0..50)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1001 + i as i64,
                ))
            })
            .collect();
        let w = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.9"),
            &Tokens::default(),
            1051,
        ));
        let mut admit = None;
        let mut x = None;
        for at in 1052..=2200i64 {
            if at % 5 != 0 {
                continue;
            }
            match &admit {
                None => {
                    if let Verdict::Entered(fresh, _) = decide(
                        &room,
                        s,
                        &keys,
                        &bind("198.51.100.9"),
                        &with(None, Some(w.clone())),
                        at,
                    ) {
                        admit = Some(fresh.into_bytes());
                    }
                }
                Some(a) => {
                    if let Verdict::In(Some(fresh)) = decide(
                        &room,
                        s,
                        &keys,
                        &bind("198.51.100.9"),
                        &with(Some(a.clone()), None),
                        at,
                    ) {
                        admit = Some(fresh.into_bytes());
                    }
                }
            }
            // Another queues once the kept seconds are long past, and polls.
            if at == 2100 {
                x = Some(ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("203.0.113.5"),
                    &Tokens::default(),
                    at,
                )));
            }
            if let Some(t) = &x {
                let _ = decide(
                    &room,
                    s,
                    &keys,
                    &bind("203.0.113.5"),
                    &with(None, Some(t.clone())),
                    at,
                );
            }
        }
        assert!(admit.is_some(), "the one who polled never came in");
        let x = x.expect("queued");
        // Brought out together, their turns long past: none in, none claiming.
        for (i, t) in kept.iter().enumerate() {
            let v = decide(
                &room,
                s,
                &keys,
                &bind(&net4(i)),
                &with(None, Some(t.clone())),
                2201,
            );
            assert!(!entered(&v), "{i}: {v:?}");
        }
        assert_eq!(room.inner.lock().unwrap().owed.len(), 0, "a claim made");
        // The one in leaves: the place goes to the one waiting, not a kept one.
        let mut inside = None;
        for later in (2205..2600).step_by(5) {
            for (i, t) in kept.iter().enumerate() {
                assert!(
                    !entered(&decide(
                        &room,
                        s,
                        &keys,
                        &bind(&net4(i)),
                        &with(None, Some(t.clone())),
                        later
                    )),
                    "{i} at {later}"
                );
            }
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind("203.0.113.5"),
                &with(None, Some(x.clone())),
                later,
            )) {
                inside = Some(later);
                break;
            }
        }
        assert!(inside.is_some(), "the one waiting never came in");
        assert_eq!(
            room.inner.lock().unwrap().owed.len(),
            0,
            "a claim made later"
        );
    }

    // A ticket let in and forgotten later (an idle of a minute at least)
    // claims no place again when brought back: its turn is older than the
    // window (OWED_FOR <= MIN_IDLE).
    #[test]
    fn a_ticket_in_once_and_forgotten_claims_no_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.1"),
            &Tokens::default(),
            1001,
        ));
        // Polled until the one in leaves and it is let in.
        let mut inside = None;
        for at in (1006..1400).step_by(5) {
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind("198.51.100.1"),
                &with(None, Some(t.clone())),
                at,
            )) {
                inside = Some(at);
                break;
            }
        }
        let inside = inside.expect("let in");
        // Someone else waits; the ticket comes back once it is forgotten.
        let other = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("203.0.113.1"),
            &Tokens::default(),
            inside + 1,
        ));
        for at in (inside + 6..inside + 2 * i64::from(MIN_IDLE) + 10).step_by(5) {
            let _ = decide(
                &room,
                s,
                &keys,
                &bind("203.0.113.1"),
                &with(None, Some(other.clone())),
                at,
            );
        }
        let back = inside + 2 * i64::from(MIN_IDLE) + 10;
        let _ = decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.1"),
            &with(None, Some(t.clone())),
            back,
        );
        assert!(
            !room.inner.lock().unwrap().owed.contains_key(&ticket_id(
                &A,
                &bind("198.51.100.1"),
                1001
            )),
            "claimed again"
        );
    }

    // One replica, a tab in the background: back within the window after its
    // turn, it takes the next place; back well after, it waits again with a
    // ticket of now, not a claim.
    #[test]
    fn a_tab_back_late_is_let_in_within_the_window() {
        for (late, within) in [(30i64, true), (90, false)] {
            let room = Room::new(1000);
            let keys: [&dyn Signer; 1] = [&A];
            let s = Settings {
                active: 1,
                idle: MIN_IDLE,
            };
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind("192.0.2.1"),
                &Tokens::default(),
                1000,
            ));
            let t = ticket_of(&decide(
                &room,
                s,
                &keys,
                &bind("198.51.100.1"),
                &Tokens::default(),
                1001,
            ));
            // Polled while waiting; others keep coming. The tab goes to the
            // background the moment its turn comes, before it polls again.
            let mut turned = None;
            // Others queue behind, polling as browsers do, so the queue is
            // never empty when the tab comes back.
            let mut behind: Vec<(usize, i64, Vec<u8>)> = Vec::new();
            for at in 1005..1600i64 {
                if (at - 1001) % 5 == 0 {
                    let _ = decide(
                        &room,
                        s,
                        &keys,
                        &bind("198.51.100.1"),
                        &with(None, Some(t.clone())),
                        at,
                    );
                }
                if at % 4 == 0 {
                    let i = behind.len();
                    if let Verdict::Wait { ticket, .. } =
                        decide(&room, s, &keys, &bind(&net4(i)), &Tokens::default(), at)
                    {
                        behind.push((i, at, ticket.into_bytes()));
                    }
                }
                for (i, iat, tk) in &behind {
                    if at > *iat && (at - iat) % 5 == 0 {
                        let _ = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(*i)),
                            &with(None, Some(tk.clone())),
                            at,
                        );
                    }
                }
                let inner = room.inner.lock().unwrap();
                if inner.watermark >= 1001 || inner.released_next > 0 {
                    turned = Some(at);
                    break;
                }
            }
            let turned = turned.expect("its turn came");
            for at in turned + 1..turned + late {
                for (i, iat, tk) in &behind {
                    if (at - iat) % 5 == 0 {
                        let _ = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(*i)),
                            &with(None, Some(tk.clone())),
                            at,
                        );
                    }
                }
            }
            let v = decide(
                &room,
                s,
                &keys,
                &bind("198.51.100.1"),
                &with(None, Some(t.clone())),
                turned + late,
            );
            let inner = room.inner.lock().unwrap();
            if within {
                // In, or owed the next place: not sent to the back.
                assert!(
                    entered(&v)
                        || inner
                            .owed
                            .contains_key(&ticket_id(&A, &bind("198.51.100.1"), 1001)),
                    "{late}: {v:?}"
                );
            } else {
                let Verdict::Wait { ticket, .. } = &v else {
                    panic!("{late}: {v:?}")
                };
                assert_ne!(
                    ticket.as_bytes(),
                    t.as_slice(),
                    "{late}: the old ticket kept"
                );
                assert!(
                    !inner
                        .owed
                        .contains_key(&ticket_id(&A, &bind("198.51.100.1"), 1001)),
                    "{late}: claimed"
                );
            }
        }
    }

    // Round 4 H-A: a room is given back only once no configuration holds
    // it. Rooms coming and going past the limit never clear one in use; with
    // the limit held by configurations, a new route gets none.
    #[test]
    fn a_room_in_use_is_never_given_back() {
        // A table of its own: the process's is shared with tests running
        // alongside (round 5 L-3).
        let table = Rooms::default();
        let room = |route: &str, now| room_in(&table, route, now);
        let held = room("t-r4a/held", 1000).expect("room");
        {
            let mut i = held.inner.lock().unwrap();
            i.watermark = 1234;
        }
        for n in 0..(MAX_ROOMS * 2) {
            // Each read and dropped, as a route whose configuration is gone.
            let _ = room(&format!("t-r4a/gone-{n}"), 1000);
        }
        let again = room("t-r4a/held", 2000).expect("room");
        assert!(Arc::ptr_eq(&held, &again), "a held room was rebuilt");
        assert_eq!(again.inner.lock().unwrap().watermark, 1234);
        // Held up to the limit: the next new route has none, and none held goes.
        let mut kept: Vec<_> = (0..MAX_ROOMS)
            .filter_map(|n| room(&format!("t-r4a/kept-{n}"), 1000))
            .collect();
        kept.push(Arc::clone(&held));
        assert!(
            room("t-r4a/one-more", 1000).is_none(),
            "a room past the limit"
        );
        assert!(Arc::ptr_eq(&held, &room("t-r4a/held", 3000).expect("room")));
        drop(kept);
    }

    // Round 5 M-1: a route read while the table was full asks again, at
    // most once a second, and holds what it then gets.
    #[test]
    fn a_route_without_a_room_asks_again() {
        let table = Rooms::default();
        let full: Vec<_> = (0..MAX_ROOMS)
            .filter_map(|n| room_in(&table, &format!("t-r5/full-{n}"), 1000))
            .collect();
        let slot = RoomSlot {
            route: "t-r5/late".into(),
            held: OnceLock::new(),
            tried: AtomicI64::new(i64::MIN),
        };
        assert!(
            slot.get_in(Some(&table), 1000).is_none(),
            "a room past the limit"
        );
        drop(full);
        assert!(
            slot.get_in(Some(&table), 1000).is_none(),
            "asked twice in a second"
        );
        let got = slot
            .get_in(Some(&table), 1001)
            .expect("a room once there is space");
        assert!(Arc::ptr_eq(
            &got,
            &room_in(&table, "t-r5/late", 1002).expect("room")
        ));
        // Held: other routes coming past the limit do not take it back.
        for n in 0..(MAX_ROOMS * 2) {
            let _ = room_in(&table, &format!("t-r5/gone-{n}"), 1003);
        }
        assert!(Arc::ptr_eq(
            &got,
            &slot.get_in(Some(&table), 1004).expect("held")
        ));
    }

    // Round 6 L-1: a clock gone back past the slack after a try does not
    // stop the next try until the clock is past that time again.
    #[test]
    fn a_clock_gone_back_asks_again() {
        let table = Rooms::default();
        let full: Vec<_> = (0..MAX_ROOMS)
            .filter_map(|n| room_in(&table, &format!("t-r6/full-{n}"), 1000))
            .collect();
        let slot = RoomSlot {
            route: "t-r6/back".into(),
            held: OnceLock::new(),
            tried: AtomicI64::new(i64::MIN),
        };
        assert!(
            slot.get_in(Some(&table), 5000).is_none(),
            "a room past the limit"
        );
        drop(full);
        assert!(
            slot.get_in(Some(&table), 4999).is_none(),
            "within the slack: same second"
        );
        assert!(
            slot.get_in(Some(&table), 1000).is_some(),
            "the clock went back an hour"
        );
    }

    // Round 5 L-1: a request reading the clock a second before the latest
    // one is not taken for a clock gone back.
    #[test]
    fn a_second_late_is_not_the_clock_going_back() {
        let mut inner = Room::new(1000).inner.into_inner().unwrap();
        for now in 1000..1100 {
            inner.keep_watermark(now);
        }
        assert!(
            inner.turned_lately(1095, 1098),
            "one second behind the latest"
        );
        assert!(!inner.turned_lately(1095, 1090), "ten seconds back");
    }

    // Round 4 H-B: claims whose holders are not polling hold no free place
    // back: kept tickets brought out once while the room is full, then gone,
    // do not keep the next place idle.
    #[test]
    fn claims_of_those_gone_hold_no_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let mut admit = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        // Ten tickets of one network, never polled; one who queues and polls.
        let kept: Vec<_> = (0..10)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("203.0.113.1"),
                    &Tokens::default(),
                    1001 + i,
                ))
            })
            .collect();
        let n = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.9"),
            &Tokens::default(),
            1020,
        ));
        let mut in_at = None;
        let mut renew = true;
        for at in 1021..1600i64 {
            if renew && at % 5 == 0 {
                if let Verdict::In(Some(fresh)) = decide(
                    &room,
                    s,
                    &keys,
                    &bind("192.0.2.1"),
                    &with(Some(admit.clone()), None),
                    at,
                ) {
                    admit = fresh.into_bytes();
                }
            }
            // While the room is full the kept tickets are shown once.
            if at == 1030 {
                for t in &kept {
                    let _ = decide(
                        &room,
                        s,
                        &keys,
                        &bind("203.0.113.1"),
                        &with(None, Some(t.clone())),
                        at,
                    );
                }
            }
            if at == 1040 {
                renew = false; // the one in leaves: gone within two idle times
            }
            if (at - 1020) % 5 == 0
                && entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("198.51.100.9"),
                    &with(None, Some(n.clone())),
                    at,
                ))
            {
                in_at = Some(at);
                break;
            }
        }
        // The place frees within two idle times of 1040; the claims of those
        // gone must not keep it idle beyond that.
        let in_at = in_at.expect("never in");
        assert!(
            in_at <= 1040 + 2 * i64::from(MIN_IDLE) + 15,
            "in at {in_at}"
        );
    }

    // Round 4 M-B: seconds the watermark is past are not counted, so old
    // tickets cannot fill the counting table.
    #[test]
    fn seconds_let_in_are_not_counted() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let old: Vec<_> = (0..20)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1001 + i as i64,
                ))
            })
            .collect();
        // Long after: the one in left long ago, and the watermark is past
        // them (never polled, they were never waiting).
        let _ = decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.9"),
            &Tokens::default(),
            2000,
        );
        for (i, t) in old.iter().enumerate() {
            let _ = decide(
                &room,
                s,
                &keys,
                &bind(&net4(i)),
                &with(None, Some(t.clone())),
                2001,
            );
        }
        let inner = room.inner.lock().unwrap();
        assert!(inner.watermark >= 1021, "{}", inner.watermark);
        assert_eq!(inner.live.len(), 0, "old seconds counted");
    }

    // Round 4 M-C: one network in one second under several hosts (a route
    // for any host) is one person: one place, not one a host.
    #[test]
    fn one_network_one_second_many_hosts_is_one_person() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let at = |h: &str| {
            Binding::of("shop/web", h.as_bytes(), "203.0.113.7".parse().unwrap()).expect("bound")
        };
        let hosts = ["a.example", "b.example", "c.example"];
        let tickets: Vec<_> = hosts
            .iter()
            .map(|h| ticket_of(&decide(&room, s, &keys, &at(h), &Tokens::default(), 1001)))
            .collect();
        let ids: std::collections::HashSet<u64> =
            hosts.iter().map(|h| ticket_id(&A, &at(h), 1001)).collect();
        assert_eq!(ids.len(), 1, "a person per host");
        // Polled until in: the first host gets the place, the others are the
        // same person, in already.
        let mut first = None;
        for t in (1006..1400).step_by(5) {
            if entered(&decide(
                &room,
                s,
                &keys,
                &at(hosts[0]),
                &with(None, Some(tickets[0].clone())),
                t,
            )) {
                first = Some(t);
                break;
            }
        }
        let first = first.expect("in");
        for (h, tk) in hosts.iter().zip(&tickets).skip(1) {
            let v = decide(
                &room,
                s,
                &keys,
                &at(h),
                &with(None, Some(tk.clone())),
                first + 1,
            );
            assert!(matches!(v, Verdict::Again(_)), "{h}: {v:?}");
        }
        assert_eq!(room.inner.lock().unwrap().active.count(), 1);
    }

    // The reviewer's round 4 L-c: a token of the longest route and host is
    // still one the room takes back.
    #[test]
    fn the_longest_tokens_are_taken() {
        let route = format!("{}/{}", "n".repeat(63), "r".repeat(253));
        let host = format!("{}.example", "h".repeat(244));
        let b = Binding::of(
            &route,
            host.as_bytes(),
            "2001:db8:ffff:ffff::1".parse().unwrap(),
        )
        .expect("bound");
        let admit = admission(&A, &b, u64::MAX, 1_800_000_000, MAX_IDLE);
        let ticket = queue_ticket(&A, &b, 1_800_000_000);
        let keys: [&dyn Signer; 1] = [&A];
        for (kind, token) in [(Kind::Admit, &admit), (Kind::Queue, &ticket)] {
            assert!(token.len() <= MAX_TOKEN, "{} bytes", token.len());
            assert!(verify(
                kind,
                token.as_bytes(),
                &keys,
                &b,
                1_800_000_000,
                TICKET_LIFETIME
            )
            .is_some());
        }
    }

    // The reviewer's round 3 H-3: a host of no known form waits under a
    // binding of its own instead of going past the room; the binding is not
    // another host's.
    #[test]
    fn a_host_of_no_known_form_still_waits() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let long = "a".repeat(300);
        let odd: [&[u8]; 5] = [
            b"x!y",
            b"shop.example:",
            long.as_bytes(),
            b"[1.2.3]",
            "\u{e9}.example".as_bytes(),
        ];
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        for h in odd {
            let b = Binding::of("shop/web", h, "203.0.113.9".parse().unwrap()).expect("bound");
            assert!(
                b.host.starts_with('~'),
                "{:?} -> {}",
                std::str::from_utf8(h),
                b.host
            );
            let v = decide(&room, s, &keys, &b, &Tokens::default(), 1001);
            let Verdict::Wait { ticket, .. } = v else {
                panic!("{:?}: {v:?}", std::str::from_utf8(h))
            };
            // Its ticket is no good on a host of another form.
            let other = Binding::of("shop/web", b"shop.example", "203.0.113.9".parse().unwrap())
                .expect("bound");
            assert!(verify(
                Kind::Queue,
                ticket.as_bytes(),
                &keys,
                &other,
                1001,
                TICKET_LIFETIME
            )
            .is_none());
        }
        assert_ne!(canonical_host(b"x!y"), canonical_host(b"x!z"));
        assert_eq!(canonical_host(b"X!Y"), canonical_host(b"x!y"));
    }

    // ======== reviewer repros (rounds 1 and 2), against the fixed room ========
    // Repros from an earlier review; each now asserts what the fix promises.
    fn wm(room: &Room) -> (i64, u32, u64) {
        let i = room.inner.lock().unwrap();
        (i.watermark, i.released_next, i.reserved_total)
    }

    // ---- ported from round 1 ----
    #[test]
    fn rv_ticket_replay_mints_unlimited_admissions() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(2);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let now = 1000 + 601;
        let mut n = 0;
        for _ in 0..200 {
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind("10.0.9.1"),
                &with(None, Some(t.clone())),
                now,
            )) {
                n += 1;
            }
        }
        let active = active_of(&room);
        let v = decide(&room, s, &keys, &bind("10.0.50.1"), &Tokens::default(), now);
        let v2 = decide(&room, s, &keys, &bind("10.0.51.1"), &Tokens::default(), now);
        println!("RV1 cap=2, one ticket x200: Entered verdicts={n}, active={active}, newcomer1={}, newcomer2 waits={}", entered(&v), matches!(v2, Verdict::Wait{..}));
        assert_eq!(n, 1, "a replayed ticket lets one in");
        assert!(matches!(v2, Verdict::Wait { .. }));
        // Ticket 3500 s later, after the id is forgotten, room full: must wait.
        let late = decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            1001 + 300,
        );
        println!(
            "RV1 replay 300 s later with the id still listed: {}",
            entered(&late)
        );
        assert!(!entered(&late), "a replay is not a second entry");
        assert_eq!(active, 1);
        assert!(entered(&v) && matches!(v2, Verdict::Wait { .. }));
        assert_eq!(active_of(&room), 2);
    }

    #[test]
    fn rv_big_second_blocks_queue_until_room_empty() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 10,
            idle: 300,
        };
        let mut ins = Vec::new();
        for i in 0..10 {
            ins.push(admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(&format!("10.1.{i}.1")),
                &Tokens::default(),
                1000,
            )));
        }
        let mut tickets = Vec::new();
        for i in 0..20 {
            tickets.push(ticket_of(&decide(
                &room,
                s,
                &keys,
                &bind(&format!("10.2.{i}.1")),
                &Tokens::default(),
                1001,
            )));
        }
        let late = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.1"),
            &Tokens::default(),
            1002,
        ));
        let mut first = None;
        let mut late_in = None;
        let mut in1001 = [false; 20];
        for step in 1..=400i64 {
            let now = 1000 + step * 10;
            if step % 10 == 0 {
                for (i, admit) in ins.iter_mut().enumerate().take(9) {
                    if let Verdict::In(Some(t)) = decide(
                        &room,
                        s,
                        &keys,
                        &bind(&format!("10.1.{i}.1")),
                        &with(Some(admit.clone()), None),
                        now,
                    ) {
                        *admit = t.into_bytes();
                    }
                }
            }
            for i in 0..20 {
                if !in1001[i]
                    && entered(&decide(
                        &room,
                        s,
                        &keys,
                        &bind(&format!("10.2.{i}.1")),
                        &with(None, Some(tickets[i].clone())),
                        now,
                    ))
                {
                    in1001[i] = true;
                    first.get_or_insert(now);
                }
            }
            if late_in.is_none()
                && entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("192.0.2.1"),
                    &with(None, Some(late.clone())),
                    now,
                ))
            {
                late_in = Some(now);
            }
        }
        println!("RV2 cap=10, 9 stay: first from crowded second at {first:?}; of 20 entered {}; later ticket in at {late_in:?}; active={}", in1001.iter().filter(|x| **x).count(), active_of(&room));
        // The tenth person stops refreshing at 1000: the place is theirs while their admission
        // lasts (idle) and is freed within twice that, as the active table turns.
        assert!(first.is_some_and(|t| t <= 1000 + 2 * 300 + 10), "{first:?}");
        assert!(active_of(&room) <= 10);
    }

    #[test]
    fn rv_flash_second_overshoots_once_empty() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 10,
            idle: 60,
        };
        for i in 0..10 {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(&format!("10.1.{i}.1")),
                &Tokens::default(),
                1000,
            ));
        }
        let tickets: Vec<_> = (0..100)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1001,
                ))
            })
            .collect();
        let now = 1000 + 121;
        let n = tickets
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(*i)),
                    &with(None, Some((*t).clone())),
                    now,
                ))
            })
            .count();
        println!(
            "RV3 cap=10, 100 tickets of one second once empty: entered={n}, active={}",
            active_of(&room)
        );
        assert_eq!(n, 10);
        assert!(active_of(&room) <= 10);
        assert_eq!(n, 10);
    }

    #[test]
    fn rv_recent_pairs_eviction_inflates_slot() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: 300,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.0.1"),
            &Tokens::default(),
            1000,
        ));
        for round in 0..3 {
            for i in 0..4097usize {
                let _ = decide(&room, s, &keys, &bind(&net6(i)), &Tokens::default(), 1001);
            }
            let inner = room.inner.lock().unwrap();
            println!(
                "RV4 round {round}: slot(1001) = {} for 4097 networks",
                slot_count(&inner, 1001)
            );
            assert_eq!(
                slot_count(&inner, 1001),
                0,
                "tickets count once they come back"
            );
        }
    }

    #[test]
    fn rv_two_replicas_halve_the_room() {
        let (a, b) = (Room::new(1000), Room::new(1000));
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(5);
        let mut admitted = 0;
        for i in 0..10 {
            let bnd = bind(&format!("10.5.{i}.1"));
            let (first, other) = if i % 2 == 0 { (&a, &b) } else { (&b, &a) };
            if let Verdict::Entered(t, _) = decide(first, s, &keys, &bnd, &Tokens::default(), 1000)
            {
                admitted += 1;
                let _ = decide(
                    other,
                    s,
                    &keys,
                    &bnd,
                    &with(Some(t.into_bytes()), None),
                    1000,
                );
            }
        }
        println!("RV5 activeUsers=10 over 2 replicas, users on both: admitted={admitted}");
        // Known limit (M-1): each replica takes its share; users spread over both see half.
        assert_eq!(admitted, 5);
    }

    #[test]
    fn rv_hosts_that_unbind() {
        for h in [
            &b"a_b.example.com"[..],
            b"shop.example:",
            b"x!y",
            b"shop.example:99999999999999999999",
        ] {
            let bound = Binding::of("shop/web", h, "203.0.113.9".parse().unwrap()).map(|b| b.host);
            println!("RV6 {:?} -> {:?}", std::str::from_utf8(h).unwrap(), bound);
            // Round 3 H-3: every one is bound; none goes past the room.
            assert!(bound.is_some(), "{:?}", std::str::from_utf8(h));
        }
    }

    #[test]
    fn rv_cold_admissions_from_one_ip_fill_and_hold() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 100,
            idle: 300,
        };
        let me = bind("198.51.100.7");
        let mut mine: Vec<_> = (0..100)
            .map(|_| admit_of(&decide(&room, s, &keys, &me, &Tokens::default(), 1000)))
            .collect();
        let mut legit_in = 0;
        for k in 1..=25i64 {
            let now = 1000 + k * 140;
            for t in mine.iter_mut() {
                if let Verdict::In(Some(n)) =
                    decide(&room, s, &keys, &me, &with(Some(t.clone()), None), now)
                {
                    *t = n.into_bytes();
                }
            }
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind(&format!("10.9.{k}.1")),
                &Tokens::default(),
                now,
            )) {
                legit_in += 1;
            }
        }
        println!("RV7 one IP, 100 admissions refreshed ~0.7 rps: legit newcomers in over an hour = {legit_in}");
    }

    // ---- round 2: H-1 variants ----

    /// Same /48, other host bits: same person; other /48: no ticket.
    #[test]
    fn rv2_replay_from_other_prefixes() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("2001:db8:1::1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("2001:db8:2::1"),
            &Tokens::default(),
            1001,
        ));
        let now = 1000 + 601;
        let a = decide(
            &room,
            s,
            &keys,
            &bind("2001:db8:2:ffff::9"),
            &with(None, Some(t.clone())),
            now,
        );
        let b = decide(
            &room,
            s,
            &keys,
            &bind("2001:db8:2:1234::1"),
            &with(None, Some(t.clone())),
            now,
        );
        let c = decide(
            &room,
            s,
            &keys,
            &bind("2001:db8:3::1"),
            &with(None, Some(t.clone())),
            now,
        );
        // ::ffff:10.0.0.1 and 10.0.0.9 share a /24
        let m = Binding::of(
            "shop/web",
            b"shop.example",
            "::ffff:10.0.0.1".parse().unwrap(),
        )
        .unwrap();
        println!(
            "RV2-1 same /48 a={} b={} active={}; other /48 waits={}; mapped v4 net={}",
            entered(&a),
            entered(&b),
            active_of(&room),
            matches!(c, Verdict::Wait { .. }),
            m.net
        );
        assert!(entered(&a));
        assert!(!entered(&b), "the same ticket lets one in");
        assert!(matches!(b, Verdict::Again(_)), "{b:?}");
        assert_eq!(active_of(&room), 1);
        assert!(matches!(c, Verdict::Wait { .. }));
    }

    /// The id forgotten (holder idle), the ticket again: only a free place.
    #[test]
    fn rv2_replay_after_forgotten_takes_only_free() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        assert!(entered(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            1121
        )));
        // Fill the other place with a newcomer kept alive.
        let mut keep = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.3.1"),
            &Tokens::default(),
            1121,
        ));
        // The ticket holder goes quiet; another newcomer takes its place once forgotten.
        let mut replays = 0;
        let mut over = 0;
        for now in (1130..=1600).step_by(10) {
            if let Verdict::In(Some(n)) = decide(
                &room,
                s,
                &keys,
                &bind("10.0.3.1"),
                &with(Some(keep.clone()), None),
                now,
            ) {
                keep = n.into_bytes();
            }
            let _ = decide(
                &room,
                s,
                &keys,
                &bind(&net4(now as usize)),
                &Tokens::default(),
                now,
            );
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind("10.0.9.1"),
                &with(None, Some(t.clone())),
                now,
            )) {
                replays += 1;
            }
            if active_of(&room) > 2 {
                over += 1;
            }
        }
        println!(
            "RV2-2 cap=2: replays that entered={replays}, samples over cap={over}, active={}",
            active_of(&room)
        );
        assert_eq!(replays, 0);
        assert_eq!(over, 0);
        assert_eq!(over, 0);
    }

    /// A key rotation changes the id a ticket enters under.
    #[test]
    fn rv2_key_rotation_gives_a_ticket_a_second_place() {
        let room = Room::new(1000);
        let one: [&dyn Signer; 1] = [&A];
        let both: [&dyn Signer; 2] = [&B, &A];
        let s = settings(3);
        for ip in ["10.0.1.1", "10.0.2.1", "10.0.3.1"] {
            let _ = admit_of(&decide(&room, s, &one, &bind(ip), &Tokens::default(), 1000));
        }
        let t = ticket_of(&decide(
            &room,
            s,
            &one,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let now = 1000 + 601;
        assert!(entered(&decide(
            &room,
            s,
            &one,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            now
        )));
        let again = decide(
            &room,
            s,
            &both,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            now,
        );
        let a3 = decide(
            &room,
            s,
            &both,
            &bind("10.0.9.1"),
            &with(None, Some(t.clone())),
            now,
        );
        println!(
            "RV2-3 after rotation: same ticket entered again={}, third={}, active={}",
            entered(&again),
            entered(&a3),
            active_of(&room)
        );
        assert!(!entered(&again) && !entered(&a3));
    }

    /// Re-presenting a ticket already in is counted as `entered` each time.
    #[test]
    fn rv2_replay_counts_as_entered_each_time() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let n = (0..50)
            .filter(|_| {
                entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("10.0.9.1"),
                    &with(None, Some(t.clone())),
                    1601,
                ))
            })
            .count();
        println!(
            "RV2-4 one person, `entered` verdicts={n}, active={}",
            active_of(&room)
        );
        assert_eq!(n, 1);
    }

    // ---- round 2: starvation of released tickets that missed the grace ----

    /// Sustained queue, one person (earliest ticket) polls 100 s late: the
    /// reservation lapsed; how long until in, and what ahead says.
    #[test]
    fn rv2_late_poller_starves_under_sustained_queue() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let v = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.9.1"),
            &Tokens::default(),
            1001,
        ));
        let mut q: Vec<(usize, i64, Vec<u8>)> = Vec::new();
        let mut later_in = 0;
        let mut v_in = None;
        let mut v_ahead = Vec::new();
        for now in 1002..=2800i64 {
            if now % 3 == 0 {
                let i = q.len();
                if let Verdict::Wait { ticket, .. } =
                    decide(&room, s, &keys, &bind(&net4(i)), &Tokens::default(), now)
                {
                    q.push((i, now, ticket.into_bytes()));
                }
            }
            for (i, iat, t) in q.iter_mut() {
                if *iat != 0
                    && (now - *iat) % 5 == 0
                    && entered(&decide(
                        &room,
                        s,
                        &keys,
                        &bind(&net4(*i)),
                        &with(None, Some(t.clone())),
                        now,
                    ))
                {
                    *iat = 0;
                    later_in += 1;
                }
            }
            if v_in.is_none() && now >= 1100 && now % 5 == 0 {
                match decide(
                    &room,
                    s,
                    &keys,
                    &bind("10.0.9.1"),
                    &with(None, Some(v.clone())),
                    now,
                ) {
                    Verdict::Entered(..) => v_in = Some(now),
                    Verdict::Wait { ahead, .. } => v_ahead.push(ahead),
                    _ => {}
                }
            }
        }
        let (w, r, res) = wm(&room);
        println!("RV2-5 earliest ticket (1001) polled from 1100: in at {v_in:?}; later tickets let in meanwhile={later_in}; ahead shown min={:?} max={:?}; watermark={w} released_next={r} reserved={res}", v_ahead.iter().min(), v_ahead.iter().max());
        // Late to its turn, it takes the next place that frees.
        assert!(v_in.is_some_and(|t| t <= 1130), "{v_in:?}");
    }

    /// Tickets from replica A whose polls land on random replicas, all
    /// three with queues of their own.
    #[test]
    fn rv2_ticket_of_another_replica_starves() {
        for sticky in [true, false] {
            let rooms = [Room::new(1000), Room::new(1000), Room::new(1000)];
            let keys: [&dyn Signer; 1] = [&A];
            let s = Settings {
                active: 2,
                idle: 60,
            };
            for r in &rooms {
                for ip in ["10.0.1.1", "10.0.2.1"] {
                    let _ = admit_of(&decide(r, s, &keys, &bind(ip), &Tokens::default(), 1000));
                }
            }
            let mut vs: Vec<_> = (0..20)
                .map(|k| {
                    ticket_of(&decide(
                        &rooms[0],
                        s,
                        &keys,
                        &bind(&format!("10.50.{k}.1")),
                        &Tokens::default(),
                        1001 + k as i64,
                    ))
                })
                .collect();
            let mut v_in: Vec<Option<i64>> = vec![None; 20];
            let mut qs: Vec<Vec<(usize, i64, Vec<u8>)>> = vec![Vec::new(), Vec::new(), Vec::new()];
            let mut rng: u64 = 12345;
            let mut next = |n: u64| {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (rng >> 33) % n
            };
            for now in 1021..=2800i64 {
                for (r, q) in qs.iter_mut().enumerate() {
                    if now % 3 == 0 {
                        let i = 2000 * (r + 1) + q.len();
                        if let Verdict::Wait { ticket, .. } = decide(
                            &rooms[r],
                            s,
                            &keys,
                            &bind(&net4(i)),
                            &Tokens::default(),
                            now,
                        ) {
                            q.push((i, now, ticket.into_bytes()));
                        }
                    }
                    for (i, iat, t) in q.iter_mut() {
                        if *iat != 0
                            && (now - *iat) % 5 == 0
                            && entered(&decide(
                                &rooms[r],
                                s,
                                &keys,
                                &bind(&net4(*i)),
                                &with(None, Some(t.clone())),
                                now,
                            ))
                        {
                            *iat = 0;
                        }
                    }
                }
                if now % 5 == 0 {
                    for k in 0..20 {
                        if v_in[k].is_none() {
                            let r = if sticky { 0 } else { next(3) as usize };
                            // A browser keeps the ticket it is handed back.
                            match decide(
                                &rooms[r],
                                s,
                                &keys,
                                &bind(&format!("10.50.{k}.1")),
                                &with(None, Some(vs[k].clone())),
                                now,
                            ) {
                                Verdict::Entered(..) => v_in[k] = Some(now),
                                Verdict::Wait { ticket, .. } => vs[k] = ticket.into_bytes(),
                                _ => {}
                            }
                        }
                    }
                }
            }
            let n = v_in.iter().filter(|x| x.is_some()).count();
            println!("RV2-6 3 replicas each queued; 20 tickets of replica A, polls {}: entered by 2800 = {n}/20; {:?}", if sticky { "sticky to A" } else { "random replica" }, v_in);
            assert_eq!(n, 20, "sticky={sticky}");
        }
    }

    /// An attacker ticket of a crowded second, re-presented each time its id
    /// is forgotten, takes that second's places again.
    #[test]
    fn rv2_replay_retakes_places_of_a_crowded_second() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        let atk = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("198.51.100.1"),
            &Tokens::default(),
            1001,
        ));
        let crowd: Vec<_> = (0..10)
            .map(|i| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1001,
                ))
            })
            .collect();
        let mut later: Vec<(usize, i64, Vec<u8>)> = Vec::new();
        let mut crowd_in: Vec<Option<i64>> = vec![None; 10];
        let mut later_in: Vec<i64> = Vec::new();
        let mut atk_entries = 0;
        let mut atk_next = 1005i64;
        let mut atk_took_reserved = 0;
        for now in 1002..=3000i64 {
            if now % 4 == 0 {
                let i = 1000 + later.len();
                if let Verdict::Wait { ticket, .. } =
                    decide(&room, s, &keys, &bind(&net4(i)), &Tokens::default(), now)
                {
                    later.push((i, now, ticket.into_bytes()));
                }
            }
            if now == atk_next {
                let before = wm(&room).2;
                let v = decide(
                    &room,
                    s,
                    &keys,
                    &bind("198.51.100.1"),
                    &with(None, Some(atk.clone())),
                    now,
                );
                if entered(&v) {
                    atk_entries += 1;
                    if wm(&room).2 < before {
                        atk_took_reserved += 1;
                    }
                    atk_next = now + 70; // quiet past idle: forgotten
                } else {
                    atk_next = now + 5;
                }
            }
            if now % 5 == 0 {
                for (i, t) in crowd.iter().enumerate() {
                    if crowd_in[i].is_none()
                        && entered(&decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(i)),
                            &with(None, Some(t.clone())),
                            now,
                        ))
                    {
                        crowd_in[i] = Some(now);
                    }
                }
                for (i, iat, t) in later.iter_mut() {
                    if *iat != 0
                        && entered(&decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(*i)),
                            &with(None, Some(t.clone())),
                            now,
                        ))
                    {
                        *iat = 0;
                        later_in.push(now);
                    }
                }
            }
        }
        let first_later = later_in.first().copied();
        let starved = crowd_in
            .iter()
            .filter(|c| c.is_none_or(|t| first_later.is_some_and(|l| t > l)))
            .count();
        println!("RV2-7 attacker re-entries={atk_entries} (of them on a place held for 1001: {atk_took_reserved}); crowd in={crowd_in:?}; first later-second entry {first_later:?}; crowd members let in after a later second or never={starved}");
        assert_eq!(starved, 0, "the crowded second goes in before later ones");
    }

    // ---- round 2: H-2 variants ----

    /// Many networks take one ticket each in one second and never poll.
    #[test]
    fn rv2_ghost_second_freezes_the_queue() {
        for ghosts in [0usize, 200, 1800] {
            let room = Room::new(1000);
            let keys: [&dyn Signer; 1] = [&A];
            let s = Settings {
                active: 10,
                idle: 60,
            };
            for i in 0..10 {
                let _ = admit_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&format!("10.1.{i}.1")),
                    &Tokens::default(),
                    1000,
                ));
            }
            for i in 0..ghosts {
                let _ = ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&net6(i)),
                    &Tokens::default(),
                    1001,
                ));
            }
            let l = ticket_of(&decide(
                &room,
                s,
                &keys,
                &bind("192.0.2.1"),
                &Tokens::default(),
                1002,
            ));
            let mut l_in = None;
            let mut empty_since = None;
            for now in (1005..=6000i64).step_by(5) {
                if empty_since.is_none() && active_of(&room) == 0 {
                    empty_since = Some(now);
                }
                if entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind("192.0.2.1"),
                    &with(None, Some(l.clone())),
                    now,
                )) {
                    l_in = Some(now);
                    break;
                }
            }
            println!("RV2-8 cap=10: ghosts in second 1001={ghosts}: room empty from {empty_since:?}; next ticket (1002) in at {l_in:?} (wait {:?} s)", l_in.map(|t| t - 1002));
            assert!(
                l_in.is_some_and(|t| t - 1002 <= 120),
                "ghosts={ghosts}: {l_in:?}"
            );
        }
    }

    /// Sustained: ghost tickets at 1 rps per network, people arriving and
    /// leaving. What happens to the people.
    fn rv_sustained(
        cap: u32,
        ghost_nets: usize,
        arrive_every: i64,
        stay: i64,
        horizon: i64,
    ) -> (usize, usize, f64, f64, usize) {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: cap,
            idle: 60,
        };
        // (net, iat, ticket or admission, state 0 wait 1 in 2 gone, entered at)
        struct P {
            net: usize,
            iat: i64,
            tok: Vec<u8>,
            state: u8,
            at: i64,
        }
        let mut people: Vec<P> = Vec::new();
        let mut waits = Vec::new();
        let mut occ = 0f64;
        let mut samples = 0f64;
        for now in 1000..1000 + horizon {
            for g in 0..ghost_nets {
                let _ = decide(
                    &room,
                    s,
                    &keys,
                    &bind(&format!("198.{}.{}.1", 51 + g / 256, g % 256)),
                    &Tokens::default(),
                    now,
                );
            }
            if (now - 1000) % arrive_every == 0 {
                let net = people.len();
                match decide(&room, s, &keys, &bind(&net4(net)), &Tokens::default(), now) {
                    Verdict::Entered(t, _) => {
                        waits.push(0);
                        people.push(P {
                            net,
                            iat: now,
                            tok: t.into_bytes(),
                            state: 1,
                            at: now,
                        })
                    }
                    Verdict::Wait { ticket, .. } => people.push(P {
                        net,
                        iat: now,
                        tok: ticket.into_bytes(),
                        state: 0,
                        at: 0,
                    }),
                    _ => {}
                }
            }
            let mut inside = 0;
            for p in people.iter_mut() {
                match p.state {
                    0 if (now - p.iat) % 5 == 0 => {
                        if let Verdict::Entered(t, _) = decide(
                            &room,
                            s,
                            &keys,
                            &bind(&net4(p.net)),
                            &with(None, Some(p.tok.clone())),
                            now,
                        ) {
                            waits.push(now - p.iat);
                            p.tok = t.into_bytes();
                            p.state = 1;
                            p.at = now;
                        }
                    }
                    1 => {
                        if now - p.at >= stay {
                            p.state = 2;
                        } else {
                            inside += 1;
                            if (now - p.at) % 20 == 0 {
                                if let Verdict::In(Some(t)) = decide(
                                    &room,
                                    s,
                                    &keys,
                                    &bind(&net4(p.net)),
                                    &with(Some(p.tok.clone()), None),
                                    now,
                                ) {
                                    p.tok = t.into_bytes();
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if now - 1000 > horizon / 2 {
                occ += f64::from(inside);
                samples += 1.0;
            }
        }
        let waiting = people.iter().filter(|p| p.state == 0).count();
        let mean = if waits.is_empty() {
            0.0
        } else {
            waits.iter().sum::<i64>() as f64 / waits.len() as f64
        };
        (people.len(), waits.len(), mean, occ / samples, waiting)
    }

    #[test]
    fn rv2_ghosts_at_one_rps_per_network() {
        // Pairs: the same arrivals without ghosts, then with them.
        for [(cap, clean, every, stay), (_, ghosts, _, _)] in [
            [(10u32, 0usize, 15i64, 120i64), (10, 1, 15, 120)],
            [(100, 0, 2, 120), (100, 10, 2, 120)],
        ] {
            let mut admitted_by = [0usize; 2];
            for (k, g) in [clean, ghosts].into_iter().enumerate() {
                let (arrived, admitted, mean, occ, waiting) =
                    rv_sustained(cap, g, every, stay, 1800);
                println!("RV2-9 cap={cap} ghost networks@1rps={g}: people arrived={arrived} admitted={admitted} mean wait={mean:.0}s still waiting={waiting}; real occupancy (2nd half)={occ:.1}/{cap}");
                assert!(occ <= f64::from(cap), "occupancy over the number");
                admitted_by[k] = admitted;
            }
            // Ghost tickets take no places: about as many people get in as without them.
            assert!(
                admitted_by[1] * 100 >= admitted_by[0] * 95,
                "cap={cap}: {admitted_by:?}"
            );
        }
    }

    // ---- round 2: other ----

    /// Ids are forgotten after half to all of the idle time, admissions
    /// last all of it: two cohorts in at once.
    #[test]
    fn rv2_forgotten_early_lets_in_twice_the_room() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 10,
            idle: 300,
        };
        let _ = &room;
        let room2 = Room::new(1000);
        {
            room2.inner.lock().unwrap().active.turned_at = 1000;
        }
        let a: Vec<_> = (0..10)
            .map(|i| {
                admit_of(&decide(
                    &room2,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &Tokens::default(),
                    1149,
                ))
            })
            .collect();
        // The fixed room keeps ids at least the idle time (as long as an admission lasts); the
        // reviewer's round turned the table here by hand at half of it, the old behaviour.
        let at1300 = active_of(&room2);
        let mut b_in = 0;
        for i in 10..20 {
            if entered(&decide(
                &room2,
                s,
                &keys,
                &bind(&net4(i)),
                &Tokens::default(),
                1300,
            )) {
                b_in += 1;
            }
        }
        let mut a_back = 0;
        for (i, t) in a.iter().enumerate() {
            if matches!(
                decide(
                    &room2,
                    s,
                    &keys,
                    &bind(&net4(i)),
                    &with(Some(t.clone()), None),
                    1440
                ),
                Verdict::In(_)
            ) {
                a_back += 1;
            }
        }
        println!("RV2-10 cap=10 idle=300: active at 1300 (A idle 151 s, admissions valid to 1449) = {at1300}; B let in={b_in}; A back in={a_back}; active now={}", active_of(&room2));
        assert_eq!(
            b_in, 0,
            "no second cohort while the first one's admissions last"
        );
        assert_eq!(a_back, 10);
        assert!(active_of(&room2) <= 10);
        let _ = room;
    }

    /// The clock steps back more than the skew allowed.
    #[test]
    fn rv2_clock_steps_back() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 1,
            idle: 60,
        };
        // Free-flowing until 1500: watermark follows the clock.
        let x = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1500,
        ));
        let p = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1500,
        ));
        let (w0, _, _) = wm(&room);
        let back = 1500 - 60;
        let xv = decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &with(Some(x), None),
            back,
        );
        let pv = decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &with(None, Some(p)),
            back,
        );
        let q = decide(&room, s, &keys, &bind("10.0.4.1"), &Tokens::default(), back);
        println!("RV2-11 watermark={w0}; clock back 60 s: the one inside -> {}; the ticket of 1500 -> {}; newcomer -> {}; active={}",
            match xv { Verdict::In(_) => "in", Verdict::Entered(..) => "entered (as newcomer)", Verdict::Wait{..} => "WAIT (sent to queue)", _ => "?" },
            match pv { Verdict::Wait{..} => "wait (new ticket?)", Verdict::Entered(..) => "entered", _ => "?" },
            match q { Verdict::Wait{..} => "wait", Verdict::Entered(..) => "entered", _ => "?" }, active_of(&room));
    }

    /// Edges of the number: 1 and the largest share; per-request cost.
    #[test]
    fn rv2_edges_and_cost() {
        let keys: [&dyn Signer; 1] = [&A];
        let room = Room::new(1000);
        let s = Settings {
            active: 1,
            idle: MIN_IDLE,
        };
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1000,
        ));
        let mut first = None;
        for now in 1001..1200 {
            if entered(&decide(
                &room,
                s,
                &keys,
                &bind("10.0.2.1"),
                &with(None, Some(t.clone())),
                now,
            )) {
                first = Some(now);
                break;
            }
        }
        println!("RV2-12 cap=1 idle=60: ticket of 1000 in at {first:?} (forget in 30..60 s)");
        // Large share: a room of MAX_ACTIVE with a full hour of slots; one poll's cost.
        let big = Room::new(1000);
        let sb = Settings {
            active: 1,
            idle: 3600,
        };
        let _ = admit_of(&decide(
            &big,
            sb,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        for sec in 1001..4600i64 {
            let _ = decide(
                &big,
                sb,
                &keys,
                &bind(&net4(sec as usize % 60000)),
                &Tokens::default(),
                sec,
            );
        }
        let tl = ticket_of(&decide(
            &big,
            sb,
            &keys,
            &bind("192.0.2.250"),
            &Tokens::default(),
            4600,
        ));
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = decide(
                &big,
                sb,
                &keys,
                &bind("192.0.2.250"),
                &with(None, Some(tl.clone())),
                4600,
            );
        }
        println!(
            "RV2-12 a poll behind 3600 busy seconds (debug build): {:?} per decision",
            start.elapsed() / 1000
        );
        assert!(
            Settings::parse("0 300").is_err()
                && Settings::parse(&format!("{} 300", MAX_ACTIVE)).is_ok()
        );
    }

    /// Clients of one /24 arriving in the same second hold one ticket, and
    /// now one id: all of them in for one place.
    #[test]
    fn rv2_one_network_one_second_many_clients_one_place() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = Settings {
            active: 2,
            idle: 60,
        };
        for ip in ["10.0.1.1", "10.0.2.1"] {
            let _ = admit_of(&decide(
                &room,
                s,
                &keys,
                &bind(ip),
                &Tokens::default(),
                1000,
            ));
        }
        // 50 phones behind one carrier NAT /24, all at 1001.
        let ts: Vec<_> = (1..=50)
            .map(|h| {
                ticket_of(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&format!("100.64.7.{h}")),
                    &Tokens::default(),
                    1001,
                ))
            })
            .collect();
        let distinct: HashSet<_> = ts.iter().cloned().collect();
        let n = ts
            .iter()
            .enumerate()
            .filter(|(h, t)| {
                entered(&decide(
                    &room,
                    s,
                    &keys,
                    &bind(&format!("100.64.7.{}", h + 1)),
                    &with(None, Some((*t).clone())),
                    1121,
                ))
            })
            .count();
        let other = entered(&decide(
            &room,
            s,
            &keys,
            &bind("192.0.2.99"),
            &Tokens::default(),
            1121,
        ));
        println!("RV2-13 50 clients, one /24, one second: distinct tickets={}, entered={n}, active={} (cap=2); a newcomer still let in={other}", distinct.len(), active_of(&room));
        assert_eq!(distinct.len(), 1);
        assert_eq!(n, 1);
        assert!(other);
    }

    /// Other spellings of one ticket, which would give other ids.
    #[test]
    fn rv2_ticket_spellings() {
        let room = Room::new(1000);
        let keys: [&dyn Signer; 1] = [&A];
        let s = settings(1);
        let _ = admit_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.1.1"),
            &Tokens::default(),
            1000,
        ));
        let t = String::from_utf8(ticket_of(&decide(
            &room,
            s,
            &keys,
            &bind("10.0.2.1"),
            &Tokens::default(),
            1001,
        )))
        .unwrap();
        let b = bind("10.0.2.1");
        let mut ok = 0;
        let last = t.chars().last().unwrap();
        let alt_last = ALPHABET
            .iter()
            .map(|&c| c as char)
            .find(|&c| c != last)
            .unwrap();
        let variants = vec![
            format!("{t}."),
            format!(".{t}"),
            format!(" {t}"),
            format!("{t}="),
            format!("\"{t}\""),
            t.to_uppercase(),
            t.replacen("q1.", "Q1.", 1),
            format!("{}{}", &t[..t.len() - 1], alt_last),
            t.replace('-', "+").replace('_', "/"),
        ];
        for v in &variants {
            if verify(Kind::Queue, v.as_bytes(), &keys, &b, 1100, TICKET_LIFETIME).is_some()
                && v != &t
            {
                ok += 1;
                println!("RV2-14 accepted variant: {v}");
            }
        }
        println!(
            "RV2-14 alternate spellings accepted: {ok}/{}",
            variants.len()
        );
        assert_eq!(ok, 0);
    }
}
