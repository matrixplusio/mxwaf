//! The Envoy side: turns the proxy's callbacks into [`Flow`] calls and the
//! answers back into what the proxy should do.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use envoy_proxy_dynamic_modules_rust_sdk::*;
use mxwaf_engine::{Action, Cause, Decision, Request, Response};

use crate::block_page::Answer;
use crate::config::{OnEngineError, RoutePolicy, Shared, SignalLog};
use crate::flow::{Flow, Phase, Step, Turn};

/// What a blocked client is told. Deliberately says nothing about why.
const BLOCK_BODY: &[u8] = b"Request blocked.\n";
/// What a client held back by a rate rule is told.
const LIMIT_BODY: &[u8] = b"Too many requests.\n";
const BUSY_BODY: &[u8] = b"The service is busy; try again shortly.\n";
/// How soon a client turned away for want of a place may come back.
const BUSY_RETRY_AFTER: &[u8] = b"1";
/// The bulkhead's 408, for a body that came too slowly.
const SLOW_BODY: &[u8] = b"The request body arrived too slowly; try again.\n";
/// Dynamic metadata namespace, for access logs.
const NAMESPACE: &str = "mxwaf";
/// Rule ids written to one log line or metadata value.
const MAX_LISTED_SIGNALS: usize = 32;
/// Bytes of a message or of matched data written to one log field.
const MAX_QUOTED_BYTES: usize = 512;

/// `mxwaf_behavior` labels for what loading a configuration did: bans and
/// demands for a pass a `behavior_release` lifted, and entries skipped as
/// dated ahead of the clock.
pub(crate) const BEHAVIOR_RELEASED: &str = "behavior-released";
pub(crate) const BEHAVIOR_RELEASE_FUTURE: &str = "behavior-release-future";

#[derive(Clone, Copy)]
pub(crate) struct Counters {
    /// By `phase` and `outcome`.
    pub(crate) decisions: EnvoyCounterVecId,
    /// By `reason`: what passed unread or was refused unasked.
    pub(crate) uninspected: EnvoyCounterVecId,
    /// By `reason`: what the module's own capacity guards did that is neither
    /// a pass nor a refusal (a body sent on to the bulkhead rather than
    /// collected first, a timer missing).
    pub(crate) capacity: EnvoyCounterVecId,
    /// By `signal`: what the behaviour layer said about a source. A banned
    /// source refused unread is counted under `uninspected` instead.
    pub(crate) behavior: EnvoyCounterVecId,
    /// By `type` and `reason`: events, log lines and traffic messages that
    /// were not written.
    pub(crate) events_dropped: EnvoyCounterVecId,
    /// By `result`: what the passes of a source that needs one came to.
    pub(crate) challenge: EnvoyCounterVecId,
    /// By `result`: what the waiting room said (`in`, `entered`, `waiting`,
    /// `unavailable`).
    pub(crate) waiting_room: EnvoyCounterVecId,
    /// Requests of routes past `traffic_routes_max`, counted under the
    /// gateway's own.
    pub(crate) traffic_folded: EnvoyCounterId,
}

/// The `type` of `mxwaf_events_dropped` for a security event, and for a log
/// line.
const DROPPED_EVENT: &str = "event";
const DROPPED_LOG: &str = "log";

/// Signals that say a request passed for want of a judgment: counted under
/// `mxwaf_uninspected`, and as `unjudged` by the traffic statistics. Also
/// ordered first in an event's signals (see `events::shaped`), so the trace
/// of a fail-open survives the truncation that fits an event to a datagram.
pub(crate) const UNJUDGED_SIGNALS: &[&str] = &[
    "body-truncated",
    "body-not-parsed",
    "body-malformed",
    "body-encoded",
    "context-unavailable",
    "context-refused",
    "context-not-checked",
    "semantic-value-truncated",
    "semantic-held-back",
    "context-held-back",
    "semantic-nodes-left-out",
    "semantic-findings-left-out",
    "raw-scan-truncated",
    "raw-scan-partial",
    "budget-exhausted",
    "budget-memory",
    "semantic-decoding-incomplete",
    "too-many-arguments",
    "context-unchecked",
    "body-read-as-form",
    "body-read-as-json",
    "rule-engine-off",
    "behavior-no-source",
    "behavior-table-full",
    "behavior-ban-list-full",
    "behavior-challenge-list-full",
    "behavior-route-ban-list-full",
    "behavior-route-challenge-list-full",
    // These the control plane's pass list (`event.go` `passSignals`) had and
    // this did not: a pass reason the module leaves off this list is neither
    // counted nor ordered ahead of the truncation, so the control plane never
    // sees it. The Go test `TestPassSignalsPromoted` holds the two in step.
    "context-incomplete",
    "context-not-run",
    "semantic-not-run",
    "response-body-truncated",
    "behavior-challenge-unavailable",
    "behavior-challenge-skipped",
    "behavior-rate-table-full",
];

/// Reasons the traffic statistics do not count as unjudged: the route's or
/// the format's choice, not a judgment missing. Unlike `chosen_pass`, which
/// says which passes are written as events only with `event_clean`, this
/// holds `tunnel`: an upgrade is a choice, yet each is still written.
const CHOSEN_REASONS: &[&str] = &[
    "route-off",
    "default-route-policy",
    "response-body-off",
    "response-body-type",
    "response-body-encoded",
    "grpc-headers-only",
    "tunnel",
];

/// Counted on every request of a route that is off.
const ROUTE_OFF: &str = "route-off";

thread_local! {
    /// `route-off` counts not yet handed to the proxy, and the second they
    /// were last handed over in: a labelled counter costs the proxy a look-up
    /// in its shared symbol table on each add, too much for every request of
    /// a route the module only counts on. Per worker, so that no two share a
    /// line; at most a second late, and lost only with the process.
    static ROUTE_OFF_HELD: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// How many `route-off` to add now: none, or all held this second and before.
fn route_off_due() -> u64 {
    let now = crate::bulkhead::second();
    ROUTE_OFF_HELD.with(|held| {
        let (count, at) = held.get();
        if now > at {
            held.set((0, now));
            count + 1
        } else {
            held.set((count + 1, at));
            0
        }
    })
}

pub(crate) struct FilterConfig {
    pub(crate) shared: Arc<Shared>,
    pub(crate) counters: Counters,
}

impl<EHF: EnvoyHttpFilter> HttpFilterConfig<EHF> for FilterConfig {
    fn new_http_filter(&self, _envoy: &mut EHF) -> Box<dyn HttpFilter<EHF>> {
        // Panics in the engine are caught by the filter itself, so that the
        // route's `on_engine_error` decides. One anywhere else in the filter
        // is caught by the SDK's wrapper, which answers 500 and lets nothing
        // more through on that stream: the SDK's bare boundary would only
        // stop the callback, and the next one could release what was held.
        Box::new(CatchUnwind::new(Filter::new(
            Arc::clone(&self.shared),
            self.counters,
        )))
    }
}

/// The request as events describe it.
#[derive(Default)]
struct Seen {
    request_id: String,
    client: Option<IpAddr>,
    method: Vec<u8>,
    host: Vec<u8>,
    path: Vec<u8>,
}

/// Whether the engine has failed on this stream, and what was done.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failed {
    No,
    /// The route allows: the rest of the stream passes uninspected, under
    /// the body limit.
    Allowing,
    /// No backend: the proxy answers the request itself, and nothing more of
    /// it is needed.
    Unrouted,
    /// The route denies: the client was answered 500.
    Denied,
}

struct Filter {
    /// Made on the request headers, once the route is known.
    flow: Option<Flow>,
    shared: Arc<Shared>,
    counters: Counters,
    failed: Failed,
    on_engine_error: OnEngineError,
    /// The policy the request is handled under, for the configuration
    /// version and route its events and logs name: held, not copied, as
    /// most requests on a route that is off write neither.
    policy: Option<Arc<RoutePolicy>>,
    /// What events say about the request, taken from its headers.
    seen: Seen,
    /// The route's hard limit, kept here too so that it holds after the
    /// engine has failed and the flow is no longer entered.
    max_body_bytes: Option<usize>,
    request_bytes: usize,
    /// How a refusal on this stream is answered, from the request headers.
    answer: Answer,
    /// Whether `answer` and `seen` have been read from the request headers.
    /// A route that is off reads them only when something will use them.
    looked: bool,
    /// The route is off: past the request headers only the body limit is
    /// kept, and nothing of the request or response is copied.
    off: bool,
    /// What the traffic statistics will count of this request, when they
    /// are on.
    traffic: Option<Box<crate::traffic::Sample>>,
    /// The stream's buffer limit before it was raised to hold a body for
    /// inspection, to go back to once the proxy has passed that body on:
    /// a raised limit would let the proxy read ahead that far on a slow
    /// backend, outside the memory the module counts.
    lowered_limit: Option<u64>,
    /// The request is decided and the limit is to go back, at the next
    /// callback that finds the proxy's request buffer empty.
    restore_limit: bool,
    /// This request's place in its backend's bulkhead, while its body is
    /// still arriving; given back by dropping it (bulkhead.rs).
    slot: Option<crate::bulkhead::Slot>,
    /// The request holding `slot` asks for a tunnel (an upgrade, `CONNECT`):
    /// its place goes back when the backend answers, whatever it answers.
    tunnel: bool,
    /// The 503 about to be sent is the bulkhead's, for want of a place: a
    /// capacity answer, not a block.
    busy: bool,
    /// A small body on a route with the WAF off, collected here before the
    /// request goes on: a slow one then holds no backend connection. Its
    /// declared length is counted in a pool of its own while it is collected
    /// (prebuffer_pool), apart from the WAF's.
    prebuffer: bool,
    reserved: Option<Reserved>,
    /// Where the client stands in the strike tables of the request's
    /// backend, once its headers are read.
    located: Option<crate::bulkhead::Located>,
    /// A body held for inspection that will go on later: the route and
    /// client to take its place with then, while `slot` only watches it.
    pending: Option<(Arc<RoutePolicy>, Option<IpAddr>)>,
    /// An admission to hand back with the response: token, over HTTPS,
    /// lifetime, and whether the client speaks the header protocol.
    room_out: Option<(String, bool, u32, bool, bool)>,
}

/// What the waiting room needs of a request, taken before the request goes
/// to the flow.
struct RoomAsk {
    tokens: crate::waiting_room::Tokens,
    uri: Vec<u8>,
    host: Vec<u8>,
    client: Option<IpAddr>,
    navigation: bool,
    https: bool,
    /// Came with a token in a header: answered in headers too.
    native: bool,
}

/// Bytes of a body being collected, counted against a pool of their own
/// (`prebuffer_take`) until dropped.
pub(crate) struct Reserved {
    gauge: Arc<std::sync::atomic::AtomicUsize>,
    bytes: usize,
    /// The same bytes in the network's share of the pool, given back with
    /// them.
    _network: Option<crate::bulkhead::NetworkHold>,
}

impl Reserved {
    /// Counts `bytes` if they fit under the ceiling; none if they do not.
    pub(crate) fn take(
        gauge: &Arc<std::sync::atomic::AtomicUsize>,
        max: usize,
        bytes: usize,
    ) -> Option<Reserved> {
        use std::sync::atomic::Ordering;
        gauge
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                n.checked_add(bytes).filter(|&total| total <= max)
            })
            .ok()?;
        Some(Reserved {
            gauge: Arc::clone(gauge),
            bytes,
            _network: None,
        })
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let bytes = self.bytes;
        let _ = self
            .gauge
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(bytes))
            });
    }
}

/// The pool bodies collected first count in: a quarter of the WAF's own
/// request-body ceiling, on top of it and apart from it. Counted by the
/// length a request declares, which costs a client nothing to claim: in the
/// WAF's gauge, streams that send nothing could fill it and let every held
/// body on every route through uninspected. Full, a body takes its place in
/// the bulkhead instead.
fn prebuffer_pool() -> &'static Arc<std::sync::atomic::AtomicUsize> {
    static POOL: std::sync::OnceLock<Arc<std::sync::atomic::AtomicUsize>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
}

/// Why a body is not collected first: it goes on to the bulkhead instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotPrebuffered {
    /// The pool is full: counted, an event (gated) told.
    PoolFull,
    /// The network's share of the pool is used (or its bucket another's).
    Network,
    /// The network was cut lately, and the pool is under siege.
    Struck,
}

/// Takes `bytes` of the pool of bodies collected first, and of the share of
/// it `client`'s network may hold (`bulkhead::collect`). The place it is
/// found at in the strike tables comes back for its watch
/// (`bulkhead::Slot::collect`); none without a client address.
pub(crate) fn prebuffer_take(
    shared: &Shared,
    share: &crate::bulkhead::Share,
    client: Option<IpAddr>,
    bytes: usize,
) -> Result<(Reserved, Option<crate::bulkhead::Located>), NotPrebuffered> {
    use std::sync::atomic::Ordering;
    let max = shared.max_buffered_bytes / 4;
    let used = prebuffer_pool().load(Ordering::Acquire);
    let mut reserved =
        Reserved::take(prebuffer_pool(), max, bytes).ok_or(NotPrebuffered::PoolFull)?;
    // A stream with no address counts as one network: it follows the pool's
    // pressure and holds no more than a network's share, as any other.
    let client = client.unwrap_or(crate::bulkhead::NO_ADDRESS);
    // The pool's bytes go back if the network's share refuses.
    let (at, hold) =
        crate::bulkhead::collect(share, client, bytes, used, max, PREBUFFER_BYTES as usize)
            .map_err(|why| match why {
                crate::bulkhead::NotCollected::Network => NotPrebuffered::Network,
                crate::bulkhead::NotCollected::Struck => NotPrebuffered::Struck,
            })?;
    reserved._network = Some(hold);
    Ok((reserved, Some(at)))
}

/// The pool of bodies collected first and its size, for a watch's pace.
fn prebuffer_gauge(shared: &Shared) -> (Arc<std::sync::atomic::AtomicUsize>, usize) {
    (Arc::clone(prebuffer_pool()), shared.max_buffered_bytes / 4)
}

/// Bodies of at most this many bytes (`content-length`) on a route with the
/// WAF off are collected before the request goes on to a backend held to a
/// share: the proxy's own buffer for such a route (32 KiB) holds them.
const PREBUFFER_BYTES: u64 = 32 * 1024;

/// The pool of bodies collected first was full: the body went to the
/// bulkhead instead.
const POOL_FULL: &str = "prebuffer-pool-full";

/// The bulkhead's timer thread did not start: a place armed is counted, as
/// its pace is never checked.
const TIMER_DOWN: &str = "bulkhead-timer-down";

/// The gRPC status Envoy itself maps an HTTP status to (`httpToGrpcStatus`
/// in `source/common/grpc/status.cc`).
fn grpc_status(status: u16) -> &'static [u8] {
    match status {
        400 => b"13",
        401 => b"16",
        403 => b"7",
        404 => b"12",
        429 | 502 | 503 | 504 => b"14",
        _ => b"2",
    }
}

/// Passes set by the route or the format, on every request of that kind: no
/// judgment missing. The counter has them, and they must not crowd blocks out
/// of the queue, so they are written as events only with `event_clean`.
///
/// `tunnel` is not one of them: what follows an upgrade goes on uninspected
/// for as long as the connection lasts, so every tunnel opened is an event,
/// one per upgraded request.
fn chosen_pass(reason: &str) -> bool {
    matches!(
        reason,
        "route-off"
            | "default-route-policy"
            | "response-body-off"
            | "response-body-type"
            | "response-body-encoded"
            | "grpc-headers-only"
    )
}

/// The headers of a rate rule's 429 and of the bulkhead's 503. `grpc-status` 8 (RESOURCE_EXHAUSTED)
/// rather than the 14 Envoy maps 429 to: clients retry 14 on their own, into
/// the storm the limit is there to stop.
fn limit_headers(retry_after: &[u8]) -> [(&'static str, &[u8]); 4] {
    [
        ("content-type", b"text/plain; charset=utf-8"),
        ("cache-control", b"no-store"),
        ("retry-after", retry_after),
        ("grpc-status", b"8"),
    ]
}

/// The client's address as Envoy has it (past trusted proxies).
fn client_of<EHF: EnvoyHttpFilter>(envoy: &EHF) -> Option<IpAddr> {
    envoy
        .get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::SourceAddress)
        .and_then(|value| source_address(value.as_slice()))
}

fn source_address(text: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(text).ok()?;
    text.parse::<SocketAddr>()
        .map(|address| address.ip())
        .or_else(|_| text.parse::<IpAddr>())
        .ok()
}

/// The route's bulkhead line for the backend the route picked for this
/// request (weighted routes included: picked when the route was, and the one
/// the router uses), if the backend is held to a share.
fn held_share<'a, EHF: EnvoyHttpFilter>(
    envoy: &EHF,
    route: &'a RoutePolicy,
) -> Option<&'a crate::bulkhead::Share> {
    if route.bulkhead.is_empty() {
        return None;
    }
    let cluster = envoy.get_cluster_name()?;
    route
        .bulkhead
        .iter()
        .find(|share| share.cluster.as_bytes() == cluster.as_slice())
}

/// The length of a request body of at most [`PREBUFFER_BYTES`]. One without
/// a length (chunked) is not collected: its size is not known beforehand.
fn small_body<EHF: EnvoyHttpFilter>(envoy: &EHF) -> Option<u64> {
    envoy
        .get_request_header_value("content-length")
        .and_then(|v| {
            std::str::from_utf8(v.as_slice())
                .ok()
                .and_then(|t| t.trim().parse::<u64>().ok())
        })
        .filter(|&n| n <= PREBUFFER_BYTES)
}

/// Whether the request asks for a tunnel, judged as flow.rs's
/// `asks_for_tunnel` does: `CONNECT` (HTTP/2's extended one included), or an
/// upgrade, with no body of its own declared. Read here as well because a
/// route with the WAF off has no flow.
fn asks_for_tunnel<EHF: EnvoyHttpFilter>(envoy: &EHF) -> bool {
    let (mut connect, mut upgrade, mut connection, mut body) = (false, false, false, false);
    for (name, value) in envoy.get_request_headers() {
        let (name, value) = (name.as_slice(), value.as_slice());
        match name {
            b":method" => connect = value == b"CONNECT",
            b"upgrade" => upgrade |= !value.is_empty(),
            b"connection" => {
                connection |= value
                    .split(|&b| b == b',')
                    .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
            }
            b"transfer-encoding" => body = true,
            b"content-length" => body |= value.trim_ascii().iter().any(|&b| b != b'0'),
            _ => {}
        }
    }
    !body && (connect || (upgrade && connection))
}

fn read_request<EHF: EnvoyHttpFilter>(envoy: &EHF) -> Request {
    let mut request = Request::default();
    let mut authority = None;
    for (name, value) in envoy.get_request_headers() {
        let (name, value) = (name.as_slice(), value.as_slice());
        match name {
            b":method" => request.method = value.to_vec(),
            b":path" => request.uri = value.to_vec(),
            b":authority" => authority = Some(value.to_vec()),
            // Other pseudo-headers are the proxy's bookkeeping.
            _ if name.first() == Some(&b':') => {}
            _ => request.headers.push((name.to_vec(), value.to_vec())),
        }
    }
    if let Some(authority) = authority {
        if request.uri.is_empty() {
            // `CONNECT` has no path; its target is the authority.
            request.uri.clone_from(&authority);
        }
        // The proxy keeps the host as `:authority` and routes on it; rules
        // look for `Host`. Whatever else calls itself `Host` is not what the
        // backend will be sent.
        request
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(b"host"));
        request.headers.insert(0, (b"host".to_vec(), authority));
    }
    // Left empty when the proxy does not say: rules that check the protocol
    // then report it, which is better than inspecting under a guess.
    request.protocol = envoy
        .get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::RequestProtocol)
        .map(|value| value.as_slice().to_vec())
        .unwrap_or_default();
    request.remote_addr = envoy
        .get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::SourceAddress)
        .and_then(|value| source_address(value.as_slice()));
    request
}

fn read_response<EHF: EnvoyHttpFilter>(envoy: &EHF) -> Response {
    let mut response = Response::default();
    for (name, value) in envoy.get_response_headers() {
        let (name, value) = (name.as_slice(), value.as_slice());
        match name {
            b":status" => {
                response.status = std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .unwrap_or_default();
            }
            _ if name.first() == Some(&b':') => {}
            _ => response.headers.push((name.to_vec(), value.to_vec())),
        }
    }
    response.protocol = envoy
        .get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::RequestProtocol)
        .map(|value| value.as_slice().to_vec())
        .unwrap_or_default();
    response
}

fn cause(cause: Option<&Cause>) -> String {
    match cause {
        None => "none".to_string(),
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

/// Request bytes made safe inside a quoted log field: anything that could end
/// the field or the line, or is not printable ASCII, is written as `\xHH`.
fn quoted(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes.iter().take(MAX_QUOTED_BYTES) {
        if matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    if bytes.len() > MAX_QUOTED_BYTES {
        out.push_str("...");
    }
    out
}

/// The request id as the proxy set it, reduced to what is safe in a log
/// line: a client may be allowed to supply its own.
fn request_id<EHF: EnvoyHttpFilter>(envoy: &EHF) -> String {
    envoy
        .get_request_header_value("x-request-id")
        .map(|value| {
            value
                .as_slice()
                .iter()
                .filter(|b| b.is_ascii_alphanumeric() || **b == b'-')
                .take(64)
                .map(|&b| char::from(b))
                .collect()
        })
        .unwrap_or_default()
}

impl Filter {
    fn new(shared: Arc<Shared>, counters: Counters) -> Self {
        Self {
            flow: None,
            shared,
            counters,
            failed: Failed::No,
            on_engine_error: OnEngineError::Allow,
            policy: None,
            seen: Seen::default(),
            max_body_bytes: None,
            request_bytes: 0,
            answer: Answer::Plain,
            looked: false,
            off: false,
            traffic: None,
            lowered_limit: None,
            restore_limit: false,
            slot: None,
            tunnel: false,
            busy: false,
            prebuffer: false,
            located: None,
            reserved: None,
            pending: None,
            room_out: None,
        }
    }

    /// Takes the waiting room's tokens off the request, here and in the
    /// proxy, so that the backend never sees them. Fails when the proxy
    /// would not remove one.
    fn room_take<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        request: &mut Request,
    ) -> Result<RoomAsk, ()> {
        let taken = crate::waiting_room::take(&mut request.headers);
        let mut done = true;
        for name in &taken.headers {
            done &= envoy.remove_request_header(name);
        }
        match &taken.cookie {
            Some(Some(cookie)) => {
                done &= envoy.remove_request_header("cookie");
                done &= envoy.set_request_header("cookie", cookie);
            }
            Some(None) => done &= envoy.remove_request_header("cookie"),
            None => {}
        }
        if !done {
            return Err(());
        }
        let host = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(b"host"))
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let https = envoy
            .get_request_header_value(":scheme")
            .is_some_and(|scheme| scheme.as_slice().eq_ignore_ascii_case(b"https"));
        Ok(RoomAsk {
            native: !taken.headers.is_empty(),
            tokens: taken.tokens,
            navigation: crate::challenge::is_navigation(&request.method, &request.headers),
            uri: request.uri.clone(),
            host,
            client: request.remote_addr,
            https,
        })
    }

    /// The waiting room's turn, after bans, challenges and rate limits.
    /// Returns `false` when the request was answered here.
    fn room_turn<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        settings: crate::waiting_room::Settings,
        held: Option<std::sync::Arc<crate::waiting_room::RoomSlot>>,
        ask: RoomAsk,
    ) -> bool {
        use crate::waiting_room::{self as room, Verdict};
        if room::is_reserved(&ask.uri) || crate::challenge::is_reserved(&ask.uri) {
            // Its own page and the challenge's: never queued, or they loop.
            return true;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let route = format!("{}/{}", self.route_namespace(), self.route_name());
        let verdict = match (&self.shared.challenge, ask.client) {
            (None, _) => Verdict::Unavailable("waiting-room-no-key"),
            (_, None) => Verdict::Unavailable("waiting-room-unbound"),
            (Some(ring), Some(client)) => {
                let (keys, _) = ring.current(std::time::Instant::now());
                let signers: Vec<&dyn room::Signer> =
                    keys.iter().map(|key| key as &dyn room::Signer).collect();
                match (
                    room::Binding::of(&route, &ask.host, client),
                    held.and_then(|slot| slot.get(now)),
                ) {
                    (None, _) => Verdict::Unavailable("waiting-room-unbound"),
                    (_, None) => Verdict::Unavailable("waiting-room-too-many-rooms"),
                    (Some(binding), Some(state)) => {
                        room::decide(&state, settings, &signers, &binding, &ask.tokens, now)
                    }
                }
            }
        };
        let result = match &verdict {
            Verdict::In(_) | Verdict::Again(_) => "in",
            Verdict::Entered(..) => "entered",
            Verdict::Wait { .. } => "waiting",
            Verdict::Unavailable(_) => "unavailable",
        };
        if envoy
            .increment_counter_vec(self.counters.waiting_room, &[result], 1)
            .is_err()
        {
            envoy_log_debug!("mxwaf: could not count `{}`", result);
        }
        match verdict {
            Verdict::In(None) => true,
            Verdict::In(Some(token)) => {
                self.room_out = Some((token, ask.https, settings.idle, ask.native, false));
                true
            }
            Verdict::Again(token) => {
                self.room_out = Some((token, ask.https, settings.idle, ask.native, true));
                true
            }
            Verdict::Entered(token, on_ticket) => {
                self.room_out = Some((token, ask.https, settings.idle, ask.native, on_ticket));
                true
            }
            Verdict::Wait { ticket, ahead } => {
                let retry = room::RETRY_AFTER.to_string();
                let location = room::page_location(&ask.uri, ahead);
                let ahead = ahead.to_string();
                let cookie = room::cookie(false, &ticket, ask.https, room::TICKET_LIFETIME);
                if ask.navigation {
                    envoy.send_response(
                        302,
                        &[
                            ("location", &location),
                            ("cache-control", b"no-store"),
                            ("set-cookie", &cookie),
                        ],
                        None,
                        Some("mxwaf_waiting_room"),
                    );
                } else {
                    envoy.send_response(
                        503,
                        &[
                            ("content-type", b"application/json"),
                            ("cache-control", b"no-store"),
                            ("retry-after", retry.as_bytes()),
                            ("mxwaf-queue", ahead.as_bytes()),
                            ("mxwaf-queue-ticket", ticket.as_bytes()),
                            ("set-cookie", &cookie),
                            ("grpc-status", b"14"),
                        ],
                        Some(room::WAIT_BODY),
                        Some("mxwaf_waiting_room"),
                    );
                }
                false
            }
            Verdict::Unavailable(reason) => {
                // Let through, and told: no pass without a trace.
                let note = Turn {
                    step: Step::Pass,
                    decision: None,
                    note: Some(reason),
                };
                self.apply(envoy, note, 0);
                true
            }
        }
    }

    /// Hands an admission back with the response.
    fn room_reply<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        if let Some((token, https, idle, native, on_ticket)) = self.room_out.take() {
            let cookie = crate::waiting_room::cookie(true, &token, https, i64::from(idle));
            envoy.add_response_header("set-cookie", &cookie);
            if on_ticket {
                // In: the ticket is spent, and goes.
                let spent = crate::waiting_room::cookie(false, "", https, 0);
                envoy.add_response_header("set-cookie", &spent);
            }
            if native {
                envoy.add_response_header("mxwaf-admit", token.as_bytes());
            }
        }
    }

    /// Reads the whole request, and from it how a refusal is answered and
    /// what events say about the request.
    fn look<EHF: EnvoyHttpFilter>(&mut self, envoy: &EHF) -> Request {
        let request = read_request(envoy);
        self.answer = crate::block_page::answer(&request.method, &request.headers);
        let host = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(b"host"))
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let path = request
            .uri
            .split(|&b| b == b'?')
            .next()
            .unwrap_or_default()
            .to_vec();
        self.seen = Seen {
            request_id: request_id(envoy),
            client: request.remote_addr,
            method: request.method.clone(),
            host,
            path,
        };
        self.looked = true;
        request
    }

    /// `look`, once, for a route that is off and is about to write an event
    /// or refuse the request.
    fn look_once<EHF: EnvoyHttpFilter>(&mut self, envoy: &EHF) {
        if !self.looked {
            self.look(envoy);
        }
    }

    /// The request headers of a route that is off. Only the headers that may
    /// carry a pass are read, and the whole request only when an event or a
    /// refusal needs it: most requests on such a route are counted and go.
    fn request_headers_off<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        route: &Arc<RoutePolicy>,
        fallback: bool,
    ) -> bool {
        self.off = true;
        let mut carriers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for name in ["mxwaf-pass", "cookie"] {
            for value in envoy.get_request_header_values(name) {
                carriers.push((name.as_bytes().to_vec(), value.as_slice().to_vec()));
            }
        }
        // As on any other route: nothing is forwarded with a pass on it.
        if self.take_passes(envoy, &mut carriers).is_err() {
            self.look_once(envoy);
            self.failed = Failed::Denied;
            let turn = Turn {
                step: Step::Block(500),
                decision: None,
                note: Some("pass-not-removed"),
            };
            self.apply(envoy, turn, 0);
            return false;
        }
        self.on_engine_error = route.on_engine_error;
        self.max_body_bytes = route.max_body_bytes;
        self.policy = Some(Arc::clone(route));
        if !route.config_version.is_empty() {
            envoy.set_dynamic_metadata_string(NAMESPACE, "config_version", &route.config_version);
        }
        let clean = self.shared.events.as_ref().is_some_and(|sink| sink.clean);
        if self.shared.events.is_some() && (clean || !chosen_pass(route.off_reason)) {
            self.look_once(envoy);
        }
        if fallback {
            let note = Turn {
                step: Step::Pass,
                decision: None,
                note: Some("default-route-policy"),
            };
            self.apply(envoy, note, 0);
        }
        // Response bodies only: request bodies raise the limit as they are
        // held (make_room).
        let needed = route.inspect_response_bytes as u64;
        if envoy.get_buffer_limit() < needed {
            envoy.set_buffer_limit(needed);
        }
        if let Some(max) = route.max_body_bytes {
            // The same test the flow makes on a declared length.
            let declared = envoy
                .get_request_header_values("content-length")
                .iter()
                .any(|value| {
                    std::str::from_utf8(value.as_slice().trim_ascii())
                        .ok()
                        .and_then(|text| text.parse::<u64>().ok())
                        .is_some_and(|length| length > max as u64)
                });
            if declared {
                self.refuse_off(envoy);
                return false;
            }
        }
        let turn = Turn {
            step: Step::Pass,
            decision: None,
            note: Some(route.off_reason),
        };
        self.apply(envoy, turn, 0);
        true
    }

    /// Refuses a request on a route that is off for going over its body limit.
    fn refuse_off<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        self.look_once(envoy);
        self.failed = Failed::Denied;
        let turn = Turn {
            step: Step::Block(413),
            decision: None,
            note: Some("body-too-large"),
        };
        self.apply(envoy, turn, 0);
    }

    /// The bulkhead's turn, for a request about to go to its backend with
    /// its body still to come. Returns `false` when it was refused here.
    fn bulkhead_turn<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        route: &RoutePolicy,
        end_of_stream: bool,
        client: Option<IpAddr>,
    ) -> bool {
        use crate::bulkhead::{self, Acquired};
        if end_of_stream || self.slot.as_ref().is_some_and(|slot| slot.placed()) {
            return true;
        }
        let Some(share) = held_share(envoy, route) else {
            return true;
        };
        let Some(client) = client else {
            return true;
        };
        // A body only watched until now goes on: its place replaces the watch.
        self.slot = None;
        match bulkhead::acquire(share, client) {
            Acquired::Held(mut slot) => {
                self.tunnel = asks_for_tunnel(envoy);
                // Woken by the module's timer when the pace is due a check:
                // a stream that sends nothing has no other callback.
                let first = slot.first_check();
                slot.arm(Box::new(envoy.new_scheduler()), first);
                if crate::bulkhead::timer_down() {
                    self.timer_missing(envoy);
                }
                self.slot = Some(slot);
                true
            }
            Acquired::Uncounted => {
                let note = Turn {
                    step: Step::Pass,
                    decision: None,
                    note: Some("bulkhead-table-full"),
                };
                self.apply(envoy, note, 0);
                true
            }
            Acquired::Refused(why) => {
                // Held to its share, not judged: a refusal of the module's
                // own, answered at once, as Envoy answers a full pool.
                self.look_once(envoy);
                self.failed = Failed::Denied;
                self.busy = true;
                let turn = Turn {
                    step: Step::Block(503),
                    decision: None,
                    note: Some(why.reason()),
                };
                self.apply(envoy, turn, 0);
                false
            }
        }
    }

    /// Watches a body collected first: at the pool's pace, its network
    /// marked if cut (`bulkhead::Slot::collect`).
    fn watch_collected<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        at: Option<crate::bulkhead::Located>,
    ) {
        let slot = match at {
            Some(at) => crate::bulkhead::Slot::collect(at, prebuffer_gauge(&self.shared)),
            None => crate::bulkhead::Slot::watch(),
        };
        self.watch(envoy, slot);
    }

    fn watch<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF, mut slot: crate::bulkhead::Slot) {
        if self.slot.is_some() {
            return;
        }
        let first = slot.first_check();
        slot.arm(Box::new(envoy.new_scheduler()), first);
        if crate::bulkhead::timer_down() {
            self.timer_missing(envoy);
        }
        self.slot = Some(slot);
    }

    /// Counts what a capacity guard did under `mxwaf_capacity`: not a pass,
    /// not a refusal.
    fn count_capacity<EHF: EnvoyHttpFilter>(&self, envoy: &mut EHF, reason: &str) {
        if envoy
            .increment_counter_vec(self.counters.capacity, &[reason], 1)
            .is_err()
        {
            envoy_log_debug!("mxwaf: could not count `{}`", reason);
        }
    }

    /// The timer thread is missing: counted, and an event a second per
    /// namespace (the bulkhead's gate), as no pace is checked anywhere.
    fn timer_missing<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        self.capacity_event(envoy, TIMER_DOWN);
    }

    /// Counts what a capacity guard did under `mxwaf_capacity`, and tells it
    /// by an event, at most one a second per namespace (the bulkhead's gate).
    fn capacity_event<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF, reason: &'static str) {
        self.count_capacity(envoy, reason);
        if let Some(Ok(skipped)) = crate::bulkhead::event_due(reason, self.route_namespace()) {
            let skipped = (skipped > 0).then_some(skipped);
            self.emit(envoy, |filter| {
                crate::events::with_skipped(
                    crate::events::uninspected(
                        &filter.context(),
                        reason,
                        None,
                        None,
                        std::time::SystemTime::now(),
                    ),
                    skipped,
                )
            });
        }
    }

    /// A place's pace is due a check. Nothing for a place already given
    /// back, or a wake-up of another: a body that ended, a request refused,
    /// a stream that is gone, are all done with.
    fn pace_check<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF, event_id: u64) {
        use crate::bulkhead::Pace;
        // Answered already: nothing more is to be said on this stream.
        if self.failed == Failed::Denied {
            return;
        }
        let Some(slot) = self.slot.as_mut() else {
            return;
        };
        if slot.timer_id() != Some(event_id) {
            return;
        }
        // A body held for inspection, its network over its share of the
        // ceiling (taken before the siege): given back. One too slow for the
        // siege's pace so far is cut as slow, its network marked, so that a
        // slow holder is not only refused and spared the cooldown; any other
        // is refused as over the share, with no mark.
        if self.flow.as_ref().is_some_and(Flow::reclaim_due) {
            let now = std::time::Instant::now();
            if self.slot.as_ref().is_some_and(|slot| slot.slow_so_far(now)) {
                if let Some(slot) = self.slot.as_ref() {
                    slot.strike();
                }
                self.slot = None;
                self.pending = None;
                self.look_once(envoy);
                self.failed = Failed::Denied;
                self.busy = true;
                let turn = Turn {
                    step: Step::Block(408),
                    decision: None,
                    note: Some("bulkhead-slow-body-pressure"),
                };
                self.apply(envoy, turn, 0);
                return;
            }
        }
        if self.flow.as_mut().is_some_and(Flow::reclaim_over_share) {
            self.slot = None;
            self.pending = None;
            self.look_once(envoy);
            self.failed = Failed::Denied;
            self.busy = true;
            let turn = Turn {
                step: Step::Block(503),
                decision: None,
                note: Some(crate::flow::BUDGET_NETWORK_FULL),
            };
            self.apply(envoy, turn, 0);
            return;
        }
        let Some(slot) = self.slot.as_mut() else {
            return;
        };
        match slot.check(std::time::Instant::now()) {
            Pace::Again(after) => slot.rearm(after),
            Pace::Refuse => {
                // Over its network's share and not fast enough on trial:
                // refused as over the share, the network marked, the place
                // given back first.
                slot.strike();
                self.slot = None;
                self.pending = None;
                self.look_once(envoy);
                self.failed = Failed::Denied;
                self.busy = true;
                let turn = Turn {
                    step: Step::Block(503),
                    decision: None,
                    note: Some(crate::bulkhead::Refused::Source.reason()),
                };
                self.apply(envoy, turn, 0);
            }
            Pace::Reclaim => {
                // Over its network's share from before the siege: given
                // back, refused as over the share. Not slow: no mark.
                self.slot = None;
                self.pending = None;
                self.look_once(envoy);
                self.failed = Failed::Denied;
                self.busy = true;
                let turn = Turn {
                    step: Step::Block(503),
                    decision: None,
                    note: Some(crate::bulkhead::Refused::Source.reason()),
                };
                self.apply(envoy, turn, 0);
            }
            Pace::Cut(pressed) => {
                // The network is marked, then the place goes, then the
                // answer: once, as `slot` is gone and no later wake-up
                // finds it. A capacity answer, not a block page.
                slot.strike();
                self.slot = None;
                self.pending = None;
                self.look_once(envoy);
                self.failed = Failed::Denied;
                self.busy = true;
                let turn = Turn {
                    step: Step::Block(408),
                    decision: None,
                    note: Some(if pressed {
                        "bulkhead-slow-body-pressure"
                    } else {
                        "bulkhead-slow-body"
                    }),
                };
                self.apply(envoy, turn, 0);
            }
        }
    }

    /// The configuration version the request is handled under, if any.
    fn config_version(&self) -> &str {
        self.policy
            .as_deref()
            .map_or("", |policy| policy.config_version.as_str())
    }

    fn route_namespace(&self) -> &str {
        self.policy
            .as_deref()
            .map_or("", |policy| policy.route_namespace.as_str())
    }

    fn route_name(&self) -> &str {
        self.policy
            .as_deref()
            .map_or("", |policy| policy.route_name.as_str())
    }

    fn context(&self) -> crate::events::Context<'_> {
        crate::events::Context {
            request_id: &self.seen.request_id,
            config_version: self.config_version(),
            namespace: self.route_namespace(),
            route: self.route_name(),
            client: self.seen.client,
            method: &self.seen.method,
            host: &self.seen.host,
            path: &self.seen.path,
        }
    }

    /// Writes an event, counting one that could not be written.
    fn emit<EHF: EnvoyHttpFilter>(&self, envoy: &mut EHF, event: impl FnOnce(&Self) -> String) {
        let Some(sink) = &self.shared.events else {
            return;
        };
        let Err(dropped) = sink.write(&event(self)) else {
            return;
        };
        // A failed file write keeps the counter it always had; what a
        // datagram socket dropped has its own.
        let counted = match dropped {
            crate::events::Dropped::WriteFailed => {
                envoy.increment_counter_vec(self.counters.uninspected, &[dropped.reason()], 1)
            }
            _ => envoy.increment_counter_vec(
                self.counters.events_dropped,
                &[DROPPED_EVENT, dropped.reason()],
                1,
            ),
        };
        if counted.is_err() {
            envoy_log_debug!("mxwaf: could not count a lost event");
        }
    }

    /// The policy of the route this request takes, and whether it is the
    /// filter's default rather than one the proxy found for the route (the
    /// proxy looks at the route, then its virtual host, then the route table).
    fn route<EHF: EnvoyHttpFilter>(&self, envoy: &EHF) -> (Option<Arc<RoutePolicy>>, bool) {
        let own = envoy
            .get_most_specific_route_config()
            .and_then(|config| config.downcast_ref::<Arc<RoutePolicy>>().cloned());
        match own {
            Some(route) => (Some(route), false),
            None => (self.shared.default_route.clone(), true),
        }
    }

    /// Runs one step of the flow, catching a panic in it. After a panic the
    /// flow may be in any state and is not entered again: the route's
    /// `on_engine_error` decides, once, for the rest of the stream.
    fn guarded(&mut self, request_side: bool, call: impl FnOnce(&mut Flow) -> Turn) -> Turn {
        let turn = |step, note| Turn {
            step,
            decision: None,
            note,
        };
        match self.failed {
            Failed::Allowing => return turn(Step::Pass, None),
            Failed::Unrouted if request_side => return turn(Step::Drop, None),
            Failed::Unrouted => return turn(Step::Pass, None),
            Failed::Denied if request_side => return turn(Step::Drop, None),
            // The 500 on its way out.
            Failed::Denied => return turn(Step::Pass, None),
            Failed::No => {}
        }
        let Some(flow) = self.flow.as_mut() else {
            // A response before any request headers: nothing was held.
            return turn(Step::Pass, None);
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(flow))) {
            Ok(done) => done,
            Err(_) => {
                let allow = self.on_engine_error == OnEngineError::Allow;
                crate::log::line(
                    crate::log::Level::Error,
                    format!(
                        "mxwaf: the engine failed on a request; on_engine_error={} config={}",
                        if allow { "allow" } else { "deny" },
                        self.config_version()
                    ),
                );
                if allow {
                    self.failed = Failed::Allowing;
                    turn(Step::Pass, Some("engine-error"))
                } else {
                    self.failed = Failed::Denied;
                    turn(Step::Block(500), Some("engine-error"))
                }
            }
        }
    }

    /// Counts, logs and exposes one decision. Only ids go out: evidence is
    /// request data and may hold credentials.
    fn record<EHF: EnvoyHttpFilter>(
        &self,
        envoy: &mut EHF,
        phase: Phase,
        decision: &Decision,
        rate: &[crate::events::RateReport],
    ) {
        let phase = match phase {
            Phase::Request => "request",
            Phase::Response => "response",
        };
        let outcome = match (decision.action, decision.verdict) {
            (Action::Block { .. }, _) => "blocked",
            // Observing: would have been blocked.
            (Action::Allow, Action::Block { .. }) => "flagged",
            (Action::Allow, Action::Allow) => "allowed",
        };
        if envoy
            .increment_counter_vec(self.counters.decisions, &[phase, outcome], 1)
            .is_err()
        {
            envoy_log_debug!("mxwaf: could not count a decision");
        }
        // Each thing let through for want of a judgment is counted by reason.
        // An observing route counts them too: it would block for some other
        // reason, not for this one, and this is what its trial period is for.
        if decision.action == Action::Allow {
            for signal in decision
                .signals
                .iter()
                .filter(|signal| UNJUDGED_SIGNALS.contains(&signal.id.as_str()))
            {
                if envoy
                    .increment_counter_vec(self.counters.uninspected, &[signal.id.as_str()], 1)
                    .is_err()
                {
                    envoy_log_debug!("mxwaf: could not count `{}`", signal.id);
                }
            }
        }
        for signal in decision.signals.iter().filter(|signal| {
            // Counted from the flow, for every request they hold for: the
            // signals are said at most once a minute, or not at all on a
            // request refused before its verdict.
            signal.layer == mxwaf_engine::Layer::Behavior
                && !matches!(
                    signal.id.as_str(),
                    "behavior-rate" | "behavior-rate-released" | "behavior-rate-table-full"
                )
        }) {
            if envoy
                .increment_counter_vec(self.counters.behavior, &[signal.id.as_str()], 1)
                .is_err()
            {
                envoy_log_debug!("mxwaf: could not count `{}`", signal.id);
            }
        }
        let lost = crate::log::take_dropped();
        if lost > 0
            && envoy
                .increment_counter_vec(
                    self.counters.events_dropped,
                    &[DROPPED_LOG, "log-line"],
                    lost,
                )
                .is_err()
        {
            envoy_log_debug!("mxwaf: could not count dropped log lines");
        }
        // A clean decision says nothing the counters do not, and most requests
        // are clean: writing them is what an output cannot keep up with.
        let clean = decision.signals.is_empty() && outcome == "allowed";
        let wanted = !clean || self.shared.events.as_ref().is_some_and(|sink| sink.clean);
        if wanted {
            self.emit(envoy, |filter| {
                let sink = filter.shared.events.as_ref();
                // Room for the rate array, which is not shortened.
                let room = crate::events::with_rate("}".to_string(), rate).len() - 1;
                let event = crate::events::decision_within(
                    &filter.context(),
                    phase,
                    outcome,
                    decision,
                    sink.map_or(crate::events::Detail::Ids, |sink| sink.detail),
                    std::time::SystemTime::now(),
                    sink.and_then(crate::events::Sink::budget)
                        .map(|budget| budget.saturating_sub(room)),
                );
                crate::events::with_rate(event, rate)
            });
        }
        // A rule may block without logging (`nolog`); a block is still told.
        if decision.signals.is_empty() && outcome == "allowed" {
            return;
        }
        let mut ids: Vec<&str> = decision
            .signals
            .iter()
            .map(|signal| signal.id.as_str())
            .collect();
        ids.dedup();
        let more = ids.len().saturating_sub(MAX_LISTED_SIGNALS);
        ids.truncate(MAX_LISTED_SIGNALS);
        let mut signals = ids.join(",");
        if more > 0 {
            signals.push_str(&format!(",+{more}"));
        }
        let cause = cause(decision.cause.as_ref());
        let request_id = request_id(envoy);
        if self.shared.signal_log == SignalLog::Full {
            // The bracketed fields are the ones ModSecurity writes, so tools
            // that read its log can read this one.
            for signal in &decision.signals {
                crate::log::line(
                    crate::log::Level::Info,
                    format!(
                        "mxwaf: [id \"{}\"] [msg \"{}\"] [data \"{}\"] [unique_id \"{}\"]",
                        quoted(signal.id.as_bytes()),
                        quoted(&signal.message),
                        quoted(&signal.data),
                        request_id
                    ),
                );
            }
        }
        crate::log::line(
            crate::log::Level::Info,
            format!(
                "mxwaf: phase={} outcome={} cause={} signals={} request_id={} config={}",
                phase,
                outcome,
                cause,
                signals,
                request_id,
                self.config_version()
            ),
        );
        if !self.config_version().is_empty() {
            envoy.set_dynamic_metadata_string(NAMESPACE, "config_version", self.config_version());
        }
        envoy.set_dynamic_metadata_string(NAMESPACE, &format!("{phase}_outcome"), outcome);
        envoy.set_dynamic_metadata_string(NAMESPACE, &format!("{phase}_cause"), &cause);
        envoy.set_dynamic_metadata_string(NAMESPACE, &format!("{phase}_signals"), &signals);
    }

    /// Counts what the flow found out about passes and keys since last asked.
    fn count_challenge<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        let Some(flow) = self.flow.as_mut() else {
            return;
        };
        for result in flow.take_challenge_results().into_iter().flatten() {
            if let Some(sample) = self.traffic.as_mut() {
                match result {
                    "passed" => sample.challenge[1] = sample.challenge[1].saturating_add(1),
                    "invalid" | "expired" => {
                        sample.challenge[2] = sample.challenge[2].saturating_add(1);
                    }
                    _ => {}
                }
            }
            if envoy
                .increment_counter_vec(self.counters.challenge, &[result], 1)
                .is_err()
            {
                envoy_log_debug!("mxwaf: could not count `{}`", result);
            }
        }
    }

    /// Answers a blocked request: the page for a browser navigating, the
    /// plain text for everyone else.
    ///
    /// Envoy answers a local reply the gRPC way when it took the request for
    /// gRPC as the client sent it, before any filter, and then puts 0 (OK,
    /// which a client reads as success) unless given a status: the module
    /// interface of this release passes none. So every refusal carries both:
    /// Envoy swaps the content type for `application/grpc` and keeps the
    /// status on a gRPC reply, and an ordinary reply has one header more. A
    /// local reply still lets the proxy reset the stream if the response has
    /// begun, page or not.
    fn send_block<EHF: EnvoyHttpFilter>(&self, envoy: &mut EHF, status: u16) {
        if self.answer == Answer::Plain {
            envoy.send_response(
                u32::from(status),
                &[
                    ("content-type", b"text/plain; charset=utf-8"),
                    ("grpc-status", grpc_status(status)),
                ],
                Some(BLOCK_BODY),
                Some("mxwaf_blocked"),
            );
            return;
        }
        let page = &self.shared.block_page;
        let body = page.render(&request_id(envoy), std::time::SystemTime::now());
        envoy.send_response(
            u32::from(status),
            &[
                ("content-type", b"text/html; charset=utf-8"),
                ("cache-control", b"no-store"),
                ("x-content-type-options", b"nosniff"),
                ("referrer-policy", b"no-referrer"),
                ("content-security-policy", page.csp()),
                ("grpc-status", grpc_status(status)),
            ],
            Some(&body),
            Some("mxwaf_blocked"),
        );
    }

    /// Answers a client that has to pass a challenge. `grpc-status` for the
    /// reason given in `apply`: Envoy may take any request for gRPC by its
    /// content type, and only some of those are spared the challenge.
    fn send_challenge<EHF: EnvoyHttpFilter>(&self, envoy: &mut EHF, status: u16) {
        let location = self.flow.as_ref().and_then(Flow::challenge_location);
        match location {
            Some(location) => envoy.send_response(
                u32::from(status),
                &[
                    ("location", location),
                    ("cache-control", b"no-store"),
                    ("grpc-status", grpc_status(status)),
                ],
                None,
                Some("mxwaf_challenge"),
            ),
            None => envoy.send_response(
                u32::from(status),
                &[
                    ("content-type", b"application/json"),
                    ("cache-control", b"no-store"),
                    ("mxwaf-challenge", crate::challenge::CHALLENGE_NEW),
                    ("grpc-status", grpc_status(status)),
                ],
                Some(crate::challenge::DEMAND_BODY),
                Some("mxwaf_challenge"),
            ),
        }
    }

    /// Takes the passes off the request, here and in the proxy, on every
    /// request whatever its route does: the backend should not receive them
    /// and nothing that reads the request should see them.
    fn take_passes<EHF: EnvoyHttpFilter>(
        &self,
        envoy: &mut EHF,
        headers: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<crate::challenge::Passes, ()> {
        let taken = crate::challenge::take_passes(headers);
        let mut done = true;
        if taken.header {
            done &= envoy.remove_request_header("mxwaf-pass");
        }
        match &taken.cookie {
            // Removed first: HTTP/1.1 may have sent several, and a token in
            // one left behind would reach the backend unseen by the rules.
            Some(Some(cookie)) => {
                done &= envoy.remove_request_header("cookie");
                done &= envoy.set_request_header("cookie", cookie);
            }
            Some(None) => done &= envoy.remove_request_header("cookie"),
            None => {}
        }
        if done {
            Ok(taken.passes)
        } else {
            Err(())
        }
    }

    /// Carries out one turn and returns its step. `held` is how many body
    /// bytes the proxy holds for this direction, the arriving piece included.
    fn apply<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF, turn: Turn, held: usize) -> Step {
        if matches!(
            turn.note,
            Some(
                crate::flow::BUDGET_NETWORK_FULL
                    | crate::flow::BUDGET_NETWORK_COUNT
                    | crate::flow::BUDGET_KEPT_FULL
            )
        ) {
            // Held to its network's share of the ceiling, or of the pool of
            // kept copies: a capacity answer.
            self.busy = true;
            self.failed = Failed::Denied;
        }
        self.count_challenge(envoy);
        // What loading a configuration counted, with no stream to count on.
        for (counter, label, count) in crate::config::take_later() {
            let counted = match counter {
                crate::config::Later::Behavior => {
                    envoy.increment_counter_vec(self.counters.behavior, &[label], count)
                }
                crate::config::Later::Uninspected => {
                    envoy.increment_counter_vec(self.counters.uninspected, &[label], count)
                }
                crate::config::Later::EventsDropped => envoy.increment_counter_vec(
                    self.counters.events_dropped,
                    &[DROPPED_EVENT, label],
                    count,
                ),
            };
            if counted.is_err() {
                envoy_log_debug!("mxwaf: could not count `{}`", label);
            }
        }
        // The reports wait for the turn that writes an event: a request held
        // for its body is decided, and its event written, later.
        let writes = turn.decision.is_some() || turn.note.is_some();
        let (counts, rate) = self.flow.as_mut().map_or_else(Default::default, |flow| {
            let rate = if writes {
                flow.take_rate_reports()
            } else {
                Vec::new()
            };
            (flow.take_rate_counts(), rate)
        });
        if self.traffic.is_some() {
            self.observe(&turn, &counts);
        }
        for signal in counts {
            if envoy
                .increment_counter_vec(self.counters.behavior, &[signal], 1)
                .is_err()
            {
                envoy_log_debug!("mxwaf: could not count `{}`", signal);
            }
        }
        if turn.step == Step::Pass
            && envoy.get_buffer_limit() < held as u64
            && envoy.get_buffered_request_body_size() > 0
        {
            // Letting a truncated body through releases what was held plus
            // the piece that went over the limit. The proxy would answer
            // that with an error of its own if it exceeded its buffer limit.
            // Nothing buffered, the piece goes on as it arrived and there is
            // nothing to raise for. Put back like any raise once the body has
            // left (make_room).
            let limit = envoy.get_buffer_limit();
            self.lowered_limit.get_or_insert(limit);
            envoy.set_buffer_limit(held as u64);
        }
        if let Some((phase, decision)) = &turn.decision {
            self.record(envoy, *phase, decision, &rate);
        }
        if let Some(reason) = turn.note {
            // Nothing else shows a fault that used to answer 500: once, as
            // the counter goes on saying how often.
            static NO_POLICY_TOLD: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if reason == "no-route-policy"
                && !NO_POLICY_TOLD.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                crate::log::line(crate::log::Level::Warn, "mxwaf: a route has no policy; its requests pass uninspected, counted under `no-route-policy`".to_string());
            }
            let status = match turn.step {
                Step::Block(status) | Step::Challenge(status) => Some(status),
                Step::Limit(_) => Some(429),
                _ => None,
            };
            let chosen = chosen_pass(reason);
            // Under a flood each limited request would be an event: only
            // the ones that report the rule (going over, once a minute while
            // it stays over) are; the counter has every one.
            // The bulkhead's: one event a second for each reason, saying
            // how many were left out since. The waiting room's standing
            // reasons: one a minute per route.
            let gate = crate::bulkhead::event_due(reason, self.route_namespace());
            let quiet = (reason == "behavior-rate-limited" && rate.is_empty())
                || matches!(gate, Some(Err(())))
                || !crate::waiting_room::event_due(
                    reason,
                    &format!("{}/{}", self.route_namespace(), self.route_name()),
                );
            let skipped = match gate {
                Some(Ok(skipped)) if skipped > 0 => Some(skipped),
                _ => None,
            };
            // Told once: with the decision when the turn has one.
            let note_rate: &[crate::events::RateReport] =
                if turn.decision.is_some() { &[] } else { &rate };
            let held_scope = self.flow.as_mut().and_then(Flow::take_held_scope);
            if !quiet && (!chosen || self.shared.events.as_ref().is_some_and(|sink| sink.clean)) {
                self.emit(envoy, |filter| {
                    crate::events::with_skipped(
                        crate::events::with_rate(
                            crate::events::uninspected(
                                &filter.context(),
                                reason,
                                held_scope,
                                status,
                                std::time::SystemTime::now(),
                            ),
                            note_rate,
                        ),
                        skipped,
                    )
                });
            }
            let count = if reason == ROUTE_OFF {
                route_off_due()
            } else {
                1
            };
            if count > 0
                && envoy
                    .increment_counter_vec(self.counters.uninspected, &[reason], count)
                    .is_err()
            {
                envoy_log_debug!("mxwaf: could not count `{}`", reason);
            }
        }
        if let Step::Block(status) = turn.step {
            if self.busy {
                // Held to a share, not judged: no block page (it would read
                // as an attack found), a time to come back, and for gRPC
                // RESOURCE_EXHAUSTED, as the rate limit's 429: the 14 Envoy
                // maps 503 to is retried at once by clients, into the share.
                envoy.send_response(
                    u32::from(status),
                    &limit_headers(BUSY_RETRY_AFTER),
                    Some(if status == 408 { SLOW_BODY } else { BUSY_BODY }),
                    Some("mxwaf_bulkhead"),
                );
            } else {
                self.send_block(envoy, status);
            }
        }
        if let Step::Challenge(status) = turn.step {
            self.send_challenge(envoy, status);
        }
        if let Step::Limit(retry_after) = turn.step {
            let retry_after = retry_after.max(1).to_string();
            envoy.send_response(
                429,
                &limit_headers(retry_after.as_bytes()),
                Some(LIMIT_BODY),
                Some("mxwaf_rate_limited"),
            );
        }
        turn.step
    }

    /// What one turn tells the traffic statistics about the request.
    fn observe(&mut self, turn: &Turn, rate_counts: &[&'static str]) {
        let from_flow = self
            .flow
            .as_mut()
            .map(Flow::take_traffic)
            .unwrap_or_default();
        let Some(sample) = self.traffic.as_mut() else {
            return;
        };
        for (kept, more) in sample.actions.iter_mut().zip(from_flow.actions) {
            *kept = kept.saturating_add(more);
        }
        // A request has at most a route's 16 rules, each once.
        sample.rate_limited.extend(from_flow.rate_limited);
        sample.rate_started.extend(from_flow.rate_started);
        let mut signals: Vec<&str> = rate_counts.to_vec();
        if let Some((_, decision)) = &turn.decision {
            let outcome = match (decision.action, decision.verdict) {
                (Action::Block { .. }, _) => crate::traffic::Outcome::Blocked,
                (Action::Allow, Action::Block { .. }) => crate::traffic::Outcome::Recorded,
                (Action::Allow, Action::Allow) => {
                    let unjudged = decision
                        .signals
                        .iter()
                        .any(|signal| UNJUDGED_SIGNALS.contains(&signal.id.as_str()));
                    let matched = decision.signals.iter().any(|signal| {
                        matches!(
                            signal.layer,
                            mxwaf_engine::Layer::Rules
                                | mxwaf_engine::Layer::Semantic
                                | mxwaf_engine::Layer::Context
                        ) && !UNJUDGED_SIGNALS.contains(&signal.id.as_str())
                    });
                    if matched {
                        crate::traffic::Outcome::Recorded
                    } else if unjudged {
                        crate::traffic::Outcome::Unjudged
                    } else {
                        crate::traffic::Outcome::Clean
                    }
                }
            };
            sample.mark(outcome);
            // As `mxwaf_behavior` counts them: the rate signals come from
            // the flow, for every request they hold for.
            signals.extend(
                decision
                    .signals
                    .iter()
                    .filter(|signal| {
                        signal.layer == mxwaf_engine::Layer::Behavior
                            && !matches!(
                                signal.id.as_str(),
                                "behavior-rate"
                                    | "behavior-rate-released"
                                    | "behavior-rate-table-full"
                            )
                    })
                    .map(|signal| signal.id.as_str()),
            );
        }
        // Bounded per request; the route's table bounds the kinds.
        for signal in signals.into_iter().take(crate::traffic::MAX_SIGNALS) {
            sample.signals.push(signal.to_string());
        }
        match turn.step {
            Step::Block(_) | Step::Limit(_) => {
                sample.waf_reply = true;
                sample.mark(crate::traffic::Outcome::Blocked);
            }
            Step::Challenge(_) => {
                sample.waf_reply = true;
                sample.challenge[0] = sample.challenge[0].saturating_add(1);
            }
            Step::Pass | Step::Hold | Step::Drop => {}
        }
        if let Some(reason) = turn.note {
            if turn.step == Step::Pass && reason != "no-route" && !CHOSEN_REASONS.contains(&reason)
            {
                sample.mark(crate::traffic::Outcome::Unjudged);
            }
        }
    }

    /// The statistics' view of a request this filter never saw the headers
    /// of, such as one the access list refused before it: read now.
    fn unseen<EHF: EnvoyHttpFilter>(&self, envoy: &EHF) -> crate::traffic::Sample {
        let request = read_request(envoy);
        sample_for(&request, self.route(envoy).0.as_deref())
    }

    /// Counts the request in the statistics once it has ended.
    fn complete<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        let Some(traffic) = self.shared.traffic.clone() else {
            return;
        };
        let mut sample = match self.traffic.take() {
            Some(sample) => *sample,
            None => self.unseen(envoy),
        };
        // The status that went out, whoever answered; none when the stream
        // ended without a response, as when the client left.
        if let Some(code) = envoy
            .get_attribute_int(abi::envoy_dynamic_module_type_attribute_id::ResponseCode)
            .and_then(|code| u16::try_from(code).ok())
            .filter(|code| (100..=599).contains(code))
        {
            sample.status = Some(code);
        }
        if !sample.waf_reply {
            // Envoy's RBAC filter, which carries out the access list ahead of
            // this one, answers with this detail; `[none]` is no allow entry
            // matching. Read from Envoy's source, not verified on a running
            // proxy.
            let details = envoy
                .get_attribute_string(
                    abi::envoy_dynamic_module_type_attribute_id::ResponseCodeDetails,
                )
                .map(|value| value.as_slice().to_vec());
            if let Some(details) = details {
                if details.starts_with(b"rbac_access_denied") {
                    sample.waf_reply = true;
                    sample.mark(crate::traffic::Outcome::Blocked);
                    sample.list = Some(if details.ends_with(b"[none]") {
                        crate::traffic::ListRefusal::AllowMiss
                    } else {
                        crate::traffic::ListRefusal::Other
                    });
                }
            }
        }
        if crate::traffic::record(&traffic, &sample).folded
            && envoy
                .increment_counter(self.counters.traffic_folded, 1)
                .is_err()
        {
            envoy_log_debug!("mxwaf: could not count a folded route");
        }
        for (kind, reason, count) in crate::traffic::report::take_counts() {
            let counted = if kind.is_empty() {
                envoy.increment_counter(self.counters.traffic_folded, count)
            } else {
                envoy.increment_counter_vec(self.counters.events_dropped, &[kind, reason], count)
            };
            if counted.is_err() {
                envoy_log_debug!("mxwaf: could not count `{}`", reason);
            }
        }
    }

    /// Runs one callback, adding the time spent in it to the statistics.
    fn timed<R>(&mut self, call: impl FnOnce(&mut Self) -> R) -> R {
        if self.shared.traffic.is_none() {
            return call(self);
        }
        let started = std::time::Instant::now();
        let result = call(self);
        if let Some(sample) = self.traffic.as_mut() {
            sample.spent = sample.spent.saturating_add(started.elapsed());
        }
        result
    }
}

/// A `content-type` of `text/html`, whatever its parameters.
fn is_html(value: &[u8]) -> bool {
    value
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii()
        .eq_ignore_ascii_case(b"text/html")
}

/// `sample_of`, under the route that serves the request. A route is named
/// by both its namespace and its name or not at all: one the control plane
/// gives a namespace alone (a GRPCRoute has no name the module takes) counts
/// as the gateway's own, as the store refuses a namespace without a route.
fn sample_for(request: &Request, route: Option<&RoutePolicy>) -> crate::traffic::Sample {
    let mut sample = sample_of(request);
    if let Some(route) = route.filter(|r| !r.route_namespace.is_empty() && !r.route_name.is_empty())
    {
        sample.namespace.clone_from(&route.route_namespace);
        sample.route.clone_from(&route.route_name);
    }
    sample
}

/// What the statistics take from a request's headers.
fn sample_of(request: &Request) -> crate::traffic::Sample {
    let header = |name: &[u8]| {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    crate::traffic::Sample {
        client: request.remote_addr,
        method_get: request.method == b"GET",
        host: header(b"host").unwrap_or_default(),
        path: request
            .uri
            .split(|&b| b == b'?')
            .next()
            .unwrap_or_default()
            .to_vec(),
        referer: header(b"referer"),
        user_agent: header(b"user-agent"),
        ..crate::traffic::Sample::default()
    }
}

impl<EHF: EnvoyHttpFilter> HttpFilter<EHF> for Filter {
    fn on_request_headers(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_headers_status {
        self.timed(|filter| filter.handle_request_headers(envoy, end_of_stream))
    }

    fn on_request_body(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_body_status {
        self.timed(|filter| filter.handle_request_body(envoy, end_of_stream))
    }

    fn on_request_trailers(
        &mut self,
        envoy: &mut EHF,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_trailers_status {
        self.timed(|filter| filter.handle_request_trailers(envoy))
    }

    fn on_response_headers(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_headers_status {
        // A tunnel's place goes back once the backend has answered: until
        // then it is a request like any other, held to the pace (a forged
        // upgrade to a backend that never answers holds a connection as a
        // slow body does); after, a WebSocket or a CONNECT is the backend's
        // own connection, idle as long as it likes.
        if self.tunnel {
            self.slot = None;
        }
        self.timed(|filter| filter.handle_response_headers(envoy, end_of_stream))
    }

    fn on_response_body(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_body_status {
        self.timed(|filter| filter.handle_response_body(envoy, end_of_stream))
    }

    fn on_response_trailers(
        &mut self,
        envoy: &mut EHF,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_trailers_status {
        self.timed(|filter| filter.handle_response_trailers(envoy))
    }

    fn on_scheduled(&mut self, envoy: &mut EHF, event_id: u64) {
        self.pace_check(envoy, event_id);
    }

    fn on_stream_complete(&mut self, envoy: &mut EHF) {
        self.complete(envoy);
    }
}

impl Filter {
    fn handle_request_headers<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_headers_status {
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        // Looked up first: only the route says how much of the request is
        // needed. Nothing is forwarded or shown to the rules before the
        // passes are taken off, below, on either path.
        let (route, fallback) = self.route(envoy);
        if let Some(off) = route.as_ref().filter(|route| !route.inspect) {
            // The statistics count every request, the WAF's or not: read only
            // while they are on, so that a route that is off stays cheap.
            if self.shared.traffic.is_some() && self.traffic.is_none() {
                let request = read_request(envoy);
                self.traffic = Some(Box::new(sample_for(&request, Some(&**off))));
            }
            let ask = match off.waiting_room {
                Some(_) => {
                    let mut request = self.look(envoy);
                    match self.room_take(envoy, &mut request) {
                        Ok(ask) => Some(ask),
                        Err(()) => {
                            self.failed = Failed::Denied;
                            let turn = Turn {
                                step: Step::Block(500),
                                decision: None,
                                note: Some("pass-not-removed"),
                            };
                            self.apply(envoy, turn, 0);
                            return Status::StopIteration;
                        }
                    }
                }
                None => None,
            };
            if !self.request_headers_off(envoy, off, fallback) {
                return Status::StopIteration;
            }
            if let (Some(settings), Some(ask)) = (off.waiting_room, ask) {
                if !self.room_turn(envoy, settings, off.room.clone(), ask) {
                    return Status::StopIteration;
                }
            }
            // A request the waiting room holds back is answered above and
            // never goes on: only one let in is collected first or takes a
            // place in the bulkhead.
            let mut pool_full = false;
            // Only for a backend held to a share: a route without one reads
            // no more of the request.
            if let Some(share) = (!end_of_stream).then(|| held_share(envoy, off)).flatten() {
                if let Some(bytes) = (!asks_for_tunnel(envoy))
                    .then(|| small_body(envoy))
                    .flatten()
                {
                    // Collected first: the backend's connection is taken
                    // only once the body is all here. Its pace is watched
                    // meanwhile, and its bytes count in the pool of bodies
                    // collected first (prebuffer_pool) and its network's
                    // share of it: with either used up it takes its place in
                    // the bulkhead instead.
                    match prebuffer_take(&self.shared, share, client_of(envoy), bytes as usize) {
                        Ok((reserved, at)) => {
                            self.prebuffer = true;
                            self.reserved = Some(reserved);
                            self.watch_collected(envoy, at);
                            return Status::StopIteration;
                        }
                        Err(NotPrebuffered::PoolFull) => pool_full = true,
                        // Counted only: it goes on to the bulkhead, which
                        // tells what it decides.
                        Err(NotPrebuffered::Network) => {
                            self.count_capacity(envoy, "prebuffer-network-full")
                        }
                        Err(NotPrebuffered::Struck) => {
                            self.count_capacity(envoy, "prebuffer-struck")
                        }
                    }
                }
            }
            if !off.bulkhead.is_empty() && !end_of_stream {
                let client = client_of(envoy);
                if !self.bulkhead_turn(envoy, off, end_of_stream, client) {
                    if pool_full {
                        // Its refusal is the event; the pool's state is
                        // counted all the same, once, apart from passes.
                        self.count_capacity(envoy, POOL_FULL);
                    }
                    return Status::StopIteration;
                }
            }
            if pool_full {
                // Not a pass: counted under the capacity guards, told by an
                // event a second per namespace.
                self.capacity_event(envoy, POOL_FULL);
            }
            return Status::Continue;
        }
        let mut request = self.look(envoy);
        if self.shared.traffic.is_some() && self.traffic.is_none() {
            // Before the passes come off: the request as the client sent it,
            // never the passes themselves, which are not looked at here.
            self.traffic = Some(Box::new(sample_for(&request, route.as_deref())));
        }
        // First of all, so that no path below can forward a pass or show one
        // to the rules. If the proxy will not remove one, nothing is forwarded.
        let Ok(passes) = self.take_passes(envoy, &mut request.headers) else {
            self.failed = Failed::Denied;
            let turn = Turn {
                step: Step::Block(500),
                decision: None,
                note: Some("pass-not-removed"),
            };
            self.apply(envoy, turn, 0);
            return Status::StopIteration;
        };
        let room = route.as_deref().and_then(|route| {
            route
                .waiting_room
                .map(|settings| (settings, route.room.clone()))
        });
        let ask = match room {
            Some(_) => match self.room_take(envoy, &mut request) {
                Ok(ask) => Some(ask),
                Err(()) => {
                    self.failed = Failed::Denied;
                    let turn = Turn {
                        step: Step::Block(500),
                        decision: None,
                        note: Some("pass-not-removed"),
                    };
                    self.apply(envoy, turn, 0);
                    return Status::StopIteration;
                }
            },
            None => None,
        };
        if let Some(route) = &route {
            self.on_engine_error = route.on_engine_error;
            self.max_body_bytes = route.max_body_bytes;
            self.policy = Some(Arc::clone(route));
            if !route.config_version.is_empty() {
                // Every request, not only those with signals, can be traced
                // to the configuration it was handled under.
                envoy.set_dynamic_metadata_string(
                    NAMESPACE,
                    "config_version",
                    &route.config_version,
                );
            }
            if fallback {
                let note = Turn {
                    step: Step::Pass,
                    decision: None,
                    note: Some("default-route-policy"),
                };
                self.apply(envoy, note, 0);
            }
            // The proxy answers 413 by itself once it holds more than its
            // buffer limit, before this filter has seen enough to decide. For
            // response bodies the limit is raised here; a request body raises
            // its own stream's limit only as it is held (make_room), within
            // the memory ceiling, so the route's request limit stays small.
            let needed = route.inspect_response_bytes as u64;
            if envoy.get_buffer_limit() < needed {
                envoy.set_buffer_limit(needed);
            }
        }
        if route.is_none() && envoy.get_cluster_name().is_none() {
            // No policy, and no backend either: the request matched no route,
            // or one the proxy answers itself (a redirect, a fixed response).
            // Nothing will be forwarded, so the proxy's own answer goes out.
            // This holds only if nothing between this filter and the router
            // can route the request again; the filter goes directly before
            // the router. Should a body follow, it is not passed on.
            let turn = Turn {
                step: Step::Pass,
                decision: None,
                note: Some("no-route"),
            };
            self.apply(envoy, turn, 0);
            self.failed = Failed::Unrouted;
            return Status::Continue;
        }
        let client = request.remote_addr;
        let bulkhead_route = route.clone();
        // Where the client stands in the strike tables of the backend the
        // request goes to: a held body cut for its pace marks its network.
        // A route with no cluster (a redirect, a direct answer, a cluster
        // that is not there) still holds bodies: its strikes are kept under
        // the route's name.
        // A stream with no address is one network for the ceiling: held to a
        // share and to the siege's pace as any other.
        let located = Some(client.unwrap_or(crate::bulkhead::NO_ADDRESS)).map(|client| {
            let cluster = envoy
                .get_cluster_name()
                .and_then(|c| std::str::from_utf8(c.as_slice()).ok().map(str::to_string))
                .unwrap_or_else(|| {
                    format!("route\0{}/{}", self.route_namespace(), self.route_name())
                });
            crate::bulkhead::locate_client(&cluster, client)
        });
        self.located = located;
        if self.flow.is_none() {
            let mut flow = Flow::new(Arc::clone(&self.shared), route);
            flow.set_passes(passes);
            flow.set_network(crate::bulkhead::NetworkBudget::new(
                client.unwrap_or(crate::bulkhead::NO_ADDRESS),
                located,
            ));
            self.flow = Some(flow);
        }
        let turn = self.guarded(true, |flow| flow.request_headers(request, end_of_stream));
        let step = self.apply(envoy, turn, 0);
        // After the flow: banned, challenged and rate-limited clients are
        // answered first and never take a place in the room. Before the
        // pace watch and the bulkhead: a request the room keeps back never
        // goes to the backend, so it takes no place there and holds no
        // body under the WAF's ceiling.
        if matches!(step, Step::Pass | Step::Hold) {
            if let (Some((settings, held)), Some(ask)) = (room, ask) {
                if !self.room_turn(envoy, settings, held, ask) {
                    return Status::StopIteration;
                }
            }
        }
        // Held for inspection, whatever the backend: the body holds the WAF's
        // ceiling while it comes, so its pace is watched on every route, an
        // HTTP/2 backend's or file mode's (no bulkhead) included.
        if step == Step::Hold && !end_of_stream {
            // At the siege's pace while the WAF's ceiling is under siege,
            // its network marked when cut.
            let slot = match self.located {
                Some(at) => crate::bulkhead::Slot::collect(
                    at,
                    (
                        Arc::clone(&self.shared.buffered),
                        self.shared.max_buffered_bytes,
                    ),
                ),
                // No address to mark: the siege's pace all the same.
                None => crate::bulkhead::Slot::paced(
                    Arc::clone(&self.shared.buffered),
                    self.shared.max_buffered_bytes,
                ),
            };
            self.watch(envoy, slot);
        }
        // A held body goes on later: it takes its place now, so that no
        // way of letting it on early (the inspection limit reached, the
        // memory ceiling) skips the count.
        if let Some(route) = &bulkhead_route {
            match step {
                Step::Pass => {
                    if !self.bulkhead_turn(envoy, route, end_of_stream, client) {
                        return Status::StopIteration;
                    }
                }
                // Held for inspection: nothing goes to the backend yet, so
                // no place (its pace is watched, above); the place is taken
                // when the body goes on before it is all here.
                Step::Hold if !end_of_stream && held_share(envoy, route).is_some() => {
                    self.pending = Some((Arc::clone(route), client));
                }
                _ => {}
            }
        }
        match step {
            Step::Pass => Status::Continue,
            Step::Hold | Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                Status::StopIteration
            }
        }
    }

    fn handle_request_body<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_body_status {
        use abi::envoy_dynamic_module_type_on_http_filter_request_body_status as Status;
        if let Some(slot) = self.slot.as_mut() {
            slot.received(envoy.get_received_request_body_size());
        }
        if end_of_stream {
            // The whole body is in: the backend's connection is no longer
            // held by the client's pace.
            self.slot = None;
            self.pending = None;
        }
        if self.off {
            if self.failed == Failed::Denied {
                return Status::StopIterationNoBuffer;
            }
            // Counted over the whole body, as the flow counts it.
            if let Some(max) = self.max_body_bytes {
                self.request_bytes = self
                    .request_bytes
                    .saturating_add(envoy.get_received_request_body_size());
                if self.request_bytes > max {
                    self.refuse_off(envoy);
                    return Status::StopIterationNoBuffer;
                }
            }
            if self.prebuffer {
                if !end_of_stream {
                    return Status::StopIterationAndBuffer;
                }
                self.prebuffer = false;
                self.reserved = None;
            }
            return Status::Continue;
        }
        self.restore_buffer_limit(envoy);
        // Counted here as well as in the flow, from the first byte, so that
        // the limit holds once the flow is no longer entered.
        self.request_bytes = self
            .request_bytes
            .saturating_add(envoy.get_received_request_body_size());
        if self.failed == Failed::Allowing
            && self
                .max_body_bytes
                .is_some_and(|max| self.request_bytes > max)
        {
            self.failed = Failed::Denied;
            let turn = Turn {
                step: Step::Block(413),
                decision: None,
                note: Some("body-too-large"),
            };
            self.apply(envoy, turn, 0);
            return Status::StopIterationNoBuffer;
        }
        let turn = {
            let pieces = envoy.get_received_request_body().unwrap_or_default();
            let chunks: Vec<&[u8]> = pieces.iter().map(|piece| piece.as_slice()).collect();
            self.guarded(true, |flow| flow.request_body(&chunks, end_of_stream))
        };
        let held = envoy.get_buffered_request_body_size() + envoy.get_received_request_body_size();
        match self.apply(envoy, turn, held) {
            Step::Pass => {
                self.after_request_decided();
                // A held body goes on before it is all here: from now it
                // holds the backend's connection, and takes its place.
                if let Some((route, client)) = self.pending.take() {
                    if !self.bulkhead_turn(envoy, &route, end_of_stream, client) {
                        return Status::StopIterationNoBuffer;
                    }
                }
                // Let on with its copy kept for a later rule and no place
                // to pace it: the rest must not stall for good.
                if !end_of_stream
                    && self.slot.is_none()
                    && self.flow.as_ref().is_some_and(Flow::kept_body)
                {
                    self.watch(envoy, crate::bulkhead::Slot::idle());
                }
                Status::Continue
            }
            Step::Hold => {
                self.make_room(envoy, held);
                Status::StopIterationAndBuffer
            }
            Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                self.after_request_decided();
                Status::StopIterationNoBuffer
            }
        }
    }

    /// Raises this stream's buffer limit to what the proxy will hold once
    /// this piece is buffered. The route lets the proxy buffer little; the
    /// flow has counted these bytes against the process ceiling before
    /// holding them, so the raise goes no further than what is counted.
    /// Past the limit the proxy would answer 413 on its own.
    fn make_room<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF, held: usize) {
        let limit = envoy.get_buffer_limit();
        if limit < held as u64 {
            self.lowered_limit.get_or_insert(limit);
            envoy.set_buffer_limit(held as u64);
        }
    }

    fn after_request_decided(&mut self) {
        if self.lowered_limit.is_some() {
            self.restore_limit = true;
        }
        // A body only watched while held is held no more: what follows goes
        // on, paced only where it takes a place (`pending`), never cut as a
        // long stream to a backend that has no bulkhead.
        if self.slot.as_ref().is_some_and(|slot| !slot.placed()) {
            self.slot = None;
        }
    }

    /// Puts the limit back once the held body has left the proxy's buffer.
    /// Not in the callback that lets it go: lowering the limit under what is
    /// still buffered there is what makes the proxy answer 413.
    fn restore_buffer_limit<EHF: EnvoyHttpFilter>(&mut self, envoy: &mut EHF) {
        if !self.restore_limit || envoy.get_buffered_request_body_size() > 0 {
            return;
        }
        if let Some(limit) = self.lowered_limit.take() {
            envoy.set_buffer_limit(limit);
        }
        self.restore_limit = false;
    }

    fn handle_request_trailers<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_trailers_status {
        use abi::envoy_dynamic_module_type_on_http_filter_request_trailers_status as Status;
        self.slot = None;
        self.pending = None;
        self.prebuffer = false;
        self.reserved = None;
        if self.off {
            return if self.failed == Failed::Denied {
                Status::StopIteration
            } else {
                Status::Continue
            };
        }
        let turn = self.guarded(true, Flow::request_trailers);
        let step = self.apply(envoy, turn, 0);
        if step != Step::Hold {
            self.after_request_decided();
        }
        match step {
            Step::Pass => Status::Continue,
            Step::Hold | Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                Status::StopIteration
            }
        }
    }

    fn handle_response_headers<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_headers_status {
        use abi::envoy_dynamic_module_type_on_http_filter_response_headers_status as Status;
        self.room_reply(envoy);
        if self.off {
            // Nothing to inspect; a refusal of this filter's own goes out
            // as it does on any route. The statistics take the two headers
            // a page view is told by, and nothing else of the response.
            if let Some(sample) = self.traffic.as_mut() {
                sample.status = envoy
                    .get_response_header_values(":status")
                    .first()
                    .and_then(|code| std::str::from_utf8(code.as_slice()).ok()?.parse().ok())
                    .filter(|code| (100..=599).contains(code));
                sample.html = envoy
                    .get_response_header_values("content-type")
                    .iter()
                    .any(|value| is_html(value.as_slice()));
            }
            return Status::Continue;
        }
        // The request body is gone by now, or never left: whichever, the
        // response gets the route's own limit, not the raised one.
        self.restore_buffer_limit(envoy);
        let response = read_response(envoy);
        if let Some(sample) = self.traffic.as_mut() {
            sample.status = Some(response.status).filter(|code| (100..=599).contains(code));
            sample.html = response
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case(b"content-type") && is_html(value));
        }
        let turn = self.guarded(false, |flow| flow.response_headers(response, end_of_stream));
        match self.apply(envoy, turn, 0) {
            Step::Pass => Status::Continue,
            Step::Hold | Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                Status::StopIteration
            }
        }
    }

    fn handle_response_body<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
        end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_body_status {
        use abi::envoy_dynamic_module_type_on_http_filter_response_body_status as Status;
        if self.off {
            return Status::Continue;
        }
        let turn = {
            let pieces = envoy.get_received_response_body().unwrap_or_default();
            let chunks: Vec<&[u8]> = pieces.iter().map(|piece| piece.as_slice()).collect();
            self.guarded(false, |flow| flow.response_body(&chunks, end_of_stream))
        };
        let held =
            envoy.get_buffered_response_body_size() + envoy.get_received_response_body_size();
        match self.apply(envoy, turn, held) {
            Step::Pass => Status::Continue,
            Step::Hold => Status::StopIterationAndBuffer,
            Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                Status::StopIterationNoBuffer
            }
        }
    }

    fn handle_response_trailers<EHF: EnvoyHttpFilter>(
        &mut self,
        envoy: &mut EHF,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_trailers_status {
        use abi::envoy_dynamic_module_type_on_http_filter_response_trailers_status as Status;
        if self.off {
            return Status::Continue;
        }
        let turn = self.guarded(false, Flow::response_trailers);
        match self.apply(envoy, turn, 0) {
            Step::Pass => Status::Continue,
            Step::Hold | Step::Block(_) | Step::Challenge(_) | Step::Limit(_) | Step::Drop => {
                Status::StopIteration
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every tunnel opened is an event, whatever event_clean says; passes
    // chosen by route or format are not.
    #[test]
    fn a_tunnel_is_always_an_event() {
        assert!(!chosen_pass("tunnel"));
        for reason in [
            "route-off",
            "default-route-policy",
            "grpc-headers-only",
            "response-body-off",
        ] {
            assert!(chosen_pass(reason), "{reason}");
        }
        assert!(!chosen_pass("no-route-policy"));
    }

    #[test]
    fn reads_the_address_the_proxy_reports() {
        let v4: IpAddr = "203.0.113.7".parse().expect("address");
        let v6: IpAddr = "2001:db8::1".parse().expect("address");
        assert_eq!(source_address(b"203.0.113.7:4711"), Some(v4));
        assert_eq!(source_address(b"203.0.113.7"), Some(v4));
        assert_eq!(source_address(b"[2001:db8::1]:4711"), Some(v6));
        assert_eq!(source_address(b"/var/run/socket"), None);
        assert_eq!(source_address(b""), None);
    }

    #[test]
    fn request_bytes_cannot_break_out_of_a_log_field() {
        assert_eq!(quoted(b"plain text ~"), "plain text ~");
        assert_eq!(quoted(b"a\"] [id \"1"), "a\\x22] [id \\x221");
        assert_eq!(quoted(b"line\r\nnext\\"), "line\\x0d\\x0anext\\x5c");
        assert_eq!(quoted(&[0xff, 0x00]), "\\xff\\x00");
        assert!(quoted(&[b'a'; 600]).ends_with("a..."));
    }

    use std::sync::Mutex;

    /// A filter loaded the way the proxy loads one. Each test takes a window
    /// of its own, since configurations of the same settings share a table.
    fn filter(tag: &str, window: u32, settings: &str) -> (Filter, std::path::PathBuf) {
        let file = crate::challenge::tests::key_file(
            &format!("filter-{tag}"),
            &crate::challenge::tests::good_key_text(),
        );
        let dir = file.parent().expect("dir").to_path_buf();
        let rules = dir.join("rules.conf");
        std::fs::write(
            &rules,
            "SecRuleEngine On\nSecRule ARGS:probe \"@streq 1\" \"id:5,phase:1,pass,tag:'attack-xss',severity:'CRITICAL'\"\n\
             SecRule ARGS:deny \"@streq 1\" \"id:6,phase:1,deny,status:451\"\n",
        )
        .expect("write");
        let text = format!(
            "version 1\nrules {}\nchallenge_key_file {}\nbehavior_window {window}\n{settings}",
            rules.display(),
            file.display()
        );
        let parsed = crate::config::parse(text.as_bytes()).expect("valid");
        let shared = Arc::new(crate::config::load(parsed).expect("loads").shared);
        let id = EnvoyCounterVecId(0);
        let filter = Filter::new(
            shared,
            Counters {
                decisions: id,
                uninspected: id,
                capacity: id,
                behavior: id,
                events_dropped: id,
                challenge: id,
                waiting_room: id,
                traffic_folded: EnvoyCounterId(0),
            },
        );
        (filter, dir)
    }

    fn proxy(path: &'static str, headers: &[(&'static str, &'static str)]) -> MockEnvoyHttpFilter {
        proxy_as("GET", path, headers, None)
    }

    fn proxy_as(
        method: &'static str,
        path: &'static str,
        headers: &[(&'static str, &'static str)],
        id: Option<&'static str>,
    ) -> MockEnvoyHttpFilter {
        mock(method, path, headers, id, None, true).0
    }

    /// The labels counted, in order.
    type Counted = Arc<Mutex<Vec<String>>>;

    thread_local! {
        /// The stream's buffer limit the mock reports; unlimited unless a
        /// test sets it, and then what the filter last set.
        static BUFFER_LIMIT: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
        /// The cluster the route picked, as the mock reports it; none unless
        /// a test names one.
        static CLUSTER: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    }

    /// `route` is what the proxy found for the route; without `copies`, a
    /// read of all the request headers fails the test.
    fn mock(
        method: &'static str,
        path: &'static str,
        headers: &[(&'static str, &'static str)],
        id: Option<&'static str>,
        route: Option<Arc<RoutePolicy>>,
        copies: bool,
    ) -> (MockEnvoyHttpFilter, Counted) {
        let mut envoy = MockEnvoyHttpFilter::default();
        let mut all = vec![
            (":method", method),
            (":path", path),
            (":authority", "shop.example"),
        ];
        all.extend_from_slice(headers);
        let whole = all.clone();
        if copies {
            envoy.expect_get_request_headers().returning(move || {
                whole
                    .iter()
                    .map(|(name, value)| {
                        (
                            EnvoyBuffer::new(name.as_bytes()),
                            EnvoyBuffer::new(value.as_bytes()),
                        )
                    })
                    .collect()
            });
        }
        envoy.expect_get_attribute_string().returning(|attribute| {
            use abi::envoy_dynamic_module_type_attribute_id as Id;
            match attribute {
                Id::SourceAddress => Some(EnvoyBuffer::new(b"203.0.113.7:4711")),
                Id::RequestProtocol => Some(EnvoyBuffer::new(b"HTTP/1.1")),
                _ => None,
            }
        });
        let named = all.clone();
        envoy
            .expect_get_request_header_value()
            .returning(move |name| match (name, id) {
                ("x-request-id", Some(id)) => Some(EnvoyBuffer::new(id.as_bytes())),
                ("x-request-id", None) => None,
                _ => named
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| EnvoyBuffer::new(value.as_bytes())),
            });
        let named = all.clone();
        envoy
            .expect_get_request_header_values()
            .returning(move |name| {
                named
                    .iter()
                    .filter(|(key, _)| *key == name)
                    .map(|(_, value)| EnvoyBuffer::new(value.as_bytes()))
                    .collect()
            });
        envoy
            .expect_get_most_specific_route_config()
            .returning(move || {
                route
                    .clone()
                    .map(|route| Arc::new(route) as Arc<dyn std::any::Any>)
            });
        envoy.expect_new_scheduler().returning(|| {
            let mut scheduler = MockEnvoyHttpFilterScheduler::new();
            scheduler.expect_commit().return_const(());
            Box::new(scheduler)
        });
        envoy.expect_get_cluster_name().returning(|| {
            CLUSTER
                .with(std::cell::Cell::get)
                .map(|name| EnvoyBuffer::new(name.as_bytes()))
        });
        envoy
            .expect_get_buffer_limit()
            .returning(|| BUFFER_LIMIT.with(std::cell::Cell::get));
        envoy.expect_set_dynamic_metadata_string().return_const(());
        let counted: Counted = Arc::default();
        let kept = Arc::clone(&counted);
        envoy
            .expect_increment_counter_vec()
            .returning(move |_, labels, _| {
                kept.lock().expect("not poisoned").push(labels.join("/"));
                Ok(())
            });
        (envoy, counted)
    }

    /// What the mock is told to send, for the test to look at.
    type Sent = Arc<Mutex<Vec<Reply>>>;
    /// Status, headers and body of one reply.
    type Reply = (u32, Vec<(String, Vec<u8>)>, Option<Vec<u8>>);

    fn capture(envoy: &mut MockEnvoyHttpFilter) -> Sent {
        let sent: Sent = Arc::default();
        let kept = Arc::clone(&sent);
        envoy
            .expect_send_response()
            .returning(move |status, headers, body, _| {
                kept.lock().expect("not poisoned").push((
                    status,
                    headers
                        .iter()
                        .map(|(name, value)| ((*name).to_string(), value.to_vec()))
                        .collect(),
                    body.map(<[u8]>::to_vec),
                ));
            });
        sent
    }

    fn header_of<'a>(sent: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
        sent.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_slice())
    }

    fn room_settings(mode: &str, name: &str) -> String {
        format!(
            "version 1\nmode {mode}\nroute_namespace wr\nroute_name {name}\nwaiting_room 1 300\n"
        )
    }

    fn on_route(
        path: &'static str,
        headers: &[(&'static str, &'static str)],
        route: &Arc<RoutePolicy>,
    ) -> MockEnvoyHttpFilter {
        mock("GET", path, headers, None, Some(Arc::clone(route)), true).0
    }

    fn headers_status(
        filter: &mut Filter,
        envoy: &mut MockEnvoyHttpFilter,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_request_headers_status {
        HttpFilter::on_request_headers(filter, envoy, true)
    }

    #[test]
    fn the_waiting_room_lets_one_in_and_queues_the_next() {
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        for (mode, name) in [("block", "inspected"), ("off", "uninspected")] {
            let route = route_policy(&room_settings(mode, name));
            let (mut first, dir) = filter(&format!("room-{name}"), 81, "mode block\n");
            let mut envoy = on_route("/", &[], &route);
            assert!(
                matches!(headers_status(&mut first, &mut envoy), Status::Continue),
                "{mode}"
            );
            let (token, https, idle, native, _) = first.room_out.clone().expect("admitted");
            assert!(token.starts_with("w1.k1.") && !https && idle == 300 && !native);

            // The next one waits: not navigating, so a 503 it can retry.
            let (mut second, _) = filter(&format!("room-{name}-2"), 81, "mode block\n");
            let mut envoy = on_route("/api", &[], &route);
            let sent = capture(&mut envoy);
            assert!(matches!(
                headers_status(&mut second, &mut envoy),
                Status::StopIteration
            ));
            let ticket = {
                let sent = sent.lock().expect("not poisoned");
                let (code, headers, body) = &sent[0];
                assert_eq!(*code, 503, "{mode}");
                assert_eq!(header_of(headers, "retry-after"), Some(&b"5"[..]));
                assert_eq!(header_of(headers, "mxwaf-queue"), Some(&b"0"[..]));
                assert_eq!(body.as_deref(), Some(crate::waiting_room::WAIT_BODY));
                String::from_utf8(
                    header_of(headers, "mxwaf-queue-ticket")
                        .expect("ticket")
                        .to_vec(),
                )
                .unwrap()
            };
            assert!(ticket.starts_with("q1.k1."));

            // A browser navigating is sent to the page, with the ticket.
            let (mut third, _) = filter(&format!("room-{name}-3"), 81, "mode block\n");
            let mut envoy = on_route(
                "/a b",
                &[
                    ("sec-fetch-mode", "navigate"),
                    ("sec-fetch-dest", "document"),
                ],
                &route,
            );
            let sent = capture(&mut envoy);
            assert!(matches!(
                headers_status(&mut third, &mut envoy),
                Status::StopIteration
            ));
            {
                let sent = sent.lock().expect("not poisoned");
                let (code, headers, _) = &sent[0];
                assert_eq!(*code, 302);
                assert_eq!(
                    header_of(headers, "location"),
                    Some(&b"/.mxwaf/queue?r=/a%20b&n=0"[..])
                );
                let cookie = header_of(headers, "set-cookie").expect("cookie");
                assert!(
                    cookie.starts_with(b"mxwaf-queue=q1.") && cookie.ends_with(b"Max-Age=3600")
                );
            }

            // The page itself is never queued.
            let (mut page, _) = filter(&format!("room-{name}-4"), 81, "mode block\n");
            let mut envoy = on_route("/.mxwaf/queue?r=/", &[], &route);
            assert!(matches!(
                headers_status(&mut page, &mut envoy),
                Status::Continue
            ));

            // The page polls the address it came for: still full, still 503.
            let (mut check, _) = filter(&format!("room-{name}-5"), 81, "mode block\n");
            let ticket_header: &'static str = Box::leak(ticket.into_boxed_str());
            let mut envoy = on_route(
                "/.mxwaf/queue/check",
                &[("mxwaf-queue-ticket", ticket_header)],
                &route,
            );
            envoy
                .expect_remove_request_header()
                .withf(|name| name == "mxwaf-queue-ticket")
                .times(1)
                .return_const(true);
            let sent = capture(&mut envoy);
            assert!(matches!(
                headers_status(&mut check, &mut envoy),
                Status::StopIteration
            ));
            assert_eq!(sent.lock().expect("not poisoned")[0].0, 503);

            // The one in comes back with its admission, which is taken off.
            let (mut back, _) = filter(&format!("room-{name}-6"), 81, "mode block\n");
            let token_header: &'static str = Box::leak(token.into_boxed_str());
            let mut envoy = on_route("/", &[("mxwaf-admit", token_header)], &route);
            envoy
                .expect_remove_request_header()
                .withf(|name| name == "mxwaf-admit")
                .times(1)
                .return_const(true);
            assert!(matches!(
                headers_status(&mut back, &mut envoy),
                Status::Continue
            ));
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn room_cookies_come_off_and_the_others_stay() {
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let route = route_policy(&room_settings("block", "cookie"));
        let (mut filter, dir) = filter("room-cookie", 82, "mode block\n");
        let mut envoy = on_route("/", &[("cookie", "a=1; mxwaf-admit=forged; b=2")], &route);
        envoy
            .expect_set_request_header()
            .withf(|name, value| name == "cookie" && value == b"a=1; b=2")
            .times(1)
            .return_const(true);
        envoy
            .expect_remove_request_header()
            .withf(|name| name == "cookie")
            .times(1)
            .return_const(true);
        // A forged admission counts for nothing: it is the first in anyway.
        assert!(matches!(
            headers_status(&mut filter, &mut envoy),
            Status::Continue
        ));
        assert!(filter.room_out.is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn challenged_clients_are_answered_before_the_room() {
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let route = route_policy(&format!(
            "{}behavior on\nbehavior_score 5 challenge\n",
            room_settings("block", "challenged")
        ));
        let (mut first, dir) = filter("room-challenge", 83, "mode block\n");
        let mut envoy = on_route("/", &[], &route);
        assert!(matches!(
            headers_status(&mut first, &mut envoy),
            Status::Continue
        ));
        // The room is full; a client the behaviour layer challenges gets the
        // challenge, not a place in the queue.
        let (mut second, _) = filter("room-challenge-2", 83, "mode block\n");
        let mut envoy = on_route("/?probe=1", &[], &route);
        let sent = capture(&mut envoy);
        assert!(matches!(
            headers_status(&mut second, &mut envoy),
            Status::StopIteration
        ));
        let sent = sent.lock().expect("not poisoned");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, 429, "challenged first");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn passes_come_off_even_on_a_route_that_is_off() {
        let (mut filter, dir) = filter("off", 71, "mode off\n");
        let mut envoy = proxy(
            "/",
            &[
                (
                    "cookie",
                    "keep=1; mxwaf-pass=one; __Host-mxwaf-pass=two; other=2",
                ),
                ("mxwaf-pass", "three"),
            ],
        );
        envoy
            .expect_set_request_header()
            .withf(|name, value| name == "cookie" && value == b"keep=1; other=2")
            .times(1)
            .return_const(true);
        envoy
            .expect_remove_request_header()
            .withf(|name| name == "mxwaf-pass" || name == "cookie")
            .times(2)
            .return_const(true);
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, true);
        assert!(matches!(status, Status::Continue));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_pass_the_proxy_will_not_remove_stops_the_request() {
        let (mut filter, dir) = filter("stuck", 72, "mode block\n");
        let mut envoy = proxy("/", &[("mxwaf-pass", "one")]);
        envoy.expect_remove_request_header().return_const(false);
        let sent = capture(&mut envoy);
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, true);
        assert!(matches!(status, Status::StopIteration));
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 500);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_demand_is_what_the_design_says() {
        let settings = "mode block\nbehavior on\nbehavior_score 5 challenge\n";
        let (mut first, dir) = filter("demand", 73, settings);
        // A client that is no browser: the 429, on reaching the threshold.
        let mut envoy = proxy("/?probe=1", &[]);
        let sent = capture(&mut envoy);
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let status = HttpFilter::on_request_headers(&mut first, &mut envoy, true);
        assert!(matches!(status, Status::StopIteration));
        {
            let sent = sent.lock().expect("not poisoned");
            let (code, headers, body) = &sent[0];
            assert_eq!(*code, 429);
            assert_eq!(
                header_of(headers, "content-type"),
                Some(&b"application/json"[..])
            );
            assert_eq!(header_of(headers, "cache-control"), Some(&b"no-store"[..]));
            assert_eq!(
                header_of(headers, "mxwaf-challenge"),
                Some(&b"/.mxwaf/challenge/new"[..])
            );
            assert_eq!(
                body.as_deref(),
                Some(
                    &br#"{"reason":"challenge-required","challenge":"/.mxwaf/challenge/new"}"#[..]
                )
            );
        }
        // A browser, from then on: the 302, unread.
        let mut second = Filter::new(Arc::clone(&first.shared), first.counters);
        let mut envoy = proxy(
            "/a b?c=d",
            &[
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        );
        let sent = capture(&mut envoy);
        let status = HttpFilter::on_request_headers(&mut second, &mut envoy, true);
        assert!(matches!(status, Status::StopIteration));
        let sent = sent.lock().expect("not poisoned");
        let (code, headers, body) = &sent[0];
        assert_eq!(*code, 302);
        assert_eq!(
            header_of(headers, "location"),
            Some(&b"/.mxwaf/challenge?r=/a%20b%3Fc%3Dd"[..])
        );
        assert_eq!(header_of(headers, "cache-control"), Some(&b"no-store"[..]));
        assert_eq!(*body, None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_rate_limit_answers_429_with_retry_after_and_grpc_status_8() {
        let settings = "behavior_rate_max_entries 4321\nmode block\nbehavior on\n\
                        behavior_rate filter-burst address prefix / * 1 30 limit\n";
        let (mut first, dir) = filter("rate", 74, settings);
        let mut envoy = proxy("/", &[]);
        let sent = capture(&mut envoy);
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let status = HttpFilter::on_request_headers(&mut first, &mut envoy, true);
        assert!(matches!(status, Status::Continue));
        let mut second = Filter::new(Arc::clone(&first.shared), first.counters);
        let status = HttpFilter::on_request_headers(&mut second, &mut envoy, true);
        assert!(matches!(status, Status::StopIteration));
        let sent = sent.lock().expect("not poisoned");
        assert_eq!(sent.len(), 1);
        let (code, headers, body) = &sent[0];
        assert_eq!(*code, 429);
        let retry_after: u32 = std::str::from_utf8(header_of(headers, "retry-after").expect("set"))
            .expect("ascii")
            .parse()
            .expect("a number");
        assert!((1..=30).contains(&retry_after), "{retry_after}");
        assert_eq!(header_of(headers, "grpc-status"), Some(&b"8"[..]));
        assert_eq!(header_of(headers, "cache-control"), Some(&b"no-store"[..]));
        assert_eq!(
            header_of(headers, "content-type"),
            Some(&b"text/plain; charset=utf-8"[..])
        );
        assert_eq!(body.as_deref(), Some(&b"Too many requests.\n"[..]));
        std::fs::remove_dir_all(dir).ok();
    }

    const NAVIGATE: [(&str, &str); 2] = [
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ];

    /// The policy a page needs: its inline style sheet's hash, computed here
    /// from the bytes sent.
    fn policy_for(page: &str) -> String {
        let start = page.find("<style>").expect("style") + "<style>".len();
        let end = page.find("</style>").expect("closed");
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&page.as_bytes()[start..end]);
        format!(
            "default-src 'none'; style-src 'sha256-{}'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            crate::block_page::base64(digest.as_slice())
        )
    }

    /// Blocks one request by rule 6 and returns what was sent.
    fn blocked(tag: &str, window: u32, settings: &str, envoy: MockEnvoyHttpFilter) -> Reply {
        let (mut filter, dir) = filter(tag, window, &format!("mode block\n{settings}"));
        let mut envoy = envoy;
        let sent = capture(&mut envoy);
        use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as Status;
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, true);
        assert!(matches!(status, Status::StopIteration));
        std::fs::remove_dir_all(dir).ok();
        let mut sent = sent.lock().expect("not poisoned");
        assert_eq!(sent.len(), 1);
        sent.remove(0)
    }

    #[test]
    fn a_browser_navigating_is_shown_the_page_under_its_policy() {
        let envoy = proxy_as("GET", "/?deny=1", &NAVIGATE, Some("abc-123\"<x>"));
        let (code, headers, body) = blocked("page", 75, "", envoy);
        assert_eq!(code, 451, "the block's own status");
        let header = |name| header_of(&headers, name);
        assert_eq!(
            header("content-type"),
            Some(&b"text/html; charset=utf-8"[..])
        );
        assert_eq!(header("cache-control"), Some(&b"no-store"[..]));
        assert_eq!(header("x-content-type-options"), Some(&b"nosniff"[..]));
        assert_eq!(header("referrer-policy"), Some(&b"no-referrer"[..]));
        assert_eq!(header("grpc-status"), Some(&b"2"[..]));
        let body = String::from_utf8(body.expect("a page")).expect("UTF-8");
        assert!(body.starts_with("<!doctype html>"));
        // The id as the module keeps it: what could break out is gone.
        assert!(body.contains("<dd>abc-123x</dd>"), "{body}");
        assert!(!body.contains("deny"), "nothing of the request");
        assert!(!body.contains("shop.example"));
        assert_eq!(
            header("content-security-policy"),
            Some(policy_for(&body).as_bytes())
        );
    }

    #[test]
    fn a_head_navigation_is_handed_the_whole_page() {
        let envoy = proxy_as("HEAD", "/?deny=1", &NAVIGATE, None);
        let (code, headers, body) = blocked("head", 76, "", envoy);
        assert_eq!(code, 451);
        assert_eq!(
            header_of(&headers, "content-type"),
            Some(&b"text/html; charset=utf-8"[..])
        );
        assert!(header_of(&headers, "content-security-policy").is_some());
        // Envoy sends no body on HEAD, and keeps content-type only if given one.
        assert!(body.expect("a page").starts_with(b"<!doctype html>"));
    }

    #[test]
    fn everyone_else_keeps_the_plain_answer() {
        for (index, (method, list)) in [
            ("GET", &[("accept", "application/json")][..]),
            (
                "GET",
                &[("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")][..],
            ),
            ("POST", &NAVIGATE[..]),
            ("POST", &[("content-type", "application/grpc")][..]),
            (
                "GET",
                &[
                    ("accept", "text/html"),
                    ("content-type", "application/grpc-web"),
                ][..],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let envoy = proxy_as(method, "/?deny=1", list, Some("id-1"));
            let (code, headers, body) = blocked("plain", 77 + index as u32, "", envoy);
            assert_eq!(code, 451, "{method} {list:?}");
            assert_eq!(
                headers,
                vec![
                    (
                        "content-type".to_string(),
                        b"text/plain; charset=utf-8".to_vec()
                    ),
                    ("grpc-status".to_string(), b"2".to_vec()),
                ],
                "{method} {list:?}"
            );
            assert_eq!(body.as_deref(), Some(BLOCK_BODY), "{method} {list:?}");
        }
    }

    #[test]
    fn the_configured_page_is_the_one_sent() {
        let envoy = proxy_as("GET", "/?deny=1", &NAVIGATE, None);
        let settings = "block_page_title 已拦截 <b>\nblock_page_message 一行\\n两行\n\
                        block_page_brand 示例商城\nblock_page_brand_line off\nblock_page_color #00A870\n";
        let (_, headers, body) = blocked("configured", 83, settings, envoy);
        let body = String::from_utf8(body.expect("a page")).expect("UTF-8");
        assert!(body.contains("<h1>已拦截 &lt;b&gt;</h1>"));
        assert!(body.contains("<p class=\"mx-msg\">一行\n两行</p>"));
        assert!(body.contains("<div class=\"mx-site\">示例商城</div>"));
        assert!(!body.contains("MXWAF"));
        assert!(body.contains("<style>:root{--mx-brand:#00A870}\n"));
        assert!(body.contains("<dd>-</dd>"));
        assert_eq!(
            header_of(&headers, "content-security-policy"),
            Some(policy_for(&body).as_bytes())
        );
    }

    fn route_policy(text: &str) -> Arc<RoutePolicy> {
        Arc::new(crate::config::parse_route(text.as_bytes()).expect("valid"))
    }

    /// A request with its body to come takes a place; past the backend's
    /// share the next is refused at once; the body's end gives it back. On
    /// a route with the WAF off (a body of unknown length, so not collected
    /// first; a held body on a route with it on is only watched, below).
    #[test]
    fn the_bulkhead_holds_slow_bodies_to_a_share() {
        {
            let (mode, cluster) = ("off", "edge/bh-off.80");
            CLUSTER.with(|c| c.set(Some(cluster)));
            let route = route_policy(&format!("version 1\nmode {mode}\nbulkhead {cluster} 1 1\n"));
            let (mut first, dir) = filter(&format!("bh-{mode}"), 95, "mode block\n");
            let (mut envoy, _) = mock("POST", "/up", &[], None, Some(Arc::clone(&route)), true);
            let status = HttpFilter::on_request_headers(&mut first, &mut envoy, false);
            assert!(
                !matches!(status, HeadersStatus::StopIteration) || mode == "block",
                "{mode}"
            );
            assert_eq!(crate::bulkhead::count_of(cluster), 1, "{mode}: counted");

            let (mut second, _) = filter(&format!("bh-{mode}-2"), 95, "mode block\n");
            let (mut envoy2, _) = mock("POST", "/up", &[], None, Some(Arc::clone(&route)), true);
            let sent = capture(&mut envoy2);
            assert!(matches!(
                HttpFilter::on_request_headers(&mut second, &mut envoy2, false),
                HeadersStatus::StopIteration
            ));
            assert_eq!(
                sent.lock().expect("not poisoned")[0].0,
                503,
                "{mode}: refused"
            );
            // A capacity answer: a time to come back, RESOURCE_EXHAUSTED for
            // gRPC, and no block page.
            {
                let sent = sent.lock().expect("not poisoned");
                assert_eq!(
                    header_of(&sent[0].1, "retry-after"),
                    Some(&b"1"[..]),
                    "{mode}"
                );
                assert_eq!(
                    header_of(&sent[0].1, "grpc-status"),
                    Some(&b"8"[..]),
                    "{mode}"
                );
                assert_eq!(sent[0].2.as_deref(), Some(BUSY_BODY), "{mode}");
            }
            assert_eq!(
                crate::bulkhead::count_of(cluster),
                1,
                "{mode}: a refusal takes nothing"
            );

            // A request without a body never counts.
            let (mut short, _) = filter(&format!("bh-{mode}-3"), 95, "mode block\n");
            let (mut envoy3, _) = mock("GET", "/", &[], None, Some(Arc::clone(&route)), true);
            HttpFilter::on_request_headers(&mut short, &mut envoy3, true);
            assert_eq!(crate::bulkhead::count_of(cluster), 1);

            // The whole body in: given back, once; the filter's drop later
            // finds nothing more to give.
            first.slot = None;
            assert_eq!(crate::bulkhead::count_of(cluster), 0);
            drop(first);
            assert_eq!(crate::bulkhead::count_of(cluster), 0);
            CLUSTER.with(|c| c.set(None));
            std::fs::remove_dir_all(dir).ok();
        }
    }

    /// Round 4 H-A: a body held back before its request goes on holds no
    /// backend connection and takes no place: one held for inspection, or a
    /// small one collected first on a route with the WAF off. Its pace is
    /// watched all the same.
    #[test]
    fn a_body_held_back_is_watched_not_counted() {
        for (mode, cluster, headers) in [
            ("block", "edge/bh-held.80", &[][..]),
            ("off", "edge/bh-small.80", &[("content-length", "1024")][..]),
        ] {
            CLUSTER.with(|c| c.set(Some(cluster)));
            let route = route_policy(&format!("version 1\nmode {mode}\nbulkhead {cluster} 1 1\n"));
            let mut held = Vec::new();
            for n in 0..3 {
                let (mut f, dir) = filter(&format!("bh-w-{mode}-{n}"), 95, "mode block\n");
                let (mut envoy, _) =
                    mock("POST", "/up", headers, None, Some(Arc::clone(&route)), true);
                let sent = capture(&mut envoy);
                assert!(matches!(
                    HttpFilter::on_request_headers(&mut f, &mut envoy, false),
                    HeadersStatus::StopIteration
                ));
                assert!(
                    sent.lock().expect("not poisoned").is_empty(),
                    "{mode}: none refused"
                );
                let slot = f.slot.as_ref().expect("watched");
                assert!(!slot.placed(), "{mode}");
                assert_eq!(f.prebuffer, mode == "off", "{mode}");
                assert_eq!(f.pending.is_some(), mode == "block", "{mode}");
                held.push((f, dir));
            }
            assert_eq!(
                crate::bulkhead::count_of(cluster),
                0,
                "{mode}: nothing counted"
            );
            for (f, dir) in held {
                drop(f);
                std::fs::remove_dir_all(dir).ok();
            }
            CLUSTER.with(|c| c.set(None));
        }
    }

    /// Round 8 H-1: a body held for inspection on a route with no bulkhead
    /// line (an HTTP/2 backend's, file mode) is watched for its pace all the
    /// same: it holds the WAF's ceiling while it comes.
    #[test]
    fn a_held_body_is_watched_without_a_bulkhead() {
        CLUSTER.with(|c| c.set(Some("edge/h2-backend.80")));
        let route = route_policy("version 1\nmode block\n");
        let (mut f, dir) = filter("held-no-bulkhead", 95, "mode block\n");
        let (mut envoy, _) = mock(
            "POST",
            "/up",
            &[("content-length", "900000")],
            None,
            Some(route),
            true,
        );
        assert!(matches!(
            HttpFilter::on_request_headers(&mut f, &mut envoy, false),
            HeadersStatus::StopIteration
        ));
        let slot = f.slot.as_ref().expect("watched");
        assert!(!slot.placed());
        assert!(f.pending.is_none(), "no place to take later");
        // Decided and let on, the rest of a long stream is not paced.
        f.after_request_decided();
        assert!(f.slot.is_none(), "still watched once let on");
        drop(f);
        std::fs::remove_dir_all(dir).ok();
        CLUSTER.with(|c| c.set(None));
    }

    /// Round 10 H-1: a body held on a route with no cluster (a redirect, a
    /// direct answer) is held to the WAF's ceiling all the same: at the
    /// siege's pace while it is under siege, its network found under the
    /// route's name to be marked.
    #[test]
    fn a_held_body_on_a_route_with_no_cluster_is_paced_under_siege() {
        CLUSTER.with(|c| c.set(None));
        let route = route_policy("version 1\nmode block\n");
        let (mut f, dir) = filter("held-no-cluster", 95, "mode block\n");
        let max = f.shared.max_buffered_bytes;
        f.shared
            .buffered
            .fetch_add(max / 4 * 3 + 1, std::sync::atomic::Ordering::Relaxed);
        let (mut envoy, _) = mock(
            "POST",
            "/up",
            &[("content-length", "900000")],
            None,
            Some(route),
            true,
        );
        assert!(matches!(
            HttpFilter::on_request_headers(&mut f, &mut envoy, false),
            HeadersStatus::StopIteration
        ));
        let slot = f.slot.as_ref().expect("watched");
        assert_eq!(
            slot.first_check(),
            std::time::Duration::from_secs(1),
            "the siege's pace"
        );
        assert!(f.located.is_some(), "found under the route's name");
        f.shared
            .buffered
            .fetch_sub(max / 4 * 3 + 1, std::sync::atomic::Ordering::Relaxed);
        drop(f);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Round 5 M-1: a body collected first counts against the process's
    /// ceiling while it is collected; past the ceiling none is taken.
    #[test]
    fn a_collected_body_counts_against_the_ceiling() {
        let gauge = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let one = Reserved::take(&gauge, 64, 32).expect("fits");
        let two = Reserved::take(&gauge, 64, 32).expect("fits");
        assert!(Reserved::take(&gauge, 64, 1).is_none(), "over the ceiling");
        assert_eq!(gauge.load(std::sync::atomic::Ordering::Acquire), 64);
        drop(one);
        assert_eq!(gauge.load(std::sync::atomic::Ordering::Acquire), 32);
        drop(two);
        assert_eq!(gauge.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    /// The reviewer's H-1: a tunnel (a WebSocket upgrade) takes its place
    /// like any request with more to come, held to the pace until the
    /// backend answers, and gives it back then, whatever the answer: a real
    /// WebSocket is not cut for idling, a forged upgrade to a backend that
    /// never answers is. An ordinary upload keeps its place past the answer.
    #[test]
    fn a_tunnel_gives_its_place_back_once_answered() {
        for (mode, cluster) in [
            ("off", "edge/bh-tun-off.80"),
            ("block", "edge/bh-tun-on.80"),
        ] {
            CLUSTER.with(|c| c.set(Some(cluster)));
            let route = route_policy(&format!("version 1\nmode {mode}\nbulkhead {cluster} 5 5\n"));
            let upgrade = [
                ("upgrade", "websocket"),
                ("connection", "keep-alive, Upgrade"),
            ];
            let (mut tunnel, dir) = filter(&format!("bh-tun-{mode}"), 98, "mode block\n");
            let (mut envoy, _) = mock("GET", "/ws", &upgrade, None, Some(Arc::clone(&route)), true);
            envoy.expect_get_response_headers().returning(Vec::new);
            let _ = HttpFilter::on_request_headers(&mut tunnel, &mut envoy, false);
            assert_eq!(
                crate::bulkhead::count_of(cluster),
                1,
                "{mode}: counted until answered"
            );
            assert!(tunnel.tunnel, "{mode}");
            let _ = HttpFilter::on_response_headers(&mut tunnel, &mut envoy, false);
            assert!(tunnel.slot.is_none(), "{mode}");
            assert_eq!(
                crate::bulkhead::count_of(cluster),
                0,
                "{mode}: given back once answered"
            );

            let (mut upload, _) = filter(&format!("bh-up-{mode}"), 98, "mode block\n");
            let (mut envoy2, _) = mock("POST", "/up", &[], None, Some(Arc::clone(&route)), true);
            envoy2.expect_get_response_headers().returning(Vec::new);
            let _ = HttpFilter::on_request_headers(&mut upload, &mut envoy2, false);
            assert!(!upload.tunnel, "{mode}");
            let _ = HttpFilter::on_response_headers(&mut upload, &mut envoy2, false);
            // Held for inspection with the WAF on: watched, not yet placed.
            assert_eq!(
                crate::bulkhead::count_of(cluster),
                u32::from(mode == "off"),
                "{mode}: an upload keeps its place"
            );
            drop(upload);
            assert_eq!(crate::bulkhead::count_of(cluster), 0);
            drop(tunnel);
            CLUSTER.with(|c| c.set(None));
            std::fs::remove_dir_all(dir).ok();
        }
    }

    /// A filter destroyed with its body still arriving (a reset, a closed
    /// connection) gives its place back as it is dropped.
    #[test]
    fn a_destroyed_filter_gives_its_place_back() {
        let cluster = "edge/bh-drop.80";
        CLUSTER.with(|c| c.set(Some(cluster)));
        let route = route_policy(&format!("version 1\nmode off\nbulkhead {cluster} 5 5\n"));
        let (mut f, dir) = filter("bh-drop", 96, "mode block\n");
        let (mut envoy, _) = mock("POST", "/up", &[], None, Some(route), true);
        HttpFilter::on_request_headers(&mut f, &mut envoy, false);
        assert_eq!(crate::bulkhead::count_of(cluster), 1);
        drop(f);
        assert_eq!(crate::bulkhead::count_of(cluster), 0);
        CLUSTER.with(|c| c.set(None));
        std::fs::remove_dir_all(dir).ok();
    }

    /// A body too slow after its grace loses its place and gets one 408;
    /// a wake-up of another, or one after the answer, does nothing.
    #[test]
    fn a_slow_body_is_cut_once() {
        let cluster = "edge/bh-slow.80";
        CLUSTER.with(|c| c.set(Some(cluster)));
        let route = route_policy(&format!("version 1\nmode off\nbulkhead {cluster} 5 5\n"));
        let (mut f, dir) = filter("bh-slow", 97, "mode block\n");
        let (mut envoy, _) = mock("POST", "/up", &[], None, Some(route), true);
        let sent = capture(&mut envoy);
        HttpFilter::on_request_headers(&mut f, &mut envoy, false);
        assert_eq!(crate::bulkhead::count_of(cluster), 1);
        let id = f.slot.as_ref().and_then(|s| s.timer_id()).expect("armed");

        // Within its grace: judged on time, nothing sent.
        HttpFilter::on_scheduled(&mut f, &mut envoy, id);
        assert!(sent.lock().expect("not poisoned").is_empty());
        // Another place's wake-up: nothing.
        f.slot
            .as_mut()
            .expect("held")
            .age(std::time::Duration::from_secs(11));
        HttpFilter::on_scheduled(&mut f, &mut envoy, id + 1_000_000);
        assert!(sent.lock().expect("not poisoned").is_empty());
        assert_eq!(crate::bulkhead::count_of(cluster), 1);

        HttpFilter::on_scheduled(&mut f, &mut envoy, id);
        assert_eq!(sent.lock().expect("not poisoned").len(), 1);
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 408);
        assert!(f.slot.is_none());
        assert_eq!(crate::bulkhead::count_of(cluster), 0);

        // A late wake-up, after the answer: nothing more.
        HttpFilter::on_scheduled(&mut f, &mut envoy, id);
        assert_eq!(sent.lock().expect("not poisoned").len(), 1);
        drop(f);
        assert_eq!(crate::bulkhead::count_of(cluster), 0);
        CLUSTER.with(|c| c.set(None));
        std::fs::remove_dir_all(dir).ok();
    }

    /// A request over its network's share goes on, on trial; too slow in it,
    /// it gets one 503 and gives its place back.
    #[test]
    fn a_request_over_its_networks_share_is_tried_then_refused() {
        let cluster = "edge/bh-trial.80";
        CLUSTER.with(|c| c.set(Some(cluster)));
        let route = route_policy(&format!("version 1\nmode off\nbulkhead {cluster} 5 1\n"));
        let (mut first, dir) = filter("bh-trial", 99, "mode block\n");
        let (mut envoy, _) = mock("POST", "/up", &[], None, Some(Arc::clone(&route)), true);
        HttpFilter::on_request_headers(&mut first, &mut envoy, false);
        let (mut second, _) = filter("bh-trial-2", 99, "mode block\n");
        let (mut envoy2, _) = mock("POST", "/up", &[], None, Some(Arc::clone(&route)), true);
        let sent = capture(&mut envoy2);
        assert!(matches!(
            HttpFilter::on_request_headers(&mut second, &mut envoy2, false),
            HeadersStatus::Continue
        ));
        assert!(sent.lock().expect("not poisoned").is_empty(), "let on");
        assert_eq!(crate::bulkhead::count_of(cluster), 2);
        let id = second
            .slot
            .as_ref()
            .and_then(|s| s.timer_id())
            .expect("armed");
        second
            .slot
            .as_mut()
            .expect("held")
            .age(std::time::Duration::from_millis(1100));
        HttpFilter::on_scheduled(&mut second, &mut envoy2, id);
        assert_eq!(sent.lock().expect("not poisoned").len(), 1);
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 503);
        assert_eq!(crate::bulkhead::count_of(cluster), 1);
        HttpFilter::on_scheduled(&mut second, &mut envoy2, id);
        assert_eq!(sent.lock().expect("not poisoned").len(), 1, "once");
        drop((first, second));
        assert_eq!(crate::bulkhead::count_of(cluster), 0);
        CLUSTER.with(|c| c.set(None));
        std::fs::remove_dir_all(dir).ok();
    }

    /// A body keeping its pace keeps its place.
    #[test]
    fn a_body_on_pace_keeps_its_place() {
        let cluster = "edge/bh-pace.80";
        CLUSTER.with(|c| c.set(Some(cluster)));
        let route = route_policy(&format!("version 1\nmode off\nbulkhead {cluster} 5 5\n"));
        let (mut f, dir) = filter("bh-pace", 98, "mode block\n");
        let (mut envoy, _) = mock("POST", "/up", &[], None, Some(route), true);
        let sent = capture(&mut envoy);
        HttpFilter::on_request_headers(&mut f, &mut envoy, false);
        let id = f.slot.as_ref().and_then(|s| s.timer_id()).expect("armed");
        let slot = f.slot.as_mut().expect("held");
        slot.age(std::time::Duration::from_secs(11));
        slot.received(64 * 1024);
        HttpFilter::on_scheduled(&mut f, &mut envoy, id);
        assert!(sent.lock().expect("not poisoned").is_empty());
        assert_eq!(crate::bulkhead::count_of(cluster), 1);
        drop(f);
        assert_eq!(crate::bulkhead::count_of(cluster), 0);
        CLUSTER.with(|c| c.set(None));
        std::fs::remove_dir_all(dir).ok();
    }

    use abi::envoy_dynamic_module_type_on_http_filter_request_body_status as BodyStatus;
    use abi::envoy_dynamic_module_type_on_http_filter_request_headers_status as HeadersStatus;

    // The mock has no answer for a read of all the headers, of a body or of
    // the response: any such read fails the test.
    #[test]
    fn an_off_route_takes_passes_off_counts_and_copies_nothing() {
        let (mut filter, dir) = filter("fast-off", 90, "mode block\n");
        let route = route_policy("version 1\nmode off\n");
        let (mut envoy, counted) = mock(
            "GET",
            "/?deny=1",
            &[
                ("cookie", "keep=1; mxwaf-pass=one"),
                ("cookie", "__Host-mxwaf-pass=two; other=2"),
                ("mxwaf-pass", "three"),
            ],
            None,
            Some(route),
            false,
        );
        envoy
            .expect_set_request_header()
            .withf(|name, value| name == "cookie" && value == b"keep=1; other=2")
            .times(1)
            .return_const(true);
        envoy
            .expect_remove_request_header()
            .withf(|name| name == "mxwaf-pass" || name == "cookie")
            .times(2)
            .return_const(true);
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, false);
        assert!(matches!(status, HeadersStatus::Continue));
        assert!(filter.flow.is_none(), "no flow on a route that is off");
        assert!(!filter.looked, "the request was not read");
        assert_eq!(*counted.lock().expect("not poisoned"), vec!["route-off"]);
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, true),
            BodyStatus::Continue
        ));
        use abi::envoy_dynamic_module_type_on_http_filter_response_body_status as Out;
        use abi::envoy_dynamic_module_type_on_http_filter_response_headers_status as Head;
        assert!(matches!(
            HttpFilter::on_response_headers(&mut filter, &mut envoy, false),
            Head::Continue
        ));
        assert!(matches!(
            HttpFilter::on_response_body(&mut filter, &mut envoy, true),
            Out::Continue
        ));
        assert_eq!(counted.lock().expect("not poisoned").len(), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_off_route_writes_its_event_when_clean_ones_are_wanted() {
        let events = std::env::temp_dir().join(format!(
            "mxwaf-filter-off-events-{}.log",
            std::process::id()
        ));
        std::fs::remove_file(&events).ok();
        let settings = format!(
            "mode block\nevent_log {}\nevent_clean on\n",
            events.display()
        );
        let (mut filter, dir) = filter("fast-off-event", 91, &settings);
        let route = route_policy("version 1\nmode off\nroute_namespace shop\nroute_name web\n");
        let (mut envoy, counted) = mock("GET", "/a?b=c", &[], Some("id-7"), Some(route), true);
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, true);
        assert!(matches!(status, HeadersStatus::Continue));
        assert!(filter.flow.is_none());
        assert_eq!(*counted.lock().expect("not poisoned"), vec!["route-off"]);
        // Lines go out from a writer thread of their own.
        let mut written = String::new();
        for _ in 0..200 {
            written = std::fs::read_to_string(&events).unwrap_or_default();
            if written.ends_with('\n') {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(written.contains("route-off"), "{written}");
        assert!(
            written.contains("\"/a\""),
            "the path, without its query: {written}"
        );
        assert!(written.contains("shop.example"), "{written}");
        assert!(written.contains("id-7"), "{written}");
        std::fs::remove_file(&events).ok();
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_held_body_raises_its_own_streams_limit_and_puts_it_back() {
        // The route leaves the stream at the connection's 32 KiB; holding a
        // body raises this stream's limit only as far as what is held, and
        // the limit goes back once the body has left the proxy's buffer.
        BUFFER_LIMIT.with(|limit| limit.set(32 << 10));
        let route = route_policy("version 1\nmode block\ninspect_body_bytes 200000\n");
        let (mut filter, dir) = filter("raise-own", 95, "mode block\n");
        let (mut envoy, _) = mock(
            "POST",
            "/",
            &[("content-type", "application/octet-stream")],
            None,
            Some(route),
            true,
        );
        let received = Arc::new(Mutex::new(0_usize));
        let buffered = Arc::new(Mutex::new(0_usize));
        let set = Arc::new(Mutex::new(Vec::new()));
        let r = Arc::clone(&received);
        envoy
            .expect_get_received_request_body_size()
            .returning(move || *r.lock().expect("not poisoned"));
        let b = Arc::clone(&buffered);
        envoy
            .expect_get_buffered_request_body_size()
            .returning(move || *b.lock().expect("not poisoned"));
        envoy.expect_get_received_request_body().returning(|| None);
        let kept = Arc::clone(&set);
        envoy.expect_set_buffer_limit().returning(move |limit| {
            kept.lock().expect("not poisoned").push(limit);
            BUFFER_LIMIT.with(|cell| cell.set(limit));
        });
        envoy
            .expect_get_response_header_values()
            .returning(|_| Vec::new());
        envoy.expect_get_response_headers().returning(Vec::new);

        assert!(matches!(
            HttpFilter::on_request_headers(&mut filter, &mut envoy, false),
            HeadersStatus::StopIteration
        ));
        // Not raised on the headers: the request side waits for the body.
        assert!(set.lock().expect("not poisoned").is_empty());
        // 40000 bytes held: raised to exactly that before the proxy buffers.
        *received.lock().expect("not poisoned") = 40_000;
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, false),
            BodyStatus::StopIterationAndBuffer
        ));
        assert_eq!(*set.lock().expect("not poisoned"), vec![40_000]);
        // The last piece decides; buffered and arriving go on together.
        *buffered.lock().expect("not poisoned") = 40_000;
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, true),
            BodyStatus::Continue
        ));
        assert_eq!(*set.lock().expect("not poisoned"), vec![40_000, 80_000]);
        // Still buffered when the response starts: not lowered under it.
        let _ = HttpFilter::on_response_headers(&mut filter, &mut envoy, false);
        assert_eq!(*set.lock().expect("not poisoned"), vec![40_000, 80_000]);
        // Gone: the next callback puts the route's limit back.
        *buffered.lock().expect("not poisoned") = 0;
        let _ = HttpFilter::on_response_headers(&mut filter, &mut envoy, false);
        assert_eq!(
            *set.lock().expect("not poisoned"),
            vec![40_000, 80_000, 32 << 10]
        );
        BUFFER_LIMIT.with(|limit| limit.set(u64::MAX));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_body_decided_on_arrival_raises_nothing() {
        // Whole in one piece and decided at once: the proxy buffered nothing,
        // so the limit stays where the route put it.
        BUFFER_LIMIT.with(|limit| limit.set(32 << 10));
        let route = route_policy("version 1\nmode block\ninspect_body_bytes 200000\n");
        let (mut filter, dir) = filter("raise-none", 96, "mode block\n");
        let (mut envoy, _) = mock(
            "POST",
            "/",
            &[("content-type", "application/octet-stream")],
            None,
            Some(route),
            true,
        );
        envoy
            .expect_get_received_request_body_size()
            .returning(|| 40_000);
        envoy
            .expect_get_buffered_request_body_size()
            .returning(|| 0);
        envoy.expect_get_received_request_body().returning(|| None);
        let set = Arc::new(Mutex::new(Vec::<u64>::new()));
        let kept = Arc::clone(&set);
        envoy
            .expect_set_buffer_limit()
            .returning(move |limit| kept.lock().expect("not poisoned").push(limit));
        assert!(matches!(
            HttpFilter::on_request_headers(&mut filter, &mut envoy, false),
            HeadersStatus::StopIteration
        ));
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, true),
            BodyStatus::Continue
        ));
        assert!(set.lock().expect("not poisoned").is_empty());
        BUFFER_LIMIT.with(|limit| limit.set(u64::MAX));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_off_route_keeps_its_body_limit() {
        let route = route_policy("version 1\nmode off\nmax_body_bytes 10\n");
        // Declared over the limit: refused on the headers.
        let (mut filter, dir) = filter("fast-off-limit", 92, "mode block\n");
        let (mut envoy, counted) = mock(
            "POST",
            "/",
            &[("content-length", "11")],
            None,
            Some(Arc::clone(&route)),
            true,
        );
        let sent = capture(&mut envoy);
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, false);
        assert!(matches!(status, HeadersStatus::StopIteration));
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 413);
        assert_eq!(
            *counted.lock().expect("not poisoned"),
            vec!["body-too-large"]
        );
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, true),
            BodyStatus::StopIterationNoBuffer
        ));
        // Undeclared: counted as it arrives.
        let mut filter = Filter::new(Arc::clone(&filter.shared), filter.counters);
        let (mut envoy, counted) = mock("POST", "/", &[], None, Some(route), true);
        envoy
            .expect_get_received_request_body_size()
            .returning(|| 6);
        let sent = capture(&mut envoy);
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, false);
        assert!(matches!(status, HeadersStatus::Continue));
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, false),
            BodyStatus::Continue
        ));
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, false),
            BodyStatus::StopIterationNoBuffer
        ));
        assert!(matches!(
            HttpFilter::on_request_body(&mut filter, &mut envoy, true),
            BodyStatus::StopIterationNoBuffer
        ));
        let sent = sent.lock().expect("not poisoned");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, 413);
        assert_eq!(
            *counted.lock().expect("not poisoned"),
            vec!["route-off", "body-too-large"]
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_off_route_stops_on_a_pass_the_proxy_will_not_remove() {
        let (mut filter, dir) = filter("fast-off-stuck", 93, "mode block\n");
        let route = route_policy("version 1\nmode off\n");
        let (mut envoy, counted) = mock(
            "GET",
            "/",
            &[("mxwaf-pass", "one")],
            None,
            Some(route),
            true,
        );
        envoy.expect_remove_request_header().return_const(false);
        let sent = capture(&mut envoy);
        let status = HttpFilter::on_request_headers(&mut filter, &mut envoy, true);
        assert!(matches!(status, HeadersStatus::StopIteration));
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 500);
        assert_eq!(
            *counted.lock().expect("not poisoned"),
            vec!["pass-not-removed"]
        );
        std::fs::remove_dir_all(dir).ok();
    }

    // Each stream has a filter of its own: one on a route that is off leaves
    // nothing behind for the next, on a route that inspects.
    #[test]
    fn an_off_route_does_not_spare_the_next_stream() {
        let (mut first, dir) = filter("fast-off-next", 94, "mode block\n");
        let off = route_policy("version 1\nmode off\n");
        let (mut envoy, _) = mock("GET", "/?deny=1", &[], None, Some(off), false);
        let status = HttpFilter::on_request_headers(&mut first, &mut envoy, true);
        assert!(matches!(status, HeadersStatus::Continue));

        let on = route_policy("version 1\nmode block\n");
        let mut second = Filter::new(Arc::clone(&first.shared), first.counters);
        let (mut envoy, _) = mock("GET", "/?deny=1", &[], None, Some(on), true);
        let sent = capture(&mut envoy);
        let status = HttpFilter::on_request_headers(&mut second, &mut envoy, true);
        assert!(matches!(status, HeadersStatus::StopIteration));
        assert!(second.flow.is_some(), "inspected through the flow");
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 451);

        // And the body of a request on an inspecting route is still held.
        let on = route_policy("version 1\nmode block\n");
        let mut third = Filter::new(Arc::clone(&first.shared), first.counters);
        let (mut envoy, _) = mock("POST", "/", &[], None, Some(on), true);
        let status = HttpFilter::on_request_headers(&mut third, &mut envoy, false);
        assert!(
            matches!(status, HeadersStatus::StopIteration),
            "held for its body"
        );
        assert!(!third.off);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A stream the way the proxy runs one with statistics on: the request
    /// headers, then the end of the stream with the status that went out.
    fn through(
        shared: &Arc<Shared>,
        path: &'static str,
        headers: &[(&'static str, &'static str)],
        status: i64,
    ) -> Sent {
        let mut stream = Filter::new(
            Arc::clone(shared),
            Counters {
                decisions: EnvoyCounterVecId(0),
                uninspected: EnvoyCounterVecId(0),
                capacity: EnvoyCounterVecId(0),
                behavior: EnvoyCounterVecId(0),
                events_dropped: EnvoyCounterVecId(0),
                challenge: EnvoyCounterVecId(0),
                waiting_room: EnvoyCounterVecId(0),
                traffic_folded: EnvoyCounterId(0),
            },
        );
        let mut envoy = proxy(path, headers);
        let sent = capture(&mut envoy);
        envoy
            .expect_get_attribute_int()
            .returning(move |attribute| {
                (attribute == abi::envoy_dynamic_module_type_attribute_id::ResponseCode)
                    .then_some(status)
            });
        envoy.expect_increment_counter().returning(|_, _| Ok(()));
        HttpFilter::on_request_headers(&mut stream, &mut envoy, true);
        HttpFilter::on_stream_complete(&mut stream, &mut envoy);
        sent
    }

    #[test]
    fn a_stream_that_ends_is_counted_under_its_route() {
        let settings = "mode block\nbehavior on\n\
                        behavior_rate traffic-burst address prefix / * 2 30 limit\n\
                        traffic_stats on\ntraffic_hash_key 000102030405060708090a0b0c0d0e0f\n";
        let (first, dir) = filter("traffic", 75, settings);
        let shared = Arc::clone(&first.shared);
        let agent = [
            ("user-agent", "test-agent"),
            ("referer", "https://news.example/a/12345"),
        ];
        let started = std::time::SystemTime::now();
        // Clean; refused by a rule; over the rate rule.
        assert!(through(&shared, "/shop/item?x=1", &agent, 200)
            .lock()
            .expect("not poisoned")
            .is_empty());
        assert_eq!(
            through(&shared, "/shop/item?deny=1", &agent, 451)
                .lock()
                .expect("not poisoned")[0]
                .0,
            451
        );
        assert_eq!(
            through(&shared, "/shop/item", &agent, 429)
                .lock()
                .expect("not poisoned")[0]
                .0,
            429
        );
        // Refused by the access list ahead of this filter: never seen until
        // the stream ends.
        let mut unseen = MockEnvoyHttpFilter::default();
        unseen.expect_get_request_headers().returning(|| {
            vec![
                (EnvoyBuffer::new(b":method"), EnvoyBuffer::new(b"GET")),
                (EnvoyBuffer::new(b":path"), EnvoyBuffer::new(b"/admin")),
                (
                    EnvoyBuffer::new(b":authority"),
                    EnvoyBuffer::new(b"shop.example"),
                ),
            ]
        });
        unseen.expect_get_attribute_string().returning(|attribute| {
            use abi::envoy_dynamic_module_type_attribute_id as Id;
            match attribute {
                Id::SourceAddress => Some(EnvoyBuffer::new(b"198.51.100.9:1234")),
                Id::ResponseCodeDetails => {
                    Some(EnvoyBuffer::new(b"rbac_access_denied_matched_policy[none]"))
                }
                _ => None,
            }
        });
        unseen.expect_get_attribute_int().returning(|_| Some(403));
        unseen
            .expect_get_most_specific_route_config()
            .returning(|| None);
        unseen.expect_increment_counter().returning(|_, _| Ok(()));
        unseen
            .expect_increment_counter_vec()
            .returning(|_, _, _| Ok(()));
        let mut stream = first;
        HttpFilter::on_stream_complete(&mut stream, &mut unseen);
        // Every minute these fell in, merged.
        let mut table = crate::traffic::Table::default();
        for (_, minute) in crate::traffic::take_own(started + std::time::Duration::from_secs(120)) {
            table.merge(minute, 8);
        }
        std::fs::remove_dir_all(dir).ok();
        // The filter's own default route has no names: the gateway's.
        let stats = &table.routes[&(String::new(), String::new())];
        assert_eq!(stats.requests, 4);
        assert_eq!((stats.blocked, stats.recorded, stats.unjudged), (3, 0, 0));
        assert_eq!(stats.upstream[1], 1);
        assert_eq!(stats.waf[3], 3);
        assert_eq!(stats.allow_miss, 1);
        assert_eq!(stats.rate, vec![("traffic-burst".to_string(), 1, 1)]);
        assert_eq!(stats.signals, vec![("behavior-rate".to_string(), 1)]);
        assert_eq!(stats.latency.iter().sum::<u64>(), 4);
        assert_eq!(stats.top_page.sorted()[0].key, "/shop/item");
        assert_eq!(stats.top_page.sorted()[0].blocked, 2);
        assert_eq!(stats.top_referrer_page.sorted()[0].key, "/a/{n}");
        assert_eq!(stats.top_user_agent.sorted()[0].count, 3);
        assert!((stats.addresses.estimate() - 2.0).abs() < 0.5);
    }

    // A route the control plane names by its namespace alone (a GRPCRoute)
    // is counted as the gateway's own: a namespace without a route is no
    // identity the store takes, and one such row would void the gateway's
    // whole rate message.
    #[test]
    fn a_route_named_by_its_namespace_alone_counts_as_the_gateways() {
        let settings = "mode block\ntraffic_stats on\n\
                        traffic_hash_key 000102030405060708090a0b0c0d0e0f\n";
        let (first, dir) = filter("traffic-grpc", 77, settings);
        let route = route_policy("version 1\nmode off\nroute_namespace shop\n");
        let started = std::time::SystemTime::now();
        let mut stream = Filter::new(Arc::clone(&first.shared), first.counters);
        let (mut envoy, _) = mock("POST", "/pkg.Svc/Call", &[], None, Some(route), true);
        envoy
            .expect_get_response_header_values()
            .returning(|_| Vec::new());
        envoy.expect_get_attribute_int().returning(|_| Some(200));
        envoy.expect_increment_counter().returning(|_, _| Ok(()));
        HttpFilter::on_request_headers(&mut stream, &mut envoy, true);
        HttpFilter::on_response_headers(&mut stream, &mut envoy, true);
        HttpFilter::on_stream_complete(&mut stream, &mut envoy);
        let mut table = crate::traffic::Table::default();
        for (_, minute) in crate::traffic::take_own(started + std::time::Duration::from_secs(120)) {
            table.merge(minute, 8);
        }
        std::fs::remove_dir_all(dir).ok();
        assert!(!table
            .routes
            .keys()
            .any(|(ns, route)| !ns.is_empty() && route.is_empty()));
        assert_eq!(table.routes[&(String::new(), String::new())].requests, 1);
    }

    // A route with the WAF off is still traffic: with statistics on, its
    // requests are counted under it, a page it serves is a page view, and a
    // refusal of this filter's own (its body limit) is a block, not upstream's.
    #[test]
    fn an_off_route_is_counted_when_statistics_are_on() {
        let settings = "mode block\ntraffic_stats on\n\
                        traffic_hash_key 000102030405060708090a0b0c0d0e0f\n";
        let (first, dir) = filter("traffic-off", 76, settings);
        let shared = Arc::clone(&first.shared);
        let route = route_policy(
            "version 1\nmode off\nroute_namespace shop\nroute_name web\nmax_body_bytes 10\n",
        );
        let started = std::time::SystemTime::now();

        // A page.
        let mut stream = Filter::new(Arc::clone(&shared), first.counters);
        let (mut envoy, _) = mock("GET", "/home", &[], None, Some(Arc::clone(&route)), true);
        envoy
            .expect_get_response_header_values()
            .returning(|name| match name {
                ":status" => vec![EnvoyBuffer::new(b"200")],
                "content-type" => vec![EnvoyBuffer::new(b"text/html; charset=utf-8")],
                _ => Vec::new(),
            });
        envoy.expect_get_attribute_int().returning(|_| Some(200));
        envoy.expect_increment_counter().returning(|_, _| Ok(()));
        assert!(matches!(
            HttpFilter::on_request_headers(&mut stream, &mut envoy, true),
            abi::envoy_dynamic_module_type_on_http_filter_request_headers_status::Continue
        ));
        HttpFilter::on_response_headers(&mut stream, &mut envoy, true);
        HttpFilter::on_stream_complete(&mut stream, &mut envoy);

        // Over the route's body limit: refused here.
        let mut stream = Filter::new(Arc::clone(&shared), first.counters);
        let (mut envoy, _) = mock(
            "POST",
            "/upload",
            &[("content-length", "11")],
            None,
            Some(route),
            true,
        );
        let sent = capture(&mut envoy);
        envoy.expect_get_attribute_int().returning(|_| Some(413));
        envoy.expect_increment_counter().returning(|_, _| Ok(()));
        HttpFilter::on_request_headers(&mut stream, &mut envoy, false);
        HttpFilter::on_stream_complete(&mut stream, &mut envoy);
        assert_eq!(sent.lock().expect("not poisoned")[0].0, 413);

        let mut table = crate::traffic::Table::default();
        for (_, minute) in crate::traffic::take_own(started + std::time::Duration::from_secs(120)) {
            table.merge(minute, 8);
        }
        std::fs::remove_dir_all(dir).ok();
        let stats = &table.routes[&("shop".to_string(), "web".to_string())];
        assert_eq!(stats.requests, 2);
        assert_eq!(
            stats.page_views, 1,
            "the page served on a route that is off"
        );
        assert_eq!(stats.blocked, 1, "the body limit's 413 is this filter's");
        assert_eq!(stats.waf[3], 1);
    }
}
