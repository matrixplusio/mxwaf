//! What happens to one HTTP stream, independent of the proxy's API.
//!
//! The proxy adapter feeds in headers and body pieces as they arrive and is
//! told, each time, whether to let them through, hold them back or answer the
//! client itself. Nothing reaches the backend before the request is decided,
//! and nothing reaches the client before the response is.

use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use std::time::Instant;

use mxwaf_engine::behavior::{Act, Client, Holder, Network, Scope};
use mxwaf_engine::{
    Action, Cause, Decision, Layer, Mode, Request, Response, Signal, TruncatedBody,
};

use crate::challenge::{self, Check, Passes};
use crate::config::{OnEngineError, RoutePolicy, Shared};
use crate::events::RateReport;
use crate::session::Pending;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Let what was held, and what is arriving, through.
    Pass,
    /// Keep what has arrived and wait for more.
    Hold,
    /// Answer the client with this status; nothing is forwarded.
    Block(u16),
    /// Answer with a demand for a pass: 302 to the challenge page, or 429.
    Challenge(u16),
    /// Answer 429 for a rate rule, retry after this many seconds.
    Limit(u32),
    /// The stream was already answered; drop what arrives.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Request,
    Response,
}

/// The result of one callback.
#[derive(Debug)]
pub(crate) struct Turn {
    pub(crate) step: Step,
    /// Set when this callback is the one that decided.
    pub(crate) decision: Option<(Phase, Decision)>,
    /// Something passed without the engine reading it, or was refused
    /// without the engine being asked. Never silent: the adapter counts it.
    pub(crate) note: Option<&'static str>,
}

impl Turn {
    fn step(step: Step) -> Self {
        Self {
            step,
            decision: None,
            note: None,
        }
    }
}

/// Whether the request asks to stop being HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tunnel {
    No,
    /// Asked for; the backend has not agreed.
    Asked {
        connect: bool,
    },
    /// The backend agreed; what follows is not HTTP and is not inspected.
    Open,
}

enum Stage {
    Start,
    /// Collecting the request body.
    RequestBody(Request),
    /// The request was let through; waiting for the response.
    Upstream(Pending),
    /// Collecting the response body.
    ResponseBody(Pending, Response),
    /// Both directions are decided; the rest of the stream passes.
    Done,
    /// The client was answered: by this filter, or by something else before
    /// the request was decided. Nothing more of the request is forwarded.
    Blocked,
    /// The route is not inspected; only its body limit holds.
    Off,
}

pub(crate) struct Flow {
    shared: Arc<Shared>,
    /// `None` when the route carries no policy and there is no default.
    route: Option<Arc<RoutePolicy>>,
    stage: Stage,
    tunnel: Tunnel,
    /// Request body bytes seen so far, inspected or not.
    request_bytes: usize,
    /// Request body bytes this flow is holding for inspection, counted in the
    /// process-wide gauge (`Shared::buffered`). Returned to the gauge when the
    /// flow is dropped, as the held body is freed with it.
    held: usize,
    /// Request body bytes the proxy keeps buffered for this flow while it
    /// is held, counted in the same gauge: the route lets the proxy buffer
    /// little, and the filter raises this stream's limit only as far as
    /// what is held here. Returned once the request is decided, when the
    /// proxy passes its buffer on or drops it.
    proxy_held: usize,
    /// The client network's part of the same bytes (`held` and
    /// `proxy_held`), held to a share of the ceiling while it is under
    /// siege: one network must not fill it for every tenant.
    network: Option<crate::bulkhead::NetworkBudget>,
    /// The body is decided on before it is all in (cut at the limit).
    body_open: bool,
    /// The copy held for inspection is kept after the request is let on: a
    /// later rule reads the body.
    kept_body: bool,
    /// That copy's bytes in the pool of kept copies, out of the WAF's
    /// ceiling: given back with the flow.
    kept: Option<crate::bulkhead::KeptHold>,
    /// The body could not all be held because the process is at its memory
    /// ceiling: the decision is recorded with `budget-memory`, whatever the
    /// behaviour layer does (which is where `early` signals would be lost).
    memory_pressured: bool,
    behavior: Behavior,
    /// What the behaviour layer said about the backend's answer, for the
    /// response's decision.
    response_signals: Vec<Signal>,
    /// Whether the behaviour layer could refuse this request: the answer is
    /// counted under the same terms.
    behavior_enforced: bool,
    /// The request was not told to be fine: its answer is counted.
    answer_counts: bool,
    /// What the request came with, off its headers.
    passes: Passes,
    /// What a challenge would need of the request, kept once it is consumed.
    asked: Asked,
    /// What the passes came to, once looked at.
    checked: Option<Check>,
    /// The layer has told how this request's challenge went.
    told: bool,
    /// Signals found before inspection, for the decision.
    early: Vec<Signal>,
    /// Observing: what a blocking route would have answered before inspection.
    would_refuse: Option<(u16, &'static str)>,
    /// `Some` when the request is answered with a demand: where a navigation
    /// is sent (empty otherwise).
    demand: Option<Vec<u8>>,
    /// For the metrics: how the passes went, and whether a reload failed.
    challenge_result: Option<&'static str>,
    key_reload_failed: bool,
    /// For the metrics: a `behavior-rate` for each rule this request went
    /// over, a `behavior-rate-table-full` for each it could not be counted
    /// under. Counted here and not from the signals, which are reported
    /// at most once a minute.
    rate_counts: Vec<&'static str>,
    /// What is to be told about the rate rules with this request's event.
    rate_reports: Vec<RateReport>,
    /// The scope of the ban or demand for a pass this request was refused
    /// for unread, for its event; and the scope of the demand it is asked
    /// for, for the signal.
    held_in: Option<Within>,
    demand_in: Option<Within>,
    /// For the traffic statistics: actions the behaviour layer took on this
    /// request (record, challenge, ban), counted where findings are made,
    /// which may only read the flow.
    traffic_actions: Cell<[u32; 3]>,
    /// Rate rules that refused this request with 429, and those its source
    /// began to exceed with it.
    rate_limited: Vec<String>,
    rate_started: Vec<String>,
}

/// What a flow tells the traffic statistics.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FlowTraffic {
    pub(crate) actions: [u32; 3],
    pub(crate) rate_limited: Vec<String>,
    pub(crate) rate_started: Vec<String>,
}

/// Which scope a ban or a demand was found in, or started in. A route's is
/// named by the event's own namespace and route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    Gateway,
    Route,
}

impl Within {
    fn of(scope: &Scope) -> Self {
        match scope {
            Scope::Gateway => Self::Gateway,
            Scope::Route(_) => Self::Route,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Route => "route",
        }
    }

    /// The signal for a full list, by the scope that had no room: the
    /// counter then says which.
    fn list_full(self, bans: bool) -> &'static str {
        match (self, bans) {
            (Self::Gateway, true) => "behavior-ban-list-full",
            (Self::Route, true) => "behavior-route-ban-list-full",
            (Self::Gateway, false) => "behavior-challenge-list-full",
            (Self::Route, false) => "behavior-route-challenge-list-full",
        }
    }
}

#[derive(Default)]
struct Asked {
    grpc: bool,
    navigation: bool,
    reserved: bool,
    host: Vec<u8>,
    target: Vec<u8>,
}

/// What can be done about a source that has to show a pass.
enum Gate {
    Passed,
    Demand(Check),
    /// A client that would turn the answer into a storm of retries.
    Skipped,
    /// Nothing to check with.
    Unavailable,
}

const SIGNAL_CHALLENGE: &str = "behavior-challenge";
const SIGNAL_UNAVAILABLE: &str = "behavior-challenge-unavailable";

/// What the behaviour layer makes of this request's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// The route does not count.
    Off,
    /// The proxy gave no address: nothing to count by, and that is said.
    NoSource,
    Exempt,
    /// `banned` while observing: a blocking route would have refused it.
    /// `login`: the request is the route's login attempt.
    Counted {
        source: Network,
        banned: Option<Within>,
        login: bool,
    },
}

fn behavior_signal(id: &str, location: String, message: String) -> Signal {
    Signal {
        layer: Layer::Behavior,
        id: id.to_string(),
        category: None,
        severity: None,
        location,
        evidence: Vec::new(),
        message: message.into_bytes(),
        data: Vec::new(),
        confidence: None,
    }
}

/// A network over its share of the request-body ceiling while the ceiling is
/// under siege: answered 503, a capacity answer.
pub(crate) const BUDGET_NETWORK_FULL: &str = "budget-network-full";

/// A copy to keep for a later rule found the pool of kept copies, or its
/// network's share of it, full: answered 503 before the request goes on, a
/// capacity answer.
pub(crate) const BUDGET_KEPT_FULL: &str = "budget-kept-full";

/// A body refused because its network already holds as many bodies as its
/// count can tell (4095): a capacity answer, as for the share.
pub(crate) const BUDGET_NETWORK_COUNT: &str = "budget-network-count";

/// A request whose body could not all be held for inspection because the
/// process is at its request-body memory ceiling. Recorded so the let-through
/// is visible and countable; carries no category or severity, so no rule or
/// policy treats it as a reason to block — the proxy ran short of memory, the
/// request is let through on what was read.
fn budget_memory_signal() -> Signal {
    Signal {
        layer: Layer::Parser,
        id: "budget-memory".to_string(),
        category: None,
        severity: None,
        location: String::new(),
        evidence: Vec::new(),
        message:
            b"The proxy was at its request-body memory ceiling; the rest of the body was not inspected"
                .to_vec(),
        data: Vec::new(),
        confidence: None,
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        // Return what this flow held to the process gauge. The held body is
        // freed as the flow is, so the bytes stop counting here.
        let both = self.held + self.proxy_held;
        if both > 0 {
            self.shared.buffered.fetch_sub(both, Ordering::Relaxed);
        }
    }
}

/// Makes `decision` refuse for the behaviour layer, unless detection already
/// does: in block mode the request is refused, while observing only the
/// verdict says so.
fn refuse_for(decision: &mut Decision, signal: &'static str, enforce: bool) {
    refuse_with(decision, 403, signal, enforce);
}

fn refuse_with(decision: &mut Decision, status: u16, signal: &'static str, enforce: bool) {
    if decision.verdict != Action::Allow {
        return;
    }
    decision.verdict = Action::Block { status };
    decision.cause = Some(Cause::Behavior { signal });
    if enforce {
        decision.action = decision.verdict;
    }
}

fn challenge_message(id: &str, result: Option<&str>) -> String {
    let result = result.unwrap_or("not looked at");
    match id {
        SIGNAL_CHALLENGE => format!("The source has to show a pass; its pass is {result}"),
        SIGNAL_UNAVAILABLE => {
            "The source has to show a pass and there are no keys to check one".to_string()
        }
        "behavior-challenge-skipped" => {
            "The source has to show a pass; a gRPC call is not asked for one".to_string()
        }
        _ => "The source has to show a pass, and showed a valid one".to_string(),
    }
}

fn header<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], name: &str) -> impl Iterator<Item = &'a [u8]> {
    let name = name.as_bytes().to_vec();
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(&name))
        .map(|(_, value)| value.as_slice())
}

/// A request that may be decided on its headers under `grpc_body
/// headers_only`: a POST over HTTP/2, with one Content-Type that is exactly
/// `application/grpc` or `application/grpc+proto` (parameters allowed, a
/// comma not). The client names the type, so anything wider would let a
/// request for another backend on the route through uninspected: a JSON
/// reader takes `application/grpc+json` for JSON, and Envoy joins two
/// Content-Type headers into one value with a comma. HTTP/2 is the client's
/// side only: it narrows the test and says nothing of the backend.
fn is_grpc_call(request: &Request) -> bool {
    if request.method != b"POST" || request.protocol != b"HTTP/2" {
        return false;
    }
    let mut types = header(&request.headers, "content-type");
    let (Some(value), None) = (types.next(), types.next()) else {
        return false;
    };
    if value.contains(&b',') {
        return false;
    }
    let media = value.split(|&b| b == b';').next().unwrap_or_default();
    let media = media.trim_ascii();
    media == b"application/grpc" || media == b"application/grpc+proto"
}

/// Whether the request is a `CONNECT` or an upgrade that carries no body of
/// its own. Such a request cannot be held until its end: it has none.
fn asks_for_tunnel(request: &Request) -> Option<Tunnel> {
    let declares_body = header(&request.headers, "transfer-encoding")
        .next()
        .is_some()
        || header(&request.headers, "content-length")
            .any(|value| value.trim_ascii().iter().any(|&b| b != b'0'));
    if declares_body {
        return None;
    }
    if request.method == b"CONNECT" {
        return Some(Tunnel::Asked { connect: true });
    }
    let upgrade = header(&request.headers, "upgrade").any(|value| !value.is_empty());
    let connection = header(&request.headers, "connection").any(|value| {
        value
            .split(|&b| b == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
    });
    (upgrade && connection).then_some(Tunnel::Asked { connect: false })
}

/// Appends `chunks` to `body` up to `limit` bytes. Returns whether anything
/// was left out.
fn collect(body: &mut Vec<u8>, chunks: &[&[u8]], limit: usize) -> bool {
    for chunk in chunks {
        let room = limit.saturating_sub(body.len());
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return true;
        }
        body.extend_from_slice(chunk);
    }
    false
}

impl Flow {
    pub(crate) fn new(shared: Arc<Shared>, route: Option<Arc<RoutePolicy>>) -> Self {
        Self {
            shared,
            route,
            stage: Stage::Start,
            tunnel: Tunnel::No,
            request_bytes: 0,
            held: 0,
            proxy_held: 0,
            network: None,
            body_open: false,
            kept_body: false,
            kept: None,
            memory_pressured: false,
            behavior: Behavior::Off,
            response_signals: Vec::new(),
            behavior_enforced: false,
            answer_counts: false,
            passes: Passes::default(),
            asked: Asked::default(),
            checked: None,
            told: false,
            early: Vec::new(),
            would_refuse: None,
            demand: None,
            challenge_result: None,
            key_reload_failed: false,
            rate_counts: Vec::new(),
            rate_reports: Vec::new(),
            held_in: None,
            demand_in: None,
            traffic_actions: Cell::new([0; 3]),
            rate_limited: Vec::new(),
            rate_started: Vec::new(),
        }
    }

    /// What the traffic statistics count of this flow since last asked.
    pub(crate) fn take_traffic(&mut self) -> FlowTraffic {
        FlowTraffic {
            actions: self.traffic_actions.take(),
            rate_limited: std::mem::take(&mut self.rate_limited),
            rate_started: std::mem::take(&mut self.rate_started),
        }
    }

    /// Counts one action the behaviour layer took: 0 record, 1 challenge,
    /// 2 ban.
    fn count_action(&self, index: usize) {
        let mut actions = self.traffic_actions.get();
        actions[index] = actions[index].saturating_add(1);
        self.traffic_actions.set(actions);
    }

    /// The `signal` labels to count since last asked.
    pub(crate) fn take_rate_counts(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.rate_counts)
    }

    /// The rate rules to report with the event of this turn.
    pub(crate) fn take_rate_reports(&mut self) -> Vec<RateReport> {
        std::mem::take(&mut self.rate_reports)
    }

    /// The scope of what refused this request unread, for its event.
    pub(crate) fn take_held_scope(&mut self) -> Option<&'static str> {
        self.held_in.take().map(Within::name)
    }

    /// The passes the proxy adapter took off the request.
    /// The copy held for inspection is kept after the request was let on,
    /// for a later rule that reads the body.
    pub(crate) fn kept_body(&self) -> bool {
        self.kept_body
    }

    /// Under the ceiling's siege, or within seconds of it, a body held for
    /// inspection whose network holds more than its share: due to give it
    /// back. Seconds after too, so that giving back a network's first bodies
    /// (which may end the siege) does not leave the rest of it holding.
    pub(crate) fn reclaim_due(&self) -> bool {
        if !matches!(self.stage, Stage::RequestBody(_)) {
            return false;
        }
        let max = self.shared.max_buffered_bytes;
        if !crate::bulkhead::budget_pressed(self.shared.buffered.load(Ordering::Relaxed), max)
            && !crate::bulkhead::siege_recent(&self.shared.last_siege)
        {
            return false;
        }
        let share = crate::bulkhead::budget_share(max) as u64;
        self.network.as_ref().is_some_and(|n| n.over(share))
    }

    /// Gives the held body back: dropped, its bytes no longer counted; the
    /// caller answers 503 as over the share. `false`, nothing done, when it
    /// is not due ([`reclaim_due`](Self::reclaim_due)).
    pub(crate) fn reclaim_over_share(&mut self) -> bool {
        if !self.reclaim_due() {
            return false;
        }
        self.stage = Stage::Blocked;
        self.release_proxy_held();
        self.shared.buffered.fetch_sub(self.held, Ordering::Relaxed);
        self.held = 0;
        if let Some(network) = self.network.as_mut() {
            network.release_all();
        }
        true
    }

    /// The client's network, whose share of the request-body ceiling this
    /// flow's held bytes count in.
    pub(crate) fn set_network(&mut self, network: crate::bulkhead::NetworkBudget) {
        self.network = Some(network);
    }

    pub(crate) fn set_passes(&mut self, passes: Passes) {
        self.passes = passes;
    }

    /// Where the client is sent, when it is answered with a redirect.
    pub(crate) fn challenge_location(&self) -> Option<&[u8]> {
        self.demand
            .as_deref()
            .filter(|location| !location.is_empty())
    }

    /// The `result` labels to count since last asked.
    pub(crate) fn take_challenge_results(&mut self) -> [Option<&'static str>; 2] {
        [
            self.challenge_result.take(),
            std::mem::take(&mut self.key_reload_failed).then_some("key-reload-failed"),
        ]
    }

    /// What the source's passes come to. Each request's are checked once, and
    /// only when one is needed: most requests never pay for a MAC.
    fn gate(&mut self, source: Network) -> Gate {
        if self.asked.grpc {
            return Gate::Skipped;
        }
        let shared = Arc::clone(&self.shared);
        let Some(ring) = shared.challenge.as_ref() else {
            return Gate::Unavailable;
        };
        let check = match self.checked {
            Some(check) => check,
            None => {
                let (keys, failed) = ring.current(Instant::now());
                self.key_reload_failed = failed;
                let binding = challenge::Binding::of(&self.asked.host, source);
                // A clock before 1970 expires everything, and nothing passes.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(i64::MAX, |since| since.as_secs() as i64);
                let check = self
                    .passes
                    .check(&keys, binding.as_ref(), now, ring.max_lifetime());
                self.checked = Some(check);
                check
            }
        };
        if check == Check::Passed {
            Gate::Passed
        } else {
            Gate::Demand(check)
        }
    }

    fn demand_status(&self) -> u16 {
        if self.asked.navigation {
            302
        } else {
            429
        }
    }

    /// Makes this request's answer the demand for a pass.
    fn arm_demand(&mut self, status: u16) {
        self.demand = Some(if status == 302 {
            challenge::challenge_location(&self.asked.target)
        } else {
            Vec::new()
        });
    }

    /// What became of this request's challenge, as a signal and for the
    /// metrics; said once, however many times the question comes up.
    fn tell(&mut self, source: Network, id: &str, result: Option<&'static str>) -> Vec<Signal> {
        if std::mem::replace(&mut self.told, true) {
            return Vec::new();
        }
        self.challenge_result = result;
        let mut message = challenge_message(id, result);
        if let Some(within) = self.demand_in {
            message.push_str(&format!(" (asked in the {} scope)", within.name()));
        }
        vec![behavior_signal(id, source.to_string(), message)]
    }

    /// A source that has reached a challenge threshold, before inspection.
    /// Without a pass it is answered unread on a route that blocks, as a ban
    /// is; observing, the decision says what blocking would have done.
    fn challenge_before(
        &mut self,
        source: Network,
        route: &RoutePolicy,
        enforcing: bool,
    ) -> Option<Turn> {
        match self.gate(source) {
            Gate::Passed => {
                let said = self.tell(source, "behavior-challenge-passed", Some("passed"));
                self.early.extend(said);
            }
            Gate::Skipped => {
                let said = self.tell(source, "behavior-challenge-skipped", None);
                self.early.extend(said);
            }
            Gate::Unavailable => {
                let said = self.tell(source, SIGNAL_UNAVAILABLE, Some("unavailable"));
                self.early.extend(said);
                if route.on_engine_error == OnEngineError::Deny {
                    if enforcing {
                        return Some(self.refuse(403, SIGNAL_UNAVAILABLE));
                    }
                    self.would_refuse = Some((403, SIGNAL_UNAVAILABLE));
                }
            }
            Gate::Demand(check) => {
                let status = self.demand_status();
                if enforcing {
                    self.told = true;
                    self.held_in = self.demand_in;
                    self.challenge_result = Some(check.name());
                    self.arm_demand(status);
                    self.stage = Stage::Blocked;
                    return Some(Turn {
                        step: Step::Challenge(status),
                        decision: None,
                        note: Some(match check {
                            Check::Expired => "behavior-challenge-expired",
                            Check::Invalid => "behavior-challenge-invalid",
                            _ => "behavior-challenge-missing",
                        }),
                    });
                }
                let said = self.tell(source, SIGNAL_CHALLENGE, Some(check.name()));
                self.early.extend(said);
                self.would_refuse = Some((status, SIGNAL_CHALLENGE));
            }
        }
        None
    }

    /// A request that has just reached a challenge threshold, or a ban with
    /// no room. Only a request nothing else refused gets as far as this.
    fn challenge_after(
        &mut self,
        source: Network,
        route: &RoutePolicy,
        cause: &'static str,
        decision: &mut Decision,
        enforce: bool,
    ) {
        // What this request reached starts in its route's scope.
        self.demand_in = Some(Within::of(&route.behavior.scope));
        match self.gate(source) {
            Gate::Passed => {
                let said = self.tell(source, "behavior-challenge-passed", Some("passed"));
                decision.signals.extend(said);
            }
            Gate::Skipped => {
                let said = self.tell(source, "behavior-challenge-skipped", None);
                decision.signals.extend(said);
            }
            Gate::Unavailable => {
                let said = self.tell(source, SIGNAL_UNAVAILABLE, Some("unavailable"));
                decision.signals.extend(said);
                if route.on_engine_error == OnEngineError::Deny {
                    refuse_with(decision, 403, SIGNAL_UNAVAILABLE, enforce);
                }
            }
            Gate::Demand(check) => {
                let said = self.tell(source, SIGNAL_CHALLENGE, Some(check.name()));
                decision.signals.extend(said);
                let status = self.demand_status();
                refuse_with(decision, status, cause, enforce);
                if enforce {
                    self.arm_demand(status);
                }
            }
        }
    }

    /// Looks the source up before the request is inspected. A banned source
    /// is refused unread on a route that blocks; observing, it is inspected
    /// and the ban is reported with the decision.
    fn behavior_before(&mut self, request: &Request) -> Option<Turn> {
        let route = self.route.clone()?;
        if !route.behavior_on {
            return None;
        }
        let Some(address) = request.remote_addr else {
            self.behavior = Behavior::NoSource;
            return None;
        };
        if route.behavior.exempts(address) {
            self.behavior = Behavior::Exempt;
            return None;
        }
        let client = Client::of(address);
        let source = client.network();
        // The gateway's scope and this route's own, if it has one: what
        // another route's scope holds is not looked at.
        let scope = &route.behavior.scope;
        // Bans exist only where routes enforce; an observing route reports
        // what they would do to this source.
        let banned = self
            .shared
            .tracker
            .banned(client, scope, Instant::now())
            .map(|held| Within::of(&held.scope));
        if banned.is_some() && self.enforcing(&route) {
            self.held_in = banned;
            return Some(self.refuse(403, "behavior-banned"));
        }
        // Asked for by the method and headers only, before the request goes
        // on to be inspected; the copies only where they can be of use.
        let can_verify = self.shared.challenge.is_some();
        self.asked = Asked {
            // Only where the route says it serves gRPC: a label the client
            // chose must not excuse it from a pass everywhere.
            grpc: route.grpc_headers_only && is_grpc_call(request),
            navigation: challenge::is_navigation(&request.method, &request.headers),
            reserved: can_verify && challenge::is_reserved(&request.uri),
            host: if can_verify {
                header(&request.headers, "host")
                    .next()
                    .unwrap_or_default()
                    .to_vec()
            } else {
                Vec::new()
            },
            target: if can_verify {
                request.uri.clone()
            } else {
                Vec::new()
            },
        };
        let login = route
            .behavior
            .login
            .as_ref()
            .is_some_and(|login| login.applies(&request.method, &request.uri));
        self.behavior = Behavior::Counted {
            source,
            banned,
            login,
        };
        if let Some(refused) = self.rate_before(request, address, source, &route) {
            return Some(refused);
        }
        // The challenge routes must stay reachable, or nobody could get a pass.
        // A ban was looked at first: it is the heavier of the two.
        if !self.asked.reserved {
            if let Some(held) = self
                .shared
                .tracker
                .challenged(client, scope, Instant::now())
            {
                self.demand_in = Some(Within::of(&held.scope));
                let enforcing = self.enforcing(&route);
                return self.challenge_before(source, &route, enforcing);
            }
        }
        None
    }

    /// Counts the request under the route's rate rules, before inspection,
    /// and carries out what they ask: a ban or a demand for a pass goes into
    /// the lists of the route's scope as a threshold's would, kept for the
    /// address or the network as the rule counts, and a limit refuses the
    /// request unread.
    /// Observing, nothing is carried out and the decision says what blocking
    /// would have done, on the requests that are reported.
    fn rate_before(
        &mut self,
        request: &Request,
        address: std::net::IpAddr,
        source: Network,
        route: &RoutePolicy,
    ) -> Option<Turn> {
        use mxwaf_engine::behavior::rate::{self, Per, RateAct, Report};
        if route.behavior.rate.is_empty() {
            return None;
        }
        let enforcing = self.enforcing(route);
        let table = Arc::clone(if enforcing {
            &self.shared.rates
        } else {
            &self.shared.observing_rates
        });
        let path = rate::RequestPath::of(&request.uri);
        let now = Instant::now();
        let mut limit: Option<u32> = None;
        // By how the rules count: per network, then per address.
        let mut ban: [Option<std::time::Duration>; 2] = [None; 2];
        let mut challenge = [false; 2];
        let mut full = false;
        // What blocking would have answered, for a reported rule.
        let mut would: Option<u16> = None;
        // The `limit` rules this request is over, should it be refused for them.
        let mut limiting: Vec<String> = Vec::new();
        for rule in route
            .behavior
            .rate
            .iter()
            .filter(|rule| rule.applies(&request.method, &path))
        {
            let hit = table.hit(address, rule, now);
            if !hit.counted {
                full = true;
                self.rate_counts.push("behavior-rate-table-full");
                continue;
            }
            if hit.over {
                self.rate_counts.push("behavior-rate");
                match rule.act {
                    RateAct::Record => {}
                    RateAct::Limit => {
                        limit = limit.max(Some(hit.retry_after));
                        limiting.push(rule.name.clone());
                    }
                    RateAct::Challenge => challenge[usize::from(rule.per == Per::Address)] = true,
                    RateAct::Ban(length) => {
                        let by = &mut ban[usize::from(rule.per == Per::Address)];
                        *by = (*by).max(Some(length));
                    }
                }
            }
            if hit.mark && !enforcing {
                // Marked at least once a minute, even while the reports are
                // held back, so the trial shows what blocking would do.
                let status = match rule.act {
                    RateAct::Record => None,
                    RateAct::Limit => Some(429),
                    RateAct::Challenge => Some(self.demand_status()),
                    RateAct::Ban(_) => Some(403),
                };
                // The strongest answer: a ban's 403 before a 429 or a 302.
                would = match (would, status) {
                    (Some(403), _) | (_, None) => would,
                    _ => status,
                };
            }
            let Some(report) = hit.report else { continue };
            let act = match rule.act {
                RateAct::Record => "recorded".to_string(),
                RateAct::Limit => "limit".to_string(),
                RateAct::Challenge => "challenge".to_string(),
                RateAct::Ban(length) => format!("ban for {} s", length.as_secs()),
            };
            let released = matches!(report, Report::Released { .. });
            if matches!(report, Report::Over { .. }) {
                // The source began to exceed the rule: `started`, and the
                // action the rule takes then.
                self.rate_started.push(rule.name.clone());
                match rule.act {
                    RateAct::Record => self.count_action(0),
                    RateAct::Challenge if enforcing => self.count_action(1),
                    RateAct::Ban(_) if enforcing => self.count_action(2),
                    _ => {}
                }
            }
            if released {
                // Counted here, so that a request refused before its verdict
                // still counts the release.
                self.rate_counts.push("behavior-rate-released");
            }
            self.early.push(behavior_signal(
                if released {
                    "behavior-rate-released"
                } else {
                    "behavior-rate"
                },
                source.to_string(),
                format!(
                    "Rate rule {}: {} in the last {} s, threshold {}: {act}; {} over it since the last report",
                    rule.name,
                    hit.count,
                    rule.window_seconds,
                    rule.threshold,
                    report.over()
                ),
            ));
            self.rate_reports.push(RateReport {
                rule: rule.name.clone(),
                window: rule.window_seconds,
                threshold: rule.threshold,
                count: hit.count,
                state: report.state(),
                over: report.over(),
            });
        }
        if full && table.report_full(now) {
            self.early.push(behavior_signal(
                "behavior-rate-table-full",
                source.to_string(),
                "The rate table is full; requests of new sources are not counted (said once a minute)"
                    .to_string(),
            ));
        }
        if !enforcing {
            if let Some(status) = would {
                self.would_refuse = Some((status, "behavior-rate"));
            }
            return None;
        }
        // The challenge routes must stay reachable, or nobody could get a pass.
        let reserved = self.asked.reserved;
        let scope = &route.behavior.scope;
        let mut said = Vec::new();
        let mut banned = false;
        let mut unkept = false;
        for (index, per) in [Per::Network, Per::Address].into_iter().enumerate() {
            let observed = self.shared.tracker.start(
                scope,
                Holder::of(address, per),
                ban[index],
                challenge[index] && !reserved,
                true,
                now,
            );
            self.behavior_signals(source, scope, &observed, &mut said);
            banned |= observed.banned.is_some();
            unkept |= observed.challenge && !observed.challenge_kept;
        }
        self.early.extend(said);
        if banned {
            self.held_in = Some(Within::of(scope));
            return Some(self.refuse(403, "behavior-banned"));
        }
        if let Some(retry_after) = limit {
            self.rate_limited = limiting;
            self.stage = Stage::Blocked;
            return Some(Turn {
                step: Step::Limit(retry_after),
                decision: None,
                note: Some("behavior-rate-limited"),
            });
        }
        // A demand for a pass, or a ban with no room, is in the challenge
        // list now and is taken up by the look at that list that follows.
        // With no room there either, nothing would find it: this request is
        // asked here, so that a full list does not let it through.
        if unkept && !reserved {
            self.demand_in = Some(Within::of(scope));
            return self.challenge_before(source, route, true);
        }
        None
    }

    /// Counts the backend's answer. A ban it starts holds from the next
    /// request: this answer has already been given.
    fn behavior_response(&mut self, status: u16) {
        let (Behavior::Counted { source, login, .. }, Some(route)) =
            (self.behavior, self.route.as_deref())
        else {
            return;
        };
        if !self.answer_counts {
            return;
        }
        let enforce = self.behavior_enforced;
        let observed = self.table(route).observe_response(
            source,
            &route.behavior,
            status,
            login,
            enforce,
            Instant::now(),
        );
        let mut signals = Vec::new();
        self.behavior_signals(source, &route.behavior.scope, &observed, &mut signals);
        self.response_signals = signals;
    }

    /// The signals for what recording found.
    fn behavior_signals(
        &self,
        source: Network,
        scope: &Scope,
        observed: &mxwaf_engine::behavior::Observed,
        signals: &mut Vec<Signal>,
    ) {
        let within = Within::of(scope);
        // Observing, a ban or a challenge is only what blocking would do:
        // not an action taken.
        let enforcing = self
            .route
            .as_deref()
            .is_some_and(|route| self.enforcing(route));
        for finding in &observed.findings {
            match finding.act {
                Act::Record => self.count_action(0),
                Act::Challenge if enforcing => self.count_action(1),
                Act::Ban(_) if enforcing => self.count_action(2),
                _ => {}
            }
            let act = match finding.act {
                Act::Record => "recorded".to_string(),
                Act::Ban(length) => format!(
                    "ban for {} s in the {} scope",
                    length.as_secs(),
                    within.name()
                ),
                Act::Challenge => format!("challenge in the {} scope", within.name()),
            };
            signals.push(behavior_signal(
                finding.signal,
                source.to_string(),
                format!(
                    "{} in the last {} s, threshold {}: {act}",
                    finding.count,
                    self.shared
                        .observing_tracker
                        .window()
                        .max(self.shared.tracker.window())
                        .as_secs(),
                    finding.limit
                ),
            ));
        }
        if observed.table_full {
            signals.push(behavior_signal(
                "behavior-table-full",
                source.to_string(),
                "The source table is full; an old source was dropped with its counts, or this one was not counted"
                    .to_string(),
            ));
        }
        if let Some(network) = observed.widened {
            signals.push(behavior_signal(
                "behavior-network-held",
                network.to_string(),
                format!(
                    "This network already had {} single addresses held in the {} scope; the whole network is asked for a pass instead, never banned whole",
                    mxwaf_engine::behavior::ADDRESS_HOLDS_PER_NETWORK,
                    within.name()
                ),
            ));
        }
        if let Some(quota) = observed.ban_list_full {
            signals.push(behavior_signal(
                within.list_full(true),
                source.to_string(),
                format!(
                    "A ban was due in the {} scope and {} of the ban list is full; the source was not banned",
                    within.name(),
                    quota.name()
                ),
            ));
        }
        if let Some(quota) = observed.challenge_list_full {
            signals.push(behavior_signal(
                within.list_full(false),
                source.to_string(),
                format!(
                    "A challenge was due in the {} scope and {} of the list is full; the entry closest to its end there gave way, or with none there the demand was not kept",
                    within.name(),
                    quota.name()
                ),
            ));
        }
    }

    /// Whether the behaviour layer may refuse and ban on this route: as the
    /// engine decides observing, either side may hold blocking back (the
    /// route's mode, or rule files set to detection only).
    fn enforcing(&self, route: &RoutePolicy) -> bool {
        // Rule files that switch the engine off enforce nothing either.
        route.policy.mode == Mode::Block
            && self.shared.waf.rules().mode() == mxwaf_engine::EngineMode::On
    }

    /// The table this route counts in.
    fn table(&self, route: &RoutePolicy) -> &mxwaf_engine::behavior::Tracker {
        if self.enforcing(route) {
            &self.shared.tracker
        } else {
            &self.shared.observing_tracker
        }
    }

    /// Counts what detection found for the source, and adds what the
    /// behaviour layer makes of it to the decision.
    fn behavior_after(&mut self, route: &RoutePolicy, decision: &mut Decision) {
        // A rule may switch one request to detection only; then nothing
        // blocks it, the behaviour layer included.
        let enforce = self.enforcing(route)
            && !decision
                .signals
                .iter()
                .any(|signal| signal.id == "detection-only-by-rule");
        self.behavior_enforced = enforce;
        self.answer_counts = !decision.attack.held;
        let (source, banned) = match self.behavior {
            Behavior::Off | Behavior::Exempt => return,
            Behavior::NoSource => {
                decision.signals.push(behavior_signal(
                    "behavior-no-source",
                    String::new(),
                    "The proxy gave no client address; the behaviour layer did not count this request"
                        .to_string(),
                ));
                return;
            }
            Behavior::Counted { source, banned, .. } => (source, banned),
        };
        decision.signals.append(&mut self.early);
        if let Some(within) = banned {
            decision.signals.push(behavior_signal(
                "behavior-banned",
                source.to_string(),
                format!(
                    "The source is banned in the {} scope; a blocking route would have refused this request unread",
                    within.name()
                ),
            ));
            refuse_for(decision, "behavior-banned", enforce);
        }
        // After the ban, as a blocking route would have looked at them.
        if let Some((status, signal)) = self.would_refuse {
            refuse_with(decision, status, signal, false);
        }
        let observed = self.table(route).observe(
            source,
            &route.behavior,
            &decision.attack,
            enforce,
            Instant::now(),
        );
        self.behavior_signals(
            source,
            &route.behavior.scope,
            &observed,
            &mut decision.signals,
        );
        // Blocking, only a ban that was started refuses; observing, the
        // verdict says what blocking would have done. Either way only for a
        // request that itself added to the count.
        let adds = decision.attack.points > 0 || !decision.attack.rules.is_empty();
        let banning = observed.findings.iter().find(|finding| {
            matches!(finding.act, Act::Ban(_))
                && if enforce {
                    observed.banned.is_some()
                } else {
                    adds
                }
        });
        if let Some(finding) = banning {
            refuse_for(decision, finding.signal, enforce);
        }
        // Only what nothing refused yet has to show a pass; what the source's
        // state asked of it was settled before inspection.
        let asking = observed
            .findings
            .iter()
            .find(|finding| finding.act == Act::Challenge)
            .map(|finding| finding.signal)
            .or(observed
                .ban_list_full
                .map(|_| Within::of(&route.behavior.scope).list_full(true)));
        if let Some(cause) = asking {
            if decision.verdict == Action::Allow && !self.asked.reserved {
                self.challenge_after(source, route, cause, decision, enforce);
            }
        }
    }

    fn inspect_body_bytes(&self) -> usize {
        self.route
            .as_deref()
            .map_or(0, |route| route.inspect_body_bytes)
    }

    fn inspect_response_bytes(&self) -> usize {
        self.route
            .as_deref()
            .map_or(0, |route| route.inspect_response_bytes)
    }

    fn max_body_bytes(&self) -> Option<usize> {
        self.route.as_deref().and_then(|route| route.max_body_bytes)
    }

    fn refuse(&mut self, status: u16, note: &'static str) -> Turn {
        self.stage = Stage::Blocked;
        Turn {
            step: Step::Block(status),
            decision: None,
            note: Some(note),
        }
    }

    fn decide_request(&mut self, request: Request) -> Turn {
        let Some(route) = self.route.clone() else {
            // Not reachable: without a route policy the request passes on
            // its headers. Refused if it ever came here rather than inspected
            // under a policy nobody chose.
            return self.refuse(500, "no-route-policy");
        };
        let (mut decision, pending) =
            Pending::start(Arc::clone(&self.shared), Arc::clone(&route), request);
        self.behavior_after(&route, &mut decision);
        if self.memory_pressured {
            // Recorded whatever the behaviour layer did: unlike `early`
            // signals, this is not lost when that layer does not run.
            decision.signals.push(budget_memory_signal());
        }
        let step = match decision.action {
            Action::Allow => {
                let mut pending = pending;
                // Decided and let on: where no later rule reads the body,
                // the copy held for inspection is freed now, not with the
                // response, and stops counting in the ceiling and its
                // network's share: a stream that stops once let on holds
                // none of either.
                if self.held > 0 && pending.release_body() {
                    self.shared.buffered.fetch_sub(self.held, Ordering::Relaxed);
                    if let Some(network) = self.network.as_mut() {
                        network.release_all();
                    }
                    self.held = 0;
                } else if self.held > 0 {
                    self.kept_body = true;
                    // Kept for a later rule: the copy stays until the
                    // response, however long the backend or the rest of the
                    // body takes. It leaves the WAF's ceiling for a pool of
                    // its own, so that copies waiting cost the bodies still
                    // to be inspected nothing, and a network keeps no more
                    // than its fixed share of that pool, its body all in or
                    // not. Past either, a capacity answer before the request
                    // goes on. The proxy's copy goes on with the request.
                    self.release_proxy_held();
                    let bytes = self.held;
                    self.shared.buffered.fetch_sub(bytes, Ordering::Relaxed);
                    self.held = 0;
                    let client = self
                        .network
                        .as_ref()
                        .map_or(crate::bulkhead::NO_ADDRESS, |n| n.client());
                    if let Some(network) = self.network.as_mut() {
                        network.release_all();
                    }
                    match crate::bulkhead::keep(client, bytes, self.shared.max_buffered_bytes / 4) {
                        Ok(hold) => self.kept = Some(hold),
                        Err(()) => return self.refuse(503, BUDGET_KEPT_FULL),
                    }
                }
                self.stage = Stage::Upstream(pending);
                Step::Pass
            }
            Action::Block { status } => {
                self.stage = Stage::Blocked;
                if self.demand.is_some() {
                    Step::Challenge(status)
                } else {
                    Step::Block(status)
                }
            }
        };
        Turn {
            step,
            decision: Some((Phase::Request, decision)),
            note: None,
        }
    }

    fn decide_response(&mut self, pending: Pending, response: &Response) -> Turn {
        let mut decision = pending.finish(response);
        // Decided: no rule reads the kept copy any more, and the engine's
        // went with `pending`. Its place in the pool goes now, not with a
        // slow response's last byte.
        self.kept = None;
        decision.signals.append(&mut self.response_signals);
        let step = match decision.action {
            Action::Allow => {
                self.stage = Stage::Done;
                Step::Pass
            }
            Action::Block { status } => {
                self.stage = Stage::Blocked;
                Step::Block(status)
            }
        };
        Turn {
            step,
            decision: Some((Phase::Response, decision)),
            note: None,
        }
    }

    pub(crate) fn request_headers(&mut self, request: Request, end_of_stream: bool) -> Turn {
        match self.stage {
            Stage::Start => {}
            Stage::Blocked => return Turn::step(Step::Drop),
            _ => return Turn::step(Step::Pass),
        }
        let Some(inspect) = self.route.as_deref().map(|route| route.inspect) else {
            // A configuration fault says nothing of the request: it passes
            // uninspected, counted and reported under this reason.
            self.stage = Stage::Off;
            return Turn {
                step: Step::Pass,
                decision: None,
                note: Some("no-route-policy"),
            };
        };
        if let Some(max) = self.max_body_bytes() {
            let declared = header(&request.headers, "content-length").any(|value| {
                std::str::from_utf8(value.trim_ascii())
                    .ok()
                    .and_then(|text| text.parse::<u64>().ok())
                    .is_some_and(|length| length > max as u64)
            });
            if declared {
                return self.refuse(413, "body-too-large");
            }
        }
        if !inspect {
            self.stage = Stage::Off;
            return Turn {
                step: Step::Pass,
                decision: None,
                note: self.route.as_deref().map(|route| route.off_reason),
            };
        }
        if let Some(refused) = self.behavior_before(&request) {
            return refused;
        }
        if let Some(tunnel) = asks_for_tunnel(&request) {
            // The handshake has to reach the backend before anything else
            // can happen, so it is decided on its headers alone.
            let turn = self.decide_request(request);
            if turn.step == Step::Pass {
                self.tunnel = tunnel;
            }
            return turn;
        }
        if end_of_stream {
            return self.decide_request(request);
        }
        if self
            .route
            .as_deref()
            .is_some_and(|route| route.grpc_headers_only)
            && is_grpc_call(&request)
        {
            // Decided on its headers; the messages that follow pass, as the
            // bytes after a protocol switch do, and that is recorded.
            let mut turn = self.decide_request(request);
            if turn.step == Step::Pass {
                turn.note = Some("grpc-headers-only");
            }
            return turn;
        }
        self.stage = Stage::RequestBody(request);
        Turn::step(Step::Hold)
    }

    pub(crate) fn request_body(&mut self, chunks: &[&[u8]], end_of_stream: bool) -> Turn {
        let turn = self.request_body_turn(chunks, end_of_stream);
        if turn.step != Step::Hold {
            self.release_proxy_held();
        }
        turn
    }

    /// What the proxy buffered for this flow is passed on or dropped with
    /// the decision; it stops counting then.
    fn release_proxy_held(&mut self) {
        if self.proxy_held > 0 {
            self.shared
                .buffered
                .fetch_sub(self.proxy_held, Ordering::Relaxed);
            if let Some(network) = self.network.as_mut() {
                network.release(self.proxy_held as u64);
            }
            self.proxy_held = 0;
        }
    }

    fn request_body_turn(&mut self, chunks: &[&[u8]], end_of_stream: bool) -> Turn {
        if matches!(self.stage, Stage::Start) {
            // A body before its headers were handled: the headers callback
            // did not run to the end. Nothing held here may be released.
            return self.refuse(500, "out-of-order");
        }
        // After a switch of protocols the bytes are not a request body.
        if !matches!(self.stage, Stage::Blocked) && self.tunnel != Tunnel::Open {
            let arrived: usize = chunks.iter().map(|chunk| chunk.len()).sum();
            self.request_bytes = self.request_bytes.saturating_add(arrived);
            // Counted over the whole body, inspected or not: a body without
            // a declared length is held to the same limit.
            if self
                .max_body_bytes()
                .is_some_and(|max| self.request_bytes > max)
            {
                return self.refuse(413, "body-too-large");
            }
        }
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::RequestBody(mut request) => {
                let route_limit = self.inspect_body_bytes();
                // Room to hold more on top of what this process already holds.
                // The gauge counts this flow's own `held` and `proxy_held`,
                // so the headroom is for bytes beyond them. A body that may
                // be held costs two of each byte, this copy and the proxy's
                // buffer, so it may grow by half the headroom; one that ends
                // here is decided now and the proxy keeps nothing of it.
                // Either way no more than the route's own limit.
                let headroom = self
                    .shared
                    .max_buffered_bytes
                    .saturating_sub(self.shared.buffered.load(Ordering::Relaxed));
                let room = if end_of_stream {
                    headroom
                } else {
                    headroom / 2
                };
                let ceiling = self.held.saturating_add(room);
                let limit = route_limit.min(ceiling);
                // The network's part, taken before the bytes are: at most
                // what may be copied, twice while it may stay held. Under
                // the ceiling's siege a network over its share is answered
                // 503 here, a capacity answer, never let through on less:
                // the body has not gone on, and it is that network's own.
                let arriving: usize = chunks.iter().map(|chunk| chunk.len()).sum();
                let room_left = limit.saturating_sub(self.held);
                // A piece that reaches the limit is decided on now, and the
                // proxy keeps no copy of it.
                let copies = if end_of_stream || arriving > room_left {
                    1
                } else {
                    2
                };
                let taken = arriving.min(room_left) as u64 * copies;
                if let Some(network) = self.network.as_mut() {
                    let max = self.shared.max_buffered_bytes;
                    let siege = crate::bulkhead::budget_pressed(
                        self.shared.buffered.load(Ordering::Relaxed),
                        max,
                    );
                    crate::bulkhead::note_siege(&self.shared.last_siege, siege);
                    if !network.charge_capped(
                        taken,
                        siege,
                        crate::bulkhead::budget_share(max) as u64,
                        crate::bulkhead::budget_calm_cap(max) as u64,
                    ) {
                        let why = if network.count_full() {
                            BUDGET_NETWORK_COUNT
                        } else {
                            BUDGET_NETWORK_FULL
                        };
                        return self.refuse(503, why);
                    }
                }
                let before = request.body.len();
                let cut = collect(&mut request.body, chunks, limit);
                let added = request.body.len() - before;
                // What was taken beyond what is counted from here goes back.
                let counted = if cut || end_of_stream {
                    added
                } else {
                    2 * added
                } as u64;
                if let Some(network) = self.network.as_mut() {
                    network.release(taken.saturating_sub(counted));
                }
                self.shared.buffered.fetch_add(added, Ordering::Relaxed);
                self.held += added;
                // The memory ceiling, not the route's own limit, stopped the
                // read. By default let the request through on what was
                // inspected and record it: the proxy ran short of memory, not
                // the client's doing, and a false refusal costs real users. A
                // route that explicitly refuses an uninspected body
                // (`TruncatedBody::Block`) keeps that choice even here, since a
                // memory-cut body is still uninspected; the signal records the
                // pressure either way. Otherwise an ordinary over-the-limit
                // truncation, which the route's `truncated_body` policy decides.
                if cut && ceiling < route_limit {
                    self.memory_pressured = true;
                    if self
                        .route
                        .as_deref()
                        .map(|route| route.policy.truncated_body)
                        == Some(TruncatedBody::Block)
                    {
                        request.body_truncated = cut;
                    }
                } else {
                    request.body_truncated = cut;
                }
                if cut || end_of_stream {
                    self.body_open = !end_of_stream;
                    self.decide_request(request)
                } else {
                    // Uncut, so every byte that arrived was copied: the
                    // proxy keeps as many, and they count from now.
                    self.shared.buffered.fetch_add(added, Ordering::Relaxed);
                    self.proxy_held += added;
                    self.stage = Stage::RequestBody(request);
                    Turn::step(Step::Hold)
                }
            }
            Stage::Blocked => {
                self.stage = Stage::Blocked;
                Turn::step(Step::Drop)
            }
            stage => {
                self.stage = stage;
                let data = chunks.iter().any(|chunk| !chunk.is_empty());
                if data && matches!(self.tunnel, Tunnel::Asked { .. }) {
                    // The headers said "no body, switch protocols" and were
                    // judged as such. Bytes that follow before the backend
                    // has agreed to switch would be read by a backend that
                    // ignores the upgrade as the body of an ordinary
                    // request, one nobody inspected.
                    self.stage = Stage::Blocked;
                    return Turn {
                        step: Step::Block(403),
                        decision: None,
                        note: Some("data-before-switch"),
                    };
                }
                Turn::step(Step::Pass)
            }
        }
    }

    /// The request ended with trailers instead of a final body piece.
    pub(crate) fn request_trailers(&mut self) -> Turn {
        let turn = self.request_trailers_turn();
        if turn.step != Step::Hold {
            self.release_proxy_held();
        }
        turn
    }

    fn request_trailers_turn(&mut self) -> Turn {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::RequestBody(request) => {
                self.body_open = false;
                self.decide_request(request)
            }
            Stage::Blocked => {
                self.stage = Stage::Blocked;
                Turn::step(Step::Drop)
            }
            stage => {
                self.stage = stage;
                Turn::step(Step::Pass)
            }
        }
    }

    /// Why the body of `response` is not read, if it is not.
    fn skips_response_body(&self, response: &Response) -> Option<&'static str> {
        if self.inspect_response_bytes() == 0 {
            return Some("response-body-off");
        }
        // The engine wants the body as the application wrote it; an encoded
        // one would only be matched against as noise.
        let encoded = header(&response.headers, "content-encoding")
            .any(|value| !value.trim_ascii().eq_ignore_ascii_case(b"identity"));
        if encoded {
            return Some("response-body-encoded");
        }
        let inspected = header(&response.headers, "content-type").any(|value| {
            let media = value.split(|&b| b == b';').next().unwrap_or_default();
            let media = media.trim_ascii().to_ascii_lowercase();
            self.shared
                .response_body_types
                .iter()
                .any(|wanted| wanted.as_bytes() == media)
        });
        (!inspected).then_some("response-body-type")
    }

    pub(crate) fn response_headers(&mut self, response: Response, end_of_stream: bool) -> Turn {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Upstream(pending) => {
                // The backend's own answer: what this filter refused is
                // counted with the request, not here.
                self.behavior_response(response.status);
                let switched = match self.tunnel {
                    Tunnel::Asked { connect: true } => (200..300).contains(&response.status),
                    Tunnel::Asked { connect: false } => response.status == 101,
                    Tunnel::No | Tunnel::Open => false,
                };
                if switched {
                    self.tunnel = Tunnel::Open;
                    let mut turn = self.decide_response(pending, &response);
                    turn.note = Some("tunnel");
                    return turn;
                }
                if end_of_stream {
                    return self.decide_response(pending, &response);
                }
                if let Some(reason) = self.skips_response_body(&response) {
                    let mut turn = self.decide_response(pending, &response);
                    turn.note = Some(reason);
                    return turn;
                }
                self.stage = Stage::ResponseBody(pending, response);
                Turn::step(Step::Hold)
            }
            Stage::Blocked => {
                // This filter's own answer on its way to the client.
                self.stage = Stage::Blocked;
                Turn::step(Step::Pass)
            }
            Stage::Off => {
                self.stage = Stage::Off;
                Turn::step(Step::Pass)
            }
            Stage::Start | Stage::RequestBody(_) => {
                // Something answered before the request was decided. When it
                // is the proxy itself (a timeout, a size limit) the stream is
                // over anyway. When it is an earlier filter that answers while
                // the request is still arriving, the held request must not be
                // released by what arrives next: nobody looked at it.
                self.stage = Stage::Blocked;
                Turn {
                    step: Step::Pass,
                    decision: None,
                    note: Some("answered-before-decision"),
                }
            }
            stage => {
                self.stage = stage;
                Turn::step(Step::Pass)
            }
        }
    }

    pub(crate) fn response_body(&mut self, chunks: &[&[u8]], end_of_stream: bool) -> Turn {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::ResponseBody(pending, mut response) => {
                let limit = self.inspect_response_bytes();
                response.body_truncated = collect(&mut response.body, chunks, limit);
                if response.body_truncated || end_of_stream {
                    self.decide_response(pending, &response)
                } else {
                    self.stage = Stage::ResponseBody(pending, response);
                    Turn::step(Step::Hold)
                }
            }
            stage => {
                self.stage = stage;
                Turn::step(Step::Pass)
            }
        }
    }

    pub(crate) fn response_trailers(&mut self) -> Turn {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::ResponseBody(pending, response) => self.decide_response(pending, &response),
            stage => {
                self.stage = stage;
                Turn::step(Step::Pass)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mxwaf_engine::{Cause, Mode, Policy, RuleSet, SourceFile, TruncatedBody, Waf};

    use super::*;

    const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecRule REQUEST_HEADERS:X-Bad "@streq 1" "id:1,phase:1,deny,status:406"
SecRule ARGS "@contains attack" "id:2,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:X-Leak "@streq 1" "id:3,phase:3,deny,status:502"
SecRule RESPONSE_BODY "@contains secret" "id:4,phase:4,deny,status:502"
SecRule ARGS:probe "@streq 1" "id:5,phase:2,pass,tag:'attack-xss',severity:'CRITICAL'"
"#;

    fn shared() -> Arc<Shared> {
        shared_capped(usize::MAX)
    }

    /// A `Shared` whose request-body memory ceiling is `max_buffered_bytes`,
    /// with its own fresh gauge. Flows built from the same `Arc` share it.
    fn shared_capped(max_buffered_bytes: usize) -> Arc<Shared> {
        shared_with(RULES, max_buffered_bytes)
    }

    fn shared_with(text: &str, max_buffered_bytes: usize) -> Arc<Shared> {
        let rules = RuleSet::compile(
            &[SourceFile {
                name: "test.conf",
                text,
            }],
            &[],
        )
        .expect("rules load");
        assert!(
            rules.report().unsupported.is_empty(),
            "{:?}",
            rules.report()
        );
        Arc::new(Shared {
            waf: Arc::new(Waf::new(rules)),
            events: None,
            response_body_types: vec!["text/html".to_string()],
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::new(mxwaf_engine::behavior::Tracker::new(
                std::time::Duration::from_secs(60),
                1000,
                1000,
            )),
            observing_tracker: Arc::new(mxwaf_engine::behavior::Tracker::new(
                std::time::Duration::from_secs(60),
                1000,
                1000,
            )),
            rates: Arc::new(mxwaf_engine::behavior::rate::Table::new(1000)),
            observing_rates: Arc::new(mxwaf_engine::behavior::rate::Table::new(1000)),
            challenge: None,
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes,
            block_page: Default::default(),
            traffic: None,
        })
    }

    /// A blocking route with small limits, adjusted by `adjust`.
    fn with(adjust: impl FnOnce(&mut RoutePolicy)) -> Flow {
        let mut route = RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 64,
            inspect_response_bytes: 64,
            ..RoutePolicy::default()
        };
        adjust(&mut route);
        Flow::new(shared(), Some(Arc::new(route)))
    }

    fn flow() -> Flow {
        with(|_| {})
    }

    fn pairs(headers: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        headers
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    }

    fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut all = vec![("host", "example.com")];
        all.extend_from_slice(headers);
        Request {
            method: method.as_bytes().to_vec(),
            uri: uri.as_bytes().to_vec(),
            protocol: b"HTTP/1.1".to_vec(),
            headers: pairs(&all),
            ..Request::default()
        }
    }

    fn form() -> Request {
        request(
            "POST",
            "/submit",
            &[("content-type", "application/x-www-form-urlencoded")],
        )
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> Response {
        Response {
            status,
            protocol: b"HTTP/1.1".to_vec(),
            headers: pairs(headers),
            ..Response::default()
        }
    }

    fn rule(turn: &Turn) -> Option<u64> {
        match turn.decision.as_ref()?.1.cause {
            Some(Cause::Rule { rule_id }) => Some(rule_id),
            _ => None,
        }
    }

    #[test]
    fn a_clean_request_without_a_body_passes_at_once() {
        let mut flow = flow();
        let turn = flow.request_headers(request("GET", "/?q=hello", &[]), true);
        assert_eq!(turn.step, Step::Pass);
        assert!(matches!(turn.decision, Some((Phase::Request, _))));
    }

    #[test]
    fn an_attack_in_the_query_is_blocked_on_the_headers() {
        let mut flow = flow();
        let turn = flow.request_headers(request("GET", "/?q=attack", &[]), true);
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(rule(&turn), Some(2));
        // The filter's own answer goes out untouched.
        let turn = flow.response_headers(response(403, &[]), false);
        assert_eq!(turn.step, Step::Pass);
        assert!(turn.decision.is_none());
    }

    #[test]
    fn a_request_with_a_body_is_held_until_its_end() {
        let mut flow = flow();
        assert_eq!(flow.request_headers(form(), false).step, Step::Hold);
        assert_eq!(flow.request_body(&[b"a=1&b=att"], false).step, Step::Hold);
        let turn = flow.request_body(&[b"ack"], true);
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(rule(&turn), Some(2));
        // Pieces that were already on their way are dropped, not forwarded.
        assert_eq!(flow.request_body(&[b"more"], true).step, Step::Drop);
    }

    #[test]
    fn a_header_rule_still_waits_for_the_body() {
        // Phase 1 could decide early; holding is still correct, and the
        // status is the rule's own.
        let mut flow = flow();
        let mut bad = form();
        bad.headers.extend(pairs(&[("x-bad", "1")]));
        assert_eq!(flow.request_headers(bad, false).step, Step::Hold);
        let turn = flow.request_body(&[b"a=1"], true);
        assert_eq!(turn.step, Step::Block(406));
        assert_eq!(rule(&turn), Some(1));
    }

    #[test]
    fn a_body_that_ends_with_trailers_is_decided_then() {
        let mut flow = flow();
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=attack"], false).step, Step::Hold);
        assert_eq!(flow.request_trailers().step, Step::Block(403));
    }

    #[test]
    fn a_body_over_the_limit_is_decided_as_truncated() {
        let long = vec![b'a'; 100];
        let mut blocking = with(|route| {
            route.policy.truncated_body = TruncatedBody::Block;
        });
        blocking.request_headers(form(), false);
        let turn = blocking.request_body(&[&long], false);
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(
            turn.decision.expect("decided").1.cause,
            Some(Cause::TruncatedBody)
        );

        let mut prefix = with(|route| {
            route.policy.truncated_body = TruncatedBody::InspectPrefix;
        });
        prefix.request_headers(form(), false);
        let turn = prefix.request_body(&[b"x=", &long], false);
        assert_eq!(turn.step, Step::Pass);
        let decision = turn.decision.expect("decided").1;
        assert!(decision.signals.iter().any(|s| s.id == "body-truncated"));
        // The rest of the body follows what was let through.
        assert_eq!(prefix.request_body(&[b"attack"], true).step, Step::Pass);
    }

    #[test]
    fn a_body_of_exactly_the_limit_is_not_truncated() {
        let mut flow = flow();
        flow.request_headers(form(), false);
        let body = [b"a=".as_slice(), &[b'b'; 62]].concat();
        let turn = flow.request_body(&[&body], true);
        assert_eq!(turn.step, Step::Pass);
        let decision = turn.decision.expect("decided").1;
        assert!(decision.signals.is_empty(), "{:?}", decision.signals);
    }

    /// A blocking route that inspects up to 64 body bytes.
    fn capped_route() -> Arc<RoutePolicy> {
        Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 64,
            inspect_response_bytes: 64,
            ..RoutePolicy::default()
        })
    }

    /// Round 6 H-1: bodies collected first on routes with the WAF off count
    /// in a pool of their own. Declared lengths of streams sending nothing
    /// fill it, never the WAF's ceiling: an attack on a route with the WAF
    /// on is still read and blocked.
    #[test]
    fn collected_bodies_leave_the_waf_ceiling_alone() {
        let shared = shared_capped(256 * 1024);
        // Eight 32 KiB claims, as zero-byte streams make them; those past
        // the pool's quarter of the ceiling are refused, not counted.
        let share = crate::bulkhead::Share::parse("c-flow-pool 100 50").expect("share");
        let claims: Vec<_> = (0..8u8)
            .filter_map(|i| {
                let client = std::net::IpAddr::from([5, i, 0, 1]);
                crate::filter::prebuffer_take(&shared, &share, Some(client), 32 * 1024).ok()
            })
            .collect();
        assert!(claims.len() <= 2, "the pool is a quarter of the ceiling");
        assert!(crate::filter::prebuffer_take(&shared, &share, None, 32 * 1024).is_err());
        assert_eq!(
            shared.buffered.load(Ordering::Relaxed),
            0,
            "the WAF's gauge"
        );
        let route = capped_route();
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.request_headers(form(), false);
        let turn = flow.request_body(&[b"a=attack"], true);
        assert!(matches!(turn.step, Step::Block(403)), "{:?}", turn.step);
        drop(claims);
    }

    #[test]
    fn the_memory_ceiling_lets_a_body_through_and_records_it() {
        // 80-byte process ceiling; one flow already holds 64.
        let shared = shared_capped(80);
        let route = capped_route();
        // Another flow holds 64: a body still being inspected (one decided
        // and let on is freed at once, `release_body`).
        shared.buffered.fetch_add(64, Ordering::Relaxed);

        // A second flow has only 16 bytes of headroom under the ceiling.
        let mut pressed = Flow::new(Arc::clone(&shared), Some(route));
        pressed.request_headers(form(), false);
        let turn = pressed.request_body(&[b"a=", &[b'c'; 100]], false);
        // Let through, not blocked: the route inspects the prefix of a
        // truncated body (the default), and the proxy merely ran short of
        // memory, so the request did not err.
        assert_eq!(turn.step, Step::Pass);
        let decision = turn.decision.expect("decided").1;
        assert!(
            decision.signals.iter().any(|s| s.id == "budget-memory"),
            "{:?}",
            decision.signals
        );
        assert!(!decision.signals.iter().any(|s| s.id == "body-truncated"));
        // Cut and let on: the copy inspected is freed with the decision,
        // and the proxy keeps none.
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 64);
        // The rest of the body follows what was let through.
        assert_eq!(pressed.request_body(&[b"more"], true).step, Step::Pass);
    }

    #[test]
    fn the_memory_ceiling_keeps_an_explicit_block_routes_refusal() {
        // A route that explicitly refuses an uninspected body keeps that
        // choice under memory pressure: fail-closed was the operator's
        // deliberate ask, and a memory-cut body is still uninspected. The
        // pressure is recorded all the same.
        let shared = shared_capped(80);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                truncated_body: TruncatedBody::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 64,
            inspect_response_bytes: 64,
            ..RoutePolicy::default()
        });
        // Another flow holds 64, still being inspected.
        shared.buffered.fetch_add(64, Ordering::Relaxed);

        // The second flow has only 16 bytes of headroom: the body is cut by
        // memory, not by the route limit, and the route blocks that.
        let mut pressed = Flow::new(Arc::clone(&shared), Some(route));
        pressed.request_headers(form(), false);
        let turn = pressed.request_body(&[b"a=", &[b'c'; 100]], false);
        assert_eq!(turn.step, Step::Block(403));
        let decision = turn.decision.expect("decided").1;
        assert_eq!(decision.cause, Some(Cause::TruncatedBody));
        assert!(
            decision.signals.iter().any(|s| s.id == "budget-memory"),
            "{:?}",
            decision.signals
        );
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 72);
    }

    #[test]
    fn a_held_body_counts_the_proxys_copy_until_decided() {
        let shared = shared_capped(usize::MAX);
        let mut flow = Flow::new(Arc::clone(&shared), Some(capped_route()));
        flow.request_headers(form(), false);
        // Held: this copy and the proxy's buffer, the same 10 bytes each.
        assert_eq!(flow.request_body(&[b"a=bbbbbbbb"], false).step, Step::Hold);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 20);
        assert_eq!(flow.request_body(&[b"cccc"], false).step, Step::Hold);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 28);
        // Decided and let on: the proxy passes its buffer on, and with no
        // later rule reading the body this copy is freed too (round 9 H-1).
        assert_eq!(flow.request_body(&[b"d"], true).step, Step::Pass);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
        drop(flow);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_held_body_returns_the_proxys_copy_when_refused_or_dropped() {
        let shared = shared_capped(usize::MAX);
        // Refused for size while held: the proxy drops its buffer.
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 64,
            max_body_bytes: Some(12),
            ..RoutePolicy::default()
        });
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=bbbbbbbb"], false).step, Step::Hold);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 20);
        assert_eq!(flow.request_body(&[b"ccccc"], false).step, Step::Block(413));
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 10);
        drop(flow);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);

        // Dropped while held (the client went away): both copies return.
        let mut flow = Flow::new(Arc::clone(&shared), Some(capped_route()));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=bbbbbbbb"], false).step, Step::Hold);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 20);
        drop(flow);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn trailers_return_the_proxys_copy() {
        let shared = shared_capped(usize::MAX);
        let mut flow = Flow::new(Arc::clone(&shared), Some(capped_route()));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=bbbbbbbb"], false).step, Step::Hold);
        assert_eq!(flow.request_trailers().step, Step::Pass);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn holding_never_counts_past_the_ceiling() {
        // Two copies of every held byte fit under the ceiling, or the body
        // is cut and let through rather than held.
        let shared = shared_capped(30);
        let mut flow = Flow::new(Arc::clone(&shared), Some(capped_route()));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=bbbbbbbb"], false).step, Step::Hold);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 20);
        // 10 left: 5 more bytes may be held, these 8 are cut.
        assert_eq!(flow.request_body(&[b"cccccccc"], false).step, Step::Pass);
        assert!(shared.buffered.load(Ordering::Relaxed) <= 30);
    }

    #[test]
    fn held_body_bytes_return_to_the_gauge_when_the_flow_is_dropped() {
        let shared = shared_capped(usize::MAX);
        {
            let mut flow = Flow::new(Arc::clone(&shared), Some(capped_route()));
            flow.request_headers(form(), false);
            // Still held when the flow goes (the client went away).
            assert_eq!(flow.request_body(&[b"a=bbbb"], false).step, Step::Hold);
            assert_eq!(shared.buffered.load(Ordering::Relaxed), 12);
        }
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_response_is_decided_with_what_the_request_left() {
        let mut flow = flow();
        flow.request_headers(request("GET", "/", &[]), true);
        let turn = flow.response_headers(response(200, &[("x-leak", "1")]), true);
        assert_eq!(turn.step, Step::Block(502));
        assert_eq!(rule(&turn), Some(3));
    }

    #[test]
    fn a_response_body_is_held_and_inspected() {
        let mut flow = flow();
        flow.request_headers(request("GET", "/", &[]), true);
        let html = response(200, &[("content-type", "Text/HTML; charset=utf-8")]);
        assert_eq!(flow.response_headers(html, false).step, Step::Hold);
        assert_eq!(flow.response_body(&[b"the sec"], false).step, Step::Hold);
        let turn = flow.response_body(&[b"ret"], true);
        assert_eq!(turn.step, Step::Block(502));
        assert_eq!(rule(&turn), Some(4));
    }

    #[test]
    fn a_long_response_is_decided_on_its_beginning() {
        let mut flow = flow();
        flow.request_headers(request("GET", "/", &[]), true);
        flow.response_headers(response(200, &[("content-type", "text/html")]), false);
        let turn = flow.response_body(&[&[b'a'; 100]], false);
        assert_eq!(turn.step, Step::Pass);
        let decision = turn.decision.expect("decided").1;
        assert!(decision
            .signals
            .iter()
            .any(|s| s.id == "response-body-truncated"));
        assert_eq!(flow.response_body(&[b"secret"], true).step, Step::Pass);
    }

    #[test]
    fn response_bodies_that_are_not_read_say_so() {
        for (headers, reason) in [
            (vec![("content-type", "image/png")], "response-body-type"),
            (vec![], "response-body-type"),
            (
                vec![("content-type", "text/html"), ("content-encoding", "gzip")],
                "response-body-encoded",
            ),
        ] {
            let mut flow = flow();
            flow.request_headers(request("GET", "/", &[]), true);
            let turn = flow.response_headers(response(200, &headers), false);
            assert_eq!(turn.step, Step::Pass);
            assert_eq!(turn.note, Some(reason));
            assert!(matches!(turn.decision, Some((Phase::Response, _))));
            assert_eq!(flow.response_body(&[b"secret"], true).step, Step::Pass);
        }
        let mut off = with(|route| route.inspect_response_bytes = 0);
        off.request_headers(request("GET", "/", &[]), true);
        let turn = off.response_headers(response(200, &[("content-type", "text/html")]), false);
        assert_eq!(turn.note, Some("response-body-off"));
    }

    fn upgrade() -> Request {
        request(
            "GET",
            "/chat",
            &[
                ("connection", "keep-alive, Upgrade"),
                ("upgrade", "websocket"),
            ],
        )
    }

    #[test]
    fn an_upgrade_passes_on_its_headers_and_opens_on_101() {
        let mut flow = flow();
        assert_eq!(flow.request_headers(upgrade(), false).step, Step::Pass);
        let turn = flow.response_headers(response(101, &[]), false);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(turn.note, Some("tunnel"));
        assert_eq!(flow.request_body(&[b"frames"], false).step, Step::Pass);
        assert_eq!(flow.response_body(&[b"secret"], false).step, Step::Pass);
    }

    #[test]
    fn an_upgrade_with_an_attack_in_its_headers_is_blocked() {
        let mut flow = flow();
        let mut bad = upgrade();
        bad.uri = b"/chat?q=attack".to_vec();
        assert_eq!(flow.request_headers(bad, false).step, Step::Block(403));
    }

    #[test]
    fn data_before_the_switch_is_refused() {
        // Before any answer.
        let mut flow = with(|_| {});
        flow.request_headers(upgrade(), false);
        let turn = flow.request_body(&[b"a=attack"], false);
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(turn.note, Some("data-before-switch"));

        // After the backend declined to switch.
        let mut flow = with(|_| {});
        flow.request_headers(upgrade(), false);
        let turn = flow.response_headers(response(200, &[("content-type", "text/html")]), false);
        assert_eq!(turn.step, Step::Hold);
        assert_eq!(
            flow.request_body(&[b"a=attack"], true).step,
            Step::Block(403)
        );

        // An empty final piece is not data.
        let mut flow = with(|_| {});
        flow.request_headers(upgrade(), false);
        assert_eq!(flow.request_body(&[b""], true).step, Step::Pass);
    }

    #[test]
    fn an_upgrade_that_declares_a_body_is_an_ordinary_request() {
        for extra in [("content-length", "8"), ("transfer-encoding", "chunked")] {
            let mut flow = flow();
            let mut request = upgrade();
            request.method = b"POST".to_vec();
            request.headers.extend(pairs(&[
                extra,
                ("content-type", "application/x-www-form-urlencoded"),
            ]));
            assert_eq!(flow.request_headers(request, false).step, Step::Hold);
            assert_eq!(
                flow.request_body(&[b"a=attack"], true).step,
                Step::Block(403)
            );
        }
    }

    #[test]
    fn connect_opens_on_success_only() {
        let mut flow = flow();
        let connect = request("CONNECT", "example.com:443", &[]);
        assert_eq!(flow.request_headers(connect, false).step, Step::Pass);
        assert_eq!(
            flow.response_headers(response(200, &[]), false).note,
            Some("tunnel")
        );
        assert_eq!(flow.request_body(&[b"bytes"], false).step, Step::Pass);
    }

    #[test]
    fn a_reply_made_before_the_request_was_decided_passes() {
        let mut flow = flow();
        flow.request_headers(form(), false);
        flow.request_body(&[b"a=1"], false);
        let turn = flow.response_headers(response(408, &[]), false);
        assert_eq!(turn.step, Step::Pass);
        assert!(turn.decision.is_none());
        assert_eq!(turn.note, Some("answered-before-decision"));
        // What was held stays held: the rest of the request is dropped.
        assert_eq!(flow.request_body(&[b"b=attack"], true).step, Step::Drop);
        assert_eq!(flow.request_trailers().step, Step::Drop);
    }

    #[test]
    fn a_reply_before_the_request_headers_were_decided_passes() {
        let mut flow = flow();
        let turn = flow.response_headers(response(503, &[]), true);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(flow.request_body(&[b"b=attack"], true).step, Step::Drop);
    }

    #[test]
    fn a_route_without_a_policy_passes_and_says_so() {
        let mut flow = Flow::new(shared(), None);
        let turn = flow.request_headers(request("GET", "/", &[]), true);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(turn.note, Some("no-route-policy"));
        assert_eq!(flow.request_body(&[b"x"], true).step, Step::Pass);
    }

    #[test]
    fn a_body_over_the_hard_limit_is_refused() {
        let limited = || {
            with(|route| {
                route.max_body_bytes = Some(10);
                route.policy.truncated_body = TruncatedBody::InspectPrefix;
            })
        };
        // Declared too long: refused on the headers.
        let mut flow = limited();
        let mut long = form();
        long.headers.extend(pairs(&[("content-length", "11")]));
        let turn = flow.request_headers(long, false);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(413), Some("body-too-large"))
        );
        // Not declared: refused when the body passes the limit.
        let mut flow = limited();
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=12345"], false).step, Step::Hold);
        let turn = flow.request_body(&[b"6789"], false);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(413), Some("body-too-large"))
        );
        assert_eq!(flow.request_body(&[b"x"], true).step, Step::Drop);
        // Exactly the limit is fine.
        let mut flow = limited();
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=12345678"], true).step, Step::Pass);
    }

    #[test]
    fn a_route_that_is_off_counts_as_its_reason() {
        let mut flow = with(|route| {
            route.inspect = false;
            route.off_reason = "no-route-policy";
        });
        let turn = flow.request_headers(request("GET", "/", &[]), true);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Pass, Some("no-route-policy"))
        );
    }

    #[test]
    fn a_route_that_is_off_passes_but_keeps_its_body_limit() {
        let mut flow = with(|route| {
            route.inspect = false;
            route.max_body_bytes = Some(10);
        });
        let turn = flow.request_headers(request("POST", "/?q=attack", &[]), false);
        assert_eq!((turn.step, turn.note), (Step::Pass, Some("route-off")));
        assert!(turn.decision.is_none());
        assert_eq!(flow.request_body(&[b"q=attack"], false).step, Step::Pass);
        assert_eq!(flow.request_body(&[b"more"], true).step, Step::Block(413));

        let mut flow = with(|route| route.inspect = false);
        flow.request_headers(request("GET", "/?q=attack", &[]), true);
        let turn = flow.response_headers(response(200, &[("x-leak", "1")]), true);
        assert_eq!(turn.step, Step::Pass);
        assert!(turn.decision.is_none());
    }

    #[test]
    fn bytes_after_a_switch_are_not_a_request_body() {
        let mut flow = with(|route| route.max_body_bytes = Some(4));
        let upgrade = request(
            "GET",
            "/chat",
            &[("connection", "Upgrade"), ("upgrade", "websocket")],
        );
        flow.request_headers(upgrade, false);
        flow.response_headers(response(101, &[]), false);
        assert_eq!(flow.request_body(&[b"many frames"], false).step, Step::Pass);
    }

    #[test]
    fn a_body_before_its_headers_releases_nothing() {
        let mut flow = flow();
        let turn = flow.request_body(&[b"a=1"], true);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(500), Some("out-of-order"))
        );
    }

    fn grpc(content_type: &str) -> Request {
        let mut call = request(
            "POST",
            "/pkg.Service/Method",
            &[("content-type", content_type), ("te", "trailers")],
        );
        call.protocol = b"HTTP/2".to_vec();
        call
    }

    #[test]
    fn a_grpc_call_on_a_headers_only_route_is_decided_on_its_headers() {
        let mut flow = with(|route| route.grpc_headers_only = true);
        let turn = flow.request_headers(grpc("application/grpc+proto; charset=utf-8"), false);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(turn.note, Some("grpc-headers-only"));
        assert!(turn.decision.is_some(), "the headers were inspected");
        // Messages pass as they come, past the inspection limit, uncut.
        for _ in 0..10 {
            let turn = flow.request_body(&[&[b'a'; 64]], false);
            assert_eq!(turn.step, Step::Pass);
            assert!(turn.decision.is_none());
        }
        assert_eq!(flow.request_trailers().step, Step::Pass);
    }

    #[test]
    fn a_grpc_call_with_bad_headers_is_still_blocked() {
        let mut flow = with(|route| route.grpc_headers_only = true);
        let mut call = grpc("application/grpc");
        call.headers.push((b"X-Bad".to_vec(), b"1".to_vec()));
        let turn = flow.request_headers(call, false);
        assert_eq!(turn.step, Step::Block(406));
        assert_eq!(flow.request_body(&[b"x"], false).step, Step::Drop);
    }

    #[test]
    fn only_grpc_content_types_skip_the_body() {
        for content_type in [
            "application/x-www-form-urlencoded",
            "application/grpc-web",
            "application/grpcx",
            "text/plain",
            // What a JSON reader behind the same route takes for JSON.
            "application/grpc+json",
            // Not what gRPC clients send; Envoy itself does not take it for gRPC.
            "Application/GRPC",
            // Two headers as Envoy joins them.
            "application/grpc+proto,application/json",
        ] {
            let mut flow = with(|route| route.grpc_headers_only = true);
            assert_eq!(
                flow.request_headers(grpc(content_type), false).step,
                Step::Hold,
                "{content_type}"
            );
        }
        // Not a POST over HTTP/2: held and read as any other request.
        for (method, protocol) in [("GET", "HTTP/2"), ("POST", "HTTP/1.1")] {
            let mut flow = with(|route| route.grpc_headers_only = true);
            let mut call = grpc("application/grpc");
            call.method = method.as_bytes().to_vec();
            call.protocol = protocol.as_bytes().to_vec();
            assert_eq!(
                flow.request_headers(call, false).step,
                Step::Hold,
                "{method} {protocol}"
            );
        }
        // Two declarations: held and read as any other request.
        let mut flow = with(|route| route.grpc_headers_only = true);
        let mut call = grpc("application/grpc");
        call.headers
            .push((b"content-type".to_vec(), b"application/grpc".to_vec()));
        assert_eq!(flow.request_headers(call, false).step, Step::Hold);
        // Not asked for on the route: held as before.
        let mut flow = with(|_| {});
        assert_eq!(
            flow.request_headers(grpc("application/grpc"), false).step,
            Step::Hold
        );
        // A form on a headers-only route is read whole: an attack in it blocks.
        let mut flow = with(|route| route.grpc_headers_only = true);
        assert_eq!(flow.request_headers(form(), false).step, Step::Hold);
        assert_eq!(
            flow.request_body(&[b"q=attack"], true).step,
            Step::Block(403)
        );
    }

    #[test]
    fn the_body_limit_still_holds_on_a_grpc_stream() {
        let mut flow = with(|route| {
            route.grpc_headers_only = true;
            route.max_body_bytes = Some(100);
        });
        assert_eq!(
            flow.request_headers(grpc("application/grpc"), false).step,
            Step::Pass
        );
        assert_eq!(flow.request_body(&[&[b'a'; 64]], false).step, Step::Pass);
        assert_eq!(
            flow.request_body(&[&[b'a'; 64]], false).step,
            Step::Block(413)
        );
    }

    fn from(address: &str, uri: &str) -> Request {
        Request {
            remote_addr: Some(address.parse().expect("address")),
            ..request("GET", uri, &[])
        }
    }

    /// Flows that share one table, under `adjust`ed behaviour settings.
    fn counting(
        shared: &Arc<Shared>,
        mode: Mode,
        adjust: impl FnOnce(&mut RoutePolicy),
    ) -> impl Fn() -> Flow {
        let mut route = RoutePolicy {
            policy: Policy {
                mode,
                ..Policy::default()
            },
            behavior_on: true,
            behavior: mxwaf_engine::behavior::Settings {
                score: Some(mxwaf_engine::behavior::Threshold {
                    limit: 10,
                    act: mxwaf_engine::behavior::Act::Ban(std::time::Duration::from_secs(300)),
                }),
                ..Default::default()
            },
            ..RoutePolicy::default()
        };
        adjust(&mut route);
        let route = Arc::new(route);
        let shared = Arc::clone(shared);
        move || Flow::new(Arc::clone(&shared), Some(Arc::clone(&route)))
    }

    fn ids(turn: &Turn) -> Vec<String> {
        turn.decision
            .as_ref()
            .map(|(_, decision)| decision.signals.iter().map(|s| s.id.clone()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn a_source_that_reaches_a_ban_is_refused_until_it_ends() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |_| {});
        // One probe: 5 points, under the threshold, passes.
        let first = flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
        assert_eq!(first.step, Step::Pass, "{:?}", ids(&first));
        // The second reaches 10: banned, and this request refused with it.
        let second = flow().request_headers(from("203.0.113.8", "/?probe=1"), true);
        assert_eq!(second.step, Step::Block(403));
        assert!(ids(&second).contains(&"behavior-score".to_string()));
        let (_, decision) = second.decision.as_ref().expect("decided");
        assert_eq!(
            decision.cause,
            Some(Cause::Behavior {
                signal: "behavior-score"
            })
        );
        // From then on its network is refused unread, clean requests too.
        let clean = flow().request_headers(from("203.0.113.200", "/"), true);
        assert_eq!(clean.step, Step::Block(403));
        assert_eq!(clean.note, Some("behavior-banned"));
        assert!(clean.decision.is_none());
        // Another network is not.
        let other = flow().request_headers(from("198.51.100.7", "/"), true);
        assert_eq!(other.step, Step::Pass);
    }

    #[test]
    fn observing_only_says_what_blocking_would_do() {
        let shared = shared();
        let flow = counting(&shared, Mode::Observe, |_| {});
        flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
        let second = flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
        assert_eq!(second.step, Step::Pass);
        let (_, decision) = second.decision.as_ref().expect("decided");
        assert_eq!(decision.action, Action::Allow);
        assert_eq!(decision.verdict, Action::Block { status: 403 });
        assert!(ids(&second).contains(&"behavior-score".to_string()));
        // No ban was started: a blocking route sharing the table lets it in.
        let blocking = counting(&shared, Mode::Block, |route| route.behavior.score = None);
        let later = blocking().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(later.note, None);
    }

    #[test]
    fn an_exempt_network_is_not_counted() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.exempt =
                vec![mxwaf_engine::behavior::Cidr::parse("203.0.113.0/24").expect("valid")];
        });
        for _ in 0..5 {
            let turn = flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
            assert_eq!(turn.step, Step::Pass);
            assert!(!ids(&turn).iter().any(|id| id.starts_with("behavior-")));
        }
    }

    #[test]
    fn a_request_without_an_address_is_inspected_and_says_so() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |_| {});
        let turn = flow().request_headers(request("GET", "/?probe=1", &[]), true);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(ids(&turn), ["5", "behavior-no-source"]);
    }

    #[test]
    fn a_route_without_behavior_counts_nothing() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |route| route.behavior_on = false);
        for _ in 0..5 {
            let turn = flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
            assert_eq!(turn.step, Step::Pass);
            assert_eq!(ids(&turn), ["5"]);
        }
    }

    #[test]
    fn rule_files_set_to_detection_only_hold_the_behavior_layer_back_too() {
        let rules = RuleSet::compile(
            &[SourceFile {
                name: "test.conf",
                text: &RULES.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"),
            }],
            &[],
        )
        .expect("rules load");
        let base = shared();
        let shared = Arc::new(Shared {
            waf: Arc::new(Waf::new(rules)),
            events: None,
            response_body_types: base.response_body_types.clone(),
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::clone(&base.tracker),
            observing_tracker: Arc::clone(&base.observing_tracker),
            rates: Arc::clone(&base.rates),
            observing_rates: Arc::clone(&base.observing_rates),
            challenge: None,
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes: usize::MAX,
            block_page: Default::default(),
            traffic: None,
        });
        let flow = counting(&shared, Mode::Block, |_| {});
        for _ in 0..3 {
            let turn = flow().request_headers(from("203.0.113.7", "/?probe=1"), true);
            assert_eq!(turn.step, Step::Pass, "{:?}", ids(&turn));
        }
        // It was reported, and no ban was started.
        let later = flow().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(later.step, Step::Pass);
        assert_eq!(later.note, None);
    }

    #[test]
    fn what_an_observing_route_counts_bans_nobody_on_a_blocking_one() {
        let shared = shared();
        let observing = counting(&shared, Mode::Observe, |_| {});
        for _ in 0..4 {
            observing().request_headers(from("203.0.113.7", "/?probe=1"), true);
        }
        let blocking = counting(&shared, Mode::Block, |_| {});
        let clean = blocking().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(clean.step, Step::Pass, "{:?}", ids(&clean));
        assert!(ids(&clean).is_empty());
        // One probe on the blocking route is under the threshold there.
        let probe = blocking().request_headers(from("203.0.113.7", "/?probe=1"), true);
        assert_eq!(probe.step, Step::Pass);
    }

    fn response_ids(turn: &Turn) -> Vec<String> {
        match &turn.decision {
            Some((Phase::Response, decision)) => {
                decision.signals.iter().map(|s| s.id.clone()).collect()
            }
            _ => Vec::new(),
        }
    }

    #[test]
    fn backend_404s_add_up_to_a_ban_from_the_next_request() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = None;
            route.behavior.enumeration = Some(mxwaf_engine::behavior::Threshold {
                limit: 2,
                act: mxwaf_engine::behavior::Act::Ban(std::time::Duration::from_secs(300)),
            });
        });
        let mut first = flow();
        assert_eq!(
            first.request_headers(from("203.0.113.7", "/a"), true).step,
            Step::Pass
        );
        let answer = first.response_headers(response(404, &[]), true);
        assert_eq!(answer.step, Step::Pass);
        assert!(response_ids(&answer).is_empty());
        let mut second = flow();
        second.request_headers(from("203.0.113.7", "/b"), true);
        let answer = second.response_headers(response(404, &[]), true);
        // This answer has been given; the ban holds from the next request.
        assert_eq!(answer.step, Step::Pass);
        assert_eq!(response_ids(&answer), ["behavior-enumeration"]);
        let third = flow().request_headers(from("203.0.113.7", "/c"), true);
        assert_eq!(third.step, Step::Block(403));
        assert_eq!(third.note, Some("behavior-banned"));
        // What this filter refuses itself is not counted again as a 403.
        let other = counting(&shared, Mode::Block, |route| {
            route.behavior.enumeration = Some(mxwaf_engine::behavior::Threshold {
                limit: 1,
                act: mxwaf_engine::behavior::Act::Record,
            });
        });
        let mut refused = other();
        let turn = refused.request_headers(from("198.51.100.7", "/?x=attack"), true);
        assert_eq!(turn.step, Step::Block(403));
        let reply = refused.response_headers(response(403, &[]), true);
        assert!(response_ids(&reply).is_empty());
    }

    #[test]
    fn failed_logins_are_counted_on_the_login_only() {
        let shared = shared();
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = None;
            route.behavior.login = Some(mxwaf_engine::behavior::Login {
                method: "POST".to_string(),
                path: "/login".to_string(),
                statuses: vec![401],
                threshold: mxwaf_engine::behavior::Threshold {
                    limit: 2,
                    act: mxwaf_engine::behavior::Act::Record,
                },
            });
        });
        let attempt = |method: &str, uri: &str, status: u16| {
            let mut one = flow();
            let mut request = from("203.0.113.7", uri);
            request.method = method.as_bytes().to_vec();
            one.request_headers(request, true);
            response_ids(&one.response_headers(response(status, &[]), true))
        };
        assert!(attempt("POST", "/login", 401).is_empty());
        // Not the login, or not a failure: not counted.
        assert!(attempt("POST", "/other", 401).is_empty());
        assert!(attempt("GET", "/login", 401).is_empty());
        assert!(attempt("POST", "/login", 200).is_empty());
        assert_eq!(
            attempt("POST", "/login?next=/", 401),
            ["behavior-login-failures"]
        );
    }

    /// `shared()` with keys to check passes with; the file is left to the
    /// process's temporary directory for the test to remove.
    fn verifying(tag: &str) -> (Arc<Shared>, std::path::PathBuf) {
        let file = crate::challenge::tests::key_file(
            &format!("flow-{tag}"),
            &crate::challenge::tests::good_key_text(),
        );
        let base = shared();
        (
            Arc::new(Shared {
                waf: Arc::clone(&base.waf),
                events: None,
                response_body_types: base.response_body_types.clone(),
                signal_log: crate::config::SignalLog::Ids,
                default_route: None,
                tracker: Arc::clone(&base.tracker),
                observing_tracker: Arc::clone(&base.observing_tracker),
                rates: Arc::clone(&base.rates),
                observing_rates: Arc::clone(&base.observing_rates),
                challenge: Some(crate::challenge::Keyring::open(&file, 3600).expect("keys")),
                buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                max_buffered_bytes: usize::MAX,
                block_page: Default::default(),
                traffic: None,
            }),
            file,
        )
    }

    fn challenging(route: &mut RoutePolicy) {
        route.behavior.score = Some(mxwaf_engine::behavior::Threshold {
            limit: 5,
            act: Act::Challenge,
        });
    }

    fn client(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut all = vec![("host", "shop.example:8443")];
        all.extend_from_slice(headers);
        Request {
            method: method.as_bytes().to_vec(),
            uri: uri.as_bytes().to_vec(),
            protocol: b"HTTP/1.1".to_vec(),
            headers: pairs(&all),
            remote_addr: Some("203.0.113.7".parse().expect("address")),
            ..Request::default()
        }
    }

    /// Runs a request's headers through a flow the way the adapter does.
    fn send(flow: &mut Flow, mut request: Request) -> Turn {
        let taken = crate::challenge::take_passes(&mut request.headers);
        flow.set_passes(taken.passes);
        flow.request_headers(request, true)
    }

    /// A pass issued this long ago, whatever the clock says now.
    fn pass_aged(seconds: i64) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs() as i64;
        crate::challenge::tests::pass_at(now - seconds)
    }

    fn fresh_pass() -> String {
        pass_aged(60)
    }

    #[test]
    fn a_source_past_a_challenge_threshold_needs_a_pass_from_then_on() {
        let (shared, file) = verifying("demand");
        let flow = counting(&shared, Mode::Block, challenging);
        // The request that reaches it gets the demand, after inspection.
        let mut first = flow();
        let turn = send(&mut first, client("POST", "/?probe=1", &[]));
        assert_eq!(turn.step, Step::Challenge(429));
        assert!(ids(&turn).contains(&"behavior-score".to_string()));
        assert!(ids(&turn).contains(&"behavior-challenge".to_string()));
        let (_, decision) = turn.decision.as_ref().expect("decided");
        assert_eq!(decision.action, Action::Block { status: 429 });
        assert_eq!(
            decision.cause,
            Some(Cause::Behavior {
                signal: "behavior-score"
            })
        );
        assert_eq!(first.challenge_location(), None);
        assert_eq!(first.take_challenge_results(), [Some("missing"), None]);
        // Then clean requests too, unread, and the rest of them is dropped.
        let mut clean = flow();
        let turn = send(&mut clean, client("POST", "/submit", &[]));
        assert_eq!(turn.step, Step::Challenge(429));
        assert_eq!(turn.note, Some("behavior-challenge-missing"));
        assert!(turn.decision.is_none());
        assert_eq!(clean.request_body(&[b"x"], true).step, Step::Drop);
        // The whole network, not only that address; another is left alone.
        let mut neighbour = client("GET", "/", &[]);
        neighbour.remote_addr = Some("203.0.113.200".parse().expect("address"));
        assert_eq!(send(&mut flow(), neighbour).step, Step::Challenge(429));
        let mut other = client("GET", "/", &[]);
        other.remote_addr = Some("198.51.100.7".parse().expect("address"));
        assert_eq!(send(&mut flow(), other).step, Step::Pass);
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_valid_pass_lifts_the_demand_and_nothing_else() {
        let (shared, file) = verifying("pass");
        let flow = counting(&shared, Mode::Block, challenging);
        send(&mut flow(), client("GET", "/?probe=1", &[]));
        let pass = fresh_pass();
        for (name, value) in [
            ("cookie", format!("__Host-mxwaf-pass={pass}; a=1")),
            ("cookie", format!("mxwaf-pass={pass}")),
            ("mxwaf-pass", pass.clone()),
        ] {
            let mut one = flow();
            let turn = send(&mut one, client("GET", "/", &[(name, &value)]));
            assert_eq!(turn.step, Step::Pass, "{name}: {:?}", ids(&turn));
            // The count is still over its threshold, and that is reported.
            assert_eq!(ids(&turn), ["behavior-challenge-passed", "behavior-score"]);
            assert_eq!(one.take_challenge_results(), [Some("passed"), None]);
            // Nothing in the decision quotes it.
            let (_, decision) = turn.decision.as_ref().expect("decided");
            for signal in &decision.signals {
                assert!(!String::from_utf8_lossy(&signal.message).contains(&pass));
            }
        }
        // Rules still block what they block, and the attack still counts.
        let turn = send(
            &mut flow(),
            client("GET", "/?q=attack", &[("mxwaf-pass", &pass)]),
        );
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(rule(&turn), Some(2));
        // A wrong one is told from none.
        let mut wrong = flow();
        let turn = send(&mut wrong, client("GET", "/", &[("mxwaf-pass", "junk")]));
        assert_eq!(turn.step, Step::Challenge(429));
        assert_eq!(turn.note, Some("behavior-challenge-invalid"));
        assert_eq!(wrong.take_challenge_results(), [Some("invalid"), None]);
        let stale = pass_aged(7200);
        let turn = send(&mut flow(), client("GET", "/", &[("mxwaf-pass", &stale)]));
        assert_eq!(turn.note, Some("behavior-challenge-expired"));
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_pass_does_not_lift_a_ban() {
        let (shared, file) = verifying("ban");
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = Some(mxwaf_engine::behavior::Threshold {
                limit: 5,
                act: Act::Ban(std::time::Duration::from_secs(60)),
            });
        });
        send(&mut flow(), client("GET", "/?probe=1", &[]));
        let turn = send(
            &mut flow(),
            client("GET", "/", &[("mxwaf-pass", &fresh_pass())]),
        );
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(turn.note, Some("behavior-banned"));
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_navigation_is_sent_to_the_challenge_page() {
        let (shared, file) = verifying("navigation");
        let flow = counting(&shared, Mode::Block, challenging);
        let browser = [("accept", "text/html")];
        let mut first = flow();
        let turn = send(&mut first, client("GET", "/a?probe=1&b=c", &browser));
        assert_eq!(turn.step, Step::Challenge(302));
        assert_eq!(
            first.challenge_location(),
            Some(&b"/.mxwaf/challenge?r=/a%3Fprobe%3D1%26b%3Dc"[..])
        );
        let mut later = flow();
        let turn = send(&mut later, client("GET", "/x y", &browser));
        assert_eq!(turn.step, Step::Challenge(302));
        assert_eq!(
            later.challenge_location(),
            Some(&b"/.mxwaf/challenge?r=/x%20y"[..])
        );
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn the_challenge_routes_never_ask_for_a_pass() {
        let (shared, file) = verifying("reserved");
        let flow = counting(&shared, Mode::Block, challenging);
        send(&mut flow(), client("GET", "/?probe=1", &[]));
        let turn = send(&mut flow(), client("GET", "/.mxwaf/challenge/new", &[]));
        assert_eq!(turn.step, Step::Pass);
        // Even one that scores counts and is inspected, and is not asked.
        let turn = send(&mut flow(), client("GET", "/.mxwaf/challenge?probe=1", &[]));
        assert_eq!(turn.step, Step::Pass, "{:?}", ids(&turn));
        assert!(ids(&turn).contains(&"behavior-score".to_string()));
        let turn = send(
            &mut flow(),
            client("GET", "/.mxwaf/challenge?q=attack", &[]),
        );
        assert_eq!(turn.step, Step::Block(403));
        // A path that only looks like one is asked.
        let turn = send(&mut flow(), client("GET", "/.mxwaf/../admin", &[]));
        assert_eq!(turn.step, Step::Challenge(429));
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn observing_only_says_who_would_have_been_asked() {
        let (shared, file) = verifying("observe");
        let flow = counting(&shared, Mode::Observe, challenging);
        let turn = send(&mut flow(), client("GET", "/?probe=1", &[]));
        assert_eq!(turn.step, Step::Pass);
        let (_, decision) = turn.decision.as_ref().expect("decided");
        assert_eq!(decision.action, Action::Allow);
        assert_eq!(decision.verdict, Action::Block { status: 429 });
        assert!(ids(&turn).contains(&"behavior-challenge".to_string()));
        // It started nothing that a blocking route would hold to.
        let blocking = counting(&shared, Mode::Block, challenging);
        assert_eq!(
            send(&mut blocking(), client("GET", "/", &[])).step,
            Step::Pass
        );
        // A blocking route's demand is reported, not carried out, here.
        send(&mut blocking(), client("GET", "/?probe=1", &[]));
        let turn = send(&mut flow(), client("GET", "/", &[]));
        assert_eq!(turn.step, Step::Pass);
        let (_, decision) = turn.decision.as_ref().expect("decided");
        assert_eq!(decision.verdict, Action::Block { status: 429 });
        assert_eq!(ids(&turn), ["behavior-challenge", "behavior-score"]);
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_grpc_label_excuses_nothing_on_a_route_that_does_not_serve_grpc() {
        let (shared, file) = verifying("grpc-label");
        let flow = counting(&shared, Mode::Block, challenging);
        send(&mut flow(), client("GET", "/?probe=1", &[]));
        let mut call = client("POST", "/login", &[("content-type", "application/grpc")]);
        call.protocol = b"HTTP/2".to_vec();
        let turn = send(&mut flow(), call);
        assert_eq!(turn.step, Step::Challenge(429));
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_grpc_call_is_not_asked_and_it_says_so() {
        let (shared, file) = verifying("grpc");
        let flow = counting(&shared, Mode::Block, |route| {
            challenging(route);
            route.grpc_headers_only = true;
        });
        send(&mut flow(), client("GET", "/?probe=1", &[]));
        let mut call = client(
            "POST",
            "/pkg.Service/Method",
            &[("content-type", "application/grpc")],
        );
        call.protocol = b"HTTP/2".to_vec();
        let turn = send(&mut flow(), call);
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(ids(&turn), ["behavior-challenge-skipped", "behavior-score"]);
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn without_keys_a_challenge_is_recorded_or_refused_by_the_route() {
        let shared = shared();
        // An ordinary route falls back to recording.
        let flow = counting(&shared, Mode::Block, challenging);
        let mut first = flow();
        let turn = send(&mut first, client("GET", "/?probe=1", &[]));
        assert_eq!(turn.step, Step::Pass);
        assert!(ids(&turn).contains(&"behavior-challenge-unavailable".to_string()));
        assert_eq!(first.take_challenge_results(), [Some("unavailable"), None]);
        let turn = send(&mut flow(), client("GET", "/", &[]));
        assert_eq!(turn.step, Step::Pass);
        assert_eq!(
            ids(&turn),
            ["behavior-challenge-unavailable", "behavior-score"]
        );
        // A sensitive route refuses, before inspection and on reaching it.
        let strict = counting(&shared, Mode::Block, |route| {
            challenging(route);
            route.on_engine_error = OnEngineError::Deny;
        });
        let turn = send(&mut strict(), client("GET", "/", &[]));
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(403), Some("behavior-challenge-unavailable"))
        );
        let base = self::shared();
        let strict = counting(&base, Mode::Block, |route| {
            challenging(route);
            route.on_engine_error = OnEngineError::Deny;
        });
        let turn = send(&mut strict(), client("GET", "/?probe=1", &[]));
        assert_eq!(turn.step, Step::Block(403));
        assert_eq!(
            turn.decision.expect("decided").1.cause,
            Some(Cause::Behavior {
                signal: "behavior-challenge-unavailable"
            })
        );
    }

    #[test]
    fn a_ban_with_no_room_challenges_the_request_instead() {
        let (base, file) = verifying("fallback");
        let shared = Arc::new(Shared {
            waf: Arc::clone(&base.waf),
            events: None,
            response_body_types: base.response_body_types.clone(),
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::new(mxwaf_engine::behavior::Tracker::new(
                std::time::Duration::from_secs(60),
                1000,
                1,
            )),
            observing_tracker: Arc::clone(&base.observing_tracker),
            rates: Arc::clone(&base.rates),
            observing_rates: Arc::clone(&base.observing_rates),
            challenge: Some(crate::challenge::Keyring::open(&file, 3600).expect("keys")),
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes: usize::MAX,
            block_page: Default::default(),
            traffic: None,
        });
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = Some(mxwaf_engine::behavior::Threshold {
                limit: 5,
                act: Act::Ban(std::time::Duration::from_secs(60)),
            });
        });
        let mut found = None;
        for third in 0..=255 {
            let mut probe = client("GET", "/?probe=1", &[]);
            probe.remote_addr = Some(format!("2001:db8:{third:x}::1").parse().expect("address"));
            let turn = send(&mut flow(), probe);
            if ids(&turn).contains(&"behavior-ban-list-full".to_string()) {
                found = Some(turn);
                break;
            }
        }
        let turn = found.expect("two networks share a shard among 256");
        assert_eq!(turn.step, Step::Challenge(429));
        assert_eq!(
            turn.decision.expect("decided").1.cause,
            Some(Cause::Behavior {
                signal: "behavior-ban-list-full"
            })
        );
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn backend_answers_can_start_a_challenge_for_the_next_request() {
        let (shared, file) = verifying("answers");
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = None;
            route.behavior.enumeration = Some(mxwaf_engine::behavior::Threshold {
                limit: 1,
                act: Act::Challenge,
            });
        });
        let mut first = flow();
        assert_eq!(send(&mut first, client("GET", "/a", &[])).step, Step::Pass);
        // This answer has been given; the demand holds from the next request.
        let answer = first.response_headers(response(404, &[]), true);
        assert_eq!(answer.step, Step::Pass);
        assert_eq!(
            send(&mut flow(), client("GET", "/b", &[])).step,
            Step::Challenge(429)
        );
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_passed_request_reaches_the_rules_without_its_pass() {
        // A rule that would match the pass in a cookie or a header sees none:
        // this is the headers as `send` leaves them.
        let mut request = client(
            "GET",
            "/",
            &[
                ("cookie", "mxwaf-pass=attack; keep=1"),
                ("mxwaf-pass", "attack"),
            ],
        );
        let taken = crate::challenge::take_passes(&mut request.headers);
        assert_eq!(taken.cookie, Some(Some(b"keep=1".to_vec())));
        assert!(taken.header);
        let text = format!("{:?}", request.headers);
        assert!(!text.contains("97, 116, 116, 97, 99, 107"), "{text}");
    }

    fn rate_rule(
        name: &str,
        threshold: u32,
        window_seconds: u32,
        act: mxwaf_engine::behavior::rate::RateAct,
    ) -> mxwaf_engine::behavior::rate::Rule {
        use mxwaf_engine::behavior::rate::{PathMatch, Per, Rule};
        Rule {
            name: name.to_string(),
            per: Per::Address,
            matching: PathMatch::Prefix,
            path: b"/".to_vec(),
            methods: None,
            threshold,
            window_seconds,
            act,
            identity: Rule::identity_of("", "", name, Per::Address),
        }
    }

    /// Flows under rate rules only.
    fn rated(
        shared: &Arc<Shared>,
        mode: Mode,
        rules: Vec<mxwaf_engine::behavior::rate::Rule>,
    ) -> impl Fn() -> Flow {
        counting(shared, mode, move |route| {
            route.behavior.score = None;
            route.behavior.rate = rules;
        })
    }

    #[test]
    fn a_limited_source_gets_429_unread_and_is_reported_once() {
        use mxwaf_engine::behavior::rate::RateAct;
        let shared = shared();
        let flow = rated(
            &shared,
            Mode::Block,
            vec![rate_rule("burst", 2, 60, RateAct::Limit)],
        );
        for _ in 0..2 {
            let mut f = flow();
            let turn = f.request_headers(from("203.0.113.7", "/"), true);
            assert_eq!(turn.step, Step::Pass);
            assert!(f.take_rate_reports().is_empty());
        }
        let mut third = flow();
        let turn = third.request_headers(from("203.0.113.7", "/x?y=1"), true);
        let Step::Limit(retry_after) = turn.step else {
            panic!("not limited: {:?}", turn.step);
        };
        assert!((1..=60).contains(&retry_after));
        assert_eq!(turn.note, Some("behavior-rate-limited"));
        assert!(turn.decision.is_none(), "inspected");
        assert_eq!(third.take_rate_counts(), ["behavior-rate"]);
        let reports = third.take_rate_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            (
                reports[0].rule.as_str(),
                reports[0].state,
                reports[0].count,
                reports[0].threshold,
                reports[0].window
            ),
            ("burst", "over", 3, 2, 60)
        );
        // The ones after are limited and only counted.
        let mut fourth = flow();
        let turn = fourth.request_headers(from("203.0.113.7", "/"), true);
        assert!(matches!(turn.step, Step::Limit(_)));
        assert!(fourth.take_rate_reports().is_empty());
        assert_eq!(fourth.take_rate_counts(), ["behavior-rate"]);
        // Counted by address: a neighbour is not held back.
        let neighbour = flow().request_headers(from("203.0.113.8", "/"), true);
        assert_eq!(neighbour.step, Step::Pass);
        // Nothing was banned or asked of the source.
        let now = Instant::now();
        let network = Network::of("203.0.113.7".parse().expect("address"));
        assert_eq!(shared.tracker.banned(network, &Scope::Gateway, now), None);
        assert_eq!(
            shared.tracker.challenged(network, &Scope::Gateway, now),
            None
        );
    }

    #[test]
    fn a_limit_lifts_when_the_count_falls_and_says_so() {
        use mxwaf_engine::behavior::rate::RateAct;
        let shared = shared();
        let flow = rated(
            &shared,
            Mode::Block,
            vec![rate_rule("short", 1, 1, RateAct::Limit)],
        );
        assert_eq!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Pass
        );
        assert!(matches!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Limit(1)
        ));
        // Two windows of one second later both counts are gone.
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let mut after = flow();
        let turn = after.request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(turn.step, Step::Pass);
        assert!(
            ids(&turn).contains(&"behavior-rate-released".to_string()),
            "{:?}",
            ids(&turn)
        );
        assert_eq!(after.take_rate_reports()[0].state, "released");
    }

    #[test]
    fn an_observing_route_never_limits_and_counts_apart() {
        use mxwaf_engine::behavior::rate::RateAct;
        let shared = shared();
        let flow = rated(
            &shared,
            Mode::Observe,
            vec![rate_rule("seen", 1, 60, RateAct::Limit)],
        );
        assert_eq!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Pass
        );
        let second = flow().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(second.step, Step::Pass);
        let (_, decision) = second.decision.as_ref().expect("inspected");
        assert_eq!(decision.action, Action::Allow);
        // What blocking would have done, on the request that reports it.
        assert_eq!(decision.verdict, Action::Block { status: 429 });
        assert_eq!(
            decision.cause,
            Some(Cause::Behavior {
                signal: "behavior-rate"
            })
        );
        let third = flow().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(third.step, Step::Pass);
        assert_eq!(
            third.decision.as_ref().expect("inspected").1.verdict,
            Action::Allow
        );
        assert!(shared.rates.is_empty());
        assert_eq!(shared.observing_rates.len(), 1);
        // A ban rule observed bans nobody.
        let banning = rated(
            &shared,
            Mode::Observe,
            vec![rate_rule(
                "ban-seen",
                1,
                60,
                RateAct::Ban(std::time::Duration::from_secs(60)),
            )],
        );
        for _ in 0..3 {
            assert_eq!(
                banning()
                    .request_headers(from("198.51.100.7", "/"), true)
                    .step,
                Step::Pass
            );
        }
        let network = Network::of("198.51.100.7".parse().expect("address"));
        assert_eq!(
            shared
                .tracker
                .banned(network, &Scope::Gateway, Instant::now()),
            None
        );
    }

    #[test]
    fn exempt_sources_and_other_paths_are_not_counted() {
        use mxwaf_engine::behavior::rate::{normalise, PathMatch, RateAct};
        let shared = shared();
        let mut login = rate_rule("login", 1, 60, RateAct::Limit);
        login.matching = PathMatch::Exact;
        login.path = normalise(b"/login");
        login.methods = Some(vec![b"POST".to_vec()]);
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = None;
            route.behavior.rate = vec![login];
            route.behavior.exempt =
                vec![mxwaf_engine::behavior::Cidr::parse("198.51.100.0/24").expect("valid")];
        });
        let post = |address: &str, uri: &str| Request {
            remote_addr: Some(address.parse().expect("address")),
            ..request("POST", uri, &[])
        };
        for _ in 0..5 {
            assert_eq!(
                flow()
                    .request_headers(post("198.51.100.7", "/login"), true)
                    .step,
                Step::Pass
            );
            assert_eq!(
                flow()
                    .request_headers(from("203.0.113.7", "/login"), true)
                    .step,
                Step::Pass
            );
            assert_eq!(
                flow()
                    .request_headers(post("203.0.113.7", "/other"), true)
                    .step,
                Step::Pass
            );
        }
        assert!(shared.rates.is_empty());
        // The spellings Envoy may leave as they are count as the login.
        assert_eq!(
            flow()
                .request_headers(post("203.0.113.7", "//LOGIN/"), true)
                .step,
            Step::Pass
        );
        assert!(matches!(
            flow()
                .request_headers(post("203.0.113.7", "/%6cogin;x=1"), true)
                .step,
            Step::Limit(_)
        ));
    }

    #[test]
    fn a_ban_rule_bans_the_address_and_refuses_the_request_that_reaches_it() {
        use mxwaf_engine::behavior::rate::RateAct;
        let shared = shared();
        let flow = rated(
            &shared,
            Mode::Block,
            vec![rate_rule(
                "ban",
                1,
                60,
                RateAct::Ban(std::time::Duration::from_secs(60)),
            )],
        );
        assert_eq!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Pass
        );
        let mut second = flow();
        let turn = second.request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(403), Some("behavior-banned"))
        );
        assert_eq!(second.take_rate_reports()[0].state, "over");
        // Kept for the address the rule counts by: a neighbour in its /24
        // is counted on its own and not refused for it.
        let neighbour = flow().request_headers(from("203.0.113.8", "/"), true);
        assert_eq!(neighbour.step, Step::Pass);
        let again = flow().request_headers(from("203.0.113.7", "/"), true);
        assert_eq!(again.note, Some("behavior-banned"));
    }

    #[test]
    fn a_challenge_rule_asks_for_a_pass_from_the_request_that_reaches_it() {
        use mxwaf_engine::behavior::rate::RateAct;
        let (shared, file) = verifying("rate");
        let flow = rated(
            &shared,
            Mode::Block,
            vec![rate_rule("ask", 1, 60, RateAct::Challenge)],
        );
        assert_eq!(send(&mut flow(), client("GET", "/a", &[])).step, Step::Pass);
        let turn = send(&mut flow(), client("GET", "/a", &[]));
        assert_eq!(
            (turn.step, turn.note),
            (Step::Challenge(429), Some("behavior-challenge-missing"))
        );
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_full_rate_table_lets_requests_through_and_says_so() {
        use mxwaf_engine::behavior::rate::{RateAct, Table};
        let base = shared();
        let shared = Arc::new(Shared {
            waf: Arc::clone(&base.waf),
            events: None,
            response_body_types: base.response_body_types.clone(),
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::clone(&base.tracker),
            observing_tracker: Arc::clone(&base.observing_tracker),
            // One entry per shard.
            rates: Arc::new(Table::new(64)),
            observing_rates: Arc::clone(&base.observing_rates),
            challenge: None,
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes: usize::MAX,
            block_page: Default::default(),
            traffic: None,
        });
        let flow = rated(
            &shared,
            Mode::Block,
            vec![rate_rule("tiny", 1, 60, RateAct::Limit)],
        );
        let mut full = None;
        for n in 0..=255u8 {
            let mut f = flow();
            let turn = f.request_headers(from(&format!("10.0.{n}.1"), "/"), true);
            assert_eq!(turn.step, Step::Pass);
            if f.take_rate_counts() == ["behavior-rate-table-full"] {
                full = Some(ids(&turn));
                break;
            }
            // A second request puts the source over its threshold, where its
            // entry no longer gives way to new ones.
            flow().request_headers(from(&format!("10.0.{n}.1"), "/"), true);
        }
        let said = full.expect("a shard filled among 256 sources");
        assert!(
            said.contains(&"behavior-rate-table-full".to_string()),
            "{said:?}"
        );
    }

    #[test]
    fn two_routes_with_a_rule_of_the_same_name_count_apart() {
        let shared = shared();
        let text = |name: &str| {
            format!("version 1\nmode block\nbehavior on\nroute_namespace shop\nroute_name {name}\nbehavior_rate same address prefix / * 1 60 limit\n")
        };
        let one = Arc::new(crate::config::parse_route(text("web").as_bytes()).expect("valid"));
        let two = Arc::new(crate::config::parse_route(text("api").as_bytes()).expect("valid"));
        let on = |route: &Arc<RoutePolicy>| {
            Flow::new(Arc::clone(&shared), Some(Arc::clone(route)))
                .request_headers(from("203.0.113.7", "/"), true)
                .step
        };
        assert_eq!(on(&one), Step::Pass);
        assert_eq!(on(&two), Step::Pass);
        assert!(matches!(on(&one), Step::Limit(_)));
        assert!(matches!(on(&two), Step::Limit(_)));
        assert_eq!(shared.rates.len(), 2);
    }

    #[test]
    fn a_release_is_counted_even_when_the_request_is_refused_unread() {
        use mxwaf_engine::behavior::rate::RateAct;
        let shared = shared();
        let flow = rated(
            &shared,
            Mode::Block,
            vec![
                rate_rule("short", 1, 1, RateAct::Limit),
                rate_rule("long", 2, 60, RateAct::Limit),
            ],
        );
        assert_eq!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Pass
        );
        assert!(matches!(
            flow().request_headers(from("203.0.113.7", "/"), true).step,
            Step::Limit(1)
        ));
        std::thread::sleep(std::time::Duration::from_millis(2100));
        // `short` is released, and `long` (now 3 of 2) limits this request.
        let mut third = flow();
        let turn = third.request_headers(from("203.0.113.7", "/"), true);
        assert!(matches!(turn.step, Step::Limit(_)), "{:?}", turn.step);
        let counts = third.take_rate_counts();
        assert!(counts.contains(&"behavior-rate-released"), "{counts:?}");
        assert!(counts.contains(&"behavior-rate"), "{counts:?}");
    }

    fn scoped(id: &str) -> impl FnOnce(&mut RoutePolicy) {
        let scope = Scope::of_route(id);
        move |route| route.behavior.scope = scope
    }

    #[test]
    fn a_route_scope_ban_holds_on_its_route_alone() {
        let shared = shared();
        let shop = counting(&shared, Mode::Block, scoped("shop/web"));
        let blog = counting(&shared, Mode::Block, scoped("blog/web"));
        let gateway = counting(&shared, Mode::Block, |_| {});
        shop().request_headers(from("203.0.113.7", "/?probe=1"), true);
        let second = shop().request_headers(from("203.0.113.7", "/?probe=1"), true);
        assert_eq!(second.step, Step::Block(403));
        let signal = second
            .decision
            .as_ref()
            .expect("decided")
            .1
            .signals
            .iter()
            .find(|signal| signal.id == "behavior-score")
            .expect("the threshold's signal")
            .message
            .clone();
        assert!(
            String::from_utf8_lossy(&signal).contains("in the route scope"),
            "{}",
            String::from_utf8_lossy(&signal)
        );
        let mut refused = shop();
        let turn = refused.request_headers(from("203.0.113.9", "/"), true);
        assert_eq!(turn.note, Some("behavior-banned"));
        assert_eq!(refused.take_held_scope(), Some("route"));
        // Neither another route's scope nor the gateway's holds it.
        for flow in [&blog as &dyn Fn() -> Flow, &gateway] {
            let turn = flow().request_headers(from("203.0.113.9", "/"), true);
            assert_eq!(turn.step, Step::Pass);
        }
        // The gateway's ban holds on every route, scoped or not.
        gateway().request_headers(from("198.51.100.7", "/?probe=1"), true);
        gateway().request_headers(from("198.51.100.7", "/?probe=1"), true);
        for flow in [&shop as &dyn Fn() -> Flow, &blog, &gateway] {
            let mut refused = flow();
            let turn = refused.request_headers(from("198.51.100.7", "/"), true);
            assert_eq!(turn.note, Some("behavior-banned"));
            assert_eq!(refused.take_held_scope(), Some("gateway"));
        }
    }

    #[test]
    fn the_heavier_hold_of_either_scope_wins_and_says_where() {
        let (shared, file) = verifying("scopes");
        let shop = counting(&shared, Mode::Block, scoped("shop/web"));
        let route_scope = Scope::of_route("shop/web");
        let now = Instant::now();
        let ban = Some(std::time::Duration::from_secs(600));
        let net = |text: &str| Network::of(text.parse().expect("address"));
        // A demand at the gateway, a ban on the route: the ban.
        let first = net("203.0.113.7");
        shared
            .tracker
            .start(&Scope::Gateway, first.into(), None, true, true, now);
        shared
            .tracker
            .start(&route_scope, first.into(), ban, false, true, now);
        let mut flow = shop();
        let turn = send(&mut flow, client("GET", "/", &[]));
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(403), Some("behavior-banned"))
        );
        assert_eq!(flow.take_held_scope(), Some("route"));
        // A ban at the gateway, a demand on the route: the ban.
        let second = net("198.51.100.7");
        shared
            .tracker
            .start(&Scope::Gateway, second.into(), ban, false, true, now);
        shared
            .tracker
            .start(&route_scope, second.into(), None, true, true, now);
        let mut request = client("GET", "/", &[]);
        request.remote_addr = Some("198.51.100.7".parse().expect("address"));
        let mut flow = shop();
        let turn = send(&mut flow, request);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(403), Some("behavior-banned"))
        );
        assert_eq!(flow.take_held_scope(), Some("gateway"));
        // A demand alone, on the route: asked for, and the event says where.
        let third = net("192.0.2.7");
        shared
            .tracker
            .start(&route_scope, third.into(), None, true, true, now);
        let mut request = client("GET", "/", &[]);
        request.remote_addr = Some("192.0.2.7".parse().expect("address"));
        let mut flow = shop();
        let turn = send(&mut flow, request);
        assert_eq!(turn.step, Step::Challenge(429));
        assert_eq!(flow.take_held_scope(), Some("route"));
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn observing_routes_count_apart_by_scope_and_report_their_own_bans() {
        let shared = shared();
        let shop = counting(&shared, Mode::Observe, scoped("shop/web"));
        let blog = counting(&shared, Mode::Observe, scoped("blog/web"));
        let flagged = |turn: &Turn| ids(turn).contains(&"behavior-score".to_string());
        // 5 points on each route: neither reaches 10.
        assert!(!flagged(
            &shop().request_headers(from("203.0.113.7", "/?probe=1"), true)
        ));
        assert!(!flagged(
            &blog().request_headers(from("203.0.113.7", "/?probe=1"), true)
        ));
        assert!(flagged(
            &shop().request_headers(from("203.0.113.7", "/?probe=1"), true)
        ));
        // A ban in the shop's scope is reported on the shop alone.
        let banned = Network::of("198.51.100.7".parse().expect("address"));
        shared.tracker.start(
            &Scope::of_route("shop/web"),
            banned.into(),
            Some(std::time::Duration::from_secs(600)),
            false,
            true,
            Instant::now(),
        );
        let on_shop = shop().request_headers(from("198.51.100.7", "/"), true);
        assert!(ids(&on_shop).contains(&"behavior-banned".to_string()));
        let on_blog = blog().request_headers(from("198.51.100.7", "/"), true);
        assert!(!ids(&on_blog).contains(&"behavior-banned".to_string()));
    }

    #[test]
    fn a_route_scope_with_no_room_falls_back_and_says_which_scope() {
        let (base, file) = verifying("scope-full");
        // One per shard: a route scope keeps nothing.
        let shared = Arc::new(Shared {
            waf: Arc::clone(&base.waf),
            events: None,
            response_body_types: base.response_body_types.clone(),
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::new(mxwaf_engine::behavior::Tracker::new(
                std::time::Duration::from_secs(60),
                1000,
                1,
            )),
            observing_tracker: Arc::clone(&base.observing_tracker),
            rates: Arc::clone(&base.rates),
            observing_rates: Arc::clone(&base.observing_rates),
            challenge: Some(crate::challenge::Keyring::open(&file, 3600).expect("keys")),
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes: usize::MAX,
            block_page: Default::default(),
            traffic: None,
        });
        let flow = counting(&shared, Mode::Block, |route| {
            route.behavior.score = Some(mxwaf_engine::behavior::Threshold {
                limit: 5,
                act: Act::Ban(std::time::Duration::from_secs(60)),
            });
            scoped("shop/web")(route);
        });
        let turn = send(&mut flow(), client("GET", "/?probe=1", &[]));
        // The request itself still has to show a pass.
        assert_eq!(turn.step, Step::Challenge(429));
        let found = ids(&turn);
        assert!(
            found.contains(&"behavior-route-ban-list-full".to_string()),
            "{found:?}"
        );
        assert!(
            found.contains(&"behavior-route-challenge-list-full".to_string()),
            "{found:?}"
        );
        assert!(
            !found.contains(&"behavior-ban-list-full".to_string()),
            "{found:?}"
        );
        assert_eq!(
            turn.decision.expect("decided").1.cause,
            Some(Cause::Behavior {
                signal: "behavior-route-ban-list-full"
            })
        );
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_rate_rule_with_no_room_in_its_scope_still_asks_this_request() {
        use mxwaf_engine::behavior::rate::RateAct;
        let (base, file) = verifying("rate-scope-full");
        // One per shard: a route scope keeps nothing.
        let shared = Arc::new(Shared {
            waf: Arc::clone(&base.waf),
            events: None,
            response_body_types: base.response_body_types.clone(),
            signal_log: crate::config::SignalLog::Ids,
            default_route: None,
            tracker: Arc::new(mxwaf_engine::behavior::Tracker::new(
                std::time::Duration::from_secs(60),
                1000,
                1,
            )),
            observing_tracker: Arc::clone(&base.observing_tracker),
            rates: Arc::clone(&base.rates),
            observing_rates: Arc::clone(&base.observing_rates),
            challenge: Some(crate::challenge::Keyring::open(&file, 3600).expect("keys")),
            buffered: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            last_siege: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_buffered_bytes: usize::MAX,
            block_page: Default::default(),
            traffic: None,
        });
        for (name, act) in [
            ("ban", RateAct::Ban(std::time::Duration::from_secs(60))),
            ("ask", RateAct::Challenge),
        ] {
            let rules = vec![rate_rule(name, 1, 60, act)];
            let flow = counting(&shared, Mode::Block, move |route| {
                route.behavior.score = None;
                route.behavior.rate = rules;
                scoped("shop/web")(route);
            });
            assert_eq!(
                send(&mut flow(), client("GET", "/a", &[])).step,
                Step::Pass,
                "{name}"
            );
            let mut second = flow();
            let turn = send(&mut second, client("GET", "/a", &[]));
            assert_eq!(
                (turn.step, turn.note),
                (Step::Challenge(429), Some("behavior-challenge-missing")),
                "{name}"
            );
            let said: Vec<&str> = second.early.iter().map(|s| s.id.as_str()).collect();
            assert!(
                said.contains(&"behavior-route-challenge-list-full"),
                "{name}: {said:?}"
            );
            if name == "ban" {
                assert!(said.contains(&"behavior-route-ban-list-full"), "{said:?}");
            }
            // Nothing was kept, so nothing else would have asked it.
            let now = Instant::now();
            let scope = Scope::of_route("shop/web");
            let network = Network::of("203.0.113.7".parse().expect("address"));
            assert_eq!(shared.tracker.challenged(network, &scope, now), None);
            assert_eq!(shared.tracker.banned(network, &scope, now), None);
        }
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    /// A blocking route inspecting up to 1 MiB of body.
    fn big_route() -> Arc<RoutePolicy> {
        Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 1 << 20,
            ..RoutePolicy::default()
        })
    }

    /// A flow from `client` on `big_route`, its headers in, holding.
    fn held_from(shared: &Arc<Shared>, client: &str) -> Flow {
        let mut flow = Flow::new(Arc::clone(shared), Some(big_route()));
        let ip: std::net::IpAddr = client.parse().expect("ip");
        flow.set_network(crate::bulkhead::NetworkBudget::new(ip, None));
        assert_eq!(flow.request_headers(form(), false).step, Step::Hold);
        flow
    }

    /// The kept copy's bytes in the pool of kept copies.
    fn kept_bytes(flow: &Flow) -> u64 {
        flow.kept.as_ref().map_or(0, |k| k.bytes)
    }

    fn net(client: &str) -> (u64, u64) {
        crate::bulkhead::network_budget_of(client.parse().expect("ip"))
    }

    /// Round 8 M-1: under the ceiling's siege one network holds at most its
    /// share; past it the request is answered 503, never let through on
    /// less. Another network still holds; with no siege none is held to it.
    #[test]
    fn one_network_holds_its_share_of_the_ceiling() {
        let max = 32 << 20;
        let shared = shared_capped(max);
        let share = crate::bulkhead::budget_share(max) as u64;
        let piece = vec![b'a'; 128 << 10];
        // No siege: past the share, still held.
        let mut free = held_from(&shared, "4.81.1.9");
        for _ in 0..4 {
            assert_eq!(free.request_body(&[&piece], false).step, Step::Hold);
        }
        assert!(net("4.81.1.9").1 > share, "{:?}", net("4.81.1.9"));
        drop(free);
        assert_eq!(net("4.81.1.9"), (0, 0), "given back");
        // Siege: three quarters of the ceiling held elsewhere.
        shared.buffered.fetch_add(max * 3 / 4, Ordering::Relaxed);
        let mut one = held_from(&shared, "4.81.2.9");
        let mut steps = Vec::new();
        for _ in 0..4 {
            steps.push(one.request_body(&[&piece], false).step);
            if steps.last() != Some(&Step::Hold) {
                break;
            }
        }
        assert_eq!(steps.last(), Some(&Step::Block(503)), "{steps:?}");
        assert!(net("4.81.2.9").1 <= share);
        // The same network's next request: what is left of the share (the
        // proxy's copy of the refused one gone, its own still held) does not
        // take two more copies of a larger piece.
        let mut again = held_from(&shared, "4.81.2.77");
        let turn = again.request_body(&[&vec![b'a'; 300 << 10]], false);
        assert_eq!(turn.note, Some(BUDGET_NETWORK_FULL));
        // Another network holds.
        let mut other = held_from(&shared, "4.81.3.9");
        assert_eq!(other.request_body(&[&piece], false).step, Step::Hold);
        drop((one, again, other));
        assert_eq!(net("4.81.2.9"), (0, 0));
        assert_eq!(net("4.81.3.9"), (0, 0));
        shared.buffered.fetch_sub(max * 3 / 4, Ordering::Relaxed);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    /// Round 8 M-1: what a body counts for its network goes back however it
    /// ends: decided on its last piece, on trailers, on an empty last piece,
    /// or dropped midway (a reset), and it counts no more than the gauge.
    #[test]
    fn a_networks_part_goes_back_however_the_body_ends() {
        let shared = shared_capped(32 << 20);
        let piece = vec![b'a'; 1000];
        type End = fn(&mut Flow) -> Turn;
        let ends: [(&str, End); 4] = [
            ("last piece", |f| f.request_body(&[b"x"], true)),
            ("trailers", |f| f.request_trailers()),
            ("empty last piece", |f| f.request_body(&[], true)),
            ("several pieces", |f| {
                f.request_body(&[b"a=1", b"&b=2", b""], true)
            }),
        ];
        for (i, (name, end)) in ends.iter().enumerate() {
            let client = format!("4.82.{i}.9");
            let mut flow = held_from(&shared, &client);
            assert_eq!(flow.request_body(&[&piece, &piece], false).step, Step::Hold);
            assert_eq!(
                net(&client).1 as usize,
                shared.buffered.load(Ordering::Relaxed),
                "{name}: the network counts what the gauge does"
            );
            let turn = end(&mut flow);
            assert_ne!(turn.step, Step::Hold, "{name}");
            assert_eq!(
                net(&client).1 as usize,
                shared.buffered.load(Ordering::Relaxed),
                "{name}: decided, the proxy's copy goes"
            );
            drop(flow);
            assert_eq!(net(&client), (0, 0), "{name}");
            assert_eq!(shared.buffered.load(Ordering::Relaxed), 0, "{name}");
        }
        // Dropped midway, as on a reset.
        let mut flow = held_from(&shared, "4.82.9.9");
        assert_eq!(flow.request_body(&[&piece], false).step, Step::Hold);
        drop(flow);
        assert_eq!(net("4.82.9.9"), (0, 0));
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    /// Round 8 M-1: under the siege a network cut lately for a slow body holds
    /// nothing while it cools down: answered 503 at its first bytes.
    #[test]
    fn a_cooling_network_holds_nothing_under_the_siege() {
        let max = 32 << 20;
        let shared = shared_capped(max);
        let ip: std::net::IpAddr = "4.83.1.9".parse().expect("ip");
        let at = crate::bulkhead::strike_for_test("c-cool", ip);
        let piece = vec![b'a'; 1000];
        let flow_with = |shared: &Arc<Shared>| {
            let mut flow = Flow::new(Arc::clone(shared), Some(big_route()));
            flow.set_network(crate::bulkhead::NetworkBudget::new(ip, Some(at)));
            assert_eq!(flow.request_headers(form(), false).step, Step::Hold);
            flow
        };
        // No siege: held as any.
        let mut calm = flow_with(&shared);
        assert_eq!(calm.request_body(&[&piece], false).step, Step::Hold);
        drop(calm);
        shared.buffered.fetch_add(max * 3 / 4, Ordering::Relaxed);
        let mut cooling = flow_with(&shared);
        assert_eq!(
            cooling.request_body(&[&piece], false).note,
            Some(BUDGET_NETWORK_FULL)
        );
        drop(cooling);
        assert_eq!(net("4.83.1.9"), (0, 0));
        shared.buffered.fetch_sub(max * 3 / 4, Ordering::Relaxed);
    }

    /// Budget hardening (round 11 L-2): cut for a slow body on one tenant's
    /// backend, a network cooling down holds nothing of the ceiling on
    /// another tenant's route either.
    #[test]
    fn a_network_cut_elsewhere_holds_nothing_under_the_siege() {
        let max = 32 << 20;
        let shared = shared_capped(max);
        let ip: std::net::IpAddr = "4.90.1.9".parse().expect("ip");
        crate::bulkhead::strike_for_test("c-tenant-a", ip);
        let here = crate::bulkhead::locate_client("c-tenant-b", ip);
        shared.buffered.fetch_add(max * 3 / 4, Ordering::Relaxed);
        let mut flow = Flow::new(Arc::clone(&shared), Some(big_route()));
        flow.set_network(crate::bulkhead::NetworkBudget::new(ip, Some(here)));
        assert_eq!(flow.request_headers(form(), false).step, Step::Hold);
        assert_eq!(
            flow.request_body(&[&vec![b'a'; 1000]], false).note,
            Some(BUDGET_NETWORK_FULL)
        );
        drop(flow);
        shared.buffered.fetch_sub(max * 3 / 4, Ordering::Relaxed);
    }

    /// Round 9 H-1 (the reviewer's repro): bodies let on at their inspection
    /// limit and then stopped hold nothing of the ceiling or their network's
    /// share, so a few networks cannot fill it at no cost; a padded attack
    /// from another network is still read and blocked.
    #[test]
    fn bodies_let_on_hold_nothing_of_the_ceiling() {
        let max = 32 << 20;
        let shared = shared_capped(max);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 64 << 10,
            ..RoutePolicy::default()
        });
        let piece = vec![b'a'; (64 << 10) + 1];
        let mut kept = Vec::new();
        for n in 0..20u8 {
            for _ in 0..24 {
                let mut flow = Flow::new(Arc::clone(&shared), Some(Arc::clone(&route)));
                let ip: std::net::IpAddr = format!("4.84.{n}.9").parse().expect("ip");
                flow.set_network(crate::bulkhead::NetworkBudget::new(ip, None));
                flow.request_headers(form(), false);
                // At the limit: decided on what was read, let on, then the
                // client stops sending.
                assert_eq!(flow.request_body(&[&piece], false).step, Step::Pass);
                kept.push(flow);
            }
            assert_eq!(net(&format!("4.84.{n}.9")), (0, 0));
        }
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0, "nothing pinned");
        let mut attack = Flow::new(Arc::clone(&shared), Some(route));
        attack.set_network(crate::bulkhead::NetworkBudget::new(
            "4.85.0.9".parse().expect("ip"),
            None,
        ));
        attack.request_headers(form(), false);
        let body = [&vec![b'x'; 30 << 10][..], b"&a=attack"].concat();
        let turn = attack.request_body(&[&body], true);
        assert!(matches!(turn.step, Step::Block(403)), "{:?}", turn.step);
        drop(kept);
    }

    /// Round 9 H-1: where a later rule reads the body, the copy is kept with
    /// the flow (and counted) and that rule still sees it.
    #[test]
    fn a_body_a_later_rule_reads_is_kept() {
        let shared = shared_with(LATE_RULES, usize::MAX);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 1 << 10,
            ..RoutePolicy::default()
        });
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[b"a=late"], true).step, Step::Pass);
        assert_eq!(
            shared.buffered.load(Ordering::Relaxed),
            0,
            "out of the ceiling"
        );
        assert_eq!(kept_bytes(&flow), 6, "kept, in the pool of kept copies");
        let turn = flow.response_headers(response(200, &[("content-type", "text/plain")]), true);
        assert!(matches!(turn.step, Step::Block(403)), "{:?}", turn.step);
        // Round 2 M-3: decided, the copy's place in the pool goes at once.
        assert_eq!(kept_bytes(&flow), 0, "given back with the decision");
        drop(flow);
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    const LATE_RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST:a "@streq late" "id:31,phase:3,deny,status:403"
"#;

    /// Budget hardening (round 11 M-1): copies kept for a later rule leave
    /// the WAF's ceiling for a pool of their own, where a network keeps no
    /// more than its fixed share (2 MiB here), bodies all in or not: a
    /// network cannot hold the ceiling with copies of finished uploads.
    #[test]
    fn kept_copies_are_held_to_the_networks_share() {
        let max = 64 << 20;
        let shared = shared_with(LATE_RULES, max);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 1 << 20,
            ..RoutePolicy::default()
        });
        let all_in = vec![b'a'; 1 << 20];
        let open = vec![b'a'; (1 << 20) + 1];
        let mut kept = Vec::new();
        let mut steps = Vec::new();
        for (piece, end) in [(&all_in, true), (&all_in, true), (&open, false)] {
            let mut flow = Flow::new(Arc::clone(&shared), Some(Arc::clone(&route)));
            flow.set_network(crate::bulkhead::NetworkBudget::new(
                "4.86.1.9".parse().expect("ip"),
                None,
            ));
            flow.request_headers(form(), false);
            let turn = flow.request_body(&[piece], end);
            steps.push((turn.step, turn.note));
            kept.push(flow);
        }
        // Two finished uploads fill the share; the third is refused before
        // it goes on, whether or not its body is all in.
        assert_eq!(steps[0].0, Step::Pass, "{steps:?}");
        assert_eq!(steps[1].0, Step::Pass, "{steps:?}");
        assert_eq!(steps[2], (Step::Block(503), Some(BUDGET_KEPT_FULL)));
        assert_eq!(kept_bytes(&kept[0]) + kept_bytes(&kept[1]), 2 << 20);
        // None of it in the ceiling, nor the network's share of it.
        assert_eq!(net("4.86.1.9"), (0, 0));
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
        drop(kept);
        // Given back: the network keeps again.
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.set_network(crate::bulkhead::NetworkBudget::new(
            "4.86.1.9".parse().expect("ip"),
            None,
        ));
        flow.request_headers(form(), false);
        assert_eq!(flow.request_body(&[&all_in], true).step, Step::Pass);
    }

    /// Round 11 M-1 (the reviewer's repro, now an assertion): with a later
    /// rule reading bodies, finished uploads kept for it no longer fill the
    /// WAF's ceiling at no bandwidth. One network's 13 bodies of 1 MiB and 64
    /// networks' two of 120 KiB each: the ceiling stays free, and a padded
    /// attack from another network is read and blocked, not let on under
    /// `budget-memory`.
    #[test]
    fn kept_copies_do_not_open_the_ceiling_to_an_attack() {
        let max = 16 << 20;
        let rules = format!(
            "{RULES}SecRule ARGS_POST:a \"@streq late\" \"id:31,phase:3,deny,status:403\"\n"
        );
        let shared = shared_with(&rules, max);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 1 << 20,
            ..RoutePolicy::default()
        });
        let send = |ip: &str, body: &[u8]| {
            let mut flow = Flow::new(Arc::clone(&shared), Some(Arc::clone(&route)));
            flow.set_network(crate::bulkhead::NetworkBudget::new(
                ip.parse().expect("ip"),
                None,
            ));
            flow.request_headers(form(), false);
            let turn = flow.request_body(&[body], true);
            (flow, turn)
        };
        let mut kept = Vec::new();
        let big = vec![b'a'; 1 << 20];
        for _ in 0..13 {
            kept.push(send("4.91.0.9", &big).0);
        }
        let small = vec![b'a'; 120 << 10];
        for n in 1..=64 {
            for _ in 0..2 {
                kept.push(send(&format!("4.91.{n}.9"), &small).0);
            }
        }
        assert_eq!(
            shared.buffered.load(Ordering::Relaxed),
            0,
            "the ceiling is free"
        );
        let attack = [&vec![b'x'; 600 << 10][..], b"&a=attack"].concat();
        let (flow, turn) = send("4.92.0.9", &attack);
        assert!(
            matches!(turn.step, Step::Block(403)),
            "{:?} {:?}",
            turn.step,
            turn.note
        );
        let signals = turn
            .decision
            .as_ref()
            .map(|(_, d)| d.signals.iter().map(|s| s.id.clone()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(!signals.iter().any(|s| s == "budget-memory"), "{signals:?}");
        drop((flow, kept));
    }

    /// Budget hardening round 2 (H-1, the reviewer's probe as an assertion):
    /// before any siege one network takes no more than an eighth of the
    /// ceiling, so it cannot hold close to the siege's threshold while a
    /// few more fill the rest. 64 MiB: one network's 47 bodies and 17 other
    /// networks' one each leave room, and an attack from yet another is
    /// read and blocked, not let on under `budget-memory`.
    #[test]
    fn one_network_cannot_hold_the_ceiling_before_the_siege() {
        let max = 64 << 20;
        let shared = shared_capped(max);
        let mut held = Vec::new();
        let mut refused = 0;
        let piece = vec![b'a'; 512 << 10];
        for _ in 0..47 {
            let mut flow = held_from(&shared, "4.93.0.9");
            let turn = flow.request_body(&[&piece], false);
            if turn.note == Some(BUDGET_NETWORK_FULL) {
                refused += 1;
            } else {
                assert_eq!(turn.step, Step::Hold);
            }
            held.push(flow);
        }
        assert!(
            refused >= 47 - 8,
            "held past an eighth: {} refused",
            refused
        );
        assert!(net("4.93.0.9").1 <= (max / 8) as u64);
        for n in 1..=17 {
            let mut flow = held_from(&shared, &format!("4.94.{n}.9"));
            assert_eq!(flow.request_body(&[&piece], false).step, Step::Hold);
            held.push(flow);
        }
        let mut attack = held_from(&shared, "4.95.0.9");
        let body = [&vec![b'x'; 600 << 10][..], b"&a=attack"].concat();
        let turn = attack.request_body(&[&body], true);
        assert!(
            matches!(turn.step, Step::Block(403)),
            "{:?} {:?}",
            turn.step,
            turn.note
        );
        let signals: Vec<String> = turn
            .decision
            .as_ref()
            .map(|(_, d)| d.signals.iter().map(|s| s.id.clone()).collect())
            .unwrap_or_default();
        assert!(!signals.iter().any(|s| s == "budget-memory"), "{signals:?}");
        drop(held);
    }

    /// Budget hardening round 2 (H-1): giving back a network's first bodies
    /// may end the siege; the rest are still given back for seconds after,
    /// until the network holds no more than its share, and no further.
    #[test]
    fn a_network_is_given_back_to_its_share_after_the_siege_ends() {
        let max = 16 << 20;
        let shared = shared_capped(max);
        // Four bodies of 100 KiB, each counted twice: 800 KiB, past the
        // 256 KiB share, within the calm cap of 2 MiB.
        let piece = vec![b'a'; 100 << 10];
        let mut bodies: Vec<Flow> = (0..4)
            .map(|_| {
                let mut flow = held_from(&shared, "4.96.0.9");
                assert_eq!(flow.request_body(&[&piece], false).step, Step::Hold);
                flow
            })
            .collect();
        assert!(!bodies[0].reclaim_due(), "no siege");
        shared.buffered.fetch_add(max, Ordering::Relaxed);
        crate::bulkhead::note_siege(&shared.last_siege, true);
        assert!(bodies[0].reclaim_over_share());
        // The siege is over: the gauge back under three quarters.
        shared.buffered.fetch_sub(max, Ordering::Relaxed);
        assert!(
            bodies[1].reclaim_over_share(),
            "still over its share, seconds after"
        );
        assert!(bodies[2].reclaim_over_share());
        assert!(!bodies[3].reclaim_due(), "within its share now");
        assert!(net("4.96.0.9").1 <= 256 << 10);
        drop(bodies);
    }

    /// The share is fixed, not the route's: a tenant that raises its
    /// inspection limit past it gets a capacity answer for an upload kept
    /// whole (the documented cost), not a larger share of a shared pool.
    #[test]
    fn a_kept_copy_past_the_fixed_share_is_refused() {
        let shared = shared_with(LATE_RULES, 64 << 20);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 4 << 20,
            ..RoutePolicy::default()
        });
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.set_network(crate::bulkhead::NetworkBudget::new(
            "4.88.1.9".parse().expect("ip"),
            None,
        ));
        flow.request_headers(form(), false);
        let turn = flow.request_body(&[&vec![b'a'; 4 << 20]], true);
        assert_eq!(
            (turn.step, turn.note),
            (Step::Block(503), Some(BUDGET_KEPT_FULL))
        );
        assert_eq!(shared.buffered.load(Ordering::Relaxed), 0);
    }

    /// Budget hardening: under the ceiling's siege a body held for
    /// inspection whose network holds more than its share (taken before the
    /// siege) gives it back; one under its share keeps holding.
    #[test]
    fn a_held_body_over_its_share_is_reclaimed_under_the_siege() {
        let max = 16 << 20;
        let shared = shared_with(LATE_RULES, max);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 8 << 20,
            ..RoutePolicy::default()
        });
        let hold = |ip: &str, bytes: usize| {
            let mut flow = Flow::new(Arc::clone(&shared), Some(Arc::clone(&route)));
            flow.set_network(crate::bulkhead::NetworkBudget::new(
                ip.parse().expect("ip"),
                None,
            ));
            flow.request_headers(form(), false);
            assert_eq!(
                flow.request_body(&[&vec![b'a'; bytes]], false).step,
                Step::Hold
            );
            flow
        };
        // Before the siege one network takes 3 MiB (two copies counted),
        // past its 256 KiB share; another a little.
        let mut big = hold("4.89.1.9", 3 << 20);
        let mut small = hold("4.89.2.9", 64 << 10);
        assert!(!big.reclaim_over_share(), "no siege yet");
        // The ceiling comes under siege from elsewhere.
        shared.buffered.fetch_add(max, Ordering::Relaxed);
        assert!(!small.reclaim_over_share(), "within its share");
        let before = shared.buffered.load(Ordering::Relaxed);
        assert!(big.reclaim_over_share());
        assert_eq!(net("4.89.1.9"), (0, 0), "given back at once");
        assert!(shared.buffered.load(Ordering::Relaxed) < before);
        assert!(!big.reclaim_over_share(), "once");
        shared.buffered.fetch_sub(max, Ordering::Relaxed);
    }

    /// Round 10 M-1: kept for a later rule, one upload past the route's limit
    /// is not refused for itself: the share is never under two bodies of the
    /// limit, judged once the proxy's copy has gone.
    #[test]
    fn one_kept_upload_past_the_limit_is_let_on() {
        let shared = shared_with(LATE_RULES, 16 << 20);
        let route = Arc::new(RoutePolicy {
            policy: Policy {
                mode: Mode::Block,
                ..Policy::default()
            },
            inspect_body_bytes: 1 << 20,
            ..RoutePolicy::default()
        });
        let mut flow = Flow::new(Arc::clone(&shared), Some(route));
        flow.set_network(crate::bulkhead::NetworkBudget::new(
            "4.87.1.9".parse().expect("ip"),
            None,
        ));
        flow.request_headers(form(), false);
        let piece = vec![b'a'; (1 << 20) + 1];
        assert_eq!(flow.request_body(&[&piece], false).step, Step::Pass);
        assert!(flow.kept_body());
        assert_eq!(kept_bytes(&flow), 1 << 20, "the kept copy alone");
        assert_eq!(net("4.87.1.9"), (0, 0), "out of the ceiling's share");
    }
}
