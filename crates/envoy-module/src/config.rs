//! The filter configuration: where the rules are and how to decide.
//!
//! Two kinds of text, read by one parser. The filter's own configuration
//! names the rules and what every route shares; each route's configuration
//! says how that route is inspected. Both are one setting per line,
//! `name value`, and both start with `version 1`. Nothing is guessed: an
//! unknown name, a setting in the wrong kind of text, a repeated
//! single-valued setting or a value that does not parse rejects the whole
//! text, and the proxy refuses to load it.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Read the way the inventory tool reads them, so the digests agree.
use mxwaf_engine::behavior;
use mxwaf_engine::{
    Category, ContextSkip, DataFile, Kind, Mode, Policy, RawScan, ReadFailure, RuleSet, Semantic,
    SemanticExclusion, SourceFile, TargetExclusion, TruncatedBody, UnparsedBody, Waf,
    EXCLUDABLE_COLLECTIONS, SEMANTIC_COLLECTIONS,
};
#[cfg(test)]
use mxwaf_rules::{collect, hex};
use mxwaf_rules::{collect_entry, Entry};

/// Defaults follow the design document (`docs/design/architecture.md`,
/// section 5): a payload placed beyond the limit is a known way around
/// inspection, so the limit is small and going over it is reported.
const DEFAULT_INSPECT_BODY_BYTES: usize = 1 << 20;
/// Request-body bytes this process may hold for inspection at once, across
/// every stream. Each held body counts up to its route's `inspect_body_bytes`;
/// without a ceiling on their sum, enough concurrent large bodies exhaust the
/// proxy's memory. A request that would take the sum over this is let through
/// on what was already read and recorded (`budget-memory`), never refused: the
/// proxy ran short, not the request. Conservative by default; tune per
/// deployment with `max_buffered_bytes`, settle the number by load test.
const DEFAULT_MAX_BUFFERED_BYTES: usize = 256 << 20;
/// With a container memory limit the default ceiling is this fraction of it
/// instead: the bodies held for inspection count twice (this copy and the
/// proxy's buffer), and what the engine derives from them about as much again,
/// so a tenth keeps the module near a fifth of the limit (measured; the derived
/// share is not fully accounted for). The rest is left to connections and the
/// memory guard's margin.
const MEMORY_SHARE_DIVISOR: usize = 10;

/// The default request-body ceiling: a tenth of the container's memory limit,
/// read once from the cgroup, or the fixed default where there is no limit to
/// read. Never below one default body, which the explicit key also requires.
fn default_max_buffered_bytes() -> usize {
    static DEFAULT: OnceLock<usize> = OnceLock::new();
    *DEFAULT.get_or_init(|| {
        let v2 = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok();
        let v1 = || std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes").ok();
        v2.or_else(v1)
            .and_then(|text| ceiling_for_limit(&text))
            .unwrap_or(DEFAULT_MAX_BUFFERED_BYTES)
    })
}

/// The ceiling for a cgroup memory limit as the file states it: "max" (v2),
/// or a v1 limit near the 64-bit top, means there is none.
fn ceiling_for_limit(text: &str) -> Option<usize> {
    let limit: u64 = text.trim().parse().ok()?;
    if limit >= 1 << 62 {
        return None;
    }
    let share = usize::try_from(limit).ok()? / MEMORY_SHARE_DIVISOR;
    Some(share.max(DEFAULT_INSPECT_BODY_BYTES))
}
/// Response bodies are not inspected unless a limit is set.
const DEFAULT_INSPECT_RESPONSE_BYTES: usize = 0;
/// Wall-clock cut-off for the detection work on one request. The byte budgets
/// bound how much is read; this bounds how long. Well above the time a full
/// inspection takes within those byte budgets (tens of milliseconds), so
/// normal traffic never reaches it; it is the catch-all for pathological but
/// legal input, and the per-route value the control plane can tune later.
const DEFAULT_MAX_INSPECT: Duration = Duration::from_millis(1000);
/// The most `max_inspect_ms` may set: a minute is already far longer than any
/// request should take to inspect, and a ceiling keeps a typo from standing
/// for "no time bound".
const MAX_INSPECT_MS: usize = 60_000;
/// The response types ModSecurity's recommended configuration inspects
/// (recalled, not checked against it).
const DEFAULT_RESPONSE_BODY_TYPES: [&str; 3] = ["text/plain", "text/html", "text/xml"];
/// Largest configuration text accepted, of either kind.
pub(crate) const MAX_CONFIG_BYTES: usize = 64 << 10;
/// Longest `config_version`.
const MAX_VERSION_LEN: usize = 64;
/// Longest `route_namespace` or `route_name`, a Kubernetes object's name.
const MAX_ROUTE_ID_LEN: usize = 253;

/// How much of each signal is written to the proxy's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalLog {
    /// One line per decision, ids only.
    Ids,
    /// Also one line per signal with its message and data. These quote the
    /// request, so they may hold credentials: for test rigs and debugging.
    Full,
}

/// What happens to a request when the engine fails on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnEngineError {
    /// Let it through uninspected, and count it.
    Allow,
    /// Answer 500.
    Deny,
}

/// How one route is inspected.
#[derive(Debug, Clone)]
pub(crate) struct RoutePolicy {
    /// `false` for `mode off`: nothing is inspected, only the body limit holds.
    pub(crate) inspect: bool,
    pub(crate) policy: Policy,
    /// Bytes of a request body handed to the engine.
    pub(crate) inspect_body_bytes: usize,
    /// Bytes of a request body beyond which the request is refused with 413.
    pub(crate) max_body_bytes: Option<usize>,
    /// Bytes of a response body handed to the engine; 0 inspects none.
    pub(crate) inspect_response_bytes: usize,
    /// Wall-clock cut-off for the detection work on one request; past it the
    /// rest goes uninspected, the request is let through and the overrun
    /// recorded.
    pub(crate) max_inspect: Duration,
    pub(crate) on_engine_error: OnEngineError,
    /// gRPC requests are decided on their headers, and their messages pass
    /// uninspected: a stream may never end, and holding it until it does
    /// stalls a bidirectional call. Only for gRPC content types.
    pub(crate) grpc_headers_only: bool,
    /// Whoever wrote the configuration names its version; it goes into the
    /// log with every decision.
    pub(crate) config_version: String,
    /// Where the route came from in Kubernetes, for events and their queries.
    pub(crate) route_namespace: String,
    pub(crate) route_name: String,
    /// What a route with `mode off` counts as: why nothing is inspected.
    pub(crate) off_reason: &'static str,
    /// `behavior on`: the behaviour layer counts this route's requests and
    /// acts on its thresholds.
    pub(crate) behavior_on: bool,
    pub(crate) behavior: behavior::Settings,
    /// `behavior_scope route`: the route's bans and demands for a pass hold
    /// on it alone. Made into `behavior.scope` once the route's names are
    /// read, or the configuration is refused.
    pub(crate) behavior_scope_route: bool,
    /// `context`, and where the definition comes from; compiled into
    /// `policy.context` once the route's settings are all read.
    pub(crate) context: Option<mxwaf_engine::context::ContextMode>,
    pub(crate) openapi: Option<PathBuf>,
    pub(crate) openapi_sha256: Option<String>,
    pub(crate) openapi_base: String,
    /// Refuse the configuration when the definition cannot be had, rather
    /// than skip the context layer on this route.
    pub(crate) openapi_required: bool,
    pub(crate) unknown_parameters: mxwaf_engine::context::Unknown,
    /// What the definition holds that is not checked, for the log.
    pub(crate) notes: Vec<String>,
    /// `bulkhead`: the shares of the backends this route forwards to.
    pub(crate) bulkhead: Vec<crate::bulkhead::Share>,
    /// `waiting_room`: this replica's share of the route's active users.
    pub(crate) waiting_room: Option<crate::waiting_room::Settings>,
    /// The route's room, held by its configuration for as long as one names
    /// it: a room is given back only once no configuration holds it. Set
    /// with `waiting_room`; while the process holds the most rooms it is
    /// asked for again on requests (see [`crate::waiting_room::RoomSlot`]).
    pub(crate) room: Option<std::sync::Arc<crate::waiting_room::RoomSlot>>,
    /// Categories a `source` line named, to refuse one named twice: the
    /// policy keeps only those the semantic layer decides.
    pub(crate) sources_named: Vec<Category>,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self {
            inspect: true,
            policy: Policy::default(),
            inspect_body_bytes: DEFAULT_INSPECT_BODY_BYTES,
            max_body_bytes: None,
            inspect_response_bytes: DEFAULT_INSPECT_RESPONSE_BYTES,
            max_inspect: DEFAULT_MAX_INSPECT,
            // The default the project settled on; sensitive routes set deny.
            on_engine_error: OnEngineError::Allow,
            grpc_headers_only: false,
            config_version: String::new(),
            route_namespace: String::new(),
            route_name: String::new(),
            off_reason: "route-off",
            behavior_on: false,
            behavior: behavior::Settings::default(),
            behavior_scope_route: false,
            context: None,
            openapi: None,
            openapi_sha256: None,
            openapi_base: String::new(),
            openapi_required: false,
            unknown_parameters: mxwaf_engine::context::Unknown::Record,
            notes: Vec::new(),
            bulkhead: Vec::new(),
            waiting_room: None,
            room: None,
            sources_named: Vec::new(),
        }
    }
}

/// One `rules` entry, and the digest it must have when one is given.
#[derive(Debug, Clone)]
pub(crate) struct RuleSource {
    pub(crate) path: PathBuf,
    /// Lower-case hex SHA-256: of the file, or for a directory of the list
    /// described at [`collect`].
    pub(crate) sha256: Option<String>,
}

/// The filter's settings for the behaviour layer's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrackerSettings {
    pub(crate) window: std::time::Duration,
    pub(crate) max_sources: usize,
    pub(crate) max_bans: usize,
}

impl Default for TrackerSettings {
    fn default() -> Self {
        Self {
            window: std::time::Duration::from_secs(60),
            max_sources: 100_000,
            max_bans: 100_000,
        }
    }
}

/// Most sources or bans a table may be asked to hold.
const MAX_TRACKED: usize = 10_000_000;
/// Entries of the rate table by default (`behavior_rate_max_entries`).
const DEFAULT_RATE_ENTRIES: usize = 200_000;
/// The challenge service issues 30 minutes; its key rotation allows for one
/// hour.
const DEFAULT_CHALLENGE_LIFETIME: i64 = 3600;
const MAX_CHALLENGE_LIFETIME: usize = 86_400;
/// `behavior_release` entries a configuration may hold: the control plane
/// keeps at most this many.
const MAX_RELEASES: usize = 1024;
/// Widest ranges one release may name, so that one entry cannot empty the
/// ban list.
const WIDEST_RELEASE_V4: u8 = 16;
const WIDEST_RELEASE_V6: u8 = 32;
/// How far ahead of this proxy's clock a release may be dated. Clocks
/// differ by a little; one dated further ahead would lift bans that begin
/// until then, on every reload, so it is skipped instead.
const RELEASE_AHEAD: Duration = Duration::from_secs(60);
/// How often skipped releases are written to the log: the same entry comes
/// with every reload, for every filter chain, for up to a day.
const SKIPPED_LOG_EVERY: Duration = Duration::from_secs(60);

/// One `behavior_release`: lift the bans and demands for a pass of the
/// networks in `range` that began before `before`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Release {
    pub(crate) range: behavior::Cidr,
    /// Seconds since the Unix epoch.
    pub(crate) before: u64,
}

#[derive(Debug)]
pub(crate) struct Settings {
    /// Rule files and directories, in the order they load.
    pub(crate) rules: Vec<RuleSource>,
    /// Lower-case media types whose response bodies are inspected.
    pub(crate) response_body_types: Vec<String>,
    pub(crate) signal_log: SignalLog,
    /// `event_log` and `event_detail`.
    pub(crate) event_log: Option<String>,
    pub(crate) event_detail: crate::events::Detail,
    pub(crate) event_clean: bool,
    /// `behavior_window`, `behavior_max_sources`, `behavior_max_bans`.
    pub(crate) behavior: TrackerSettings,
    /// `behavior_rate_max_entries`.
    pub(crate) rate_max_entries: usize,
    /// `max_buffered_bytes`: the process-wide request-body memory ceiling.
    pub(crate) max_buffered_bytes: usize,
    /// `challenge_key_file`, and `challenge_max_lifetime` in seconds.
    pub(crate) challenge: Option<(PathBuf, i64)>,
    /// The policy for routes that carry none of their own. Present only when
    /// the filter's configuration sets route settings itself, as a
    /// deployment without a control plane does; without it a route with no
    /// configuration of its own is refused.
    pub(crate) default_route: Option<RoutePolicy>,
    /// The `block_page_*` settings.
    pub(crate) block_page: crate::block_page::Settings,
    /// `behavior_release` entries to apply when the configuration loads.
    pub(crate) releases: Vec<Release>,
    /// Entries that were read but are not applied, with why.
    pub(crate) skipped: Vec<String>,
    /// `traffic_stats on` and its settings; `None` when off.
    pub(crate) traffic: Option<TrafficSettings>,
}

/// The `traffic_*` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrafficSettings {
    pub(crate) routes_max: usize,
    pub(crate) part_bytes: usize,
    /// `traffic_hash_key`; without it the process draws its own.
    pub(crate) key: Option<[u8; 16]>,
}

/// `traffic_hash_key`: 32 lower-case hex digits. The value is a secret and
/// is never repeated in an error.
fn hash_key(value: &str) -> Result<[u8; 16], String> {
    let refused = || "`traffic_hash_key` is 32 lower-case hex digits".to_string();
    if value.len() != 32
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused());
    }
    let mut key = [0u8; 16];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * index..2 * index + 2], 16).map_err(|_| refused())?;
    }
    Ok(key)
}

/// Everything the filters of one configuration share.
pub(crate) struct Shared {
    /// Shared by every configuration that loads the same rule files.
    pub(crate) waf: Arc<Waf>,
    /// Where events go, if anywhere.
    pub(crate) events: Option<crate::events::Sink>,
    pub(crate) response_body_types: Vec<String>,
    pub(crate) signal_log: SignalLog,
    pub(crate) default_route: Option<Arc<RoutePolicy>>,
    /// The behaviour layer's counts, shared with every configuration of the
    /// same settings in this process, so that a reload keeps them. Routes
    /// that can refuse count in `tracker`; routes that only observe (or run
    /// under rule files that do not enforce) count apart, in
    /// `observing_tracker`, so that what they measure cannot ban anyone.
    pub(crate) tracker: Arc<behavior::Tracker>,
    pub(crate) observing_tracker: Arc<behavior::Tracker>,
    /// The rate rules' counts, apart in the same way. Kept across updates by
    /// `behavior_rate_max_entries` alone: changing it starts new counts and
    /// leaves the bans of `tracker` as they are.
    pub(crate) rates: Arc<behavior::rate::Table>,
    pub(crate) observing_rates: Arc<behavior::rate::Table>,
    /// What passes are checked with; without it, `challenge` cannot be
    /// carried out.
    pub(crate) challenge: Option<crate::challenge::Keyring>,
    /// What a browser is shown when its navigation is blocked.
    pub(crate) block_page: crate::block_page::BlockPage,
    /// Request-body bytes held for inspection across the whole process, right
    /// now. One gauge for every configuration and reload (see [`global_buffered`]),
    /// so the ceiling bounds the process, not each configuration apart.
    pub(crate) buffered: Arc<AtomicUsize>,
    /// The ceiling `buffered` is held under (`max_buffered_bytes`).
    pub(crate) max_buffered_bytes: usize,
    /// The second `buffered` was last seen over three quarters of its
    /// ceiling (0: never): process-wide as `buffered` is.
    pub(crate) last_siege: Arc<std::sync::atomic::AtomicU64>,
    /// Traffic statistics, when on.
    pub(crate) traffic: Option<Arc<crate::traffic::Traffic>>,
}

const GLOBAL_KEYS: &[&str] = &[
    "rules",
    "rules_sha256",
    "signal_log",
    "response_body_type",
    "event_log",
    "event_detail",
    "event_clean",
    "behavior_window",
    "behavior_max_sources",
    "behavior_max_bans",
    "behavior_rate_max_entries",
    "max_buffered_bytes",
    "behavior_release",
    "challenge_key_file",
    "challenge_max_lifetime",
    "block_page_title",
    "block_page_message",
    "block_page_brand",
    "block_page_brand_line",
    "block_page_color",
    "traffic_stats",
    "traffic_routes_max",
    "traffic_part_bytes",
    "traffic_hash_key",
];
/// The only settings whose values may be more than printable ASCII: texts
/// shown to people, in their own language.
const TEXT_KEYS: &[&str] = &["block_page_title", "block_page_message", "block_page_brand"];
const ROUTE_KEYS: &[&str] = &[
    "config_version",
    "route_namespace",
    "route_name",
    "off_reason",
    "mode",
    "truncated_body",
    "unparsed_body",
    "malformed_body",
    "ambiguous_content_type",
    "too_many_arguments",
    "encoded_body",
    "raw_scan",
    "context_skipped",
    "variable",
    "exclude_rules",
    "exclude_target",
    "exclude_semantic",
    "source",
    "behavior",
    "behavior_score",
    "behavior_scan",
    "behavior_enumeration",
    "behavior_login",
    "behavior_exempt",
    "behavior_rate",
    "behavior_scope",
    "context",
    "openapi",
    "openapi_sha256",
    "openapi_base",
    "openapi_unavailable",
    "openapi_unknown_parameters",
    "inspect_body_bytes",
    "max_body_bytes",
    "max_inspect_ms",
    "inspect_response_bytes",
    "max_arguments",
    "on_engine_error",
    "semantic",
    "grpc_body",
    "bulkhead",
    "waiting_room",
];
/// A route forwards to at most this many backends (the control plane's
/// limit on a route's split, with room to spare).
const MAX_BULKHEAD_BACKENDS: usize = 64;

/// What a route with `mode off` may still say.
const OFF_KEYS: &[&str] = &[
    "config_version",
    "route_namespace",
    "route_name",
    "off_reason",
    "mode",
    "max_body_bytes",
    // About the backend's connections, not inspection.
    "bulkhead",
    // Load, not inspection: a route the WAF leaves alone can still queue.
    "waiting_room",
];
const REPEATABLE: &[&str] = &[
    "rules",
    "rules_sha256",
    "variable",
    "exclude_rules",
    "exclude_target",
    "exclude_semantic",
    "source",
    "behavior_exempt",
    "behavior_rate",
    "behavior_release",
    "response_body_type",
    "bulkhead",
];

fn number(name: &str, value: &str) -> Result<usize, String> {
    // `parse` alone would also take a leading `+`.
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("`{name}` must be a decimal number, got `{value}`"));
    }
    value
        .parse()
        .map_err(|_| format!("`{name}` is out of range: `{value}`"))
}

fn rule_range(name: &str, value: &str) -> Result<(u64, u64), String> {
    let id = |text: &str| -> Result<u64, String> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "`{name}` takes `id` or `first-last`, got `{value}`"
            ));
        }
        text.parse()
            .map_err(|_| format!("`{name}` id is out of range: `{text}`"))
    };
    match value.split_once('-') {
        Some((first, last)) => Ok((id(first)?, id(last)?)),
        None => id(value).map(|only| (only, only)),
    }
}

/// `exclude_target <id or first-last> <COLLECTION:name>`. Only the form is
/// checked here; the collection and the name are checked by the engine's
/// policy check with the rest of the route.
fn target_exclusion(value: &str) -> Result<TargetExclusion, String> {
    let usage = || {
        format!(
            "`exclude_target` takes rule ids and `COLLECTION:name`, one of {}, got `{value}`",
            EXCLUDABLE_COLLECTIONS.join(", ")
        )
    };
    let (ids, target) = value
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or_else(usage)?;
    let (first, last) = rule_range("exclude_target", ids)?;
    let (collection, name) = target.trim().split_once(':').ok_or_else(usage)?;
    Ok(TargetExclusion {
        first,
        last,
        collection: collection.to_string(),
        name: name.to_string(),
    })
}

/// `<limit> record`, `<limit> challenge` or `<limit> ban <seconds>`.
fn threshold(name: &str, value: &str) -> Result<behavior::Threshold, String> {
    let usage = || {
        format!(
            "`{name}` takes `<limit> record`, `<limit> challenge` or `<limit> ban <seconds>` (at most {}), got `{value}`",
            behavior::MAX_BAN.as_secs()
        )
    };
    let words: Vec<&str> = value.split_ascii_whitespace().collect();
    let limit = match words.first() {
        Some(limit) => number(name, limit).map_err(|_| usage())?,
        None => return Err(usage()),
    };
    // A limit of 0 would be reached by every request.
    let limit = u32::try_from(limit)
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(usage)?;
    let act = match words[1..] {
        ["record"] => behavior::Act::Record,
        ["challenge"] => behavior::Act::Challenge,
        ["ban", seconds] => {
            let seconds = number(name, seconds).map_err(|_| usage())? as u64;
            if seconds == 0 || seconds > behavior::MAX_BAN.as_secs() {
                return Err(usage());
            }
            behavior::Act::Ban(std::time::Duration::from_secs(seconds))
        }
        _ => return Err(usage()),
    };
    Ok(behavior::Threshold { limit, act })
}

/// `<METHOD> <path> <status>[,<status>…] <limit> record|ban <seconds>`.
fn login(value: &str) -> Result<behavior::Login, String> {
    let usage = || {
        format!(
            "`behavior_login` takes a method, a path, failure statuses such as `401,403`, and a threshold, got `{value}`"
        )
    };
    let mut words = value.splitn(4, |c: char| c.is_ascii_whitespace());
    let (Some(method), Some(path), Some(statuses), Some(rest)) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(usage());
    };
    // Upper-case letters only: a method compared byte for byte must be
    // written the way clients send it.
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(usage());
    }
    if !path.starts_with('/') || path.contains('?') || path.contains('#') {
        return Err(format!(
            "`behavior_login` path is a path without a query, starting with `/`, got `{path}`"
        ));
    }
    let statuses: Vec<u16> = statuses
        .split(',')
        .map(|status| {
            number("behavior_login", status)
                .ok()
                .and_then(|n| u16::try_from(n).ok())
                // A failure is not answered 1xx or 2xx; 3xx stays, for sites
                // that send a failed login back to the form.
                .filter(|n| (300..=599).contains(n))
        })
        .collect::<Option<_>>()
        .ok_or_else(usage)?;
    let mut statuses = statuses;
    statuses.sort_unstable();
    statuses.dedup();
    Ok(behavior::Login {
        method: method.to_string(),
        path: path.to_string(),
        statuses,
        threshold: threshold("behavior_login", rest.trim())?,
    })
}

/// `<name> <address|network> <prefix|exact> <path> <methods|*> <threshold>
/// <window-seconds> <record|limit|challenge|ban> [<ban-seconds>]`. The
/// identity is set once the route's names are known ([`identify_rates`]).
fn rate_rule(value: &str) -> Result<behavior::rate::Rule, String> {
    use behavior::rate::{self, PathMatch, Per, RateAct};
    let words: Vec<&str> = value.split_ascii_whitespace().collect();
    let &[name, per, matching, path, methods, threshold, window, act, ref rest @ ..] =
        words.as_slice()
    else {
        return Err(format!(
            "`behavior_rate` takes a name, `address` or `network`, `prefix` or `exact`, a path, methods or `*`, a threshold, a window in seconds and `record`, `limit`, `challenge` or `ban <seconds>`, got `{value}`"
        ));
    };
    let valid_name = !name.is_empty()
        && name.len() <= rate::MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_name {
        return Err(format!(
            "`behavior_rate` name is lower-case letters, digits and `-`, at most {}, got `{name}`",
            rate::MAX_NAME_BYTES
        ));
    }
    let per = match per {
        "address" => Per::Address,
        "network" => Per::Network,
        _ => {
            return Err(format!(
                "`behavior_rate` counts by `address` or `network`, got `{per}`"
            ))
        }
    };
    let matching = match matching {
        "prefix" => PathMatch::Prefix,
        "exact" => PathMatch::Exact,
        _ => {
            return Err(format!(
                "`behavior_rate` matches a path by `prefix` or `exact`, got `{matching}`"
            ))
        }
    };
    if !path.starts_with('/')
        || path.contains('?')
        || path.contains('#')
        || path.len() > rate::MAX_PATH_BYTES
    {
        return Err(format!(
            "`behavior_rate` path starts with `/`, has no query or fragment and is at most {} bytes, got `{path}`",
            rate::MAX_PATH_BYTES
        ));
    }
    // The rule is compared as a request is, after normalisation: a path that
    // normalisation would change is not what its writer meant to match, and
    // is refused rather than silently rewritten. Case is left free.
    let lowered = path.to_ascii_lowercase();
    if path.contains(['%', ';', '\\'])
        || path.bytes().any(|b| !b.is_ascii_graphic())
        || rate::normalise(path.as_bytes()) != lowered.as_bytes()
    {
        return Err(format!(
            "`behavior_rate` path is compared after normalisation and must be written so: no `%`, `;`, `\\`, `.` or `..` segments, or repeated `/`, got `{path}`"
        ));
    }
    let methods = if methods == "*" {
        None
    } else {
        let mut list: Vec<Vec<u8>> = Vec::new();
        for method in methods.split(',') {
            let valid = !method.is_empty()
                && method.len() <= rate::MAX_METHOD_BYTES
                && method.bytes().all(|b| b.is_ascii_uppercase());
            if !valid {
                return Err(format!(
                    "`behavior_rate` methods are upper-case names of at most {} letters separated by commas, or `*`, got `{methods}`",
                    rate::MAX_METHOD_BYTES
                ));
            }
            if !list.iter().any(|known| known == method.as_bytes()) {
                list.push(method.as_bytes().to_vec());
            }
        }
        Some(list)
    };
    let threshold = number("behavior_rate", threshold)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=rate::MAX_THRESHOLD).contains(n))
        .ok_or_else(|| {
            format!(
                "`behavior_rate` threshold is 1 to {}, got `{threshold}`",
                rate::MAX_THRESHOLD
            )
        })?;
    let window_seconds = number("behavior_rate", window)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=rate::MAX_WINDOW_SECONDS).contains(n))
        .ok_or_else(|| {
            format!(
                "`behavior_rate` window is 1 to {} seconds, got `{window}`",
                rate::MAX_WINDOW_SECONDS
            )
        })?;
    let act = match (act, rest) {
        ("record", []) => RateAct::Record,
        ("limit", []) => RateAct::Limit,
        ("challenge", []) => RateAct::Challenge,
        ("ban", &[seconds]) => {
            let seconds = number("behavior_rate", seconds)
                .ok()
                .map(|n| n as u64)
                .filter(|n| (1..=behavior::MAX_BAN.as_secs()).contains(n))
                .ok_or_else(|| {
                    format!(
                        "`behavior_rate` ban is 1 to {} seconds, got `{seconds}`",
                        behavior::MAX_BAN.as_secs()
                    )
                })?;
            RateAct::Ban(std::time::Duration::from_secs(seconds))
        }
        _ => {
            return Err(format!(
                "`behavior_rate` action is `record`, `limit`, `challenge` or `ban <seconds>` (seconds only with `ban`), got `{}`",
                [act].iter().chain(rest).copied().collect::<Vec<_>>().join(" ")
            ))
        }
    };
    Ok(behavior::rate::Rule {
        name: name.to_string(),
        per,
        matching,
        // Compared as request paths are, so that `/API/` and `//api/` are
        // the rule `/api/`.
        path: rate::normalise(path.as_bytes()),
        methods,
        threshold,
        window_seconds,
        act,
        identity: 0,
    })
}

/// Names each rate rule's counts after the route it is on: only known once
/// all of the route's settings are read. A route's own configuration names
/// the route; one without both names is refused (see [`check_route`]), as
/// two such routes would share counts. `scope` is given for the filter's
/// default route, which has no names: it is the route's own rate lines, so
/// that a reload with the same rules keeps the counts, under a tag no named
/// route can have (`#` is not in a Kubernetes name).
fn identify_rates(route: &mut RoutePolicy, scope: Option<&str>) {
    let (namespace, name) = match scope {
        Some(scope) => ("", scope),
        None => (route.route_namespace.as_str(), route.route_name.as_str()),
    };
    for rule in &mut route.behavior.rate {
        rule.identity = behavior::rate::Rule::identity_of(namespace, name, &rule.name, rule.per);
    }
}

/// `exclude_semantic <kind> <COLLECTION:name>`. As for `exclude_target`, the
/// collection and the name are checked by the engine's policy check.
fn semantic_exclusion(value: &str) -> Result<SemanticExclusion, String> {
    let usage = || {
        format!(
            "`exclude_semantic` takes a kind ({}) and `COLLECTION:name`, one of {}, got `{value}`",
            Kind::ALL_NAMES.join(", "),
            SEMANTIC_COLLECTIONS.join(", ")
        )
    };
    let (kind, target) = value
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or_else(usage)?;
    let kind = Kind::from_name(kind).ok_or_else(usage)?;
    let (collection, name) = target.trim().split_once(':').ok_or_else(usage)?;
    Ok(SemanticExclusion {
        kind,
        collection: collection.to_string(),
        name: name.to_string(),
    })
}

/// The settings of one text, after the checks every text passes: size,
/// characters, the version line, known and non-repeated names.
fn lines(text: &[u8], allowed: &[&str]) -> Result<Vec<(String, String)>, Vec<String>> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(vec![format!(
            "configuration of {} bytes is over the limit of {MAX_CONFIG_BYTES}",
            text.len()
        )]);
    }
    if let Some(at) = text
        .iter()
        .position(|&b| !(b == b'\n' || b == b'\t' || (b' '..=b'~').contains(&b) || b >= 0x80))
    {
        return Err(vec![format!(
            "byte {at}: a control character; only tab and line feed are accepted"
        )]);
    }
    let Ok(text) = std::str::from_utf8(text) else {
        return Err(vec!["the configuration is not UTF-8".to_string()]);
    };
    let mut errors = Vec::new();
    let mut settings = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut versioned = false;
    for (index, raw) in text.lines().enumerate() {
        // ASCII blanks only: anything else around a value is part of it, and
        // is checked or refused there, never dropped.
        let line = raw.trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let mut fail = |message: String| errors.push(format!("line {}: {message}", index + 1));
        if line.starts_with('#') {
            // As strict as before text was let in: a comment is no value.
            if !line.is_ascii() {
                fail("characters outside printable ASCII in a comment".to_string());
            }
            continue;
        }
        if !versioned {
            // A format that changes later must not be read as this one.
            if line != "version 1" {
                // Escaped: the log and the proxy's rejection carry it.
                fail(format!(
                    "expected `version 1` first, got `{}`",
                    line.escape_default()
                ));
                return Err(errors);
            }
            versioned = true;
            continue;
        }
        let (name, value) = match line.split_once(|c: char| c.is_ascii_whitespace()) {
            Some((name, value)) => (name, value.trim_matches([' ', '\t'])),
            None => (line, ""),
        };
        if !line.is_ascii() && !(TEXT_KEYS.contains(&name) && allowed.contains(&name)) {
            // Not quoted: the text is not printable ASCII.
            fail(format!(
                "characters outside printable ASCII are accepted only in the values of {}",
                TEXT_KEYS
                    .iter()
                    .map(|key| format!("`{key}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            continue;
        }
        if !allowed.contains(&name) {
            if GLOBAL_KEYS.contains(&name) || ROUTE_KEYS.contains(&name) {
                fail(format!("`{name}` does not belong in this configuration"));
            } else {
                fail(format!("unknown setting `{name}`"));
            }
            continue;
        }
        if !REPEATABLE.contains(&name) {
            if seen.iter().any(|s| s == name) {
                fail(format!("`{name}` is set more than once"));
                continue;
            }
            seen.push(name.to_string());
        }
        if value.is_empty() {
            fail(format!("`{name}` has no value"));
            continue;
        }
        settings.push((name.to_string(), value.to_string()));
    }
    if !versioned {
        errors.push("empty configuration: expected `version 1`".to_string());
    }
    if errors.is_empty() {
        Ok(settings)
    } else {
        Err(errors)
    }
}

/// Applies route settings to `route`; the ones that are not route settings
/// are left for the caller.
fn route_setting(route: &mut RoutePolicy, name: &str, value: &str) -> Result<bool, String> {
    let policy = &mut route.policy;
    match name {
        "config_version" => {
            if value.len() > MAX_VERSION_LEN || value.bytes().any(|b| !b.is_ascii_graphic()) {
                return Err(format!(
                    "`config_version` is at most {MAX_VERSION_LEN} printable characters"
                ));
            }
            route.config_version = value.to_string();
        }
        "route_namespace" | "route_name" => {
            // Queries are authorised by these: a name Kubernetes could give.
            let valid = !value.is_empty()
                && value.len() <= MAX_ROUTE_ID_LEN
                && value.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                });
            if !valid {
                return Err(format!(
                    "`{name}` is lower-case letters, digits, `-` and `.`, at most {MAX_ROUTE_ID_LEN}"
                ));
            }
            if name == "route_namespace" {
                route.route_namespace = value.to_string();
            } else {
                route.route_name = value.to_string();
            }
        }
        // A closed list: this becomes a label of a counter.
        "off_reason" => {
            route.off_reason = match value {
                "off" => "route-off",
                "no_policy" => "no-route-policy",
                _ => {
                    return Err(format!(
                        "`off_reason` is `off` or `no_policy`, got `{value}`"
                    ))
                }
            };
        }
        "mode" => match value {
            "observe" => policy.mode = Mode::Observe,
            "block" => policy.mode = Mode::Block,
            "off" => route.inspect = false,
            _ => {
                return Err(format!(
                    "`mode` is `observe`, `block` or `off`, got `{value}`"
                ))
            }
        },
        "unparsed_body" => {
            policy.unparsed_body = match value {
                "block" => UnparsedBody::Block,
                "record" => UnparsedBody::Record,
                _ => {
                    return Err(format!(
                        "`unparsed_body` is `block` or `record`, got `{value}`"
                    ))
                }
            }
        }
        "malformed_body" | "ambiguous_content_type" | "too_many_arguments" | "encoded_body" => {
            let failure = match value {
                "block" => ReadFailure::Block,
                "scan" => ReadFailure::Scan,
                _ => return Err(format!("`{name}` is `block` or `scan`, got `{value}`")),
            };
            match name {
                "malformed_body" => policy.malformed_body = failure,
                "ambiguous_content_type" => policy.ambiguous_content_type = failure,
                "encoded_body" => policy.encoded_body = failure,
                _ => policy.too_many_arguments = failure,
            }
        }
        // The control plane says it skipped the layer, and why.
        "context_skipped" => {
            policy.context_skipped = Some(match value {
                "unavailable" => ContextSkip::Unavailable,
                "refused" => ContextSkip::Refused,
                "not_checked" => ContextSkip::NotChecked,
                _ => {
                    return Err(format!(
                    "`context_skipped` is `unavailable`, `refused` or `not_checked`, got `{value}`"
                ))
                }
            });
        }
        "raw_scan" => {
            policy.raw_scan = match value {
                "off" => RawScan::Off,
                "semantic" => RawScan::Semantic,
                _ => return Err(format!("`raw_scan` is `off` or `semantic`, got `{value}`")),
            };
        }
        "truncated_body" => {
            policy.truncated_body = match value {
                "block" => TruncatedBody::Block,
                "inspect_prefix" => TruncatedBody::InspectPrefix,
                _ => {
                    return Err(format!(
                        "`truncated_body` is `block` or `inspect_prefix`, got `{value}`"
                    ))
                }
            }
        }
        "on_engine_error" => {
            route.on_engine_error = match value {
                "allow" => OnEngineError::Allow,
                "deny" => OnEngineError::Deny,
                _ => {
                    return Err(format!(
                        "`on_engine_error` is `allow` or `deny`, got `{value}`"
                    ))
                }
            }
        }
        "semantic" => {
            policy.semantic = match value {
                "off" => Semantic::Off,
                "record" => Semantic::Record,
                "block" => Semantic::Block,
                "combine" => Semantic::Combine,
                _ => {
                    return Err(format!(
                        "`semantic` is `off`, `record`, `block` or `combine`, got `{value}`"
                    ))
                }
            }
        }
        "grpc_body" => {
            route.grpc_headers_only = match value {
                "inspect" => false,
                "headers_only" => true,
                _ => {
                    return Err(format!(
                        "`grpc_body` is `inspect` or `headers_only`, got `{value}`"
                    ))
                }
            }
        }
        "max_arguments" => policy.max_arguments = number(name, value)?,
        "inspect_body_bytes" => route.inspect_body_bytes = number(name, value)?,
        "max_body_bytes" => route.max_body_bytes = Some(number(name, value)?),
        "bulkhead" => {
            let share = crate::bulkhead::Share::parse(value)?;
            if route.bulkhead.len() >= MAX_BULKHEAD_BACKENDS {
                return Err(format!(
                    "`bulkhead` is at most {MAX_BULKHEAD_BACKENDS} per route"
                ));
            }
            if route
                .bulkhead
                .iter()
                .any(|known| known.cluster == share.cluster)
            {
                return Err(format!("`bulkhead` names `{}` twice", share.cluster));
            }
            route.bulkhead.push(share);
        }
        "waiting_room" => route.waiting_room = Some(crate::waiting_room::Settings::parse(value)?),
        "max_inspect_ms" => {
            let ms = number(name, value)?;
            if !(1..=MAX_INSPECT_MS).contains(&ms) {
                return Err(format!(
                    "`max_inspect_ms` is 1 to {MAX_INSPECT_MS}, got `{value}`"
                ));
            }
            route.max_inspect = Duration::from_millis(ms as u64);
        }
        "inspect_response_bytes" => route.inspect_response_bytes = number(name, value)?,
        "variable" => match value.split_once(|c: char| c.is_ascii_whitespace()) {
            Some((variable, content)) => policy
                .variables
                .push((variable.to_string(), content.trim().as_bytes().to_vec())),
            None => {
                return Err(format!(
                    "`variable` takes a name and a value, got `{value}`"
                ))
            }
        },
        "exclude_rules" => policy.excluded_rules.push(rule_range(name, value)?),
        "exclude_target" => policy.excluded_targets.push(target_exclusion(value)?),
        "exclude_semantic" => policy.semantic_exclusions.push(semantic_exclusion(value)?),
        "source" => {
            let names: Vec<&str> = Category::ALL.iter().map(|c| c.name()).collect();
            let usage = || {
                format!(
                    "`source` takes a category ({}) and `rules` or `semantic`, got `{value}`",
                    names.join(", ")
                )
            };
            let (category, source) = value
                .split_once(|c: char| c.is_ascii_whitespace())
                .ok_or_else(usage)?;
            let category = Category::from_name(category).ok_or_else(usage)?;
            let semantic = match source.trim() {
                "rules" => false,
                "semantic" => true,
                _ => return Err(usage()),
            };
            if route.sources_named.contains(&category) {
                return Err(format!(
                    "`source` names `{}` more than once",
                    category.name()
                ));
            }
            route.sources_named.push(category);
            // Whether the layer can decide it is the policy's check.
            if semantic {
                route.policy.semantic_categories.push(category);
            }
        }
        "behavior" => {
            route.behavior_on = match value {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`behavior` is `on` or `off`, got `{value}`")),
            }
        }
        "behavior_score" => route.behavior.score = Some(threshold(name, value)?),
        "behavior_scan" => {
            let scan = threshold(name, value)?;
            if scan.limit > behavior::MAX_SCAN_LIMIT {
                // More distinct rules than a source's record keeps: it
                // could never be reached.
                return Err(format!(
                    "`behavior_scan` is at most {}, got `{value}`",
                    behavior::MAX_SCAN_LIMIT
                ));
            }
            route.behavior.scan = Some(scan);
        }
        "behavior_enumeration" => route.behavior.enumeration = Some(threshold(name, value)?),
        "behavior_login" => route.behavior.login = Some(login(value)?),
        "behavior_rate" => {
            let rule = rate_rule(value)?;
            if route.behavior.rate.len() >= behavior::rate::MAX_RULES {
                return Err(format!(
                    "`behavior_rate` is at most {} per route",
                    behavior::rate::MAX_RULES
                ));
            }
            if route
                .behavior
                .rate
                .iter()
                .any(|known| known.name == rule.name)
            {
                // Two rules of one name would share one count.
                return Err(format!(
                    "`behavior_rate` name `{}` is used twice on this route",
                    rule.name
                ));
            }
            route.behavior.rate.push(rule);
        }
        "behavior_scope" => {
            route.behavior_scope_route = match value {
                "gateway" => false,
                "route" => true,
                _ => {
                    return Err(format!(
                        "`behavior_scope` is `gateway` or `route`, got `{value}`"
                    ))
                }
            }
        }
        "behavior_exempt" => {
            route
                .behavior
                .exempt
                .push(behavior::Cidr::parse(value).ok_or_else(|| {
                    format!("`behavior_exempt` takes `address/length`, got `{value}`")
                })?)
        }
        "context" => {
            use mxwaf_engine::context::ContextMode;
            route.context = match value {
                "off" => None,
                "record" => Some(ContextMode::Record),
                "block" => Some(ContextMode::Block),
                _ => {
                    return Err(format!(
                        "`context` is `off`, `record` or `block`, got `{value}`"
                    ))
                }
            }
        }
        "openapi" => {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(format!("`openapi` is an absolute path, got `{value}`"));
            }
            route.openapi = Some(path);
        }
        "openapi_sha256" => {
            if !mxwaf_rules::is_sha256(value) {
                return Err(format!(
                    "`openapi_sha256` is 64 lower-case hex digits, got `{value}`"
                ));
            }
            route.openapi_sha256 = Some(value.to_string());
        }
        "openapi_base" => {
            // A mistake in this text, not a definition that cannot be had:
            // nothing about it can be put right by a later file.
            if !value.is_empty() && (!value.starts_with('/') || value.ends_with('/')) {
                return Err(format!(
                    "`openapi_base` starts with `/` and does not end with one, got `{value}`"
                ));
            }
            route.openapi_base = value.to_string();
        }
        "openapi_unavailable" => {
            route.openapi_required = match value {
                "skip" => false,
                "reject" => true,
                _ => {
                    return Err(format!(
                        "`openapi_unavailable` is `skip` or `reject`, got `{value}`"
                    ));
                }
            };
        }
        "openapi_unknown_parameters" => {
            use mxwaf_engine::context::Unknown;
            route.unknown_parameters = match value {
                "allow" => Unknown::Allow,
                "record" => Unknown::Record,
                "block" => Unknown::Block,
                _ => {
                    return Err(format!(
                    "`openapi_unknown_parameters` is `allow`, `record` or `block`, got `{value}`"
                ))
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Checks a route policy as a whole, once all its settings are read.
fn check_route(route: &RoutePolicy, names: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    // A policy that forgot its mode would observe where blocking was meant;
    // the mode is never assumed.
    if !names.contains(&"mode") {
        errors.push("`mode` is required: `observe`, `block` or `off`".to_string());
    }
    if !route.inspect {
        for name in names {
            if !OFF_KEYS.contains(name) {
                errors.push(format!("`{name}` has no effect on a route with `mode off`"));
            }
        }
    }
    if route.inspect && route.off_reason != "route-off" {
        errors.push("`off_reason` is for a route with `mode off`".to_string());
    }
    if let Some(max) = route.max_body_bytes {
        if route.inspect && route.inspect_body_bytes > max {
            errors.push(format!(
                "`inspect_body_bytes` {} is over `max_body_bytes` {max}",
                route.inspect_body_bytes
            ));
        }
    }
    let behavior_set = [
        "behavior_score",
        "behavior_scan",
        "behavior_enumeration",
        "behavior_login",
        "behavior_exempt",
        "behavior_rate",
        "behavior_scope",
    ]
    .iter()
    .any(|key| names.contains(key));
    if route.behavior_on
        && !route.behavior.counts_requests()
        && !route.behavior.counts_responses()
        && route.behavior.rate.is_empty()
    {
        // On, and counting nothing: it would look like protection.
        errors.push(
            "`behavior on` needs at least one of `behavior_score`, `behavior_scan`, `behavior_enumeration`, `behavior_login` and `behavior_rate`"
                .to_string(),
        );
    }
    if !route.behavior_on && behavior_set {
        errors.push(
            "behaviour thresholds, exemptions and `behavior_scope` need `behavior on`".to_string(),
        );
    }
    let openapi_set = [
        "openapi",
        "openapi_sha256",
        "openapi_base",
        "openapi_unavailable",
        "openapi_unknown_parameters",
    ]
    .iter()
    .any(|key| names.contains(key));
    if route.context.is_some() && route.openapi.is_none() {
        errors.push("`context` needs `openapi`: the definition to check against".to_string());
    }
    if route.context.is_none() && openapi_set {
        errors.push("the `openapi` settings need `context record` or `context block`".to_string());
    }
    // The engine would find these on every request, and refuse each one in
    // block mode or merely flag it while observing. Here it is known once.
    if route.inspect {
        errors.extend(route.policy.problems());
    }
    errors
}

/// Reads one route's configuration.
pub(crate) fn parse_route(text: &[u8]) -> Result<RoutePolicy, Vec<String>> {
    let settings = lines(text, ROUTE_KEYS)?;
    let mut route = RoutePolicy::default();
    let mut errors = Vec::new();
    for (name, value) in &settings {
        if let Err(error) = route_setting(&mut route, name, value) {
            errors.push(error);
        }
    }
    identify_rates(&mut route, None);
    let names: Vec<&str> = settings.iter().map(|(name, _)| name.as_str()).collect();
    errors.extend(check_route(&route, &names));
    if route.behavior_scope_route {
        if route.route_namespace.is_empty() || route.route_name.is_empty() {
            // Never the gateway's scope instead: one tenant's bans would then
            // hold on every other tenant's routes.
            errors.push(
                "`behavior_scope route` needs `route_namespace` and `route_name`: the scope is named after the route"
                    .to_string(),
            );
        } else {
            // Neither name can hold a `/`, so no two routes share one.
            route.behavior.scope = behavior::Scope::of_route(&format!(
                "{}/{}",
                route.route_namespace, route.route_name
            ));
        }
    }
    if route.waiting_room.is_some() {
        if route.route_namespace.is_empty() || route.route_name.is_empty() {
            // The room is named after the route: without its names there is
            // none to hold (and never the filter's default instead). The
            // control plane always writes both.
            errors.push(
                "`waiting_room` needs `route_namespace` and `route_name`: the room is named after the route"
                    .to_string(),
            );
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            route.room = Some(std::sync::Arc::new(crate::waiting_room::RoomSlot::new(
                format!("{}/{}", route.route_namespace, route.route_name),
                now,
            )));
        }
    }
    if !route.behavior.rate.is_empty()
        && (route.route_namespace.is_empty() || route.route_name.is_empty())
    {
        // The counts are named after the route: without its names, two
        // routes would share them. The control plane always writes both.
        errors.push(
            "`behavior_rate` needs `route_namespace` and `route_name`: the rule's counts are named after the route"
                .to_string(),
        );
    }
    if errors.is_empty() {
        if let Err(error) = load_or_skip_context(&mut route) {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(route)
    } else {
        Err(errors)
    }
}

fn asks_for_challenge(settings: &behavior::Settings) -> bool {
    let login = settings.login.as_ref().map(|login| login.threshold);
    [settings.score, settings.scan, settings.enumeration, login]
        .iter()
        .flatten()
        .any(|threshold| threshold.act == behavior::Act::Challenge)
        || settings
            .rate
            .iter()
            .any(|rule| rule.act == behavior::rate::RateAct::Challenge)
}

/// Reads one `behavior_release`. `Ok(None)` for an entry dated more than
/// [`RELEASE_AHEAD`] after `now`, which is skipped rather than refused:
/// refusing would take every route of the proxy down over a clock that is
/// off.
fn release(value: &str, now: SystemTime) -> Result<Option<Release>, String> {
    let usage = || {
        format!(
            "`behavior_release` takes a network (`address/length` or one address) and a time in seconds since the Unix epoch, got `{value}`"
        )
    };
    let mut words = value.split([' ', '\t']).filter(|word| !word.is_empty());
    let (Some(network), Some(seconds), None) = (words.next(), words.next(), words.next()) else {
        return Err(usage());
    };
    let written = if network.contains('/') {
        network.to_string()
    } else {
        match network.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => format!("{network}/32"),
            Ok(std::net::IpAddr::V6(_)) => format!("{network}/128"),
            Err(_) => return Err(usage()),
        }
    };
    let range = behavior::Cidr::parse(&written).ok_or_else(|| {
        format!(
            "`behavior_release` network is `address/length` with no bits set below the length, IPv4 written as IPv4, got `{network}`"
        )
    })?;
    let widest = if range.is_ipv4() {
        WIDEST_RELEASE_V4
    } else {
        WIDEST_RELEASE_V6
    };
    if range.length() < widest {
        return Err(format!(
            "`behavior_release` network is at widest IPv4 /{WIDEST_RELEASE_V4} or IPv6 /{WIDEST_RELEASE_V6}, got `{network}`"
        ));
    }
    if seconds.is_empty() || !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "`behavior_release` time is a whole number of seconds since the Unix epoch, got `{seconds}`"
        ));
    }
    let Ok(before) = seconds.parse::<u64>() else {
        return Err(format!(
            "`behavior_release` time is out of range, got `{seconds}`"
        ));
    };
    // A time past what the clock can hold is far ahead of it too.
    let ahead = UNIX_EPOCH
        .checked_add(Duration::from_secs(before))
        .map(|at| at.duration_since(now).unwrap_or_default());
    match ahead {
        Some(ahead) if ahead <= RELEASE_AHEAD => Ok(Some(Release { range, before })),
        _ => Ok(None),
    }
}

/// Reads the filter's own configuration.
pub(crate) fn parse(text: &[u8]) -> Result<Settings, Vec<String>> {
    let allowed: Vec<&str> = GLOBAL_KEYS.iter().chain(ROUTE_KEYS).copied().collect();
    let settings = lines(text, &allowed)?;
    let mut rules = Vec::new();
    let mut response_body_types: Option<Vec<String>> = None;
    let mut signal_log = SignalLog::Ids;
    let mut event_log = None;
    let mut event_detail = crate::events::Detail::Ids;
    let mut event_clean = false;
    let mut tracker = TrackerSettings::default();
    let mut rate_max_entries = DEFAULT_RATE_ENTRIES;
    let mut max_buffered_bytes = default_max_buffered_bytes();
    let mut challenge_file = None;
    let mut challenge_lifetime = None;
    let mut block_page = crate::block_page::Settings::default();
    let mut route = RoutePolicy::default();
    let mut route_names = Vec::new();
    let mut errors = Vec::new();
    let mut releases = Vec::new();
    let mut skipped = Vec::new();
    let mut traffic_on = false;
    let mut traffic_routes_max = None;
    let mut traffic_part_bytes = None;
    let mut traffic_key = None;
    let read_at = SystemTime::now();
    for (name, value) in &settings {
        let outcome = match name.as_str() {
            "traffic_stats" => match value.as_str() {
                "on" => Ok(true),
                "off" => Ok(false),
                _ => Err(format!("`traffic_stats` is `on` or `off`, got `{value}`")),
            }
            .map(|choice| traffic_on = choice),
            "traffic_routes_max" => number(name, value).and_then(|count| {
                if (1..=crate::traffic::MAX_ROUTES_MAX).contains(&count) {
                    traffic_routes_max = Some(count);
                    Ok(())
                } else {
                    Err(format!(
                        "`traffic_routes_max` is 1 to {}, got `{value}`",
                        crate::traffic::MAX_ROUTES_MAX
                    ))
                }
            }),
            "traffic_part_bytes" => number(name, value).and_then(|bytes| {
                if (crate::traffic::MIN_PART_BYTES..=crate::traffic::MAX_PART_BYTES)
                    .contains(&bytes)
                {
                    traffic_part_bytes = Some(bytes);
                    Ok(())
                } else {
                    Err(format!(
                        "`traffic_part_bytes` is {} to {}, got `{value}`",
                        crate::traffic::MIN_PART_BYTES,
                        crate::traffic::MAX_PART_BYTES
                    ))
                }
            }),
            "traffic_hash_key" => hash_key(value).map(|key| traffic_key = Some(key)),
            "behavior_release" => release(value, read_at).map(|entry| match entry {
                Some(entry) => releases.push(entry),
                None => skipped.push(format!(
                    "`behavior_release {value}` is skipped: its time is more than {} seconds ahead of this proxy's clock",
                    RELEASE_AHEAD.as_secs()
                )),
            }),
            "rules" => {
                rules.push(RuleSource {
                    path: PathBuf::from(value),
                    sha256: None,
                });
                Ok(())
            }
            "rules_sha256" => {
                let well_formed = value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                match rules.last_mut() {
                    _ if !well_formed => Err(format!(
                        "`rules_sha256` is 64 lower-case hex digits, got `{value}`"
                    )),
                    Some(source) if source.sha256.is_none() => {
                        source.sha256 = Some(value.to_string());
                        Ok(())
                    }
                    // Belongs to the `rules` line right before it, once.
                    _ => Err("`rules_sha256` must follow its own `rules` line".to_string()),
                }
            }
            "response_body_type" => {
                response_body_types
                    .get_or_insert_with(Vec::new)
                    .push(value.to_ascii_lowercase());
                Ok(())
            }
            "signal_log" => match value.as_str() {
                "ids" => Ok(SignalLog::Ids),
                "full" => Ok(SignalLog::Full),
                _ => Err(format!("`signal_log` is `ids` or `full`, got `{value}`")),
            }
            .map(|choice| signal_log = choice),
            "event_log" => {
                event_log = Some(value.clone());
                Ok(())
            }
            "event_detail" => match value.as_str() {
                "ids" => Ok(crate::events::Detail::Ids),
                "full" => Ok(crate::events::Detail::Full),
                _ => Err(format!("`event_detail` is `ids` or `full`, got `{value}`")),
            }
            .map(|choice| event_detail = choice),
            "event_clean" => match value.as_str() {
                "on" => Ok(true),
                "off" => Ok(false),
                _ => Err(format!("`event_clean` is `on` or `off`, got `{value}`")),
            }
            .map(|choice| event_clean = choice),
            "behavior_window" => number(name, value).and_then(|seconds| {
                let window = std::time::Duration::from_secs(seconds as u64);
                if (behavior::MIN_WINDOW..=behavior::MAX_WINDOW).contains(&window) {
                    tracker.window = window;
                    Ok(())
                } else {
                    Err(format!(
                        "`behavior_window` is {} to {} seconds, got `{value}`",
                        behavior::MIN_WINDOW.as_secs(),
                        behavior::MAX_WINDOW.as_secs()
                    ))
                }
            }),
            "behavior_max_sources" | "behavior_max_bans" => number(name, value).and_then(|count| {
                if !(1..=MAX_TRACKED).contains(&count) {
                    return Err(format!("`{name}` is 1 to {MAX_TRACKED}, got `{value}`"));
                }
                if name == "behavior_max_sources" {
                    tracker.max_sources = count;
                } else {
                    tracker.max_bans = count;
                }
                Ok(())
            }),
            "behavior_rate_max_entries" => number(name, value).and_then(|count| {
                if !(1..=MAX_TRACKED).contains(&count) {
                    return Err(format!("`{name}` is 1 to {MAX_TRACKED}, got `{value}`"));
                }
                rate_max_entries = count;
                Ok(())
            }),
            "max_buffered_bytes" => number(name, value).and_then(|bytes| {
                // At least one default body, so a lone request can still be
                // held; below that the ceiling would fail every body open and
                // inspect nothing.
                if bytes >= DEFAULT_INSPECT_BODY_BYTES {
                    max_buffered_bytes = bytes;
                    Ok(())
                } else {
                    Err(format!(
                        "`max_buffered_bytes` is at least {DEFAULT_INSPECT_BODY_BYTES}, got `{value}`"
                    ))
                }
            }),
            "challenge_key_file" => {
                let path = PathBuf::from(value);
                if path.is_absolute() {
                    challenge_file = Some(path);
                    Ok(())
                } else {
                    Err(format!(
                        "`challenge_key_file` is an absolute path, got `{value}`"
                    ))
                }
            }
            "challenge_max_lifetime" => number(name, value).and_then(|seconds| {
                if (1..=MAX_CHALLENGE_LIFETIME).contains(&seconds) {
                    challenge_lifetime = Some(seconds as i64);
                    Ok(())
                } else {
                    Err(format!(
                        "`challenge_max_lifetime` is 1 to {MAX_CHALLENGE_LIFETIME} seconds, got `{value}`"
                    ))
                }
            }),
            "block_page_title" => {
                crate::block_page::text(name, value, crate::block_page::MAX_TITLE, false)
                    .map(|text| block_page.title = text)
            }
            "block_page_message" => {
                crate::block_page::text(name, value, crate::block_page::MAX_MESSAGE, true)
                    .map(|text| block_page.message = text)
            }
            "block_page_brand" => {
                crate::block_page::text(name, value, crate::block_page::MAX_BRAND, false)
                    .map(|text| block_page.brand = text)
            }
            "block_page_brand_line" => match value.as_str() {
                "on" => Ok(true),
                "off" => Ok(false),
                _ => Err(format!(
                    "`block_page_brand_line` is `on` or `off`, got `{value}`"
                )),
            }
            .map(|choice| block_page.brand_line = choice),
            "block_page_color" => {
                crate::block_page::color(value).map(|color| block_page.color = color)
            }
            _ => {
                // A version alone says nothing about how to inspect; only
                // route settings that do make a default policy.
                if name != "config_version" {
                    route_names.push(name.as_str());
                }
                // Every route without a policy would count as this one's.
                if matches!(name.as_str(), "route_namespace" | "route_name") {
                    Err(format!("`{name}` is for a route's own configuration"))
                } else {
                    route_setting(&mut route, name, value).map(|_| ())
                }
            }
        };
        if let Err(error) = outcome {
            errors.push(error);
        }
    }
    if rules.is_empty() {
        // A filter with no rules would pass everything and look configured.
        errors.push("no `rules` setting: there is nothing to inspect with".to_string());
    }
    let hashed = rules
        .iter()
        .filter(|source| source.sha256.is_some())
        .count();
    if hashed != 0 && hashed != rules.len() {
        // One unchecked file among checked ones defeats the check.
        errors.push("`rules_sha256` must be given for every `rules` entry or for none".to_string());
    }
    if challenge_file.is_none() && asks_for_challenge(&route.behavior) {
        // Known here, unlike for a route's own configuration, which arrives
        // apart from this one and reports it per request.
        errors.push("a `challenge` threshold needs `challenge_key_file`".to_string());
    }
    let default_route = if route_names.is_empty() {
        None
    } else {
        let rate_lines: Vec<&str> = settings
            .iter()
            .filter(|(name, _)| name == "behavior_rate")
            .map(|(_, value)| value.as_str())
            .collect();
        identify_rates(
            &mut route,
            Some(&format!("#default\n{}", rate_lines.join("\n"))),
        );
        if route.behavior_scope_route {
            // It has no names to make a scope of, and the gateway's instead
            // is not what was asked for.
            errors.push(
                "`behavior_scope route` is for a route's own configuration: the filter's default route has no names to scope by"
                    .to_string(),
            );
        }
        if route.waiting_room.is_some() {
            // A room is named after its route: the default has none, and one
            // room shared by every route it stands for is not what was asked.
            errors.push(
                "`waiting_room` is for a route's own configuration: the filter's default route has no names to name a room by"
                    .to_string(),
            );
        }
        let before = errors.len();
        errors.extend(check_route(&route, &route_names));
        if errors.len() == before {
            if let Err(error) = load_or_skip_context(&mut route) {
                errors.push(error);
            }
        }
        Some(route)
    };
    if challenge_file.is_none() && challenge_lifetime.is_some() {
        errors.push("`challenge_max_lifetime` needs `challenge_key_file`".to_string());
    }
    if releases.len() + skipped.len() > MAX_RELEASES {
        errors.push(format!(
            "`behavior_release` is at most {MAX_RELEASES} entries, got {}",
            releases.len() + skipped.len()
        ));
    }
    if !traffic_on
        && (traffic_routes_max.is_some() || traffic_part_bytes.is_some() || traffic_key.is_some())
    {
        // Settings for statistics that are off would look as if they held.
        errors.push(
            "`traffic_routes_max`, `traffic_part_bytes` and `traffic_hash_key` need `traffic_stats on`"
                .to_string(),
        );
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Settings {
        traffic: traffic_on.then(|| TrafficSettings {
            routes_max: traffic_routes_max.unwrap_or(crate::traffic::DEFAULT_ROUTES_MAX),
            part_bytes: traffic_part_bytes.unwrap_or(crate::traffic::DEFAULT_PART_BYTES),
            key: traffic_key,
        }),
        rules,
        response_body_types: response_body_types.unwrap_or_else(|| {
            DEFAULT_RESPONSE_BODY_TYPES
                .iter()
                .map(ToString::to_string)
                .collect()
        }),
        signal_log,
        event_log,
        event_detail,
        event_clean,
        behavior: tracker,
        rate_max_entries,
        max_buffered_bytes,
        challenge: challenge_file.map(|file| {
            (
                file,
                challenge_lifetime.unwrap_or(DEFAULT_CHALLENGE_LIFETIME),
            )
        }),
        default_route,
        block_page,
        releases,
        skipped,
    })
}

/// What loading found that will not run, for the log.
pub(crate) struct Loaded {
    pub(crate) shared: Shared,
    pub(crate) executable: usize,
    pub(crate) unsupported: Vec<String>,
    pub(crate) ignored: Vec<String>,
    /// The rules were already compiled for another configuration.
    pub(crate) reused: bool,
    /// Entries read but not applied, with why: the log has them at most once
    /// a minute (see [`skipped_log_due`]), the counter every time.
    pub(crate) skipped: Vec<String>,
    /// What each `behavior_release` that lifted anything lifted.
    pub(crate) released: Vec<String>,
}

/// A counter a count made while loading belongs to. Loading has no stream
/// to count on, so the count waits for the next request's filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Later {
    Behavior,
    Uninspected,
    EventsDropped,
}

static LATER: Mutex<Vec<(Later, &'static str, u64)>> = Mutex::new(Vec::new());
/// Set once something waits in `LATER`, so that requests do not take its
/// lock while nothing does.
static ANY_LATER: AtomicBool = AtomicBool::new(false);

/// Every count made while loading, never taken: requests of other tests
/// take what waits.
#[cfg(test)]
static COUNTED: Mutex<Vec<(&'static str, u64)>> = Mutex::new(Vec::new());

#[cfg(test)]
fn counted(label: &str) -> u64 {
    COUNTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(kept, _)| *kept == label)
        .map(|(_, count)| count)
        .sum()
}

fn count_later(counter: Later, label: &'static str, count: u64) {
    if count == 0 {
        return;
    }
    #[cfg(test)]
    COUNTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((label, count));
    let mut waiting = LATER.lock().unwrap_or_else(PoisonError::into_inner);
    match waiting
        .iter_mut()
        .find(|(kept, kept_label, _)| *kept == counter && *kept_label == label)
    {
        Some((_, _, kept)) => *kept = kept.saturating_add(count),
        None => waiting.push((counter, label, count)),
    }
    drop(waiting);
    ANY_LATER.store(true, Ordering::Release);
}

/// The counts made while loading since last asked.
pub(crate) fn take_later() -> Vec<(Later, &'static str, u64)> {
    // Read first: a swap on every request would write the shared line.
    if !ANY_LATER.load(Ordering::Relaxed) || !ANY_LATER.swap(false, Ordering::Acquire) {
        return Vec::new();
    }
    std::mem::take(&mut *LATER.lock().unwrap_or_else(PoisonError::into_inner))
}

/// When skipped entries were last logged, and how many loads skipped some
/// since without being logged.
static SKIPPED_LOGGED: Mutex<(Option<Instant>, u64)> = Mutex::new((None, 0));

/// Whether this load's skipped entries go to the log: once a minute. `Some`
/// with how many loads that skipped entries were held back before it.
pub(crate) fn skipped_log_due(now: Instant) -> Option<u64> {
    let mut logged = SKIPPED_LOGGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match logged.0 {
        Some(last) if now.saturating_duration_since(last) < SKIPPED_LOG_EVERY => {
            logged.1 += 1;
            None
        }
        _ => {
            let held_back = logged.1;
            *logged = (Some(now), 0);
            Some(held_back)
        }
    }
}

/// The instant a release's time stands for, with the clocks read now: a
/// pairing kept from when a table was made would be off by however far the
/// wall clock has stepped or drifted since (a correction, a suspended
/// machine), and a release resent with every reload would then lift bans
/// begun after its time. Never later than `now`: a time a little ahead
/// (within what [`release`] lets through) means everything until now, as no
/// later reload may come to apply it once its time has passed. `None` for a
/// time before the monotonic clock's reach, before anything a table holds.
fn cutoff(before: u64, wall: SystemTime, now: Instant) -> Option<Instant> {
    let at = UNIX_EPOCH.checked_add(Duration::from_secs(before))?;
    match wall.duration_since(at) {
        Ok(ago) => now.checked_sub(ago),
        Err(_) => Some(now),
    }
}

/// Applies the releases to every behaviour and rate table alive in this
/// process: tables kept for configurations still draining hold bans too.
/// `wall` and `now` are the two clocks read together at load time. Returns,
/// for each release, what it lifted (bans, demands).
fn apply_releases(
    releases: &[Release],
    wall: SystemTime,
    now: Instant,
) -> Vec<(Release, usize, usize)> {
    if releases.is_empty() {
        return Vec::new();
    }
    // Taken out of the caches first: releasing walks whole tables, and
    // the caches' locks are on the path of every load.
    let trackers: Vec<Arc<behavior::Tracker>> = TRACKERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(|(_, tracker)| tracker.upgrade())
        .collect();
    let rates: Vec<Arc<behavior::rate::Table>> = RATES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(|(_, table)| table.upgrade())
        .collect();
    let mut lifted = BTreeSet::new();
    let mut outcomes: Vec<(Release, usize, usize)> =
        releases.iter().map(|release| (*release, 0, 0)).collect();
    let (index, ranges): (Vec<usize>, Vec<_>) = releases
        .iter()
        .enumerate()
        .filter_map(|(index, release)| {
            cutoff(release.before, wall, now).map(|before| (index, (release.range, before)))
        })
        .unzip();
    for tracker in &trackers {
        for (at, released) in index.iter().zip(tracker.release_all(&ranges, now)) {
            outcomes[*at].1 += released.bans;
            outcomes[*at].2 += released.challenges;
            lifted.extend(released.networks);
        }
    }
    // What the lifted networks had counted goes from every table, observing
    // ones and rate rules' included: otherwise the next request could put
    // the ban straight back.
    for tracker in &trackers {
        tracker.forget(&lifted);
    }
    for table in &rates {
        table.forget(&lifted);
    }
    outcomes
}

/// Applies the releases and leaves a trace of each that lifted anything: an
/// event, a log line, and the count under `behavior-released`. A release
/// that lifts nothing, as one sent again does, says nothing.
fn release_and_tell(releases: &[Release], events: Option<&crate::events::Sink>) -> Vec<String> {
    let mut told = Vec::new();
    // Read together: the release's time is placed on the monotonic clock
    // through this pair alone.
    let (wall, now) = (SystemTime::now(), Instant::now());
    for (release, bans, challenges) in apply_releases(releases, wall, now) {
        if bans + challenges == 0 {
            continue;
        }
        count_later(
            Later::Behavior,
            crate::filter::BEHAVIOR_RELEASED,
            (bans + challenges) as u64,
        );
        if let Some(sink) = events {
            let event = crate::events::release(
                &release.range.to_string(),
                release.before,
                bans,
                challenges,
                SystemTime::now(),
            );
            if let Err(dropped) = sink.write(&event) {
                // As a request's event that could not be written is counted.
                let counter = match dropped {
                    crate::events::Dropped::WriteFailed => Later::Uninspected,
                    _ => Later::EventsDropped,
                };
                count_later(counter, dropped.reason(), 1);
            }
        }
        told.push(format!(
            "`behavior_release {} {}` lifted {bans} bans and {challenges} demands for a pass",
            release.range, release.before
        ));
    }
    told
}

/// What a rule set was compiled from: each `rules` entry's path, whether it
/// is a file or a directory, and the SHA-256 of what was read there just now,
/// in order.
type CompiledFrom = Vec<(String, Entry, String)>;

/// Rule sets compiled in this process. The proxy builds a filter
/// configuration for every filter chain (one per server name, and two each
/// behind a trusted proxy), each with the same rules, and a compiled rule
/// set is tens of megabytes. Keyed by the digests read at load time, not by
/// the configuration text, so rule files changed on disk compile anew.
/// Weak, so that a rule set no configuration holds any more is freed.
static COMPILED: Mutex<Vec<(CompiledFrom, Weak<Waf>)>> = Mutex::new(Vec::new());

/// The rule set compiled from `from`, compiling it with `compile` unless a
/// configuration still holds one; and whether it was reused.
fn compiled(
    from: &CompiledFrom,
    compile: impl FnOnce() -> Result<Waf, Vec<String>>,
) -> Result<(Arc<Waf>, bool), Vec<String>> {
    // Only lookups and inserts happen under the lock, which nothing can
    // leave half done, so a poisoned one is still sound.
    let lock = || COMPILED.lock().unwrap_or_else(PoisonError::into_inner);
    let found = lock()
        .iter()
        .filter(|(key, _)| key == from)
        .find_map(|(_, waf)| waf.upgrade());
    if let Some(waf) = found {
        return Ok((waf, true));
    }
    let waf = Arc::new(compile()?);
    let mut cache = lock();
    cache.retain(|(_, waf)| waf.strong_count() > 0);
    cache.push((from.clone(), Arc::downgrade(&waf)));
    Ok((waf, false))
}

/// Behaviour tables in this process, by their settings. Envoy makes a new
/// filter configuration on every update; the table outlives each of them,
/// so that an update neither forgets the counts nor lifts the bans.
/// The table's settings, and whether its routes enforce.
type TrackerKey = (TrackerSettings, bool);

static TRACKERS: Mutex<Vec<(TrackerKey, Weak<behavior::Tracker>)>> = Mutex::new(Vec::new());

/// The table for these settings, for routes that enforce or for those that
/// observe.
fn tracker(settings: TrackerSettings, enforcing: bool) -> Arc<behavior::Tracker> {
    let key = (settings, enforcing);
    // Only lookups and inserts happen under the lock.
    let mut cache = TRACKERS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = cache
        .iter()
        .filter(|(cached, _)| *cached == key)
        .find_map(|(_, tracker)| tracker.upgrade())
    {
        return found;
    }
    let made = Arc::new(behavior::Tracker::new(
        settings.window,
        settings.max_sources,
        settings.max_bans,
    ));
    cache.retain(|(_, tracker)| tracker.strong_count() > 0);
    cache.push((key, Arc::downgrade(&made)));
    made
}

/// Rate tables in this process, by their size and whether their routes
/// enforce, kept across updates as the behaviour tables are.
/// A rate table's size, and whether its routes enforce.
type RateKey = (usize, bool);

static RATES: Mutex<Vec<(RateKey, Weak<behavior::rate::Table>)>> = Mutex::new(Vec::new());

/// The request-body bytes this process holds for inspection, across every
/// configuration and reload: one gauge, so [`Shared::max_buffered_bytes`]
/// bounds the whole process rather than each configuration on its own. A
/// current-bytes gauge that returns to zero when nothing is in flight; it
/// never needs clearing, so it is not keyed or weakly held as the tables are.
fn global_buffered() -> Arc<AtomicUsize> {
    static BUFFERED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    BUFFERED
        .get_or_init(|| Arc::new(AtomicUsize::new(0)))
        .clone()
}

/// When the process's gauge was last under siege, one for every configuration,
/// as the gauge is.
fn global_last_siege() -> Arc<std::sync::atomic::AtomicU64> {
    static LAST: OnceLock<Arc<std::sync::atomic::AtomicU64>> = OnceLock::new();
    LAST.get_or_init(|| Arc::new(std::sync::atomic::AtomicU64::new(0)))
        .clone()
}

fn rate_table(max_entries: usize, enforcing: bool) -> Arc<behavior::rate::Table> {
    let key = (max_entries, enforcing);
    // Only lookups and inserts happen under the lock.
    let mut cache = RATES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = cache
        .iter()
        .filter(|(cached, _)| *cached == key)
        .find_map(|(_, table)| table.upgrade())
    {
        return found;
    }
    let made = Arc::new(behavior::rate::Table::new(max_entries));
    cache.retain(|(_, table)| table.strong_count() > 0);
    cache.push((key, Arc::downgrade(&made)));
    made
}

/// Interface definitions compiled in this process, by file, digest and base
/// path: routes that name the same one share it.
/// A definition's file, digest and base path.
type DefinitionKey = (PathBuf, String, String);

static DEFINITIONS: Mutex<Vec<(DefinitionKey, Weak<mxwaf_engine::context::Definition>)>> =
    Mutex::new(Vec::new());

/// Reads, checks and compiles the route's interface definition, if it has
/// one, into its policy. What the definition holds that is not checked goes
/// into `route.notes`.
fn load_context(route: &mut RoutePolicy) -> Result<(), String> {
    use mxwaf_engine::context::Definition;
    let (Some(mode), Some(path)) = (route.context, route.openapi.clone()) else {
        return Ok(());
    };
    let shown = path.display().to_string();
    let (bytes, digest) = mxwaf_rules::read_definition(&path, route.openapi_sha256.as_deref())?;
    let key = (path, digest, route.openapi_base.clone());
    let lock = || DEFINITIONS.lock().unwrap_or_else(PoisonError::into_inner);
    let found = lock()
        .iter()
        .filter(|(cached, _)| *cached == key)
        .find_map(|(_, definition)| definition.upgrade());
    let definition = match found {
        Some(definition) => definition,
        None => {
            let compiled = Arc::new(
                Definition::compile(&bytes, &route.openapi_base)
                    .map_err(|error| format!("`openapi` {shown}: {error}"))?,
            );
            let mut cache = lock();
            cache.retain(|(_, definition)| definition.strong_count() > 0);
            cache.push((key, Arc::downgrade(&compiled)));
            compiled
        }
    };
    route.notes = definition
        .diagnostics()
        .iter()
        .map(|note| format!("`openapi` {shown}: {note}"))
        .collect();
    route.policy.context = Some(mxwaf_engine::ContextPolicy {
        definition,
        mode,
        unknown_parameters: route.unknown_parameters,
    });
    Ok(())
}

/// A definition that cannot be had costs this route its context layer and
/// nothing else, unless the route says otherwise: one bad file must not stop
/// a whole configuration, every other route with it.
fn load_or_skip_context(route: &mut RoutePolicy) -> Result<(), String> {
    match load_context(route) {
        Err(error) if !route.openapi_required => {
            route.notes.push(format!(
                "{error}; the context layer is skipped on this route"
            ));
            route.policy.context_skipped = Some(ContextSkip::Unavailable);
            Ok(())
        }
        result => result,
    }
}

/// Reads the rule files the settings name and compiles them.
pub(crate) fn load(settings: Settings) -> Result<Loaded, Vec<String>> {
    let mut sources = Vec::new();
    let mut data = Vec::new();
    let mut errors = Vec::new();
    let mut from = CompiledFrom::new();
    for source in &settings.rules {
        match collect_entry(&source.path, &mut sources, &mut data) {
            Ok((digest, entry)) => {
                from.push((source.path.display().to_string(), entry, digest.clone()));
                if let Some(expected) = &source.sha256 {
                    if *expected != digest {
                        // Not the files the configuration was written for.
                        errors.push(format!(
                            "{}: SHA-256 is {digest}, the configuration expects {expected}",
                            source.path.display()
                        ));
                    }
                }
            }
            Err(error) => errors.push(error),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let (waf, reused) = compiled(&from, || {
        let source_files: Vec<SourceFile> = sources
            .iter()
            .map(|(name, text)| SourceFile { name, text })
            .collect();
        let data_files: Vec<DataFile> = data
            .iter()
            .map(|(name, content)| DataFile { name, content })
            .collect();
        RuleSet::compile(&source_files, &data_files)
            .map(Waf::new)
            .map_err(|errors| errors.iter().map(ToString::to_string).collect())
    })?;
    let rules = waf.rules();
    // A policy variable that a rule overwrites on every request never takes
    // effect; the engine says so on each request, and here it is known once.
    // Checked for the route policy given here; one that arrives with a
    // route is checked by the engine on each of its requests.
    let fixed = settings
        .default_route
        .as_ref()
        .map_or_else(Vec::new, |route| {
            rules.unconditional_variables(&route.policy.excluded_rules)
        });
    let overwritten: Vec<String> = settings
        .default_route
        .iter()
        .flat_map(|route| route.policy.variables.iter())
        .filter_map(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            fixed
                .iter()
                .find(|(set, _)| *set == lower)
                .map(|(_, rule)| format!("`variable {name}` has no effect: rule {rule} sets it"))
        })
        .collect();
    if !overwritten.is_empty() {
        return Err(overwritten);
    }
    // A destination that cannot be opened is an error now, not silence later.
    let events = match &settings.event_log {
        Some(target) => {
            let mut sink =
                crate::events::Sink::open(target, settings.event_detail).map_err(|e| vec![e])?;
            sink.clean = settings.event_clean;
            Some(sink)
        }
        None => None,
    };
    let traffic = match &settings.traffic {
        Some(chosen) => {
            let (key, random_key) = match chosen.key {
                Some(key) => (key, false),
                None => (
                    crate::traffic::random_bytes::<16>().ok_or_else(|| {
                        vec!["`traffic_stats on` without `traffic_hash_key`: no system randomness to draw a key with".to_string()]
                    })?,
                    true,
                ),
            };
            // A sender of its own to the same destination: summaries never
            // share a lock with the workers' events.
            let sink = match &settings.event_log {
                Some(target) => Some(
                    crate::events::Sink::open(target, crate::events::Detail::Ids)
                        .map_err(|e| vec![e])?,
                ),
                None => None,
            };
            Some(Arc::new(crate::traffic::Traffic {
                key: crate::traffic::siphash::Key::from_bytes(key),
                random_key,
                routes_max: chosen.routes_max,
                part_bytes: chosen.part_bytes,
                sink,
            }))
        }
        None => None,
    };
    let challenge = match &settings.challenge {
        Some((file, lifetime)) => {
            Some(crate::challenge::Keyring::open(file, *lifetime).map_err(|e| vec![e])?)
        }
        None => None,
    };
    let report = rules.report();
    let unsupported = report
        .unsupported
        .iter()
        .map(|rule| {
            format!(
                "{}:{}: rule {} will not run: {}",
                rule.file,
                rule.line,
                rule.id,
                rule.reasons.join("; ")
            )
        })
        .collect();
    let ignored = report
        .ignored
        .iter()
        .map(|directive| {
            format!(
                "{}:{}: {} has no effect: {}",
                directive.file, directive.line, directive.name, directive.reason
            )
        })
        .collect();
    let executable = rules.executable_rules().len();
    // Taken before releasing, so that the tables this configuration uses
    // are among those released in.
    let behavior_tables = (
        tracker(settings.behavior, true),
        tracker(settings.behavior, false),
        rate_table(settings.rate_max_entries, true),
        rate_table(settings.rate_max_entries, false),
    );
    // Last, after every refusal of the module's own (the counters are
    // defined before loading). Envoy may still reject the configuration
    // afterwards, a listener update for one, and the releases then stand
    // all the same: they lift bans, which a resend would lift too.
    let released = release_and_tell(&settings.releases, events.as_ref());
    count_later(
        Later::Behavior,
        crate::filter::BEHAVIOR_RELEASE_FUTURE,
        settings.skipped.len() as u64,
    );
    Ok(Loaded {
        shared: Shared {
            waf,
            events,
            response_body_types: settings.response_body_types,
            signal_log: settings.signal_log,
            default_route: settings.default_route.map(Arc::new),
            tracker: behavior_tables.0,
            observing_tracker: behavior_tables.1,
            rates: behavior_tables.2,
            observing_rates: behavior_tables.3,
            challenge,
            block_page: crate::block_page::BlockPage::new(&settings.block_page),
            buffered: global_buffered(),
            last_siege: global_last_siege(),
            max_buffered_bytes: settings.max_buffered_bytes,
            traffic,
        },
        executable,
        unsupported,
        ignored,
        reused,
        skipped: settings.skipped,
        released,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mxwaf_engine::behavior::Scope;

    fn global(text: &str) -> Result<Settings, Vec<String>> {
        parse(text.as_bytes())
    }

    fn route(text: &str) -> Result<RoutePolicy, Vec<String>> {
        parse_route(text.as_bytes())
    }

    #[test]
    fn a_route_names_who_decides_a_category() {
        // Unnamed categories are the rules', as before there was a setting.
        let policy = route("version 1\nmode block\n").expect("valid");
        assert!(policy.policy.semantic_categories.is_empty());
        let policy = route(
            "version 1\nmode block\nsource sqli semantic\nsource xss rules\nsource path-traversal semantic\n",
        )
        .expect("valid");
        assert_eq!(
            policy.policy.semantic_categories,
            [Category::Sqli, Category::PathTraversal]
        );
        for text in [
            "version 1\nmode block\nsource sqli\n",
            "version 1\nmode block\nsource SQLI semantic\n",
            "version 1\nmode block\nsource sqli Semantic\n",
            "version 1\nmode block\nsource sqli both\n",
            "version 1\nmode block\nsource rce semantic\n",
            // Named twice, whatever the two say.
            "version 1\nmode block\nsource sqli semantic\nsource sqli rules\n",
            "version 1\nmode block\nsource sqli rules\nsource sqli rules\n",
            // Its rules would stop with nothing in their place.
            "version 1\nmode block\nsource ssrf semantic\n",
            "version 1\nmode block\nsource php-java semantic\n",
        ] {
            assert!(route(text).is_err(), "accepted: {text:?}");
        }
        // Nothing is inspected on a route that is off, so nothing is decided.
        assert!(route("version 1\nmode off\nsource sqli semantic\n").is_err());
    }

    // Round 4 H-A: a route's configuration holds its room, the same room
    // read after read, so that rooms of routes in use are never given back.
    #[test]
    fn a_route_holds_its_room() {
        let text =
            "version 1\nmode block\nroute_namespace t-cfg\nroute_name held\nwaiting_room 10 300\n";
        let first = route(text).expect("valid");
        let second = route(text).expect("valid");
        let (a, b) = (
            first.room.as_ref().expect("a room").get(0).expect("held"),
            second.room.as_ref().expect("a room").get(0).expect("held"),
        );
        assert!(std::sync::Arc::ptr_eq(&a, &b));
        // Each configuration and the table hold it (and the two here).
        assert!(std::sync::Arc::strong_count(&a) >= 5);
        assert!(
            route("version 1\nmode block\nroute_namespace t-cfg\nroute_name none\n")
                .expect("valid")
                .room
                .is_none()
        );
        // Round 5 L-2: without the route's names there is no room to hold,
        // nor on the filter's default route.
        let errors =
            global("version 1\nmode block\nrules /etc/mxwaf/setup.conf\nwaiting_room 10 300\n")
                .expect_err("refused");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("`waiting_room` is for a route's own")),
            "{errors:?}"
        );
        let errors = route("version 1\nmode block\nwaiting_room 10 300\n").expect_err("refused");
        assert!(
            errors.iter().any(|e| e.contains("`waiting_room` needs")),
            "{errors:?}"
        );
    }

    #[test]
    fn reads_the_filter_configuration() {
        let settings = global(
            "version 1\n\
             # comment\n\
             rules /etc/mxwaf/setup.conf\n\
             rules /etc/mxwaf/rules\n\
             response_body_type Application/JSON\n\
             signal_log full\n",
        )
        .expect("valid");
        assert_eq!(settings.rules.len(), 2);
        assert_eq!(settings.response_body_types, ["application/json"]);
        assert_eq!(settings.signal_log, SignalLog::Full);
        // No route settings: a route without its own configuration is refused.
        assert!(settings.default_route.is_none());
        // Statistics are off unless asked for.
        assert!(settings.traffic.is_none());
    }

    /// What the control plane writes (`controlplane/dataplane`, tested to
    /// write exactly this) is what this module reads.
    #[test]
    fn reads_the_control_planes_traffic_lines() {
        let text = include_str!("../../../controlplane/traffic/testdata/controlplane-global.conf");
        let traffic = global(text)
            .expect("the control plane's lines")
            .traffic
            .expect("on");
        assert_eq!(
            traffic,
            TrafficSettings {
                routes_max: 256,
                part_bytes: 60_000,
                key: Some(*b"0123456789abcdef"),
            }
        );
    }

    #[test]
    fn reads_the_traffic_settings() {
        let base = "version 1\nrules /etc/mxwaf/rules\n";
        let on = global(&format!("{base}traffic_stats on\n"))
            .expect("valid")
            .traffic
            .expect("on");
        assert_eq!(
            on,
            TrafficSettings {
                routes_max: 256,
                part_bytes: 60_000,
                key: None,
            }
        );
        let set = global(&format!(
            "{base}traffic_stats on\ntraffic_routes_max 64\ntraffic_part_bytes 2048\n\
             traffic_hash_key 000102030405060708090a0b0c0d0e0f\n"
        ))
        .expect("valid")
        .traffic
        .expect("on");
        assert_eq!(set.routes_max, 64);
        assert_eq!(set.part_bytes, 2048);
        assert_eq!(
            set.key,
            Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        );
        assert!(global(&format!("{base}traffic_stats off\n"))
            .expect("valid")
            .traffic
            .is_none());
        for bad in [
            "traffic_stats yes\n",
            "traffic_stats on\ntraffic_routes_max 0\n",
            "traffic_stats on\ntraffic_routes_max 4097\n",
            "traffic_stats on\ntraffic_part_bytes 1023\n",
            "traffic_stats on\ntraffic_part_bytes 65508\n",
            "traffic_stats on\ntraffic_hash_key 000102030405060708090A0B0C0D0E0F\n",
            "traffic_stats on\ntraffic_hash_key 0001\n",
            "traffic_stats on\ntraffic_stats on\n",
            // Settings for statistics that are off.
            "traffic_routes_max 64\n",
            "traffic_stats off\ntraffic_hash_key 000102030405060708090a0b0c0d0e0f\n",
        ] {
            assert!(
                global(&format!("{base}{bad}")).is_err(),
                "accepted: {bad:?}"
            );
        }
        // A key never appears in an error.
        let errors = global(&format!(
            "{base}traffic_stats on\ntraffic_hash_key s3cr3t-value\n"
        ))
        .expect_err("refused");
        assert!(
            errors.iter().all(|error| !error.contains("s3cr3t")),
            "{errors:?}"
        );
        // Not for a route's own configuration.
        assert!(route("version 1\nmode block\ntraffic_stats on\n").is_err());
    }

    #[test]
    fn route_settings_in_the_filter_configuration_are_the_default_route() {
        let settings =
            global("version 1\nrules /r\nmode block\ninspect_body_bytes 4096\n").expect("valid");
        let default = settings.default_route.expect("a default route");
        assert_eq!(default.policy.mode, Mode::Block);
        assert_eq!(default.inspect_body_bytes, 4096);
        // Not given: the engine's default, which only records.
        assert_eq!(default.policy.semantic, Semantic::Record);
    }

    #[test]
    fn reads_a_route_configuration() {
        let policy = route(
            "version 1\n\
             config_version 3f2a9c0d1e4b5a67\n\
             mode block\n\
             truncated_body inspect_prefix\n\
             unparsed_body record\n\
             variable blocking_paranoia_level 2\n\
             variable inbound_anomaly_score_threshold 5\n\
             exclude_rules 920100-920100\n\
             exclude_rules 942100-942101\n\
             exclude_target 942100 ARGS:q\n\
             exclude_target 932100-932130 REQUEST_COOKIES:prefs\n\
             exclude_semantic sqli ARGS:q\n\
             exclude_semantic command-injection REQUEST_COOKIES:prefs\n\
             inspect_body_bytes 131072\n\
             max_body_bytes 10485760\n\
             max_inspect_ms 2500\n\
             inspect_response_bytes 0\n\
             max_arguments 50\n\
             on_engine_error deny\n\
             semantic combine\n\
             grpc_body headers_only\n",
        )
        .expect("valid");
        assert!(policy.inspect);
        assert_eq!(policy.policy.semantic, Semantic::Combine);
        assert!(policy.grpc_headers_only);
        assert_eq!(policy.config_version, "3f2a9c0d1e4b5a67");
        assert_eq!(policy.policy.mode, Mode::Block);
        assert_eq!(policy.max_inspect, std::time::Duration::from_millis(2500));
        assert_eq!(policy.policy.truncated_body, TruncatedBody::InspectPrefix);
        assert_eq!(policy.policy.unparsed_body, UnparsedBody::Record);
        assert_eq!(policy.policy.variables.len(), 2);
        assert_eq!(
            policy.policy.excluded_rules,
            [(920100, 920100), (942100, 942101)]
        );
        let targets: Vec<(u64, u64, &str, &str)> = policy
            .policy
            .excluded_targets
            .iter()
            .map(|t| (t.first, t.last, t.collection.as_str(), t.name.as_str()))
            .collect();
        assert_eq!(
            targets,
            [
                (942100, 942100, "ARGS", "q"),
                (932100, 932130, "REQUEST_COOKIES", "prefs")
            ]
        );
        let semantic: Vec<(Kind, &str, &str)> = policy
            .policy
            .semantic_exclusions
            .iter()
            .map(|e| (e.kind, e.collection.as_str(), e.name.as_str()))
            .collect();
        assert_eq!(
            semantic,
            [
                (Kind::Sqli, "ARGS", "q"),
                (Kind::CommandInjection, "REQUEST_COOKIES", "prefs")
            ]
        );
        assert_eq!(policy.inspect_body_bytes, 131072);
        assert_eq!(policy.max_body_bytes, Some(10485760));
        assert_eq!(policy.policy.max_arguments, 50);
        assert_eq!(policy.on_engine_error, OnEngineError::Deny);
    }

    #[test]
    fn reads_the_behavior_settings() {
        use mxwaf_engine::behavior::{Act, Threshold};
        let parsed = route(
            "version 1\nmode block\nbehavior on\nbehavior_score 50 ban 600\n\
             behavior_scan 20 record\nbehavior_exempt 198.51.100.0/24\nbehavior_exempt 2001:db8::/32\n",
        )
        .expect("valid");
        assert!(parsed.behavior_on);
        assert_eq!(
            parsed.behavior.score,
            Some(Threshold {
                limit: 50,
                act: Act::Ban(std::time::Duration::from_secs(600))
            })
        );
        assert_eq!(
            parsed.behavior.scan,
            Some(Threshold {
                limit: 20,
                act: Act::Record
            })
        );
        assert_eq!(parsed.behavior.exempt.len(), 2);
        let responses = route(
            "version 1\nmode block\nbehavior on\nbehavior_enumeration 100 record\n\
             behavior_login POST /login 401,403 10 ban 600\n",
        )
        .expect("valid");
        let login = responses.behavior.login.expect("login");
        assert_eq!(
            (login.method.as_str(), login.path.as_str()),
            ("POST", "/login")
        );
        assert_eq!(login.statuses, [401, 403]);
        assert_eq!(login.threshold.limit, 10);
        assert!(responses.behavior.enumeration.is_some());
        assert!(!route("version 1\nmode block\n").expect("valid").behavior_on);
        for text in [
            "version 1\nmode block\nbehavior on\n",
            "version 1\nmode block\nbehavior_score 5 record\n",
            "version 1\nmode block\nbehavior off\nbehavior_exempt 198.51.100.0/24\n",
            "version 1\nmode block\nbehavior yes\nbehavior_score 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 0 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 ban\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 ban 0\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 ban 86401\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 block\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 record x\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 record\nbehavior_score 6 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_score 5 record\nbehavior_exempt 198.51.100.1/24\n",
            "version 1\nmode off\nbehavior on\nbehavior_score 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_scan 33 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login post /login 401 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST login 401 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login?x 401 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login 4o1 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login 700 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login 200 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login#x 401 5 record\n",
            "version 1\nmode block\nbehavior on\nbehavior_login POST /login 401 5\n",
            "version 1\nmode block\nbehavior on\nbehavior_enumeration 0 record\n",
            "version 1\nmode block\nbehavior_enumeration 5 record\n",
        ] {
            assert!(route(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn a_route_scope_is_named_after_its_route_or_refused() {
        let head = "version 1\nmode block\nbehavior on\nbehavior_score 5 ban 60\n";
        let named = "route_namespace shop\nroute_name web\n";
        // Without the directive, and with `gateway`: the gateway's, as before.
        for extra in ["", "behavior_scope gateway\n"] {
            let parsed = route(&format!("{head}{named}{extra}")).expect("valid");
            assert_eq!(parsed.behavior.scope, Scope::Gateway, "{extra:?}");
        }
        let parsed = route(&format!("{head}{named}behavior_scope route\n")).expect("valid");
        assert_eq!(parsed.behavior.scope, Scope::of_route("shop/web"));
        // Never the gateway's in its place.
        for unnamed in [
            format!("{head}behavior_scope route\n"),
            format!("{head}route_name web\nbehavior_scope route\n"),
            format!("{head}route_namespace shop\nbehavior_scope route\n"),
        ] {
            let errors = route(&unnamed).expect_err("refused");
            assert!(
                errors
                    .iter()
                    .any(|e| e.contains("`behavior_scope route` needs")),
                "{errors:?}"
            );
        }
        for bad in [
            format!("{head}{named}behavior_scope tenant\n"),
            format!("{head}{named}behavior_scope route\nbehavior_scope gateway\n"),
            format!("version 1\nmode block\n{named}behavior_scope route\n"),
            format!("version 1\nmode off\n{named}behavior_scope route\n"),
        ] {
            assert!(route(&bad).is_err(), "accepted: {bad:?}");
        }
        // The filter's own default route has no names to scope by.
        let rules = "version 1\nrules /dev/null\n";
        let head = head.trim_start_matches("version 1\n");
        let errors = global(&format!("{rules}{head}behavior_scope route\n")).expect_err("refused");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("`behavior_scope route` is for a route's own")),
            "{errors:?}"
        );
        let parsed = global(&format!("{rules}{head}behavior_scope gateway\n")).expect("valid");
        assert_eq!(
            parsed
                .default_route
                .expect("a default route")
                .behavior
                .scope,
            Scope::Gateway
        );
    }

    #[test]
    fn reads_rate_rules() {
        use behavior::rate::{normalise, PathMatch, Per, RateAct};
        let bare = "version 1\nmode block\nbehavior on\n";
        let head = "version 1\nmode block\nbehavior on\nroute_namespace shop\nroute_name web\n";
        let parsed = route(&format!(
            "{head}\
             behavior_rate api-burst address prefix /API/ * 300 10 limit\n\
             behavior_rate login-slow network exact /login POST,PUT,POST 30 60 ban 600\n\
             behavior_rate c1 address prefix / GET 1000000 3600 challenge\n\
             behavior_rate r address prefix / * 1 1 record\n"
        ))
        .expect("valid");
        let rules = &parsed.behavior.rate;
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].name, "api-burst");
        assert_eq!(rules[0].per, Per::Address);
        assert_eq!(rules[0].matching, PathMatch::Prefix);
        // Normalised as request paths are.
        assert_eq!(rules[0].path, normalise(b"/api/"));
        assert_eq!(rules[0].methods, None);
        assert_eq!((rules[0].threshold, rules[0].window_seconds), (300, 10));
        assert_eq!(rules[0].act, RateAct::Limit);
        assert_eq!(rules[1].per, Per::Network);
        assert_eq!(rules[1].matching, PathMatch::Exact);
        assert_eq!(
            rules[1].methods,
            Some(vec![b"POST".to_vec(), b"PUT".to_vec()])
        );
        assert_eq!(
            rules[1].act,
            RateAct::Ban(std::time::Duration::from_secs(600))
        );
        assert_eq!(rules[2].act, RateAct::Challenge);
        assert_eq!(rules[3].act, RateAct::Record);
        // Named after the route, whatever order the lines came in.
        assert_eq!(
            rules[0].identity,
            behavior::rate::Rule::identity_of("shop", "web", "api-burst", Per::Address)
        );
        assert!(asks_for_challenge(&parsed.behavior));
        // A route's rules are named after it: one without both names would
        // share counts with another, and is refused.
        let rule = "behavior_rate same address prefix / * 1 1 record\n";
        for unnamed in [
            format!("{bare}{rule}"),
            format!("{bare}route_name web\n{rule}"),
            format!("{bare}route_namespace shop\n{rule}"),
        ] {
            let error = route(&unnamed).expect_err("refused");
            assert!(
                error.iter().any(|e| e.contains("route_namespace")),
                "{error:?}"
            );
        }
        // Another route of the same rule name counts apart.
        let other = route(&format!(
            "{bare}route_namespace shop\nroute_name api\n{rule}"
        ))
        .expect("valid");
        assert_ne!(
            other.behavior.rate[0].identity,
            route(&format!("{head}{rule}"))
                .expect("valid")
                .behavior
                .rate[0]
                .identity
        );
        // Rate rules alone make the behaviour layer count something.
        assert!(route(&format!(
            "{head}behavior_rate a address prefix / * 1 1 record\n"
        ))
        .is_ok());
        let sixteen: String = (0..16)
            .map(|n| format!("behavior_rate r{n} address prefix / * 1 1 record\n"))
            .collect();
        assert!(route(&format!("{head}{sixteen}")).is_ok());
        let long_path = format!("/{}", "a".repeat(1023));
        assert!(route(&format!(
            "{head}behavior_rate a address prefix {long_path} * 1 1 record\n"
        ))
        .is_ok());
        let too_long = format!("/{}", "a".repeat(1024));
        let long_name = "a".repeat(64);
        let bad = [
            format!("{head}{sixteen}behavior_rate r16 address prefix / * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 record\nbehavior_rate a network prefix /x * 1 1 record\n"),
            format!("{head}behavior_rate {long_name} address prefix / * 1 1 record\n"),
            format!("{head}behavior_rate Api address prefix / * 1 1 record\n"),
            format!("{head}behavior_rate a_b address prefix / * 1 1 record\n"),
            format!("{head}behavior_rate a host prefix / * 1 1 record\n"),
            format!("{head}behavior_rate a address regex / * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix api * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a?b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a#b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix {too_long} * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / get 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / GET, 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / GET,,POST 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / ABCDEFGHIJKLMNOPQ 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / ** 1 1 record\n"),
            format!("{head}behavior_rate a address prefix / * 0 1 record\n"),
            format!("{head}behavior_rate a address prefix / * 1000001 1 record\n"),
            format!("{head}behavior_rate a address prefix / * +5 1 record\n"),
            format!("{head}behavior_rate a address prefix / * 1 0 record\n"),
            format!("{head}behavior_rate a address prefix / * 1 3601 record\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 block\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 record 60\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 limit 60\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 ban\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 ban 0\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 ban 86401\n"),
            format!("{head}behavior_rate a address prefix / * 1 1 ban 60 x\n"),
            format!("{head}behavior_rate a address prefix / * 1 1\n"),
            format!("{head}behavior_rate a address prefix /a;b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a/../b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a/./b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a/.. * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /%61 * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a% * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a\\b * 1 1 record\n"),
            format!("{head}behavior_rate a address prefix /a//b * 1 1 record\n"),
            "version 1\nmode block\nbehavior_rate a address prefix / * 1 1 record\n".to_string(),
        ];
        for text in &bad {
            assert!(route(text).is_err(), "accepted: {text:?}");
        }
        let error = route(&bad[1]).expect_err("refused");
        assert!(error.iter().any(|e| e.contains("used twice")), "{error:?}");
        // Filter-wide size.
        let text = |extra: &str| format!("version 1\nrules /r\n{extra}");
        assert_eq!(global(&text("")).expect("valid").rate_max_entries, 200_000);
        assert_eq!(
            global(&text("behavior_rate_max_entries 64\n"))
                .expect("valid")
                .rate_max_entries,
            64
        );
        for bad in [
            "behavior_rate_max_entries 0\n",
            "behavior_rate_max_entries 10000001\n",
            "behavior_rate_max_entries x\n",
        ] {
            assert!(global(&text(bad)).is_err(), "accepted: {bad:?}");
        }
        // A challenge rule in the filter's own default route needs keys.
        assert!(global(&text(
            "mode block\nbehavior on\nbehavior_rate a address prefix / * 1 1 challenge\n"
        ))
        .is_err());
        // The filter's default route has no names: its counts are named by
        // its own rate rules, so that the same rules keep them on a reload.
        let identity = |rules: &str| {
            global(&text(&format!("mode block\nbehavior on\n{rules}")))
                .expect("valid")
                .default_route
                .expect("a default route")
                .behavior
                .rate[0]
                .identity
        };
        let rules = "behavior_rate a address prefix / * 5 10 limit\n";
        assert_eq!(identity(rules), identity(rules));
        assert_ne!(
            identity(rules),
            identity("behavior_rate a address prefix / * 6 10 limit\n")
        );
        assert_ne!(
            identity(rules),
            behavior::rate::Rule::identity_of("", "", "a", behavior::rate::Per::Address)
        );
        // One rate table per size and side, kept while it is held.
        let first = rate_table(4242, true);
        assert!(Arc::ptr_eq(&first, &rate_table(4242, true)));
        assert!(!Arc::ptr_eq(&first, &rate_table(4242, false)));
        assert!(!Arc::ptr_eq(&first, &rate_table(4243, true)));
    }

    #[test]
    fn reads_the_behavior_table_settings_and_shares_the_table() {
        let text = |extra: &str| format!("version 1\nrules /r\n{extra}");
        let settings = global(&text(
            "behavior_window 30\nbehavior_max_sources 500\nbehavior_max_bans 50\n",
        ))
        .expect("valid");
        assert_eq!(
            settings.behavior,
            TrackerSettings {
                window: std::time::Duration::from_secs(30),
                max_sources: 500,
                max_bans: 50
            }
        );
        for bad in [
            "behavior_window 0\n",
            "behavior_window 3601\n",
            "behavior_max_sources 0\n",
            "behavior_max_bans 10000001\n",
        ] {
            assert!(global(&text(bad)).is_err(), "accepted: {bad:?}");
        }
        // One table per settings, kept while any configuration holds it.
        let one = TrackerSettings {
            window: std::time::Duration::from_secs(17),
            ..TrackerSettings::default()
        };
        let first = tracker(one, true);
        assert!(Arc::ptr_eq(&first, &tracker(one, true)));
        assert!(!Arc::ptr_eq(&first, &tracker(one, false)));
        let other = tracker(TrackerSettings { max_bans: 7, ..one }, true);
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[test]
    fn reads_the_challenge_settings_and_refuses_a_key_file_it_cannot_use() {
        use crate::challenge::tests::{good_key_text, key_file};
        let rules = std::env::temp_dir().join(format!("mxwaf-rules-{}.conf", std::process::id()));
        std::fs::write(&rules, "SecRuleEngine On\n").expect("write");
        let text = |extra: &str| format!("version 1\nrules {}\n{extra}", rules.display());
        let file = key_file("config", &good_key_text());
        let named = format!("challenge_key_file {}\n", file.display());

        let settings = global(&text(&named)).expect("valid");
        assert_eq!(settings.challenge, Some((file.clone(), 3600)));
        let loaded = load(settings).expect("loads");
        assert_eq!(loaded.shared.challenge.expect("keys").max_lifetime(), 3600);
        let longer = global(&text(&format!("{named}challenge_max_lifetime 600\n"))).expect("valid");
        assert_eq!(longer.challenge, Some((file.clone(), 600)));
        assert!(global(&text("")).expect("valid").challenge.is_none());

        // At load time a bad key file refuses the whole configuration.
        std::fs::write(&file, "garbage\n").expect("write");
        assert!(load(global(&text(&named)).expect("valid")).is_err());
        std::fs::remove_file(&file).expect("remove");
        assert!(load(global(&text(&named)).expect("valid")).is_err());

        for bad in [
            "challenge_key_file relative/keys\n".to_string(),
            "challenge_max_lifetime 600\n".to_string(),
            format!("{named}challenge_max_lifetime 0\n"),
            format!("{named}challenge_max_lifetime 86401\n"),
            format!("{named}challenge_max_lifetime 1h\n"),
            format!("{named}{named}"),
            // A default route that can never carry out what it asks for.
            "mode block\nbehavior on\nbehavior_score 5 challenge\n".to_string(),
        ] {
            assert!(global(&text(&bad)).is_err(), "accepted: {bad:?}");
        }
        assert!(global(&text(&format!(
            "{named}mode block\nbehavior on\nbehavior_score 5 challenge\n"
        )))
        .is_ok());
        // These are the filter's, not a route's.
        assert!(route(&format!("version 1\nmode block\n{named}")).is_err());
        // The action itself, on each threshold.
        let parsed = route(
            "version 1\nmode block\nbehavior on\nbehavior_score 5 challenge\n\
             behavior_scan 5 challenge\nbehavior_enumeration 5 challenge\n\
             behavior_login POST /login 401 5 challenge\n",
        )
        .expect("valid");
        assert_eq!(
            parsed.behavior.score.expect("set").act,
            behavior::Act::Challenge
        );
        assert!(asks_for_challenge(&parsed.behavior));
        for bad in ["5 challenge 60", "challenge", "5 challenge x"] {
            let text = format!("version 1\nmode block\nbehavior on\nbehavior_score {bad}\n");
            assert!(route(&text).is_err(), "accepted: {bad:?}");
        }
        std::fs::remove_file(&rules).ok();
        std::fs::remove_dir_all(file.parent().expect("dir")).ok();
    }

    #[test]
    fn a_route_checks_against_its_interface_definition() {
        let dir = std::env::temp_dir().join(format!("mxwaf-openapi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let file = dir.join("api.json");
        let definition = br#"{"openapi": "3.0.3", "paths": {"/items": {"get": {
            "parameters": [{"name": "q", "in": "query", "schema": {"oneOf": []}}]}}}}"#;
        std::fs::write(&file, definition).expect("write");
        let digest = mxwaf_rules::sha256_hex(definition);
        let text = |extra: &str| {
            format!(
                "version 1\nmode block\ncontext block\nopenapi {}\n{extra}",
                file.display()
            )
        };
        let parsed = route(&text(&format!(
            "openapi_sha256 {digest}\nopenapi_base /api\nopenapi_unknown_parameters block\n"
        )))
        .expect("valid");
        let context = parsed.policy.context.as_ref().expect("compiled");
        assert_eq!(context.mode, mxwaf_engine::context::ContextMode::Block);
        assert_eq!(
            context.unknown_parameters,
            mxwaf_engine::context::Unknown::Block
        );
        // What is not checked is told, for the log.
        assert!(
            parsed.notes.iter().any(|note| note.contains("`oneOf`")),
            "{:?}",
            parsed.notes
        );
        // Two routes naming the same definition share one compilation.
        let again = route(&text("openapi_base /api\n")).expect("valid");
        assert!(Arc::ptr_eq(
            &context.definition,
            &again.policy.context.as_ref().expect("compiled").definition
        ));
        let wrong = "0".repeat(64);
        // One that cannot be had skips the layer on this route, and says so;
        // refused only where the route asks for that.
        let missing = "version 1\nmode block\ncontext block\nopenapi /nonexistent/mxwaf/api.json\n";
        for skipped in [
            text(&format!("openapi_sha256 {wrong}\n")),
            missing.to_string(),
        ] {
            let parsed = route(&skipped).expect("skipped, not refused");
            assert!(parsed.policy.context.is_none());
            assert_eq!(
                parsed.policy.context_skipped,
                Some(ContextSkip::Unavailable)
            );
            assert!(parsed.notes.iter().any(|note| note.contains("skipped")));
            assert!(route(&format!("{skipped}openapi_unavailable reject\n")).is_err());
        }
        for bad in [
            text("openapi_unavailable maybe\n"),
            text("openapi_base api\n"),
            text("openapi_unknown_parameters maybe\n"),
            "version 1\nmode block\ncontext block\n".to_string(),
            "version 1\nmode block\ncontext record\nopenapi relative/api.json\n".to_string(),
            format!("version 1\nmode block\nopenapi {}\n", file.display()),
            "version 1\nmode block\ncontext sometimes\n".to_string(),
        ] {
            assert!(route(&bad).is_err(), "accepted: {bad:?}");
        }
        std::fs::write(&file, b"{\"openapi\": \"2.0\"}").expect("write");
        assert!(route(&text(""))
            .expect("skipped")
            .policy
            .context_skipped
            .is_some());
        assert!(route(&text("openapi_unavailable reject\n")).is_err());
        // Not a regular file.
        let not_a_file = format!(
            "version 1\nmode block\ncontext block\nopenapi {}\n",
            dir.display()
        );
        assert!(route(&format!("{not_a_file}openapi_unavailable reject\n")).is_err());
        assert!(route("version 1\nmode block\n")
            .expect("valid")
            .policy
            .context
            .is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn route_defaults() {
        let policy = route("version 1\nmode observe\n").expect("valid");
        assert_eq!(policy.policy.mode, Mode::Observe);
        assert_eq!(policy.inspect_body_bytes, DEFAULT_INSPECT_BODY_BYTES);
        assert_eq!(policy.max_body_bytes, None);
        assert_eq!(policy.max_inspect, DEFAULT_MAX_INSPECT);
        assert_eq!(policy.on_engine_error, OnEngineError::Allow);
    }

    #[test]
    fn max_inspect_ms_sets_the_inspection_deadline_within_bounds() {
        let policy = route("version 1\nmode block\nmax_inspect_ms 250\n").expect("valid");
        assert_eq!(policy.max_inspect, std::time::Duration::from_millis(250));
        // Zero would mean "no time to inspect", and nothing may remove the
        // bound; both ends are refused.
        for bad in [
            "version 1\nmode block\nmax_inspect_ms 0\n",
            "version 1\nmode block\nmax_inspect_ms 60001\n",
        ] {
            assert!(route(bad).is_err(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn a_route_names_itself_and_says_why_it_is_off() {
        let named = route(
            "version 1\nmode off\nroute_namespace shop\nroute_name web\noff_reason no_policy\n",
        );
        let named = named.expect("accepted");
        assert_eq!(named.route_namespace, "shop");
        assert_eq!(named.route_name, "web");
        assert_eq!(named.off_reason, "no-route-policy");
        assert!(route("version 1\nmode off\noff_reason anything\n").is_err());
        assert!(route("version 1\nmode block\noff_reason no_policy\n").is_err());
        assert!(route("version 1\nmode off\nroute_name a\tb\n").is_err());
    }

    #[test]
    fn a_route_that_is_off_says_only_what_still_applies() {
        let off =
            route("version 1\nconfig_version a1\nmode off\nmax_body_bytes 100\n").expect("valid");
        assert!(!off.inspect);
        assert_eq!(off.max_body_bytes, Some(100));
        assert!(route("version 1\nmode off\ntruncated_body block\n").is_err());
        // A version alone in the filter's configuration makes no default policy.
        let settings = global("version 1\nrules /r\nconfig_version v7\n").expect("valid");
        assert!(settings.default_route.is_none());
        // Route settings there must say the mode too.
        assert!(global("version 1\nrules /r\ninspect_body_bytes 10\n").is_err());
    }

    #[test]
    fn rejects_what_it_does_not_understand() {
        for text in [
            "",
            "rules /r\n",
            "version 2\nmode block\n",
            "version 1\nmode blocking\n",
            "version 1\nmode block\nmode observe\n",
            "version 1\nmodes block\n",
            "version 1\nrules /r\n",
            "version 1\nsignal_log full\n",
            "version 1\n",
            "version 1\nconfig_version a1\n",
            "version 1\nmode block\nmax_arguments +5\n",
            "version 1\nmode block\ninspect_body_bytes 1k\n",
            "version 1\nmode block\ninspect_body_bytes 99999999999999999999999\n",
            "version 1\nmode block\ninspect_body_bytes 200\nmax_body_bytes 100\n",
            "version 1\nmode block\nvariable lonely\n",
            "version 1\nmode block\nexclude_rules 1-\n",
            "version 1\nmode block\nexclude_rules 5-3\n",
            "version 1\nmode block\nexclude_target 942100\n",
            "version 1\nmode block\nexclude_target ARGS:q\n",
            "version 1\nmode block\nexclude_target 942100 ARGS\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:/^q/\n",
            "version 1\nmode block\nexclude_target 942100 TX:score\n",
            "version 1\nmode block\nexclude_target 942100 args:q\n",
            "version 1\nmode block\nexclude_target 942100 REQUEST_BODY:q\n",
            "version 1\nmode block\nexclude_target 9-3 ARGS:q\n",
            "version 1\nmode block\nexclude_target x ARGS:q\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:/^q\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:q # note\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:json\n",
            "version 1\nmode block\nexclude_target 942100 ARGS_NAMES:JSON\n",
            "version 1\nmode block\nexclude_target 942100 ARGS:a<b\n",
            "version 1\nmode block\nexclude_semantic sqli\n",
            "version 1\nmode block\nexclude_semantic SQLI ARGS:q\n",
            "version 1\nmode block\nexclude_semantic rce ARGS:q\n",
            "version 1\nmode block\nexclude_semantic sqli REQUEST_HEADERS:x\n",
            "version 1\nmode block\nexclude_semantic sqli ARGS:json\n",
            "version 1\nmode block\nexclude_semantic sqli ARGS\n",
            "version 1\nmode block\nvariable tx.name 1\n",
            "version 1\nmode block\nvariable blocking_paranoia_level 0\n",
            "version 1\nmode block\nvariable a 1\nvariable A 2\n",
            "version 1\nmode block\non_engine_error maybe\n",
            "version 1\nmode block\nconfig_version has\u{7f}control\n",
            "version 1\nmode block\u{e9}\n",
        ] {
            assert!(route(text).is_err(), "accepted: {text:?}");
        }
        assert!(route(&format!("version 1\n{}", "#".repeat(MAX_CONFIG_BYTES))).is_err());
        for text in [
            "",
            "rules /r\n",
            "version 1\nmode block\n",
            "version 1\nrules /r\nsignal_log everything\n",
            "version 1\nrules /r\nrules\n",
        ] {
            assert!(global(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn reads_the_block_page_settings() {
        let defaults = global("version 1\nrules /r\n").expect("valid").block_page;
        assert_eq!(defaults, crate::block_page::Settings::default());
        assert_eq!(defaults.title, "请求已被拦截 · Request blocked");
        assert!(defaults.brand.is_empty() && defaults.brand_line);
        assert_eq!(defaults.color, "#165DFF");
        let settings = global(
            "version 1\nrules /r\n\
             block_page_title 访问被拒绝 · Access denied\n\
             block_page_message 第一行\\n第二行 \\\\ end\n\
             block_page_brand 示例商城\n\
             block_page_brand_line off\n\
             block_page_color #00a870\n",
        )
        .expect("valid")
        .block_page;
        assert_eq!(settings.title, "访问被拒绝 · Access denied");
        assert_eq!(settings.message, "第一行\n第二行 \\ end");
        assert_eq!(settings.brand, "示例商城");
        assert!(!settings.brand_line);
        assert_eq!(settings.color, "#00a870");
        let at_most = |name: &str, most: usize| {
            let fits = format!("version 1\nrules /r\n{name} {}\n", "拦".repeat(most));
            assert!(global(&fits).is_ok(), "{name}");
            let over = format!("version 1\nrules /r\n{name} {}\n", "拦".repeat(most + 1));
            let errors = global(&over).expect_err("too long");
            assert!(
                errors[0].contains(&format!("at most {most} characters")),
                "{errors:?}"
            );
        };
        at_most("block_page_title", 80);
        at_most("block_page_message", 400);
        at_most("block_page_brand", 80);
        for (line, said) in [
            ("block_page_color red", "six hex digits"),
            ("block_page_color #12345", "six hex digits"),
            ("block_page_color #1234567", "six hex digits"),
            ("block_page_brand_line yes", "`on` or `off`"),
            ("block_page_message a\\tb", "a backslash is"),
            ("block_page_title a\tb", "control"),
            ("block_page_title a\u{85}b", "control"),
            ("block_page_brand a\u{202e}b", "bidirectional"),
            ("block_page_title", "has no value"),
            ("block_page_title a\nblock_page_title b", "more than once"),
            // Text other than ASCII only where it is shown.
            ("mode block\u{e9}", "outside printable ASCII"),
            ("event_log /tmp/\u{e9}", "outside printable ASCII"),
        ] {
            let errors = global(&format!("version 1\nrules /r\n{line}\n")).expect_err(line);
            assert!(
                errors.iter().any(|e| e.contains(said)),
                "{line}: {errors:?}"
            );
        }
        // Not a route's to set.
        let errors = route("version 1\nmode block\nblock_page_title x\n").expect_err("global");
        assert!(errors[0].contains("does not belong"), "{errors:?}");
        let errors = route("version 1\nmode block\nblock_page_title 拦截\n").expect_err("global");
        assert!(errors[0].contains("outside printable ASCII"), "{errors:?}");
        assert!(parse(b"version 1\nrules /r\nblock_page_title \xff\n").is_err());
        // Blanks other than ASCII ones are kept, or refused, never trimmed.
        let kept =
            global("version 1\nrules /r\nblock_page_title \u{3000}\u{a0}拦截\u{a0}\u{3000}\n")
                .expect("valid")
                .block_page;
        assert_eq!(kept.title, "\u{3000}\u{a0}拦截\u{a0}\u{3000}");
        for title in ["\u{85}拦截", "拦截\u{85}"] {
            let errors = global(&format!("version 1\nrules /r\nblock_page_title {title}\n"))
                .expect_err(title);
            assert!(errors[0].contains("control"), "{errors:?}");
        }
        assert!(global("version 1\nrules /r\n# 注释\n").is_err());
        // What does not parse is not echoed raw.
        let errors = global("\u{202e}\u{2028}\u{85}version 1\n").expect_err("no version");
        assert!(
            errors[0].contains("\\u{202e}\\u{2028}\\u{85}"),
            "{errors:?}"
        );
        assert!(!errors[0].contains('\u{202e}') && !errors[0].contains('\u{85}'));
    }

    #[test]
    fn a_policy_variable_the_rules_overwrite_fails_the_load() {
        let dir = std::env::temp_dir().join(format!("mxwaf-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let rules = dir.join("rules.conf");
        std::fs::write(
            &rules,
            "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.level=1\"\n",
        )
        .expect("write rules");
        let text = |extra: &str| {
            format!(
                "version 1\nrules {}\nmode block\nvariable level 2\n{extra}",
                rules.display()
            )
        };
        let refused = load(global(&text("")).expect("valid"))
            .err()
            .unwrap_or_default();
        assert!(
            refused.iter().any(|e| e.contains("rule 1 sets it")),
            "{refused:?}"
        );
        // Excluding the rule that overwrites it makes the variable count.
        assert!(load(global(&text("exclude_rules 1\n")).expect("valid")).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn configurations_with_the_same_rule_files_share_one_rule_set() {
        let dir = std::env::temp_dir().join(format!("mxwaf-shared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let rules = dir.join("rules.conf");
        let write = |text: &str| std::fs::write(&rules, text).expect("write rules");
        write("SecRule ARGS \"@rx a\" \"id:1,phase:2,deny\"\n");
        // The rest of the text may differ: only the rules are shared.
        let text = |extra: &str| format!("version 1\nrules {}\n{extra}", rules.display());
        let first = load(global(&text("")).expect("valid")).expect("loads");
        let second = load(global(&text("signal_log full\n")).expect("valid")).expect("loads");
        assert!(!first.reused);
        assert!(second.reused);
        assert!(Arc::ptr_eq(&first.shared.waf, &second.shared.waf));

        // The same text over changed files is compiled anew.
        write("SecRule ARGS \"@rx b\" \"id:2,phase:2,deny\"\n");
        let changed = load(global(&text("")).expect("valid")).expect("loads");
        assert!(!changed.reused);
        assert!(!Arc::ptr_eq(&first.shared.waf, &changed.shared.waf));
        assert!(changed
            .shared
            .waf
            .rules()
            .inventory()
            .iter()
            .all(|rule| rule.id == 2));

        // Once nothing holds a rule set, it is gone, not kept for later.
        let weak = Arc::downgrade(&changed.shared.waf);
        drop(changed);
        assert!(weak.upgrade().is_none());
        write("SecRule ARGS \"@rx b\" \"id:2,phase:2,deny\"\n");
        assert!(
            !load(global(&text("")).expect("valid"))
                .expect("loads")
                .reused
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn only_the_same_entries_in_the_same_order_share_a_rule_set() {
        let dir = std::env::temp_dir().join(format!("mxwaf-entries-{}", std::process::id()));
        let rules = dir.join("rules");
        std::fs::create_dir_all(&rules).expect("temporary directory");
        std::fs::write(
            rules.join("a.conf"),
            "SecRule ARGS \"@rx a\" \"id:1,phase:2,deny\"\n",
        )
        .expect("write");
        let one = dir.join("one.conf");
        let two = dir.join("two.conf");
        for file in [&one, &two] {
            std::fs::write(file, "SecRule ARGS \"@rx b\" \"id:2,phase:2,deny\"\n").expect("write");
        }
        let load_paths = |paths: &[&std::path::Path]| {
            let lines: String = paths
                .iter()
                .map(|path| format!("rules {}\n", path.display()))
                .collect();
            load(global(&format!("version 1\n{lines}")).expect("valid")).expect("loads")
        };
        // A directory is shared like a file.
        let first = load_paths(&[&rules, &one]);
        let again = load_paths(&[&rules, &one]);
        assert!(again.reused);
        assert!(Arc::ptr_eq(&first.shared.waf, &again.shared.waf));
        // Another order, or the same content under another path, is not.
        assert!(!load_paths(&[&one, &rules]).reused);
        assert!(!load_paths(&[&rules, &two]).reused);

        // A file whose bytes are the directory's listing has the directory's
        // digest; it is still not the directory.
        let listing = dir.join("listing");
        let mut sources = Vec::new();
        let mut files = Vec::new();
        let digest = collect(&rules, &mut sources, &mut files).expect("loads");
        let line = format!("a.conf\0{}\n", {
            use sha2::{Digest, Sha256};
            hex(Sha256::digest(std::fs::read(rules.join("a.conf")).expect("read")).as_slice())
        });
        std::fs::write(&listing, line).expect("write");
        assert_eq!(
            collect(&listing, &mut sources, &mut files).expect("reads"),
            digest
        );
        let held = load_paths(&[&rules]);
        std::fs::remove_dir_all(&rules).expect("remove");
        std::fs::rename(&listing, &rules).expect("swap");
        // Compiled as the file it now is, which is not a rule file.
        let swapped =
            load(global(&format!("version 1\nrules {}\n", rules.display())).expect("valid"));
        assert!(swapped.is_err());
        drop(held);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_rule_set_that_does_not_compile_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("mxwaf-broken-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let rules = dir.join("rules.conf");
        std::fs::write(&rules, "SecRule ARGS\n").expect("write");
        let text = format!("version 1\nrules {}\n", rules.display());
        assert!(load(global(&text).expect("valid")).is_err());
        let path = rules.display().to_string();
        let cache = COMPILED.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(cache
            .iter()
            .all(|(from, _)| from.iter().all(|(p, _, _)| *p != path)));
        drop(cache);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_rule_file_fails_the_load() {
        let settings = global("version 1\nrules /nonexistent/mxwaf/rules\n").expect("valid");
        assert!(load(settings).is_err());
    }

    #[test]
    fn rule_files_must_be_the_ones_named() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("mxwaf-hash-{}", std::process::id()));
        let rules = dir.join("rules");
        std::fs::create_dir_all(&rules).expect("temporary directory");
        let setup = dir.join("setup.conf");
        let one = b"SecRuleEngine On\n";
        std::fs::write(&setup, one).expect("write");
        std::fs::write(rules.join("a.conf"), b"SecRuleEngine On\n").expect("write");
        std::fs::write(rules.join("b.data"), b"x\ny\n").expect("write");
        std::fs::write(rules.join("notes.txt"), b"ignored").expect("write");
        let file = hex(Sha256::digest(one).as_slice());
        // The directory: one line per file taken, in name order.
        let line = |name: &str, content: &[u8]| {
            let mut line = name.as_bytes().to_vec();
            line.push(0);
            line.extend_from_slice(hex(Sha256::digest(content).as_slice()).as_bytes());
            line.push(b'\n');
            line
        };
        let listing = [
            line("a.conf", b"SecRuleEngine On\n"),
            line("b.data", b"x\ny\n"),
        ]
        .concat();
        let directory = hex(Sha256::digest(&listing).as_slice());
        let text = |a: &str, b: &str| {
            format!(
                "version 1\nrules {}\nrules_sha256 {a}\nrules {}\nrules_sha256 {b}\n",
                setup.display(),
                rules.display()
            )
        };
        assert!(load(global(&text(&file, &directory)).expect("valid")).is_ok());
        // One changed byte in a file of the directory.
        std::fs::write(rules.join("b.data"), b"x\nz\n").expect("write");
        let refused = load(global(&text(&file, &directory)).expect("valid"))
            .err()
            .unwrap_or_default();
        assert!(refused.iter().any(|e| e.contains("SHA-256")), "{refused:?}");
        // All or none; each right after its own `rules`; well formed.
        let lone = format!(
            "version 1\nrules {}\nrules_sha256 {file}\nrules {}\n",
            setup.display(),
            rules.display()
        );
        assert!(global(&lone).is_err());
        assert!(global(&format!("version 1\nrules_sha256 {file}\nrules /r\n")).is_err());
        assert!(global(&format!(
            "version 1\nrules /r\nrules_sha256 {}\n",
            file.to_uppercase()
        ))
        .is_err());
        assert!(global(&format!(
            "version 1\nrules /r\nrules_sha256 {file}\nrules_sha256 {file}\n"
        ))
        .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A shared test vector: the control plane computes the same digest for
    /// the same layout.
    #[test]
    fn a_configmap_volume_hashes_like_a_plain_directory() {
        let dir = std::env::temp_dir().join(format!("mxwaf-configmap-{}", std::process::id()));
        let data = dir.join("..2026_10_14_00_00_00.000000001");
        std::fs::create_dir_all(&data).expect("temporary directory");
        std::fs::write(data.join("a.conf"), b"SecRuleEngine On\n").expect("write");
        std::fs::write(data.join("b.data"), b"x\ny\n").expect("write");
        std::os::unix::fs::symlink("..2026_10_14_00_00_00.000000001", dir.join("..data"))
            .expect("link");
        std::os::unix::fs::symlink("..data/a.conf", dir.join("a.conf")).expect("link");
        std::os::unix::fs::symlink("..data/b.data", dir.join("b.data")).expect("link");
        std::fs::write(dir.join(".hidden.conf"), b"not read").expect("write");
        let (mut sources, mut files) = (Vec::new(), Vec::new());
        let digest = collect(&dir, &mut sources, &mut files).expect("loads");
        assert_eq!(
            digest,
            "204f95b5354c4ae7768ef02acafe99b05bf82d1067f9384e710ceb2debffc0ec"
        );
        assert_eq!(sources.len(), 1);
        assert_eq!(files.len(), 1);
        // A directory named like a rule file is refused, not read as empty.
        std::fs::create_dir_all(dir.join("c.conf")).expect("directory");
        assert!(collect(&dir, &mut Vec::new(), &mut Vec::new()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reads_behavior_release_and_refuses_what_is_wrong() {
        let text = |extra: &str| format!("version 1\nrules /r\n{extra}");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let settings = global(&text(&format!(
            "behavior_release 10.0.0.0/16 0\nbehavior_release 198.51.100.0/24 {now}\n\
             behavior_release 198.51.100.7 {}\nbehavior_release 2001:db8::/32 1\n\
             behavior_release 2001:db8::1 1\n",
            now + 30
        )))
        .expect("valid");
        let written: Vec<String> = settings
            .releases
            .iter()
            .map(|release| format!("{} {}", release.range, release.before))
            .collect();
        assert_eq!(
            written,
            [
                "10.0.0.0/16 0".to_string(),
                format!("198.51.100.0/24 {now}"),
                format!("198.51.100.7/32 {}", now + 30),
                "2001:db8::/32 1".to_string(),
                "2001:db8::1/128 1".to_string(),
            ]
        );
        assert!(settings.skipped.is_empty());
        assert!(global(&text("")).expect("valid").releases.is_empty());
        for bad in [
            "behavior_release 198.51.100.0/24\n",
            "behavior_release 198.51.100.0/24 1 2\n",
            "behavior_release 198.51.100.1/24 1\n",
            "behavior_release 10.0.0.0/15 1\n",
            "behavior_release 10.0.0.0/8 1\n",
            "behavior_release 2001:db8::/31 1\n",
            "behavior_release ::ffff:198.51.100.0/120 1\n",
            "behavior_release 64:ff9b::c633:6400/120 1\n",
            "behavior_release 198.51.100.0/33 1\n",
            "behavior_release 198.51.100.0/ 1\n",
            "behavior_release example.com 1\n",
            "behavior_release 198.51.100.0/24 -1\n",
            "behavior_release 198.51.100.0/24 +1\n",
            "behavior_release 198.51.100.0/24 1.5\n",
            "behavior_release 198.51.100.0/24 99999999999999999999999\n",
            "behavior_release 198.51.100.0/24 x\n",
        ] {
            assert!(global(&text(bad)).is_err(), "accepted: {bad:?}");
        }
        let many = |count: usize| "behavior_release 198.51.100.0/24 1\n".repeat(count);
        assert_eq!(
            global(&text(&many(MAX_RELEASES)))
                .expect("valid")
                .releases
                .len(),
            MAX_RELEASES
        );
        let refused = global(&text(&many(MAX_RELEASES + 1))).expect_err("too many");
        assert!(refused.iter().any(|error| error.contains("at most 1024")));
        // The filter's alone: a route's configuration cannot lift bans.
        assert!(route("version 1\nmode block\nbehavior_release 198.51.100.0/24 1\n").is_err());
    }

    #[test]
    fn a_release_dated_ahead_of_the_clock_is_skipped_and_said() {
        let rules =
            std::env::temp_dir().join(format!("mxwaf-release-ahead-{}.conf", std::process::id()));
        std::fs::write(&rules, "SecRuleEngine On\n").expect("write");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let text = format!(
            "version 1\nrules {}\nbehavior_release 172.16.200.0/24 {}\n\
             behavior_release 172.16.201.0/24 1000000000000000\nbehavior_release 172.16.202.0/24 {now}\n",
            rules.display(),
            now + 3600
        );
        let settings = global(&text).expect("not refused");
        assert_eq!(settings.releases.len(), 1);
        assert_eq!(settings.skipped.len(), 2);
        assert!(settings.skipped[0].contains(&format!("172.16.200.0/24 {}", now + 3600)));
        assert!(settings.skipped[0].contains("ahead of this proxy's clock"));
        let before = counted("behavior-release-future");
        let loaded = load(settings).expect("loads");
        // In the load's diagnostics, and counted.
        assert_eq!(loaded.skipped.len(), 2);
        assert!(counted("behavior-release-future") >= before + 2);
        // Logged once a minute, however many loads skip.
        let at = Instant::now() + Duration::from_secs(3600 * 24 * 365);
        assert_eq!(skipped_log_due(at), Some(0));
        assert_eq!(skipped_log_due(at + Duration::from_secs(1)), None);
        assert_eq!(skipped_log_due(at + Duration::from_secs(2)), None);
        assert_eq!(skipped_log_due(at + SKIPPED_LOG_EVERY), Some(2));
        std::fs::remove_file(&rules).ok();
    }

    #[test]
    fn a_release_is_placed_with_the_clocks_of_the_load() {
        use behavior::Network;
        // A table made while the wall clock read otherwise (stepped, drifted
        // or suspended since): only the clocks read at load time count.
        let table = tracker(
            TrackerSettings {
                window: Duration::from_secs(1779),
                ..TrackerSettings::default()
            },
            true,
        );
        let now = Instant::now();
        let wall = SystemTime::now() + Duration::from_secs(86_400);
        let t = wall
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
            - 10;
        let net = |text: &str| Network::of(text.parse().expect("address"));
        let old = net("172.16.50.7");
        let new = net("172.16.51.7");
        let ban = Some(Duration::from_secs(600));
        table.start(
            &Scope::Gateway,
            old.into(),
            ban,
            false,
            true,
            now - Duration::from_secs(20),
        );
        table.start(
            &Scope::Gateway,
            new.into(),
            ban,
            false,
            true,
            now - Duration::from_secs(3),
        );
        let range = behavior::Cidr::parse("172.16.50.0/23").expect("range");
        let release = [Release { range, before: t }];
        let outcome = apply_releases(&release, wall, now);
        assert_eq!(outcome, [(release[0], 1, 0)]);
        assert_eq!(table.banned(old, &Scope::Gateway, now), None);
        // Began after the release's time: kept, now and on every reload.
        assert!(table.banned(new, &Scope::Gateway, now).is_some());
        assert_eq!(apply_releases(&release, wall, now), [(release[0], 0, 0)]);
        assert!(table.banned(new, &Scope::Gateway, now).is_some());

        // A time a little ahead means until now; one before the monotonic
        // clock's reach means nothing.
        let wall_now = SystemTime::now();
        assert_eq!(
            cutoff(t + 30, wall - Duration::from_secs(10), now),
            Some(now)
        );
        // `t` is whole seconds: ten and the fraction cut off.
        let ago = now.saturating_duration_since(cutoff(t, wall, now).expect("in reach"));
        assert!(ago >= Duration::from_secs(10) && ago < Duration::from_secs(11));
        assert!(cutoff(0, wall_now, now).is_none_or(|at| at <= now));
    }

    #[test]
    fn a_release_lifts_bans_and_demands_on_load_and_only_once() {
        use behavior::{Act, Network, Threshold};
        let dir = std::env::temp_dir().join(format!("mxwaf-release-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let rules = dir.join("rules.conf");
        std::fs::write(&rules, "SecRuleEngine On\n").expect("write");
        let events = dir.join("events.log");
        let text = |extra: &str| {
            format!(
                "version 1\nrules {}\nbehavior_window 1777\nbehavior_rate_max_entries 1777\n\
                 event_log {}\n{extra}",
                rules.display(),
                events.display()
            )
        };
        let first = load(global(&text("")).expect("valid")).expect("loads");
        let shared = &first.shared;
        let now = Instant::now();
        let earlier = now - Duration::from_secs(10);
        let net = |text: &str| Network::of(text.parse().expect("address"));
        let banned = net("192.168.0.7");
        let challenged = net("192.168.1.7");
        let outside = net("172.16.1.7");
        let ban = Some(Duration::from_secs(600));
        shared
            .tracker
            .start(&Scope::Gateway, banned.into(), ban, false, true, earlier);
        shared.tracker.start(
            &Scope::Gateway,
            challenged.into(),
            None,
            true,
            true,
            earlier,
        );
        shared
            .tracker
            .start(&Scope::Gateway, outside.into(), ban, true, true, earlier);
        // A release lifts every scope, and a hold for one address with its
        // network.
        let one: std::net::IpAddr = "192.168.0.9".parse().expect("address");
        let shop = Scope::of_route("shop/web");
        shared.tracker.start(
            &shop,
            behavior::Holder::of(one, behavior::rate::Per::Address),
            ban,
            false,
            true,
            earlier,
        );
        // Counts that would bring the ban straight back.
        let answers = behavior::Settings {
            enumeration: Some(Threshold {
                limit: 1000,
                act: Act::Record,
            }),
            ..behavior::Settings::default()
        };
        for tracker in [&shared.tracker, &shared.observing_tracker] {
            for network in [banned, outside] {
                tracker.observe_response(network, &answers, 404, false, true, earlier);
            }
        }
        let rule = behavior::rate::Rule {
            name: "r".to_string(),
            per: behavior::rate::Per::Address,
            matching: behavior::rate::PathMatch::Prefix,
            path: b"/".to_vec(),
            methods: None,
            threshold: 1000,
            window_seconds: 3600,
            act: behavior::rate::RateAct::Ban(Duration::from_secs(600)),
            identity: behavior::rate::Rule::identity_of(
                "ns",
                "release",
                "r",
                behavior::rate::Per::Address,
            ),
        };
        let address: std::net::IpAddr = "192.168.0.7".parse().expect("address");
        let bystander: std::net::IpAddr = "172.16.1.7".parse().expect("address");
        for table in [&shared.rates, &shared.observing_rates] {
            table.hit(address, &rule, earlier);
            table.hit(bystander, &rule, earlier);
        }

        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let line = format!("behavior_release 192.168.0.0/23 {}\n", wall - 5);
        let released_before = counted("behavior-released");
        let second = load(global(&text(&line)).expect("valid")).expect("loads");
        let later = Instant::now();
        assert_eq!(
            second.released,
            [format!(
                "`behavior_release 192.168.0.0/23 {}` lifted 2 bans and 1 demands for a pass",
                wall - 5
            )]
        );
        assert!(counted("behavior-released") >= released_before + 3);
        // The same tables: a release is no part of their identity.
        assert!(Arc::ptr_eq(&second.shared.tracker, &shared.tracker));
        assert!(Arc::ptr_eq(&second.shared.rates, &shared.rates));
        assert_eq!(shared.tracker.banned(banned, &Scope::Gateway, later), None);
        assert_eq!(
            shared
                .tracker
                .challenged(challenged, &Scope::Gateway, later),
            None
        );
        assert_eq!(
            shared.tracker.banned(
                behavior::Client::of(one),
                &Scope::of_route("shop/web"),
                later
            ),
            None
        );
        assert!(shared
            .tracker
            .banned(outside, &Scope::Gateway, later)
            .is_some());
        assert!(shared
            .tracker
            .challenged(outside, &Scope::Gateway, later)
            .is_some());
        // The lifted network's counts went, in every table; others stayed.
        for tracker in [&shared.tracker, &shared.observing_tracker] {
            assert!(!tracker.counts(banned));
            assert!(tracker.counts(outside));
        }
        for table in [&shared.rates, &shared.observing_rates] {
            assert_eq!(table.hit(address, &rule, later).count, 1);
            assert_eq!(table.hit(bystander, &rule, later).count, 2);
        }

        // Banned again after the release's time, and the same entry comes
        // with the next reload: the new ban stays, and nothing is said.
        shared
            .tracker
            .start(&Scope::Gateway, banned.into(), ban, false, true, later);
        let third = load(global(&text(&line)).expect("valid")).expect("loads");
        assert!(third.released.is_empty());
        assert!(shared
            .tracker
            .banned(banned, &Scope::Gateway, Instant::now())
            .is_some());

        // One event, for the release that lifted something.
        let want = "\"type\":\"release\",\"time\":";
        let mut written = String::new();
        for _ in 0..200 {
            written = std::fs::read_to_string(&events).unwrap_or_default();
            if written.contains(want) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let lines: Vec<&str> = written.lines().filter(|line| line.contains(want)).collect();
        assert_eq!(lines.len(), 1, "{written}");
        assert!(lines[0].ends_with(&format!(
            "\"network\":\"192.168.0.0/23\",\"before\":{},\"bans\":2,\"challenges\":1}}",
            wall - 5
        )));
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn the_default_ceiling_follows_the_memory_limit() {
        assert_eq!(ceiling_for_limit("2147483648\n"), Some(214_748_364));
        assert_eq!(ceiling_for_limit("max\n"), None);
        // A v1 group without a limit states one near the 64-bit top.
        assert_eq!(ceiling_for_limit("9223372036854771712"), None);
        // Never below one default body.
        assert_eq!(
            ceiling_for_limit("4194304"),
            Some(DEFAULT_INSPECT_BODY_BYTES)
        );
        assert_eq!(ceiling_for_limit("garbage"), None);
    }
}
