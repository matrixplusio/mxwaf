//! mxwaf as an Envoy dynamic module: an HTTP filter that hands each request
//! and response to the engine and carries out its decision.
//!
//! The proxy loads this library into its own process. The filter is named
//! `mxwaf`; its configuration is described in [`config`].

mod block_page;
mod bulkhead;
mod challenge;
mod config;
mod events;
mod filter;
mod flow;
mod log;
mod session;
mod traffic;
mod waiting_room;

use std::any::Any;
use std::sync::Arc;

use envoy_proxy_dynamic_modules_rust_sdk::*;

use crate::filter::{Counters, FilterConfig};

/// The only filter this module provides.
const FILTER_NAME: &str = "mxwaf";
/// Load-report lines written to the log before the rest is summarised.
const MAX_REPORT_LINES: usize = 50;

/// The entry points the proxy looks up by name. The SDK's macro has to export
/// unmangled symbols, which the `unsafe_code` lint counts as unsafe.
#[allow(unsafe_code)]
mod entry {
    use envoy_proxy_dynamic_modules_rust_sdk::*;

    use super::{init, new_filter_config, new_route_config};

    declare_init_functions!(init, new_filter_config, new_route_config);
}

fn init() -> bool {
    true
}

fn report(kind: &str, lines: &[String]) {
    for line in lines.iter().take(MAX_REPORT_LINES) {
        envoy_log_warn!("mxwaf: {}", line);
    }
    if lines.len() > MAX_REPORT_LINES {
        envoy_log_warn!(
            "mxwaf: {} more {} not listed",
            lines.len() - MAX_REPORT_LINES,
            kind
        );
    }
}

/// Builds one filter configuration. `None` makes the proxy reject it: a
/// configuration that cannot be loaded in full must not start passing
/// traffic with whatever part of it did load.
fn new_filter_config<EC: EnvoyHttpFilterConfig, EHF: EnvoyHttpFilter>(
    envoy: &mut EC,
    name: &str,
    config: &[u8],
) -> Option<Box<dyn HttpFilterConfig<EHF>>> {
    if name != FILTER_NAME {
        envoy_log_error!("mxwaf: there is no filter named `{}`", name);
        return None;
    }
    let fail = |errors: Vec<String>| {
        for error in errors {
            envoy_log_error!("mxwaf: configuration rejected: {}", error);
        }
    };
    // Before loading, which applies `behavior_release`: every refusal of the
    // module's own comes before anything is released.
    let counters = (|| {
        Ok::<_, abi::envoy_dynamic_module_type_metrics_result>(Counters {
            decisions: envoy.define_counter_vec("mxwaf_decisions", &["phase", "outcome"])?,
            uninspected: envoy.define_counter_vec("mxwaf_uninspected", &["reason"])?,
            capacity: envoy.define_counter_vec("mxwaf_capacity", &["reason"])?,
            behavior: envoy.define_counter_vec("mxwaf_behavior", &["signal"])?,
            events_dropped: envoy
                .define_counter_vec("mxwaf_events_dropped", &["type", "reason"])?,
            challenge: envoy.define_counter_vec("mxwaf_behavior_challenge", &["result"])?,
            waiting_room: envoy.define_counter_vec("mxwaf_waiting_room", &["result"])?,
            traffic_folded: envoy.define_counter("mxwaf_traffic_folded")?,
        })
    })();
    let Ok(counters) = counters else {
        fail(vec!["could not define the counters".to_string()]);
        return None;
    };
    let loaded = config::parse(config)
        .and_then(config::load)
        .map_err(fail)
        .ok()?;
    report("rules that will not run", &loaded.unsupported);
    report("directives without effect", &loaded.ignored);
    if !loaded.skipped.is_empty() {
        if let Some(held_back) = config::skipped_log_due(std::time::Instant::now()) {
            report("entries skipped", &loaded.skipped);
            if held_back > 0 {
                envoy_log_warn!(
                    "mxwaf: {} more configuration loads skipped entries since the last line; `mxwaf_behavior{{signal=\"{}\"}}` counts every one",
                    held_back,
                    crate::filter::BEHAVIOR_RELEASE_FUTURE
                );
            }
        }
    }
    for line in &loaded.released {
        envoy_log_info!("mxwaf: {}", line);
    }
    envoy_log_info!(
        "mxwaf: loaded {} rules{}; {} will not run; {} directives have no effect",
        loaded.executable,
        if loaded.reused {
            ", already compiled for another configuration"
        } else {
            ""
        },
        loaded.unsupported.len(),
        loaded.ignored.len()
    );
    if let Some(traffic) = &loaded.shared.traffic {
        if traffic.random_key {
            envoy_log_warn!("mxwaf: `traffic_stats on` without `traffic_hash_key`: this process drew its own key, and its visitor and address sketches do not merge with other processes'");
        }
        if traffic.sink.is_none() {
            envoy_log_warn!("mxwaf: `traffic_stats on` without `event_log`: every summary is dropped, counted as `unavailable`");
        }
    }
    // The configuration loaded last is the one summaries go out under.
    crate::traffic::report::serve(loaded.shared.traffic.clone());
    Some(Box::new(FilterConfig {
        shared: {
            // What the default route's definition holds that is not checked.
            for note in loaded
                .shared
                .default_route
                .iter()
                .flat_map(|route| route.notes.iter())
            {
                envoy_log_warn!("mxwaf: not checked: {}", note);
            }
            Arc::new(loaded.shared)
        },
        counters,
    }))
}

/// Builds one route's configuration. `None` makes the proxy reject it, and
/// with it the route configuration it came in.
fn new_route_config(name: &str, config: &[u8]) -> Option<Box<dyn Any>> {
    if name != FILTER_NAME {
        envoy_log_error!(
            "mxwaf: route configuration for an unknown filter `{}`",
            name
        );
        return None;
    }
    match config::parse_route(config) {
        // Wrapped in an `Arc` so that each request can keep the policy it
        // started with, whatever the proxy does with the configuration.
        Ok(route) => {
            for note in &route.notes {
                envoy_log_warn!("mxwaf: not checked: {}", note);
            }
            Some(Box::new(Arc::new(route)))
        }
        Err(errors) => {
            for error in errors {
                envoy_log_error!("mxwaf: route configuration rejected: {}", error);
            }
            None
        }
    }
}
