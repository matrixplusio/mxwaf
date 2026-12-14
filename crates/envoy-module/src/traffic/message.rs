//! The `summary` and `rate` messages (`docs/design/traffic-stats.md`
//! section 5): one JSON object each, printable ASCII only, each at most
//! `traffic_part_bytes`.
//!
//! A summary is cut into parts: the count units go whole into every part,
//! each sketch unit (two HyperLogLogs, five tops, the networks) into one
//! part only, so a part that is lost costs sketches and never counts. A
//! unit that does not fit a part on its own is dropped and counted.

use std::fmt::Write as _;

use super::top::Top;
use super::{hll, whole_seconds, Classes, Rates, RouteKey, RouteStats, RATE_STEP};

/// The event format's version, which these messages follow.
const VERSION: u32 = 1;

/// A summary's parts, and how many units were too large for any part.
#[derive(Debug, Default)]
pub(crate) struct Rendered {
    pub(crate) parts: Vec<String>,
    pub(crate) oversize: u64,
}

fn quoted(text: &str) -> String {
    // Names and keys are already escaped or of a safe alphabet; escaped
    // again with no bound, nothing in them can end the string.
    let (inside, _) = super::fold::escape(text.as_bytes(), usize::MAX);
    format!("\"{inside}\"")
}

fn classes(out: &mut String, name: &str, classes: &Classes) {
    let _ = write!(
        out,
        "\"{name}\":{{\"1xx\":{},\"2xx\":{},\"3xx\":{},\"4xx\":{},\"5xx\":{},\"none\":{}}}",
        classes[0], classes[1], classes[2], classes[3], classes[4], classes[5]
    );
}

/// `counts`, `codes`, `latency`, `signals`, `rate` and `lists`.
fn count_units(stats: &RouteStats) -> String {
    let mut out = String::with_capacity(1024);
    let _ = write!(
        out,
        "\"counts\":{{\"requests\":{},\"page_views\":{},\"blocked\":{},\"recorded\":{},\"unjudged\":{},",
        stats.requests, stats.page_views, stats.blocked, stats.recorded, stats.unjudged
    );
    classes(&mut out, "waf", &stats.waf);
    out.push(',');
    classes(&mut out, "upstream", &stats.upstream);
    let _ = write!(
        out,
        ",\"challenge\":{{\"asked\":{},\"passed\":{},\"invalid\":{}}}\
         ,\"actions\":{{\"record\":{},\"challenge\":{},\"ban\":{}}}\
         ,\"allow_miss\":{},\"list_other\":{},\"folded_routes\":{}\
         ,\"codes_other\":{},\"signals_other\":{},\"referrer_internal\":{}}}",
        stats.challenge[0],
        stats.challenge[1],
        stats.challenge[2],
        stats.actions[0],
        stats.actions[1],
        stats.actions[2],
        stats.allow_miss,
        stats.list_other,
        stats.folded_routes,
        stats.codes_other,
        stats.signals_other,
        stats.referrer_internal
    );
    let mut codes = stats.codes.clone();
    codes.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)));
    out.push_str(",\"codes\":[");
    for (index, (code, waf, count)) in codes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let group = if *waf { "waf" } else { "upstream" };
        let _ = write!(out, "[{code},\"{group}\",{count}]");
    }
    out.push_str("],\"latency\":[");
    for (index, count) in stats.latency.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "{count}");
    }
    let mut signals: Vec<&(String, u64)> = stats.signals.iter().collect();
    signals.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.push_str("],\"signals\":[");
    for (index, (name, count)) in signals.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{},{count}]", quoted(name));
    }
    let mut rate: Vec<&(String, u64, u64)> = stats.rate.iter().collect();
    rate.sort_by(|a, b| a.0.cmp(&b.0));
    out.push_str("],\"rate\":[");
    for (index, (name, limited, started)) in rate.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{},{limited},{started}]", quoted(name));
    }
    // Entries by id need the control plane's deny list and a check on a
    // real Envoy first (section 3 of the design): none yet, the totals are
    // `allow_miss` and `list_other`.
    out.push_str("],\"lists\":[]");
    out
}

/// Where a sketch unit goes in a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Hll,
    Top,
    Networks,
}

/// One sketch unit: its group and its `"name":value` text.
struct Unit {
    group: Group,
    text: String,
}

fn top_unit(name: &str, top: &Top, blocked: bool) -> Option<Unit> {
    if top.is_empty() {
        return None;
    }
    let mut text = format!("\"{name}\":[");
    for (index, entry) in top.sorted().iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let _ = write!(text, "[{},{}", quoted(&entry.key), entry.count);
        if blocked {
            let _ = write!(text, ",{}", entry.blocked);
        }
        text.push(']');
    }
    text.push(']');
    Some(Unit {
        group: Group::Top,
        text,
    })
}

fn network_list(text: &mut String, name: &str, top: &Top) {
    let _ = write!(text, "\"{name}\":[");
    for (index, entry) in top.sorted().iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let _ = write!(text, "[{},{}]", quoted(&entry.key), entry.count);
    }
    let _ = write!(text, "],\"{name}_other\":{}", top.other());
}

fn units(stats: &RouteStats) -> Vec<Unit> {
    let mut units = Vec::new();
    for (name, sketch) in [
        ("addresses", &stats.addresses),
        ("visitors", &stats.visitors),
    ] {
        if !sketch.is_empty() {
            units.push(Unit {
                group: Group::Hll,
                text: format!("\"{name}\":\"{}\"", hll::base64(sketch.registers())),
            });
        }
    }
    units.extend(top_unit("user_agent", &stats.top_user_agent, false));
    units.extend(top_unit("referrer_host", &stats.top_referrer_host, false));
    units.extend(top_unit("referrer_page", &stats.top_referrer_page, false));
    units.extend(top_unit("host", &stats.top_host, false));
    units.extend(top_unit("page", &stats.top_page, true));
    if !stats.networks.is_empty() {
        let mut text = "\"networks\":{".to_string();
        network_list(&mut text, "all", &stats.networks);
        text.push(',');
        network_list(&mut text, "blocked", &stats.networks_blocked);
        text.push('}');
        units.push(Unit {
            group: Group::Networks,
            text,
        });
    }
    units
}

fn part(head: &str, counts: &str, units: &[&Unit], index: usize, parts: usize) -> String {
    let mut out = String::with_capacity(head.len() + counts.len() + 64);
    out.push_str(head);
    let _ = write!(out, ",\"part\":{index},\"parts\":{parts},");
    out.push_str(counts);
    for group in [Group::Hll, Group::Top] {
        let mut members = units.iter().filter(|unit| unit.group == group).peekable();
        if members.peek().is_none() {
            continue;
        }
        out.push_str(if group == Group::Hll {
            ",\"hll\":{"
        } else {
            ",\"top\":{"
        });
        for (at, unit) in members.enumerate() {
            if at > 0 {
                out.push(',');
            }
            out.push_str(&unit.text);
        }
        out.push('}');
    }
    for unit in units.iter().filter(|unit| unit.group == Group::Networks) {
        out.push(',');
        out.push_str(&unit.text);
    }
    out.push('}');
    out
}

/// The parts of one route's summary for the minute `minute` (minutes since
/// the epoch).
pub(crate) fn summary(
    minute: u64,
    instance: &str,
    key: &RouteKey,
    stats: &RouteStats,
    part_bytes: usize,
) -> Rendered {
    let head = format!(
        "{{\"version\":{VERSION},\"type\":\"summary\",\"time\":\"{}\",\"instance\":{},\"namespace\":{},\"route\":{}",
        whole_seconds(minute * 60),
        quoted(instance),
        quoted(&key.0),
        quoted(&key.1)
    );
    let counts = count_units(stats);
    let units = units(stats);
    if part(&head, &counts, &[], 1, 1).len() > part_bytes {
        // Without its counts a summary says nothing: all of it is dropped.
        return Rendered {
            parts: Vec::new(),
            oversize: 1 + units.len() as u64,
        };
    }
    let mut oversize = 0;
    let mut packed: Vec<Vec<&Unit>> = vec![Vec::new()];
    for unit in &units {
        let last = packed.last_mut().expect("never empty");
        last.push(unit);
        // Measured with one-digit part numbers, as there are at most 8.
        if part(&head, &counts, last, 1, 1).len() <= part_bytes {
            continue;
        }
        last.pop();
        if part(&head, &counts, &[unit], 1, 1).len() <= part_bytes {
            packed.push(vec![unit]);
        } else {
            oversize += 1;
        }
    }
    let total = packed.len();
    Rendered {
        parts: packed
            .iter()
            .enumerate()
            .map(|(index, members)| part(&head, &counts, members, index + 1, total))
            .collect(),
        oversize,
    }
}

/// The `rate` messages of the slot `slot` (5-second steps since the epoch):
/// as many as the routes need, each standing alone. `other` is in the first.
pub(crate) fn rate(
    slot: u64,
    instance: &str,
    rates: &Rates,
    part_bytes: usize,
) -> (Vec<String>, u64) {
    let head = format!(
        "{{\"version\":{VERSION},\"type\":\"rate\",\"time\":\"{}\",\"instance\":{},\"step\":{RATE_STEP},\"routes\":[",
        whole_seconds(slot * RATE_STEP),
        quoted(instance)
    );
    let mut routes: Vec<(&RouteKey, &[u64; 2])> = rates.routes.iter().collect();
    routes.sort();
    let entries: Vec<String> = routes
        .iter()
        .map(|(key, [requests, blocked])| {
            format!(
                "[{},{},{requests},{blocked}]",
                quoted(&key.0),
                quoted(&key.1)
            )
        })
        .collect();
    let tail = |other: [u64; 2]| format!("],\"other\":[{},{}]}}", other[0], other[1]);
    // The longest tail any message may carry.
    let room = part_bytes.saturating_sub(head.len() + tail(rates.other).len());
    let mut messages = Vec::new();
    let mut dropped = 0;
    let mut body = String::new();
    let flush = |body: &mut String, messages: &mut Vec<String>| {
        let other = if messages.is_empty() {
            rates.other
        } else {
            [0, 0]
        };
        messages.push(format!("{head}{body}{}", tail(other)));
        body.clear();
    };
    for entry in &entries {
        let needed = entry.len() + usize::from(!body.is_empty());
        if body.len() + needed > room {
            if body.is_empty() {
                // One entry is bounded by the names' 253 bytes each: only a
                // part size below any sensible one gets here.
                dropped += 1;
                continue;
            }
            flush(&mut body, &mut messages);
        }
        if !body.is_empty() {
            body.push(',');
        }
        body.push_str(entry);
    }
    if !body.is_empty() || messages.is_empty() {
        flush(&mut body, &mut messages);
    }
    (messages, dropped)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{sample, traffic};
    use super::super::{Outcome, Rates, Worker};
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const MINUTE: u64 = 29_883_375; // 2026-10-26T08:15:00Z

    fn minute_of(samples: &[super::super::Sample]) -> super::super::Table {
        let traffic = traffic(8);
        let mut worker = Worker::default();
        let at = UNIX_EPOCH + Duration::from_secs(MINUTE * 60);
        for one in samples {
            worker.record(&traffic, one, at);
        }
        let (mut minutes, _) = worker.take_minutes(at + Duration::from_secs(60));
        minutes.remove(0).1
    }

    #[test]
    fn an_empty_summary_is_the_heartbeat() {
        let rendered = summary(
            MINUTE,
            "9f2c4e1a7b3d5c60",
            &(String::new(), String::new()),
            &RouteStats::default(),
            60_000,
        );
        assert_eq!(rendered.oversize, 0);
        assert_eq!(
            rendered.parts,
            vec![concat!(
                r#"{"version":1,"type":"summary","time":"2026-10-26T08:15:00Z","instance":"9f2c4e1a7b3d5c60","namespace":"","route":"","part":1,"parts":1,"#,
                r#""counts":{"requests":0,"page_views":0,"blocked":0,"recorded":0,"unjudged":0,"#,
                r#""waf":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0,"none":0},"#,
                r#""upstream":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0,"none":0},"#,
                r#""challenge":{"asked":0,"passed":0,"invalid":0},"actions":{"record":0,"challenge":0,"ban":0},"#,
                r#""allow_miss":0,"list_other":0,"folded_routes":0,"codes_other":0,"signals_other":0,"referrer_internal":0},"#,
                r#""codes":[],"latency":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"signals":[],"rate":[],"lists":[]}"#
            )
            .to_string()]
        );
    }

    #[test]
    fn a_summary_carries_every_unit_of_the_design() {
        let mut blocked = sample("shop", "web");
        blocked.outcome = Outcome::Blocked;
        blocked.waf_reply = true;
        blocked.status = Some(403);
        blocked.signals = vec!["behavior-rate".to_string()];
        blocked.rate_limited = vec!["api-burst".to_string()];
        blocked.rate_started = vec!["api-burst".to_string()];
        blocked.challenge = [1, 0, 0];
        blocked.actions = [0, 1, 0];
        let table = minute_of(&[sample("shop", "web"), blocked]);
        let key = ("shop".to_string(), "web".to_string());
        let rendered = summary(
            MINUTE,
            "9f2c4e1a7b3d5c60",
            &key,
            &table.routes[&key],
            60_000,
        );
        assert_eq!(rendered.oversize, 0);
        assert_eq!(rendered.parts.len(), 1);
        let text = &rendered.parts[0];
        for expected in [
            r#""namespace":"shop","route":"web","part":1,"parts":1,"#,
            r#""counts":{"requests":2,"page_views":1,"blocked":1,"recorded":0,"unjudged":0,"#,
            r#""waf":{"1xx":0,"2xx":0,"3xx":0,"4xx":1,"5xx":0,"none":0},"#,
            r#""upstream":{"1xx":0,"2xx":1,"3xx":0,"4xx":0,"5xx":0,"none":0},"#,
            r#""challenge":{"asked":1,"passed":0,"invalid":0},"actions":{"record":0,"challenge":1,"ban":0},"#,
            r#""codes":[[200,"upstream",1],[403,"waf",1]],"#,
            r#""latency":[0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0],"#,
            r#""signals":[["behavior-rate",1]],"rate":[["api-burst",1,1]],"lists":[]"#,
            r#""top":{"user_agent":[["Mozilla/5.0",2]],"referrer_host":[["news.example",2]],"referrer_page":[["/story",2]],"host":[["shop.example",2]],"page":[["/products/{n}",2,1]]}"#,
            r#""networks":{"all":[["203.0.113.0/24",2]],"all_other":0,"blocked":[["203.0.113.0/24",1]],"blocked_other":0}}"#,
        ] {
            assert!(text.contains(expected), "{expected}\nnot in\n{text}");
        }
        assert!(text.contains(r#""hll":{"addresses":""#));
        assert!(text.contains(r#","visitors":""#));
        assert!(text.bytes().all(|b| (b' '..=b'~').contains(&b)));
    }

    #[test]
    fn a_small_part_spreads_the_sketches_and_repeats_the_counts() {
        let samples: Vec<_> = (0..200)
            .map(|n| {
                let mut one = sample("shop", "web");
                one.user_agent = Some(format!("agent-{n}-{}", "x".repeat(200)).into_bytes());
                one.path = format!("/p{n}/{}", "y".repeat(100)).into_bytes();
                one.client = Some(std::net::IpAddr::from([10, 0, (n % 250) as u8, 1]));
                one
            })
            .collect();
        let table = minute_of(&samples);
        let key = ("shop".to_string(), "web".to_string());
        let stats = &table.routes[&key];
        // Room for the counts and one HLL, never two.
        let rendered = summary(MINUTE, "9f2c4e1a7b3d5c60", &key, stats, 4_000);
        assert_eq!(
            rendered.oversize, 2,
            "the user agent and page tops fit no part"
        );
        assert!(rendered.parts.len() >= 3 && rendered.parts.len() <= 8);
        let parts = rendered.parts.len();
        for (index, text) in rendered.parts.iter().enumerate() {
            assert!(text.len() <= 4_000);
            assert!(text.contains(&format!("\"part\":{},\"parts\":{parts},", index + 1)));
            assert!(text.contains(r#""counts":{"requests":200,"#));
        }
        let all = rendered.parts.join("\n");
        assert_eq!(all.matches("\"addresses\":").count(), 1);
        assert_eq!(all.matches("\"visitors\":").count(), 1);
        assert_eq!(all.matches("\"networks\":").count(), 1);
        // Too small for the counts: all of it goes, counted.
        let none = summary(MINUTE, "9f2c4e1a7b3d5c60", &key, stats, 200);
        assert!(none.parts.is_empty());
        assert_eq!(none.oversize, 9);
    }

    /// The messages the event store's parser is tested on
    /// (`controlplane/traffic/contract_test.go`): drift on either side fails
    /// a test. `MXWAF_WRITE_TRAFFIC_FIXTURE=1` writes them anew.
    const FIXTURE: &str =
        include_str!("../../../../controlplane/traffic/testdata/module-messages.jsonl");

    fn contract_messages() -> String {
        let mut lines = Vec::new();
        // The heartbeat of a gateway with no traffic.
        lines.extend(
            summary(
                MINUTE,
                "9f2c4e1a7b3d5c60",
                &(String::new(), String::new()),
                &RouteStats::default(),
                60_000,
            )
            .parts,
        );
        // Every unit, one part.
        let mut blocked = sample("shop", "web");
        blocked.outcome = Outcome::Blocked;
        blocked.waf_reply = true;
        blocked.status = Some(403);
        blocked.signals = vec!["behavior-scan".to_string()];
        blocked.rate_limited = vec!["api-burst".to_string()];
        blocked.rate_started = vec!["api-burst".to_string()];
        blocked.challenge = [1, 1, 0];
        blocked.actions = [1, 1, 0];
        blocked.list = Some(super::super::ListRefusal::AllowMiss);
        let mut odd = sample("shop", "web");
        odd.status = Some(999);
        odd.client = Some("2001:db8:1:2::9".parse().expect("address"));
        odd.user_agent = Some(b"caf\xc3\xa9 \"agent\"".to_vec());
        odd.referer = Some(b"https://shop.example/cart".to_vec());
        let mut gone = sample("shop", "web");
        gone.status = None;
        gone.outcome = Outcome::Unjudged;
        let key = ("shop".to_string(), "web".to_string());
        let table = minute_of(&[sample("shop", "web"), blocked, odd, gone]);
        lines.extend(
            summary(
                MINUTE,
                "9f2c4e1a7b3d5c60",
                &key,
                &table.routes[&key],
                60_000,
            )
            .parts,
        );
        // Several parts, the counts in each.
        let many: Vec<_> = (0..40)
            .map(|n| {
                let mut one = sample("shop", "api");
                one.user_agent = Some(format!("agent-{n}-{}", "x".repeat(60)).into_bytes());
                one.client = Some(std::net::IpAddr::from([10, 0, n as u8, 1]));
                one
            })
            .collect();
        let key = ("shop".to_string(), "api".to_string());
        let table = minute_of(&many);
        let split = summary(MINUTE, "9f2c4e1a7b3d5c60", &key, &table.routes[&key], 4_000);
        assert!(split.parts.len() > 1 && split.oversize == 0);
        lines.extend(split.parts);
        // Rates: the gateway's own requests, routes and what was folded.
        let mut rates = Rates::default();
        rates.routes.insert((String::new(), String::new()), [4, 0]);
        rates
            .routes
            .insert(("shop".to_string(), "web".to_string()), [510, 3]);
        rates.other = [2, 1];
        lines.extend(rate(MINUTE * 12 + 1, "9f2c4e1a7b3d5c60", &rates, 60_000).0);
        lines.join("\n") + "\n"
    }

    #[test]
    fn the_store_is_tested_on_these_messages() {
        let messages = contract_messages();
        if std::env::var_os("MXWAF_WRITE_TRAFFIC_FIXTURE").is_some() {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../controlplane/traffic/testdata/module-messages.jsonl"
            );
            std::fs::write(path, &messages).expect("fixture written");
            return;
        }
        assert!(
            messages == FIXTURE,
            "the messages changed: the event store must parse the new ones. \
             Write them with MXWAF_WRITE_TRAFFIC_FIXTURE=1 and run the Go tests \
             of controlplane/traffic"
        );
    }

    #[test]
    fn rate_messages_stand_alone() {
        let mut rates = Rates::default();
        rates
            .routes
            .insert(("shop".to_string(), "web".to_string()), [510, 3]);
        rates
            .routes
            .insert(("shop".to_string(), "api".to_string()), [7, 0]);
        rates.other = [2, 1];
        let (messages, dropped) = rate(MINUTE * 12 + 1, "9f2c4e1a7b3d5c60", &rates, 60_000);
        assert_eq!(dropped, 0);
        assert_eq!(
            messages,
            vec![r#"{"version":1,"type":"rate","time":"2026-10-26T08:15:05Z","instance":"9f2c4e1a7b3d5c60","step":5,"routes":[["shop","api",7,0],["shop","web",510,3]],"other":[2,1]}"#.to_string()]
        );
        let (split, _) = rate(MINUTE * 12, "9f2c4e1a7b3d5c60", &rates, 150);
        assert_eq!(split.len(), 2);
        assert!(split[0].ends_with(r#"["shop","api",7,0]],"other":[2,1]}"#));
        assert!(split[1].ends_with(r#"["shop","web",510,3]],"other":[0,0]}"#));
        assert!(split.iter().all(|message| message.len() <= 150));
        // Nothing to say is still said: the instance was there.
        let (empty, _) = rate(MINUTE * 12, "9f2c4e1a7b3d5c60", &Rates::default(), 60_000);
        assert_eq!(empty.len(), 1);
        assert!(empty[0].ends_with(r#""routes":[],"other":[0,0]}"#));
    }
}
