"""Summary tables of one benchmark run, from raw/*.json and raw/*.meta.json.

    python3 -I bench/lib/summarize.py RUN_DIR > RUN_DIR/summary.md

Also writes RUN_DIR/summary.csv (one row per fixed-rate measurement). Only
the files the runner wrote are read; nothing is executed. A measurement whose
achieved rate fell short of its target by more than 2 % is marked invalid:
the load tool was held back by the gateway (a closed loop), so its latency
understates what an open-loop client would see.
"""

import csv
import glob
import json
import os
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def fortio_row(meta, raw):
    hist = raw.get("DurationHistogram") or {}
    pct = {p.get("Percentile"): p.get("Value", 0) * 1000 for p in hist.get("Percentiles") or []}
    count = hist.get("Count") or 0
    codes = raw.get("RetCodes") or {}
    ok = sum(v for k, v in codes.items() if str(k).startswith("2"))
    return pct.get(50), pct.get(99), pct.get(99.9), raw.get("ActualQPS"), count, ok, codes


def fortio_planned(raw):
    try:
        qps = float(raw.get("RequestedQPS"))
        threads = int(raw.get("NumThreads"))
    except (TypeError, ValueError):
        return None
    secs = parse_go_duration(raw.get("RequestedDuration") or "")
    if not secs or threads <= 0:
        return None
    return int(qps * secs / threads) * threads


def parse_go_duration(s):
    total, num = 0.0, ""
    units = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    i = 0
    while i < len(s):
        c = s[i]
        if c.isdigit() or c == ".":
            num += c
            i += 1
            continue
        unit = "ms" if s[i:i + 2] == "ms" else c
        if unit not in units or not num:
            return None
        total += float(num) * units[unit]
        num = ""
        i += len(unit)
    return total or None


def ghz_row(raw):
    dist = {d.get("percentage"): d.get("latency", 0) / 1e6 for d in raw.get("latencyDistribution") or []}
    codes = raw.get("statusCodeDistribution") or {}
    count = raw.get("count") or 0
    # ghz reports up to the 99th percentile.
    return dist.get(50), dist.get(99), None, raw.get("rps"), count, codes.get("OK", 0), codes


def fmt(v, digits=2):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def main(run_dir):
    raw_dir = os.path.join(run_dir, "raw")
    rows = []
    others = {"websocket": [], "probe": [], "max": [], "skipped": [], "release": [], "mirror": []}
    for meta_path in sorted(glob.glob(os.path.join(raw_dir, "*.meta.json"))):
        meta = load(meta_path)
        raw = load(meta_path[: -len(".meta.json")] + ".json")
        if not meta or raw is None:
            continue
        tool = meta.get("tool")
        if tool == "benchtool-ws":
            others["websocket"].append((meta, raw))
            continue
        if tool == "benchtool-probe":
            others["probe"].append((meta, raw))
            continue
        if tool == "benchtool-rollout":
            others["release"].append((meta, raw))
            continue
        if meta.get("case") == "warmup":
            continue
        if tool == "fortio":
            p50, p99, p999, qps, count, ok, codes = fortio_row(meta, raw)
        elif tool == "ghz":
            p50, p99, p999, qps, count, ok, codes = ghz_row(raw)
        elif tool == "benchtool-grpc":
            lat = raw.get("latency") or {}
            codes = raw.get("codes") or {}
            p50, p99, p999 = lat.get("p50_ms"), lat.get("p99_ms"), lat.get("p999_ms")
            qps, count, ok = raw.get("actual_rps"), raw.get("sent") or 0, codes.get("OK", 0)
        else:
            p50 = p99 = p999 = qps = None
            count = ok = 0
            codes = {}
        target = meta.get("target_rps")
        cores = meta.get("dataplane_cpu_cores")
        per_1k = cores / (qps / 1000) if cores is not None and qps else None
        valid = "yes" if not target or (qps or 0) >= 0.98 * target else "no"
        if tool == "fortio" and target:
            # By requests: fortio plans whole calls per connection, so at low
            # rates the achieved rate falls a little short of the target
            # without anything held back (50 rps over 64 connections plans
            # 2944 calls in a minute, 98.1 %).
            planned = fortio_planned(raw)
            if planned:
                valid = "yes" if count >= 0.98 * planned else "no"
        rows.append({
            "gateway": meta.get("gateway"), "waf": meta.get("waf"), "scenario": meta.get("scenario"),
            "case": meta.get("case"), "target_rps": target, "achieved_rps": qps, "p50_ms": p50, "p99_ms": p99,
            "p999_ms": p999, "requests": count, "non_2xx": count - ok if count else 0,
            "codes": json.dumps(codes, sort_keys=True), "cpu_cores": cores, "cores_per_1k_rps": per_1k,
            "mem_mib": (meta.get("dataplane_mem_bytes_end") or 0) / 2**20 or None, "valid": valid,
        })
    for p in sorted(glob.glob(os.path.join(raw_dir, "*.max.json"))):
        m = load(p)
        if m:
            others["max"].append(m)
    for p in sorted(glob.glob(os.path.join(raw_dir, "*.mirror.json"))):
        m = load(p)
        if m:
            others["mirror"].append(m)
    for p in sorted(glob.glob(os.path.join(raw_dir, "*.skipped.json"))):
        m = load(p)
        if m:
            others["skipped"].append(m)

    fields = list(rows[0].keys()) if rows else []
    with open(os.path.join(run_dir, "summary.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if fields:
            w.writeheader()
            w.writerows(rows)

    out = sys.stdout
    out.write(f"# Benchmark run {os.path.basename(run_dir.rstrip('/'))}\n\n")
    out.write("Relative numbers only: one machine, load generators sharing its CPUs (bench/README.md).\n\n")
    out.write("## Fixed-rate measurements\n\n")
    cols = ["gateway", "waf", "scenario", "case", "target_rps", "achieved_rps", "p50_ms", "p99_ms", "p999_ms",
            "non_2xx", "cores_per_1k_rps", "mem_mib", "valid"]
    out.write("| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n")
    for r in rows:
        out.write("| " + " | ".join(fmt(r[c]) for c in cols) + " |\n")
    if others["max"]:
        ceiling = next((m.get("max_rps_within_p99") for m in others["max"] if m.get("scenario") == "ceiling"), None)
        out.write("\n## Highest rate within the p99 bound\n\n")
        if ceiling:
            out.write(f"Load generator ceiling (fortio straight at the backend): {ceiling} rps. "
                      "A gateway at 90 % of it or more is limited by the load side, not measured.\n\n")
        else:
            out.write("The load generator's ceiling was not measured: no gateway result can be told apart from it.\n\n")
        out.write("| gateway | waf | scenario | max rps | p99 bound ms | near load ceiling |\n|---|---|---|---|---|---|\n")
        for m in others["max"]:
            near = "-"
            if ceiling and m.get("scenario") != "ceiling":
                near = "YES" if (m.get("max_rps_within_p99") or 0) >= 0.9 * ceiling else "no"
            out.write(f"| {m.get('gateway')} | {m.get('waf')} | {m.get('scenario')} | {m.get('max_rps_within_p99')} | "
                      f"{m.get('p99_bound_ms')} | {near} |\n")
    if others["websocket"]:
        out.write("\n## WebSocket\n\n| gateway | requested | held | failed | dropped | echo p99 ms | bytes per connection |\n|---|---|---|---|---|---|---|\n")
        for meta, raw in others["websocket"]:
            out.write(f"| {meta.get('gateway')} | {raw.get('requested')} | {raw.get('held_at_end')} | {raw.get('failed')} | "
                      f"{raw.get('dropped')} | {fmt((raw.get('echo') or {}).get('p99_ms'))} | {fmt(meta.get('bytes_per_connection'), 0)} |\n")
    if others["probe"]:
        out.write("\n## Configuration convergence\n\n| gateway | scenario | case | convergence ms | timed out |\n|---|---|---|---|---|\n")
        for meta, raw in others["probe"]:
            out.write(f"| {meta.get('gateway')} | {meta.get('scenario')} | {meta.get('case')} | "
                      f"{fmt(meta.get('convergence_ms'), 0)} | {raw.get('timed_out')} |\n")
    mix = load(os.path.join(run_dir, "meta", "mix.json"))
    if mix:
        expect = {e["name"]: e["expect"] for e in mix.get("http", [])}
        # Block counts are supporting evidence for the cost measurements, not a
        # detection comparison; a gateway whose rule set was not confirmed as
        # CRS v4.30.0 (80-waf.sh's probe) is marked so its counts are not read
        # against mxwaf's.
        comparable = {}
        for path in glob.glob(os.path.join(run_dir, "meta", "*.crs430-probe.json")):
            p = load(path) or {}
            comparable[p.get("gateway")] = "yes" if p.get("blocks_comparable") else "no"
        out.write("\n## WAF traffic mix (403 = blocked; WAF off is the control)\n\n"
                  "Supporting evidence for the WAF's cost, not a detection comparison. CRS 4.30.0 confirmed: the rule-set "
                  "probe passed (blank: not probed).\n\n"
                  "| gateway | waf | entry | expect | requests | 403 | other non-2xx | CRS 4.30.0 confirmed |\n"
                  "|---|---|---|---|---|---|---|---|\n")
        for r in rows:
            if r["scenario"] != "waf-mix" or r["case"] not in expect:
                continue
            codes = json.loads(r["codes"])
            blocked = codes.get("403", 0)
            confirmed = comparable.get(r["gateway"], "") if r["waf"] == "on" else ""
            out.write(f"| {r['gateway']} | {r['waf']} | {r['case']} | {expect[r['case']]} | {r['requests']} | {blocked} | "
                      f"{r['non_2xx'] - blocked} | {confirmed} |\n")
    if others["release"]:
        out.write("\n## Release scenarios\n\n"
                  "Unexpected: answers other than the expected status (2xx, or 403 for attacks) and errors; for the "
                  "attacks case, unexpected answers are attacks the WAF let through (blocked ones carry no version). "
                  "Switch to first green / last blue: ms from the change to the first green and the last blue answer. "
                  "Connections: dialed / keep-alive limit; more dials than the limit means the gateway cut connections "
                  "(fewer may still hide cuts while the pool was not full).\n\n"
                  "| gateway | waf | scenario | case | sent | statuses | unexpected | errors | versions | expected | max share error | "
                  "switch→first green ms | switch→last blue ms | connections | sessions switched | p99 ms |\n"
                  "|" + "---|" * 16 + "\n")
        for meta, raw in others["release"]:
            versions = {k: v.get("count", 0) for k, v in (raw.get("versions") or {}).items()}
            answered = sum(versions.values())
            expected = meta.get("expected") or {}
            err = None
            if expected and answered:
                err = max(abs(versions.get(k, 0) / answered - v) for k, v in expected.items())
            sw = meta.get("switch_unix_nano")
            green = (raw.get("versions") or {}).get("green") or {}
            blue = (raw.get("versions") or {}).get("blue") or {}
            fg = (green.get("first_unix_nano") - sw) / 1e6 if sw and green.get("first_unix_nano") else None
            lb = (blue.get("last_unix_nano") - sw) / 1e6 if sw and blue.get("last_unix_nano") else None
            extra = f"{raw.get('connections_dialed')}/{raw.get('connection_limit')}"
            out.write(f"| {meta.get('gateway')} | {meta.get('waf')} | {meta.get('scenario')} | {meta.get('case')} | "
                      f"{raw.get('sent')} | {json.dumps(raw.get('statuses') or {}, sort_keys=True)} | {raw.get('unexpected')} | "
                      f"{json.dumps(raw.get('errors') or {}, sort_keys=True)} | "
                      f"{json.dumps(versions, sort_keys=True)} | {json.dumps(expected, sort_keys=True) if expected else '-'} | "
                      f"{fmt(err, 4)} | {fmt(fg, 0)} | {fmt(lb, 0)} | {extra} | {raw.get('sessions_switched') if raw.get('sessions') else '-'} | "
                      f"{fmt((raw.get('latency') or {}).get('p99_ms'))} |\n")
    if others["mirror"]:
        out.write("\n## Mirroring\n\n| gateway | blue answered | green received | arrival |\n|---|---|---|---|\n")
        for m in others["mirror"]:
            out.write(f"| {m.get('gateway')} | {m.get('blue_during_mirror')} | {m.get('green_during_mirror')} | {fmt(m.get('mirror_arrival'), 4)} |\n")
    for m in others["skipped"]:
        out.write(f"\n- {m.get('gateway')}: {m.get('scenario')} skipped ({m.get('skipped')})\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
