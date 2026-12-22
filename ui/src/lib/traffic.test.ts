import assert from "node:assert/strict";
import { test } from "node:test";
import { isPrivateAddress, minuteIso, numbers, perSecond, rangeFor, regionLabel, stepFor, trafficOn, unplacedLines } from "./traffic.ts";
import type { Info, TrafficSummary } from "../api/types.ts";

test("times go on whole minutes, without fractions", () => {
  assert.equal(minuteIso(Date.parse("2026-11-12T08:31:42.517Z")), "2026-11-12T08:31:00Z");
  assert.deepEqual(rangeFor(2, Date.parse("2026-11-12T08:31:42Z")), { from: "2026-11-12T06:31:00Z" });
  assert.equal(stepFor(1), "minute");
  assert.equal(stepFor(24), "hour");
});

test("statistics count as on only where the installation turned them on", () => {
  const base: Info = { mode: "kubernetes", writable: true, eventStore: true };
  assert.equal(trafficOn(base), false);
  assert.equal(trafficOn({ ...base, traffic: { enabled: false, regions: false } }), false);
  assert.equal(trafficOn({ ...base, traffic: { enabled: true, regions: false } }), true);
  assert.equal(trafficOn({ ...base, eventStore: false, traffic: { enabled: true, regions: false } }), false);
  assert.equal(trafficOn({ ...base, mode: "file", traffic: { enabled: true, regions: false } }), false);
});

const group = (x4: number, x5: number) => ({ "1xx": 0, "2xx": 0, "3xx": 0, "4xx": x4, "5xx": x5, none: 0 });

test("4xx and 5xx add the WAF's replies to upstream's, and a missing summary marks the counts partial", () => {
  const s: TrafficSummary = {
    from: "", to: "", requests: 1000, pageViews: 300,
    visitors: { value: 40, estimate: true }, addresses: { value: 9, estimate: true },
    outcomes: { blocked: 12, recorded: 3, unjudged: 1 },
    status: { waf: group(12, 0), upstream: group(20, 2) },
    wafLatency: { p50Micros: 100, p95Micros: 900, p99Micros: 2500, overflow: false, estimate: true },
    coverage: { expected: 10, received: 9, partsMissing: 0, settledTo: "" },
    incomplete: [],
  };
  const n = numbers(s);
  assert.equal(n.e4xx, 32);
  assert.equal(n.byWaf4xx, 12);
  assert.equal(n.e5xx, 2);
  assert.equal(n.p99ms, 2.5);
  assert.equal(n.partial, true);
  assert.equal(numbers({ ...s, coverage: { ...s.coverage, received: 10 } }).partial, false);
});

test("the live rate is per second, and a slot no gateway reported is not taken for a drop to zero", () => {
  const r = perSecond({ step: 5, times: ["a", "b", "c"], requests: [50, 100, 0], blocked: [0, 0, 0], instances: [2, 2, 0], expectedInstances: 2, incomplete: [] });
  assert.deepEqual(r.values, [10, 20, 0]);
  assert.equal(r.current, 20);
  assert.equal(perSecond({ step: 5, times: ["a"], requests: [0], blocked: [0], instances: [0], expectedInstances: 0, incomplete: [] }).current, null);
});

test("region codes read as names, a subdivision after its country", () => {
  assert.equal(regionLabel("US", "en"), "United States");
  assert.equal(regionLabel("CN-BJ", "en"), "China · BJ");
  assert.equal(regionLabel("CN", "zh"), "中国");
  // Not a region the browser knows: the code itself, never an exception.
  assert.equal(regionLabel("XX", "en"), "XX");
});

test("private addresses are told apart from public ones", () => {
  for (const a of ["127.0.0.1", "10.0.0.1", "172.16.0.1", "169.254.1.1", "::1", "fd00::1", "fc12::1", "fe80::1", "::ffff:10.0.0.1", "[::1]"]) assert.equal(isPrivateAddress(a), true, a);
  for (const a of ["8.8.8.8", "203.0.113.9", "2001:db8::1", "fec0::1", "", null, undefined]) assert.equal(isPrivateAddress(a), false, String(a));
});

test("what could not be placed: private addresses apart from the unknown", () => {
  const t = (zh: string) => zh;
  assert.deepEqual(unplacedLines(0, 120, 0, t), ["全部来自内网地址，无法定位地区（120 个请求）"]);
  assert.deepEqual(unplacedLines(0, 120, 5, t), ["120 个请求来自内网地址，无法定位地区", "5 个请求的来源地区未知"]);
  assert.deepEqual(unplacedLines(30, 120, 5, t), ["另有 120 个请求来自内网地址，无法定位地区", "另有 5 个请求的来源地区未知"]);
  assert.deepEqual(unplacedLines(30, 0, 0, t), []);
});
