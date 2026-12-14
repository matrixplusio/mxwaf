import assert from "node:assert/strict";
import { test } from "node:test";
import type { DecisionEvent, Route } from "../../api/types.ts";
import { HOUR, listEvents, modeCounts, sumHourly } from "./listData.ts";

const NOW = Date.parse("2026-11-02T12:30:00Z");
const SINCE = "2026-11-02T00:00:00Z";
const ev = (route: string | undefined, outcome: DecisionEvent["outcome"], ago: number): DecisionEvent => ({
  version: 1,
  time: new Date(NOW - ago).toISOString(),
  request_id: "r",
  config_version: "",
  client: null,
  method: "GET",
  host: "h",
  path: "/",
  route,
  type: "decision",
  phase: "request",
  outcome,
  verdict_status: null,
  cause: "",
  signals: [],
  signals_left_out: 0,
});

test("hits go to their route and hour; allowed decisions do not count", () => {
  const d = listEvents([ev("a", "blocked", 10_000), ev("a", "flagged", 2 * HOUR), ev("b", "allowed", 0), ev(undefined, "blocked", 0)], false, NOW, SINCE);
  const a = d.byRoute.get("a");
  assert.equal(a?.total, 2);
  assert.equal(a?.hourly[23], 1);
  assert.equal(a?.hourly[21], 1);
  assert.equal(a?.blockedToday, 1);
  assert.equal(d.byRoute.has("b"), false);
  assert.equal(d.unattributed, 1);
  // The unattributed block still counts towards the namespace's total.
  assert.equal(d.blockedToday, 2);
});

test("yesterday's blocks are not today's; a cut page that ends today makes today partial", () => {
  const d = listEvents([ev("a", "blocked", 14 * HOUR)], false, NOW, SINCE);
  assert.equal(d.blockedToday, 0);
  assert.equal(d.byRoute.get("a")?.total, 1);
  assert.equal(listEvents([ev("a", "blocked", HOUR)], true, NOW, SINCE).todayPartial, true);
  assert.equal(listEvents([ev("a", "blocked", 14 * HOUR)], true, NOW, SINCE).todayPartial, false);
});

test("sumHourly adds routes hour by hour and skips missing ones", () => {
  const d = listEvents([ev("a", "blocked", 0), ev("b", "blocked", 0), ev("b", "blocked", HOUR)], false, NOW, SINCE);
  const s = sumHourly([d.byRoute.get("a"), d.byRoute.get("b"), undefined]);
  assert.equal(s[23], 2);
  assert.equal(s[22], 1);
});

test("modes are counted per route; unread and mixed fall into other", () => {
  const r = (modes: ("Block" | "Observe" | "Off")[]): Route => ({
    metadata: { namespace: "n", name: "x" },
    attachments: [{ served: true, rules: modes.map((mode) => ({ waf: { mode } })) }],
  });
  const m = modeCounts(["a", "b", "c", "d"], new Map([["a", r(["Block"])], ["b", r(["Observe"])], ["c", r(["Block", "Off"])]]));
  assert.deepEqual(m, { Block: 1, Observe: 1, Off: 0, other: 2 });
});
