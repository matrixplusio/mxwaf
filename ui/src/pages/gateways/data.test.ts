import assert from "node:assert/strict";
import { test } from "node:test";
import type { RouteSummary } from "../../api/types.ts";
import { attachedTo, foldGroups, ruleGroup, ruleGroups } from "./data.ts";

test("a rule falls into its first attack or anomaly tag", () => {
  assert.equal(ruleGroup({ id: 1, tags: ["paranoia-level/1", "attack-sqli", "attack-xss"] }), "sqli");
  assert.equal(ruleGroup({ id: 2, tags: ["anomaly-evaluation"] }), "anomaly");
  assert.equal(ruleGroup({ id: 3 }), "other");
});

test("removed rules do not count; groups sort by size", () => {
  const g = ruleGroups([{ id: 1, tags: ["attack-xss"] }, { id: 2, tags: ["attack-sqli"] }, { id: 3, tags: ["attack-sqli"] }, { id: 4, tags: ["attack-sqli"], removed: true }]);
  assert.deepEqual(g, [{ key: "sqli", count: 2 }, { key: "xss", count: 1 }]);
});

test("beyond five groups the rest folds into one slice that keeps the total", () => {
  const groups = ["a", "b", "c", "d", "e", "f", "g"].map((key, i) => ({ key, count: 10 - i }));
  const f = foldGroups(groups);
  assert.equal(f.length, 6);
  assert.deepEqual(f[5], { key: "_rest", count: 9 });
  assert.equal(f.reduce((n, x) => n + x.count, 0), groups.reduce((n, x) => n + x.count, 0));
});

test("routes attach by name and namespace, defaulting to the route's own", () => {
  const r = (name: string, gw: { namespace?: string; name: string }): RouteSummary => ({ metadata: { namespace: "shop", name }, gateways: [{ gateway: gw }] });
  const rows = attachedTo([r("a", { namespace: "edge", name: "public" }), r("b", { name: "public" }), r("c", { namespace: "edge", name: "internal" })], "edge", "public");
  assert.deepEqual(rows.map((x) => x.metadata.name), ["a"]);
});
