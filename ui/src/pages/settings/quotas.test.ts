import assert from "node:assert/strict";
import { test } from "node:test";
import type { NamespaceQuota, QuotaUse } from "../../api/types.ts";
import { columnsOf, comparePressure, limitText, nearOrOver, orderKinds, overText, percentText, quotaFailure, quotaLabel, usage, usedText, worstFirst } from "./quotas.ts";

const t = (_zh: string, en: string) => en;
const q = (kind: string, used: number, limit: number, over = 0): QuotaUse => ({ kind, used, limit, over });

test("known kinds are labelled, unknown ones keep their name", () => {
  assert.equal(quotaLabel("routes", t), "Routes (HTTP/gRPC/TLS/TCP)");
  assert.equal(quotaLabel("access_entries_total", t), "Access-list entries (all gateways)");
  assert.equal(quotaLabel("widgets", t), "widgets");
  assert.equal(quotaLabel("routes", (zh) => zh), "路由（HTTP/gRPC/TLS/TCP）");
});

test("kinds follow the API's order, unknown ones after by name, each once", () => {
  assert.deepEqual(orderKinds(["zeta", "gateways", "routes", "alpha", "routes", "wafpolicies"]), ["routes", "wafpolicies", "gateways", "alpha", "zeta"]);
  const rows: NamespaceQuota[] = [
    { namespace: "a", quotas: [q("gateways", 1, 2), q("routes", 1, 0)] },
    { namespace: "b", quotas: [q("ipgroups", 0, 64), q("new-kind", 3, 0)] },
  ];
  assert.deepEqual(columnsOf(rows), ["routes", "ipgroups", "gateways", "new-kind"]);
});

test("levels: 80% is near, at the limit or anything left out is over, no limit is never near", () => {
  assert.equal(usage(q("routes", 7, 10)).level, "ok");
  assert.equal(usage(q("routes", 8, 10)).level, "near");
  assert.equal(usage(q("routes", 10, 10)).level, "over");
  assert.equal(usage(q("routes", 12, 10, 2)).level, "over");
  assert.equal(usage(q("routes", 5000, 0)).level, "ok");
  assert.equal(usage(q("routes", 3, 0, 1)).level, "over");
  // The bar stops at the end; no limit draws none.
  assert.equal(usage(q("routes", 15, 10, 5)).bar, 100);
  assert.equal(usage(q("routes", 5, 0)).bar, 0);
  assert.equal(usage(q("routes", 5, 0)).percent, null);
  // A negative limit is read as none, as the API clamps it.
  assert.equal(usage(q("routes", 5, -1)).percent, null);
});

test("no limit reads as ∞; percentages are floored, tiny ones not shown as 0", () => {
  assert.equal(limitText(0), "∞");
  assert.equal(limitText(1200), "1,200");
  assert.equal(usedText(q("routes", 3, 0), t), "3 / ∞");
  assert.equal(usedText(q("access_entries_total", 150000, 400000), t), "150,000 / 400,000 entries");
  assert.equal(percentText(usage(q("routes", 1, 1000))), "<1%");
  assert.equal(percentText(usage(q("routes", 0, 10))), "0%");
  assert.equal(percentText(usage(q("routes", 999, 1000))), "99%");
  assert.equal(percentText(usage(q("routes", 3, 0))), "");
});

test("over: objects not in effect, or routes closed for the access total", () => {
  assert.equal(overText(q("routes", 3, 3), t), null);
  assert.equal(overText(q("routes", 5, 3, 2), t)?.badge, "2 not in effect");
  assert.match(overText(q("routes", 5, 3, 2), t)?.tip ?? "", /OverQuota/);
  assert.equal(overText(q("access_entries_total", 9, 8, 4), t)?.badge, "4 routes closed");
  assert.match(overText(q("access_entries_total", 9, 8, 4), t)?.tip ?? "", /503/);
});

test("the filter keeps namespaces near or over any quota", () => {
  assert.equal(nearOrOver({ namespace: "a", quotas: [q("routes", 1, 10), q("gateways", 0, 0)] }), false);
  assert.equal(nearOrOver({ namespace: "a", quotas: [q("routes", 1, 10), q("gateways", 4, 5)] }), true);
  assert.equal(nearOrOver({ namespace: "a", quotas: [q("routes", 1, 0, 1)] }), true);
  assert.equal(nearOrOver({ namespace: "a", quotas: [] }), false);
});

test("columns sort by pressure; namespaces worst first", () => {
  const list = [q("routes", 9, 10), q("routes", 2, 10), q("routes", 12, 10, 2), q("routes", 500, 0), undefined];
  // Wrapped, as the table sorts rows: Array.sort never hands undefined to the comparator.
  const sorted = list.map((x) => ({ x })).sort((a, b) => comparePressure(a.x, b.x));
  assert.deepEqual(sorted.map(({ x }) => x && `${x.used}/${x.limit}`), [undefined, "500/0", "2/10", "9/10", "12/10"]);
  const rows: NamespaceQuota[] = [
    { namespace: "b", quotas: [q("routes", 1, 10)] },
    { namespace: "c", quotas: [q("routes", 9, 10)] },
    { namespace: "a", quotas: [q("routes", 1, 10)] },
    { namespace: "d", quotas: [q("routes", 11, 10, 1)] },
  ];
  assert.deepEqual(worstFirst(rows).map((r) => r.namespace), ["d", "c", "a", "b"]);
});

test("failures: 404 and 503 are not available, 403 not allowed, 429 busy", () => {
  assert.equal(quotaFailure(404), "unavailable");
  assert.equal(quotaFailure(503), "unavailable");
  assert.equal(quotaFailure(403), "forbidden");
  assert.equal(quotaFailure(429), "busy");
  assert.equal(quotaFailure(500), "other");
  assert.equal(quotaFailure(0), "other");
});
