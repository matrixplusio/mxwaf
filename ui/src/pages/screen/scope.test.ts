import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, type Backend } from "../../api/backend.ts";
import type { DecisionEvent, RouteSummary } from "../../api/types.ts";
import { ALL, loadScreen, MAX_NAMESPACES, pool } from "./scope.ts";

const NOW = Date.parse("2026-11-03T12:00:00Z");

function ev(id: string, minutesAgo: number, ns?: string): DecisionEvent {
  return {
    version: 1, time: new Date(NOW - minutesAgo * 60_000).toISOString(), request_id: id, config_version: "c", client: "192.0.2.1",
    method: "GET", host: "example.test", path: "/", namespace: ns, route: "r", type: "decision", phase: "request", outcome: "blocked",
    verdict_status: 403, cause: "rules", signals: [], signals_left_out: 0,
  };
}

const route = (ns: string, name: string) => ({ metadata: { namespace: ns, name } }) as unknown as RouteSummary;

// Only what the wall calls; the rest throws so an unexpected call fails the test.
function fake(spec: { list: string[] | Error; truncated?: boolean; events: Record<string, DecisionEvent[] | Error>; incomplete?: Record<string, string[]>; calls?: string[]; hang?: boolean }): Backend {
  const no = () => Promise.reject(new Error("not used"));
  return {
    info: no, eventSummary: no, eventCounts: no, listGatewayEvents: no, accessLog: no, exportAccessLog: no, getAccessLogSettings: no, putAccessLogSettings: no, getGateway: no, getRules: no, getRoute: no, listGatewayRoutes: no, listKindRoutes: no, replaceRoute: no, listReadOnlyPolicies: no, getReadOnlyPolicy: no, createRoute: no, trafficSummary: no, trafficSeries: no, trafficTop: no, trafficRegions: no, trafficRate: no, trafficPaths: no, listPolicies: no, getPolicy: no, createPolicy: no, replacePolicy: no, deletePolicy: no, listAuthPolicies: no, createAuthPolicy: no, replaceAuthPolicy: no, deleteAuthPolicy: no, listAudit: no, auditDaily: no, getAppearance: no, putAppearance: no, getTrafficSwitch: no, putTrafficSwitch: no, getGeoIP: no, downloadGeoIP: no, uploadGeoIP: no, listErrorPages: no, eventOutput: no, getAlerting: no, putAlerting: no, testAlerting: no, alertingHistory: no, getDefaults: no, previewDefaults: no, putDefaults: no, listIpGroups: no, getIpGroup: no, createIpGroup: no, replaceIpGroup: no, deleteIpGroup: no, globalIpGroups: no, quota: no, retention: no, putRetention: no, listApiTokens: no, createApiToken: no, revokeApiToken: no, certificates: no, hostConfig: no, checkHostConfig: no, checkHostRestore: no, putHostConfig: no, hostHistory: no, hostHistoryEntry: no, restoreHostConfig: no, hostFiles: no, putHostFile: no, deleteHostFile: no,
    namespaces: async () => {
      if (spec.list instanceof Error) throw spec.list;
      return { items: spec.list, truncated: spec.truncated ?? false };
    },
    listEvents: async (ns, _q, signal) => {
      spec.calls?.push(ns);
      if (spec.hang) {
        // Never answers on its own, as a stuck control plane; only the signal ends it.
        await new Promise((_, no) => signal?.addEventListener("abort", () => no(new ApiError(0, "request cancelled"))));
      }
      const v = spec.events[ns];
      if (v instanceof Error) throw v;
      return { items: v ?? [], incomplete: spec.incomplete?.[ns] };
    },
    listRoutes: async (ns) => ({ items: [route(ns, "a")] }),
    listGateways: async () => ({ items: [] }),
  };
}

test("all namespaces are merged newest first; one refusal does not blank the rest", async () => {
  const b = fake({
    list: ["shop", "edge", "secret"],
    events: { shop: [ev("s1", 30), ev("s2", 5)], edge: [ev("e1", 10, "edge")], secret: new ApiError(403, "forbidden") },
  });
  const d = await loadScreen(b, ALL, "shop", true, NOW, 48);
  assert.deepEqual(d.events?.map((e) => e.request_id), ["s2", "e1", "s1"]);
  assert.deepEqual(d.events?.map((e) => e.namespace), ["shop", "edge", "shop"]);
  assert.deepEqual(d.failed, [{ namespace: "secret", what: "events", status: 403 }]);
  assert.equal(d.routes?.length, 3);
  assert.equal(d.leftOut, 0);
});

test("past the cap and a truncated list are reported, never widened", async () => {
  const names = Array.from({ length: MAX_NAMESPACES + 3 }, (_, i) => `ns-${i}`);
  const calls: string[] = [];
  const d = await loadScreen(fake({ list: names, truncated: true, events: {}, calls }), ALL, "x", true, NOW, 48);
  assert.equal(d.namespaces.length, MAX_NAMESPACES);
  assert.equal(d.leftOut, 3);
  assert.equal(d.truncated, true);
  assert.deepEqual([...new Set(calls)].sort(), names.slice(0, MAX_NAMESPACES).sort());
});

test("an unreadable list falls back to the console's namespace and says so", async () => {
  const d = await loadScreen(fake({ list: new ApiError(403, "no"), events: { shop: [ev("s1", 1)] } }), ALL, "shop", true, NOW, 48);
  assert.deepEqual(d.namespaces, ["shop"]);
  assert.equal(d.listFailed, 403);
  assert.equal(d.events?.length, 1);
});

test("no namespace answering is not the same as no events", async () => {
  const d = await loadScreen(fake({ list: ["a"], events: { a: new ApiError(503, "down") } }), ALL, "a", true, NOW, 48);
  assert.equal(d.events, null);
  const off = await loadScreen(fake({ list: ["a"], events: {} }), ALL, "a", false, NOW, 48);
  assert.equal(off.events, null);
  assert.deepEqual(off.failed, []);
});

test("the pool keeps at most the limit in flight and the input order", async () => {
  let live = 0;
  let peak = 0;
  const r = await pool([5, 1, 4, 2, 3, 0], 2, async (x) => {
    live++;
    peak = Math.max(peak, live);
    await new Promise((ok) => setTimeout(ok, x));
    live--;
    if (x === 4) throw new Error("four");
    return x * 10;
  });
  assert.equal(peak, 2);
  assert.deepEqual(r.map((x) => (x.status === "fulfilled" ? x.value : "err")), [50, 10, "err", 20, 30, 0]);
});

test("an empty answer that says it is incomplete is not a clean zero", async () => {
  const d = await loadScreen(fake({ list: ["shop", "edge"], events: {}, incomplete: { edge: ["gateway-not-ready", "gateway-not-ready"], shop: ["not-served-now"] } }), ALL, "shop", true, NOW, 48);
  assert.deepEqual(d.events, []);
  assert.equal(d.eventsPartial, true);
  // not-served-now is an answer (no route served there), not a gap: listed apart.
  assert.deepEqual(d.incomplete, [{ namespace: "edge", code: "gateway-not-ready" }]);
  assert.deepEqual(d.unserved, ["shop"]);
});

test("namespaces no gateway serves, or that are gone, do not make the counts partial", async () => {
  const d = await loadScreen(fake({ list: ["shop", "idle", "gone"], events: { shop: [ev("1", 5, "shop")], gone: new ApiError(404, "no such namespace") }, incomplete: { idle: ["not-served-now"] } }), ALL, "shop", true, NOW, 48);
  assert.equal(d.eventsPartial, false);
  assert.deepEqual(d.unserved, ["gone", "idle"]);
  assert.deepEqual(d.failed, []);
  assert.equal(d.events?.length, 1);
});

test("a failed namespace or a cut list makes the counts partial; a full clean answer does not", async () => {
  const clean = await loadScreen(fake({ list: ["a", "b"], events: {} }), ALL, "a", true, NOW, 48);
  assert.equal(clean.eventsPartial, false);
  assert.equal(clean.routesPartial, false);
  const failed = await loadScreen(fake({ list: ["a", "b"], events: { b: new ApiError(403, "no") } }), ALL, "a", true, NOW, 48);
  assert.equal(failed.eventsPartial, true);
  assert.equal(failed.routesPartial, false);
  const cut = await loadScreen(fake({ list: ["a"], truncated: true, events: {} }), ALL, "a", true, NOW, 48);
  assert.equal(cut.eventsPartial, true);
  assert.equal(cut.routesPartial, true);
});

test("an aborted load rejects instead of passing for an answer full of failures", async () => {
  const ctrl = new AbortController();
  const p = loadScreen(fake({ list: ["a", "b"], events: {}, hang: true }), ALL, "a", true, NOW, 48, ctrl.signal);
  setTimeout(() => ctrl.abort(), 5);
  await assert.rejects(p, (e: unknown) => e instanceof ApiError && e.status === 0);
});
