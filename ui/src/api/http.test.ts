import assert from "node:assert/strict";
import { test } from "node:test";
import { eventParams, httpBackend, slots, trafficParams, withAlertingFields, withAudit, withEventFields, withItems } from "./http.ts";
import { eventsToCsv } from "../lib/events.ts";
import { wasPassed } from "../lib/reasons.ts";
import type { WafEvent } from "./types.ts";

test("a null list reads as an empty one", () => {
  assert.deepEqual(withItems({ items: null as never }).items, []);
  assert.deepEqual(withItems({ items: [1] }).items, [1]);
});

test("a list follows its pages, so nothing past the first reads as absent", async () => {
  const seen: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    seen.push(url);
    const first = !url.includes("continue=");
    return new Response(JSON.stringify(first ? { items: [1], continue: "a b" } : { items: [2] }));
  }) as typeof fetch;
  try {
    const page = await httpBackend("t", () => {}).listGateways();
    assert.deepEqual(page.items, [1, 2]);
    assert.equal(page.continue, undefined);
    assert.equal(seen[1], "/api/v1/gateways?continue=a%20b");
  } finally {
    globalThis.fetch = real;
  }
});

test("the session goes as the cookie, and only unsafe requests carry the CSRF token", async () => {
  const seen: { method: string; headers: Record<string, string>; credentials?: string }[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    seen.push({ method: init.method ?? "GET", headers: init.headers as Record<string, string>, credentials: init.credentials });
    return init.method === "DELETE" ? new Response(null, { status: 204 }) : new Response(JSON.stringify({ items: [] }));
  }) as typeof fetch;
  try {
    const b = httpBackend("csrf-1", () => {});
    await b.info();
    await b.deletePolicy("waf", "ns", "a", "1", "u");
    assert.equal(seen[0]?.headers["X-MXWAF-CSRF"], undefined);
    assert.equal(seen[1]?.headers["X-MXWAF-CSRF"], "csrf-1");
    for (const s of seen) {
      assert.equal(s.headers.Authorization, undefined);
      assert.equal(s.credentials, "same-origin");
    }
  } finally {
    globalThis.fetch = real;
  }
});

test("event filters are encoded, and empty ones left out", () => {
  assert.equal(eventParams({ type: "uninspected", reason: "", route: "a b", limit: 5 }), "?type=uninspected&route=a+b&limit=5");
  assert.equal(eventParams({}), "");
});

test("an event answer keeps what it says it may lack, and null lists read as empty", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ items: null, incomplete: ["not-served-now"] }))) as unknown as typeof fetch;
  try {
    const page = await httpBackend("t", () => {}).listEvents("ns", { type: "decision" });
    assert.deepEqual(page.items, []);
    assert.deepEqual(page.incomplete, ["not-served-now"]);
  } finally {
    globalThis.fetch = real;
  }
});

// As the API sends them: what is empty is left out.
const asSent = (e: object) => withEventFields({ items: [e as WafEvent] }).items[0] as WafEvent;
const head = { time: "2026-11-02T00:00:00Z", request_id: "r", config_version: "", client: null, method: "GET", host: "h", path: "/" };

test("a pass with no status reads as a pass", () => {
  const e = asSent({ ...head, type: "uninspected", reason: "route-off" });
  assert.equal(wasPassed(e), true);
  assert.match(eventsToCsv([e]), /"passed"/);
});

test("an allowed decision with no cause can be exported", () => {
  const e = asSent({ ...head, type: "decision", phase: "request", outcome: "allowed", signals: [{ id: "body-truncated", layer: "parser" }] });
  assert.match(eventsToCsv([e]), /"allowed"/);
});

test("the audit note leaves out what is empty", () => {
  assert.deepEqual(withAudit(undefined), {});
  assert.deepEqual(withAudit({ reason: "", event: "" }), {});
  assert.deepEqual(withAudit({ reason: "search box", event: "r-1" }), { audit: { reason: "search box", event: "r-1" } });
  assert.deepEqual(withAudit({ reason: "", event: "r-1" }), { audit: { event: "r-1" } });
});

test("event and traffic reads go two at a time, as the API takes them from one caller", async () => {
  let running = 0;
  let most = 0;
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    running++;
    most = Math.max(most, running);
    await new Promise((r) => setTimeout(r, 5));
    running--;
    return new Response(JSON.stringify(url.includes("/traffic/") ? { items: [], incomplete: [] } : { items: [] }));
  }) as typeof fetch;
  try {
    const b = httpBackend("t", () => {});
    const view = { namespaces: ["shop"] };
    await Promise.all([
      b.listEvents("shop", { type: "blocked" }),
      b.listEvents("edge", { type: "blocked" }),
      b.eventSummary("shop", {}),
      b.trafficSummary(view, {}),
      b.trafficTop(view, {}, "os"),
    ]);
    assert.equal(most, 2);
  } finally {
    globalThis.fetch = real;
  }
});

test("a cancelled wait for a query slot gives up without taking one", async () => {
  const take = slots(1);
  const release = await take();
  const stop = new AbortController();
  const waiting = take(stop.signal);
  stop.abort();
  await assert.rejects(waiting);
  release();
  // The slot is free again: the cancelled wait did not keep it.
  const again = await take();
  again();
});

test("a traffic view names its namespaces and routes, and leaves out what is unset", () => {
  assert.equal(trafficParams({ namespaces: ["a", "b"] }, {}), "?namespaces=a%2Cb");
  assert.equal(
    trafficParams({ namespaces: ["a"], routes: ["a/web"] }, { from: "2026-11-12T00:00:00.000Z" }, { step: "hour", limit: undefined }),
    "?namespaces=a&routes=a%2Fweb&from=2026-11-12T00%3A00%3A00.000Z&step=hour",
  );
});

test("alert settings: absent lists and rules read as empty ones", () => {
  const v = withAlertingFields({ settings: { channels: [{ id: "m", type: "email", enabled: true, email: { host: "smtp.example.com", port: 465, from: "a@example.com" } }] }, configMapVersion: "1", secretVersion: "2", configMap: "x/y", secret: "x/y", enabled: false } as never);
  assert.deepEqual(v.settings.rules, { attack: {}, gateway: {}, certificate: {}, events: {} });
  assert.deepEqual(v.settings.channels[0]?.categories, []);
  assert.deepEqual(v.settings.channels[0]?.email?.to, []);
  assert.deepEqual([v.secrets, v.urls, v.allowedHosts, v.unavailable], [{}, {}, [], []]);
  assert.deepEqual(v.defaults.certificate, {});
});

test("an alert write carries only the secrets named, with both versions and the CSRF token", async () => {
  const seen: { url: string; method?: string; body?: string; headers?: Record<string, string> }[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    seen.push({ url, method: init.method, body: init.body as string, headers: init.headers as Record<string, string> });
    return new Response(JSON.stringify(url.endsWith("/test") ? { sent: true } : { settings: { rules: {} }, configMapVersion: "2", secretVersion: "3" }));
  }) as typeof fetch;
  try {
    const b = httpBackend("csrf-a", () => {});
    const settings = { channels: [], rules: { attack: {}, gateway: {}, certificate: {}, events: {} } };
    await b.putAlerting({ settings, secrets: { "ops.url": "" }, configMapVersion: "1", secretVersion: "2" });
    assert.equal(seen[0]?.url, "/api/v1/settings/alerting");
    assert.equal(seen[0]?.method, "PUT");
    assert.deepEqual(JSON.parse(seen[0]?.body ?? ""), { settings, secrets: { "ops.url": "" }, configMapVersion: "1", secretVersion: "2" });
    assert.ok(Object.values(seen[0]?.headers ?? {}).includes("csrf-a"));
    assert.deepEqual(await b.testAlerting("ops"), { sent: true });
    assert.deepEqual(JSON.parse(seen[1]?.body ?? ""), { channel: "ops" });
  } finally {
    globalThis.fetch = real;
  }
});

test("quotas: a namespace's or the platform's, null lists read as empty", async () => {
  const seen: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    seen.push(url);
    return new Response(JSON.stringify(url.endsWith("/api/v1/quota")
      ? { namespaces: [{ namespace: "a", quotas: null }], total: [{ kind: "gateways_total", used: 1, limit: 0, over: 0 }] }
      : { namespaces: null }));
  }) as typeof fetch;
  try {
    const b = httpBackend("t", () => {});
    assert.deepEqual(await b.quota("a b"), { namespaces: [] });
    const all = await b.quota(null);
    assert.deepEqual(all.namespaces, [{ namespace: "a", quotas: [] }]);
    assert.equal(all.total?.[0]?.kind, "gateways_total");
    assert.deepEqual(seen, ["/api/v1/namespaces/a%20b/quota", "/api/v1/quota"]);
  } finally {
    globalThis.fetch = real;
  }
});
