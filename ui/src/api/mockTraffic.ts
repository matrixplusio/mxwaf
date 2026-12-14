import type { TrafficCoverage, TrafficDimension, TrafficPath, TrafficPathSort, TrafficPaths, TrafficRange, TrafficRate, TrafficRegions, TrafficSeries, TrafficStep, TrafficSummary, TrafficTop, TrafficView } from "./types.ts";

// Sample traffic in the shapes the management API answers, for the sample backend only. A
// repeatable wave, so numbers stay put across reloads; the views read it exactly as they
// read a real control plane.
function wave(i: number, base: number, swing: number, seed: number): number {
  const noise = Math.abs(Math.sin(i * 12.9898 + seed) * 43758.5453) % 1;
  return Math.round(base + swing * (Math.sin(i / 4 + seed) + 1) + base * 0.4 * noise);
}

const MINUTE = 60_000;
const STEP_MS: Record<TrafficStep, number> = { minute: MINUTE, hour: 60 * MINUTE, day: 24 * 60 * MINUTE };

// A view's share of the sample: each namespace a fixed weight, a route a tenth of it.
function weight(view: TrafficView): number {
  const ns = view.namespaces.reduce((n, x) => n + (x === "shop" ? 1 : 0.35), 0);
  return view.routes?.length ? ns * 0.1 * view.routes.length : ns;
}

function span(range: TrafficRange, now: number): { from: number; to: number } {
  const to = range.to ? Date.parse(range.to) : Math.floor(now / MINUTE) * MINUTE;
  return { from: range.from ? Date.parse(range.from) : to - 60 * MINUTE, to };
}

const perMinute = (i: number) => wave(i, 520, 240, 1);

function coverage(minutes: number, now: number): TrafficCoverage {
  return { expected: minutes * 2, received: minutes * 2, partsMissing: 0, settledTo: new Date(Math.floor(now / MINUTE) * MINUTE - 2 * MINUTE).toISOString() };
}

function requestsIn(from: number, to: number, w: number): number {
  let n = 0;
  for (let m = from; m < to; m += MINUTE) n += perMinute(m / MINUTE);
  return Math.round(n * w);
}

export function mockSummary(view: TrafficView, range: TrafficRange, now: number): TrafficSummary {
  const { from, to } = span(range, now);
  const w = weight(view);
  const requests = requestsIn(from, to, w);
  const share = (f: number) => Math.round(requests * f);
  return {
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    requests,
    pageViews: share(0.31),
    visitors: { value: share(0.024), estimate: true },
    addresses: { value: share(0.0048), estimate: true },
    outcomes: { blocked: share(0.011), recorded: share(0.004), unjudged: share(0.0007) },
    status: {
      waf: { "1xx": 0, "2xx": 0, "3xx": share(0.002), "4xx": share(0.011), "5xx": 0, none: 0 },
      upstream: { "1xx": 0, "2xx": share(0.93), "3xx": share(0.03), "4xx": share(0.024), "5xx": share(0.0002), none: share(0.0001) },
    },
    wafLatency: { p50Micros: 180, p95Micros: 820, p99Micros: 1800, overflow: false, estimate: true },
    coverage: coverage(Math.round((to - from) / MINUTE), now),
    incomplete: [],
  };
}

export function mockSeries(view: TrafficView, range: TrafficRange, step: TrafficStep, metrics: string[], now: number): TrafficSeries {
  const { from, to } = span(range, now);
  const size = STEP_MS[step];
  const w = weight(view);
  const times: string[] = [];
  for (let t = Math.floor(from / size) * size; t < to; t += size) times.push(new Date(t).toISOString());
  const series: Record<string, number[]> = {};
  for (const m of metrics) {
    const f = m === "requests" ? 1 : m === "blocked" ? 0.011 : m === "pageViews" ? 0.31 : 0.005;
    series[m] = times.map((t) => Math.round(requestsIn(Date.parse(t), Math.min(Date.parse(t) + size, to), w) * f));
  }
  const zeros = times.map(() => 0);
  return { step, times, series, coverage: { expected: times.map(() => 2), received: times.map(() => 2), partsMissing: zeros, settledTo: coverage(0, now).settledTo }, incomplete: [] };
}

// Reserved example names (RFC 2606), so no real site appears in the sample.
const TOPS: Record<TrafficDimension, [string, number][]> = {
  os: [["Windows", 0.39], ["macOS", 0.23], ["Android", 0.14], ["iOS", 0.1], ["Linux", 0.03], ["Bot", 0.06]],
  browser: [["Chrome", 0.53], ["Safari", 0.19], ["Edge", 0.08], ["Firefox", 0.05], ["Other", 0.1]],
  status: [["200", 0.9], ["404", 0.021], ["403", 0.011], ["302", 0.03], ["304", 0.012], ["502", 0.0002]],
  "referrer-host": [["www.example.com", 0.13], ["search.example.net", 0.047], ["news.example.org", 0.015], ["m.example.com", 0.009]],
  "referrer-page": [["https://www.example.com/", 0.07], ["https://search.example.net/", 0.03], ["https://news.example.org/tech/{n}/review", 0.009]],
  host: [["shop.example.test", 0.56], ["api.example.test", 0.28], ["static.example.test", 0.15]],
  page: [["/", 0.21], ["/api/orders", 0.11], ["/search", 0.08], ["/static/app.js", 0.04], ["/api/login", 0.011], ["/item/{id}", 0.09]],
};

export function mockTop(view: TrafficView, range: TrafficRange, dimension: TrafficDimension, limit: number, now: number): TrafficTop {
  const s = mockSummary(view, range, now);
  const items = TOPS[dimension].slice(0, limit).map(([key, f]) => ({
    key,
    count: Math.round(s.requests * f),
    ...(dimension === "status" ? { group: key === "403" ? ("waf" as const) : ("upstream" as const) } : {}),
  }));
  const listed = items.reduce((n, x) => n + x.count, 0);
  return { dimension, items, other: Math.max(0, s.requests - listed), total: s.requests, coverage: s.coverage, incomplete: [] };
}

// The mock's info says regions are not available (no mmdb): so do its answers.
export function mockRegions(view: TrafficView, range: TrafficRange, kind: "all" | "blocked", now: number): TrafficRegions {
  const s = mockSummary(view, range, now);
  return { kind, scope: "world", available: false, items: [], unknown: 0, unresolved: kind === "all" ? s.requests : s.outcomes.blocked, coverage: s.coverage, incomplete: [] };
}

export function mockRate(view: TrafficView, seconds: number, now: number): TrafficRate {
  const n = Math.floor(seconds / 5);
  const end = Math.floor(now / 5000) * 5000;
  const w = weight(view);
  const times: string[] = [];
  const requests: number[] = [];
  const blocked: number[] = [];
  for (let i = n; i > 0; i--) {
    const t = end - i * 5000;
    times.push(new Date(t).toISOString());
    const r = Math.round(wave(t / 5000, 40, 18, 4) * w);
    requests.push(r);
    blocked.push(Math.round(r * 0.011));
  }
  return { step: 5, times, requests, blocked, instances: times.map(() => 2), expectedInstances: 2, incomplete: [] };
}

// Folded paths per route, as the module folds them; each a fixed share of its route.
const PATHS: Record<string, [string, number, number][]> = {
  storefront: [["/", 0.34, 0.0002], ["/search", 0.12, 0.031], ["/item/{id}", 0.21, 0.001], ["/static/{file}", 0.26, 0], ["/login", 0.03, 0.07]],
  checkout: [["/api/cart", 0.41, 0.004], ["/api/orders", 0.33, 0.018], ["/api/pay/{id}", 0.2, 0.002]],
  "partner-api": [["/v1/orders", 0.52, 0.009], ["/v1/orders/{id}", 0.31, 0.003], ["/v1/upload", 0.08, 0.02]],
  assets: [["/static/{file}", 0.97, 0]],
};

export function mockPaths(view: TrafficView, range: TrafficRange, sort: TrafficPathSort, limit: number, now: number): TrafficPaths {
  const s = mockSummary(view, range, now);
  const ns = view.namespaces[0] ?? "shop";
  const named = view.routes?.map((r) => r.split("/")[1] ?? r);
  const routes = Object.keys(PATHS).filter((r) => !named || named.includes(r));
  const per = routes.length ? s.requests / routes.length : 0;
  const items: TrafficPath[] = routes.flatMap((route, ri) => (PATHS[route] ?? []).map(([path, f, b], i) => ({
    namespace: ns,
    route,
    path,
    requests: Math.round(per * f),
    blocked: Math.round(per * f * b),
    lastSeen: new Date(Math.floor(now / MINUTE) * MINUTE - (ri * 7 + i * 3) * MINUTE).toISOString(),
  })));
  const key: Record<TrafficPathSort, (p: TrafficPath) => number> = { requests: (p) => p.requests, blocked: (p) => p.blocked, "last-seen": (p) => Date.parse(p.lastSeen) };
  items.sort((a, b) => key[sort](b) - key[sort](a));
  return { sketchFrom: s.from, sketchTo: s.to, estimate: true, items: items.slice(0, limit), coverage: s.coverage, incomplete: [] };
}
