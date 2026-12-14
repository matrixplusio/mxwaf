import type { DraftApi } from "../../api/backend.ts";
import type { Ranked } from "../../api/types.ts";
import { bucketsFor } from "./data.ts";

// Sample numbers for what the management API cannot answer yet. Every place that shows
// them carries the "not wired" mark. A repeatable wave, so numbers stay put across reloads.
function wave(i: number, base: number, swing: number, seed: number): number {
  const noise = Math.abs(Math.sin(i * 12.9898 + seed) * 43758.5453) % 1;
  return Math.round(base + swing * (Math.sin(i / 4 + seed) + 1) + base * 0.4 * noise);
}

export interface TrafficSample {
  requests: number;
  pv: number;
  uv: number;
  ips: number;
  p99ms: number;
  e4xx: number;
  e5xx: number;
  blocked4xx: number;
  series: { times: string[]; values: number[]; step: number };
  world: Ranked[];
  china: Ranked[];
  worldBlocked: Ranked[];
  chinaBlocked: Ranked[];
  clients: Ranked[];
  statuses: Ranked[];
  pages: Ranked[];
  qps: number[];
  rateLimited: number;
  challenged: number;
  attackRegions: Ranked[];
  systems: Ranked[];
  browsers: Ranked[];
  referDomains: Ranked[];
  referPages: Ranked[];
  hosts: Ranked[];
  // Per-module trends with no API yet, on the same buckets as the real ones.
  rateTrend: number[];
  challengeTrend: number[];
  rateTop: Ranked[];
  challengeTop: Ranked[];
  aclRules: Ranked[];
}

export const COUNTRY: Record<string, { zh: string; en: string }> = {
  CN: { zh: "中国", en: "China" },
  US: { zh: "美国", en: "United States" },
  NL: { zh: "荷兰", en: "Netherlands" },
  DE: { zh: "德国", en: "Germany" },
  SG: { zh: "新加坡", en: "Singapore" },
  RO: { zh: "罗马尼亚", en: "Romania" },
  GB: { zh: "英国", en: "United Kingdom" },
  JP: { zh: "日本", en: "Japan" },
};

// The next live QPS reading; i keeps counting so the bars move on every tick.
export function qpsAt(i: number): number {
  return wave(i, 150, 50, 4);
}

// A quiet line with a few bursts, as a rate limit or a challenge looks over a day.
function bursts(n: number, seed: number, size: number): number[] {
  return Array.from({ length: n }, (_, i) => {
    const hit = Math.abs(Math.sin((i + seed) * 7.31)) > 0.93 ? size : 0;
    return Math.max(0, Math.round(wave(i, 1, 1, seed) * 0.4 + hit * (0.6 + 0.4 * Math.abs(Math.cos(i + seed)))));
  });
}

const CHINA: [string, number][] = [["广东", 4120], ["北京", 2610], ["上海", 1980], ["浙江", 1302], ["江苏", 911], ["四川", 488], ["湖北", 291]];

function localSeries(hours: number, now: number): TrafficSample["series"] {
  const { start, step, n } = bucketsFor(hours, now);
  const scale = step / 3_600_000;
  const values = Array.from({ length: n }, (_, i) => Math.round(wave(i, 32_000, 14_000, 1) * scale));
  return { times: values.map((_, i) => new Date(start + i * step).toISOString()), values, step };
}

// Draft endpoints when the sample backend has them; local constants otherwise.
export async function trafficSample(draft: DraftApi | undefined, namespace: string, hours: number, route: string | undefined, now: number): Promise<TrafficSample> {
  const local = localSeries(hours, now);
  let series = local;
  let world: Ranked[] = [["CN", 11702], ["NL", 667], ["US", 165], ["GB", 56], ["SG", 19], ["DE", 12], ["JP", 9]].map(([key, count]) => ({ key: String(key), count: Number(count) }));
  let statuses: Ranked[] = [["200", 1_102_345], ["404", 27_140], ["403", 12_480], ["302", 9_020], ["502", 226]].map(([key, count]) => ({ key: String(key), count: Number(count) }));
  let pages: Ranked[] = [["/", 79_610], ["/api/orders", 42_001], ["/search", 31_244], ["/static/app.js", 13_311], ["/api/login", 4_120]].map(([key, count]) => ({ key: String(key), count: Number(count) }));
  let rateLimited = 1_342;
  let challenged = 2_314;
  // Documentation addresses only (RFC 5737), never anyone's real source.
  let rateTop: Ranked[] = [["192.0.2.61", 902], ["203.0.113.42", 318], ["203.0.113.130", 64], ["198.51.100.17", 22], ["192.0.2.200", 9]].map(([key, count]) => ({ key: String(key), count: Number(count) }));
  let challengeTop: Ranked[] = [["198.51.100.88", 77], ["198.51.100.23", 41], ["203.0.113.77", 18], ["192.0.2.14", 6], ["198.51.100.140", 3]].map(([key, count]) => ({ key: String(key), count: Number(count) }));
  if (draft) {
    const s = await draft.stats(namespace, { hours, route });
    const times = s.series.map((p) => p.time);
    const step = times.length > 1 ? Date.parse(times[1] ?? "") - Date.parse(times[0] ?? "") : 3_600_000;
    series = { times, values: s.series.map((p) => p.requests), step };
    world = s.countries;
    statuses = s.statuses;
    pages = s.topPaths;
    const [actions, challenges] = await Promise.all([draft.sourceActions(namespace), draft.challengeStats(namespace, hours)]);
    rateLimited = actions.filter((a) => a.action === "ban").reduce((n, a) => n + a.hits, 0);
    challenged = challenges.reduce((n, c) => n + c.issued, 0);
    const top = (kind: "ban" | "challenge") => actions.filter((a) => a.action === kind).map((a) => ({ key: a.client, count: a.hits })).sort((a, b) => b.count - a.count).slice(0, 5);
    rateTop = top("ban");
    challengeTop = top("challenge");
  }
  const requests = series.values.reduce((n, v) => n + v, 0);
  const e4xx = statuses.filter((r) => r.key.startsWith("4")).reduce((n, r) => n + r.count, 0);
  const e5xx = statuses.filter((r) => r.key.startsWith("5")).reduce((n, r) => n + r.count, 0);
  const blocked4xx = statuses.find((r) => r.key === "403")?.count ?? 0;
  const ranked = (rows: [string, number][]) => rows.map(([key, count]) => ({ key, count }));
  return {
    requests,
    pv: Math.round(requests * 0.31),
    uv: Math.round(requests * 0.024),
    ips: Math.round(requests * 0.0048),
    p99ms: 1.8,
    e4xx,
    e5xx,
    blocked4xx,
    series,
    world,
    china: ranked(CHINA),
    worldBlocked: world.map((r, i) => ({ key: r.key, count: Math.round(r.count * (0.05 + 0.03 * i)) })).sort((a, b) => b.count - a.count),
    chinaBlocked: ranked(CHINA.map(([k, v], i) => [k, Math.round(v * (0.02 + 0.01 * ((i * 3) % 5)))] as [string, number])).sort((a, b) => b.count - a.count),
    clients: ranked([["Chrome", 103_211], ["Safari", 11_024], ["Edge", 2_433], ["Go-http-client", 2_160], ["curl", 980]]),
    statuses,
    pages,
    qps: Array.from({ length: 40 }, (_, i) => qpsAt(i)),
    rateLimited,
    challenged,
    attackRegions: ranked([["NL", 2140], ["US", 1622], ["SG", 988], ["DE", 731], ["JP", 512], ["GB", 330]]),
    systems: ranked([["Windows", 52_410], ["macOS", 31_022], ["Android", 18_930], ["iOS", 14_211], ["Linux", 3_870], ["_other", 1_644]]),
    browsers: ranked([["Chrome", 71_203], ["Safari", 26_118], ["Edge", 11_402], ["Firefox", 6_211], ["Go-http-client", 2_160], ["curl", 980]]),
    // Reserved example names (RFC 2606), so no real site appears in the sample.
    referDomains: ranked([["www.example.com", 18_402], ["search.example.net", 6_311], ["news.example.org", 2_104], ["m.example.com", 1_220], ["partner.example.test", 418], ["blog.example.org", 260], ["docs.example.net", 131]]),
    referPages: ranked([["https://www.example.com/", 9_811], ["https://search.example.net/?q=shop", 4_020], ["https://www.example.com/promo/autumn-sale-2026-landing-page", 2_533], ["https://news.example.org/tech/2026/10/review", 1_208], ["https://m.example.com/share", 640], ["https://partner.example.test/links", 233]]),
    hosts: ranked([["shop.example.test", 81_230], ["api.example.test", 41_022], ["static.example.test", 22_104], ["m.example.test", 9_820], ["partner.example.test", 3_411], ["admin.example.test", 412]]),
    rateTrend: bursts(bucketsFor(hours, now).n, 3, 40),
    challengeTrend: bursts(bucketsFor(hours, now).n, 11, 22),
    rateTop,
    challengeTop,
    aclRules: ranked([["deny-scanners", 412], ["allow-office", 266], ["deny-tor-exits", 131], ["allow-monitoring", 88], ["deny-bad-asn", 41]]),
  };
}
