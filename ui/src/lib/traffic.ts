import type { Backend } from "../api/backend.ts";
import type { Info, TrafficDimension, TrafficRange, TrafficRate, TrafficSeries, TrafficStep, TrafficSummary, TrafficTop, TrafficView } from "../api/types.ts";

// What the console reads of traffic statistics (docs/design/traffic-stats.md). Counts come
// from the gateways' summaries a minute, so they lag by a minute or two; visitors, addresses,
// top lists and WAF latency are estimates and say so where they are shown.

export function trafficOn(info: Info): boolean {
  // A host keeps them too, switched on its settings page.
  return (info.mode === "kubernetes" || info.hostConfig === true) && info.eventStore && info.traffic?.enabled === true;
}

const MINUTE = 60_000;

// The API takes whole minutes, written without fractions.
export function minuteIso(ms: number): string {
  return new Date(Math.floor(ms / MINUTE) * MINUTE).toISOString().replace(".000Z", "Z");
}

// The last `hours` up to the current minute.
export function rangeFor(hours: number, now: number): TrafficRange {
  return { from: minuteIso(now - hours * 3_600_000) };
}

// Minutes for an hour, hours beyond: at most 1500 points either way for the periods offered.
export function stepFor(hours: number): TrafficStep {
  return hours <= 1 ? "minute" : "hour";
}

export const STEP_MS: Record<TrafficStep, number> = { minute: MINUTE, hour: 3_600_000, day: 86_400_000 };

export interface TrafficNumbers {
  requests: number;
  pageViews: number;
  visitors: number;
  addresses: number;
  blocked: number;
  unjudged: number;
  // Responses by class, upstream and the WAF's own together; byWaf4xx is the WAF's part.
  e4xx: number;
  e5xx: number;
  byWaf4xx: number;
  p99ms: number;
  p99Overflow: boolean;
  // Fewer summaries arrived than the gateways should have sent: counts are "at least".
  partial: boolean;
}

export function numbers(s: TrafficSummary): TrafficNumbers {
  return {
    requests: s.requests,
    pageViews: s.pageViews,
    visitors: s.visitors.value,
    addresses: s.addresses.value,
    blocked: s.outcomes.blocked,
    unjudged: s.outcomes.unjudged,
    e4xx: s.status.waf["4xx"] + s.status.upstream["4xx"],
    e5xx: s.status.waf["5xx"] + s.status.upstream["5xx"],
    byWaf4xx: s.status.waf["4xx"],
    p99ms: s.wafLatency.p99Micros / 1000,
    p99Overflow: s.wafLatency.overflow,
    partial: s.coverage.received < s.coverage.expected,
  };
}

export interface TrafficPage {
  numbers: TrafficNumbers;
  series: { times: string[]; values: number[]; step: number };
  tops: Record<TrafficDimension, TrafficTop>;
  incomplete: string[];
}

const DIMENSIONS: TrafficDimension[] = ["os", "browser", "status", "referrer-host", "referrer-page", "host", "page"];

// Everything the traffic page shows, read one after another: the API takes two queries at
// once from a caller, and the page's event reads hold those slots too.
export async function loadTrafficPage(backend: Backend, view: TrafficView, hours: number, now: number): Promise<TrafficPage> {
  const range = rangeFor(hours, now);
  const summary = await backend.trafficSummary(view, range);
  const series = await backend.trafficSeries(view, range, stepFor(hours), ["requests"]);
  const tops = {} as Record<TrafficDimension, TrafficTop>;
  for (const d of DIMENSIONS) tops[d] = await backend.trafficTop(view, range, d, 10);
  const incomplete = new Set([...summary.incomplete, ...series.incomplete, ...Object.values(tops).flatMap((t) => t.incomplete)]);
  return { numbers: numbers(summary), series: seriesOf(series, "requests"), tops, incomplete: [...incomplete] };
}

export function seriesOf(s: TrafficSeries, metric: string): { times: string[]; values: number[]; step: number } {
  return { times: s.times, values: s.series[metric] ?? s.times.map(() => 0), step: STEP_MS[s.step] };
}

// Requests a second, from the 5-second rates; slots no instance reported are left out of
// the current reading, which would otherwise read as a drop to zero.
export function perSecond(r: TrafficRate): { values: number[]; current: number | null } {
  const values = r.requests.map((n) => Math.round(n / r.step));
  let current: number | null = null;
  for (let i = values.length - 1; i >= 0; i--) {
    if ((r.instances[i] ?? 0) > 0) {
      current = values[i] ?? 0;
      break;
    }
  }
  return { values, current };
}

// A region code as people read it: the country's name in the console's
// language, and for a subdivision ("CN-BJ") its own part after it. Codes come
// from the user's database through the API, which keeps only well-formed ones;
// one the browser does not know shows as it is.
// Addresses the region database is not asked about (loopback, private, link-local, shared,
// unique-local): shown as private rather than unknown.
export function isPrivateAddress(addr: string | null | undefined): boolean {
  if (!addr) return false;
  const a = addr.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const v4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(a.replace(/^::ffff:/, ""));
  if (v4) {
    const x = Number(v4[1]);
    const y = Number(v4[2]);
    return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254) || (x === 100 && y >= 64 && y <= 127);
  }
  if (!a.includes(":")) return false;
  return a === "::1" || /^f[cd][0-9a-f]{0,2}:/.test(a) || /^fe[89ab][0-9a-f]?:/.test(a);
}

export function regionLabel(code: string, lang: "zh" | "en"): string {
  const [head, sub] = code.split("-", 2);
  const country = head ?? code;
  let name = country;
  try {
    name = new Intl.DisplayNames([lang === "zh" ? "zh-CN" : "en"], { type: "region", fallback: "code" }).of(country) ?? country;
  } catch {
    // An odd code or an old browser: the code itself.
  }
  return sub ? `${name} · ${sub}` : name;
}

// One route as a view: its namespace, narrowed to it.
export function routeView(namespace: string, name: string): TrafficView {
  return { namespaces: [namespace], routes: [`${namespace}/${name}`] };
}

// Per-route totals since `from`, one query per route, one after another (the API takes two
// at once from a caller, and pages hold event reads too). A route whose read fails maps to
// null, so its card says so rather than showing another route's number or a zero.
export async function routeTotals(backend: Backend, namespace: string, names: string[], from: string, signal?: AbortSignal): Promise<Map<string, TrafficNumbers | null>> {
  const out = new Map<string, TrafficNumbers | null>();
  for (const n of names) {
    if (signal?.aborted) break;
    try {
      out.set(n, numbers(await backend.trafficSummary(routeView(namespace, n), { from }, signal)));
    } catch {
      out.set(n, null);
    }
  }
  return out;
}

// The lines under the region list for what could not be placed: private addresses apart from
// the unknown, so a host behind a VPN does not read as a broken region database.
export function unplacedLines(placed: number, internal: number, unknown: number, t: (zh: string, en: string) => string): string[] {
  const n = (v: number) => v.toLocaleString();
  if (placed === 0 && internal > 0 && unknown === 0) return [t(`全部来自内网地址，无法定位地区（${n(internal)} 个请求）`, `All from private addresses, which have no region (${n(internal)} requests)`)];
  const lead = placed === 0 ? "" : t("另有 ", "");
  const out: string[] = [];
  if (internal > 0) out.push(t(`${lead}${n(internal)} 个请求来自内网地址，无法定位地区`, `${n(internal)} ${placed === 0 ? "" : "more "}requests from private addresses, which have no region`));
  if (unknown > 0) out.push(t(`${lead}${n(unknown)} 个请求的来源地区未知`, `${n(unknown)} ${placed === 0 ? "" : "more "}requests from unknown regions`));
  return out;
}
