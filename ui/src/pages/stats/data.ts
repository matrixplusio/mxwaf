import type { Backend } from "../../api/backend.ts";
import type { DecisionEvent, Page, ReasonCount, RouteSummary, WafEvent } from "../../api/types.ts";
import { splitByConfig } from "../../lib/events.ts";

// Pages of blocked events read for one view. The store pages at 500 at most; beyond this
// the counts are of what was loaded, and the page says so.
export const MAX_PAGES = 5;
export const PAGE_SIZE = 500;

export interface Loaded {
  events: DecisionEvent[];
  // More exist than were read.
  capped: boolean;
  incomplete: string[];
}

export async function loadBlocked(backend: Backend, namespace: string, since: string, route?: string): Promise<Loaded> {
  const events: DecisionEvent[] = [];
  const incomplete = new Set<string>();
  let cont: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const p: Page<WafEvent> = await backend.listEvents(namespace, { type: "blocked", since, route, limit: PAGE_SIZE, continue: cont });
    for (const e of p.items) if (e.type === "decision") events.push(e);
    for (const r of p.incomplete ?? []) incomplete.add(r);
    cont = p.continue;
    if (!cont) break;
  }
  return { events, capped: Boolean(cont), incomplete: [...incomplete] };
}

// Passes that could not be judged; reasons set by configuration are not counted here,
// as they would bury the rest (and the store keeps only counts of them).
export async function loadPasses(backend: Backend, namespace: string, since: string, route?: string): Promise<{ passed: number; refused: number; rows: ReasonCount[]; incomplete: string[] }> {
  const p = await backend.eventSummary(namespace, { since, route });
  const { review } = splitByConfig(p.items);
  return {
    passed: review.reduce((n, r) => n + r.passed, 0),
    refused: review.reduce((n, r) => n + r.refused, 0),
    rows: review,
    incomplete: p.incomplete ?? [],
  };
}

export async function loadRoutes(backend: Backend, namespace: string): Promise<RouteSummary[]> {
  const out: RouteSummary[] = [];
  let cont: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const p = await backend.listRoutes(namespace, cont);
    out.push(...p.items);
    cont = p.continue;
    if (!cont) break;
  }
  return out;
}

// The attack type of a decision: the first category that is not the anomaly total.
export function categoryOf(e: DecisionEvent): string {
  return e.signals.find((s) => s.category && s.category !== "anomaly")?.category ?? (e.signals.some((s) => s.layer === "policy") ? "access" : "other");
}

export type Module = "attack" | "acl" | "rate" | "challenge";

// Which protection module made the decision, by the layer of its signals.
export function moduleOf(e: DecisionEvent): Module {
  if (e.signals.some((s) => s.layer === "policy")) return "acl";
  if (e.signals.some((s) => s.layer === "behavior")) return e.verdict_status === 302 ? "challenge" : "rate";
  return "attack";
}

export interface Rank {
  key: string;
  count: number;
}

export function rank<T>(items: T[], key: (x: T) => string | null | undefined, top = 5): Rank[] {
  const m = new Map<string, number>();
  for (const x of items) {
    const k = key(x);
    if (k) m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m.entries()].map(([k, count]) => ({ key: k, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)).slice(0, top);
}

export function distinct<T>(items: T[], key: (x: T) => string | null | undefined): number {
  const s = new Set<string>();
  for (const x of items) {
    const k = key(x);
    if (k) s.add(k);
  }
  return s.size;
}

// Buckets for a period: fine for an hour, hourly for a day, six-hourly for a week.
export function bucketsFor(hours: number, now: number): { start: number; step: number; n: number } {
  const step = hours <= 1 ? 5 * 60_000 : hours <= 48 ? 3_600_000 : 6 * 3_600_000;
  const n = Math.max(1, Math.ceil((hours * 3_600_000) / step));
  // Aligned to the step so the buckets do not shift on every refresh.
  const end = Math.ceil(now / step) * step;
  return { start: end - n * step, step, n };
}

export function bucketize(events: WafEvent[], hours: number, now: number, pick: (e: WafEvent) => boolean = () => true): { times: string[]; values: number[]; step: number } {
  const { start, step, n } = bucketsFor(hours, now);
  const values = new Array<number>(n).fill(0);
  for (const e of events) {
    if (!pick(e)) continue;
    const i = Math.floor((Date.parse(e.time) - start) / step);
    if (i >= 0 && i < n) values[i] = (values[i] ?? 0) + 1;
  }
  return { times: values.map((_, i) => new Date(start + i * step).toISOString()), values, step };
}

export function sinceHours(hours: number, now: number): string {
  return new Date(now - hours * 3_600_000).toISOString();
}

export function ago(iso: string, now: number, t: (zh: string, en: string) => string): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return t(`${s} 秒前`, `${s}s ago`);
  if (s < 3600) return t(`${Math.floor(s / 60)} 分钟前`, `${Math.floor(s / 60)}m ago`);
  if (s < 86_400) return t(`${Math.floor(s / 3600)} 小时前`, `${Math.floor(s / 3600)}h ago`);
  return t(`${Math.floor(s / 86_400)} 天前`, `${Math.floor(s / 86_400)}d ago`);
}

export function perStep(step: number, t: (zh: string, en: string) => string): string {
  if (step === 3_600_000) return t("小时", "hour");
  if (step % 3_600_000 === 0) return t(`${step / 3_600_000} 小时`, `${step / 3_600_000} h`);
  return t(`${Math.round(step / 60_000)} 分钟`, `${Math.round(step / 60_000)} min`);
}

// What the store said its answer may lack, in its words when there is no sentence for it.
export function incompleteText(code: string, t: (zh: string, en: string) => string): string {
  const text: Record<string, string> = {
    "events-without-route-identity": t("服务这里的网关写过没有路由身份的事件，这些事件不在结果里。", "Gateways serving here wrote events naming no route; those are not in this answer."),
    "gateway-not-ready": t("有网关的配置还没就绪，它的事件可能不在结果里。", "A Gateway's configuration is not ready; its events may be missing."),
    "not-served-now": t("现在没有网关服务这个命名空间，所以什么也查不到。这不等于以前没有事件。", "No Gateway serves this namespace now, so nothing can be queried. That does not mean there were no events."),
    "hash-key-changed": t("这段时间里统计的哈希密钥换过，跨越前后的访客与 IP 估算会偏高。", "The statistics' hash key changed in this range; visitor and address estimates across it run high."),
    evicted: t("汇总存储满了，较早的一段已提前删除，不在结果里。", "Summary storage was full; an earlier part was deleted ahead of time and is not in this answer."),
    "minute-retention": t("超出按分钟保留的范围，这部分按小时汇总。", "Past the minute retention; that part is from hourly rows."),
    folded: t("有网关的路由太多，超出部分并入「其他路由」，按命名空间或路由看时看不到这部分。", "A Gateway had more routes than it tracks; the rest were folded into its other routes, which a namespace or route view cannot see."),
  };
  return text[code] ?? code;
}
