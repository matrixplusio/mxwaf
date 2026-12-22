import type { NamespaceQuota, QuotaUse, QuotaView } from "../../api/types.ts";

// How namespaces stand against the control plane's processing quotas, worked out apart from
// the page so that it can be tested. Kinds the console does not know are shown by their name.

type T = (zh: string, en: string) => string;

// In the order the API reports them; the totals last.
const LABELS: [kind: string, zh: string, en: string][] = [
  // TLS and TCP routes are not counted (controller routesPast): HTTP and gRPC only.
  ["routes", "路由（HTTP/gRPC/TLS/TCP）", "Routes (HTTP/gRPC/TLS/TCP)"],
  ["wafpolicies", "WAF 策略", "WAF policies"],
  ["accesspolicies", "访问策略", "Access policies"],
  ["backendpolicies", "后端策略", "Backend policies"],
  ["gatewaypolicies", "网关策略", "Gateway policies"],
  ["authpolicies", "认证策略", "Auth policies"],
  ["backendtlspolicies", "后端 TLS 策略", "Backend TLS policies"],
  ["ipgroups", "IP 组", "IP groups"],
  ["gateways", "网关", "Gateways"],
  // A host's per-gateway limits (GET /quota there): each is the busiest gateway's use.
  ["listeners", "监听器", "Listeners"],
  ["hostnames", "域名", "Hostnames"],
  ["backends", "后端", "Backends"],
  ["endpoints", "后端地址", "Backend addresses"],
  ["access_entries", "访问名单条目", "Access-list entries"],
  ["gateways_total", "网关（全部命名空间）", "Gateways (all namespaces)"],
  ["access_entries_total", "访问名单条目（全部网关）", "Access-list entries (all gateways)"],
];

const RANK = new Map(LABELS.map(([k], i) => [k, i]));

// The total of access-list entries counts entries, and its `over` is routes closed for it.
export const ACCESS_TOTAL = "access_entries_total";
// A host's per-gateway count of the same; its `over` is likewise routes closed.
export const ACCESS_GATEWAY = "access_entries";
const ACCESS_KINDS = new Set([ACCESS_TOTAL, ACCESS_GATEWAY]);

export function quotaLabel(kind: string, t: T): string {
  const l = LABELS.find(([k]) => k === kind);
  return l ? t(l[1], l[2]) : kind;
}

// Known kinds in the API's order, then unknown ones by name; each once.
export function orderKinds(kinds: Iterable<string>): string[] {
  return [...new Set(kinds)].sort((a, b) => {
    const ra = RANK.get(a) ?? Infinity;
    const rb = RANK.get(b) ?? Infinity;
    return ra === rb ? a.localeCompare(b) : ra - rb;
  });
}

// Every kind any namespace lists, as the table's columns.
export function columnsOf(rows: NamespaceQuota[]): string[] {
  return orderKinds(rows.flatMap((r) => r.quotas.map((q) => q.kind)));
}

export type Level = "ok" | "near" | "over";

export const NEAR = 0.8;

export interface Usage {
  // used ÷ limit as a percentage; null without a limit.
  percent: number | null;
  // The bar's width, 0 to 100.
  bar: number;
  level: Level;
}

// At or past the limit, or anything left out, is over; 80% and up is near. No limit (0) is
// never near, but what it leaves out (none should be) still counts as over.
export function usage(q: QuotaUse): Usage {
  const limit = q.limit > 0 ? q.limit : 0;
  const percent = limit ? (Math.max(q.used, 0) / limit) * 100 : null;
  const level: Level = q.over > 0 || (limit > 0 && q.used >= limit) ? "over" : percent !== null && percent >= NEAR * 100 ? "near" : "ok";
  return { percent, bar: percent === null ? 0 : Math.min(100, percent), level };
}

export function limitText(limit: number): string {
  return limit > 0 ? limit.toLocaleString("en") : "∞";
}

export function percentText(u: Usage): string {
  if (u.percent === null) return "";
  if (u.percent > 0 && u.percent < 1) return "<1%";
  return `${Math.floor(u.percent)}%`;
}

// The badge beside an over quota, and what it means.
export function overText(q: QuotaUse, t: T): { badge: string; tip: string } | null {
  if (q.over <= 0) return null;
  if (q.kind === ACCESS_GATEWAY) {
    return {
      badge: t(`${q.over} 条路由已关闭`, `${q.over} routes closed`),
      tip: t("网关的访问名单条目超过单个网关的上限：从条目最多的路由起关闭，这些路由回 503，不会无防护放行。", "A gateway holds more access-list entries than one gateway may: routes are closed from the largest, and answer 503 rather than pass unprotected."),
    };
  }
  if (q.kind === ACCESS_TOTAL) {
    return {
      badge: t(`${q.over} 条路由已关闭`, `${q.over} routes closed`),
      tip: t("网关的访问名单条目超过总上限：从条目最多的路由起关闭，这些路由回 503，不会无防护放行。", "The gateways hold more access-list entries than the total allows: routes are closed from the largest, and answer 503 rather than pass unprotected."),
    };
  }
  return {
    badge: t(`${q.over} 个未生效`, `${q.over} not in effect`),
    tip: t("超过配额的最新创建的对象没有生效，它们的状态写着 OverQuota。", "The newest objects past the quota are not in effect; their status says OverQuota."),
  };
}

// Used and limit as the cell says them; entries for the access-list total.
export function usedText(q: QuotaUse, t: T): string {
  const n = `${q.used.toLocaleString("en")} / ${limitText(q.limit)}`;
  return ACCESS_KINDS.has(q.kind) ? t(`${n} 条`, `${n} entries`) : n;
}

export function find(row: NamespaceQuota, kind: string): QuotaUse | undefined {
  return row.quotas.find((q) => q.kind === kind);
}

export function nearOrOver(row: NamespaceQuota): boolean {
  return row.quotas.some((q) => usage(q).level !== "ok");
}

const LEVEL_RANK: Record<Level, number> = { ok: 0, near: 1, over: 2 };

// For sorting a column: level, then share of the limit, then left out, then held. A kind
// a namespace does not list sorts lowest.
export function comparePressure(a: QuotaUse | undefined, b: QuotaUse | undefined): number {
  if (!a || !b) return (a ? 1 : 0) - (b ? 1 : 0);
  const ua = usage(a);
  const ub = usage(b);
  return LEVEL_RANK[ua.level] - LEVEL_RANK[ub.level] || (ua.percent ?? 0) - (ub.percent ?? 0) || a.over - b.over || a.used - b.used;
}

// The namespaces worst first: those over, then near, then by name.
export function worstFirst(rows: NamespaceQuota[]): NamespaceQuota[] {
  const worst = (r: NamespaceQuota) => Math.max(0, ...r.quotas.map((q) => LEVEL_RANK[usage(q).level]));
  return [...rows].sort((a, b) => worst(b) - worst(a) || a.namespace.localeCompare(b.namespace));
}

export type QuotaFailure = "unavailable" | "forbidden" | "busy" | "other";

// File mode has no such route (404); a control plane without quotas answers 503.
export function quotaFailure(status: number): QuotaFailure {
  return status === 404 || status === 503 ? "unavailable" : status === 403 ? "forbidden" : status === 429 ? "busy" : "other";
}

// A host's grid: its one namespace's per-gateway kinds, then the totals; each kind once.
export function hostUsage(v: QuotaView): Map<string, QuotaUse> {
  const m = new Map<string, QuotaUse>();
  for (const n of v.namespaces) for (const q of n.quotas) if (!m.has(q.kind)) m.set(q.kind, q);
  for (const q of v.total ?? []) if (!m.has(q.kind)) m.set(q.kind, q);
  return m;
}

// On a host routes include TCP ones, and the limits are per gateway, not quotas.
export function hostLabel(kind: string, t: T): string {
  if (kind === "routes") return t("路由（含 TCP）", "Routes (TCP included)");
  if (kind === "gateways_total") return t("网关", "Gateways");
  return quotaLabel(kind, t);
}

export function hostLimitText(q: QuotaUse, t: T): string {
  if (q.limit <= 0) return t("不限", "No limit");
  const n = q.limit.toLocaleString("en");
  return q.kind.endsWith("_total") ? t(`全部最多 ${n}`, `At most ${n} in all`) : t(`单个网关最多 ${n}`, `At most ${n} per gateway`);
}
