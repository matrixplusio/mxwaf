import type { AnyPolicy, AuthPolicy, BehaviorSpec, EffectiveRule, EffectiveWAF, Mode, Route, RouteSummary, WAFPolicy, WAFPolicySpec, WafEvent } from "../../api/types.ts";
import type { Weakening } from "../../lib/policy.ts";

export const GW = "gateway.networking.k8s.io" as const;

export type AppState = "applied" | "degraded" | "unavailable" | "unknown";

// Weakest first, as lib/policy.ts orders them.
export const MODE_ORDER: Mode[] = ["Off", "Observe", "Block"];

export function wafRules(route?: Route): EffectiveRule[] {
  return (route?.attachments ?? []).flatMap((a) => (a.served ? (a.rules ?? []) : [])).filter((r) => r.waf);
}

export function firstWaf(route?: Route): EffectiveRule | undefined {
  return wafRules(route)[0];
}

// What the route runs now, for comparing a change against; with several rules there is no
// single value, and callers then treat unset fields as unknown.
export function effectiveWaf(route?: Route): EffectiveWAF | undefined {
  const rules = wafRules(route);
  return rules.length === 1 ? rules[0]?.waf : undefined;
}

// Rules of one route can carry different modes; one label would hide the weaker one.
export function appMode(route?: Route): Mode | "mixed" | undefined {
  const modes = [...new Set(wafRules(route).map((r) => r.waf?.mode).filter((m): m is Mode => m !== undefined))];
  if (modes.length === 0) return undefined;
  return modes.length === 1 ? modes[0] : "mixed";
}

// The summary already counts unavailable and degraded rules, so the list needs no extra reads for it.
export function summaryState(s: RouteSummary): AppState {
  const g = s.gateways ?? [];
  if (g.length === 0 || g.some((x) => !x.served)) return "unknown";
  if (g.some((x) => (x.unavailableRules ?? 0) > 0)) return "unavailable";
  if (g.some((x) => (x.degradedRules ?? 0) > 0)) return "degraded";
  return "applied";
}

export function routeState(route?: Route): AppState {
  const a = route?.attachments ?? [];
  if (!route || a.length === 0 || a.some((x) => !x.served)) return "unknown";
  const states = a.flatMap((x) => x.rules ?? []).map((r) => r.state);
  if (states.includes("unavailable")) return "unavailable";
  if (states.includes("degraded") || route.notAcceptedByProxies === "refused") return "degraded";
  return "applied";
}

export function ownPolicies(items: AnyPolicy[], route: string): WAFPolicy[] {
  return items.filter((p): p is WAFPolicy => p.spec.targetRef.kind === "HTTPRoute" && p.spec.targetRef.name === route) as WAFPolicy[];
}

// Policies in this namespace that may shape the route: its own, the namespace's and its Gateways'.
export function relevantPolicies(items: AnyPolicy[], route: Route): WAFPolicy[] {
  const gws = new Set((route.attachments ?? []).filter((a) => a.gateway?.namespace === route.metadata.namespace).map((a) => a.gateway?.name));
  return items.filter((p) => {
    const t = p.spec.targetRef;
    return t.kind === "Namespace" || (t.kind === "HTTPRoute" && t.name === route.metadata.name) || (t.kind === "Gateway" && gws.has(t.name));
  }) as WAFPolicy[];
}

export function usesChallenge(b?: BehaviorSpec): boolean {
  if (!b) return false;
  return [b.score, b.scan, b.enumeration, b.login].some((x) => x?.action === "Challenge");
}

export interface Features {
  rate?: boolean;
  captcha?: boolean;
  attack?: boolean;
}

// undefined means not known: no effective WAF settings were read, or no policy list.
export function features(route: Route | undefined, policies: AnyPolicy[] | undefined): Features {
  const w = firstWaf(route)?.waf;
  if (!w) return {};
  const rate = w.behavior?.mode === "On";
  const captcha = !rate ? false : policies && route ? relevantPolicies(policies, route).some((p) => usesChallenge((p.spec as WAFPolicySpec).behavior)) : undefined;
  return { rate, captcha, attack: w.mode !== undefined ? w.mode !== "Off" : undefined };
}

export type AuthKind = "oidc" | "jwt" | "extAuth";

// A route's sign-in, from the AuthPolicies of its namespace. undefined: the list was not
// read (no AuthPolicy in the cluster, or the read failed), so the route's state is unknown.
// null: read, and no AuthPolicy names the route.
export interface RouteAuth {
  policy: AuthPolicy;
  kinds: AuthKind[];
  // The policy's first condition is False: what it asks for is not in force.
  failing: boolean;
}

export function routeAuth(list: AuthPolicy[] | undefined, route: string): RouteAuth | null | undefined {
  if (!list) return undefined;
  const p = list.find((x) => x.spec.targetRef.name === route);
  if (!p) return null;
  const kinds: AuthKind[] = [];
  if (p.spec.oidc) kinds.push("oidc");
  if (p.spec.jwt) kinds.push("jwt");
  if (p.spec.extAuth) kinds.push("extAuth");
  return { policy: p, kinds, failing: p.status?.conditions?.[0]?.status === "False" };
}

export function authKindsText(kinds: AuthKind[]): string {
  return kinds.map((k) => (k === "oidc" ? "OIDC" : k === "jwt" ? "JWT" : "ext_authz")).join(" + ") || "—";
}

export function startOfToday(): string {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return d.toISOString();
}

export function countBlocked(events: WafEvent[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const e of events) {
    if (e.type !== "decision" || e.outcome !== "blocked" || !e.route) continue;
    out.set(e.route, (out.get(e.route) ?? 0) + 1);
  }
  return out;
}

// One class per event: the first signal naming a class other than the anomaly sum.
export function eventCategory(e: WafEvent): string {
  if (e.type !== "decision") return "other";
  return e.signals.find((s) => s.category && s.category !== "anomaly")?.category ?? e.signals.find((s) => s.category)?.category ?? "other";
}

export function composition(events: WafEvent[]): { key: string; count: number }[] {
  const m = new Map<string, number>();
  for (const e of events) {
    if (e.type !== "decision" || e.outcome !== "blocked") continue;
    const k = eventCategory(e);
    m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

// The policy diff only sees the policy; the switch also lowers what is in force now, which an
// inherited stricter mode would otherwise hide.
export function modeWeakenings(base: Weakening[], effective: Mode | "mixed" | undefined, next: Mode): Weakening[] {
  const out = base.filter((w) => w.field !== "mode");
  const from = effective === "mixed" ? "Block" : effective;
  if (from && MODE_ORDER.indexOf(next) < MODE_ORDER.indexOf(from)) out.unshift({ field: "mode", from: effective ?? "", to: next, kind: "certain" });
  else {
    const m = base.find((w) => w.field === "mode");
    if (m) out.unshift(m);
  }
  return out;
}

export function bytesText(n: number | undefined): string {
  if (n === undefined) return "—";
  if (n >= 1048576 && n % 1048576 === 0) return `${n / 1048576} MiB`;
  if (n >= 1024 && n % 1024 === 0) return `${n / 1024} KiB`;
  return `${n} B`;
}

// A route that only sends clients elsewhere (every rule a redirect, no backend): not an
// application to protect, though the gateway still answers it. undefined: not known.
export function redirectOnly(route: Route | undefined): boolean | undefined {
  const rules = route?.spec?.rules;
  if (!rules) return undefined;
  return rules.length > 0 && rules.every((r) => r.backends.length === 0 && (r.filters ?? []).some((f) => f.type === "RequestRedirect"));
}
