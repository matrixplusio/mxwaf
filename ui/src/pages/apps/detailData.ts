import type { WafEvent } from "../../api/types.ts";
import { eventCategory } from "./model.ts";

// Pure counting over the events one application's detail page loaded; kept apart from the
// markup so the numbers can be tested without rendering.

export const HOUR = 3_600_000;

export interface Loaded24 {
  events: WafEvent[];
  // The server had more than one page: every count below is a lower bound.
  partial: boolean;
  incomplete?: string[];
}

function isHit(e: WafEvent): e is Extract<WafEvent, { type: "decision" }> {
  return e.type === "decision" && e.outcome !== "allowed";
}

// Blocked and would-block per hour, oldest first, ending with the hour that holds `now`.
export function hourly(events: WafEvent[], now: number, hours = 24): { blocked: number[]; flagged: number[] } {
  const blocked = new Array<number>(hours).fill(0);
  const flagged = new Array<number>(hours).fill(0);
  for (const e of events) {
    if (!isHit(e)) continue;
    const age = Math.floor((now - Date.parse(e.time)) / HOUR);
    if (age < 0 || age >= hours) continue;
    const i = hours - 1 - age;
    if (e.outcome === "blocked") blocked[i] = (blocked[i] ?? 0) + 1;
    else flagged[i] = (flagged[i] ?? 0) + 1;
  }
  return { blocked, flagged };
}

export interface Today {
  blocked: number;
  flagged: number;
  clients: number;
  // True when the loaded page stopped inside today, so today's counts are lower bounds.
  partial: boolean;
}

// The 24-hour page also covers today: events come newest first, so today's slice is
// complete unless the page was cut before reaching midnight.
export function today(d: Loaded24, since: string): Today {
  const cut = Date.parse(since);
  const rows = d.events.filter((e) => Date.parse(e.time) >= cut);
  const oldest = d.events.reduce((m, e) => Math.min(m, Date.parse(e.time)), Infinity);
  const hits = rows.filter(isHit);
  return {
    blocked: hits.filter((e) => e.outcome === "blocked").length,
    flagged: hits.filter((e) => e.outcome === "flagged").length,
    clients: new Set(hits.map((e) => e.client).filter((c): c is string => Boolean(c))).size,
    partial: d.partial && oldest >= cut,
  };
}

export interface Rank {
  key: string;
  count: number;
  blocked: number;
}

export function rankBy(events: WafEvent[], key: (e: WafEvent) => string | null | undefined, top = 6): Rank[] {
  const m = new Map<string, Rank>();
  for (const e of events) {
    if (!isHit(e)) continue;
    const k = key(e);
    if (!k) continue;
    const r = m.get(k) ?? { key: k, count: 0, blocked: 0 };
    r.count++;
    if (e.outcome === "blocked") r.blocked++;
    m.set(k, r);
  }
  return [...m.values()].sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)).slice(0, top);
}

// Classes beyond the first few fold into one slice, so the ring keeps readable colours.
export function classSlices(events: WafEvent[], top = 5): Rank[] {
  const all = rankBy(events, eventCategory, Number.MAX_SAFE_INTEGER);
  if (all.length <= top + 1) return all;
  const rest = all.slice(top).reduce((r, x) => ({ key: "_rest", count: r.count + x.count, blocked: r.blocked + x.blocked }), { key: "_rest", count: 0, blocked: 0 });
  return [...all.slice(0, top), rest];
}

// Behaviour-layer hits: the one number the rate-limit tile can show from real events.
export function behaviourHits(events: WafEvent[]): number {
  return events.filter((e) => isHit(e) && e.signals.some((s) => s.layer === "behavior")).length;
}

// A filter handed from the overview to the events tab. The shell remounts the page on every
// hash change, so it travels in module state rather than component state or the URL
// (an attacker's path in the URL would end up in history and referrers).
export interface EventFilter {
  kind: "client" | "path" | "category";
  value: string;
}

let handoff: { route: string; filter: EventFilter } | null = null;

export function handFilter(route: string, filter: EventFilter): void {
  handoff = { route, filter };
}

// Read once: a later visit to the tab starts unfiltered.
export function takeFilter(route: string): EventFilter | null {
  const h = handoff;
  handoff = null;
  return h && h.route === route ? h.filter : null;
}

export function matches(e: WafEvent, f: EventFilter | null): boolean {
  if (!f) return true;
  if (f.kind === "client") return e.client === f.value;
  if (f.kind === "path") return e.path === f.value;
  return eventCategory(e) === f.value;
}
