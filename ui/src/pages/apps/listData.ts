import type { Mode, Route, WafEvent } from "../../api/types.ts";
import { appMode, eventCategory, redirectOnly } from "./model.ts";

// Counting for the application list, kept apart from the markup so it can be tested.

export const HOUR = 3_600_000;

export interface RouteHits {
  // Blocked plus would-block per hour, oldest first, ending with the hour that holds `now`.
  hourly: number[];
  total: number;
  blockedToday: number;
  // Attack classes, most frequent first.
  classes: { key: string; count: number }[];
}

export interface ListEvents {
  byRoute: Map<string, RouteHits>;
  // Every blocked decision since midnight, including events that name no route.
  blockedToday: number;
  // Hits that name no route: the module does not write the route yet everywhere.
  unattributed: number;
  // The server had more than one page, so every count is a lower bound.
  partial: boolean;
  // The loaded page ends after midnight: today's numbers are lower bounds too.
  todayPartial: boolean;
}

function isHit(e: WafEvent): e is Extract<WafEvent, { type: "decision" }> {
  return e.type === "decision" && e.outcome !== "allowed";
}

export function listEvents(events: WafEvent[], partial: boolean, now: number, since: string, hours = 24): ListEvents {
  const cut = Date.parse(since);
  const byRoute = new Map<string, RouteHits>();
  let blockedToday = 0;
  let unattributed = 0;
  let oldest = Infinity;
  for (const e of events) {
    const at = Date.parse(e.time);
    oldest = Math.min(oldest, at);
    if (!isHit(e)) continue;
    const today = e.outcome === "blocked" && at >= cut;
    if (today) blockedToday++;
    if (!e.route) {
      unattributed++;
      continue;
    }
    const r = byRoute.get(e.route) ?? { hourly: new Array<number>(hours).fill(0), total: 0, blockedToday: 0, classes: [] };
    const age = Math.floor((now - at) / HOUR);
    if (age >= 0 && age < hours) {
      const i = hours - 1 - age;
      r.hourly[i] = (r.hourly[i] ?? 0) + 1;
      r.total++;
      const k = eventCategory(e);
      const c = r.classes.find((x) => x.key === k);
      if (c) c.count++;
      else r.classes.push({ key: k, count: 1 });
    }
    if (today) r.blockedToday++;
    byRoute.set(e.route, r);
  }
  for (const r of byRoute.values()) r.classes.sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
  return { byRoute, blockedToday, unattributed, partial, todayPartial: partial && oldest >= cut };
}

// Sum of several routes' hourly hits, for a Gateway that serves them.
export function sumHourly(rows: (RouteHits | undefined)[], hours = 24): number[] {
  const out = new Array<number>(hours).fill(0);
  for (const r of rows) r?.hourly.forEach((v, i) => (out[i] = (out[i] ?? 0) + v));
  return out;
}

export interface ModeCounts {
  Block: number;
  Observe: number;
  Off: number;
  // Mixed rules, no effective settings, or settings not read.
  other: number;
}

export function modeCounts(names: string[], details: Map<string, Route | undefined> | undefined): ModeCounts {
  const out: ModeCounts = { Block: 0, Observe: 0, Off: 0, other: 0 };
  for (const n of names) {
    // A redirect is not an application: counted in none of the modes.
    if (redirectOnly(details?.get(n))) continue;
    const m = appMode(details?.get(n));
    if (m === "Block" || m === "Observe" || m === "Off") out[m satisfies Mode]++;
    else out.other++;
  }
  return out;
}
