import type { Backend } from "../../api/backend.ts";
import type { DecisionEvent, EventQuery } from "../../api/types.ts";

// Decisions of the last hours, for counting hits per rule or per semantic class.
// Several pages at most: the counts stay lower bounds when more exist, and the pages say so.
export interface Decisions {
  since: string;
  items: DecisionEvent[];
  capped: boolean;
  incomplete: string[];
}

const PAGE = 500;
const MAX_PAGES = 4;

export async function loadDecisions(backend: Backend, namespace: string, since: string): Promise<Decisions> {
  const items: DecisionEvent[] = [];
  const incomplete = new Set<string>();
  const query: EventQuery = { since, type: "decision", limit: PAGE };
  let next: string | undefined;
  for (let n = 0; n < MAX_PAGES; n++) {
    const page = await backend.listEvents(namespace, next ? { ...query, continue: next } : query);
    for (const e of page.items) if (e.type === "decision") items.push(e);
    for (const r of page.incomplete ?? []) incomplete.add(r);
    next = page.continue;
    if (!next) break;
  }
  return { since, items, capped: Boolean(next), incomplete: [...incomplete] };
}

// Events, not signals: one request matching a rule twice counts once.
export function hitsBy(items: DecisionEvent[], key: (s: DecisionEvent["signals"][number]) => string | null): Map<string, number> {
  const out = new Map<string, number>();
  for (const e of items) {
    const seen = new Set<string>();
    for (const s of e.signals) {
      const k = key(s);
      if (k !== null) seen.add(k);
    }
    for (const k of seen) out.set(k, (out.get(k) ?? 0) + 1);
  }
  return out;
}

export function sinceHours(hours: number): string {
  return new Date(Date.now() - hours * 3_600_000).toISOString();
}
