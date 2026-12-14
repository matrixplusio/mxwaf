import type { Backend } from "../../api/backend.ts";
import type { AccessPolicy, DecisionEvent } from "../../api/types.ts";
import { loadBlocked } from "../stats/data.ts";
import { entryContains } from "./cidr.ts";

// Refusals by an access policy over the last day, read from the event store.
export interface PolicyHits {
  events: DecisionEvent[];
  capped: boolean;
  incomplete: string[];
  since: string;
  now: number;
}

export const DAY = 24 * 3_600_000;

export function isPolicyHit(e: DecisionEvent): boolean {
  return e.signals.some((s) => s.layer === "policy");
}

export async function loadPolicyHits(backend: Backend, namespace: string, now: number): Promise<PolicyHits> {
  const since = new Date(now - DAY).toISOString();
  const r = await loadBlocked(backend, namespace, since);
  return { events: r.events.filter(isPolicyHit), capped: r.capped, incomplete: r.incomplete, since, now };
}

export function startOfToday(now: number): number {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

// The deny entry that would have refused this client, for the log's "matched" column.
// A display hint: the event does not say which entry matched.
export function matchedEntry(client: string | null, policies: AccessPolicy[], route?: string): string | null {
  if (!client) return null;
  const own = policies.filter((p) => !route || p.spec.targetRef.kind !== "HTTPRoute" || p.spec.targetRef.name === route);
  for (const p of own) for (const d of p.spec.deny ?? []) if (entryContains(d, client)) return d;
  return null;
}

export function hitsPerEntry(entry: string, events: DecisionEvent[]): number {
  let n = 0;
  for (const e of events) if (e.client && entryContains(entry, e.client)) n++;
  return n;
}
