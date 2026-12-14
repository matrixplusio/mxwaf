import type { ReasonCount, WafEvent } from "../api/types.ts";
import { isByConfig, passReason, wasPassed } from "./reasons.ts";

export function summarize(events: WafEvent[]): ReasonCount[] {
  const byReason = new Map<string, ReasonCount>();
  for (const e of events) {
    const reason = passReason(e);
    if (reason === null) continue;
    const row = byReason.get(reason) ?? { reason, passed: 0, refused: 0 };
    if (wasPassed(e)) row.passed++;
    else row.refused++;
    byReason.set(reason, row);
  }
  return sortCounts([...byReason.values()]);
}

export function sortCounts(rows: ReasonCount[]): ReasonCount[] {
  return [...rows].sort((a, b) => b.passed + b.refused - (a.passed + a.refused) || a.reason.localeCompare(b.reason));
}

export function splitByConfig(rows: ReasonCount[]): { review: ReasonCount[]; byConfig: ReasonCount[] } {
  return {
    review: rows.filter((r) => !isByConfig(r.reason)),
    byConfig: rows.filter((r) => isByConfig(r.reason)),
  };
}

// Paths and hosts come from the attacker. Spreadsheets run cells starting with these
// characters, so an exported log must not hand them over as they are.
export function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replaceAll('"', '""')}"`;
}

export function eventsToCsv(events: WafEvent[]): string {
  const head = ["time", "type", "outcome", "reason", "route", "client", "method", "host", "path", "request_id"];
  const rows = events.map((e) =>
    [
      e.time,
      e.type,
      e.type === "decision" ? e.outcome : e.status === null ? "passed" : `refused ${e.status}`,
      e.type === "decision" ? e.cause : e.reason,
      e.route ?? "",
      e.client ?? "",
      e.method,
      e.host,
      e.path,
      e.request_id,
    ].map(csvCell).join(","),
  );
  return [head.join(","), ...rows].join("\n");
}

export function compact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${(n / 1000).toFixed(0)}k`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}
