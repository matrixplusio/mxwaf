import type { Backend } from "../api/backend.ts";
import type { Info } from "../api/types.ts";
import { numbers, routeView, trafficOn } from "./traffic.ts";

// One figure for "blocked since", the same on every page for the same range: counted on the
// server, never by paging through events in the browser. With the traffic statistics on it
// comes from their minute summaries (every request counted, a minute or two behind);
// otherwise from the event store's count of blocking decisions.
export interface BlockCount {
  count: number;
  // Some counts may be missing: shown as "at least".
  partial: boolean;
  source: "traffic" | "events";
}

export async function blockedSince(
  backend: Backend,
  info: Info,
  namespace: string | null,
  since: string,
  route?: string,
  signal?: AbortSignal,
): Promise<BlockCount> {
  if (trafficOn(info) && namespace !== null) {
    const view = route ? routeView(namespace, route) : { namespaces: [namespace] };
    const n = numbers(await backend.trafficSummary(view, { from: minuteFloor(since) }, signal));
    return { count: n.blocked, partial: n.partial, source: "traffic" };
  }
  const c = await backend.eventCounts(namespace, { since, route }, signal);
  return { count: c.counts.blocked, partial: c.partial, source: "events" };
}

// Per route, one query each, one after another (the API takes two at once from a caller).
// A route whose read fails maps to null, so its card says so rather than showing a zero.
export async function blockedPerRoute(backend: Backend, info: Info, namespace: string, names: string[], since: string, signal?: AbortSignal): Promise<Map<string, BlockCount | null>> {
  const out = new Map<string, BlockCount | null>();
  for (const n of names) {
    if (signal?.aborted) break;
    try {
      out.set(n, await blockedSince(backend, info, namespace, since, n, signal));
    } catch {
      out.set(n, null);
    }
  }
  return out;
}

// Where a figure comes from, for its tooltip.
export function blockSourceText(b: BlockCount, t: (zh: string, en: string) => string): string {
  const where = b.source === "traffic"
    ? t("来自网关每分钟的流量汇总，晚一两分钟", "from the gateways' minute summaries, a minute or two behind")
    : t("来自事件存储的拦截计数", "from the event store's count of blocks");
  return b.partial ? `${where}${t("；有数据没到，是下限", "; some data is missing, so at least this")}` : where;
}

// The traffic summaries are by the minute: a range starts on one.
function minuteFloor(iso: string): string {
  const ms = Date.parse(iso);
  return new Date(ms - (ms % 60_000)).toISOString();
}
