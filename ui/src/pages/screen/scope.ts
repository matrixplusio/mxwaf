import { ApiError, type Backend } from "../../api/backend.ts";
import type { DecisionEvent, Gateway, Page, RouteSummary, WafEvent } from "../../api/types.ts";
import { MAX_PAGES, PAGE_SIZE } from "../stats/data.ts";

// The wall's own scope: every namespace the caller may read, or one of them.
export const ALL = "*";
// Beyond this many namespaces one refresh would send too many requests; the wall says so.
export const MAX_NAMESPACES = 20;
export const CONCURRENCY = 4;
// With many namespaces each one is read shallower, so a refresh stays bounded.
const WIDE_PAGES = 2;

export interface Failure {
  namespace: string;
  what: "events" | "routes";
  status: number;
}

export interface ScreenData {
  now: number;
  // What was asked for: ALL or one namespace.
  scope: string;
  // The namespaces actually queried.
  namespaces: string[];
  // Readable namespaces left out: past the cap, or the API did not list them all.
  leftOut: number;
  truncated: boolean;
  // The namespace list itself could not be read; only the fallback namespace was queried.
  listFailed: number | null;
  // null: no event store, or no namespace answered.
  events: DecisionEvent[] | null;
  capped: boolean;
  // What the store said each namespace's answer may lack (gateway-not-ready, ...).
  incomplete: { namespace: string; code: string }[];
  // Namespaces with no route a gateway serves (not-served-now, or gone): nothing is missing
  // there, so they never make the counts partial; the note lists them apart.
  unserved: string[];
  // The event counts are a lower bound: a namespace failed or answered incompletely, the
  // list was cut, or not every readable namespace was queried. Never shown as a clean zero.
  eventsPartial: boolean;
  routes: RouteSummary[] | null;
  routesPartial: boolean;
  failed: Failure[];
  gateways: Page<Gateway> | null;
  gatewaysFailed: number | null;
}

// The store's code for a namespace no gateway serves a route in: an answer, not a gap.
const UNSERVED = "not-served-now";

const statusOf = (e: unknown) => (e instanceof ApiError ? e.status : 0);

// Runs fn over items with at most `limit` in flight; results keep the input order.
export async function pool<T, R>(items: T[], limit: number, fn: (x: T) => Promise<R>): Promise<PromiseSettledResult<R>[]> {
  const out = new Array<PromiseSettledResult<R>>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      try {
        out[i] = { status: "fulfilled", value: await fn(items[i] as T) };
      } catch (reason) {
        out[i] = { status: "rejected", reason };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// A load cut short (timeout, scope change) must not pass for an answer with failures.
function stopIfAborted(signal: AbortSignal | undefined) {
  if (signal?.aborted) throw new ApiError(0, "request cancelled");
}

async function blockedIn(backend: Backend, ns: string, since: string, pages: number, signal?: AbortSignal): Promise<{ events: DecisionEvent[]; capped: boolean; incomplete: string[] }> {
  const events: DecisionEvent[] = [];
  const incomplete: string[] = [];
  let cont: string | undefined;
  for (let i = 0; i < pages; i++) {
    stopIfAborted(signal);
    const p: Page<WafEvent> = await backend.listEvents(ns, { type: "blocked", since, limit: PAGE_SIZE, continue: cont }, signal);
    // Merged views need the namespace on every row; the store may leave it implicit.
    for (const e of p.items) if (e.type === "decision") events.push(e.namespace ? e : { ...e, namespace: ns });
    incomplete.push(...(p.incomplete ?? []));
    cont = p.continue;
    if (!cont) break;
  }
  return { events, capped: Boolean(cont), incomplete };
}

async function routesIn(backend: Backend, ns: string, signal?: AbortSignal): Promise<RouteSummary[]> {
  const out: RouteSummary[] = [];
  let cont: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    stopIfAborted(signal);
    const p = await backend.listRoutes(ns, cont, signal);
    out.push(...p.items);
    cont = p.continue;
    if (!cont) break;
  }
  return out;
}

// Which namespaces to query. Only what /namespaces returned: the wall never guesses names
// the caller was not given. If the list cannot be read, the console's namespace is used.
export async function pickNamespaces(backend: Backend, scope: string, fallback: string, signal?: AbortSignal): Promise<Pick<ScreenData, "namespaces" | "leftOut" | "truncated" | "listFailed">> {
  if (scope !== ALL) return { namespaces: [scope], leftOut: 0, truncated: false, listFailed: null };
  try {
    const l = await backend.namespaces(signal);
    const items = [...new Set(l.items)];
    return { namespaces: items.slice(0, MAX_NAMESPACES), leftOut: Math.max(0, items.length - MAX_NAMESPACES), truncated: l.truncated, listFailed: null };
  } catch (e) {
    stopIfAborted(signal);
    return { namespaces: [fallback], leftOut: 0, truncated: false, listFailed: statusOf(e) };
  }
}

export async function loadScreen(backend: Backend, scope: string, fallback: string, store: boolean, now: number, hours: number, signal?: AbortSignal): Promise<ScreenData> {
  const since = new Date(now - hours * 3_600_000).toISOString();
  const picked = await pickNamespaces(backend, scope, fallback, signal);
  const pages = picked.namespaces.length > CONCURRENCY ? WIDE_PAGES : MAX_PAGES;
  const gw = backend.listGateways(undefined, signal).then(
    (g) => ({ g, s: null }),
    (e: unknown) => ({ g: null, s: statusOf(e) }),
  );
  const per = await pool(picked.namespaces, CONCURRENCY, async (ns) => {
    const [ev, rt] = await Promise.allSettled([store ? blockedIn(backend, ns, since, pages, signal) : Promise.resolve(null), routesIn(backend, ns, signal)]);
    return { ns, ev, rt };
  });

  const failed: Failure[] = [];
  const events: DecisionEvent[] = [];
  const incomplete: { namespace: string; code: string }[] = [];
  const routes: RouteSummary[] = [];
  const unserved = new Set<string>();
  let anyEvents = false;
  let anyRoutes = false;
  let capped = false;
  for (const r of per) {
    // pool never rejects here: the per-namespace function catches through allSettled.
    if (r.status !== "fulfilled") continue;
    const { ns, ev, rt } = r.value;
    if (ev.status === "fulfilled") {
      if (ev.value) {
        anyEvents = true;
        events.push(...ev.value.events);
        capped ||= ev.value.capped;
        for (const code of new Set(ev.value.incomplete)) {
          if (code === UNSERVED) unserved.add(ns);
          else incomplete.push({ namespace: ns, code });
        }
      }
    } else if (statusOf(ev.reason) === 404) unserved.add(ns);
    else failed.push({ namespace: ns, what: "events", status: statusOf(ev.reason) });
    if (rt.status === "fulfilled") {
      anyRoutes = true;
      routes.push(...rt.value);
    } else if (statusOf(rt.reason) === 404) unserved.add(ns);
    else failed.push({ namespace: ns, what: "routes", status: statusOf(rt.reason) });
  }
  events.sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
  const g = await gw;
  stopIfAborted(signal);
  const cut = picked.listFailed !== null || picked.leftOut > 0 || picked.truncated;
  return {
    now,
    scope,
    ...picked,
    events: store && anyEvents ? events : null,
    capped,
    incomplete,
    unserved: [...unserved].sort(),
    eventsPartial: cut || incomplete.length > 0 || failed.some((f) => f.what === "events"),
    routes: anyRoutes ? routes : null,
    routesPartial: cut || failed.some((f) => f.what === "routes"),
    failed,
    gateways: g.g,
    gatewaysFailed: g.s,
  };
}
