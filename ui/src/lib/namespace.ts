import type { NamespaceList, RouteSummary } from "../api/types.ts";
import { LABEL_RE } from "./policy.ts";

// A name a namespace can have: anything else in the address or in storage (`..`, a path) is
// not taken, or it would end up in API paths.
export function isNamespace(ns: string): boolean {
  return ns.length <= 63 && LABEL_RE.test(ns);
}

// Where the console remembers the namespace last picked, per browser.
export const NAMESPACE_KEY = "mxwaf.namespace";

// The namespace shown first. The one picked last, if this caller may still read it; else the
// namespace with the most routes on the first Gateway (where the applications are, rather
// than the Gateway's own namespace, which may hold only a redirect); else the first Gateway's
// namespace, as a tenant may not list Gateways or read the first one's namespace: asking
// there would only collect refusals.
export function firstNamespace(
  gateway: string | undefined,
  listed: NamespaceList | undefined,
  remembered?: string | null,
  routes?: RouteSummary[],
): string {
  const readable = (ns: string) => !listed || listed.truncated || listed.items.includes(ns);
  if (remembered && readable(remembered)) return remembered;
  if (routes && routes.length > 0) {
    const counts = new Map<string, number>();
    for (const r of routes) {
      const ns = r.metadata.namespace;
      if (ns && readable(ns)) counts.set(ns, (counts.get(ns) ?? 0) + 1);
    }
    let best: string | undefined;
    for (const [ns, n] of counts) {
      if (best === undefined || n > (counts.get(best) ?? 0) || (n === counts.get(best) && ns < best)) best = ns;
    }
    if (best) return best;
  }
  if (gateway && readable(gateway)) return gateway;
  return listed?.items[0] ?? gateway ?? "default";
}

export function rememberedNamespace(): string | null {
  try {
    const ns = localStorage.getItem(NAMESPACE_KEY);
    return ns !== null && isNamespace(ns) ? ns : null;
  } catch {
    // Storage off or blocked: nothing remembered.
    return null;
  }
}

export function rememberNamespace(ns: string): void {
  if (!isNamespace(ns)) return;
  try {
    localStorage.setItem(NAMESPACE_KEY, ns);
  } catch {
    // Not remembered; the pick still holds for this visit.
  }
}
