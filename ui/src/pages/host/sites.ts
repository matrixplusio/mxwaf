import type { HostFile } from "../../api/types.ts";
import {
  clone,
  isSplit,
  listenerKind,
  routeBackend,
  sameDoc,
  type HostBackend,
  type HostDoc,
  type HostGateway,
  type HostListener,
  type HostRedirect,
  type HostRoute,
} from "./model.ts";

// The sites view: a site is a set of host names, served on the gateway's HTTP and HTTPS
// listeners. The file has no such object; a site is the routes on those listeners with the same
// host names, and an edit here is written back as listeners and routes. Nothing is changed
// until a site is edited, so a file saved untouched is written as it was read.

export interface SiteRoute {
  li: number;
  ri: number;
  listener: HostListener;
  route: HostRoute;
}

export interface Site {
  // The host names, lower case, sorted; none matches every name.
  hosts: string[];
  key: string;
  // Every route of the site, in the file's order.
  routes: SiteRoute[];
  // The route for the whole site ("/", nothing else matched) on an HTTPS and on an HTTP
  // listener, the first of each.
  https?: SiteRoute;
  http?: SiteRoute;
}

function hostsOf(r: HostRoute): string[] {
  return [...new Set((r.hostnames ?? []).map((h) => h.toLowerCase()))].sort();
}

// The route that serves the whole site: path prefix "/" and no other match.
export function isWhole(r: HostRoute): boolean {
  return r.pathPrefix === "/" && r.pathExact === undefined && !r.method && !r.headers?.length && !r.query?.length;
}

export function sitesOf(g: HostGateway): Site[] {
  const out = new Map<string, Site>();
  g.listeners.forEach((listener, li) => {
    const kind = listenerKind(listener);
    if (kind === "tcp") return;
    (listener.routes ?? []).forEach((route, ri) => {
      const hosts = hostsOf(route);
      const key = hosts.join(",");
      let s = out.get(key);
      if (!s) {
        s = { hosts, key, routes: [] };
        out.set(key, s);
      }
      const sr = { li, ri, listener, route };
      s.routes.push(sr);
      if (isWhole(route)) {
        if (kind === "https") s.https ??= sr;
        else s.http ??= sr;
      }
    });
  });
  return [...out.values()];
}

// --- redirects ----------------------------------------------------------------------------

// The HTTP side of a site sent on to HTTPS: the same host, path and query, on the HTTPS
// listener's port. A redirect already aimed there is kept as written (its status included).
export function httpsRedirect(port: number, old?: HostRedirect): HostRedirect {
  if (old && isHttps(old) && (old.port || 443) === port) return old;
  const r: HostRedirect = { ...(old ?? {}), scheme: "https", status: old?.status ?? 301 };
  if (port === 443) delete r.port;
  else r.port = port;
  return r;
}

const isHttps = (r: HostRedirect) => (r.scheme ?? "https") === "https";

// How a redirect reads in a list: "301 → https" with the port when it is not the scheme's own.
export function redirectText(r: HostRedirect): string {
  const scheme = r.scheme ?? "https";
  return `${r.status ?? 301} → ${scheme.toUpperCase()}${r.port ? ` :${r.port}` : ""}`;
}

export function isHttpsRedirect(r: HostRoute | undefined): boolean {
  return r?.redirect !== undefined && isHttps(r.redirect);
}

// The site's forwarding route: its HTTPS one, else its HTTP one unless that redirects.
export function forwarding(s: Site): SiteRoute | undefined {
  if (s.https) return s.https;
  return s.http && !isHttpsRedirect(s.http.route) ? s.http : undefined;
}

// A site the console cannot edit as a whole: its forwarding route splits by weight or answers
// directly. It is edited under Advanced.
export function isFixed(s: Site): boolean {
  const f = forwarding(s)?.route;
  return f !== undefined && (isSplit(f) || f.directResponse !== undefined);
}

// Whether the site's HTTP and HTTPS routes forward differently; an edit makes them the same.
export function forwardsDiffer(s: Site): boolean {
  if (!s.https || !s.http || isHttpsRedirect(s.http.route)) return false;
  const pick = (r: HostRoute) => ({ b: routeBackend(r)?.endpoints, tls: routeBackend(r)?.tls, waf: r.waf, access: r.access });
  return !sameDoc(pick(s.https.route), pick(s.http.route));
}

// --- certificates -------------------------------------------------------------------------

export function covers(dnsName: string, host: string): boolean {
  const d = dnsName.toLowerCase();
  const h = host.toLowerCase();
  if (d === h) return true;
  if (!d.startsWith("*.")) return false;
  const rest = h.slice(h.indexOf(".") + 1);
  return h.includes(".") && rest === d.slice(2);
}

// Uploaded certificates that carry at least one of the host names.
export function certsFor(files: HostFile[], hosts: string[]): HostFile[] {
  return files.filter((f) => hosts.some((h) => (f.dnsNames ?? []).some((d) => covers(d, h))));
}

// Host names none of these certificates carries (a certificate set by hand is not known).
export function uncovered(files: HostFile[], hosts: string[]): string[] {
  return hosts.filter((h) => !h.startsWith("*.") && !files.some((f) => (f.dnsNames ?? []).some((d) => covers(d, h))));
}

// --- names --------------------------------------------------------------------------------

export function siteName(hosts: string[]): string {
  const first = hosts[0] ?? "";
  const n = first.replace(/^\*\./, "wild-").replace(/\./g, "-").replace(/[^a-z0-9-]/g, "").slice(0, 63).replace(/^-+|-+$/g, "");
  return n || "site";
}

function free(base: string, taken: Set<string>): string {
  if (!taken.has(base)) return base;
  for (let i = 2; ; i++) {
    const suffix = `-${i}`;
    const n = base.slice(0, 63 - suffix.length).replace(/-+$/, "") + suffix;
    if (!taken.has(n)) return n;
  }
}

function backendNames(g: HostGateway): Set<string> {
  const out = new Set<string>();
  for (const l of g.listeners) {
    for (const b of [l.tcp?.backend, ...(l.tcp?.backends ?? [])]) if (b) out.add(b.name);
    for (const r of l.routes ?? []) for (const b of [r.backend, ...(r.backends ?? [])]) if (b) out.add(b.name);
  }
  return out;
}

// A backend name for a new site: one no route of the gateway uses (a name is one set of
// endpoints for the whole gateway).
export function newBackendName(g: HostGateway, hosts: string[]): string {
  return free(siteName(hosts), backendNames(g));
}

// Equal as JSON values, whatever the order of object keys.
export function sameValue(a: unknown, b: unknown): boolean {
  const canon = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canon);
    if (typeof v === "object" && v !== null) return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])]));
    return v;
  };
  return JSON.stringify(canon(a)) === JSON.stringify(canon(b));
}

// --- an edit ------------------------------------------------------------------------------

export interface SitePlan {
  hosts: string[];
  // Serve on this HTTPS listener (by name; null makes one on 443), or not on HTTPS.
  https: { listener: string | null } | null;
  // Serve on this HTTP listener (null makes one on 80), forwarding or sending on to HTTPS.
  http: { listener: string | null; redirect: boolean } | null;
  // Uploaded certificates the HTTPS listener must have; others it has are kept.
  certs: HostFile[];
  // The forwarding route, from the one there was, if any.
  forward: (old: HostRoute | undefined, name: string) => HostRoute;
}

export type SiteChange =
  | { what: "listener"; listener: string; port: number }
  | { what: "cert"; listener: string; name: string }
  | { what: "add" | "change" | "remove"; listener: string; name: string; redirect?: boolean }
  | { what: "hosts"; count: number };

// The document with the site as planned, and what that changes. site is undefined for a new
// one. Routes of the site other than the whole-site ones keep their match and target; they
// take the new host names, and go with their listener's entry when it is turned off.
export function applySite(doc: HostDoc, gi: number, site: Site | undefined, plan: SitePlan): { doc: HostDoc; changes: SiteChange[] } {
  const out = clone(doc);
  const g = out.gateways[gi];
  const changes: SiteChange[] = [];
  if (!g) return { doc: out, changes };
  const hosts = [...new Set(plan.hosts.map((h) => h.toLowerCase()))];
  const setHosts = (r: HostRoute) => {
    if (hosts.length) r.hostnames = hosts;
    else delete r.hostnames;
  };

  // Routes are found again by identity: indexes move as routes are added and removed.
  const mine = new Set<HostRoute>();
  const sameHosts = site !== undefined && sameDoc([...hosts].sort(), site.hosts);
  if (site) {
    for (const sr of site.routes) {
      const r = g.listeners[sr.li]?.routes?.[sr.ri];
      if (!r) continue;
      mine.add(r);
      if (!sameHosts) setHosts(r);
    }
    if (!sameHosts) changes.push({ what: "hosts", count: site.routes.length });
  }
  const at = (sr: SiteRoute | undefined) => (sr ? g.listeners[sr.li]?.routes?.[sr.ri] : undefined);
  const wholeHttps = at(site?.https);
  const wholeHttp = at(site?.http);
  const routeNames = new Set(g.listeners.flatMap((l) => (l.routes ?? []).map((r) => r.name)));
  const name = wholeHttps?.name ?? wholeHttp?.name ?? free(siteName(hosts), routeNames);

  const listenerFor = (kind: "http" | "https", wanted: string | null): HostListener => {
    const found = wanted === null ? undefined : g.listeners.find((l) => l.name === wanted);
    if (found) return found;
    const port = kind === "https" ? 443 : 80;
    const l: HostListener = { name: free(kind, new Set(g.listeners.map((x) => x.name))), port, routes: [] };
    if (kind === "https") l.tls = { certificates: [] };
    g.listeners.push(l);
    changes.push({ what: "listener", listener: l.name, port });
    return l;
  };
  const place = (l: HostListener, old: HostRoute | undefined, next: HostRoute) => {
    // Untouched names stay as written (case and order included).
    if (!old || !sameHosts) setHosts(next);
    else if (old.hostnames) next.hostnames = old.hostnames;
    else delete next.hostnames;
    l.routes ??= [];
    if (old && l.routes.includes(old)) {
      // The same content in another key order is no change: the route stays as written.
      if (sameValue(old, next)) return;
      changes.push({ what: "change", listener: l.name, name: next.name, redirect: isHttpsRedirect(next) || undefined });
      l.routes[l.routes.indexOf(old)] = next;
    } else {
      // A route's name is one for the whole file, whatever its listener.
      const taken = new Set(g.listeners.flatMap((x) => (x.routes ?? []).map((r) => r.name)));
      next.name = free(next.name, taken);
      l.routes.push(next);
      changes.push({ what: "add", listener: l.name, name: next.name, redirect: isHttpsRedirect(next) || undefined });
    }
  };
  const dropOn = (kind: "http" | "https") => {
    for (const l of g.listeners) {
      if (listenerKind(l) !== kind || !l.routes) continue;
      l.routes = l.routes.filter((r) => {
        if (!mine.has(r)) return true;
        changes.push({ what: "remove", listener: l.name, name: r.name });
        return false;
      });
    }
  };
  const forward = (old: HostRoute | undefined, fresh = name) => {
    const r = plan.forward(old && !isHttpsRedirect(old) ? old : undefined, old?.name ?? fresh);
    delete r.redirect;
    if (old && isHttpsRedirect(old)) {
      r.name = old.name;
      r.pathPrefix = "/";
    }
    return r;
  };

  let httpsPort = 443;
  if (plan.https) {
    const l = listenerFor("https", plan.https.listener);
    httpsPort = l.port;
    const have = new Set((l.tls?.certificates ?? []).map((c) => c.certFile));
    for (const f of plan.certs) {
      if (have.has(f.file)) continue;
      l.tls = { ...(l.tls ?? {}), certificates: [...(l.tls?.certificates ?? []), { certFile: f.file, keyFile: f.keyFile ?? "" }] };
      changes.push({ what: "cert", listener: l.name, name: f.name });
    }
    place(l, wholeHttps, forward(wholeHttps));
  } else {
    dropOn("https");
  }

  if (plan.http) {
    const l = listenerFor("http", plan.http.listener);
    // Beside an HTTPS route of the site's name, a new HTTP one is told apart by a suffix.
    const httpName = wholeHttp?.name ?? (plan.https ? `${name.slice(0, 58).replace(/-+$/, "")}-http` : name);
    const next: HostRoute = plan.http.redirect
      ? redirectRoute(wholeHttp && isHttpsRedirect(wholeHttp) ? clone(wholeHttp) : undefined, httpName, httpsPort)
      : forward(wholeHttp, httpName);
    place(l, wholeHttp, next);
  } else {
    dropOn("http");
  }
  return { doc: out, changes };
}

// A redirect route forwards nowhere: no backend, and no WAF or access list to apply.
function redirectRoute(old: HostRoute | undefined, name: string, port: number): HostRoute {
  return { ...(old ?? {}), name, pathPrefix: "/", redirect: httpsRedirect(port, old?.redirect) };
}

// Removes every route of the site; listeners and certificates stay.
export function removeSite(doc: HostDoc, gi: number, site: Site): HostDoc {
  const out = clone(doc);
  const g = out.gateways[gi];
  if (!g) return out;
  const drop = new Set(site.routes.map((sr) => `${sr.li}/${sr.ri}`));
  g.listeners.forEach((l, li) => {
    if (l.routes) l.routes = l.routes.filter((_, ri) => !drop.has(`${li}/${ri}`));
  });
  return out;
}

export function backendOf(s: Site): HostBackend | undefined {
  const f = forwarding(s);
  return f ? routeBackend(f.route) : undefined;
}
