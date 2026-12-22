import type { HostFile } from "../../api/types.ts";
import type { HostGatewaySettings } from "./listenerParams.ts";

// The host edition's configuration file, as far as the console edits it
// (controlplane/fileconfig). Every object keeps the fields the console does not know: they
// are written back as they were read, so that a hand-written setting survives an edit here.

type Rest = { [k: string]: unknown };

export interface HostDoc extends Rest {
  gateways: HostGateway[];
  ipGroups?: HostIpGroup[];
}

// A named set of addresses that access lists name in allowGroups and denyGroups.
export interface HostIpGroup extends Rest {
  name: string;
  description?: string;
  entries?: string[];
}

// Which client addresses may reach a route. allow, when present, is the only set let through
// (an empty list lets nobody through) and a route's replaces its gateway's, within it; deny
// lists add up (controlplane/policy AccessSpec).
export interface HostAccess extends Rest {
  allow?: string[];
  deny?: string[];
  // Groups by name. allowGroups, when present, makes an allow list even with no addresses.
  allowGroups?: string[];
  denyGroups?: string[];
}

export interface HostGateway extends Rest {
  name: string;
  access?: HostAccess;
  trustedProxies?: string[];
  proxyProtocol?: { from: string[] } & Rest;
  waf?: HostWaf;
  // Listener parameters; absent is the built-in, hardened set.
  settings?: HostGatewaySettings;
  // Where its sites are, for the dashboard's map; absent draws no point.
  location?: { name: string; country?: string; lat: number; lon: number } & Rest;
  listeners: HostListener[];
}

export interface HostWaf extends Rest {
  mode?: WafMode;
}

export type WafMode = "Off" | "Observe" | "Block";
export const WAF_MODES: WafMode[] = ["Observe", "Block", "Off"];

export interface HostListener extends Rest {
  name: string;
  port: number;
  tls?: { certificates: HostCert[] } & Rest;
  routes?: HostRoute[];
  tcp?: HostTcp;
}

export interface HostCert extends Rest {
  serverName?: string;
  certFile: string;
  keyFile: string;
}

export interface HostRoute extends Rest {
  name: string;
  hostnames?: string[];
  pathPrefix?: string;
  pathExact?: string;
  backend?: HostBackend;
  backends?: (HostBackend & { weight?: number })[];
  waf?: HostWaf;
  access?: HostAccess;
  // Matches and answers the console shows but does not edit.
  method?: string;
  headers?: unknown[];
  query?: unknown[];
  directResponse?: Rest;
  // Answers with a redirect instead of forwarding (an HTTP site sent on to HTTPS).
  redirect?: HostRedirect;
}

// Sends the request on to the route's own host, path and query kept. Every key may be left out:
// scheme "https", port 0 (the scheme's default), status 301.
export interface HostRedirect extends Rest {
  scheme?: "https" | "http";
  port?: number;
  status?: 301 | 302 | 303 | 307 | 308;
}

export interface HostTcp extends Rest {
  name: string;
  backend?: HostBackend;
  backends?: (HostBackend & { weight?: number })[];
}

export interface HostBackend extends Rest {
  name: string;
  endpoints: HostEndpoint[];
  tls?: HostBackendTls;
}

export interface HostEndpoint extends Rest {
  host: string;
  port: number;
}

export interface HostBackendTls extends Rest {
  serverName?: string;
  caFile?: string;
  systemCA?: boolean;
  subjectAltNames?: string[];
}

// A document the console can edit: gateways as a list, each with its listeners. Anything else
// (a file written by hand in a shape this console does not follow) is shown, not edited.
export function asDoc(v: unknown): HostDoc | null {
  if (!isObject(v) || !Array.isArray(v.gateways)) return null;
  for (const g of v.gateways) {
    if (!isObject(g) || typeof g.name !== "string") return null;
    if (g.listeners !== undefined && !Array.isArray(g.listeners)) return null;
    for (const l of (g.listeners ?? []) as unknown[]) {
      if (!isObject(l) || typeof l.name !== "string" || typeof l.port !== "number") return null;
      if (l.routes !== undefined && !Array.isArray(l.routes)) return null;
    }
  }
  const doc = clone(v) as HostDoc;
  for (const g of doc.gateways) g.listeners ??= [];
  return doc;
}

function isObject(v: unknown): v is Rest {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

export function sameDoc(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

// How many things an edit changed, to tell the user what is waiting to be saved: each
// gateway, listener or route added, removed or changed counts once (a route counts, not its
// listener as well), and so does any other part of the file, such as the IP groups.
export function changeCount(draft: HostDoc, loaded: HostDoc): number {
  let n = 0;
  const { gateways: dg, ...drest } = draft;
  const { gateways: lg, ...lrest } = loaded;
  n += keyedChanges(drest, lrest);
  n += listChanges(dg, lg, (a, b) => {
    const { listeners: al, ...ar } = a;
    const { listeners: bl, ...br } = b;
    return (sameDoc(ar, br) ? 0 : 1) + listChanges(al, bl, (x, y) => {
      const { routes: xr, ...xo } = x;
      const { routes: yr, ...yo } = y;
      return (sameDoc(xo, yo) ? 0 : 1) + listChanges(xr ?? [], yr ?? [], (p, q) => (sameDoc(p, q) ? 0 : 1));
    });
  });
  return n;
}

function keyedChanges(a: Rest, b: Rest): number {
  let n = 0;
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) if (!sameDoc(a[k], b[k])) n++;
  return n;
}

// Items match by name; one without a name (written by hand) matches by its place.
function listChanges<T extends Rest>(a: T[], b: T[], inner: (x: T, y: T) => number): number {
  const key = (x: T, i: number) => (typeof x.name === "string" ? `n:${x.name}` : `i:${i}`);
  const was = new Map(b.map((x, i) => [key(x, i), x]));
  let n = 0;
  a.forEach((x, i) => {
    const k = key(x, i);
    const y = was.get(k);
    if (y === undefined) n++;
    else {
      n += inner(x, y);
      was.delete(k);
    }
  });
  return n + was.size;
}

// --- listeners ---------------------------------------------------------------------------

export type ListenerKind = "http" | "https" | "tcp";

export function listenerKind(l: HostListener): ListenerKind {
  if (l.tcp) return "tcp";
  return l.tls?.certificates?.length ? "https" : "http";
}

// --- what is in front ---------------------------------------------------------------------

// Where the client's address comes from (docs/design/host.md, section 5): the connection; the
// X-Forwarded-For of a layer 7 balancer at these addresses; or the PROXY header of a layer 4
// one. Both lists set is a file written by hand; it is shown as it is.
export type Front = "none" | "l7" | "l4" | "both";

export function frontOf(g: HostGateway): Front {
  const l7 = (g.trustedProxies?.length ?? 0) > 0;
  const l4 = g.proxyProtocol !== undefined;
  if (l7 && l4) return "both";
  if (l7) return "l7";
  if (l4) return "l4";
  return "none";
}

export function frontRanges(g: HostGateway): string[] {
  switch (frontOf(g)) {
    case "l7": return g.trustedProxies ?? [];
    case "l4": return g.proxyProtocol?.from ?? [];
    default: return [];
  }
}

// setFront returns the gateway with one kind of balancer in front (or none) at these ranges.
export function setFront(g: HostGateway, front: Exclude<Front, "both">, ranges: string[]): HostGateway {
  const out = clone(g);
  delete out.trustedProxies;
  if (front === "l7") out.trustedProxies = ranges;
  if (front === "l4") out.proxyProtocol = { ...(g.proxyProtocol ?? {}), from: ranges };
  else delete out.proxyProtocol;
  return out;
}

export function lines(text: string): string[] {
  return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

// --- checks before the server's ---------------------------------------------------------
// Only what a form can get wrong on its own; the server checks the whole file as it will
// take effect.

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const DNS = /^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

type T = (zh: string, en: string) => string;

export function nameProblem(name: string, taken: string[], t: T): string | null {
  if (!LABEL.test(name)) return t("名字只能用小写字母、数字和连字符，最长 63 个字符", "Names are lower-case letters, digits and hyphens, at most 63");
  if (taken.includes(name)) return t("这个名字已经用过了", "This name is taken");
  return null;
}

export function portProblem(port: number | undefined, taken: number[], t: T): string | null {
  if (port === undefined || !Number.isInteger(port) || port < 1 || port > 65535) return t("端口是 1–65535", "A port is 1 to 65535");
  if (taken.includes(port)) return t("这个端口已经有监听器了", "Another listener has this port");
  return null;
}

export function hostnameProblem(name: string, t: T): string | null {
  return name.length <= 253 && DNS.test(name) ? null : t(`不是域名：${name}`, `Not a host name: ${name}`);
}

export function endpointProblem(e: { host: string; port?: number }, t: T): string | null {
  if (!e.host.trim()) return t("后端地址不能为空", "A backend address is required");
  if (e.port === undefined || !Number.isInteger(e.port) || e.port < 1 || e.port > 65535) return t("后端端口是 1–65535", "A backend port is 1 to 65535");
  return null;
}

export function pathProblem(path: string, t: T): string | null {
  return path.startsWith("/") ? null : t("路径以 / 开头", "A path starts with /");
}

// --- uploaded files -----------------------------------------------------------------------

// The uploaded certificate a listener's entry names, if it is one.
export function uploadedCert(files: HostFile[], c: HostCert): HostFile | undefined {
  return files.find((f) => f.file === c.certFile && f.keyFile === c.keyFile);
}

export function uploadedCa(files: HostFile[], path: string | undefined): HostFile | undefined {
  return path ? files.find((f) => f.file === path) : undefined;
}

export type Expiry = "bad" | "warn" | "good" | "unknown";

// Red within 3 days and when expired, amber within 14 (docs/design/host.md, section 4).
export function expiryOf(notAfter: string | undefined, now: number): { tone: Expiry; days?: number } {
  const end = notAfter ? Date.parse(notAfter) : NaN;
  if (Number.isNaN(end)) return { tone: "unknown" };
  const days = Math.floor((end - now) / 86_400_000);
  if (days < 3) return { tone: "bad", days };
  if (days < 14) return { tone: "warn", days };
  return { tone: "good", days };
}

// --- edits --------------------------------------------------------------------------------
// Each returns a new document; the one given is left as it was.

export function updateGateway(doc: HostDoc, gi: number, g: HostGateway): HostDoc {
  const out = clone(doc);
  out.gateways[gi] = g;
  return out;
}

export function putListener(doc: HostDoc, gi: number, li: number | null, l: HostListener): HostDoc {
  const out = clone(doc);
  const ls = out.gateways[gi]?.listeners;
  if (!ls) return out;
  if (li === null) ls.push(l);
  else ls[li] = l;
  return out;
}

export function removeListener(doc: HostDoc, gi: number, li: number): HostDoc {
  const out = clone(doc);
  out.gateways[gi]?.listeners.splice(li, 1);
  return out;
}

export function putRoute(doc: HostDoc, gi: number, li: number, ri: number | null, r: HostRoute): HostDoc {
  const out = clone(doc);
  const l = out.gateways[gi]?.listeners[li];
  if (!l) return out;
  l.routes ??= [];
  if (ri === null) l.routes.push(r);
  else l.routes[ri] = r;
  return out;
}

export function removeRoute(doc: HostDoc, gi: number, li: number, ri: number): HostDoc {
  const out = clone(doc);
  out.gateways[gi]?.listeners[li]?.routes?.splice(ri, 1);
  return out;
}

// A listener turned into another kind loses what the other kind had: a TCP listener carries
// neither TLS nor routes, and an HTTP one no tcp.
export function withKind(l: HostListener, kind: ListenerKind): HostListener {
  const out = clone(l);
  if (kind === "tcp") {
    delete out.tls;
    delete out.routes;
    out.tcp ??= { name: l.name, backend: { name: l.name, endpoints: [] } };
    return out;
  }
  delete out.tcp;
  out.routes ??= [];
  if (kind === "http") delete out.tls;
  else out.tls ??= { certificates: [] };
  return out;
}

// The routes' single backend, the first when traffic is split; a split is edited by hand.
export function routeBackend(r: { backend?: HostBackend; backends?: HostBackend[] }): HostBackend | undefined {
  return r.backend ?? r.backends?.[0];
}

export function isSplit(r: { backends?: HostBackend[] }): boolean {
  return (r.backends?.length ?? 0) > 0;
}

// A short line for a route's match.
export function matchText(r: HostRoute): string {
  const hosts = r.hostnames?.length ? r.hostnames.join(", ") : "*";
  const path = r.pathExact ? `= ${r.pathExact}` : (r.pathPrefix ?? "/");
  return `${hosts} ${path}`;
}

export function endpointsText(b: HostBackend | undefined): string {
  if (!b) return "";
  return b.endpoints.map((e) => `${e.host}:${e.port}`).join(", ");
}

// The WAF mode a route runs with: its own, else its gateway's, else the file's default
// (Observe when nothing says otherwise; controlplane/policy).
export function effectiveMode(g: HostGateway, r: HostRoute | undefined): { mode: WafMode; inherited: boolean } {
  if (r?.waf?.mode) return { mode: r.waf.mode, inherited: false };
  if (g.waf?.mode) return { mode: g.waf.mode, inherited: r !== undefined };
  return { mode: "Observe", inherited: true };
}

// setMode sets or clears the mode of a WAF object, leaving the rest of it alone and dropping
// an object left empty.
export function setMode<O extends { waf?: HostWaf }>(o: O, mode: WafMode | ""): O {
  const out = clone(o);
  const waf: HostWaf = { ...(out.waf ?? {}) };
  if (mode) waf.mode = mode;
  else delete waf.mode;
  if (Object.keys(waf).length) out.waf = waf;
  else delete out.waf;
  return out;
}

// --- access lists -------------------------------------------------------------------------

// setAccess sets the lists of an object's access, keeping anything else it holds and dropping
// an object left empty. allow null removes the allow list (nothing narrowed here).
// groups, when given, replaces the lists' groups: null allowGroups for none.
export function setAccess<O extends { access?: HostAccess }>(o: O, allow: string[] | null, deny: string[], groups?: { allow: string[] | null; deny: string[] }): O {
  const out = clone(o);
  const a: HostAccess = { ...(out.access ?? {}) };
  if (allow === null) delete a.allow;
  else a.allow = allow;
  if (deny.length) a.deny = deny;
  else delete a.deny;
  if (groups) {
    if (groups.allow === null) delete a.allowGroups;
    else a.allowGroups = groups.allow;
    if (groups.deny.length) a.denyGroups = groups.deny;
    else delete a.denyGroups;
  }
  if (Object.keys(a).length) out.access = a;
  else delete out.access;
  return out;
}

export function accessText(a: HostAccess | undefined, t: T): string | null {
  if (!a || (a.allow === undefined && a.allowGroups === undefined && !a.deny?.length && !a.denyGroups?.length)) return null;
  const what = (n: number, g: number) => [n ? t(`${n} 条`, `${n}`) : "", g ? t(`${g} 个组`, `${g} group${g > 1 ? "s" : ""}`) : ""].filter(Boolean).join(" + ");
  const parts: string[] = [];
  const allowed = what(a.allow?.length ?? 0, a.allowGroups?.length ?? 0);
  if (a.allow !== undefined || a.allowGroups !== undefined) parts.push(allowed ? t(`只放行 ${allowed}`, `Allow ${allowed} only`) : t("全部拒绝", "Deny all"));
  const denied = what(a.deny?.length ?? 0, a.denyGroups?.length ?? 0);
  if (denied) parts.push(t(`拒绝 ${denied}`, `Deny ${denied}`));
  return parts.join(" · ");
}

// Whether a route may carry this console: a backend on this machine's loopback (the console
// listens only there, on a port chosen at install), or a host name the page was opened by.
// It errs on the side of yes: a wrong edit to such a route locks the operator out.
export function carriesConsole(r: HostRoute | undefined, pageHost?: string): boolean {
  if (!r) return false;
  const loop = (h: string) => {
    const x = h.toLowerCase().replace(/^\[|\]$/g, "");
    return x === "localhost" || x === "::1" || /^127\.\d+\.\d+\.\d+$/.test(x);
  };
  const backends = [...(r.backend ? [r.backend] : []), ...(r.backends ?? [])];
  if (backends.some((b) => b.endpoints?.some((e) => loop(String(e.host))))) return true;
  const page = pageHost?.toLowerCase();
  if (!page) return false;
  return (r.hostnames ?? []).some((h) => {
    const x = h.toLowerCase();
    return x === page || (x.startsWith("*.") && page.endsWith(x.slice(1)));
  });
}

// What an edit changes in how a route reaches its backend: the addresses, HTTPS on or off,
// the CA, the name sent as SNI. Empty when none of these changed.
export type BackendChange = "endpoints" | "tlsOff" | "tlsOn" | "ca" | "sni";
export function backendChanges(was: HostRoute, now: HostRoute): BackendChange[] {
  const a = routeBackend(was);
  const b = routeBackend(now);
  const eps = (x: HostBackend | undefined) => (x?.endpoints ?? []).map((e) => `${e.host}:${e.port}`).join(",");
  const out: BackendChange[] = [];
  if (eps(a) !== eps(b)) out.push("endpoints");
  if (a?.tls && !b?.tls) out.push("tlsOff");
  else if (!a?.tls && b?.tls) out.push("tlsOn");
  else if (a?.tls && b?.tls) {
    if ((a.tls.caFile ?? "") !== (b.tls.caFile ?? "") || Boolean(a.tls.systemCA) !== Boolean(b.tls.systemCA)) out.push("ca");
    if ((a.tls.serverName ?? "") !== (b.tls.serverName ?? "")) out.push("sni");
  }
  return out;
}
