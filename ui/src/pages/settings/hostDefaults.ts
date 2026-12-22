import type { HostDoc, HostGateway, HostRoute } from "../host/model.ts";

// The host edition's global defaults and error pages, kept in the configuration file's
// gateways (controlplane/fileconfig fileGateway, fileWAF, fileHTTP). A host usually has one
// gateway; with several, a value they share is shown, and a save writes it to every one.
// The server checks the whole file again and asks for a reason when a change relaxes.

type T = (zh: string, en: string) => string;
type Rest = { [k: string]: unknown };

// The file's own bound (the same as the WAFPolicy CRD's): one byte. The k8s defaults page
// takes its floor from the server; that is a different setting.
export const MIN_INSPECT = 1;
export const MAX_INSPECT = 16 * 1024 * 1024;
export const MAX_PROXIES = 64;
export const HOST_MODES = ["Observe", "Block"] as const;
export const HOST_LEVELS = ["Relaxed", "Balanced", "Strict"] as const;

export type WafField = "mode" | "level" | "inspectBodyBytes";

// What the gateways hold for one setting: unset everywhere, one value, or different ones.
export type Shared<V> = { kind: "unset" } | { kind: "same"; value: V } | { kind: "mixed" };

function shared<V>(values: (V | undefined)[], same: (a: V, b: V) => boolean): Shared<V> {
  if (values.length === 0 || values.every((v) => v === undefined)) return { kind: "unset" };
  const first = values[0];
  if (first === undefined) return { kind: "mixed" };
  return values.every((v) => v !== undefined && same(v, first)) ? { kind: "same", value: first } : { kind: "mixed" };
}

const wafOf = (g: HostGateway): Rest => (g.waf ?? {}) as Rest;

export function sharedWaf(doc: HostDoc, field: WafField): Shared<string | number> {
  return shared(doc.gateways.map((g) => {
    const v = wafOf(g)[field];
    return typeof v === "string" || typeof v === "number" ? v : undefined;
  }), (a, b) => a === b);
}

// An absent list and an empty one both trust no proxy: both read as unset.
export function sharedProxies(doc: HostDoc): Shared<string[]> {
  return shared(doc.gateways.map((g) => (g.trustedProxies?.length ? g.trustedProxies : undefined)), (a, b) => a.length === b.length && a.every((x, i) => x === b[i]));
}

// Sets (or, with undefined, clears) a WAF field on every gateway, keeping the others.
export function setWaf(doc: HostDoc, field: WafField, value: string | number | undefined): HostDoc {
  return {
    ...doc,
    gateways: doc.gateways.map((g) => {
      const waf: Rest = { ...wafOf(g) };
      if (value === undefined) delete waf[field];
      else waf[field] = value;
      const out: HostGateway = { ...g, waf };
      if (Object.keys(waf).length === 0) delete out.waf;
      return out;
    }),
  };
}

export function setProxies(doc: HostDoc, list: string[]): HostDoc {
  return {
    ...doc,
    gateways: doc.gateways.map((g) => {
      const out: HostGateway = { ...g };
      if (list.length === 0) delete out.trustedProxies;
      else out.trustedProxies = [...list];
      return out;
    }),
  };
}

function routesOf(doc: HostDoc): HostRoute[] {
  return doc.gateways.flatMap((g) => g.listeners.flatMap((l) => l.routes ?? []));
}

// The routes a gateway's value reaches: those without their own.
export function routesFollowing(doc: HostDoc, field: WafField): { following: number; total: number } {
  const all = routesOf(doc);
  return { following: all.filter((r) => (r.waf as Rest | undefined)?.[field] === undefined).length, total: all.length };
}

// The largest unit the value is a whole number of, so it shows as typed.
export function inspectUnit(bytes: number): "B" | "KiB" | "MiB" {
  return bytes % (1024 * 1024) === 0 ? "MiB" : bytes % 1024 === 0 ? "KiB" : "B";
}

export function inspectProblem(bytes: number | undefined, t: T): string | null {
  if (bytes === undefined) return null;
  if (!Number.isInteger(bytes) || bytes < MIN_INSPECT || bytes > MAX_INSPECT) return t("检查上限要在 1 字节到 16 MiB 之间", "The inspection limit is between 1 byte and 16 MiB");
  return null;
}

// ---------- error pages ----------

export const ERROR_STATUSES = [404, 502, 503, 504] as const;
export const ERROR_TYPES = ["text/html", "text/plain", "application/json"] as const;
export const MAX_ERROR_BODY = 32 * 1024;

export interface ErrorPage {
  status: number;
  contentType: string;
  body: string;
}

function pagesOf(g: HostGateway): ErrorPage[] {
  const http = g.http as Rest | undefined;
  const list = Array.isArray(http?.errorPages) ? (http.errorPages as unknown[]) : [];
  return list.filter((p): p is Rest => typeof p === "object" && p !== null).map((p) => ({
    status: typeof p.status === "number" ? p.status : 0,
    contentType: typeof p.contentType === "string" ? p.contentType : "",
    body: typeof p.body === "string" ? p.body : "",
  }));
}

export function sharedPages(doc: HostDoc): Shared<ErrorPage[]> {
  const lists = doc.gateways.map(pagesOf);
  if (lists.every((l) => l.length === 0)) return { kind: "unset" };
  return shared(lists, (a, b) => JSON.stringify(a) === JSON.stringify(b));
}

export function setPages(doc: HostDoc, pages: ErrorPage[]): HostDoc {
  const sorted = [...pages].sort((a, b) => a.status - b.status);
  return {
    ...doc,
    gateways: doc.gateways.map((g) => {
      const http: Rest = { ...((g.http as Rest | undefined) ?? {}) };
      if (sorted.length === 0) delete http.errorPages;
      else http.errorPages = sorted.map((p) => ({ status: p.status, contentType: p.contentType, body: p.body }));
      const out: HostGateway = { ...g, http };
      if (Object.keys(http).length === 0) delete out.http;
      return out;
    }),
  };
}

const utf8Bytes = (s: string): number => new TextEncoder().encode(s).length;

// As controlplane/envoycfg HTTPOptions: one page a status, of the four, a known type, a body
// of up to 32 KiB.
export function pageProblems(pages: ErrorPage[], t: T): string[] {
  const out: string[] = [];
  const seen = new Set<number>();
  for (const p of pages) {
    if (!(ERROR_STATUSES as readonly number[]).includes(p.status)) out.push(t(`不支持状态码 ${p.status} 的错误页`, `No error page for status ${p.status}`));
    else if (seen.has(p.status)) out.push(t(`状态码 ${p.status} 有两个错误页`, `Two error pages for status ${p.status}`));
    seen.add(p.status);
    if (!(ERROR_TYPES as readonly string[]).includes(p.contentType)) out.push(t(`${p.status}：类型只能是 text/html、text/plain 或 application/json`, `${p.status}: the type is text/html, text/plain or application/json`));
    if (p.body === "") out.push(t(`${p.status}：内容不能为空`, `${p.status}: the body is empty`));
    else if (utf8Bytes(p.body) > MAX_ERROR_BODY) out.push(t(`${p.status}：内容超过 32 KiB`, `${p.status}: the body is over 32 KiB`));
  }
  return out;
}

export const bodyBytes = utf8Bytes;
