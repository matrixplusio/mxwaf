import type { AccessLogEntry, AccessLogQuery } from "../../api/types.ts";
import { isRequestId } from "../attack/requestId.ts";

// The access log's search form, checked as the API checks it, so that a mistyped field is
// said beside the form rather than as a 400.

type T = (zh: string, en: string) => string;

export interface AccessLogForm {
  // How far back, in minutes; the API takes at most 7 days.
  minutes: number;
  requestId: string;
  host: string;
  path: string;
  status: string;
  client: string;
  method: string;
  limit: number;
}

export const RANGES = [15, 60, 360, 1440, 10080] as const;
export const LIMITS = [100, 500, 1000] as const;

export function emptyForm(): AccessLogForm {
  return { minutes: 60, requestId: "", host: "", path: "", status: "", client: "", method: "", limit: 100 };
}

const HOST = /^[A-Za-z0-9.:[\]-]{1,255}$/;
const STATUS = /^([1-5][0-9][0-9]|[1-5][xX][xX])$/;
const METHOD = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$/;
// Loose: the API parses the address and says why it does not; this only stops what cannot be one.
const CLIENT = /^[0-9A-Fa-f:.]+(\/[0-9]{1,3})?$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

export function buildQuery(f: AccessLogForm, t: T, now = Date.now()): { query: AccessLogQuery; problems: string[] } {
  const problems: string[] = [];
  const q: AccessLogQuery = {
    since: new Date(now - f.minutes * 60_000).toISOString(),
    until: new Date(now).toISOString(),
    limit: f.limit,
  };
  const rid = f.requestId.trim();
  if (rid) {
    if (isRequestId(rid)) q.requestId = rid;
    else problems.push(t("请求 ID 只含字母、数字和连字符，最长 64 位", "A request ID is letters, digits and hyphens, at most 64"));
  }
  const host = f.host.trim();
  if (host) {
    if (HOST.test(host)) q.host = host.toLowerCase();
    else problems.push(t("域名只含字母、数字、点、冒号、连字符与方括号，最长 255", "A host is letters, digits, dots, colons, hyphens and brackets, at most 255"));
  }
  const path = f.path.trim();
  if (path) {
    if (!path.startsWith("/")) problems.push(t("路径以 / 开头", "A path starts with /"));
    else if (path.length > 2048) problems.push(t("路径最长 2048", "A path is at most 2048"));
    else if (/[?#]/.test(path) || CONTROL.test(path)) problems.push(t("路径不带 ? 和 #，只按路径部分查", "A path has no ? or #: only the path part is searched"));
    else q.path = path;
  }
  const status = f.status.trim();
  if (status) {
    if (STATUS.test(status)) q.status = status.toLowerCase();
    else problems.push(t("状态码写 404 或 5xx 这样", "A status is like 404 or 5xx"));
  }
  const client = f.client.trim();
  if (client) {
    if (client.length <= 64 && CLIENT.test(client)) q.client = client;
    else problems.push(t("客户端写 IP 或网段（如 203.0.113.0/24）", "A client is an IP address or a CIDR (like 203.0.113.0/24)"));
  }
  const method = f.method.trim();
  if (method) {
    if (METHOD.test(method)) q.method = method.toUpperCase();
    else problems.push(t("方法写 GET、POST 这样", "A method is like GET or POST"));
  }
  return { query: q, problems };
}

// A status's tone in the table: 5xx and none sent are bad, 4xx a warning.
export function statusTone(s: number): "bad" | "warn" | "good" | "muted" {
  if (s === 0 || s >= 500) return "bad";
  if (s >= 400) return "warn";
  if (s >= 200 && s < 400) return "good";
  return "muted";
}

// A request ID handed from another page (an event's), searched on arrival. The shell remounts
// pages on every hash change, so it travels here rather than in state or the URL.
let handoff: string | null = null;

export function openAccessLog(requestId: string) {
  handoff = requestId;
  location.hash = "#/access-log";
}

export function takeHandoff(): string | null {
  const v = handoff;
  handoff = null;
  return v;
}

// The headers kept for an entry, by name: user-agent and referer come as fields of their own,
// the rest from the headers the settings keep. The log keeps no arrival order: sorted by name.
export function keptHeaders(e: AccessLogEntry): { name: string; value?: string; length: number }[] {
  const out: { name: string; value?: string; length: number }[] = [];
  const seen = new Set<string>();
  const add = (name: string, value: string | undefined, length: number) => {
    if (name === "host" || seen.has(name)) return;
    seen.add(name);
    out.push(value === undefined ? { name, length } : { name, value, length });
  };
  if (e.userAgent !== undefined) add("user-agent", e.userAgent, e.userAgent.length);
  if (e.referer !== undefined) add("referer", e.referer, e.referer.length);
  for (const name of Object.keys(e.headers ?? {}).sort()) {
    const h = e.headers![name]!;
    add(name.toLowerCase(), h.redacted ? undefined : h.value, h.length);
  }
  return out;
}

// The request line and the kept headers, as they would read on the wire. A sensitive header
// kept only by length shows that, not a value.
export function rawRequest(e: AccessLogEntry, t: T): string {
  const target = `${e.path ?? "/"}${e.query ? `?${e.query}` : ""}`;
  const lines = [`${e.method ?? "GET"} ${target} ${e.protocol ?? "HTTP/1.1"}`];
  if (e.host) lines.push(`host: ${e.host}`);
  for (const h of keptHeaders(e)) {
    lines.push(h.value !== undefined ? `${h.name}: ${h.value}` : `${h.name}: ${t(`<未记录，${h.length} 字节>`, `<not kept, ${h.length} bytes>`)}`);
  }
  return lines.map(printable).join("\n");
}

// The request again as a curl command, to paste into a shell: every value quoted so nothing in
// it (it came from the client) can end a quote or run as a command. Headers kept only by
// length, and the body, were never recorded and are left out.
export function curlOf(e: AccessLogEntry): string | null {
  if (!e.host) return null;
  const url = `${e.scheme === "http" ? "http" : "https"}://${e.host}${e.path ?? "/"}${e.query ? `?${e.query}` : ""}`;
  const parts = ["curl"];
  if (e.method && e.method !== "GET") parts.push(e.method === "HEAD" ? "-I" : `-X ${shq(e.method)}`);
  if (e.protocol === "HTTP/2") parts.push("--http2");
  for (const h of keptHeaders(e)) {
    if (h.value === undefined) continue;
    parts.push(`-H ${shq(`${h.name}: ${h.value}`)}`);
  }
  parts.push(shq(url));
  return parts.join(" ");
}

// POSIX single quotes, or bash's $'…' when the text holds a control character a single quote
// would carry through raw (a newline pasted into a terminal runs what came before it).
export function shq(s: string): string {
  // eslint-disable-next-line no-control-regex
  if (!/[\x00-\x1f\x7f]/.test(s)) return `'${s.replace(/'/g, `'\\''`)}'`;
  let out = "";
  for (const ch of s) {
    const c = ch.charCodeAt(0);
    if (ch === "\\" || ch === "'") out += `\\${ch}`;
    else if (c < 0x20 || c === 0x7f) out += `\\x${c.toString(16).padStart(2, "0")}`;
    else out += ch;
  }
  return `$'${out}'`;
}

// Control characters shown as \xHH, so a logged value cannot fake a header line of its own.
function printable(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\x00-\x08\x0a-\x1f\x7f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

// The export's file name: the format and the moment it was asked for.
export function exportName(format: "ndjson" | "csv", now: Date = new Date()): string {
  const stamp = now.toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
  return `access-log-${stamp}.${format}.gz`;
}
