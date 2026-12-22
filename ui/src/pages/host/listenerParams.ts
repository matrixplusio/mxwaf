// A host gateway's listener parameters (gateways[].settings), named and bounded as the
// Kubernetes edition's GatewayPolicy. Unset means the built-in, hardened value. The server
// checks every bound again and decides what loosens; this only helps fill the form.

type T = (zh: string, en: string) => string;
type Rest = { [k: string]: unknown };

export interface HostGatewaySettings extends Rest {
  connectTimeout?: string;
  idleConnectionTimeout?: string;
  requestHeadersTimeout?: string;
  streamIdleTimeout?: string;
  maxRequestHeaders?: number;
  http2?: { connectionWindowBytes?: number; maxConcurrentStreams?: number } & Rest;
}

export type DurationKey = "connectTimeout" | "idleConnectionTimeout" | "requestHeadersTimeout" | "streamIdleTimeout";
export type NumberKey = "maxRequestHeaders" | "connectionWindowBytes" | "maxConcurrentStreams";
export type ParamKey = DurationKey | NumberKey;

// The form: "" or undefined is the built-in.
export interface ParamForm {
  connectTimeout: string;
  idleConnectionTimeout: string;
  requestHeadersTimeout: string;
  streamIdleTimeout: string;
  maxRequestHeaders?: number;
  connectionWindowBytes?: number;
  maxConcurrentStreams?: number;
}

export const EMPTY_FORM: ParamForm = { connectTimeout: "", idleConnectionTimeout: "", requestHeadersTimeout: "", streamIdleTimeout: "" };

export interface DurationField { key: DurationKey; kind: "duration"; def: string; min: number; max: number; zh: string; en: string; helpZh: string; helpEn: string }
export interface NumberField { key: NumberKey; kind: "number"; def: number; min: number; max: number; zh: string; en: string; helpZh: string; helpEn: string; unitZh?: string; unitEn?: string }
export type ParamField = DurationField | NumberField;

export const PARAM_FIELDS: ParamField[] = [
  { key: "connectTimeout", kind: "duration", def: "5s", min: 1, max: 75, zh: "连接后端超时", en: "Backend connect timeout", helpZh: "网关连后端时等多久算失败。", helpEn: "How long the gateway waits to connect to a backend." },
  { key: "idleConnectionTimeout", kind: "duration", def: "60s", min: 1, max: 600, zh: "空闲连接超时", en: "Idle connection timeout", helpZh: "客户端连接上没有请求多久就关掉。", helpEn: "How long a client connection may sit with no request before it is closed." },
  { key: "requestHeadersTimeout", kind: "duration", def: "10s", min: 1, max: 30, zh: "请求头超时", en: "Request headers timeout", helpZh: "客户端要在多久内发完请求头；短一些能挡慢速攻击。", helpEn: "How long a client has to send its request headers; shorter holds off slow attacks." },
  { key: "streamIdleTimeout", kind: "duration", def: "5m", min: 1, max: 3600, zh: "请求空闲超时", en: "Stream idle timeout", helpZh: "一个请求（含 gRPC 流、WebSocket）两头都没有数据多久就断开。", helpEn: "How long one request (a gRPC stream or WebSocket too) may pass no data either way." },
  { key: "maxRequestHeaders", kind: "number", def: 100, min: 1, max: 200, zh: "请求头个数上限", en: "Most request headers", helpZh: "一个请求最多带多少个头；请求头总大小上限另定，不变。", helpEn: "How many headers one request may carry; their total size limit is separate and fixed.", unitZh: "个", unitEn: "" },
  { key: "connectionWindowBytes", kind: "number", def: 1048576, min: 65536, max: 1048576, zh: "HTTP/2 连接窗口", en: "HTTP/2 connection window", helpZh: "每条 HTTP/2 连接上客户端能先发多少字节；只能调小。", helpEn: "How many bytes a client may send ahead on one HTTP/2 connection; can only be lowered.", unitZh: "字节", unitEn: "bytes" },
  { key: "maxConcurrentStreams", kind: "number", def: 100, min: 1, max: 100, zh: "HTTP/2 并发流", en: "HTTP/2 concurrent streams", helpZh: "每条 HTTP/2 连接上同时进行的请求数；只能调小。", helpEn: "How many requests one HTTP/2 connection may run at once; can only be lowered.", unitZh: "个", unitEn: "" },
];

// Gateway API's duration: up to four number-and-unit pairs (h, m, s, ms), as 10s, 1h30m.
const DURATION = /^(?:[0-9]{1,5}(?:h|ms|m|s)){1,4}$/;

// Seconds a duration names, or null when it is not one.
export function durationSeconds(s: string): number | null {
  if (!DURATION.test(s)) return null;
  let total = 0;
  for (const m of s.matchAll(/([0-9]+)(h|ms|m|s)/g)) {
    const n = Number(m[1]);
    total += m[2] === "h" ? n * 3600 : m[2] === "m" ? n * 60 : m[2] === "s" ? n : n / 1000;
  }
  return total;
}

function secondsText(sec: number, t: T): string {
  if (sec >= 3600 && sec % 3600 === 0) return t(`${sec / 3600} 小时`, `${sec / 3600} h`);
  if (sec >= 60 && sec % 60 === 0) return t(`${sec / 60} 分钟`, `${sec / 60} min`);
  return t(`${sec} 秒`, `${sec} s`);
}

export function rangeText(f: ParamField, t: T): string {
  return f.kind === "duration" ? t(`${secondsText(f.min, t)}–${secondsText(f.max, t)}`, `${secondsText(f.min, t)}–${secondsText(f.max, t)}`) : `${f.min}–${f.max}`;
}

// Fields whose value the server would refuse, with why.
export function paramProblems(form: ParamForm, t: T): string[] {
  const out: string[] = [];
  for (const f of PARAM_FIELDS) {
    const name = t(f.zh, f.en);
    if (f.kind === "duration") {
      const v = form[f.key].trim();
      if (v === "") continue;
      const sec = durationSeconds(v);
      if (sec === null) out.push(t(`${name}：写法如 10s、5m、1h、1h30m`, `${name}: write it as 10s, 5m, 1h, 1h30m`));
      else if (sec < f.min || sec > f.max) out.push(t(`${name}：范围 ${rangeText(f, t)}`, `${name}: ${rangeText(f, t)}`));
    } else {
      const v = form[f.key];
      if (v === undefined) continue;
      if (!Number.isInteger(v) || v < f.min || v > f.max) out.push(t(`${name}：范围 ${f.min}–${f.max}`, `${name}: ${f.min}–${f.max}`));
    }
  }
  return out;
}

export function formOf(s: HostGatewaySettings | undefined): ParamForm {
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  const num = (v: unknown) => (typeof v === "number" ? v : undefined);
  return {
    connectTimeout: str(s?.connectTimeout),
    idleConnectionTimeout: str(s?.idleConnectionTimeout),
    requestHeadersTimeout: str(s?.requestHeadersTimeout),
    streamIdleTimeout: str(s?.streamIdleTimeout),
    maxRequestHeaders: num(s?.maxRequestHeaders),
    connectionWindowBytes: num(s?.http2?.connectionWindowBytes),
    maxConcurrentStreams: num(s?.http2?.maxConcurrentStreams),
  };
}

// The settings with the form's values; empty ones are removed, fields the console does not
// know are kept. undefined when nothing is left.
export function settingsOf(old: HostGatewaySettings | undefined, form: ParamForm): HostGatewaySettings | undefined {
  const out: HostGatewaySettings = { ...(old ?? {}) };
  const http2: Rest = { ...(old?.http2 ?? {}) };
  for (const k of ["connectTimeout", "idleConnectionTimeout", "requestHeadersTimeout", "streamIdleTimeout"] as const) {
    const v = form[k].trim();
    if (v) out[k] = v;
    else delete out[k];
  }
  if (form.maxRequestHeaders !== undefined) out.maxRequestHeaders = form.maxRequestHeaders;
  else delete out.maxRequestHeaders;
  for (const k of ["connectionWindowBytes", "maxConcurrentStreams"] as const) {
    const v = form[k];
    if (v !== undefined) http2[k] = v;
    else delete http2[k];
  }
  if (Object.keys(http2).length) out.http2 = http2;
  else delete out.http2;
  return Object.keys(out).length ? out : undefined;
}

export type TemplateKey = "default" | "long" | "slow" | "strict";

export interface Template { key: TemplateKey; zh: string; en: string; descZh: string; descEn: string; form: ParamForm }

export const TEMPLATES: Template[] = [
  { key: "default", zh: "默认（加固）", en: "Default (hardened)", descZh: "全部用内置值", descEn: "Every value built in", form: EMPTY_FORM },
  { key: "long", zh: "长连接", en: "Long-lived", descZh: "gRPC、WebSocket、长轮询", descEn: "gRPC, WebSocket, long polling", form: { ...EMPTY_FORM, streamIdleTimeout: "1h", idleConnectionTimeout: "10m" } },
  { key: "slow", zh: "慢网络", en: "Slow networks", descZh: "移动端、弱网", descEn: "Mobile, poor links", form: { ...EMPTY_FORM, streamIdleTimeout: "15m", idleConnectionTimeout: "5m" } },
  { key: "strict", zh: "严格", en: "Strict", descZh: "只给内部 API，防慢速攻击", descEn: "Internal APIs only, against slow attacks", form: { connectTimeout: "3s", idleConnectionTimeout: "30s", requestHeadersTimeout: "5s", streamIdleTimeout: "1m", maxRequestHeaders: 64, connectionWindowBytes: 262144, maxConcurrentStreams: 50 } },
];

// The template the form matches exactly, or null when it was changed by hand.
export function templateOf(form: ParamForm): TemplateKey | null {
  const same = (a: ParamForm, b: ParamForm) => PARAM_FIELDS.every((f) => (f.kind === "duration" ? a[f.key].trim() === b[f.key] : a[f.key] === b[f.key]));
  return TEMPLATES.find((x) => same(form, x.form))?.key ?? null;
}
