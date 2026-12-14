import type { WafEvent } from "../api/types.ts";

export interface ReasonInfo {
  zh: string;
  en: string;
  // By configuration, or a clear judgement (a source asked for a pass), rather than one that
  // could not be made; listed apart
  // so that response-body-off, on every request by default, does not bury the rest.
  byConfig?: boolean;
}

// Reasons of mxwaf_uninspected (envoy-module.md, sections 3 and 6) and the signals
// behind the "pass and collect" defaults. Unknown reasons are shown as they are, never hidden.
export const REASONS: Record<string, ReasonInfo> = {
  "body-truncated": { zh: "请求体超过检查上限，只检查了开头", en: "Body over the inspection limit; only its start was inspected" },
  "body-not-parsed": { zh: "请求体格式不被解析，未检查内容", en: "Body in a format that is not parsed; content not inspected" },
  "body-malformed": { zh: "请求体写坏或类型有歧义，能解析的已检查，其余按原始内容扫描", en: "Body malformed or its type ambiguous; what parsed was inspected, the rest scanned as raw content" },
  "body-encoded": { zh: "请求体已压缩或声明了编码，未解压，压缩内容未检查", en: "Body compressed or declaring an encoding; not decompressed, compressed content not inspected" },
  "context-unavailable": { zh: "接口定义不可用，跳过上下文层", en: "API definition unavailable; context layer skipped" },
  "budget-exhausted": { zh: "检查超过时间预算，其余部分未检查", en: "Inspection reached its time budget; the rest was not inspected" },
  "budget-memory": { zh: "网关请求体内存已到上限，其余请求体未检查", en: "The gateway was at its body memory ceiling; the rest of the body was not inspected" },
  "engine-error": { zh: "引擎出错", en: "The engine failed" },
  "no-route-policy": { zh: "路由没有可用的 WAF 配置", en: "The route has no usable WAF configuration" },
  "default-route-policy": { zh: "使用了默认路由配置", en: "The default route configuration applied" },
  "no-route": { zh: "请求没有匹配到路由", en: "The request matched no route" },
  "body-too-large": { zh: "请求体超过硬上限", en: "Body over the hard limit" },
  "out-of-order": { zh: "代理回调次序异常", en: "Proxy callbacks out of order" },
  "answered-before-decision": { zh: "裁决前已有其他回复", en: "Answered by something else before the decision" },
  "event-write-failed": { zh: "事件写入失败", en: "An event could not be written" },
  "grpc-headers-only": { zh: "gRPC 只按请求头裁决", en: "gRPC decided on headers alone", byConfig: true },
  "route-off": { zh: "路由关闭了 WAF", en: "WAF is off on the route", byConfig: true },
  tunnel: { zh: "协议升级后的流量不检查", en: "Traffic after a protocol upgrade is not inspected", byConfig: true },
  "response-body-off": { zh: "响应体检查未开启", en: "Response body inspection is off", byConfig: true },
  "response-body-type": { zh: "响应类型不在检查名单", en: "Response type not on the inspection list", byConfig: true },
  "response-body-encoded": { zh: "响应体已压缩，只检查响应头", en: "Response is compressed; headers only", byConfig: true },
  "behavior-challenge-missing": { zh: "未出示通行令牌", en: "No pass shown", byConfig: true },
  "behavior-challenge-invalid": { zh: "通行令牌无效", en: "Invalid pass", byConfig: true },
  "behavior-challenge-expired": { zh: "通行令牌已过期", en: "Expired pass", byConfig: true },
  "behavior-challenge-unavailable": { zh: "没有校验令牌的密钥", en: "No keys to check passes with" },
  "pass-not-removed": { zh: "代理未能删除通行令牌", en: "The proxy did not remove the pass" },
  // A clear judgement (the source is over a rate rule), not one that could not be made.
  "behavior-rate-limited": { zh: "超过频率规则，已限流（429），未检查", en: "Over a rate rule; limited with 429, not inspected", byConfig: true },
};

// Behaviour-layer signals (behavior.md, sections 4 and 13). Unknown ids show as they are.
export const SIGNAL_LABELS: Record<string, { zh: string; en: string }> = {
  "behavior-score": { zh: "累计攻击分超限", en: "Attack score over the limit" },
  "behavior-scan": { zh: "扫描：命中多条不同规则", en: "Scanning: many distinct rules" },
  "behavior-enumeration": { zh: "枚举：大量 404 / 403", en: "Enumeration: many 404 / 403" },
  "behavior-login-failures": { zh: "登录失败过多", en: "Too many failed logins" },
  "behavior-banned": { zh: "来源在封禁中", en: "Source is banned" },
  "behavior-rate": { zh: "请求频率超过规则", en: "Request rate over a rule" },
  // A limit ending normally: not a pass for want of a judgement.
  "behavior-rate-released": { zh: "频率回落，限流解除", en: "Rate fell back; limit released" },
  // The table had no room, so this source was not counted this time (pass and leave a trace).
  "behavior-rate-table-full": { zh: "频率计数表已满，本次未计数", en: "Rate table full; not counted this time" },
};

export function signalLabel(id: string, lang: "zh" | "en"): string | undefined {
  return SIGNAL_LABELS[id]?.[lang];
}

export const RATE_STATES: Record<string, { zh: string; en: string; tone: "bad" | "warn" | "good" | "muted" }> = {
  over: { zh: "开始超过", en: "Went over", tone: "bad" },
  "still-over": { zh: "仍在超过", en: "Still over", tone: "warn" },
  released: { zh: "已回落", en: "Released", tone: "good" },
  unknown: { zh: "状态未知", en: "Unknown state", tone: "muted" },
};

// Signals an allowed decision carries when part of the request went unread.
const PASS_SIGNALS = new Set(["body-truncated", "body-not-parsed", "context-unavailable", "budget-exhausted", "budget-memory"]);

// The reason an event belongs under in the pass view, or null when it was fully judged.
export function passReason(e: WafEvent): string | null {
  if (e.type === "uninspected") return e.reason;
  if (e.outcome !== "allowed") return null;
  // The store says why it counted this one; a signal it knows and this list does not still shows.
  return e.pass_reasons?.[0] ?? e.signals.find((s) => PASS_SIGNALS.has(s.id))?.id ?? null;
}

// status null means the module did not answer, so the request went on to the backend.
export function wasPassed(e: WafEvent): boolean {
  return e.type === "uninspected" ? e.status === null : e.outcome !== "blocked";
}

export function isByConfig(reason: string): boolean {
  return REASONS[reason]?.byConfig === true;
}

export const CATEGORIES: Record<string, { zh: string; en: string }> = {
  sqli: { zh: "SQL 注入", en: "SQL injection" },
  xss: { zh: "跨站脚本", en: "XSS" },
  "path-traversal": { zh: "路径穿越", en: "Path traversal" },
  "file-inclusion": { zh: "文件包含", en: "File inclusion" },
  "command-injection": { zh: "命令注入", en: "Command injection" },
  "template-injection": { zh: "模板注入", en: "Template injection" },
  scanner: { zh: "扫描器", en: "Scanner" },
  behavior: { zh: "行为异常", en: "Abnormal behaviour" },
  anomaly: { zh: "异常评分", en: "Anomaly score" },
};

export const LAYERS: Record<string, { zh: string; en: string }> = {
  parser: { zh: "解析层", en: "Parser" },
  rules: { zh: "规则层", en: "Rules" },
  policy: { zh: "策略", en: "Policy" },
  semantic: { zh: "语义层", en: "Semantic" },
  context: { zh: "上下文层", en: "Context" },
  behavior: { zh: "行为层", en: "Behaviour" },
};
