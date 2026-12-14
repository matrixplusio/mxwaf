import type { BehaviorSpec, BehaviorThreshold, TargetRef } from "../../api/types.ts";
import { cidrProblem, problemText } from "../acl/cidr.ts";
import { rateProblems } from "./rate.ts";

type T = (zh: string, en: string) => string;

// Bounds the module enforces at load time (crates/engine/src/behavior.rs,
// crates/envoy-module/src/config.rs); checked here so a save is not refused later.
export const MAX_THRESHOLD = 4_294_967_295;
export const MAX_SCAN = 32;
export const MAX_BAN_SECONDS = 24 * 3600;
export const MAX_EXEMPT = 256;
// behavior_window is a filter-wide setting; 60 s unless the Gateway's configuration says otherwise.
export const DEFAULT_WINDOW = 60;

export type SignalKey = "score" | "scan" | "enumeration" | "login";
export const SIGNALS: SignalKey[] = ["score", "scan", "enumeration", "login"];

export function signalName(k: SignalKey, t: T): string {
  return {
    score: t("攻击分累计", "Attack score"),
    scan: t("扫描", "Scanning"),
    enumeration: t("高频错误（枚举）", "Errors (enumeration)"),
    login: t("登录保护", "Login protection"),
  }[k];
}

export function actionText(th: BehaviorThreshold, t: T): string {
  if (th.action === "Record") return t("只记录", "record only");
  if (th.action === "Challenge") return t("要求人机验证", "ask for a human check");
  return t(`封禁 ${duration(th.banSeconds ?? 0, t)}`, `ban for ${duration(th.banSeconds ?? 0, t)}`);
}

export function duration(s: number, t: T): string {
  if (s % 3600 === 0 && s >= 3600) return t(`${s / 3600} 小时`, `${s / 3600} h`);
  if (s % 60 === 0 && s >= 60) return t(`${s / 60} 分钟`, `${s / 60} min`);
  return t(`${s} 秒`, `${s} s`);
}

export function describe(k: SignalKey, b: BehaviorSpec, t: T): string | null {
  const w = DEFAULT_WINDOW;
  if (k === "login") {
    const l = b.login;
    if (!l) return null;
    return t(
      `同一来源对 ${l.method} ${l.path} 在 ${w} 秒内失败（${l.failureStatuses.join("、")}）达到 ${l.threshold} 次，${actionText(l, t)}`,
      `A source failing ${l.method} ${l.path} (${l.failureStatuses.join(", ")}) ${l.threshold} times in ${w} s: ${actionText(l, t)}`,
    );
  }
  const th = b[k];
  if (!th) return null;
  const what = {
    score: t(`累计攻击分达到 ${th.threshold}`, `gathers ${th.threshold} attack points`),
    scan: t(`命中 ${th.threshold} 条不同规则`, `matches ${th.threshold} distinct rules`),
    enumeration: t(`收到 404 / 403 达到 ${th.threshold} 次`, `is answered 404 / 403 ${th.threshold} times`),
  }[k];
  return t(`同一来源在 ${w} 秒内${what}，${actionText(th, t)}`, `A source that ${what} in ${w} s: ${actionText(th, t)}`);
}

function thresholdProblems(label: string, th: BehaviorThreshold | undefined, max: number, t: T): string[] {
  if (!th) return [];
  const out: string[] = [];
  if (!Number.isInteger(th.threshold) || th.threshold < 1 || th.threshold > max) out.push(t(`${label}：阈值应为 1 到 ${max} 的整数`, `${label}: the threshold is a whole number from 1 to ${max}`));
  if (th.action === "Ban" && (th.banSeconds === undefined || !Number.isInteger(th.banSeconds) || th.banSeconds < 1 || th.banSeconds > MAX_BAN_SECONDS)) {
    out.push(t(`${label}：封禁时长应为 1 秒到 24 小时`, `${label}: a ban lasts from 1 second to 24 hours`));
  }
  return out;
}

// Bans and challenges are kept per source for the whole gateway, so the control plane takes
// them only from Gateway policies unless the installation allows more (routeActions, which
// /info reports as routeActions); otherwise a namespace or route policy offers Record and says why.
export function recordOnly(target: TargetRef, routeActions = false): boolean {
  return target.kind !== "Gateway" && !routeActions;
}

export function usesActions(b: BehaviorSpec | undefined): boolean {
  return Boolean(b) && ([b?.score, b?.scan, b?.enumeration, b?.login].some((th) => th !== undefined && th.action !== "Record") || (b?.rate ?? []).some((r) => r.action === "Ban" || r.action === "Challenge"));
}

export function behaviorProblems(b: BehaviorSpec, t: T): string[] {
  const set = Object.keys(b).length > 0;
  const out = [
    ...(set && !b.mode ? [t("行为检测：要选开启或关闭（设了任何一项就必填）", "Behaviour detection: choose On or Off (required once anything is set)")] : []),
    ...(b.mode === "On" && !b.score && !b.scan && !b.enumeration && !b.login && !(b.rate?.length) ? [t("行为检测：开启时至少设一项阈值或一条频率规则", "Behaviour detection: On needs at least one threshold or rate rule")] : []),
    ...thresholdProblems(signalName("score", t), b.score, MAX_THRESHOLD, t),
    ...thresholdProblems(signalName("scan", t), b.scan, MAX_SCAN, t),
    ...thresholdProblems(signalName("enumeration", t), b.enumeration, MAX_THRESHOLD, t),
    ...thresholdProblems(signalName("login", t), b.login, MAX_THRESHOLD, t),
    ...rateProblems(b.rate, t),
  ];
  const l = b.login;
  if (l) {
    // The module compares the method byte for byte, so it must be written as clients send it.
    if (!/^[A-Z]{1,16}$/.test(l.method)) out.push(t("登录保护：方法用大写字母，如 POST", "Login protection: the method is upper case, e.g. POST"));
    if (!l.path.startsWith("/") || /[?#\s]/.test(l.path) || l.path.length > 1024) out.push(t("登录保护：路径以 / 开头，不带查询串", "Login protection: the path starts with / and has no query"));
    if (l.failureStatuses.length === 0 || l.failureStatuses.some((s) => !Number.isInteger(s) || s < 300 || s > 599)) {
      out.push(t("登录保护：失败状态码为 300 到 599，如 401,403", "Login protection: failure statuses are 300 to 599, e.g. 401,403"));
    }
  }
  const exempt = b.exempt ?? [];
  if (exempt.length > MAX_EXEMPT) out.push(t(`豁免地址最多 ${MAX_EXEMPT} 条`, `At most ${MAX_EXEMPT} exempt networks`));
  for (const e of exempt) {
    const p = cidrProblem(e);
    if (p) out.push(t(`豁免地址 ${e}：${problemText(p, t)}`, `Exempt ${e}: ${problemText(p, t)}`));
    else if (tooWide(e)) out.push(t(`豁免地址 ${e}：太宽，IPv4 最宽 /8、IPv6 最宽 /32`, `Exempt ${e}: too wide; at widest IPv4 /8, IPv6 /32`));
  }
  return out;
}

export function signalText(signal: string, t: T): string {
  return (
    {
      "behavior-score": t("累计攻击分超限", "Attack score over the limit"),
      "behavior-scan": t("短时间命中多条不同规则（扫描）", "Many distinct rules matched (scanning)"),
      "behavior-enumeration": t("大量 404 / 403（枚举）", "Many 404 / 403 (enumeration)"),
      "behavior-login-failures": t("登录失败过多", "Too many failed logins"),
      "behavior-rate": t("请求频率超过规则", "Request rate over a rule"),
    }[signal] ?? signal
  );
}

// An exemption wider than this would wave through a large part of the internet.
function tooWide(cidr: string): boolean {
  const slash = cidr.indexOf("/");
  if (slash < 0) return false;
  const len = Number(cidr.slice(slash + 1));
  return cidr.includes(":") ? len < 32 : len < 8;
}
