import type { BehaviorRate, BehaviorSpec, RateAction, Route, TargetRef } from "../../api/types.ts";

type T = (zh: string, en: string) => string;

// Bounds of the module and the control plane (controlplane/policy/behavior.go rateProblems,
// behavior.md section 13): a value either refuses refuses the route's whole configuration.
export const MAX_RATE_RULES = 16;
export const MAX_RATE_THRESHOLD = 1_000_000;
export const MAX_RATE_WINDOW = 3600;
export const MAX_RATE_PATH = 1024;
export const MAX_RATE_METHODS = 16;
export const MAX_RATE_BAN = 86400;
export const RATE_NAME_RE = /^[a-z0-9-]{1,63}$/;
export const METHOD_RE = /^[A-Z]{1,16}$/;
export const RATE_ACTIONS: RateAction[] = ["Record", "Limit", "Challenge", "Ban"];

export type PathProblem = "start" | "long" | "chars" | "normal";

// What pathChar and RatePathNormal refuse: printable ASCII without space, `?` or `#`, then
// nothing the module's normalisation would rewrite (it refuses rather than rewrites).
export function ratePathProblem(p: string): PathProblem | null {
  if (!p.startsWith("/")) return "start";
  if (p.length > MAX_RATE_PATH) return "long";
  for (const ch of p) {
    const c = ch.codePointAt(0) ?? 0;
    if (c <= 0x20 || c >= 0x7f || ch === "?" || ch === "#") return "chars";
  }
  if (/[%;\\]/.test(p) || p.includes("//")) return "normal";
  if (p.split("/").some((s) => s === "." || s === "..")) return "normal";
  return null;
}

export function pathProblemText(p: PathProblem, t: T): string {
  return {
    start: t("路径要以 / 开头", "The path starts with /"),
    long: t(`路径最多 ${MAX_RATE_PATH} 个字符`, `The path is at most ${MAX_RATE_PATH} characters`),
    chars: t("路径只能用可打印的 ASCII 字符，不含空格、? 与 #（不写查询串；中文等路径请用上一级 ASCII 前缀，如 /shop/）", "The path is printable ASCII without spaces, ? or # (no query; for paths such as /商品/ use the ASCII level above, /shop/ say)"),
    normal: t("路径按规范化后的形式比较，要直接写成那样：不含 %、;、\\、. 或 .. 段、连续的 /", "Paths compare after normalisation and are written so: no %, ;, \\, . or .. segments, or repeated /"),
  }[p];
}

export function rateRuleProblems(r: BehaviorRate, t: T): string[] {
  const label = r.name || t("（未命名）", "(unnamed)");
  const out: string[] = [];
  const say = (zh: string, en: string) => out.push(t(`频率规则 ${label}：${zh}`, `Rate rule ${label}: ${en}`));
  if (!RATE_NAME_RE.test(r.name)) say("名字是 1 到 63 个小写字母、数字或 -", "the name is 1 to 63 of a-z, 0-9 and -");
  if (r.per !== undefined && r.per !== "Address" && r.per !== "Network") say("来源按地址或按网段", "per is Address or Network");
  if (r.pathMatch !== undefined && r.pathMatch !== "Prefix" && r.pathMatch !== "Exact") say("匹配方式是前缀或精确", "the match is Prefix or Exact");
  const pp = ratePathProblem(r.path);
  if (pp) out.push(t(`频率规则 ${label}：`, `Rate rule ${label}: `) + pathProblemText(pp, t));
  const methods = r.methods ?? [];
  if (methods.length > MAX_RATE_METHODS) say(`最多 ${MAX_RATE_METHODS} 个方法`, `at most ${MAX_RATE_METHODS} methods`);
  if (methods.some((m) => !METHOD_RE.test(m))) say("方法用 1 到 16 个大写字母，如 POST", "methods are 1 to 16 upper-case letters, e.g. POST");
  if (new Set(methods).size !== methods.length) say("方法重复", "a method is listed twice");
  if (!Number.isInteger(r.windowSeconds) || r.windowSeconds < 1 || r.windowSeconds > MAX_RATE_WINDOW) say(`窗口是 1 到 ${MAX_RATE_WINDOW} 秒`, `the window is 1 to ${MAX_RATE_WINDOW} seconds`);
  if (!Number.isInteger(r.threshold) || r.threshold < 1 || r.threshold > MAX_RATE_THRESHOLD) say("阈值是 1 到 1,000,000 的整数", "the threshold is a whole number from 1 to 1,000,000");
  if (!RATE_ACTIONS.includes(r.action)) say("动作未知", "unknown action");
  else if (r.action === "Ban") {
    if (r.banSeconds === undefined || !Number.isInteger(r.banSeconds) || r.banSeconds < 1 || r.banSeconds > MAX_RATE_BAN) say("封禁时长是 1 秒到 24 小时", "Ban needs banSeconds from 1 to 86400");
  } else if (r.banSeconds !== undefined) say("封禁时长只跟「封禁」", "banSeconds goes with Ban only");
  return out;
}

export function rateProblems(rules: BehaviorRate[] | undefined, t: T): string[] {
  const list = rules ?? [];
  const out: string[] = [];
  if (list.length > MAX_RATE_RULES) out.push(t(`频率规则最多 ${MAX_RATE_RULES} 条`, `At most ${MAX_RATE_RULES} rate rules`));
  const seen = new Set<string>();
  for (const r of list) {
    out.push(...rateRuleProblems(r, t));
    if (seen.has(r.name)) out.push(t(`频率规则 ${r.name}：名字重复`, `Rate rule ${r.name} is listed twice`));
    seen.add(r.name);
  }
  return out;
}

// Limit holds on its own rule's requests, so every policy may use it; Challenge and Ban go
// into the gateway-wide lists (BehaviorScopeProblems). An action already stored stays
// offered, so opening the editor never rewrites it.
export function rateActionsOffered(target: TargetRef, routeActions: boolean | undefined, stored?: RateAction): RateAction[] {
  // As recordOnly in behavior.ts, written out here to keep the two modules free of a cycle.
  const limited = target.kind !== "Gateway" && !routeActions;
  return RATE_ACTIONS.filter((a) => !limited || a === "Record" || a === "Limit" || a === stored);
}

// As ActsOnSources: only a layer that is on reaches beyond its own routes.
export function rateActsOnSources(b: BehaviorSpec | undefined): boolean {
  return b?.mode === "On" && (b.rate ?? []).some((r) => r.action === "Ban" || r.action === "Challenge");
}

// Exact misses the other spellings a backend serves the same resource under.
export function loginLike(path: string): boolean {
  return /log-?in|sign-?in|auth|passw|token|session|otp|verify/i.test(path);
}

export function rateActionText(r: Pick<BehaviorRate, "action" | "banSeconds">, t: T): string {
  if (r.action === "Record") return t("只记录", "Record");
  if (r.action === "Limit") return t("限流 429", "Limit (429)");
  if (r.action === "Challenge") return t("人机验证", "Challenge");
  const s = r.banSeconds ?? 0;
  const d = s % 3600 === 0 && s >= 3600 ? t(`${s / 3600} 小时`, `${s / 3600} h`) : s % 60 === 0 && s >= 60 ? t(`${s / 60} 分钟`, `${s / 60} min`) : t(`${s} 秒`, `${s} s`);
  return t(`封禁 ${d}`, `Ban ${d}`);
}

export type Delivery = "applied" | "held" | "unknown";

export interface RateDelivery {
  state: Delivery;
  // Routes whose effective view says the rules are held back, and those where the whole
  // layer is not in effect for it.
  held: string[];
  notInEffect: string[];
  applied: string[];
}

// The data plane switch is the installation's (controlplane.behavior.rate), and the effective
// view is the only place it shows. A masked view says nothing, nor do unavailable or
// uninspected routes (rateApplied is false there for reasons of their own).
export function rateDelivery(routes: Route[], installed?: boolean): RateDelivery {
  const held = new Set<string>();
  const notInEffect = new Set<string>();
  const applied = new Set<string>();
  for (const r of routes) {
    const name = `${r.metadata.namespace}/${r.metadata.name}`;
    for (const a of r.attachments ?? []) {
      for (const rule of a.rules ?? []) {
        const b = rule.waf?.behavior;
        if (!b) continue;
        if (b.notInEffect) {
          notInEffect.add(name);
          held.add(name);
        } else if ((b.rate?.length ?? 0) > 0 && (rule.state === "applied" || rule.state === "degraded")) {
          if (b.rateApplied === true) applied.add(name);
          else if (b.rateApplied === false) held.add(name);
        }
      }
    }
  }
  // The installation's own switch, when the control plane reports it, settles it for every
  // route; the per-route views only fill in which routes carry rules.
  if (installed === false) return { state: "held", held: [...new Set([...held, ...applied])], notInEffect: [...notInEffect], applied: [] };
  if (installed === true) return { state: "applied", held: [], notInEffect: [], applied: [...new Set([...applied, ...held])] };
  return { state: held.size > 0 ? "held" : applied.size > 0 ? "applied" : "unknown", held: [...held], notInEffect: [...notInEffect], applied: [...applied] };
}
