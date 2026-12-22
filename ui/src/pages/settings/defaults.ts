import type { DefaultsChange, DefaultsField, DefaultsLevel, DefaultsMode, DefaultsRevision, DefaultsSettings, DefaultsView } from "../../api/types.ts";
import { cidrProblem, entryContains, parseEntry, problemText } from "../acl/cidr.ts";

// Pure rules of the defaults tab, mirroring controlplane/defaults: the form says what is wrong
// before the server does, and the server checks again.

type T = (zh: string, en: string) => string;

export const KIB = 1024;
export const MIB = 1024 * 1024;
export const MAX_REASON = 500;
export const MODES: DefaultsMode[] = ["Observe", "Block"];
export const LEVELS: DefaultsLevel[] = ["Relaxed", "Balanced", "Strict"];
export const FIELDS: DefaultsField[] = ["mode", "level", "inspectBodyBytes", "trustedProxies"];

export type Unit = "B" | "KiB" | "MiB";
export const UNIT_BYTES: Record<Unit, number> = { B: 1, KiB: KIB, MiB: MIB };

// Exact when it can be: 1 MiB, 1536 KiB; otherwise bytes, never a rounded figure.
export function formatBytes(n: number): string {
  if (!Number.isFinite(n)) return String(n);
  if (n > 0 && n % MIB === 0) return `${n / MIB} MiB`;
  if (n > 0 && n % KIB === 0) return `${n / KIB} KiB`;
  return `${n.toLocaleString("en-US")} B`;
}

// The API's names in settings ("Observe") and in changes ("observe") alike.
export function modeName(m: string | undefined, t: T): string {
  switch (m?.toLowerCase()) {
    case "observe": return t("观察", "Observe");
    case "block": return t("拦截", "Block");
    case "off": return t("关闭", "Off");
  }
  return m ?? "—";
}

export function levelName(l: string | undefined, t: T): string {
  switch (l?.toLowerCase()) {
    case "relaxed": return t("宽松", "Relaxed");
    case "balanced": return t("平衡", "Balanced");
    case "strict": return t("严格", "Strict");
  }
  return l ?? "—";
}

export function fieldName(f: string, t: T): string {
  switch (f) {
    case "mode": return t("默认防护模式", "Default mode");
    case "level": return t("CRS 级别", "CRS level");
    case "inspectBodyBytes": return t("检查上限", "Inspection limit");
    case "trustedProxies": return t("可信代理", "Trusted proxies");
  }
  return f;
}

export function proxiesText(list: string[] | undefined, t: T): string {
  return list && list.length ? list.join(", ") : t("不信任任何代理", "No proxy trusted");
}

// A field's value as stored, unset shown as the built-in one.
export function valueText(field: DefaultsField, s: DefaultsSettings, builtIn: DefaultsSettings, t: T): string {
  const set = s[field] !== undefined && !(Array.isArray(s[field]) && (s[field] as string[]).length === 0);
  const builtInText = t(`内置（${valueOf(field, builtIn, t)}）`, `built-in (${valueOf(field, builtIn, t)})`);
  return set ? valueOf(field, s, t) : builtInText;
}

function valueOf(field: DefaultsField, s: DefaultsSettings, t: T): string {
  switch (field) {
    case "mode": return modeName(s.mode, t);
    case "level": return levelName(s.level, t);
    case "inspectBodyBytes": return s.inspectBodyBytes ? formatBytes(s.inspectBodyBytes) : "—";
    case "trustedProxies": return proxiesText(s.trustedProxies, t);
  }
}

// ---------- the form ----------

export interface DefaultsForm {
  // "" follows the built-in value.
  mode: "" | DefaultsMode;
  level: "" | DefaultsLevel;
  inspectSet: boolean;
  amount: number | undefined;
  unit: Unit;
  proxiesSet: boolean;
  // One range a line; commas and spaces separate too.
  proxies: string;
}

function unitOf(bytes: number): Unit {
  return bytes % MIB === 0 ? "MiB" : bytes % KIB === 0 ? "KiB" : "B";
}

export function formOf(s: DefaultsSettings, builtIn: DefaultsSettings): DefaultsForm {
  const bytes = s.inspectBodyBytes ?? builtIn.inspectBodyBytes ?? MIB;
  const unit = unitOf(bytes);
  return {
    mode: s.mode ?? "",
    level: s.level ?? "",
    inspectSet: s.inspectBodyBytes !== undefined,
    amount: bytes / UNIT_BYTES[unit],
    unit,
    proxiesSet: (s.trustedProxies?.length ?? 0) > 0,
    proxies: (s.trustedProxies ?? []).join("\n"),
  };
}

export function proxyLines(text: string): string[] {
  return text.split(/[\s,]+/).filter((x) => x !== "");
}

export function inspectBytes(f: DefaultsForm): number | undefined {
  if (f.amount === undefined || !Number.isFinite(f.amount)) return undefined;
  return f.amount * UNIT_BYTES[f.unit];
}

// What the form writes: unset fields absent. A list chosen but left empty is no list.
export function settingsOf(f: DefaultsForm): DefaultsSettings {
  const out: DefaultsSettings = {};
  if (f.mode) out.mode = f.mode;
  if (f.level) out.level = f.level;
  const bytes = inspectBytes(f);
  if (f.inspectSet && bytes !== undefined) out.inspectBodyBytes = bytes;
  const lines = proxyLines(f.proxies);
  if (f.proxiesSet && lines.length > 0) out.trustedProxies = lines;
  return out;
}

// The same as controlplane/defaults ProxyRange: an address or a range without host bits,
// never /0, and none that can only be the proxy's own host or no proxy at all.
export function proxyProblem(raw: string, t: T): string | null {
  const p = cidrProblem(raw);
  if (p) return problemText(p, t);
  const e = parseEntry(raw);
  if (!e) return problemText("syntax", t);
  if (e.bits === 0) return t("不能是 /0：那等于信任所有地址", "/0 is refused: it trusts every address");
  const b = e.bytes;
  const at = (i: number) => b[i] ?? 0;
  if (b.every((x) => x === 0)) return t("不能是未指定地址", "Unspecified addresses are refused");
  if (b.length === 4) {
    if (at(0) === 127) return t("不能是回环地址", "Loopback addresses are refused");
    if (at(0) === 169 && at(1) === 254) return t("不能是链路本地地址", "Link-local addresses are refused");
    if (at(0) >= 224 && at(0) <= 239) return t("不能是组播地址", "Multicast addresses are refused");
  } else {
    if (b.slice(0, 15).every((x) => x === 0) && at(15) === 1) return t("不能是回环地址", "Loopback addresses are refused");
    if (at(0) === 0xfe && (at(1) & 0xc0) === 0x80) return t("不能是链路本地地址", "Link-local addresses are refused");
    if (at(0) === 0xff) return t("不能是组播地址", "Multicast addresses are refused");
  }
  return null;
}

// The host file's rule (controlplane/fileconfig proxyRanges): any address or range. On a
// host the balancer may run on the same machine, so loopback and the like are allowed
// there (proxyLocal warns); only what can never name a proxy is refused, and /0.
export function hostProxyProblem(raw: string, t: T): string | null {
  const p = cidrProblem(raw);
  if (p) return problemText(p, t);
  const e = parseEntry(raw);
  if (!e) return problemText("syntax", t);
  if (e.bits === 0) return t("不能是 /0：那等于信任所有地址", "/0 is refused: it trusts every address");
  if (e.bytes.every((x) => x === 0)) return t("不能是未指定地址", "Unspecified addresses are refused");
  return null;
}

// A loopback range: every program on the host can then name its own client address.
export function proxyLocal(raw: string): boolean {
  const e = parseEntry(raw);
  if (!e) return false;
  const b = e.bytes;
  if (b.length === 4) return b[0] === 127;
  return b.slice(0, 15).every((x) => x === 0) && b[15] === 1;
}

export function localWarning(list: string[], t: T): string {
  return t(`${list.join("、")} 是本机回环地址：这台主机上的任何程序都能借它冒充客户端地址。只在负载均衡就跑在这台主机上时这样填。`,
    `${list.join(", ")} is loopback: any program on this host could then name its own client address. Only for a balancer running on this host.`);
}

// One spelling for one range, so "192.0.2.1" and "192.0.2.1/32" are one entry.
export function proxyKey(raw: string): string {
  const e = parseEntry(raw);
  return e ? `${e.bytes.join(".")}/${e.bits}` : raw.trim();
}

// The shared and private ranges every pod and node of a cluster usually has an address in.
// Built from bytes, as addresses are kept out of the code's text.
const v6Of = (first: number) => [first, ...new Array<number>(15).fill(0)];
const WHOLE_PRIVATE: { bytes: number[]; bits: number }[] = [
  { bytes: [10, 0, 0, 0], bits: 8 },
  { bytes: [172, 16, 0, 0], bits: 12 },
  { bytes: [192, 168, 0, 0], bits: 16 },
  { bytes: [100, 64, 0, 0], bits: 10 },
  { bytes: v6Of(0xfc), bits: 7 },
];

// covers says whether the range of bytes/bits holds every address of inner.
function covers(bytes: number[], bits: number, inner: number[]): boolean {
  if (bytes.length !== inner.length) return false;
  for (let i = 0; i < bits; i++) {
    const mask = 0x80 >> (i % 8);
    if (((bytes[i >> 3] ?? 0) & mask) !== ((inner[i >> 3] ?? 0) & mask)) return false;
  }
  return true;
}

// As controlplane/defaults Warnings: wide enough that hosts other than the proxies are likely
// in it, and any of them can then name its own client address.
export function proxyWide(raw: string): boolean {
  const e = parseEntry(raw);
  if (!e || proxyProblem(raw, (z) => z) !== null) return false;
  const v6 = e.bytes.length === 16;
  if ((!v6 && e.bits < 16) || (v6 && e.bits < 32)) return true;
  return WHOLE_PRIVATE.some((w) => e.bits <= w.bits && covers(e.bytes, e.bits, w.bytes));
}

export interface Limits {
  minInspectBodyBytes: number;
  maxInspectBodyBytes: number;
  maxTrustedProxies: number;
}

// Each problem one line; the proxies' carry the line.
export function formProblems(f: DefaultsForm, limits: Limits, t: T): string[] {
  const out: string[] = [];
  if (f.inspectSet) {
    const bytes = inspectBytes(f);
    if (bytes === undefined || f.amount === undefined || f.amount <= 0) out.push(t("请填写检查上限", "Fill in the inspection limit"));
    else if (!Number.isInteger(bytes)) out.push(t("检查上限要是整数字节", "The inspection limit must be a whole number of bytes"));
    else if (bytes < limits.minInspectBodyBytes || bytes > limits.maxInspectBodyBytes) {
      out.push(t(`检查上限要在 ${formatBytes(limits.minInspectBodyBytes)} 到 ${formatBytes(limits.maxInspectBodyBytes)} 之间`, `The inspection limit must be from ${formatBytes(limits.minInspectBodyBytes)} to ${formatBytes(limits.maxInspectBodyBytes)}`));
    }
  }
  if (f.proxiesSet) {
    const lines = proxyLines(f.proxies);
    if (lines.length > limits.maxTrustedProxies) out.push(t(`可信代理最多 ${limits.maxTrustedProxies} 条，现在 ${lines.length} 条`, `At most ${limits.maxTrustedProxies} trusted proxy ranges; ${lines.length} given`));
    const seen = new Set<string>();
    for (const l of lines) {
      const p = proxyProblem(l, t);
      if (p) out.push(`${l.length > 64 ? `${l.slice(0, 64)}…` : l}${t("：", ": ")}${p}`);
      else {
        const k = proxyKey(l);
        if (seen.has(k)) out.push(t(`${l} 重复了`, `${l} is listed twice`));
        seen.add(k);
      }
    }
  }
  return out;
}

// Compared as the server stores them: ranges in one spelling, in order, once each.
export function canonical(s: DefaultsSettings): string {
  const proxies = [...new Set((s.trustedProxies ?? []).map(proxyKey))].sort();
  return JSON.stringify([s.mode ?? "", s.level ?? "", s.inspectBodyBytes ?? 0, proxies]);
}

export function sameSettings(a: DefaultsSettings, b: DefaultsSettings): boolean {
  return canonical(a) === canonical(b);
}

// Plain text on one line, as the server takes a reason: letters, numbers, punctuation, symbols
// and spaces, with at least one letter or number. The server checks the finer points again.
export function reasonProblem(text: string, t: T): string | null {
  if (text.trim() === "") return t("请填写原因", "Give a reason");
  if ([...text].length > MAX_REASON) return t(`原因最多 ${MAX_REASON} 个字`, `At most ${MAX_REASON} characters`);
  if (/[^\p{L}\p{N}\p{P}\p{S}\p{M} ]/u.test(text)) return t("原因只能是一行纯文本，不能有换行、制表符等控制字符", "One line of plain text: no line breaks, tabs or other control characters");
  if (!/[\p{L}\p{N}]/u.test(text)) return t("原因要包含文字或数字", "The reason needs a letter or a number");
  return null;
}

// ---------- changes, as the preview gives them ----------

export function kindOf(k: DefaultsChange["kind"], t: T): { tone: "bad" | "good" | "warn"; text: string } {
  if (k === "reconnects") return { tone: "warn", text: t("只重建监听器", "Rebuilds listeners") };
  return k === "relaxes" ? { tone: "bad", text: t("放宽", "Relaxes") } : k === "tightens" ? { tone: "good", text: t("收紧", "Tightens") } : { tone: "warn", text: t("影响可用性", "Availability") };
}

export function changeValue(field: DefaultsField, v: string, t: T): string {
  switch (field) {
    case "mode": return modeName(v, t);
    case "level": return levelName(v, t);
    case "inspectBodyBytes": return /^\d+$/.test(v) ? formatBytes(Number(v)) : v;
    case "trustedProxies": return v === "none" || v === "" ? t("不信任任何代理", "No proxy trusted") : v.split(",").join(", ");
  }
}

function rangesOf(v: string): string[] {
  return v === "none" || v === "" ? [] : v.split(",");
}

// The ranges of xs no range of ys holds whole, as controlplane/defaults uncovered.
export function uncovered(xs: string[], ys: string[]): string[] {
  return xs.filter((x) => {
    const ex = parseEntry(x);
    if (!ex) return true;
    const addr = x.trim().split("/")[0] ?? "";
    return !ys.some((y) => {
      const ey = parseEntry(y);
      return ey !== null && ey.bytes.length === ex.bytes.length && ey.bits <= ex.bits && entryContains(y, addr);
    });
  });
}

// What a change means, in the reader's language; the server's own note when it is not known.
export function changeNote(c: DefaultsChange, t: T): string {
  const up = c.kind === "tightens";
  const down = c.kind === "relaxes";
  switch (c.field) {
    case "mode":
      if (up) return t("原来只记录的命中会被拦截", "Matches that were only recorded are blocked");
      if (down) return t("原来会被拦截的命中只记录、放行", "Matches that were blocked are recorded and let through");
      break;
    case "level":
      if (up) return t("命中的请求更多，误报也会增加", "More requests are matched, false positives too");
      if (down) return t("命中的请求更少，一部分攻击可能不再被识别", "Fewer requests are matched; some attacks may no longer be recognised");
      break;
    case "inspectBodyBytes":
      if (up) return t("每个请求占用更多检查预算；高负载时更多请求体不经检查就放行（每个都计数）", "Each request takes more of the inspection budget; under load more bodies pass uninspected, each counted");
      if (down) return t("请求体超出上限的部分不再检查", "Less of each body is inspected");
      break;
    case "trustedProxies": {
      const from = rangesOf(c.from);
      const to = rangesOf(c.to);
      if (down) {
        const added = uncovered(to, from);
        if (added.length) return t(`${added.join(", ")} 里的主机可以自报客户端地址`, `Hosts in ${added.join(", ")} may name the client address`);
      }
      if (c.kind === "availability") {
        const removed = uncovered(from, to);
        if (removed.length) return t(`${removed.join(", ")} 后面的客户端共用它的地址：频率规则、封禁与等候室把它们算作一个`, `Clients behind ${removed.join(", ")} share its address: rate rules, bans and the waiting room count them as one`);
      }
      break;
    }
  }
  return c.note ?? "";
}

// The preview's warnings, known ones in the reader's language, the rest as sent.
export function warningText(w: string, t: T): string {
  const wide = /^trusted proxy range (\S+) is wide/.exec(w);
  if (wide) return t(`可信代理 ${wide[1]} 范围太宽：其中任何主机（包括集群里的 Pod）都能自报客户端地址`, w);
  if (w.startsWith("the stored defaults are not valid")) return t("存的设置无效，按「全部跟随内置」比较；保存需要确认并填写原因", w);
  return w;
}

export function affectedText(field: DefaultsField, n: number, t: T): string {
  return field === "trustedProxies" ? t(`影响 ${n} 个网关`, `${n} Gateway${n === 1 ? "" : "s"} affected`) : t(`影响 ${n} 条路由`, `${n} route${n === 1 ? "" : "s"} affected`);
}

// In the order the fields are shown; a trusted proxy change can come as two.
export function byField(changes: DefaultsChange[]): [DefaultsField, DefaultsChange[]][] {
  return FIELDS.map((f): [DefaultsField, DefaultsChange[]] => [f, changes.filter((c) => c.field === f)]).filter(([, cs]) => cs.length > 0);
}

// ---------- history ----------

// What one revision changed, short: a line a field.
export function revisionSummary(r: DefaultsRevision, builtIn: DefaultsSettings, t: T): string[] {
  const out: string[] = [];
  for (const f of ["mode", "level", "inspectBodyBytes"] as const) {
    if ((r.before[f] ?? null) !== (r.after[f] ?? null)) out.push(`${fieldName(f, t)}${t("：", ": ")}${valueText(f, r.before, builtIn, t)} → ${valueText(f, r.after, builtIn, t)}`);
  }
  const before = new Map((r.before.trustedProxies ?? []).map((p) => [proxyKey(p), p]));
  const after = new Map((r.after.trustedProxies ?? []).map((p) => [proxyKey(p), p]));
  const added = [...after].filter(([k]) => !before.has(k)).map(([, v]) => v);
  const removed = [...before].filter(([k]) => !after.has(k)).map(([, v]) => v);
  if (added.length + removed.length > 0) {
    const parts = added.length + removed.length <= 3 ? [...added.map((x) => `+${x}`), ...removed.map((x) => `−${x}`)].join(" ") : [added.length ? `+${added.length}` : "", removed.length ? `−${removed.length}` : ""].filter(Boolean).join(" ");
    out.push(`${fieldName("trustedProxies", t)}${t("：", ": ")}${parts}${after.size === 0 ? t("（不信任任何代理）", " (none trusted)") : ""}`);
  }
  return out;
}

// ---------- what the server works out, for the sample backend and the tests ----------

const RANK: Record<string, number> = { observe: 1, block: 2, relaxed: 1, balanced: 2, strict: 3 };

// As controlplane/defaults Changes, without the canonical spelling of ranges.
export function changesOf(before: DefaultsSettings, after: DefaultsSettings, builtIn: DefaultsSettings): DefaultsChange[] {
  const out: DefaultsChange[] = [];
  const eff = (s: DefaultsSettings) => ({
    mode: (s.mode ?? builtIn.mode ?? "Observe").toLowerCase(),
    level: (s.level ?? builtIn.level ?? "Balanced").toLowerCase(),
    inspect: s.inspectBodyBytes ?? builtIn.inspectBodyBytes ?? MIB,
    proxies: [...new Set(s.trustedProxies ?? [])].sort(),
  });
  const b = eff(before);
  const a = eff(after);
  if (b.mode !== a.mode) out.push({ field: "mode", from: b.mode, to: a.mode, kind: (RANK[a.mode] ?? 0) < (RANK[b.mode] ?? 0) ? "relaxes" : "tightens" });
  if (b.level !== a.level) out.push({ field: "level", from: b.level, to: a.level, kind: (RANK[a.level] ?? 0) < (RANK[b.level] ?? 0) ? "relaxes" : "tightens" });
  if (b.inspect !== a.inspect) out.push({ field: "inspectBodyBytes", from: String(b.inspect), to: String(a.inspect), kind: a.inspect < b.inspect ? "relaxes" : "tightens" });
  const from = b.proxies.join(",") || "none";
  const to = a.proxies.join(",") || "none";
  const added = uncovered(a.proxies, b.proxies);
  const removed = uncovered(b.proxies, a.proxies);
  if (added.length) out.push({ field: "trustedProxies", from, to, kind: "relaxes", note: `hosts in ${added.join(",")} may name the client address` });
  if (removed.length) out.push({ field: "trustedProxies", from, to, kind: "availability", note: `clients behind ${removed.join(",")} share its address: rate rules, bans and the waiting room count them as one` });
  return out;
}

// The settings shown are not what is stored.
export function problemNote(v: Pick<DefaultsView, "problem" | "configMap">, t: T): string | null {
  if (v.problem === "missing") return t(`保存全局默认值的 ConfigMap ${v.configMap} 不在，这里不能保存。在跑的控制面沿用最后读到的值；新起的控制面副本读不到它，会暂停更新所有网关。重跑 helm upgrade 会把它建回成空的，等于恢复内置默认，之后要按审计日志里的值重新保存。`, `The ConfigMap ${v.configMap} that keeps the defaults is gone, and nothing can be saved here. Running control plane replicas keep what they last read; a replica that starts now cannot read it and stops updating every Gateway. Running helm upgrade again makes it empty, which is the built-in defaults: then save the settings again from the audit log.`);
  if (v.problem === "unreadable") return t(`ConfigMap ${v.configMap} 里存的设置无效（绕过接口改坏了），这里按「全部跟随内置」显示。保存会覆盖它；各副本仍用各自最后读到的值，所以任何保存都按放宽处理，需要确认并填写原因。`, `The settings stored in the ConfigMap ${v.configMap} are not valid (written past the API) and are shown here as all built-in. Saving overwrites them; replicas keep what each last read, so any save counts as relaxing and needs a confirmation and a reason.`);
  return null;
}
