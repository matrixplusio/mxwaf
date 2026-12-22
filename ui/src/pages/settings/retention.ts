import type { AuditClass, HostRetention, HostRetentionSettings, RetentionShorten } from "../../api/types.ts";

// How the retention tab words what the API reports. A count the API could not have is null and
// is said as unknown, never as 0.

type T = (zh: string, en: string) => string;

const HOUR = 3600;
const DAY = 24 * HOUR;

// Whole days as days, else hours (the flags take whole hours), else minutes.
export function duration(seconds: number, t: T): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "—";
  if (seconds % DAY === 0) return t(`${seconds / DAY} 天`, `${seconds / DAY} ${seconds === DAY ? "day" : "days"}`);
  if (seconds % HOUR === 0) return t(`${seconds / HOUR} 小时`, `${seconds / HOUR} ${seconds === HOUR ? "hour" : "hours"}`);
  const m = Math.round(seconds / 60);
  return t(`${m} 分钟`, `${m} min`);
}

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function bytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "—";
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  const digits = i === 0 || v >= 100 || Number.isInteger(v) ? 0 : 1;
  return `${v.toFixed(digits)} ${UNITS[i]}`;
}

export type UsageTone = "ok" | "warn" | "bad" | "unknown" | "unlimited";

export interface Usage {
  // 0 to 1, for the bar; undefined when nothing can be drawn.
  ratio?: number;
  tone: UsageTone;
  // e.g. "1.2 GiB / 16 GiB", "未知 / 16 GiB".
  text: string;
  // e.g. "8%"; empty when unknown or unlimited.
  percent: string;
}

// used out of limit. `full` is the store's own word that it is at its limit, which wins over
// the ratio (the size is measured only now and then). A limit of 0 is no limit.
export function usage(used: number | null | undefined, limit: number, fmt: (n: number) => string, t: T, full = false): Usage {
  const unknown = t("未知", "Unknown");
  if (!(limit > 0)) {
    return { tone: "unlimited", text: `${used == null ? unknown : fmt(used)} / ${t("不设上限", "no limit")}`, percent: "" };
  }
  if (used == null || !Number.isFinite(used)) {
    return { tone: full ? "bad" : "unknown", text: `${unknown} / ${fmt(limit)}`, percent: "", ratio: full ? 1 : undefined };
  }
  const r = Math.max(0, used / limit);
  const tone: UsageTone = full || r >= 1 ? "bad" : r >= 0.8 ? "warn" : "ok";
  const pct = r > 0 && r < 0.01 ? "<1%" : `${Math.round(r * 100)}%`;
  return { ratio: Math.min(1, full ? 1 : r), tone, text: `${fmt(used)} / ${fmt(limit)}`, percent: pct };
}

export const rowsText = (n: number) => n.toLocaleString();

// The share past which passes are no longer written, as a percentage; 90 when not said.
export function passesStopPercent(at: number | undefined): number {
  return at !== undefined && at > 0 && at <= 1 ? Math.round(at * 100) : 90;
}

export function auditClassName(c: AuditClass | string, t: T): string {
  return c === "normal" ? t("普通操作", "Operations")
    : c === "refused" ? t("被拒的操作", "Refused operations")
    : c === "signin" ? t("登录失败", "Failed sign-ins")
    : c === "read" ? t("访问日志查询", "Access log searches")
    : c;
}

// The control plane flag bounding a class's rows, and the chart's key that sets it.
export function auditClassBound(c: AuditClass | string): { flag: string; helm: string } | undefined {
  return c === "normal" ? { flag: "--audit-max-rows", helm: "controlplane.api.ui.auditMaxRows" }
    : c === "refused" ? { flag: "--audit-max-refused-rows", helm: "controlplane.api.ui.auditMaxRefusedRows" }
    : c === "signin" ? { flag: "--audit-max-signin-rows", helm: "controlplane.api.ui.auditMaxSignInRows" }
    : undefined;
}

// "测于 X 分钟前": how old the measurement is.
export function measuredAgo(iso: string | undefined, t: T, now = Date.now()): string | undefined {
  if (!iso) return undefined;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return undefined;
  const m = Math.max(0, Math.round((now - ms) / 60_000));
  if (m < 1) return t("刚刚测量", "Measured just now");
  if (m < 120) return t(`测于 ${m} 分钟前`, `Measured ${m} min ago`);
  const h = Math.round(m / 60);
  return h < 48 ? t(`测于 ${h} 小时前`, `Measured ${h} h ago`) : t(`测于 ${Math.round(h / 24)} 天前`, `Measured ${Math.round(h / 24)} d ago`);
}

// ---------- the host's stored retentions ----------

export type HoursUnit = "h" | "d";

// One field of the form: unset leaves the service's flag.
export interface HoursField {
  set: boolean;
  amount: number | undefined;
  unit: HoursUnit;
}

export function hoursField(h: number | undefined): HoursField {
  if (!h) return { set: false, amount: undefined, unit: "d" };
  return h % 24 === 0 ? { set: true, amount: h / 24, unit: "d" } : { set: true, amount: h, unit: "h" };
}

// Turning a retention on starts from what is in effect, not from the least allowed:
// a save straight after the switch must not delete what the default still keeps.
export function switchedOn(f: HoursField, inEffectHours: number | undefined, min: number, max: number): HoursField {
  if (f.amount !== undefined) return { ...f, set: true };
  if (inEffectHours !== undefined && Number.isInteger(inEffectHours) && inEffectHours >= min && inEffectHours <= max) return hoursField(inEffectHours);
  return f.unit === "d" ? { set: true, amount: Math.max(1, Math.ceil(min / 24)), unit: "d" } : { set: true, amount: min, unit: "h" };
}

export function hoursOf(f: HoursField): number | undefined {
  if (!f.set || f.amount === undefined || !Number.isFinite(f.amount)) return undefined;
  return f.unit === "d" ? f.amount * 24 : f.amount;
}

// The access log's three settings; on a host keeping none they are not sent at all.
export interface AccessLogFields {
  hours: HoursField;
  // MiB; unset leaves the default.
  maxMiB: number | undefined;
  maxSet: boolean;
  off: boolean;
}

export function accessLogFields(s: HostRetentionSettings): AccessLogFields {
  return { hours: hoursField(s.accessLogHours), maxMiB: s.accessLogMaxMiB, maxSet: Boolean(s.accessLogMaxMiB), off: Boolean(s.accessLogOff) };
}

export function hostSettings(events: HoursField, audit: HoursField, log?: AccessLogFields): HostRetentionSettings {
  const out: HostRetentionSettings = {};
  const e = hoursOf(events);
  const a = hoursOf(audit);
  if (e !== undefined) out.eventsHours = e;
  if (a !== undefined) out.auditHours = a;
  if (log) {
    const h = hoursOf(log.hours);
    if (h !== undefined) out.accessLogHours = h;
    if (log.maxSet && log.maxMiB !== undefined) out.accessLogMaxMiB = log.maxMiB;
    if (log.off) out.accessLogOff = true;
  }
  return out;
}

export function hostProblems(events: HoursField, audit: HoursField, limits: HostRetention["limits"], t: T, log?: AccessLogFields): string[] {
  const out: string[] = [];
  const check = (f: HoursField, min: number, max: number, name: string) => {
    if (!f.set) return;
    const h = hoursOf(f);
    if (h === undefined || !Number.isInteger(h)) out.push(t(`${name}要填整小时数`, `${name} takes whole hours`));
    else if (h < min || h > max) out.push(t(`${name}要在 ${duration(min * HOUR, t)} 到 ${duration(max * HOUR, t)} 之间`, `${name} is between ${duration(min * HOUR, t)} and ${duration(max * HOUR, t)}`));
  };
  check(events, limits.minEventsHours, limits.maxEventsHours, t("事件保留", "Event retention"));
  check(audit, limits.minAuditHours, limits.maxAuditHours, t("审计保留", "Audit retention"));
  if (log && limits.minAccessLogHours !== undefined && limits.maxAccessLogHours !== undefined) check(log.hours, limits.minAccessLogHours, limits.maxAccessLogHours, t("访问日志保留", "Access log retention"));
  if (log?.maxSet && limits.minAccessLogMiB !== undefined && limits.maxAccessLogMiB !== undefined) {
    const m = log.maxMiB;
    if (m === undefined || !Number.isInteger(m) || m < limits.minAccessLogMiB || m > limits.maxAccessLogMiB) out.push(t(`磁盘保护上限要在 ${limits.minAccessLogMiB} 到 ${limits.maxAccessLogMiB} MiB 之间`, `The disk bound is ${limits.minAccessLogMiB} to ${limits.maxAccessLogMiB} MiB`));
  }
  return out;
}

export function hoursText(h: number | null, t: T): string {
  return h === null ? t("不知道", "unknown") : duration(h * HOUR, t);
}

// What a lengthening that may fill the event store says: the figures the server gave, and
// what happens when it is full.
export function fillsText(s: RetentionShorten, t: T): string {
  const used = s.usedBytes !== undefined ? bytes(s.usedBytes) : t("不知道", "unknown");
  const max = s.maxBytes !== undefined ? bytes(s.maxBytes) : t("不知道", "unknown");
  const stop = s.passesStopAt !== undefined ? `${Math.round(s.passesStopAt * 100)}%` : t("不知道", "unknown");
  const rate = s.defaultBytesPerSecond !== undefined ? `${bytes(Math.round(s.defaultBytesPerSecond))}/s` : t("不知道", "unknown");
  return t(
    `事件：${hoursText(s.fromHours, t)} → ${s.toHours === null ? "服务自己的参数" : hoursText(s.toHours, t)}，事件库可能写满（现用 ${used}，上限 ${max}）。用量过 ${stop} 起不再记放行事件；写满后新事件（包括拦截的）一律丢弃，直到旧事件过期腾出空间。新的默认写入速率 ${rate}。`,
    `Events: ${hoursText(s.fromHours, t)} → ${s.toHours === null ? "the service's own flag" : hoursText(s.toHours, t)}; the event store may fill (${used} used of ${max}). Past ${stop}, passed events are no longer written; once full, new events, blocked ones too, are dropped until old ones age out. The new default write rate is ${rate}.`,
  );
}

// What a listed change can do. The server only knows which way an event change goes when
// both ends are known; with either end unknown its fills flag says nothing, so both
// consequences are shown.
export type ShortenKind = "delete" | "fill" | "both";

export function shortenKind(s: RetentionShorten): ShortenKind {
  if (s.field === "eventsHours" && (s.fromHours === null || s.toHours === null)) return "both";
  return s.fills ? "fill" : "delete";
}

export function shortenText(s: RetentionShorten, t: T): string {
  if (s.field === "accessLogOff") return t("访问日志：停止记录。停了之后新请求不再写进访问日志，已有的文件照常按期限和上限删除。", "Access log: stop writing. New requests are no longer logged; the files kept are deleted by age and size as before.");
  if (s.field === "accessLogMaxMiB") {
    const mib = (n: number | undefined) => (n === undefined ? t("不知道", "unknown") : bytes(n * 2 ** 20));
    return t(`访问日志磁盘保护上限：${mib(s.fromMiB)} → ${mib(s.toMiB)}，超出的最旧文件会被永久删除。`, `Access log disk bound: ${mib(s.fromMiB)} → ${mib(s.toMiB)}; the oldest files past it are deleted for good.`);
  }
  const kind = shortenKind(s);
  if (kind === "both") return `${fillsText(s, t)}${t("这次不知道是改长还是改短：要是改短，超出新期限的事件会被永久删除，找不回来。", " Whether this lengthens or shortens is not known: if it shortens, events past the new limit are deleted for good.")}`;
  if (kind === "fill") return fillsText(s, t);
  const name = s.field === "eventsHours" ? t("事件", "Events") : s.field === "accessLogHours" ? t("访问日志", "Access log") : t("审计日志", "Audit log");
  const to = s.toHours === null ? t("服务自己的参数（这里不知道是多少）", "the service's own flag (not known here)") : hoursText(s.toHours, t);
  return t(`${name}：${hoursText(s.fromHours, t)} → ${to}`, `${name}: ${hoursText(s.fromHours, t)} → ${to}`);
}
