import type { AuditClass } from "../../api/types.ts";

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
