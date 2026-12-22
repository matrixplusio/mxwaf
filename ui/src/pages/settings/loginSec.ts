import type { LoginSecurityNumber, LoginSecuritySettings, LoginSecurityView } from "../../api/accounts.ts";

// The sign-in rules' fields, worked out apart from the page so that they can be tested
// (docs/design/ui-accounts.md section 6c). The server checks ranges and loosening again.

type T = (zh: string, en: string) => string;

export type Unit = "seconds" | "count";

export interface Field {
  key: LoginSecurityNumber;
  zh: string;
  en: string;
  unit: Unit;
  // A larger value is looser (a longer timeout, more failures); for the lock and the
  // password length a smaller one is.
  looserWhen: "higher" | "lower";
}

export const FIELDS: Field[] = [
  { key: "idleTimeoutSeconds", zh: "会话空闲超时", en: "Idle timeout", unit: "seconds", looserWhen: "higher" },
  { key: "absoluteTimeoutSeconds", zh: "会话最长时长", en: "Absolute timeout", unit: "seconds", looserWhen: "higher" },
  { key: "maxSessions", zh: "每个账号的会话数", en: "Sessions per account", unit: "count", looserWhen: "higher" },
  { key: "maxFailures", zh: "连续失败几次锁定", en: "Failures before a lock", unit: "count", looserWhen: "higher" },
  { key: "lockSeconds", zh: "锁定时长", en: "Lock length", unit: "seconds", looserWhen: "lower" },
  { key: "sourceSignInsPerMinute", zh: "每个来源每分钟登录次数", en: "Sign-ins per source per minute", unit: "count", looserWhen: "higher" },
  { key: "minPasswordLength", zh: "密码最短长度", en: "Shortest password", unit: "count", looserWhen: "lower" },
  { key: "reauthSeconds", zh: "免再验证时长", en: "No re-check for", unit: "seconds", looserWhen: "higher" },
  // 0 is a real value here (none asked) and also the default, so valueOf's "0 is the default" holds.
  { key: "passwordCharClasses", zh: "至少包含几类字符", en: "Kinds of character", unit: "count", looserWhen: "lower" },
];

// Shown in the password group of the form, not the grid.
export const PASSWORD_GROUP: LoginSecurityNumber[] = ["passwordCharClasses"];

// Past this a stolen session may do sensitive things for long: the form warns.
export const LONG_REAUTH_SECONDS = 2 * 3600;

export function fieldLabel(key: string, t: T): string {
  if (key === "requireTOTP") return t("要求所有账号开两步验证", "Two-step verification for every account");
  if (key === "allowWeakPasswords") return t("弱密码检查", "Weak-password check");
  const f = FIELDS.find((x) => x.key === key);
  return f ? t(f.zh, f.en) : key;
}

// Seconds as the page says them: whole days, hours or minutes where they divide.
export function duration(sec: number, t: T): string {
  if (sec > 0 && sec % 86400 === 0) return t(`${sec / 86400} 天`, `${sec / 86400} d`);
  if (sec > 0 && sec % 3600 === 0) return t(`${sec / 3600} 小时`, `${sec / 3600} h`);
  if (sec > 0 && sec % 60 === 0) return t(`${sec / 60} 分钟`, `${sec / 60} min`);
  return t(`${sec} 秒`, `${sec} s`);
}

export function valueText(key: string, v: number | boolean | undefined, t: T): string {
  if (key === "requireTOTP") return v ? t("要求", "Required") : t("不要求", "Not required");
  // The stored field says "allow"; the page says whether the check is on.
  if (key === "allowWeakPasswords") return v ? t("关", "Off") : t("开", "On");
  if (key === "passwordCharClasses") return v ? t(`${v} 类`, `${v} kinds`) : t("不要求", "None");
  if (typeof v !== "number") return "—";
  const f = FIELDS.find((x) => x.key === key);
  if (f?.unit === "seconds") return duration(v, t);
  if (key === "minPasswordLength") return t(`${v} 个字符`, `${v} characters`);
  if (key === "maxFailures" || key === "sourceSignInsPerMinute") return t(`${v} 次`, `${v}`);
  if (key === "maxSessions") return t(`${v} 个`, `${v}`);
  return String(v);
}

// A field's value with the default filled in: absent or 0 means the built-in.
export function valueOf(s: LoginSecuritySettings, builtIn: LoginSecuritySettings, key: LoginSecurityNumber): number {
  const v = s[key];
  return typeof v === "number" && v > 0 ? v : (builtIn[key] ?? 0);
}

// The form edits minutes for the seconds fields; whole minutes cover every range's bounds.
export const toForm = (key: LoginSecurityNumber, sec: number): number => (FIELDS.find((f) => f.key === key)?.unit === "seconds" ? Math.round(sec / 60) : sec);
export const fromForm = (key: LoginSecurityNumber, v: number): number => (FIELDS.find((f) => f.key === key)?.unit === "seconds" ? v * 60 : v);

// Out-of-range fields, as the server would refuse them (400).
export function rangeProblems(s: LoginSecuritySettings, v: Pick<LoginSecurityView, "ranges" | "builtIn">): LoginSecurityNumber[] {
  const bad: LoginSecurityNumber[] = [];
  for (const f of FIELDS) {
    const val = s[f.key];
    if (val === undefined || val === 0) continue;
    const r = v.ranges[f.key];
    if (!Number.isInteger(val) || (r && (val < r.min || val > r.max))) bad.push(f.key);
  }
  const idle = valueOf(s, v.builtIn, "idleTimeoutSeconds");
  const abs = valueOf(s, v.builtIn, "absoluteTimeoutSeconds");
  if (abs < idle && !bad.includes("absoluteTimeoutSeconds")) bad.push("absoluteTimeoutSeconds");
  return bad;
}

// What a save would loosen, against what is in force: a preview of the server's 409, which
// also compares with what is stored and decides.
export function loosened(next: LoginSecuritySettings, v: Pick<LoginSecurityView, "effective" | "builtIn">): string[] {
  const out: string[] = [];
  for (const f of FIELDS) {
    const before = valueOf(v.effective, v.builtIn, f.key);
    const after = valueOf(next, v.builtIn, f.key);
    if (f.looserWhen === "higher" ? after > before : after < before) out.push(f.key);
  }
  if (v.effective.requireTOTP && !next.requireTOTP) out.push("requireTOTP");
  if (!v.effective.allowWeakPasswords && next.allowWeakPasswords) out.push("allowWeakPasswords");
  return out;
}

// The fields a revision changed, for the history list.
export function changedFields(before: LoginSecuritySettings, after: LoginSecuritySettings, builtIn: LoginSecuritySettings): string[] {
  const out: string[] = FIELDS.filter((f) => valueOf(before, builtIn, f.key) !== valueOf(after, builtIn, f.key)).map((f) => f.key);
  if (Boolean(before.requireTOTP) !== Boolean(after.requireTOTP)) out.push("requireTOTP");
  if (Boolean(before.allowWeakPasswords) !== Boolean(after.allowWeakPasswords)) out.push("allowWeakPasswords");
  return out;
}

// Only values that differ from the built-in are sent; the rest stay unset, so a later change
// of the defaults reaches them.
export function settingsBody(form: LoginSecuritySettings, builtIn: LoginSecuritySettings): LoginSecuritySettings {
  const out: LoginSecuritySettings = {};
  for (const f of FIELDS) {
    const v = form[f.key];
    if (typeof v === "number" && v > 0 && v !== builtIn[f.key]) out[f.key] = v;
  }
  if (form.requireTOTP) out.requireTOTP = true;
  if (form.allowWeakPasswords) out.allowWeakPasswords = true;
  return out;
}
