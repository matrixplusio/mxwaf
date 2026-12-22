// The account menu's password change, kept apart from the dialog so that it can be tested.
import { ApiError, PROBLEM_LOCKED, PROBLEM_SAME_PASSWORD, PROBLEM_STALE_PAGE, PROBLEM_WEAK_PASSWORD, PROBLEM_WRONG_PASSWORD } from "../api/backend.ts";
import { waitText } from "./totp.ts";

type T = (zh: string, en: string) => string;

export const MAX_PASSWORD = 1024;

// The sign-in rules a new password is held to now (Session; the settings page edits them).
export interface PasswordRules {
  min: number;
  // The pattern rules (common words, runs, repeats, few characters) are off.
  allowWeak: boolean;
  // How many of the four kinds must appear, 0–4.
  classes: number;
}

export const DEFAULT_PASSWORD_RULES: PasswordRules = { min: 12, allowWeak: false, classes: 0 };

// The rules from a session or a settings answer; anything unusable keeps the default, and the
// server checks the password again anyway.
export function passwordRulesOf(s: { minPasswordLength?: unknown; allowWeakPasswords?: unknown; passwordCharClasses?: unknown } | null | undefined): PasswordRules {
  const m = s?.minPasswordLength;
  const c = s?.passwordCharClasses;
  return {
    min: typeof m === "number" && Number.isInteger(m) && m >= 1 && m <= MAX_PASSWORD ? m : DEFAULT_PASSWORD_RULES.min,
    allowWeak: s?.allowWeakPasswords === true,
    classes: typeof c === "number" && Number.isInteger(c) && c >= 0 && c <= 4 ? c : 0,
  };
}

// Characters that do not show count as no kind, as on the server: control and format
// characters (a zero-width space), spaces other than the plain one, a lone surrogate (sent
// as U+FFFD) and U+FFFD itself.
const UNSEEN = /^[\p{Cc}\p{Cf}\p{Cs}\s\uFFFD]$/u;

// The four kinds the server counts: a–z, A–Z, 0–9, and anything else that shows (symbols,
// the plain space, other scripts).
export function charClasses(pw: string): number {
  let lower = false, upper = false, digit = false, other = false;
  for (const ch of pw) {
    if (ch >= "a" && ch <= "z") lower = true;
    else if (ch >= "A" && ch <= "Z") upper = true;
    else if (ch >= "0" && ch <= "9") digit = true;
    else if (ch === " " || !UNSEEN.test(ch)) other = true;
  }
  return Number(lower) + Number(upper) + Number(digit) + Number(other);
}

export interface PasswordChecks {
  long: boolean;
  differs: boolean;
  notName: boolean;
  matches: boolean;
  // Met when no kinds are asked for.
  classes: boolean;
  ok: boolean;
}

// Neither the account name nor the product name inside, either case. The server also undoes
// digit-for-letter swaps (4dm1n); the page leaves those to it.
export function containsName(pw: string, name: string): boolean {
  const p = pw.toLowerCase();
  return (name !== "" && p.includes(name.toLowerCase())) || p.includes("mxwaf");
}

// The rules the page can see; the server checks again and has more (common words, runs).
// It counts bytes, so this does too.
export function passwordChecks(current: string, next: string, again: string, name: string, min: number, classesWanted = 0): PasswordChecks {
  const bytes = new TextEncoder().encode(next).length;
  const long = bytes >= min && bytes <= MAX_PASSWORD;
  const differs = next !== "" && next !== current;
  const notName = next !== "" && !containsName(next, name);
  const matches = next !== "" && next === again;
  const classes = next !== "" && charClasses(next) >= classesWanted;
  return { long, differs, notName, matches, classes, ok: current !== "" && current.length <= MAX_PASSWORD && long && differs && notName && matches && classes };
}

// Which rule a weak new password broke, from the server's reason; never its English detail.
export function weakPasswordText(e: ApiError, t: T, name = ""): string {
  const min = e.minLength;
  switch (e.reason) {
    case "length":
      return min
        ? t(`新密码至少 ${min} 个字符、最多 ${MAX_PASSWORD} 个（按 UTF-8 字节算，一个汉字算 3 个）。`, `The new password needs ${min} to ${MAX_PASSWORD} characters (UTF-8 bytes; a Chinese character counts as 3).`)
        : t(`新密码太短或太长（最多 ${MAX_PASSWORD} 个字节）。`, `The new password is too short or too long (at most ${MAX_PASSWORD} bytes).`);
    case "encoding":
      return t("新密码含有无法识别的字符，换一个。", "The new password has characters that cannot be read; pick another.");
    case "account-name":
      return name ? t(`新密码不能包含账号名 ${name}（换成形近数字也不行）。`, `The new password must not contain the account name ${name}, digits for letters included.`) : t("新密码不能包含账号名（换成形近数字也不行）。", "The new password must not contain the account name, digits for letters included.");
    case "product-name":
      return t("新密码不能包含 mxwaf（换成形近数字也不行）。", "The new password must not contain mxwaf, digits for letters included.");
    case "char-classes": {
      const n = e.charClasses;
      return n ? t(`新密码至少要包含 ${n} 类字符：大写、小写、数字、符号。`, `The new password needs ${n} of the four kinds: upper-case, lower-case, digits, symbols.`) : t("新密码要包含更多种类的字符：大写、小写、数字、符号。", "The new password needs more kinds of character: upper-case, lower-case, digits, symbols.");
    }
    case "few-characters":
      return t("新密码至少要用 5 种不同的字符。", "The new password needs at least 5 different characters.");
    case "common-word":
      return t("新密码不能是常见词加数字或符号（如 Welcome@2026）。", "The new password must not be a common word with digits or symbols (like Welcome@2026).");
    case "run":
      return t("新密码不能是连续的字母或数字（如 abcdef、123456）。", "The new password must not be a run of letters or digits (like abcdef, 123456).");
    case "repeat":
      return t("新密码不能是重复的片段（如 abcabc）。", "The new password must not repeat a piece (like abcabc).");
    case "keyboard":
      return t("新密码不能是键盘上连着的键（如 qwerty、1qaz2wsx）。", "The new password must not be a keyboard walk (like qwerty, 1qaz2wsx).");
    default:
      return t("新密码太弱，换一个。", "The new password is too weak; pick another.");
  }
}

// The checklist line for the kinds asked for, or null when none are.
export function classesRuleText(n: number, t: T): string | null {
  return n > 0 ? t(`含 ${n} 类字符（大写/小写/数字/符号）`, `${n} kinds (upper, lower, digit, symbol)`) : null;
}

export const isWeakPassword = (e: unknown): boolean => e instanceof ApiError && e.status === 400 && e.type === PROBLEM_WEAK_PASSWORD;

// What a refused change says. 403 is a wrong current password, a locked account and a stale
// CSRF token alike: the server does not tell them apart, so neither does this.
export function passwordProblem(e: unknown, t: T, name = ""): string {
  if (!(e instanceof ApiError)) return t("没有改成，请稍后再试。", "Not changed; try again later.");
  switch (e.status) {
    case 403:
      if (e.type === PROBLEM_WRONG_PASSWORD) return t("没有改成：当前密码不对。", "Not changed: the current password is wrong.");
      if (e.type === PROBLEM_LOCKED) return t(`没有改成：连续输错，账号暂时锁定，${waitText(e.retryAfter, t)}再试，或请管理员解锁。`, `Not changed: too many failures locked the account; try again ${waitText(e.retryAfter, t)}, or ask an administrator to unlock it.`);
      if (e.type === PROBLEM_STALE_PAGE) return t("没有改成：页面已过期，请刷新后重试。", "Not changed: the page is stale; reload and try again.");
      return t("没有改成：当前密码不对，或账号已被锁定（连续输错会锁定），或页面已过期（请刷新后重试）。", "Not changed: the current password is wrong, the account is locked (repeated failures lock it), or the page is stale (reload and try again).");
    case 400:
      if (e.type === PROBLEM_WEAK_PASSWORD) return weakPasswordText(e, t, name);
      if (e.type === PROBLEM_SAME_PASSWORD) return t("没有改成：新密码不能与当前密码相同。", "Not changed: the new password must differ from the current one.");
      // Malformed or oversized input: the detail is English and says nothing a person can act on.
      return t("没有改成，请检查输入后重试。", "Not changed; check the input and try again.");
    case 429:
      return t(`尝试太频繁，${waitText(e.retryAfter, t)}再试。`, `Too many attempts; try again ${waitText(e.retryAfter, t)}.`);
    case 401:
      return t("登录已过期，请重新登录后再改。", "The session has ended; sign in again first.");
    case 409:
      return t("这个账号的密码来自 API 令牌文件，不能在这里改。", "This account's password is the API token file's and cannot be changed here.");
    case 503:
      return t(`修改密码暂时不可用${e.message && !/^HTTP \d+$/.test(e.message) ? `：${e.message}` : ""}，${waitText(e.retryAfter, t)}再试，仍不行请联系管理员。`, `Changing the password is unavailable${e.message && !/^HTTP \d+$/.test(e.message) ? `: ${e.message}` : ""}; try again ${waitText(e.retryAfter, t)}, or ask an administrator.`);
    default:
      return t(`没有改成：${e.message}`, `Not changed: ${e.message}`);
  }
}
