// Small helpers for two-step verification codes, kept apart from the components so that
// they can be tested.

// Six digits, as typed or pasted with spaces.
export const codeOf = (s: string): string => s.replace(/\s+/g, "");
export const isCode = (s: string): boolean => /^\d{6}$/.test(codeOf(s));

// The secret in groups of four, easier to type into an authenticator.
export const grouped = (secret: string): string => secret.replace(/(.{4})(?=.)/g, "$1 ");

type T = (zh: string, en: string) => string;

// "about N minutes" from a Retry-After; unknown when the server gave none.
export function waitText(seconds: number | undefined, t: T): string {
  if (seconds === undefined) return t("稍后", "later");
  if (seconds < 60) return t(`约 ${Math.max(1, seconds)} 秒后`, `in about ${Math.max(1, seconds)} s`);
  if (seconds < 5400) {
    const m = Math.ceil(seconds / 60);
    return t(`约 ${m} 分钟后`, `in about ${m} min`);
  }
  // A paused second step doubles each time, up to a day.
  const h = Math.round(seconds / 3600);
  return t(`约 ${h} 小时后`, `in about ${h} h`);
}

// The account's second step is paused after too many wrong codes, from any source.
export function pausedText(seconds: number | undefined, t: T): string {
  return t(`两步验证错误次数过多，已暂停，${waitText(seconds, t)}再试，或请管理员解锁。`, `Too many wrong codes: two-step verification is paused; try again ${waitText(seconds, t)}, or ask an administrator to unlock it.`);
}
