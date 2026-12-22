import { passwordRulesOf, type PasswordRules } from "./password.ts";
// The shortest new password the server reports now, or null when it says nothing usable (an
// older control plane, no session, a failed request): the caller keeps what it had, and the
// server checks the password again anyway.
export async function currentMinPassword(get: () => Promise<{ minPasswordLength?: unknown } | null>): Promise<number | null> {
  try {
    const s = await get();
    const v = s?.minPasswordLength;
    return typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 1024 ? v : null;
  } catch {
    return null;
  }
}

// The whole set of password rules the server reports now, or null as above.
export async function currentPasswordRules(get: () => Promise<{ minPasswordLength?: unknown; allowWeakPasswords?: unknown; passwordCharClasses?: unknown } | null>): Promise<PasswordRules | null> {
  try {
    const s = await get();
    if (!s || typeof s.minPasswordLength !== "number") return null;
    return passwordRulesOf(s);
  } catch {
    return null;
  }
}
