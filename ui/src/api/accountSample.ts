import { ApiError } from "./backend.ts";
import { RelaxError, type AccountApi, type LoginSecuritySettings, type LoginSecurityView, type ManagedAccount } from "./accounts.ts";

// Sample accounts for the development server's sample mode; changes stay in the page.
export function sampleAccountApi(): AccountApi {
  const now = new Date().toISOString();
  let items: ManagedAccount[] = [
    { name: "ops-admin", role: "admin", allNamespaces: true, namespaces: [], disabled: false, mustChangePassword: false, totpEnabled: true, created: now, updated: now, lastSignIn: { time: now, source: "192.0.2.10" } },
    { name: "shop-viewer", role: "viewer", allNamespaces: false, namespaces: ["shop"], disabled: false, mustChangePassword: true, created: now, updated: now, lockedSources: 1, lockedUntil: new Date(Date.now() + 10 * 60_000).toISOString(), lastSignIn: null },
  ];
  const builtIn: LoginSecuritySettings = { idleTimeoutSeconds: 1800, absoluteTimeoutSeconds: 43200, maxSessions: 20, maxFailures: 10, lockSeconds: 900, sourceSignInsPerMinute: 10, minPasswordLength: 12, requireTOTP: false };
  let version = 1;
  let rules: LoginSecurityView = {
    settings: { idleTimeoutSeconds: 3600 },
    effective: { ...builtIn, idleTimeoutSeconds: 3600 },
    builtIn,
    ranges: {
      idleTimeoutSeconds: { min: 300, max: 28800 },
      absoluteTimeoutSeconds: { min: 3600, max: 604800 },
      maxSessions: { min: 1, max: 50 },
      maxFailures: { min: 3, max: 20 },
      lockSeconds: { min: 60, max: 86400 },
      sourceSignInsPerMinute: { min: 3, max: 60 },
      minPasswordLength: { min: 10, max: 64 },
      passwordCharClasses: { min: 0, max: 4 },
    },
    resourceVersion: "1",
    configMap: "file/login-security",
    twoStep: { available: true },
    history: [{ time: now, by: "ops-admin", before: {}, after: { idleTimeoutSeconds: 3600 }, relaxations: [{ field: "idleTimeoutSeconds", from: "30m0s", to: "1h0m0s" }], reason: "Night shift keeps the console open" }],
  };
  // The sample's own loosening check: higher is looser except for the lock and the length.
  const looser = (before: LoginSecuritySettings, after: LoginSecuritySettings) => {
    const out: { field: string; from: string; to: string }[] = [];
    if (!before.allowWeakPasswords && after.allowWeakPasswords) out.push({ field: "allowWeakPasswords", from: "false", to: "true" });
    if ((after.passwordCharClasses ?? 0) < (before.passwordCharClasses ?? 0)) out.push({ field: "passwordCharClasses", from: String(before.passwordCharClasses ?? 0), to: String(after.passwordCharClasses ?? 0) });
    for (const k of Object.keys(builtIn) as (keyof LoginSecuritySettings)[]) {
      if (k === "requireTOTP") {
        if (before.requireTOTP && !after.requireTOTP) out.push({ field: k, from: "true", to: "false" });
        continue;
      }
      const b = (before[k] as number) || (builtIn[k] as number);
      const a = (after[k] as number) || (builtIn[k] as number);
      if (k === "lockSeconds" || k === "minPasswordLength" ? a < b : a > b) out.push({ field: k, from: String(b), to: String(a) });
    }
    return out;
  };
  const store = (after: LoginSecuritySettings, reason: string | undefined, restored?: string) => {
    const loose = looser(rules.effective, after);
    if (loose.length > 0 && !reason) throw new RelaxError("loosens the sign-in rules", loose, false);
    version++;
    rules = {
      ...rules,
      settings: after,
      effective: { ...builtIn, ...Object.fromEntries(Object.entries(after).filter(([, v]) => v)) },
      resourceVersion: String(version),
      history: [{ time: new Date().toISOString(), by: "ops-admin", before: rules.settings, after, relaxations: loose, ...(reason ? { reason } : {}), ...(restored ? { restored } : {}) }, ...rules.history].slice(0, 20),
    };
    return structuredClone(rules);
  };
  return {
    resetTOTP: async (name) => {
      items = items.map((x) => (x.name === name ? { ...x, totpEnabled: false } : x));
    },
    unlock: async (name) => {
      items = items.map((x) => (x.name === name ? { ...x, lockedSources: 0, lockedUntil: null, secondStepSuspendedUntil: null } : x));
    },
    endSessions: async () => 1,
    loginSecurity: async () => structuredClone(rules),
    putLoginSecurity: async (b) => {
      if (b.resourceVersion !== rules.resourceVersion) throw new ApiError(409, "changed since it was read");
      return store(b.settings, b.reason);
    },
    restoreLoginSecurity: async (b) => {
      const h = rules.history[b.index];
      if (!h) throw new ApiError(404, "no such change");
      if (b.resourceVersion !== rules.resourceVersion) throw new ApiError(409, "changed since it was read");
      return store(h.before, b.reason, h.time);
    },
    list: async () => structuredClone(items),
    create: async (a) => {
      if (items.some((x) => x.name === a.name)) throw new ApiError(409, "the account exists");
      const made = { name: a.name, role: a.role, allNamespaces: a.allNamespaces, namespaces: a.namespaces, disabled: false, mustChangePassword: true, created: now, updated: now };
      items = [...items, made];
      return made;
    },
    update: async (name, change) => {
      const next = items.map((x) => (x.name === name ? { ...x, ...change, updated: new Date().toISOString() } : x));
      items = next;
      const found = next.find((x) => x.name === name);
      if (!found) throw new ApiError(404, "no such account");
      return found;
    },
    remove: async (name) => {
      items = items.filter((x) => x.name !== name);
    },
    resetPassword: async () => {},
  };
}
