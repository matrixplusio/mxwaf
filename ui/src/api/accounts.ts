import { ApiError, weakFields } from "./backend.ts";
import { CSRF_HEADER } from "./session.ts";
import { withReauth } from "./reauth.ts";

// Accounts of the web UI (docs/design/ui-accounts.md): for administrators of
// every namespace; the server decides, the page only hides what would fail.

export interface ManagedAccount {
  name: string;
  role: "admin" | "viewer";
  allNamespaces: boolean;
  namespaces: string[];
  disabled: boolean;
  mustChangePassword: boolean;
  // Two-step verification is on; absent from a control plane before it.
  totpEnabled?: boolean;
  created: string;
  updated: string;
  // Section 6e; absent from a control plane before it.
  lockedSources?: number;
  lockedUntil?: string | null;
  secondStepSuspendedUntil?: string | null;
  lastSignIn?: { time: string; source?: string } | null;
}

// Locked: a source is locked out, or the second step is paused, and not yet over.
export function locked(a: Pick<ManagedAccount, "lockedSources" | "lockedUntil" | "secondStepSuspendedUntil">, now = Date.now()): boolean {
  const later = (iso?: string | null) => typeof iso === "string" && Date.parse(iso) > now;
  return ((a.lockedSources ?? 0) > 0 && (a.lockedUntil == null || later(a.lockedUntil))) || later(a.secondStepSuspendedUntil);
}

// The sign-in rules (ui-accounts section 6c). Absent or 0 is the default (LoginSecurityView.builtIn).
export interface LoginSecuritySettings {
  idleTimeoutSeconds?: number;
  absoluteTimeoutSeconds?: number;
  maxSessions?: number;
  maxFailures?: number;
  lockSeconds?: number;
  sourceSignInsPerMinute?: number;
  minPasswordLength?: number;
  // Kinds of character a new password must have, 0–4; 0 asks for none, so lower is looser.
  passwordCharClasses?: number;
  // How long a sign-in or re-authentication spares the next sensitive operations from asking again.
  reauthSeconds?: number;
  requireTOTP?: boolean;
  // The pattern rules for new passwords are off; true is a loosening.
  allowWeakPasswords?: boolean;
}

export type LoginSecurityNumber = Exclude<keyof LoginSecuritySettings, "requireTOTP" | "allowWeakPasswords">;

export interface LoginSecurityRelaxation {
  field: string;
  from: string;
  to: string;
}

export interface LoginSecurityRevision {
  time: string;
  by: string;
  before: LoginSecuritySettings;
  after: LoginSecuritySettings;
  relaxations: LoginSecurityRelaxation[];
  reason?: string;
  beforeUnknown?: boolean;
  restored?: string;
}

export interface LoginSecurityView {
  settings: LoginSecuritySettings;
  effective: LoginSecuritySettings;
  builtIn: LoginSecuritySettings;
  ranges: Partial<Record<LoginSecurityNumber, { min: number; max: number }>>;
  resourceVersion: string;
  configMap: string;
  problem?: "missing" | "unreadable" | "unavailable";
  problemDetail?: string;
  twoStep: { available: boolean; reason?: string };
  history: LoginSecurityRevision[];
}

// A 409 that lists what a save would loosen: send again with a reason.
export class RelaxError extends ApiError {
  readonly loosened: LoginSecurityRelaxation[];
  readonly beforeUnknown: boolean;
  constructor(message: string, loosened: LoginSecurityRelaxation[], beforeUnknown: boolean) {
    super(409, message);
    this.loosened = loosened;
    this.beforeUnknown = beforeUnknown;
  }
}

export interface AccountChange {
  role?: "admin" | "viewer";
  allNamespaces?: boolean;
  namespaces?: string[];
  disabled?: boolean;
}

export interface AccountApi {
  list(): Promise<ManagedAccount[]>;
  create(a: { name: string; role: "admin" | "viewer"; allNamespaces: boolean; namespaces: string[]; password: string }): Promise<ManagedAccount>;
  update(name: string, change: AccountChange): Promise<ManagedAccount>;
  remove(name: string): Promise<void>;
  resetPassword(name: string, password: string): Promise<void>;
  // Two-step verification of someone else (lost device and recovery codes); their sessions end.
  resetTOTP(name: string): Promise<void>;
  // Clears every source's failures and lock, and the second step's suspension.
  unlock(name: string): Promise<void>;
  // Ends all of another account's sessions; how many.
  endSessions(name: string): Promise<number>;
  loginSecurity(): Promise<LoginSecurityView>;
  putLoginSecurity(body: { settings: LoginSecuritySettings; resourceVersion: string; reason?: string }): Promise<LoginSecurityView>;
  restoreLoginSecurity(body: { index: number; resourceVersion: string; reason?: string }): Promise<LoginSecurityView>;
}

// Only what the form changed: a field sent back unchanged would overwrite what
// someone else set while the form was open.
export function accountChange(
  before: Pick<ManagedAccount, "role" | "allNamespaces" | "namespaces" | "disabled">,
  after: Pick<ManagedAccount, "role" | "allNamespaces" | "namespaces" | "disabled">,
): AccountChange {
  const c: AccountChange = {};
  if (after.role !== before.role) c.role = after.role;
  if (after.allNamespaces !== before.allNamespaces) c.allNamespaces = after.allNamespaces;
  const same = (a: string[], b: string[]) => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);
  if (!after.allNamespaces && (before.allNamespaces || !same(before.namespaces, after.namespaces))) c.namespaces = after.namespaces;
  if (after.disabled !== before.disabled) c.disabled = after.disabled;
  return c;
}

// The same pattern the API documents for names; the server checks it too.
export const ACCOUNT_NAME = /^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$/;

// A 401 means the session ended: the same as the rest of the API, the page reloads and the
// server serves the sign-in page.
export function accountApi(csrf: string, onUnauthenticated: () => void = () => location.reload()): AccountApi {
  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await withReauth(() =>
        fetch(`/api/v1${path}`, {
        method,
        headers: {
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
          ...(method === "GET" ? {} : { [CSRF_HEADER]: csrf }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      }),
      );
    } catch {
      throw new ApiError(0, "network error");
    }
    if (res.status === 401) {
      onUnauthenticated();
      throw new ApiError(401, "the session has ended");
    }
    if (!res.ok) {
      let p: { type?: unknown; title?: string; detail?: string; problems?: string[]; relaxations?: LoginSecurityRelaxation[]; beforeUnknown?: boolean; reason?: unknown; minLength?: unknown } = {};
      try {
        p = (await res.json()) as typeof p;
      } catch {
        // Not a problem document; the status says enough.
      }
      if (res.status === 409 && (Array.isArray(p.relaxations) || p.beforeUnknown === true)) {
        throw new RelaxError(p.detail ?? p.title ?? "HTTP 409", p.relaxations ?? [], p.beforeUnknown === true);
      }
      const type = typeof p.type === "string" && p.type !== "about:blank" ? p.type : undefined;
      throw new ApiError(res.status, p.detail ?? p.title ?? `HTTP ${res.status}`, Array.isArray(p.problems) ? p.problems : [], undefined, { type, ...weakFields(p) });
    }
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch {
      throw new ApiError(0, "the response is not from the management API");
    }
  }
  const seg = encodeURIComponent;
  return {
    list: async () => (await call<{ items?: ManagedAccount[] | null }>("GET", "/accounts")).items ?? [],
    create: (a) => call("POST", "/accounts", a),
    update: (name, change) => call("PUT", `/accounts/${seg(name)}`, change),
    remove: (name) => call("DELETE", `/accounts/${seg(name)}`),
    resetPassword: (name, password) => call("PUT", `/accounts/${seg(name)}/password`, { password }),
    resetTOTP: (name) => call("DELETE", `/accounts/${seg(name)}/totp`),
    unlock: (name) => call("POST", `/accounts/${seg(name)}/unlock`),
    endSessions: async (name) => {
      const r = await call<{ ended?: unknown }>("POST", `/accounts/${seg(name)}/sessions/end`);
      return typeof r?.ended === "number" ? r.ended : 0;
    },
    loginSecurity: async () => withLoginSecurityFields(await call<LoginSecurityView>("GET", "/settings/login-security")),
    putLoginSecurity: async (body) => withLoginSecurityFields(await call<LoginSecurityView>("PUT", "/settings/login-security", body)),
    restoreLoginSecurity: async (body) => withLoginSecurityFields(await call<LoginSecurityView>("POST", "/settings/login-security/restore", body)),
  };
}

export function withLoginSecurityFields(v: LoginSecurityView): LoginSecurityView {
  return {
    ...v,
    settings: v.settings ?? {},
    effective: v.effective ?? {},
    builtIn: v.builtIn ?? {},
    ranges: v.ranges ?? {},
    twoStep: v.twoStep ?? { available: false },
    history: (v.history ?? []).map((h) => ({ ...h, before: h.before ?? {}, after: h.after ?? {}, relaxations: h.relaxations ?? [] })),
  };
}
