import { ApiError } from "./backend.ts";
import { CSRF_HEADER } from "./session.ts";

// Accounts of the web UI (docs/design/ui-accounts.md): for administrators of
// every namespace; the server decides, the page only hides what would fail.

export interface ManagedAccount {
  name: string;
  role: "admin" | "viewer";
  allNamespaces: boolean;
  namespaces: string[];
  disabled: boolean;
  mustChangePassword: boolean;
  created: string;
  updated: string;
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
export const MIN_PASSWORD = 12;

// A 401 means the session ended: the same as the rest of the API, the page reloads and the
// server serves the sign-in page.
export function accountApi(csrf: string, onUnauthenticated: () => void = () => location.reload()): AccountApi {
  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`/api/v1${path}`, {
        method,
        headers: {
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
          ...(method === "GET" ? {} : { [CSRF_HEADER]: csrf }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new ApiError(0, "network error");
    }
    if (res.status === 401) {
      onUnauthenticated();
      throw new ApiError(401, "the session has ended");
    }
    if (!res.ok) {
      let p: { title?: string; detail?: string; problems?: string[] } = {};
      try {
        p = (await res.json()) as typeof p;
      } catch {
        // Not a problem document; the status says enough.
      }
      throw new ApiError(res.status, p.detail ?? p.title ?? `HTTP ${res.status}`, Array.isArray(p.problems) ? p.problems : []);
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
  };
}
