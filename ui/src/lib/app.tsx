import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { ApiError, type Backend } from "../api/backend.ts";
import type { Account } from "../api/session.ts";
import type { Info } from "../api/types.ts";

export interface AppContext {
  backend: Backend;
  info: Info;
  namespace: string;
  setNamespace: (ns: string) => void;
  hours: number;
  setHours: (h: number) => void;
  // The signed-in account; null with sample data, where no one is signed in.
  account: Account | null;
  // Carried by the account API's writes; null with sample data.
  csrf: string | null;
  demo: boolean;
}

// Administrators of every namespace manage accounts; the server checks again.
export function isGlobalAdmin(a: Account | null, demo: boolean): boolean {
  return demo || (a !== null && a.role === "admin" && a.allNamespaces);
}

export const App = createContext<AppContext | null>(null);

export function useApp(): AppContext {
  const v = useContext(App);
  if (!v) throw new Error("App context missing");
  return v;
}

export interface Loaded<T> {
  data?: T;
  error?: ApiError;
  loading: boolean;
  reload: () => void;
}

export function useLoad<T>(load: () => Promise<T>, deps: unknown[]): Loaded<T> {
  const [state, setState] = useState<{ data?: T; error?: ApiError; loading: boolean }>({ loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true }));
    load().then(
      (data) => live && setState({ data, loading: false }),
      (e: unknown) => live && setState({ error: asApiError(e), loading: false }),
    );
    // A response to an older query must not overwrite a newer one.
    return () => {
      live = false;
    };
    // eslint-disable-next-line
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { ...state, reload };
}

export function asApiError(e: unknown): ApiError {
  return e instanceof ApiError ? e : new ApiError(0, "unexpected error");
}

// Why a page cannot write: file mode serves a configuration file; otherwise the account is a
// viewer (info.writable is narrowed for viewers in the shell).
export function readOnlyText(info: Info, t: (zh: string, en: string) => string): string {
  return info.mode === "file"
    ? t("文件模式只读，修改请改配置文件。", "Read-only in file mode; change the configuration file.")
    : t("只读账号：只能查看，修改需要管理员。", "Viewer account: changes need an administrator.");
}
