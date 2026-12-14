import { createContext, useContext, useMemo, useState, type ReactNode } from "react";

export type Lang = "zh" | "en";
type T = (zh: string, en: string) => string;

const Ctx = createContext<{ lang: Lang; t: T; setLang: (l: Lang) => void } | null>(null);

function initialLang(): Lang {
  try {
    const saved = localStorage.getItem("mxwaf.lang");
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // Storage can be blocked; the browser's language is good enough.
  }
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, set] = useState<Lang>(initialLang);
  const value = useMemo(
    () => ({
      lang,
      t: ((zh, en) => (lang === "zh" ? zh : en)) as T,
      setLang: (l: Lang) => {
        set(l);
        document.documentElement.lang = l;
        try {
          localStorage.setItem("mxwaf.lang", l);
        } catch {
          // Not remembered; nothing else depends on it.
        }
      },
    }),
    [lang],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useLang() {
  const v = useContext(Ctx);
  if (!v) throw new Error("LangProvider missing");
  return v;
}
