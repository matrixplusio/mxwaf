import { isNamespace } from "./namespace.ts";
// Pages follow the menu: statistics, applications, attack protection, lists,
// rate limits, challenges, gateways, settings.
export const TABS = {
  stats: ["traffic", "security"],
  app: ["basic", "paths", "events", "advanced"],
  attack: ["events", "log", "passes"],
  acl: ["rules", "lists", "groups"],
  // The host edition's configuration file: sites, uploaded certificates, kept versions.
  host: ["sites", "files", "history"],
  settings: ["accounts", "protection", "defaults", "quota", "pages", "alerting", "audit", "retention", "certificates", "system", "api", "traffic"],
} as const;

export type Tab<K extends keyof typeof TABS> = (typeof TABS)[K][number];

export type View =
  | { page: "stats"; tab: Tab<"stats"> }
  | { page: "screen" }
  | { page: "apps" }
  | { page: "app"; namespace: string; name: string; tab: Tab<"app"> }
  | { page: "attack"; tab: Tab<"attack"> }
  | { page: "semantic" }
  | { page: "rules" }
  | { page: "acl"; tab: Tab<"acl"> }
  | { page: "rate" }
  | { page: "room" }
  | { page: "captcha" }
  | { page: "auth" }
  | { page: "gateways" }
  | { page: "access-log" }
  | { page: "gateway"; namespace: string; name: string }
  | { page: "settings"; tab: Tab<"settings"> }
  | { page: "host"; tab: Tab<"host"> }
  | { page: "policy"; kind: "waf" | "access"; namespace: string; name: string }
  | { page: "policy-new"; kind: "waf" | "access"; namespace: string };

function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

function tab<K extends keyof typeof TABS>(k: K, v: string | undefined): Tab<K> {
  const list = TABS[k] as readonly string[];
  return (v && list.includes(v) ? v : list[0]) as Tab<K>;
}

const HOME: View = { page: "stats", tab: "traffic" };
const SIMPLE = ["screen", "apps", "semantic", "rules", "rate", "room", "captcha", "auth", "gateways", "access-log"] as const;

// Unknown or malformed hashes land on the statistics rather than throwing while rendering.
export function parseHash(hash: string): View {
  const parts = hash.replace(/^#\/?/, "").split("/").map(decode);
  if (parts.some((p) => p === null)) return HOME;
  const [a, b, c, d] = parts as string[];
  const n = parts.length;
  if ((SIMPLE as readonly string[]).includes(a ?? "") && n === 1) return { page: a as (typeof SIMPLE)[number] };
  if (a === "stats" && n <= 2) return { page: "stats", tab: tab("stats", b) };
  if (a === "attack" && n <= 2) return { page: "attack", tab: tab("attack", b) };
  if (a === "acl" && n <= 2) return { page: "acl", tab: tab("acl", b) };
  if (a === "settings" && n <= 2) return { page: "settings", tab: tab("settings", b) };
  if (a === "host" && n <= 2) return { page: "host", tab: tab("host", b) };
  // A namespace segment that is not a namespace's name goes nowhere: it would be a path in API
  // calls, and the namespace remembered.
  if ((a === "apps" || a === "routes" || a === "gateways" || a === "policies") && [b, c].some((s, i) => (a === "policies" ? i === 1 : i === 0) && s !== undefined && !isNamespace(s))) return HOME;
  if ((a === "apps" || a === "routes") && b && c && n <= 4) return { page: "app", namespace: b, name: c, tab: tab("app", d) };
  if (a === "gateways" && b && c && n === 3) return { page: "gateway", namespace: b, name: c };
  if (a === "policies" && (b === "waf" || b === "access") && c) {
    if (d && n === 4) return { page: "policy", kind: b, namespace: c, name: d };
    if (n === 3) return { page: "policy-new", kind: b, namespace: c };
  }
  // Addresses of the earlier layout.
  if (n === 1 && a === "events") return { page: "attack", tab: "events" };
  if (n === 1 && a === "sites") return { page: "apps" };
  if (n === 1 && (a === "access" || a === "policies")) return { page: "acl", tab: "lists" };
  if (n === 1 && a === "behavior") return { page: "rate" };
  return HOME;
}

const seg = encodeURIComponent;

export const href = {
  stats: (t: Tab<"stats"> = "traffic") => (t === "traffic" ? "#/stats" : `#/stats/${t}`),
  screen: "#/screen",
  apps: "#/apps",
  app: (ns: string, name: string, t: Tab<"app"> = "basic") => `#/apps/${seg(ns)}/${seg(name)}${t === "basic" ? "" : `/${t}`}`,
  attack: (t: Tab<"attack"> = "events") => (t === "events" ? "#/attack" : `#/attack/${t}`),
  semantic: "#/semantic",
  rules: "#/rules",
  acl: (t: Tab<"acl"> = "rules") => (t === "rules" ? "#/acl" : `#/acl/${t}`),
  rate: "#/rate",
  room: "#/room",
  captcha: "#/captcha",
  auth: "#/auth",
  gateways: "#/gateways",
  accessLog: "#/access-log",
  gateway: (ns: string, name: string) => `#/gateways/${seg(ns)}/${seg(name)}`,
  host: (t: Tab<"host"> = "sites") => (t === "sites" ? "#/host" : `#/host/${t}`),
  settings: (t: Tab<"settings"> = "accounts") => (t === "accounts" ? "#/settings" : `#/settings/${t}`),
  policy: (kind: string, ns: string, name: string) => `#/policies/${kind}/${seg(ns)}/${seg(name)}`,
  policyNew: (kind: string, ns: string) => `#/policies/${kind}/${seg(ns)}`,
  // Kept for pages written against the earlier layout.
  route: (ns: string, name: string) => `#/apps/${seg(ns)}/${seg(name)}`,
  events: "#/attack",
  sites: "#/apps",
  access: "#/acl/lists",
  behavior: "#/rate",
  settingsHome: "#/settings",
};
