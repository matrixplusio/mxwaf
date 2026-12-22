import type { IconName } from "./components/icons.tsx";
import type { Info } from "./api/types.ts";
import { href } from "./lib/route.ts";

// The console's menu, apart from the shell so that it can be tested.
export interface MenuEntry {
  key: string;
  icon: IconName;
  zh: string;
  en: string;
  href?: string;
  soon?: boolean;
  // Not in the host edition (docs/design/host.md): shown, marked, and not followed.
  hostless?: boolean;
  children?: { key: string; zh: string; en: string; href?: string; soon?: boolean; hostless?: boolean }[];
}

// The menu as WAF consoles commonly organise it; mxwaf's own pages (passes, gateways) sit where
// they belong in that structure.
export const MENU: MenuEntry[] = [
  { key: "stats", icon: "pulse", zh: "统计报表", en: "Statistics", href: href.stats() },
  { key: "apps", icon: "globe", zh: "防护应用", en: "Applications", href: href.apps },
  {
    // Not the child's key: a click finds the entry by its key, and the group has no page.
    key: "attack-group", icon: "shield", zh: "攻击防护", en: "Attack protection", children: [
      { key: "attack", zh: "攻击事件", en: "Attacks", href: href.attack() },
      { key: "semantic", zh: "语义分析", en: "Semantic analysis", href: href.semantic },
      { key: "rules", zh: "规则库", en: "Rule set", href: href.rules },
    ],
  },
  { key: "acl", icon: "list", zh: "黑白名单", en: "Allow and deny", href: href.acl() },
  {
    key: "cc", icon: "gauge", zh: "CC 防护", en: "Flood protection", children: [
      { key: "rate", zh: "频率限制", en: "Rate limits", href: href.rate },
      { key: "room", zh: "等候室", en: "Waiting room", href: href.room },
    ],
  },
  { key: "captcha", icon: "user", zh: "人机验证", en: "Challenges", href: href.captcha },
  { key: "auth", icon: "key", zh: "身份认证", en: "Authentication", href: href.auth },
  { key: "gateways", icon: "server", zh: "网关节点", en: "Gateways", href: href.gateways },
  { key: "settings", icon: "gear", zh: "通用设置", en: "Settings", href: href.settings() },
];

const ACCESS_LOG: MenuEntry = { key: "access-log", icon: "inbox", zh: "访问日志", en: "Access log", href: href.accessLog };

// The menu for this control plane. On a host the applications are the configuration file's
// sites, and what the host edition does not have is marked rather than hidden, so that the
// menu reads the same on both.
export function menuFor(info: Pick<Info, "hostConfig" | "accessLog"> | null | undefined): MenuEntry[] {
  if (!info?.hostConfig) return MENU;
  const off = new Set(["room", "captcha", "auth"]);
  // A host keeping an access log has its page, after the gateways.
  const base = info.accessLog ? MENU.flatMap((m) => (m.key === "gateways" ? [m, ACCESS_LOG] : [m])) : MENU;
  return base.map((m) => {
    if (m.key === "apps") return { ...m, zh: "站点与路由", en: "Sites and routes", href: href.host() };
    if (off.has(m.key)) return { ...m, href: undefined, hostless: true };
    if (!m.children) return m;
    return { ...m, children: m.children.map((c) => (off.has(c.key) ? { ...c, href: undefined, hostless: true } : c)) };
  });
}
