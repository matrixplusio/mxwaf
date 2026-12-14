import type { IconName } from "./components/icons.tsx";
import { href } from "./lib/route.ts";

// The console's menu, apart from the shell so that it can be tested.
export interface MenuEntry {
  key: string;
  icon: IconName;
  zh: string;
  en: string;
  href?: string;
  soon?: boolean;
  children?: { key: string; zh: string; en: string; href: string; soon?: boolean }[];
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
