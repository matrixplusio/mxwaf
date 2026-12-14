import type { Gateway, InventoryRule, RouteSummary } from "../../api/types.ts";

// Pure helpers for the Gateway pages, tested without rendering.

export function condition(g: Gateway, type: string) {
  return g.conditions?.find((c) => c.type === type);
}

// Routes of the listed namespace that attach to this Gateway. A route without its own
// namespace on the reference means the route's namespace, as in Gateway API.
export function attachedTo(routes: RouteSummary[], namespace: string, name: string): RouteSummary[] {
  return routes.filter((r) => (r.gateways ?? []).some((x) => x.gateway.name === name && (x.gateway.namespace ?? r.metadata.namespace) === namespace));
}

// CRS files tag rules "attack-<class>"; the anomaly evaluation rules carry "anomaly-*".
// A rule goes to its first such tag, so the ring's slices add up to the rule count.
export function ruleGroup(r: InventoryRule): string {
  for (const tag of r.tags ?? []) {
    if (tag.startsWith("attack-")) return tag.slice("attack-".length);
    if (tag.startsWith("anomaly")) return "anomaly";
  }
  return "other";
}

export function ruleGroups(rules: InventoryRule[]): { key: string; count: number }[] {
  const m = new Map<string, number>();
  for (const r of rules) {
    if (r.removed) continue;
    const k = ruleGroup(r);
    m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

// Five slices plus the rest folded together, so the ring keeps readable colours.
export function foldGroups(groups: { key: string; count: number }[], top = 5): { key: string; count: number }[] {
  if (groups.length <= top + 1) return groups;
  const rest = groups.slice(top).reduce((n, g) => n + g.count, 0);
  return [...groups.slice(0, top), { key: "_rest", count: rest }];
}

export const GROUP_LABELS: Record<string, [string, string]> = {
  sqli: ["SQL 注入", "SQL injection"],
  xss: ["跨站脚本", "XSS"],
  rce: ["命令执行", "Remote command execution"],
  lfi: ["本地文件包含", "Local file inclusion"],
  rfi: ["远程文件包含", "Remote file inclusion"],
  protocol: ["协议违规", "Protocol violations"],
  php: ["PHP 注入", "PHP injection"],
  java: ["Java 攻击", "Java attacks"],
  nodejs: ["Node.js 攻击", "Node.js attacks"],
  generic: ["通用攻击", "Generic attacks"],
  multipart: ["multipart 攻击", "Multipart attacks"],
  fixation: ["会话固定", "Session fixation"],
  "disclosure": ["信息泄露", "Disclosure"],
  "reputation-scanner": ["扫描器", "Scanners"],
  anomaly: ["异常评分", "Anomaly scoring"],
  other: ["其他", "Other"],
  _rest: ["其余类别", "Other classes"],
};
