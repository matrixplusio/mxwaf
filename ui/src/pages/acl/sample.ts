
// Sample data for parts of the page with no API. Shown only beside a "not wired" mark.

export type Field = "ip" | "group" | "region" | "path" | "host" | "ua" | "method" | "header";
export type Op = "in" | "notIn" | "equals" | "prefix" | "contains" | "regex";

export interface Cond {
  field: Field;
  op: Op;
  value: string;
}

export interface ListRule {
  id: string;
  enabled: boolean;
  kind: "allow" | "deny";
  name: string;
  // Any group matching hits; every condition in a group must match.
  groups: Cond[][];
  scope: string;
  hits: number;
  by: string;
  updated: string;
  expires?: string;
}

const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString();

export const SAMPLE_RULES: ListRule[] = [
  { id: "R-104", enabled: true, kind: "allow", name: "办公出口", groups: [[{ field: "group", op: "in", value: "office" }]], scope: "*", hits: 1204, by: "ops-admin", updated: ago(3 * 1440) },
  { id: "R-103", enabled: true, kind: "allow", name: "支付回调", groups: [[{ field: "group", op: "in", value: "payment-callback" }, { field: "path", op: "prefix", value: "/callback" }]], scope: "checkout", hits: 311, by: "ops-admin", updated: ago(5 * 1440) },
  { id: "R-108", enabled: true, kind: "deny", name: "已知扫描器", groups: [[{ field: "ua", op: "contains", value: "sqlmap" }], [{ field: "ua", op: "contains", value: "nikto" }], [{ field: "ua", op: "contains", value: "nuclei" }]], scope: "*", hits: 862, by: "sec-li", updated: ago(1440) },
  { id: "R-110", enabled: true, kind: "deny", name: "境外访问管理后台", groups: [[{ field: "region", op: "notIn", value: "CN" }, { field: "path", op: "prefix", value: "/admin" }]], scope: "admin-portal", hits: 47, by: "sec-li", updated: ago(260) },
  { id: "R-111", enabled: false, kind: "deny", name: "临时封禁 198.51.100.0/24", groups: [[{ field: "ip", op: "in", value: "198.51.100.0/24" }]], scope: "storefront", hits: 0, by: "ops-admin", updated: ago(30), expires: new Date(Date.now() + 120 * 60_000).toISOString() },
];

// Sample hits per hour over the last day for each rule, shaped from its daily total.
export function ruleHourly(rule: ListRule): number[] {
  let seed = [...rule.id].reduce((n, c) => n * 31 + c.charCodeAt(0), 7) >>> 0;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  const w = Array.from({ length: 24 }, (_, h) => 0.4 + Math.sin(((h - 6) / 24) * Math.PI * 2) * 0.3 + rnd() * 0.6);
  const sum = w.reduce((a, b) => a + b, 0);
  return w.map((x) => Math.round((x / sum) * rule.hits));
}
