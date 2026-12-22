import type { AccessLogRelaxation, AccessLogSettings, AccessLogSettingsView } from "../../api/types.ts";

// What the access log keeps of each request: checked here as the control plane checks it, so a
// mistyped name is said beside the field rather than as a 422.

type T = (zh: string, en: string) => string;

export const PROBLEM_RELAXES = "urn:mxwaf:problem:relaxes";

// An HTTP header name (RFC 9110 token), as the control plane stores it: lower case.
const HEADER = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
// A query parameter name to mask: any text but control characters, separators of the query
// string, or spaces.
// eslint-disable-next-line no-control-regex
const PARAM = /^[^\u0000- \u007f&=#?]{1,64}$/;

// Lower case, trimmed, sorted, once each: what the control plane answers with.
export function normalized(s: AccessLogSettings): AccessLogSettings {
  const norm = (xs: string[]) => [...new Set(xs.map((x) => x.trim().toLowerCase()).filter(Boolean))].sort();
  return { headers: norm(s.headers), query: s.query, redact: norm(s.redact) };
}

export function sameSettings(a: AccessLogSettings, b: AccessLogSettings): boolean {
  return JSON.stringify(normalized(a)) === JSON.stringify(normalized(b));
}

// A header kept only by its length: a name the control plane lists, or one holding a part it
// lists (such as "token").
export function isSensitive(name: string, d: AccessLogSettingsView["defaults"]): boolean {
  const n = name.toLowerCase();
  return d.sensitiveHeaders.includes(n) || d.sensitiveHeaderParts.some((p) => p && n.includes(p.toLowerCase()));
}

export function settingsProblems(s: AccessLogSettings, limits: AccessLogSettingsView["limits"], t: T): string[] {
  const n = normalized(s);
  const out: string[] = [];
  if (n.headers.length > limits.maxHeaders) out.push(t(`请求头最多 ${limits.maxHeaders} 个`, `At most ${limits.maxHeaders} headers`));
  const badH = n.headers.filter((h) => !HEADER.test(h));
  if (badH.length) out.push(t(`不是请求头名：${badH.join("、")}`, `Not a header name: ${badH.join(", ")}`));
  if (n.headers.includes("host")) out.push(t("host 总会记录，不用加", "host is always kept; leave it out"));
  if (n.redact.length > limits.maxRedactNames) out.push(t(`打码参数最多 ${limits.maxRedactNames} 个`, `At most ${limits.maxRedactNames} masked parameters`));
  const badR = n.redact.filter((r) => !PARAM.test(r));
  if (badR.length) out.push(t(`参数名不能含空格、&、=、#、?：${badR.join("、")}`, `A parameter name has no space, &, =, # or ?: ${badR.join(", ")}`));
  return out;
}

export function queryLabel(q: AccessLogSettings["query"], t: T): string {
  return q === "full" ? t("完整记录", "kept whole") : q === "off" ? t("不记录", "not kept") : t("打码后记录", "kept masked");
}

export function relaxText(r: AccessLogRelaxation, t: T): string {
  if (r.field === "query") return t(`查询串：${queryLabel((r.from ?? "redact") as AccessLogSettings["query"], t)} → ${queryLabel((r.to ?? "full") as AccessLogSettings["query"], t)}`, `Query string: ${queryLabel((r.from ?? "redact") as AccessLogSettings["query"], t)} → ${queryLabel((r.to ?? "full") as AccessLogSettings["query"], t)}`);
  const names = (r.names ?? []).join("、");
  if (r.field === "headers") return t(`多记这些请求头：${names}`, `Keeps these headers too: ${(r.names ?? []).join(", ")}`);
  return t(`不再打码这些参数：${names}`, `No longer masks: ${(r.names ?? []).join(", ")}`);
}

// The relaxations a 409 carries, kept only where they have the shape this page reads.
export function relaxationsOf(x: unknown): AccessLogRelaxation[] {
  if (!Array.isArray(x)) return [];
  return x.filter((r): r is AccessLogRelaxation =>
    typeof r === "object" && r !== null && ["query", "headers", "redact"].includes((r as { field?: unknown }).field as string));
}
