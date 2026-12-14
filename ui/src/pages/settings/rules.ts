import type { Appearance, AuditEntry, Gateway } from "../../api/types.ts";

// Pure rules of the settings pages, apart from the components so that tests can load them.

export const COLOR_RE = /^#[0-9A-Fa-f]{6}$/;

// Characters as the WAF module counts them, not UTF-16 units.
const chars = (s: string) => [...s].length;

// What the module refuses: control and bidirectional formatting characters, and leading or
// trailing spaces. Checked here too, so the form says so before the server does.
const CONTROL_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;

export function lookProblems(a: Appearance, t: (zh: string, en: string) => string): string[] {
  const out: string[] = [];
  const line = (v: string | undefined, max: number, zh: string, en: string) => {
    if (!v) return;
    if (chars(v) > max) out.push(t(`${zh}至多 ${max} 个字符`, `${en}: at most ${max} characters`));
    if (/[\r\n]/.test(v)) out.push(t(`${zh}只能一行`, `${en}: one line only`));
    if (CONTROL_RE.test(v)) out.push(t(`${zh}含控制字符或方向字符`, `${en}: control or direction characters`));
    if (v !== v.trim()) out.push(t(`${zh}首尾不能有空格`, `${en}: no leading or trailing spaces`));
  };
  line(a.title, 80, "标题", "Title");
  line(a.siteName, 80, "站点名", "Site name");
  if (a.description) {
    if (chars(a.description) > 400) out.push(t("说明至多 400 个字符", "Text: at most 400 characters"));
    if (CONTROL_RE.test(a.description.replace(/\n/g, ""))) out.push(t("说明含控制字符或方向字符", "Text: control or direction characters"));
    if (a.description !== a.description.trim()) out.push(t("说明首尾不能有空格", "Text: no leading or trailing spaces"));
  }
  if (a.brandColor && !COLOR_RE.test(a.brandColor)) out.push(t("品牌色要写成 #RRGGBB", "Brand colour: #RRGGBB"));
  return out;
}

// "mxwaf-account:<name>" for an account; anything else is a token's Kubernetes user.
export function actorName(actor: string | undefined): { name: string; account: boolean } {
  if (!actor) return { name: "—", account: false };
  return actor.startsWith("mxwaf-account:") ? { name: actor.slice("mxwaf-account:".length), account: true } : { name: actor, account: false };
}

export function objectOf(a: AuditEntry): string {
  const where = a.namespace ? `${a.namespace}/${a.name ?? ""}` : a.name ?? "";
  const object = [a.resource, where].filter(Boolean).join(" ");
  // An account's own records (sign-ins, account changes) name the account they are about.
  return object || (a.target ? `accounts ${a.target}` : "");
}

// The Gateways that show the default look instead of the installation's: with it their WAF
// configuration would not be valid (too long beside the rule files).
export function lookLeftOut(gateways: Gateway[]): string[] {
  return gateways.filter((g) => g.pageLookLeftOut === true).map((g) => `${g.metadata.namespace}/${g.metadata.name}`);
}

// The event output's problems and reasons by code, as GET /settings/event-output names them;
// an unknown code (a newer control plane) falls back to the server's English text.
const OUTPUT_CODES: Record<string, [string, string]> = {
  "store-full": ["事件存储已满：保留期腾出空间前，新事件都被丢弃", "Full: new events are dropped until retention frees room"],
  "store-nearly-full": ["事件存储将满：放行事件被丢弃，拦截事件仍保留", "Nearly full: passed events are dropped, blocked ones kept"],
  "store-size-unknown": ["读不到库的大小：量出来之前放行事件被丢弃", "Size unknown: passed events are dropped until it can be measured"],
  "store-no-database": ["有副本连不上数据库", "A replica does not reach its database"],
  "store-down": ["事件存储的副本已有一分钟没有上报", "No replica of the event store has reported for a minute"],
  "ship-unreported": ["有网关的事件转发边车版本较旧，不上报送达情况", "A Gateway's sidecar is of a version that does not report its deliveries"],
  "ship-dropped": ["有转发边车启动以来丢弃过事件", "A sidecar has dropped events since it started"],
  "ship-silent": ["近 10 分钟没有转发边车上报：没有在发送，或连不上事件存储", "No sidecar has reported in the last 10 minutes: none is sending, or none reaches the store"],
  "no-event-store": ["没有配置事件存储", "No event store is configured"],
  "no-status": ["事件存储还没有写过转发边车的上报：版本较旧、还没启动，或没授予只读角色", "The event store has written no sidecar reports: an older version, not started yet, or its read-only role not granted"],
  "unreadable": ["事件存储的数据库暂时读不到", "The event store's database cannot be read now"],
};

export function outputText(code: string | undefined, fallback: string | undefined, t: (zh: string, en: string) => string): string | undefined {
  const known = code ? OUTPUT_CODES[code] : undefined;
  return known ? t(known[0], known[1]) : fallback;
}

// Problems worded by their codes, one for one; without codes (an older control plane), as sent.
export function outputProblems(problems: string[] | undefined, codes: string[] | undefined, t: (zh: string, en: string) => string): string[] {
  return (problems ?? []).map((p, i) => outputText(codes?.[i], p, t) ?? p);
}
