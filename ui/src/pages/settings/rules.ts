import type { Appearance, AuditEntry, Gateway, PageKey } from "../../api/types.ts";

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
  for (const k of PAGE_KEYS) {
    const p = a.pages?.[k];
    if (!p) continue;
    const { zh, en } = PAGE_META[k];
    line(p.title, 80, `${zh}的标题`, `${en} title`);
    if (p.message) {
      if (chars(p.message) > 800) out.push(t(`${zh}的说明至多 800 个字符`, `${en} text: at most 800 characters`));
      if (CONTROL_RE.test(p.message.replace(/\n/g, ""))) out.push(t(`${zh}的说明含控制字符或方向字符`, `${en} text: control or direction characters`));
      if (p.message !== p.message.trim()) out.push(t(`${zh}的说明首尾不能有空格`, `${en} text: no leading or trailing spaces`));
    }
  }
  return out;
}

// The pages a gateway answers by itself, in the order the console lists them.
export const PAGE_KEYS: PageKey[] = ["welcome", "noSite", "notFound", "denied", "badGateway", "unavailable", "timeout"];

export const PAGE_META: Record<PageKey, { status: number; zh: string; en: string }> = {
  welcome: { status: 200, zh: "欢迎页", en: "Welcome page" },
  noSite: { status: 404, zh: "站点不存在", en: "No site" },
  notFound: { status: 404, zh: "页面不存在", en: "Not found" },
  denied: { status: 403, zh: "访问被拒绝", en: "Access denied" },
  badGateway: { status: 502, zh: "后端出错", en: "Bad gateway" },
  unavailable: { status: 503, zh: "后端不可用", en: "Unavailable" },
  timeout: { status: 504, zh: "后端超时", en: "Gateway timeout" },
};

// "mxwaf-account:<name>" for an account; anything else is a token's Kubernetes user.
export function actorName(actor: string | undefined): { name: string; account: boolean } {
  if (!actor) return { name: "—", account: false };
  if (actor.startsWith("mxwaf-account:")) return { name: actor.slice("mxwaf-account:".length), account: true };
  // A host API token: its name alone, the row's token badge says what it is.
  if (actor.startsWith("api-token:")) return { name: actor.slice("api-token:".length), account: false };
  return { name: actor, account: false };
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

type Say = (zh: string, en: string) => string;

const OPERATION_TEXT: Record<string, [string, string]> = {
  create: ["新建", "Create"],
  update: ["修改", "Update"],
  delete: ["删除", "Delete"],
  write: ["保存", "Save"],
  restore: ["回退", "Restore"],
  upload: ["上传", "Upload"],
};

// Events whose words say it all; a write's verb comes from its operation instead, and the
// result badge says whether it was refused, so "refused" is not said twice.
const EVENT_TEXT: Record<string, [string, string]> = {
  "sign-in": ["登录", "Sign-in"],
  "sign-in refused": ["登录", "Sign-in"],
  "sign-in challenge": ["登录人机验证", "Sign-in challenge"],
  "sign-out": ["登出", "Sign-out"],
  "password change": ["修改密码", "Password change"],
  "account create": ["新建账号", "Create account"],
  "account update": ["修改账号", "Update account"],
  "account delete": ["删除账号", "Delete account"],
  "account password reset": ["重置密码", "Password reset"],
  "behavior release": ["解除封禁", "Release a block"],
  "api token create": ["新建 API 令牌", "Make an API token"],
  "api token create refused": ["新建 API 令牌", "Make an API token"],
  "api token revoke": ["吊销 API 令牌", "Revoke an API token"],
  "api token revoke refused": ["吊销 API 令牌", "Revoke an API token"],
  "two-step enrolment": ["开启两步验证", "Turn on two-step"],
  "two-step disable": ["关闭两步验证", "Turn off two-step"],
  "two-step sign-in suspended": ["暂停两步验证登录", "Two-step sign-in suspended"],
  "sign-in second step required": ["登录待第二步", "Sign-in awaits its second step"],
  "recovery code used": ["使用恢复码", "Recovery code used"],
  "account unlock": ["解锁账号", "Unlock an account"],
  "account sessions end": ["让账号全部下线", "Sign an account out"],
  "session end": ["结束会话", "End a session"],
  "sessions end others": ["结束其他会话", "End other sessions"],
  "re-authentication": ["重新验证身份", "Re-authentication"],
  "re-authentication required": ["要求重新验证身份", "Re-authentication asked for"],
  "recovery codes renewed": ["重新生成恢复码", "New recovery codes"],
  "two-step rebind": ["更换验证器", "Change authenticator"],
};

const WRITE_EVENTS = new Set(["write", "write refused", "write intent", "host config write", "host config write refused", "host config restore refused", "host file upload", "host file upload refused", "host file delete", "host file delete refused"]);

// What was done, in the page's language: one verb, never the event and its operation both.
export function eventText(a: AuditEntry, t: Say): string {
  const known = EVENT_TEXT[a.event];
  if (known) return t(known[0], known[1]);
  const op = a.operation ? OPERATION_TEXT[a.operation] : undefined;
  if (WRITE_EVENTS.has(a.event) && op) return t(op[0], op[1]);
  // A newer control plane's event: as it came, its operation only when the event lacks it.
  return a.operation && !a.event.includes(a.operation) ? `${a.event} · ${a.operation}` : a.event;
}

const SETTINGS_TEXT: Record<string, [string, string]> = {
  "settings/alerting": ["告警设置", "Alert settings"],
  "settings/appearance": ["拦截页外观", "Block page look"],
  "settings/defaults": ["全局默认", "Defaults"],
  "settings/retention": ["数据保留", "Retention"],
  "settings/login-security": ["登录安全", "Sign-in rules"],
  "settings/api-tokens": ["API 令牌", "API tokens"],
};

// What it was done to, as a person names it. A host's records carry the file's one namespace
// ("file"), which says nothing; the host configuration has no name of its own.
export function objectText(a: AuditEntry, t: Say): string {
  if (a.resource === "host/config") return t("主机配置文件", "Host configuration file");
  if (a.resource === "host/files") {
    const kind = a.record?.kind;
    const what = kind === "cas" ? t("CA 文件", "CA file") : kind === "certificates" ? t("证书文件", "Certificate file") : t("文件", "File");
    return a.name ? `${what} ${a.name}` : what;
  }
  const s = a.resource ? SETTINGS_TEXT[a.resource] : undefined;
  // A token's records name the token; the other settings are one object each.
  if (s) return a.resource === "settings/api-tokens" && a.name ? `${t(s[0], s[1])} ${a.name}` : t(s[0], s[1]);
  if (!a.resource && a.target) return `${t("账号", "Account")} ${a.target}`;
  // A refused sign-in under a name no account has keeps no name, by design.
  if (a.event === "sign-in refused") return t("账号（名字不记录）", "Account (name not kept)");
  if (a.namespace === "file") return [a.resource, a.name].filter(Boolean).join(" ");
  return objectOf(a);
}

// A write is recorded twice, sent and then its outcome, under one request id: shown as the
// outcome's row, the sent record kept for its details. A sent record with no outcome (the
// outcome is on a page not loaded yet, or never came) stays a row of its own.
export function mergeSent(rows: AuditEntry[]): { a: AuditEntry; sent?: AuditEntry }[] {
  const outcome = new Set(rows.filter((r) => r.result !== "intent" && r.request).map((r) => r.request));
  const sent = new Map(rows.filter((r) => r.result === "intent" && r.request && outcome.has(r.request)).map((r) => [r.request!, r]));
  return rows.filter((r) => !(r.result === "intent" && r.request && outcome.has(r.request))).map((a) => ({ a, sent: a.request ? sent.get(a.request) : undefined }));
}

// The objects the audit page filters by (GET /audit?resource=); the host's own only on a host.
export function auditObjects(host: boolean): { value: string; label: [string, string] }[] {
  const out = Object.entries(SETTINGS_TEXT).map(([value, label]) => ({ value, label }));
  if (host) out.push({ value: "host/config", label: ["主机配置文件", "Host configuration file"] }, { value: "host/files", label: ["证书与 CA 文件", "Certificate and CA files"] });
  return out;
}

// A person types an account's name; the API keeps accounts as mxwaf-account:<name>. Anything
// with a colon (a token, a Kubernetes user) is asked for as typed.
export function actorQuery(typed: string): string {
  const s = typed.trim();
  if (s === "" || s.includes(":")) return s;
  return `mxwaf-account:${s}`;
}

const CHANGE_WORD: Record<string, [string, string]> = {
  added: ["新增", "added"],
  removed: ["删除", "removed"],
  changed: ["修改", "changed"],
  // Entries of one name in another order: which route matches first may change.
  reordered: ["调整顺序", "reordered"],
};

// "gateways[main].ipGroups[walk]: added" as "gateways[main].ipGroups[walk] 新增".
export function changeText(c: string, t: Say): { where: string; what: string } {
  const m = /^(.*): (added|removed|changed|reordered)$/.exec(c);
  if (!m) return { where: c, what: "" };
  const w = CHANGE_WORD[m[2]!]!;
  return { where: m[1]!, what: t(w[0], w[1]) };
}

const str = (v: unknown) => (typeof v === "string" && v.trim() !== "" ? v : undefined);

// What a person reads first in an audit record's details: why, what changed, what loosened.
// The rest stays in the raw record.
export function auditDetail(a: AuditEntry): { reason?: string; refusal?: string; changes: string[]; relaxations: string[]; before?: Record<string, unknown>; after?: Record<string, unknown> } {
  const r = a.record ?? {};
  const given = str(r.callerReason) ?? (a.result === "refused" ? undefined : str(r.reason));
  // A host write keeps the outcome as refused and its why beside it.
  const refusal = a.result === "refused" ? str(r.reason) ?? str(r.why) ?? str(r.outcome) : undefined;
  const changes = Array.isArray(r.changes) ? r.changes.filter((c): c is string => typeof c === "string") : [];
  const relaxations: string[] = [];
  if (Array.isArray(r.relaxations)) {
    for (const x of r.relaxations) {
      if (!x || typeof x !== "object") continue;
      const o = x as Record<string, unknown>;
      const where = str(o.where) ?? str(o.field) ?? "";
      const what = str(o.what) ?? (o.from !== undefined || o.to !== undefined ? `${String(o.from ?? "")} → ${String(o.to ?? "")}` : "");
      const line = [where, what].filter(Boolean).join(": ");
      if (line) relaxations.push(line);
    }
  }
  const before = specOf(r.before);
  const after = specOf(r.after);
  return { ...(given ? { reason: given } : {}), ...(refusal ? { refusal } : {}), changes, relaxations, ...(before ? { before } : {}), ...(after ? { after } : {}) };
}

// A spec as the record keeps it: an object, or its JSON text (a long one is only a digest).
function specOf(v: unknown): Record<string, unknown> | undefined {
  let o = v;
  if (typeof v === "string") {
    try {
      o = JSON.parse(v);
    } catch {
      return undefined;
    }
  }
  return o && typeof o === "object" && !Array.isArray(o) ? (o as Record<string, unknown>) : undefined;
}

// A top-level setting's value on each side of a change, when both sides were kept whole and
// the value is a plain one; nested paths stay as the path alone.
export function changeValues(path: string, d: { before?: Record<string, unknown>; after?: Record<string, unknown> }): { from: unknown; to: unknown } | undefined {
  if (!d.before || !d.after || !/^[A-Za-z][A-Za-z0-9]*$/.test(path)) return undefined;
  const plain = (x: unknown) => x === undefined || ["string", "number", "boolean"].includes(typeof x);
  const from = d.before[path];
  const to = d.after[path];
  return plain(from) && plain(to) ? { from, to } : undefined;
}

// The why of a refused host write in the reader's words; one not known here reads as the
// server wrote it.
const REFUSALS: Record<string, [string, string]> = {
  "changed since read": ["页面打开后文件已被修改", "The file changed after the page read it"],
  "relaxes, not confirmed": ["会放宽防护，但没有确认", "It relaxes protection and was not confirmed"],
  "invalid": ["内容没有通过检查", "The content did not pass the check"],
  "in use": ["仍被引用，不能删除", "Still in use; not deleted"],
  "too many": ["超过数量上限", "Over the limit on how many"],
};

export function refusalText(why: string, t: (zh: string, en: string) => string): string {
  const k = REFUSALS[why];
  return k ? t(k[0], k[1]) : why;
}
