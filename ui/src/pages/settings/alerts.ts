import type { AlertCategory, AlertChannel, AlertChannelType, AlertRules, AlertSettings, AlertingView } from "../../api/types.ts";

// Pure rules of the alert notifications tab, mirroring controlplane/alerting (settings.go,
// guard.go): the form says what is wrong before the server does, and the server checks again.

type T = (zh: string, en: string) => string;

export const MAX_CHANNELS = 10;
export const MAX_RECIPIENTS = 20;
export const MAX_NAME = 64;
export const MAX_URL = 2048;
export const MAX_SECRET = 512;

export const CATEGORIES: AlertCategory[] = ["gateway", "certificate", "events", "attack"];
export const CHANNEL_TYPES: AlertChannelType[] = ["webhook", "feishu", "wecom", "email"];
export const CHANNEL_ID_RE = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;

export type SecretField = "url" | "signingKey" | "password";

// The fields a channel of a type keeps in the Secret.
export function secretFields(type: string): SecretField[] {
  switch (type) {
    case "webhook":
    case "feishu":
      return ["url", "signingKey"];
    case "wecom":
      return ["url"];
    case "email":
      return ["password"];
  }
  return [];
}

export const secretKey = (channel: string, field: SecretField) => `${channel}.${field}`;

// UTF-8 characters, not UTF-16 units, without control characters (C0, DEL, C1, U+2028/9).
export function plainText(s: string, max: number): boolean {
  if ([...s].length > max) return false;
  for (const ch of s) {
    const r = ch.codePointAt(0) ?? 0;
    if (r < 0x20 || (r >= 0x7f && r <= 0x9f) || r === 0x2028 || r === 0x2029) return false;
  }
  return true;
}

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

// A lower-case DNS name with a dot, never an address in any spelling.
export function hostName(h: string): boolean {
  if (h.length > 253 || !h.includes(".")) return false;
  const labels = h.split(".");
  if (!labels.every((l) => LABEL_RE.test(l))) return false;
  const last = labels[labels.length - 1] ?? "";
  return last.replace(/[0-9]/g, "") !== "" && !last.startsWith("0x");
}

// A bare address, never a name or a list: what is written goes in the header as it is.
export function emailAddress(s: string): boolean {
  if (s.length > 254 || /[\r\n,<>"]/.test(s)) return false;
  return /^[^\s@()[\]\\;:]+@[^\s@()[\]\\;:]+\.[^\s@()[\]\\;:]+$/.test(s) && !s.startsWith(".") && !s.includes("..");
}

export interface AllowedHost {
  host: string;
  port: number;
  wildcard: boolean;
}

// "host:port" or "*.domain:port", as the API lists them.
export function parseAllowed(list: string[]): AllowedHost[] {
  return list.flatMap((entry): AllowedHost[] => {
    const i = entry.lastIndexOf(":");
    const name = i < 0 ? entry : entry.slice(0, i);
    const port = i < 0 ? 443 : Number(entry.slice(i + 1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return [];
    return name.startsWith("*.") ? [{ host: name.slice(2), port, wildcard: true }] : [{ host: name, port, wildcard: false }];
  });
}

// A wildcard allows names under the domain, not the domain itself.
export function hostAllowed(host: string, port: number, allowed: AllowedHost[]): boolean {
  return allowed.some((a) => a.port === port && (a.wildcard ? host.endsWith(`.${a.host}`) : a.host === host));
}

// What is wrong with a webhook URL, or null; as Guard.CheckURL.
export function urlProblem(raw: string, allowed: AllowedHost[], t: T): string | null {
  if (raw.length > MAX_URL || /[ \t\r\n\\]/.test(raw)) return t("不是有效的 URL", "Not a URL");
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return t("不是有效的 URL", "Not a URL");
  }
  if (u.protocol !== "https:") return t("只接受 https 地址", "Only https URLs are accepted");
  if (u.username || u.password || /^https:\/\/[^/?#]*@/i.test(raw)) return t("URL 里不能带用户名或密码", "The URL may not hold a user name or password");
  if (raw.includes("#")) return t("URL 不能带 # 片段", "The URL may not have a fragment");
  const port = u.port ? Number(u.port) : 443;
  // The host as written: the browser lower-cases it and decodes addresses, the server does not.
  const written = (/^https:\/\/([^/?#]*)/i.exec(raw)?.[1] ?? "").replace(/:[0-9]*$/, "");
  if (!hostName(written) || written !== u.hostname) {
    return t("主机须为小写域名，不能是 IP 地址", "The host must be a lower-case name, not an address");
  }
  if (!hostAllowed(u.hostname, port, allowed)) {
    return t(`${u.hostname}:${port} 不在安装允许的告警目的地里（alerting.allowedHosts）`, `${u.hostname}:${port} is not on the installation's list of alert destinations (alerting.allowedHosts)`);
  }
  return null;
}

// A secret value being set: one line, bounded; a URL also passes urlProblem.
export function secretProblem(field: SecretField, value: string, allowed: AllowedHost[], t: T): string | null {
  if (value === "") return null;
  if (/[\r\n\t\u0000]/.test(value)) return t("只能一行", "One line only");
  if (field === "url") return urlProblem(value, allowed, t);
  if (value.length > MAX_SECRET) return t(`至多 ${MAX_SECRET} 个字符`, `At most ${MAX_SECRET} characters`);
  return null;
}

// A channel being edited: its settings and the secrets typed for it. `others` are the ids of
// the other channels. Messages name the field; the caller adds the channel.
export function channelProblems(c: AlertChannel, others: string[], t: T): string[] {
  const out: string[] = [];
  if (!CHANNEL_ID_RE.test(c.id)) out.push(t("标识：1–32 个小写字母、数字，中间可有连字符", "ID: 1 to 32 lower-case letters, digits and inner hyphens"));
  else if (others.includes(c.id)) out.push(t(`标识 ${c.id} 已被别的渠道使用`, `ID ${c.id} is used by another channel`));
  if (c.name && !plainText(c.name, MAX_NAME)) out.push(t(`名称至多 ${MAX_NAME} 个字符，不含控制字符`, `Name: at most ${MAX_NAME} characters, no control characters`));
  const cats = c.categories ?? [];
  if (cats.some((x) => !CATEGORIES.includes(x))) out.push(t("类别只能是网关、证书、事件、攻击", "Categories: gateway, certificate, events or attack"));
  if (new Set(cats).size !== cats.length) out.push(t("类别有重复", "A category is named twice"));
  if (c.minSeverity && c.minSeverity !== "warning" && c.minSeverity !== "critical") out.push(t("最低级别只能是警告或严重", "Minimum severity: warning or critical"));
  if (!CHANNEL_TYPES.includes(c.type)) {
    out.push(t("类型只能是 Webhook、飞书、企业微信或邮件", "Type: webhook, feishu, wecom or email"));
  } else if (c.type === "email") {
    const e = c.email;
    if (!e) {
      out.push(t("邮件渠道要填邮件服务器与地址", "An email channel needs its server and addresses"));
    } else {
      if (!hostName(e.host)) out.push(t("SMTP 服务器须为小写域名，不能是 IP 地址", "SMTP server: a lower-case host name, not an address"));
      if (e.port !== 465 && e.port !== 587) out.push(t("端口只能是 465（TLS）或 587（STARTTLS）", "Port: 465 (TLS) or 587 (STARTTLS)"));
      if (e.username && !plainText(e.username, 256)) out.push(t("用户名至多 256 个字符，不含控制字符", "User name: at most 256 characters, no control characters"));
      if (!emailAddress(e.from)) out.push(t("发件人须为单个地址，写成 user@domain", "From: one address, as user@domain"));
      if (e.to.length === 0) out.push(t("至少一个收件人", "At least one recipient"));
      if (e.to.length > MAX_RECIPIENTS) out.push(t(`收件人至多 ${MAX_RECIPIENTS} 个`, `At most ${MAX_RECIPIENTS} recipients`));
      for (const a of e.to) if (!emailAddress(a)) out.push(t(`收件人 ${a} 须为单个地址，写成 user@domain`, `Recipient ${a}: one address, as user@domain`));
    }
  } else if (c.email) {
    out.push(t("只有邮件渠道有邮件设置", "Only an email channel has email settings"));
  }
  return out;
}

// The rules, 0 or absent standing for the default.
export function rulesProblems(r: AlertRules, defaults: AlertRules, t: T): string[] {
  const out: string[] = [];
  const min = r.attack.min ?? 0;
  const factor = r.attack.factor ?? 0;
  if (!Number.isInteger(min) || min < 0 || min > 10_000_000) out.push(t("攻击突增：最少拦截数 1–10000000", "Attack surge: minimum 1 to 10000000"));
  if (!Number.isInteger(factor) || factor < 0 || factor > 100) out.push(t("攻击突增：倍数 1–100", "Attack surge: factor 1 to 100"));
  const warn = r.certificate.warnDays || defaults.certificate.warnDays || 14;
  const crit = r.certificate.criticalDays || defaults.certificate.criticalDays || 3;
  if (!Number.isInteger(r.certificate.warnDays ?? 0) || warn < 1 || warn > 90) out.push(t("证书：提前预警天数 1–90", "Certificates: warning days 1 to 90"));
  if (!Number.isInteger(r.certificate.criticalDays ?? 0) || (r.certificate.criticalDays ?? 0) < 0 || crit > warn) out.push(t("证书：严重天数要在 1 到预警天数之间", "Certificates: critical days 1 to the warning days"));
  return out;
}

// Everything a save would send, as the server checks it.
export function settingsProblems(s: AlertSettings, defaults: AlertRules, t: T): string[] {
  const out: string[] = [];
  if (s.channels.length > MAX_CHANNELS) out.push(t(`渠道至多 ${MAX_CHANNELS} 个`, `At most ${MAX_CHANNELS} channels`));
  s.channels.forEach((c, i) => {
    const others = s.channels.filter((_, j) => j !== i).map((x) => x.id);
    for (const p of channelProblems(c, others, t)) out.push(`${c.id || `#${i + 1}`}: ${p}`);
  });
  return [...out, ...rulesProblems(s.rules, defaults, t)];
}

// What is sent: empty optional fields left out, email settings only for an email channel.
export function cleanSettings(s: AlertSettings): AlertSettings {
  const channels = s.channels.map((c): AlertChannel => {
    const out: AlertChannel = { id: c.id, type: c.type, enabled: c.enabled };
    if (c.name) out.name = c.name;
    if (c.categories?.length) out.categories = CATEGORIES.filter((x) => c.categories?.includes(x));
    if (c.minSeverity) out.minSeverity = c.minSeverity;
    if (c.type === "email" && c.email) {
      out.email = { host: c.email.host, port: c.email.port, from: c.email.from, to: [...c.email.to] };
      if (c.email.username) out.email.username = c.email.username;
    }
    return out;
  });
  const r = s.rules;
  const rules: AlertRules = { attack: {}, gateway: {}, certificate: {}, events: {} };
  if (r.attack.disabled) rules.attack.disabled = true;
  if (r.attack.min) rules.attack.min = r.attack.min;
  if (r.attack.factor) rules.attack.factor = r.attack.factor;
  if (r.gateway.disabled) rules.gateway.disabled = true;
  if (r.certificate.disabled) rules.certificate.disabled = true;
  if (r.certificate.warnDays) rules.certificate.warnDays = r.certificate.warnDays;
  if (r.certificate.criticalDays) rules.certificate.criticalDays = r.certificate.criticalDays;
  if (r.events.disabled) rules.events.disabled = true;
  return { channels, rules };
}

// A channel in the form. `origin` is the stored channel it was opened from (its id cannot
// change, its secrets are kept unless replaced); `secrets` are the fields typed: a value sets,
// "" clears, absent keeps.
export interface DraftChannel {
  channel: AlertChannel;
  origin?: { id: string; type: AlertChannelType };
  secrets: Partial<Record<SecretField, string>>;
}

// The secrets a save sends. A channel that is new, or whose type changed, starts with none:
// the server keeps a key by channel id and field, so a new channel under a deleted one's id,
// or a webhook turned into Feishu, would otherwise inherit a destination nobody chose.
export function secretChanges(drafts: DraftChannel[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const d of drafts) {
    const fresh = !d.origin || d.origin.id !== d.channel.id || d.origin.type !== d.channel.type;
    for (const f of secretFields(d.channel.type)) {
      const v = d.secrets[f];
      if (v !== undefined) out[secretKey(d.channel.id, f)] = v;
      else if (fresh) out[secretKey(d.channel.id, f)] = "";
    }
  }
  return out;
}

// Whether a channel will have its field once saved: typed, else kept from the stored one.
export function secretWillBeSet(d: DraftChannel, field: SecretField, view: Pick<AlertingView, "secrets">): boolean {
  const v = d.secrets[field];
  if (v !== undefined) return v !== "";
  const fresh = !d.origin || d.origin.id !== d.channel.id || d.origin.type !== d.channel.type;
  return !fresh && Boolean(view.secrets[secretKey(d.channel.id, field)]?.set);
}

// Not wrong, but worth saying before a save: nothing could be sent.
export function channelWarnings(d: DraftChannel, view: Pick<AlertingView, "secrets">, allowed: AllowedHost[], t: T): string[] {
  const c = d.channel;
  const out: string[] = [];
  if (c.type === "email") {
    if (c.email && hostName(c.email.host) && !hostAllowed(c.email.host, c.email.port, allowed)) {
      out.push(t(`${c.email.host}:${c.email.port} 不在允许的目的地里，邮件发不出去`, `${c.email.host}:${c.email.port} is not an allowed destination; no email can be sent`));
    }
  } else if (!secretWillBeSet(d, "url", view)) {
    out.push(t("没有设置 URL，这个渠道发不出任何消息", "No URL is set; this channel cannot send anything"));
  }
  return out;
}

// Recipients as typed: one a line, blank lines left out.
export function recipientLines(text: string): string[] {
  return text.split("\n").map((s) => s.trim()).filter(Boolean);
}

export function draftsOf(s: AlertSettings): DraftChannel[] {
  return s.channels.map((c) => ({ channel: structuredClone(c), origin: { id: c.id, type: c.type }, secrets: {} }));
}
