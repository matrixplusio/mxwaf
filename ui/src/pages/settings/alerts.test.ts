import assert from "node:assert/strict";
import { test } from "node:test";
import type { AlertChannel, AlertRules } from "../../api/types.ts";
import {
  channelProblems,
  channelWarnings,
  cleanSettings,
  emailAddress,
  hostAllowed,
  hostName,
  parseAllowed,
  plainText,
  recipientLines,
  rulesProblems,
  secretChanges,
  secretProblem,
  secretWillBeSet,
  settingsProblems,
  urlProblem,
} from "./alerts.ts";

const t = (_zh: string, en: string) => en;
const allowed = parseAllowed(["hooks.example.com:443", "*.example.net:443", "smtp.example.com:465", "alt.example.org:8443"]);
const none: AlertRules = { attack: {}, gateway: {}, certificate: {}, events: {} };
const defaults: AlertRules = { attack: { min: 300, factor: 3 }, gateway: {}, certificate: { warnDays: 14, criticalDays: 3 }, events: {} };
const hook = (id: string, extra: Partial<AlertChannel> = {}): AlertChannel => ({ id, type: "webhook", enabled: true, ...extra });
const mail = (extra: Partial<NonNullable<AlertChannel["email"]>> = {}): AlertChannel => ({
  id: "mail", type: "email", enabled: true,
  email: { host: "smtp.example.com", port: 465, from: "alerts@example.com", to: ["sec@example.com"], ...extra },
});

test("channel ids as the server takes them, and unique", () => {
  for (const ok of ["a", "ops", "sec-mail", "a1", "x".repeat(32)]) assert.deepEqual(channelProblems(hook(ok), [], t), [], ok);
  for (const bad of ["", "-a", "a-", "Ops", "a_b", "x".repeat(33), "a.b"]) assert.equal(channelProblems(hook(bad), [], t).length, 1, bad);
  assert.ok(channelProblems(hook("ops"), ["ops"], t)[0]?.includes("used by another"));
});

test("names and user names are plain text, counted in characters", () => {
  assert.ok(plainText("运维值班群 🛎", 64));
  assert.ok(plainText("🛡".repeat(64), 64));
  assert.ok(!plainText("🛡".repeat(65), 64));
  for (const c of ["\u0007", "\u007f", "\u0085", " ", "\n"]) assert.ok(!plainText(`a${c}b`, 64), JSON.stringify(c));
  assert.equal(channelProblems(hook("a", { name: "bad\nname" }), [], t).length, 1);
});

test("host names are lower-case DNS names, never addresses", () => {
  for (const ok of ["smtp.example.com", "a-b.example.co", "x.y1"]) assert.ok(hostName(ok), ok);
  for (const bad of ["localhost", "SMTP.example.com", "10.0.0.1", "1.2.3.4", "a.0x7f", "-a.example.com", "a..b", "[::1]", "a.b_c.com"]) assert.ok(!hostName(bad), bad);
});

test("email addresses are bare: no names, lists or line breaks", () => {
  for (const ok of ["a@example.com", "first.last+tag@sub.example.org"]) assert.ok(emailAddress(ok), ok);
  for (const bad of ["", "a", "a@b", "A <a@example.com>", "a@example.com, b@example.com", "a@example.com\nBcc: x@example.com", '"a"@example.com', "a b@example.com", "a@@example.com"]) {
    assert.ok(!emailAddress(bad), JSON.stringify(bad));
  }
});

test("an email channel: server, port 465 or 587, from and up to 20 recipients", () => {
  assert.deepEqual(channelProblems(mail(), [], t), []);
  assert.deepEqual(channelProblems(mail({ port: 587 }), [], t), []);
  assert.equal(channelProblems(mail({ port: 25 }), [], t).length, 1);
  assert.equal(channelProblems(mail({ host: "192.0.2.1" }), [], t).length, 1);
  assert.equal(channelProblems(mail({ to: [] }), [], t).length, 1);
  assert.equal(channelProblems(mail({ to: Array.from({ length: 21 }, (_, i) => `u${i}@example.com`) }), [], t).length, 1);
  assert.equal(channelProblems(mail({ to: ["ok@example.com", "a@example.com, b@example.com"] }), [], t).length, 1);
  assert.equal(channelProblems({ id: "m", type: "email", enabled: true }, [], t).length, 1);
  assert.equal(channelProblems(hook("h", { email: mail().email }), [], t).length, 1);
});

test("allowed hosts: exact names on their port; a wildcard covers names under it only", () => {
  assert.ok(hostAllowed("hooks.example.com", 443, allowed));
  assert.ok(!hostAllowed("hooks.example.com", 8443, allowed));
  assert.ok(hostAllowed("a.example.net", 443, allowed));
  assert.ok(hostAllowed("a.b.example.net", 443, allowed));
  assert.ok(!hostAllowed("example.net", 443, allowed));
  assert.ok(!hostAllowed("evilexample.net", 443, allowed));
  assert.ok(hostAllowed("alt.example.org", 8443, allowed));
  assert.deepEqual(parseAllowed(["bad:port", "x.example.com:70000"]), []);
});

test("webhook URLs: https, an allowed lower-case host, no user, fragment or address", () => {
  assert.equal(urlProblem("https://hooks.example.com/abc?k=1", allowed, t), null);
  assert.equal(urlProblem("https://hooks.example.com:443/abc", allowed, t), null);
  assert.equal(urlProblem("https://bot.example.net/x", allowed, t), null);
  assert.equal(urlProblem("https://alt.example.org:8443/x", allowed, t), null);
  const cases: [string, string][] = [
    ["http://hooks.example.com/x", "https"],
    ["https://hooks.example.com:8443/x", "not on the installation"],
    ["https://other.example.com/x", "not on the installation"],
    ["https://user:pw@hooks.example.com/x", "user name"],
    ["https://hooks.example.com/x#frag", "fragment"],
    ["https://Hooks.example.com/x", "lower-case"],
    ["https://192.0.2.1/x", "lower-case"],
    ["https://[2001:db8::1]/x", "lower-case"],
    ["https://hooks.example.com/a b", "Not a URL"],
    ["not a url", "Not a URL"],
    [`https://hooks.example.com/${"x".repeat(2048)}`, "Not a URL"],
  ];
  for (const [raw, want] of cases) assert.ok(urlProblem(raw, allowed, t)?.includes(want), `${raw}: ${urlProblem(raw, allowed, t)}`);
  // Nothing allowed: nothing can be set.
  assert.ok(urlProblem("https://hooks.example.com/x", [], t)?.includes("not on the installation"));
});

test("secret values are one line; keys and passwords bounded", () => {
  assert.equal(secretProblem("signingKey", "", allowed, t), null);
  assert.equal(secretProblem("password", "p".repeat(512), allowed, t), null);
  assert.ok(secretProblem("password", "p".repeat(513), allowed, t));
  assert.ok(secretProblem("signingKey", "a\nb", allowed, t));
  assert.ok(secretProblem("url", "http://hooks.example.com/", allowed, t));
});

test("rules: bounds, defaults for 0, critical days within the warning days", () => {
  assert.deepEqual(rulesProblems(none, defaults, t), []);
  assert.deepEqual(rulesProblems({ ...none, attack: { min: 10_000_000, factor: 100 } }, defaults, t), []);
  assert.equal(rulesProblems({ ...none, attack: { min: 10_000_001 } }, defaults, t).length, 1);
  assert.equal(rulesProblems({ ...none, attack: { factor: 101 } }, defaults, t).length, 1);
  assert.equal(rulesProblems({ ...none, attack: { min: -1 } }, defaults, t).length, 1);
  assert.equal(rulesProblems({ ...none, certificate: { warnDays: 91 } }, defaults, t).length, 1);
  assert.deepEqual(rulesProblems({ ...none, certificate: { warnDays: 5, criticalDays: 5 } }, defaults, t), []);
  assert.equal(rulesProblems({ ...none, certificate: { warnDays: 5, criticalDays: 6 } }, defaults, t).length, 1);
  // The default critical days (3) against warning days set below them.
  assert.equal(rulesProblems({ ...none, certificate: { warnDays: 2 } }, defaults, t).length, 1);
  assert.equal(rulesProblems({ ...none, certificate: { criticalDays: 15 } }, defaults, t).length, 1);
});

test("at most 10 channels, each named in the problems", () => {
  const many = Array.from({ length: 11 }, (_, i) => hook(`c${i}`));
  assert.equal(settingsProblems({ channels: many, rules: none }, defaults, t).length, 1);
  const p = settingsProblems({ channels: [hook("ops"), hook("ops")], rules: none }, defaults, t);
  assert.equal(p.length, 2);
  assert.ok(p[0]?.startsWith("ops: "));
});

test("what is sent leaves out empty fields and email settings of other types", () => {
  const s = cleanSettings({
    channels: [
      { id: "a", type: "webhook", enabled: false, name: "", categories: ["attack", "gateway"], minSeverity: "", email: mail().email },
      { ...mail(), email: { host: "smtp.example.com", port: 465, from: "alerts@example.com", to: ["sec@example.com"], username: "" } },
    ],
    rules: { attack: { min: 0, factor: 5 }, gateway: { disabled: false }, certificate: { warnDays: 0 }, events: { disabled: true } },
  });
  assert.deepEqual(s.channels[0], { id: "a", type: "webhook", enabled: false, categories: ["gateway", "attack"] });
  assert.equal(s.channels[1]?.email?.username, undefined);
  assert.deepEqual(s.rules, { attack: { factor: 5 }, gateway: {}, certificate: {}, events: { disabled: true } });
});

test("secrets: only those changed are sent; a new or retyped channel inherits none", () => {
  const view = { secrets: { "ops.url": { set: true }, "ops.signingKey": { set: true } } };
  const kept = { channel: hook("ops"), origin: { id: "ops", type: "webhook" as const }, secrets: {} };
  assert.deepEqual(secretChanges([kept]), {});
  assert.ok(secretWillBeSet(kept, "url", view));
  const replaced = { ...kept, secrets: { url: "https://hooks.example.com/new", signingKey: "" } };
  assert.deepEqual(secretChanges([replaced]), { "ops.url": "https://hooks.example.com/new", "ops.signingKey": "" });
  assert.ok(!secretWillBeSet(replaced, "signingKey", view));
  // Deleted and added again under the same id: the old URL must not carry over.
  const again = { channel: hook("ops"), secrets: { url: "https://hooks.example.com/x" } };
  assert.deepEqual(secretChanges([again]), { "ops.url": "https://hooks.example.com/x", "ops.signingKey": "" });
  assert.ok(!secretWillBeSet(again, "signingKey", view));
  // A webhook turned into Feishu keeps nothing of the webhook's.
  const retyped = { channel: { ...hook("ops"), type: "feishu" as const }, origin: { id: "ops", type: "webhook" as const }, secrets: {} };
  assert.deepEqual(secretChanges([retyped]), { "ops.url": "", "ops.signingKey": "" });
  assert.ok(!secretWillBeSet(retyped, "url", view));
  // An email channel's one field.
  assert.deepEqual(secretChanges([{ channel: mail(), secrets: { password: "pw" } }]), { "mail.password": "pw" });
});

test("warnings: a channel with no URL, an email server not allowed", () => {
  const view = { secrets: {} };
  assert.equal(channelWarnings({ channel: hook("a"), secrets: {} }, view, allowed, t).length, 1);
  assert.equal(channelWarnings({ channel: hook("a"), secrets: { url: "https://hooks.example.com/" } }, view, allowed, t).length, 0);
  assert.equal(channelWarnings({ channel: mail(), secrets: {} }, view, allowed, t).length, 0);
  assert.equal(channelWarnings({ channel: mail({ port: 587 }), secrets: {} }, view, allowed, t).length, 1);
});

test("recipients are one a line", () => {
  assert.deepEqual(recipientLines(" a@example.com \n\nb@example.com\n"), ["a@example.com", "b@example.com"]);
});
