import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuditEntry } from "../../api/types.ts";
import { actorName, actorQuery, auditDetail, auditObjects, changeText, changeValues, eventText, lookLeftOut, lookProblems, mergeSent, PAGE_KEYS, objectOf, objectText, outputProblems, outputText, refusalText } from "./rules.ts";
import type { Gateway } from "../../api/types.ts";

const t = (_zh: string, en: string) => en;

test("the look is checked as the WAF module checks it", () => {
  assert.deepEqual(lookProblems({}, t), []);
  assert.deepEqual(lookProblems({ title: "Blocked", brandColor: "#0A2b3C", siteName: "Shop", description: "Line one\nLine two" }, t), []);
  // Characters, not UTF-16 units: 80 emoji fit.
  assert.deepEqual(lookProblems({ title: "🛡".repeat(80) }, t), []);
  assert.equal(lookProblems({ title: "x".repeat(81) }, t).length, 1);
  assert.equal(lookProblems({ description: "x".repeat(401) }, t).length, 1);
  assert.ok(lookProblems({ title: "a\nb" }, t).some((p) => p.includes("one line")));
  assert.ok(lookProblems({ siteName: " Shop" }, t).some((p) => p.includes("spaces")));
  assert.ok(lookProblems({ title: `a${String.fromCharCode(0x202e)}b` }, t).some((p) => p.includes("direction")));
  assert.ok(lookProblems({ description: "a\u0007b" }, t).some((p) => p.includes("control")));
  for (const bad of ["#12345", "123456", "#12345G", "red"]) assert.ok(lookProblems({ brandColor: bad }, t).length === 1, bad);
});

test("an account's records name it plainly; a token's user is kept as named", () => {
  assert.deepEqual(actorName("mxwaf-account:ops-admin"), { name: "ops-admin", account: true });
  assert.deepEqual(actorName("system:serviceaccount:shop:deployer"), { name: "system:serviceaccount:shop:deployer", account: false });
  assert.deepEqual(actorName(undefined), { name: "—", account: false });
  // A host API token shows by its name; the row's badge says it is a token.
  assert.deepEqual(actorName("api-token:deploy-bot"), { name: "deploy-bot", account: false });
});

test("the object a record is about", () => {
  const base: AuditEntry = { time: "", event: "write", result: "success", relaxes: false, record: null };
  assert.equal(objectOf({ ...base, resource: "wafpolicies", namespace: "shop", name: "web" }), "wafpolicies shop/web");
  assert.equal(objectOf({ ...base, resource: "accounts", name: "sec-li" }), "accounts sec-li");
  assert.equal(objectOf({ ...base, event: "sign-in" }), "");
  assert.equal(objectOf({ ...base, event: "sign-in refused", target: "admin" }), "accounts admin");
});

test("gateways the look was left out of are told by the gateway view", () => {
  const gw = (name: string, pageLookLeftOut?: boolean) => ({ metadata: { namespace: "infra", name }, ...(pageLookLeftOut === undefined ? {} : { pageLookLeftOut }) }) as Gateway;
  assert.deepEqual(lookLeftOut([gw("a", true), gw("b", false), gw("c")]), ["infra/a"]);
});

test("event output problems are worded by code, unknown ones as sent", () => {
  const zh = (z: string) => z;
  assert.deepEqual(outputProblems(["full: x", "brand new"], ["store-full", "store-somehow"], zh), ["事件存储已满：保留期腾出空间前，新事件都被丢弃", "brand new"]);
  // An older control plane sends no codes.
  assert.deepEqual(outputProblems(["a sidecar has dropped events"], undefined, zh), ["a sidecar has dropped events"]);
  assert.equal(outputText("no-event-store", "no event store is configured", zh), "没有配置事件存储");
  assert.equal(outputText(undefined, "as sent", zh), "as sent");
});

test("audit rows say what was done once, in the page's language", () => {
  const zh = (z: string) => z;
  const base: AuditEntry = { time: "", event: "write", result: "success", relaxes: false, record: null };
  assert.equal(eventText({ ...base, event: "write intent", operation: "update" }, zh), "修改");
  assert.equal(eventText({ ...base, event: "host file delete", operation: "delete" }, zh), "删除");
  assert.equal(eventText({ ...base, event: "host config write", operation: "write" }, zh), "保存");
  assert.equal(eventText({ ...base, event: "host config write", operation: "restore" }, zh), "回退");
  assert.equal(eventText({ ...base, event: "account unlock" }, zh), "解锁账号");
  assert.equal(eventText({ ...base, event: "re-authentication" }, zh), "重新验证身份");
  assert.equal(eventText({ ...base, event: "re-authentication required" }, zh), "要求重新验证身份");
  assert.equal(eventText({ ...base, event: "two-step rebind" }, zh), "更换验证器");
  assert.equal(eventText({ ...base, event: "sign-in refused" }, zh), "登录");
  assert.equal(eventText({ ...base, event: "new thing", operation: "frob" }, zh), "new thing · frob");
  assert.equal(eventText({ ...base, event: "api token create refused", operation: "create" }, zh), "新建 API 令牌");
  assert.equal(eventText({ ...base, event: "api token revoke" }, zh), "吊销 API 令牌");
  assert.equal(eventText({ ...base, event: "two-step disable" }, zh), "关闭两步验证");
  assert.equal(eventText({ ...base, event: "frob it", operation: "frob" }, zh), "frob it");
});

test("audit objects are named as a person would", () => {
  const zh = (z: string) => z;
  const base: AuditEntry = { time: "", event: "write", result: "success", relaxes: false, record: null, namespace: "file" };
  assert.equal(objectText({ ...base, resource: "host/config" }, zh), "主机配置文件");
  assert.equal(objectText({ ...base, resource: "host/files", name: "e2e-ca1", record: { kind: "cas" } }, zh), "CA 文件 e2e-ca1");
  assert.equal(objectText({ ...base, resource: "host/files", name: "site", record: { kind: "certificates" } }, zh), "证书文件 site");
  assert.equal(objectText({ ...base, resource: "settings/alerting", name: "alerting" }, zh), "告警设置");
  assert.equal(objectText({ ...base, namespace: undefined, event: "sign-in", target: "admin" }, zh), "账号 admin");
  assert.equal(objectText({ ...base, namespace: "shop", resource: "wafpolicies", name: "web" }, zh), "wafpolicies shop/web");
});

test("a write's sent record folds into its outcome's row", () => {
  const e = (request: string, result: AuditEntry["result"]): AuditEntry => ({ time: "", event: "write", result, relaxes: false, record: null, request });
  const rows = mergeSent([e("a", "success"), e("a", "intent"), e("b", "intent"), e("", "success")]);
  assert.deepEqual(rows.map((r) => [r.a.request, r.a.result, r.sent?.result]), [["a", "success", "intent"], ["b", "intent", undefined], ["", "success", undefined]]);
});

test("an account's name is asked for as the API keeps it", () => {
  assert.equal(actorQuery(" walk "), "mxwaf-account:walk");
  assert.equal(actorQuery("api-token:ci"), "api-token:ci");
  assert.equal(actorQuery(""), "");
});

test("audit details lead with the reason, the changes and what loosened", () => {
  const base = { time: "2026-12-21T03:00:00Z", event: "host config write", result: "success", class: "normal", relaxes: true } as AuditEntry;
  const d = auditDetail({ ...base, record: { reason: "walk", changes: ["gateways[main].ipGroups[walk]: added"], relaxations: [{ where: "routes[a]", what: "WAF off" }, { field: "minPasswordLength", from: 14, to: 10 }] } });
  assert.deepEqual(d, { reason: "walk", changes: ["gateways[main].ipGroups[walk]: added"], relaxations: ["routes[a]: WAF off", "minPasswordLength: 14 → 10"] });
  // A refusal's reason is the server's, not the person's.
  assert.deepEqual(auditDetail({ ...base, result: "refused", record: { reason: "bad-password" } }), { refusal: "bad-password", changes: [], relaxations: [] });
  assert.deepEqual(auditDetail({ ...base, result: "refused", record: { outcome: "refused", why: "changed since read" } }), { refusal: "changed since read", changes: [], relaxations: [] });
  const zh = (a: string) => a;
  assert.equal(refusalText("changed since read", zh), "页面打开后文件已被修改");
  assert.equal(refusalText("something new", zh), "something new");
  assert.deepEqual(auditDetail({ ...base, record: null }), { changes: [], relaxations: [] });
  // A settings write keeps both sides as JSON text: a top-level value reads from them.
  const s = auditDetail({ ...base, record: { before: '{"minPasswordLength":14}', after: '{"minPasswordLength":14,"reauthSeconds":600}', changes: ["reauthSeconds: added"] } });
  assert.deepEqual(changeValues("reauthSeconds", s), { from: undefined, to: 600 });
  assert.equal(changeValues("gateways[main].ipGroups", s), undefined);
  assert.equal(changeValues("x", auditDetail({ ...base, record: { before: "sha256:ab", after: "{}" } })), undefined);
  assert.deepEqual(changeText("minPasswordLength: changed", t), { where: "minPasswordLength", what: "changed" });
  assert.deepEqual(changeText("odd", t), { where: "odd", what: "" });
});

test("the host's own audit objects are offered on a host only", () => {
  assert.ok(auditObjects(true).some((o) => o.value === "host/config"));
  assert.ok(!auditObjects(false).some((o) => o.value === "host/config"));
  assert.ok(auditObjects(false).some((o) => o.value === "settings/login-security"));
});

test("each default page's title and text are held to the block page's rules", () => {
  const t = (zh: string) => zh;
  assert.deepEqual(lookProblems({ pages: { noSite: { title: "没有找到站点", message: "第一行\n第二行" } } }, t), []);
  const p = lookProblems({ pages: { welcome: { title: "a\nb", message: "x".repeat(801) } } }, t);
  assert.ok(p.some((x) => x.includes("欢迎页的标题只能一行")));
  assert.ok(p.some((x) => x.includes("欢迎页的说明至多 800 个字符")));
  assert.equal(PAGE_KEYS.length, 7);
});
