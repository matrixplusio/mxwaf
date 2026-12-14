import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuditEntry } from "../../api/types.ts";
import { actorName, lookLeftOut, lookProblems, objectOf, outputProblems, outputText } from "./rules.ts";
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
