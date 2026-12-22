import assert from "node:assert/strict";
import { test } from "node:test";
import { writtenNote } from "./written.ts";

const zh = (a: string) => a;

test("a save says in effect only when the gateways accepted it", () => {
  assert.deepEqual(writtenNote({ digest: "", proxies: "accepted" }, zh), { level: "success", text: "已保存并生效" });
  assert.equal(writtenNote({ digest: "", proxies: "refused" }, zh).level, "warning");
  assert.match(writtenNote({ digest: "", proxies: "refused" }, zh).text, /没接受/);
  assert.equal(writtenNote({ digest: "", proxies: "unconfirmed" }, zh).level, "info");
  assert.match(writtenNote({ digest: "", proxies: "unknown" }, zh).text, /未连接/);
  assert.doesNotMatch(writtenNote({ digest: "" }, zh).text, /生效/);
  assert.match(writtenNote({ digest: "", applyError: "x" }, zh).text, /还没有下发/);
  assert.equal(writtenNote({ digest: "", proxies: "accepted" }, zh, true).text, "已回退并生效");
});
