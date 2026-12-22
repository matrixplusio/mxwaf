import assert from "node:assert/strict";
import { test } from "node:test";
import { isSensitive, normalized, relaxationsOf, relaxText, sameSettings, settingsProblems } from "./accessLogKeep.ts";

const t = (zh: string) => zh;
const LIMITS = { maxHeaders: 2, maxRedactNames: 2 };
const DEFAULTS = { query: "redact" as const, redact: ["token"], sensitiveHeaders: ["authorization", "cookie"], sensitiveHeaderParts: ["token", "secret"] };

test("settings are compared as the control plane stores them", () => {
  assert.deepEqual(normalized({ headers: [" X-B ", "x-a", "X-A"], query: "full", redact: ["Token"] }), { headers: ["x-a", "x-b"], query: "full", redact: ["token"] });
  assert.ok(sameSettings({ headers: ["X-A"], query: "off", redact: [] }, { headers: ["x-a"], query: "off", redact: [] }));
});

test("a sensitive header is listed by name or by a part of it", () => {
  assert.ok(isSensitive("Cookie", DEFAULTS));
  assert.ok(isSensitive("x-api-token", DEFAULTS));
  assert.ok(!isSensitive("accept", DEFAULTS));
});

test("bad names and counts past the bounds are said", () => {
  assert.deepEqual(settingsProblems({ headers: ["a", "b"], query: "redact", redact: ["x"] }, LIMITS, t), []);
  const p = settingsProblems({ headers: ["a", "b", "c d", "host"], query: "redact", redact: ["p&q", "a", "b"] }, LIMITS, t);
  assert.equal(p.length, 5);
});

test("relaxations read back, and anything else is dropped", () => {
  assert.deepEqual(relaxationsOf([{ field: "query", from: "redact", to: "full" }, { where: "x" }, null]), [{ field: "query", from: "redact", to: "full" }]);
  assert.deepEqual(relaxationsOf(undefined), []);
  assert.equal(relaxText({ field: "query", from: "off", to: "full" }, t), "查询串：不记录 → 完整记录");
  assert.equal(relaxText({ field: "redact", names: ["a", "b"] }, t), "不再打码这些参数：a、b");
});
