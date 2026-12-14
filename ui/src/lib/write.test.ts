import assert from "node:assert/strict";
import { test } from "node:test";
import { sameSpec } from "./write.ts";

test("specs compare by meaning, not key order or left-out fields", () => {
  assert.ok(sameSpec({ a: 1, b: [1, 2] }, { b: [1, 2], a: 1 }));
  assert.ok(sameSpec({ a: 1, c: undefined }, { a: 1 }));
  assert.ok(!sameSpec({ a: 1 }, { a: 2 }));
  assert.ok(!sameSpec({ deny: ["a", "b"] }, { deny: ["b", "a"] }));
  assert.ok(!sameSpec({ a: { x: 1 } }, { a: { x: 1, y: 2 } }));
});
