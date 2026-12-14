import assert from "node:assert/strict";
import { test } from "node:test";
import { fieldChanges, hunks, lineDiff, specLines } from "./policyDiff.ts";

test("moving a key is not a change; changing a value is one line out, one in", () => {
  const a = specLines({ mode: "Block", level: "Strict" });
  const b = specLines({ level: "Strict", mode: "Block" });
  assert.ok(lineDiff(a, b).every((l) => l.op === " "));
  const d = lineDiff(a, specLines({ mode: "Observe", level: "Strict" }));
  assert.deepEqual(d.filter((l) => l.op !== " ").map((l) => `${l.op}${l.text.trim()}`), ['-"mode": "Block"', '+"mode": "Observe"']);
});

test("a new policy is all additions", () => {
  const d = lineDiff([], specLines({ mode: "Block" }));
  assert.ok(d.length > 0 && d.every((l) => l.op === "+"));
});

test("long unchanged runs fold, keeping context around changes", () => {
  const same = Array.from({ length: 20 }, (_, i) => ({ op: " " as const, text: String(i) }));
  const h = hunks([...same, { op: "+", text: "x" }, ...same], 2);
  assert.deepEqual(h.map((x) => (x.kind === "fold" ? `fold${x.count}` : x.lines.length)), ["fold18", 2, 1, 2, "fold18"]);
});

test("field changes go one level deep and show removals as undefined", () => {
  const c = fieldChanges({ mode: "Block", context: { mode: "Block" }, excludedRules: [1] }, { mode: "Observe", context: { mode: "Record" } });
  assert.deepEqual(c, [
    { path: "context.mode", from: "Block", to: "Record" },
    { path: "excludedRules", from: "[1]", to: undefined },
    { path: "mode", from: "Block", to: "Observe" },
  ]);
  assert.deepEqual(fieldChanges({ a: 1 }, { a: 1 }), []);
});
