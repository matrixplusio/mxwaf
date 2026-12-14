import assert from "node:assert/strict";
import { test } from "node:test";
import { groupProblems, groupWeakenings, parseEntries, refKey, refTo } from "./groups.ts";

const t = (_zh: string, en: string) => en;

test("group problems as the server has them", () => {
  assert.deepEqual(groupProblems({ entries: ["192.0.2.0/24", "2001:db8::/32"], description: "办公出口 office" }, t), []);
  assert.equal(groupProblems({ entries: ["192.0.2.1/24"] }, t).length, 1);
  assert.equal(groupProblems({ entries: ["192.0.2.1", "192.0.2.1"] }, t).length, 1);
  assert.equal(groupProblems({ description: "a\nb" }, t).length, 1);
  assert.equal(groupProblems({ description: `a${String.fromCharCode(0x202e)}b` }, t).length, 1);
  assert.equal(groupProblems({ description: "字".repeat(86) }, t).length, 1);
  assert.equal(groupProblems({ entries: Array.from({ length: 1025 }, (_, i) => `2001:db8::${i.toString(16)}`) }, t).length, 1);
});

test("entries pasted in any separator, once each", () => {
  assert.deepEqual(parseEntries("192.0.2.1\n198.51.100.0/24, 192.0.2.1  2001:db8::1"), ["192.0.2.1", "198.51.100.0/24", "2001:db8::1"]);
});

test("a group change weakens by how the group is used", () => {
  const allow = [{ namespace: "shop", name: "p", list: "allow" as const }];
  const deny = [{ namespace: "shop", name: "p", list: "deny" as const }];
  assert.equal(groupWeakenings(["192.0.2.0/24"], ["192.0.2.0/24", "198.51.100.1"], allow).length, 1);
  // Narrowing is not adding: 192.0.2.0/25 lies in 192.0.2.0/24.
  assert.equal(groupWeakenings(["192.0.2.0/24"], ["192.0.2.0/25"], allow).length, 0);
  assert.equal(groupWeakenings(["192.0.2.0/24"], ["192.0.2.0/25"], deny).length, 1);
  assert.equal(groupWeakenings(["192.0.2.0/24"], ["192.0.2.0/24", "198.51.100.1"], deny).length, 0);
  assert.equal(groupWeakenings(["192.0.2.0/24"], [], []).length, 0);
});

test("references name the own namespace by leaving it out", () => {
  assert.deepEqual(refTo("shop", "office", "shop"), { name: "office" });
  assert.deepEqual(refTo("mxwaf", "scanners", "shop"), { name: "scanners", namespace: "mxwaf" });
  assert.equal(refKey({ name: "office" }, "shop"), refKey({ name: "office", namespace: "shop" }, "shop"));
});
