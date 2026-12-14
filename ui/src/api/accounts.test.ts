import assert from "node:assert/strict";
import { test } from "node:test";
import { accountChange } from "./accounts.ts";

const base = { role: "viewer" as const, allNamespaces: false, namespaces: ["a", "b"], disabled: false };

test("an account change carries only what the form changed", () => {
  assert.deepEqual(accountChange(base, base), {});
  assert.deepEqual(accountChange(base, { ...base, namespaces: ["b", "a"] }), {});
  assert.deepEqual(accountChange(base, { ...base, disabled: true }), { disabled: true });
  assert.deepEqual(accountChange(base, { ...base, role: "admin" }), { role: "admin" });
  assert.deepEqual(accountChange(base, { ...base, namespaces: ["a"] }), { namespaces: ["a"] });
  assert.deepEqual(accountChange(base, { ...base, allNamespaces: true }), { allNamespaces: true });
  // Leaving "all namespaces" must name the list, even one that looks unchanged.
  assert.deepEqual(accountChange({ ...base, allNamespaces: true }, base), { allNamespaces: false, namespaces: ["a", "b"] });
});
