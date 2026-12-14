import assert from "node:assert/strict";
import { test } from "node:test";
import { MENU } from "./menu.ts";

// A click finds its entry by key: a group sharing a page's key swallowed the click.
test("every menu key is there once", () => {
  const keys = MENU.flatMap((m) => [m.key, ...(m.children ?? []).map((c) => c.key)]);
  assert.equal(new Set(keys).size, keys.length);
});
