import assert from "node:assert/strict";
import { test } from "node:test";
import { currentMinPassword, currentPasswordRules } from "./minPassword.ts";

test("the shortest password is what the server reports now", async () => {
  assert.equal(await currentMinPassword(async () => ({ minPasswordLength: 10 })), 10);
  assert.equal(await currentMinPassword(async () => ({ minPasswordLength: 64 })), 64);
});

test("nothing usable from the server keeps what the page had", async () => {
  assert.equal(await currentMinPassword(async () => null), null);
  assert.equal(await currentMinPassword(async () => ({})), null);
  assert.equal(await currentMinPassword(async () => ({ minPasswordLength: "10" })), null);
  assert.equal(await currentMinPassword(async () => ({ minPasswordLength: 0 })), null);
  assert.equal(await currentMinPassword(async () => ({ minPasswordLength: 10.5 })), null);
  assert.equal(
    await currentMinPassword(async () => {
      throw new Error("offline");
    }),
    null,
  );
});

test("the whole password rules come with the shortest length, or not at all", async () => {
  assert.deepEqual(await currentPasswordRules(async () => ({ minPasswordLength: 10, passwordCharClasses: 2 })), { min: 10, allowWeak: false, classes: 2 });
  assert.equal(await currentPasswordRules(async () => ({})), null);
  assert.equal(await currentPasswordRules(async () => { throw new Error("down"); }), null);
});
