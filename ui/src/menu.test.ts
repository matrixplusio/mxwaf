import assert from "node:assert/strict";
import { test } from "node:test";
import { MENU, menuFor } from "./menu.ts";

// A click finds its entry by key: a group sharing a page's key swallowed the click.
test("every menu key is there once", () => {
  const keys = MENU.flatMap((m) => [m.key, ...(m.children ?? []).map((c) => c.key)]);
  assert.equal(new Set(keys).size, keys.length);
});

test("the host menu sends applications to the file's sites and marks what a host lacks", () => {
  const host = menuFor({ hostConfig: true });
  assert.equal(host.find((m) => m.key === "apps")?.href, "#/host");
  const all = host.flatMap((m) => [m, ...(m.children ?? [])]);
  for (const k of ["room", "captcha", "auth"]) {
    const e = all.find((m) => m.key === k);
    assert.equal(e?.hostless, true, k);
    assert.equal(e?.href, undefined, k);
  }
  assert.equal(menuFor({ hostConfig: false }), MENU);
  assert.equal(menuFor(null), MENU);
});

test("the access log shows on a host keeping one, after the gateways", () => {
  const keys = (m: ReturnType<typeof menuFor>) => m.map((x) => x.key);
  assert.ok(!keys(menuFor({ hostConfig: true })).includes("access-log"));
  const on = keys(menuFor({ hostConfig: true, accessLog: true }));
  assert.equal(on[on.indexOf("gateways") + 1], "access-log");
  assert.ok(!keys(menuFor({ hostConfig: false, accessLog: true })).includes("access-log"));
});
