import assert from "node:assert/strict";
import { test } from "node:test";
import { browserOf } from "./sessions.ts";

test("a session's device reads as browser and system", () => {
  assert.equal(browserOf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"), "Chrome · macOS");
  assert.equal(browserOf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0"), "Edge · Windows");
  assert.equal(browserOf("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"), "Safari · iOS");
  assert.equal(browserOf("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"), "Firefox · Linux");
  assert.equal(browserOf("curl/8.5.0"), "curl");
  assert.equal(browserOf("x".repeat(50)), `${"x".repeat(40)}…`);
  assert.equal(browserOf(""), null);
  assert.equal(browserOf(undefined), null);
});

test("an account is locked while a source lock or a two-step pause lasts", async () => {
  const { locked } = await import("../api/accounts.ts");
  const now = Date.parse("2026-12-20T12:00:00Z");
  assert.ok(locked({ lockedSources: 1, lockedUntil: "2026-12-20T12:10:00Z" }, now));
  assert.ok(!locked({ lockedSources: 1, lockedUntil: "2026-12-20T11:50:00Z" }, now));
  assert.ok(locked({ lockedSources: 2, lockedUntil: null }, now));
  assert.ok(!locked({ lockedSources: 0, lockedUntil: null, secondStepSuspendedUntil: null }, now));
  assert.ok(locked({ secondStepSuspendedUntil: "2026-12-20T13:00:00Z" }, now));
  assert.ok(!locked({}, now));
});
