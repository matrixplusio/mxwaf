import assert from "node:assert/strict";
import { test } from "node:test";
import { isRequestId, ridSince } from "./requestId.ts";

test("request IDs: letters, digits and hyphens, 1 to 64", () => {
  assert.ok(isRequestId("7f3c9a2e-41d8-4b6a"));
  assert.ok(isRequestId("a".repeat(64)));
  assert.ok(!isRequestId(""));
  assert.ok(!isRequestId("a".repeat(65)));
  assert.ok(!isRequestId("10.0.0.1"));
  assert.ok(!isRequestId("abc def"));
  assert.ok(!isRequestId("abc_def"));
});

test("the look-up window counts whole days back", () => {
  assert.equal(ridSince(7, Date.UTC(2026, 0, 8)), "2026-01-01T00:00:00.000Z");
});
