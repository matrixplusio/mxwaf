import assert from "node:assert/strict";
import { test } from "node:test";
import { auditClassBound, auditClassName, bytes, duration, measuredAgo, passesStopPercent, rowsText, usage } from "./retention.ts";

const t = (_zh: string, en: string) => en;
const zh = (z: string) => z;

test("retentions read as days when whole days, else hours", () => {
  assert.equal(duration(7 * 86400, zh), "7 天");
  assert.equal(duration(86400, t), "1 day");
  assert.equal(duration(744 * 3600, zh), "31 天");
  assert.equal(duration(25 * 3600, zh), "25 小时");
  assert.equal(duration(3600, t), "1 hour");
  assert.equal(duration(90, t), "2 min");
  assert.equal(duration(0, t), "—");
});

test("sizes in binary units", () => {
  assert.equal(bytes(0), "0 B");
  assert.equal(bytes(16 * 2 ** 30), "16 GiB");
  assert.equal(bytes(1.5 * 1024 * 1024), "1.5 MiB");
  assert.equal(bytes(212_000_000), "202 MiB");
  assert.equal(bytes(-1), "—");
});

test("usage: unknown is never 0, and colours by share", () => {
  const u = usage(null, 100, String, t);
  assert.equal(u.tone, "unknown");
  assert.equal(u.ratio, undefined);
  assert.equal(u.text, "Unknown / 100");
  assert.equal(u.percent, "");
  assert.equal(usage(undefined, 100, String, t).tone, "unknown");

  assert.equal(usage(0, 100, String, t).tone, "ok");
  assert.equal(usage(0, 100, String, t).percent, "0%");
  assert.equal(usage(79, 100, String, t).tone, "ok");
  assert.equal(usage(80, 100, String, t).tone, "warn");
  assert.equal(usage(99, 100, String, t).tone, "warn");
  assert.equal(usage(100, 100, String, t).tone, "bad");
  const over = usage(150, 100, String, t);
  assert.equal(over.tone, "bad");
  assert.equal(over.ratio, 1);
  assert.equal(over.percent, "150%");
  assert.equal(usage(1, 1000, String, t).percent, "<1%");
});

test("usage: the store saying full wins, also when the size is unknown", () => {
  assert.equal(usage(10, 100, String, t, true).tone, "bad");
  assert.equal(usage(10, 100, String, t, true).ratio, 1);
  const u = usage(null, 100, String, t, true);
  assert.equal(u.tone, "bad");
  assert.equal(u.text, "Unknown / 100");
});

test("usage: a limit of 0 is no limit", () => {
  const u = usage(5, 0, String, t);
  assert.equal(u.tone, "unlimited");
  assert.equal(u.ratio, undefined);
  assert.equal(u.text, "5 / no limit");
  assert.equal(usage(null, 0, String, t).text, "Unknown / no limit");
});

test("passes stop at the share the store says, 90% when it does not", () => {
  assert.equal(passesStopPercent(0.9), 90);
  assert.equal(passesStopPercent(0.75), 75);
  assert.equal(passesStopPercent(undefined), 90);
  assert.equal(passesStopPercent(0), 90);
  assert.equal(passesStopPercent(5), 90);
});

test("audit classes: names and the flags that bound them", () => {
  assert.equal(auditClassName("normal", zh), "普通操作");
  assert.equal(auditClassName("refused", zh), "被拒的操作");
  assert.equal(auditClassName("signin", zh), "登录失败");
  assert.equal(auditClassName("other", zh), "other");
  assert.equal(auditClassBound("normal")?.flag, "--audit-max-rows");
  assert.equal(auditClassBound("refused")?.flag, "--audit-max-refused-rows");
  assert.equal(auditClassBound("signin")?.flag, "--audit-max-signin-rows");
  assert.equal(auditClassBound("signin")?.helm, "controlplane.api.ui.auditMaxSignInRows");
  assert.equal(auditClassBound("x"), undefined);
  assert.equal(rowsText(1000000), (1000000).toLocaleString());
});

test("measured ago", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");
  assert.equal(measuredAgo(undefined, zh, now), undefined);
  assert.equal(measuredAgo("nonsense", zh, now), undefined);
  assert.equal(measuredAgo("2026-11-28T11:59:50Z", zh, now), "刚刚测量");
  assert.equal(measuredAgo("2026-11-28T11:55:00Z", zh, now), "测于 5 分钟前");
  assert.equal(measuredAgo("2026-11-28T09:00:00Z", zh, now), "测于 3 小时前");
  // A clock ahead of the reader's is not "in the future".
  assert.equal(measuredAgo("2026-11-28T12:05:00Z", zh, now), "刚刚测量");
});
