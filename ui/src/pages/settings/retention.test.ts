import assert from "node:assert/strict";
import { test } from "node:test";
import { accessLogFields, auditClassBound, auditClassName, bytes, duration, hostProblems, fillsText, hostSettings, hoursField, hoursOf, measuredAgo, passesStopPercent, rowsText, shortenKind, shortenText, switchedOn, usage } from "./retention.ts";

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

const LIMITS = { minEventsHours: 1, maxEventsHours: 8760, minAuditHours: 24, maxAuditHours: 87600 };

test("host retention fields round-trip whole days and hours", () => {
  assert.deepEqual(hoursField(undefined), { set: false, amount: undefined, unit: "d" });
  assert.deepEqual(hoursField(168), { set: true, amount: 7, unit: "d" });
  assert.deepEqual(hoursField(36), { set: true, amount: 36, unit: "h" });
  assert.equal(hoursOf({ set: true, amount: 7, unit: "d" }), 168);
  assert.equal(hoursOf({ set: false, amount: 7, unit: "d" }), undefined);
  assert.deepEqual(hostSettings(hoursField(168), hoursField(undefined)), { eventsHours: 168 });
  assert.deepEqual(hostSettings({ set: true, amount: undefined, unit: "h" }, hoursField(720)), { auditHours: 720 });
});

test("host retention is checked against the server's limits", () => {
  assert.deepEqual(hostProblems(hoursField(168), hoursField(undefined), LIMITS, t), []);
  assert.equal(hostProblems(hoursField(168), { set: true, amount: 12, unit: "h" }, LIMITS, t).length, 1);
  assert.equal(hostProblems({ set: true, amount: 400, unit: "d" }, hoursField(undefined), LIMITS, t).length, 1);
  assert.equal(hostProblems({ set: true, amount: undefined, unit: "h" }, hoursField(undefined), LIMITS, t).length, 1);
  assert.equal(hostProblems({ set: true, amount: 1.5, unit: "h" }, hoursField(undefined), LIMITS, t).length, 1);
});

test("shortened retentions name what is unknown", () => {
  assert.equal(shortenText({ field: "eventsHours", fromHours: 168, toHours: 24 }, t), "Events: 7 days → 1 day");
  assert.match(shortenText({ field: "auditHours", fromHours: null, toHours: null }, t), /unknown → the service's own flag/);
});

test("a lengthening that may fill the store gives the store's figures", () => {
  const s = { field: "eventsHours" as const, fromHours: 168, toHours: 720, fills: true, usedBytes: 13 * 2 ** 30, maxBytes: 16 * 2 ** 30, passesStopAt: 0.9, defaultBytesPerSecond: 65536 };
  const text = shortenText(s, t);
  assert.equal(text, fillsText(s, t));
  assert.match(text, /7 days → 30 days/);
  assert.match(text, /13 GiB used of 16 GiB/);
  assert.match(text, /Past 90%/);
  assert.match(text, /64 KiB\/s/);
  assert.match(fillsText({ field: "eventsHours", fromHours: 168, toHours: 720, fills: true }, t), /unknown used of unknown/);
});

test("an event change with an unknown end shows both deletion and filling", () => {
  assert.equal(shortenKind({ field: "eventsHours", fromHours: null, toHours: 720 }), "both");
  assert.equal(shortenKind({ field: "eventsHours", fromHours: 168, toHours: null, fills: true }), "both");
  assert.equal(shortenKind({ field: "eventsHours", fromHours: 168, toHours: 24 }), "delete");
  assert.equal(shortenKind({ field: "eventsHours", fromHours: 168, toHours: 720, fills: true }), "fill");
  assert.equal(shortenKind({ field: "auditHours", fromHours: null, toHours: null }), "delete");
  const text = shortenText({ field: "eventsHours", fromHours: null, toHours: 720 }, t);
  assert.match(text, /may fill/);
  assert.match(text, /deleted for good/);
});

test("a retention switched on starts from the one in effect", () => {
  const off = hoursField(undefined);
  // The event store's 7-day default stays 7 days, so saving at once deletes nothing.
  assert.deepEqual(switchedOn(off, 168, 1, 8760), { set: true, amount: 7, unit: "d" });
  assert.deepEqual(switchedOn(off, 36, 1, 8760), { set: true, amount: 36, unit: "h" });
  // Nothing known, out of bounds, or a fraction of an hour: the least allowed, as before.
  assert.deepEqual(switchedOn(off, undefined, 24, 87600), { set: true, amount: 1, unit: "d" });
  assert.deepEqual(switchedOn(off, 99999, 24, 87600), { set: true, amount: 1, unit: "d" });
  assert.deepEqual(switchedOn(off, 1.5, 1, 8760), { set: true, amount: 1, unit: "d" });
  // A value typed before switching off comes back.
  assert.deepEqual(switchedOn({ set: false, amount: 30, unit: "d" }, 168, 1, 8760), { set: true, amount: 30, unit: "d" });
});

test("the access log's settings: sent only when set, checked against its bounds", () => {
  const ev = hoursField(168);
  const au = hoursField(undefined);
  const limits = { minEventsHours: 1, maxEventsHours: 8760, minAuditHours: 24, maxAuditHours: 87600, minAccessLogHours: 1, maxAccessLogHours: 8760, minAccessLogMiB: 64, maxAccessLogMiB: 102400 };
  const tt = (zh: string) => zh;
  const log = accessLogFields({ accessLogHours: 72, accessLogMaxMiB: 512 });
  assert.deepEqual(hostSettings(ev, au, log), { eventsHours: 168, accessLogHours: 72, accessLogMaxMiB: 512 });
  // Without the access log's fields, a save does not send them: a host keeping none.
  assert.deepEqual(hostSettings(ev, au), { eventsHours: 168 });
  assert.deepEqual(hostSettings(ev, au, { ...log, off: true }).accessLogOff, true);
  assert.deepEqual(hostProblems(ev, au, limits, tt, log), []);
  assert.equal(hostProblems(ev, au, limits, tt, { ...log, maxMiB: 10 }).length, 1);
  assert.equal(hostProblems(ev, au, limits, tt, { ...log, hours: { set: true, amount: 9000, unit: "h" } }).length, 1);
  assert.match(shortenText({ field: "accessLogMaxMiB", fromHours: null, toHours: null, fromMiB: 1024, toMiB: 512 }, tt), /1 GiB → 512 MiB/);
  assert.match(shortenText({ field: "accessLogOff", fromHours: null, toHours: null }, tt), /停止记录/);
});
