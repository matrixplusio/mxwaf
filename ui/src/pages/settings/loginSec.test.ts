import assert from "node:assert/strict";
import { test } from "node:test";
import type { LoginSecurityView } from "../../api/accounts.ts";
import { changedFields, duration, loosened, rangeProblems, settingsBody, toForm, fromForm, valueOf } from "./loginSec.ts";

const t = (_zh: string, en: string) => en;
const builtIn = { idleTimeoutSeconds: 1800, absoluteTimeoutSeconds: 43200, maxSessions: 20, maxFailures: 10, lockSeconds: 900, sourceSignInsPerMinute: 10, minPasswordLength: 12 };
const ranges: LoginSecurityView["ranges"] = {
  idleTimeoutSeconds: { min: 300, max: 28800 },
  absoluteTimeoutSeconds: { min: 3600, max: 604800 },
  maxSessions: { min: 1, max: 50 },
  maxFailures: { min: 3, max: 20 },
  lockSeconds: { min: 60, max: 86400 },
  sourceSignInsPerMinute: { min: 3, max: 60 },
  minPasswordLength: { min: 12, max: 64 },
};

test("an absent or zero value is the built-in", () => {
  assert.equal(valueOf({}, builtIn, "maxFailures"), 10);
  assert.equal(valueOf({ maxFailures: 0 }, builtIn, "maxFailures"), 10);
  assert.equal(valueOf({ maxFailures: 5 }, builtIn, "maxFailures"), 5);
});

test("durations read in the largest whole unit", () => {
  assert.equal(duration(86400 * 7, t), "7 d");
  assert.equal(duration(3600, t), "1 h");
  assert.equal(duration(900, t), "15 min");
  assert.equal(duration(90, t), "90 s");
  assert.equal(toForm("lockSeconds", 900), 15);
  assert.equal(fromForm("lockSeconds", 15), 900);
  assert.equal(toForm("maxFailures", 10), 10);
});

test("out-of-range values and a session shorter than its idle timeout are flagged", () => {
  assert.deepEqual(rangeProblems({}, { ranges, builtIn }), []);
  assert.deepEqual(rangeProblems({ maxFailures: 2, minPasswordLength: 65 }, { ranges, builtIn }), ["maxFailures", "minPasswordLength"]);
  assert.deepEqual(rangeProblems({ maxSessions: 2.5 }, { ranges, builtIn }), ["maxSessions"]);
  assert.deepEqual(rangeProblems({ idleTimeoutSeconds: 7200, absoluteTimeoutSeconds: 3600 }, { ranges, builtIn }), ["absoluteTimeoutSeconds"]);
});

test("loosening runs each field's way", () => {
  const effective = { ...builtIn, requireTOTP: true };
  // Higher is looser for timeouts and counts, lower for the lock and the password.
  assert.deepEqual(loosened({ ...effective, maxFailures: 11 }, { effective, builtIn }), ["maxFailures"]);
  assert.deepEqual(loosened({ ...effective, maxFailures: 9 }, { effective, builtIn }), []);
  assert.deepEqual(loosened({ ...effective, lockSeconds: 600, minPasswordLength: 12 }, { effective, builtIn }), ["lockSeconds"]);
  assert.deepEqual(loosened({ ...effective, minPasswordLength: 16 }, { effective, builtIn }), []);
  assert.deepEqual(loosened({ ...builtIn }, { effective, builtIn }), ["requireTOTP"]);
  // Clearing a stricter stored value back to the default loosens it.
  assert.deepEqual(loosened({}, { effective: { idleTimeoutSeconds: 600 }, builtIn }), ["idleTimeoutSeconds"]);
});

test("only values that differ from the built-in are sent", () => {
  assert.deepEqual(settingsBody({ ...builtIn }, builtIn), {});
  assert.deepEqual(settingsBody({ ...builtIn, maxFailures: 5, requireTOTP: false }, builtIn), { maxFailures: 5 });
  assert.deepEqual(settingsBody({ ...builtIn, requireTOTP: true }, builtIn), { requireTOTP: true });
});

test("history lists the fields a revision changed", () => {
  assert.deepEqual(changedFields({}, { maxFailures: 10 }, builtIn), []);
  assert.deepEqual(changedFields({ maxFailures: 5 }, {}, builtIn), ["maxFailures"]);
  assert.deepEqual(changedFields({}, { requireTOTP: true }, builtIn), ["requireTOTP"]);
});

test("a longer re-check window loosens, a shorter one does not", () => {
  const builtIn = { reauthSeconds: 300 };
  const effective = {};
  assert.deepEqual(loosened({ reauthSeconds: 3600 }, { effective, builtIn }), ["reauthSeconds"]);
  assert.deepEqual(loosened({ reauthSeconds: 300 }, { effective, builtIn }), []);
  assert.equal(toForm("reauthSeconds", 7200), 120);
  assert.equal(fromForm("reauthSeconds", 5), 300);
});

test("the password rules: turning the check off or asking for fewer kinds loosens", () => {
  const effective = { ...builtIn, passwordCharClasses: 3 };
  assert.deepEqual(loosened({ ...effective, allowWeakPasswords: true }, { effective, builtIn }), ["allowWeakPasswords"]);
  assert.deepEqual(loosened({ ...effective, passwordCharClasses: 2 }, { effective, builtIn }), ["passwordCharClasses"]);
  assert.deepEqual(loosened({ ...effective, passwordCharClasses: 0 }, { effective, builtIn }), ["passwordCharClasses"]);
  assert.deepEqual(loosened({ ...builtIn, passwordCharClasses: 4 }, { effective: builtIn, builtIn }), []);
  assert.deepEqual(loosened(builtIn, { effective: { ...builtIn, allowWeakPasswords: true }, builtIn }), []);
  assert.deepEqual(settingsBody({ ...builtIn, passwordCharClasses: 2, allowWeakPasswords: true }, builtIn), { passwordCharClasses: 2, allowWeakPasswords: true });
  assert.deepEqual(settingsBody({ ...builtIn, passwordCharClasses: 0, allowWeakPasswords: false }, builtIn), {});
  assert.deepEqual(changedFields({}, { allowWeakPasswords: true, passwordCharClasses: 1 }, builtIn), ["passwordCharClasses", "allowWeakPasswords"]);
  assert.deepEqual(rangeProblems({ passwordCharClasses: 5 }, { ranges: { ...ranges, passwordCharClasses: { min: 0, max: 4 } }, builtIn }), ["passwordCharClasses"]);
});
