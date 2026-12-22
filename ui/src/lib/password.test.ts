import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, PROBLEM_SAME_PASSWORD, PROBLEM_WEAK_PASSWORD, weakFields } from "../api/backend.ts";
import { charClasses, classesRuleText, containsName, passwordChecks, passwordProblem, passwordRulesOf } from "./password.ts";

const zh = (z: string) => z;

test("the page's rules: length in bytes, not the current one, not the name, typed twice", () => {
  assert.ok(passwordChecks("old-secret", "a-new-secret", "a-new-secret", "alice", 12).ok);
  assert.ok(!passwordChecks("old-secret", "short", "short", "alice", 12).long);
  assert.ok(!passwordChecks("same-secret!", "same-secret!", "same-secret!", "alice", 12).differs);
  assert.ok(!passwordChecks("old", "alice-account", "alice-account", "alice-account", 12).notName);
  // Contained, either case, and mxwaf too.
  assert.ok(!passwordChecks("old", "my-ALICE-secret", "my-ALICE-secret", "alice", 12).notName);
  assert.ok(!passwordChecks("old", "MxWaf-secret-9", "MxWaf-secret-9", "alice", 12).notName);
  assert.ok(!containsName("x", ""));
  assert.ok(!passwordChecks("old", "a-new-secret", "a-new-secreT", "alice", 12).matches);
  assert.ok(!passwordChecks("", "a-new-secret", "a-new-secret", "alice", 12).ok);
  // Six characters of three bytes each meet a minimum of 12.
  assert.ok(passwordChecks("old", "密码密码密码", "密码密码密码", "alice", 12).long);
  assert.ok(!passwordChecks("old", "x".repeat(1025), "x".repeat(1025), "alice", 12).long);
});

test("each refusal says what went wrong", () => {
  assert.match(passwordProblem(new ApiError(403, "the current password is wrong"), zh), /当前密码不对.*锁定/);
  // Only the typed 400 is the current password again; any other 400 gets a general line, no English.
  assert.equal(passwordProblem(new ApiError(400, "the new password is the current one", [], undefined, { type: PROBLEM_SAME_PASSWORD }), zh), "没有改成：新密码不能与当前密码相同。");
  assert.equal(passwordProblem(new ApiError(400, "invalid JSON"), zh), "没有改成，请检查输入后重试。");
  assert.match(passwordProblem(new ApiError(429, "HTTP 429", [], undefined, { retryAfter: 30 }), zh), /约 30 秒后/);
  assert.match(passwordProblem(new ApiError(503, "HTTP 503"), zh), /暂时不可用，稍后再试/);
  assert.match(passwordProblem(new ApiError(503, "the sign-in rules is not available yet"), zh), /暂时不可用：the sign-in rules/);
  assert.match(passwordProblem(new ApiError(401, ""), zh), /登录已过期/);
  assert.match(passwordProblem(new Error("x"), zh), /稍后再试/);
});

test("a weak password says which rule, in Chinese only", () => {
  const weak = (reason?: string, minLength?: number) => new ApiError(400, "english detail", [], undefined, { type: PROBLEM_WEAK_PASSWORD, reason, minLength });
  const cases: [string | undefined, RegExp][] = [
    ["account-name", /不能包含账号名 alice/],
    ["product-name", /不能包含 mxwaf/],
    ["few-characters", /5 种不同的字符/],
    ["common-word", /常见词.*Welcome@2026/],
    ["run", /abcdef、123456/],
    ["repeat", /abcabc/],
    ["keyboard", /qwerty/],
    ["encoding", /无法识别/],
    ["something-new", /新密码太弱，换一个/],
    [undefined, /新密码太弱，换一个/],
  ];
  for (const [reason, want] of cases) {
    const text = passwordProblem(weak(reason), zh, "alice");
    assert.match(text, want);
    assert.doesNotMatch(text, /english detail/);
  }
  assert.match(passwordProblem(weak("length", 16), zh), /至少 16 个字符/);
  assert.match(passwordProblem(weak("length"), zh), /太短或太长/);
});

test("weak-password fields are kept only in the expected shape", () => {
  assert.deepEqual(weakFields({ reason: "run", minLength: 12 }), { reason: "run", minLength: 12, charClasses: undefined });
  assert.deepEqual(weakFields({ reason: 3, minLength: "12" }), { reason: undefined, minLength: undefined, charClasses: undefined });
  assert.deepEqual(weakFields({ minLength: 1.5 }), { reason: undefined, minLength: undefined, charClasses: undefined });
});

test("the four kinds: lower, upper, digit, anything else", () => {
  assert.equal(charClasses(""), 0);
  assert.equal(charClasses("abcdef"), 1);
  assert.equal(charClasses("abcDEF"), 2);
  assert.equal(charClasses("abcDEF12"), 3);
  assert.equal(charClasses("abcDEF12!"), 4);
  assert.equal(charClasses("密码abc"), 2);
  assert.equal(charClasses("a b"), 2);
});

test("characters that do not show make up no kind, as on the server", () => {
  for (const unseen of ["\u200b", "\u00a0", "\u3000", "\t", "\n", "\u0007", "\ufeff", "\ufffd", "\ud800"]) {
    assert.equal(charClasses(`abcDEF12${unseen}`), 3, JSON.stringify(unseen));
  }
  assert.equal(charClasses("abcDEF12 "), 4);
  assert.equal(charClasses("abcDEF12中"), 4);
  assert.equal(charClasses("abcDEF12😀"), 4);
});

test("asking for kinds adds a rule the page checks", () => {
  assert.ok(passwordChecks("old-secret", "a-new-secret", "a-new-secret", "alice", 12, 2).ok);
  const c = passwordChecks("old-secret", "anewsecretxyz", "anewsecretxyz", "alice", 12, 2);
  assert.ok(!c.classes && !c.ok);
  assert.equal(classesRuleText(0, zh), null);
  assert.equal(classesRuleText(3, zh), "含 3 类字符（大写/小写/数字/符号）");
});

test("the session's rules, defaults for anything unusable", () => {
  assert.deepEqual(passwordRulesOf({ minPasswordLength: 14, allowWeakPasswords: true, passwordCharClasses: 3 }), { min: 14, allowWeak: true, classes: 3 });
  assert.deepEqual(passwordRulesOf({}), { min: 12, allowWeak: false, classes: 0 });
  assert.deepEqual(passwordRulesOf({ minPasswordLength: "14", allowWeakPasswords: "yes", passwordCharClasses: 5 }), { min: 12, allowWeak: false, classes: 0 });
  assert.deepEqual(passwordRulesOf(null), { min: 12, allowWeak: false, classes: 0 });
});

test("too few kinds says how many are asked for", () => {
  const e = new ApiError(400, "weak", [], undefined, { type: PROBLEM_WEAK_PASSWORD, reason: "char-classes", charClasses: 3 });
  assert.equal(passwordProblem(e, zh), "新密码至少要包含 3 类字符：大写、小写、数字、符号。");
  assert.equal(weakFields({ reason: "char-classes", charClasses: 3 }).charClasses, 3);
  assert.equal(weakFields({ charClasses: 9 }).charClasses, undefined);
});
