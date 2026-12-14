import assert from "node:assert/strict";
import { test } from "node:test";
import type { DecisionEvent, UninspectedEvent, WAFPolicySpec } from "../api/types.ts";
import { csvCell, sortCounts, splitByConfig, summarize } from "./events.ts";
import { firstNamespace, isNamespace } from "./namespace.ts";
import { behaviorProblems, recordOnly, usesActions } from "../pages/cc/behavior.ts";
import { rateActionsOffered, rateDelivery, ratePathProblem, rateProblems } from "../pages/cc/rate.ts";
import type { BehaviorRate, Route } from "../api/types.ts";
import {
  accessWeakenings,
  applyExclusion,
  proposeExclusion,
  combinedImpact,
  parseExcludedSemantic,
  parseExcludedTargets,
  parseRuleIds,
  ruleImpact,
  wafWeakenings,
  withField,
} from "./policy.ts";
import { passReason, wasPassed } from "./reasons.ts";
import { href, parseHash } from "./route.ts";

const head = { version: 1, time: "", request_id: "r", config_version: "", client: null, method: "GET", host: "h", path: "/" };
const un = (reason: string, status: number | null): UninspectedEvent => ({ ...head, type: "uninspected", reason, status });
const dec = (outcome: DecisionEvent["outcome"], ids: string[]): DecisionEvent => ({
  ...head,
  type: "decision",
  phase: "request",
  outcome,
  verdict_status: null,
  cause: "",
  signals: ids.map((id) => ({ id, layer: "parser" })),
  signals_left_out: 0,
});
const target = { kind: "Namespace" } as const;
const waf = (s: Partial<WAFPolicySpec>): WAFPolicySpec => ({ targetRef: target, ...s });

test("status null counts as passed, any status as refused", () => {
  assert.equal(wasPassed(un("engine-error", null)), true);
  assert.equal(wasPassed(un("engine-error", 500)), false);
});

test("an allowed decision that left part unread belongs in the pass view", () => {
  assert.equal(passReason(dec("allowed", ["body-not-parsed"])), "body-not-parsed");
  // A request whose work budget ran out was let through unread: a pass, not a judgement.
  assert.equal(passReason(dec("allowed", ["budget-exhausted"])), "budget-exhausted");
  assert.equal(passReason(dec("allowed", ["budget-memory"])), "budget-memory");
  assert.equal(passReason(dec("allowed", ["rule-942100"])), null);
  assert.equal(passReason(dec("blocked", ["body-not-parsed"])), null);
});

test("summary keeps unknown reasons and splits off those by configuration", () => {
  const rows = summarize([un("brand-new", null), un("brand-new", 403), un("response-body-off", null), dec("allowed", [])]);
  assert.deepEqual(rows[0], { reason: "brand-new", passed: 1, refused: 1 });
  const { review, byConfig } = splitByConfig(sortCounts(rows));
  assert.deepEqual(review.map((r) => r.reason), ["brand-new"]);
  assert.deepEqual(byConfig.map((r) => r.reason), ["response-body-off"]);
});

test("removing a field deletes it rather than leaving undefined or null", () => {
  const next = withField(waf({ mode: "Block" }), "mode", undefined);
  assert.equal("mode" in next, false);
  assert.equal(JSON.stringify(next).includes("null"), false);
});

test("rule ids outside the CRD's range are errors, repeats collapse", () => {
  assert.deepEqual(parseRuleIds("942100, 942100 1 abc 944999"), { values: [942100, 944999], errors: ["1", "abc"] });
});

test("excluded targets follow the contract's patterns", () => {
  assert.deepEqual(parseExcludedTargets("942100 ARGS:q\n942100 BODY:q\n942100"), {
    values: [{ rule: 942100, target: "ARGS:q" }],
    errors: ["942100 BODY:q", "942100"],
  });
  assert.equal(parseExcludedSemantic("sqli REQUEST_HEADERS:x").errors.length, 1);
  assert.equal(parseExcludedSemantic("evil ARGS:x").errors.length, 1);
});

test("weakenings: lower, removed, and inherited-layer cases", () => {
  assert.deepEqual(wafWeakenings(waf({ mode: "Block" }), waf({ mode: "Observe" })).map((w) => w.kind), ["certain"]);
  assert.deepEqual(wafWeakenings(waf({ mode: "Block" }), waf({})).map((w) => w.kind), ["certain"]);
  assert.deepEqual(wafWeakenings(null, waf({ mode: "Observe" })).map((w) => w.kind), ["inherited"]);
  assert.deepEqual(wafWeakenings(null, waf({ mode: "Block" })), []);
  assert.deepEqual(wafWeakenings(waf({ mode: "Observe" }), waf({ mode: "Block" })), []);
  assert.equal(wafWeakenings(waf({ unparsedBody: "Block" }), waf({ unparsedBody: "Record" }))[0]?.field, "unparsedBody");
  // Unreadable bodies: refusing them is stricter than scanning; removing raw scans weakens.
  for (const f of ["malformedBody", "ambiguousContentType", "tooManyArguments", "encodedBody"] as const) {
    assert.equal(wafWeakenings(waf({ [f]: "Block" }), waf({ [f]: "Scan" }))[0]?.field, f);
    assert.deepEqual(wafWeakenings(waf({ [f]: "Scan" }), waf({ [f]: "Block" })), []);
  }
  assert.equal(wafWeakenings(waf({ rawScan: "Semantic" }), waf({ rawScan: "Off" }))[0]?.field, "rawScan");
  assert.equal(wafWeakenings(null, waf({ encodedBody: "Scan" }))[0]?.kind, "inherited");
  // Unset before: compare with the value in force; without it, mark as possibly weakening.
  assert.equal(wafWeakenings(waf({}), waf({ inspectBodyBytes: 1024 }), { inspectBodyBytes: 1 << 20 })[0]?.kind, "certain");
  assert.deepEqual(wafWeakenings(waf({}), waf({ inspectBodyBytes: 2 << 20 }), { inspectBodyBytes: 1 << 20 }), []);
  assert.equal(wafWeakenings(waf({}), waf({ inspectBodyBytes: 2 << 20 }))[0]?.kind, "inherited");
  assert.equal(wafWeakenings(waf({}), waf({ maxBodyBytes: 100 << 20 }), { maxBodyBytes: 10 << 20 })[0]?.kind, "certain");
  assert.deepEqual(wafWeakenings(waf({}), waf({ maxBodyBytes: 1 << 20 }), { maxBodyBytes: 10 << 20 }), []);
  assert.equal(wafWeakenings(waf({}), waf({ maxBodyBytes: 1 << 20 }))[0]?.kind, "inherited");
  // 0 in force is no limit: setting one is stricter, not looser.
  assert.deepEqual(wafWeakenings(waf({}), waf({ maxBodyBytes: 1 << 20 }), { maxBodyBytes: 0 }), []);
  assert.equal(wafWeakenings(waf({}), waf({ mode: "Observe" }), { mode: "Block" })[0]?.kind, "certain");
  assert.deepEqual(wafWeakenings(waf({}), waf({ mode: "Block" }), { mode: "Observe" }), []);
  // A value the table does not know cannot be ranked.
  assert.equal(wafWeakenings(waf({ mode: "Bogus" as never }), waf({ mode: "Observe" }))[0]?.kind, "inherited");
  // Moving a policy to another target weakens the one it leaves.
  const moved = { ...waf({ mode: "Block" }), targetRef: { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: "other" } as const };
  assert.equal(wafWeakenings(waf({ mode: "Block" }), moved)[0]?.field, "targetRef");
  assert.equal(wafWeakenings(waf({ excludedRules: [942100] }), waf({ excludedRules: [942100, 942200] }))[0]?.to, "+ 942200");
  assert.equal(wafWeakenings(waf({ maxBodyBytes: 10 }), waf({ maxBodyBytes: 20 }))[0]?.field, "maxBodyBytes");
});

test("access: wider allow and shorter deny weaken", () => {
  const t = { targetRef: target };
  assert.equal(accessWeakenings({ ...t, allow: ["a"] }, { ...t, allow: ["a", "b"] })[0]?.field, "allow");
  assert.equal(accessWeakenings({ ...t, deny: ["a"] }, { targetRef: { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: "r" }, deny: ["a"] })[0]?.field, "targetRef");
  assert.equal(accessWeakenings({ ...t, deny: ["a"] }, { ...t })[0]?.field, "deny");
  assert.deepEqual(accessWeakenings({ ...t, allow: ["a", "b"] }, { ...t, allow: ["a"] }), []);
});

test("access: groups weaken as entries do", () => {
  const t = { targetRef: target };
  const g = (name: string, namespace?: string) => (namespace ? { name, namespace } : { name });
  assert.equal(accessWeakenings({ ...t, allowGroups: [g("a")] }, { ...t, allowGroups: [g("a"), g("b")] })[0]?.to, "+ @b");
  assert.equal(accessWeakenings({ ...t, allow: ["x"] }, { ...t, allow: ["x"], allowGroups: [g("a")] }).length, 1);
  // Groups alone set the allow list where nothing was: narrower, not wider.
  assert.deepEqual(accessWeakenings({ ...t }, { ...t, allowGroups: [g("a")] }), []);
  assert.equal(accessWeakenings({ ...t, allowGroups: [g("a")] }, { ...t })[0]?.to, "(inherit)");
  assert.equal(accessWeakenings({ ...t, denyGroups: [g("s", "mxwaf")] }, { ...t })[0]?.from, "- @mxwaf/s");
  assert.deepEqual(accessWeakenings({ ...t }, { ...t, denyGroups: [g("s", "mxwaf")] }), []);
});

test("rule impact follows the inventory, unknown is not none", () => {
  assert.equal(ruleImpact(undefined), "unknown");
  assert.equal(ruleImpact({ id: 1, blocks: true }), "relaxes");
  assert.equal(ruleImpact({ id: 1, releases: ["x"] }), "relaxes");
  assert.equal(ruleImpact({ id: 1, releases: [] }), "none");
});

test("hash routing round-trips and fails safe", () => {
  assert.deepEqual(parseHash(href.app("a-b", "c/d e")), { page: "app", namespace: "a-b", name: "c/d e", tab: "basic" });
  // A namespace segment that is no namespace's name (a path, `..`, too long) goes home: it would
  // be a path in API calls, and remembered.
  for (const bad of ["#/apps/%2E%2E/x", "#/apps/a%20b/x", "#/gateways/../edge", "#/policies/waf/%2e%2e", `#/apps/${"a".repeat(64)}/x`]) {
    assert.deepEqual(parseHash(bad), { page: "stats", tab: "traffic" }, bad);
  }
  assert.ok(isNamespace("a".repeat(63)) && !isNamespace("..") && !isNamespace("A") && !isNamespace(""));
  assert.deepEqual(parseHash(href.app("n", "r", "events")), { page: "app", namespace: "n", name: "r", tab: "events" });
  assert.deepEqual(parseHash(href.policyNew("waf", "n")), { page: "policy-new", kind: "waf", namespace: "n" });
  assert.deepEqual(parseHash(href.attack("log")), { page: "attack", tab: "log" });
  assert.deepEqual(parseHash(href.settings("audit")), { page: "settings", tab: "audit" });
  assert.deepEqual(parseHash(href.settings("api")), { page: "settings", tab: "api" });
  assert.deepEqual(parseHash(href.settings("alerting")), { page: "settings", tab: "alerting" });
  assert.deepEqual(parseHash(href.settings("quota")), { page: "settings", tab: "quota" });
  // An unknown tab falls back to the first; old addresses still land.
  assert.deepEqual(parseHash("#/attack/nope"), { page: "attack", tab: "events" });
  assert.deepEqual(parseHash("#/routes/n/r"), { page: "app", namespace: "n", name: "r", tab: "basic" });
  assert.deepEqual(parseHash("#/events"), { page: "attack", tab: "events" });
  assert.deepEqual(parseHash("#/routes/%E0%A4%A/x"), { page: "stats", tab: "traffic" });
  assert.deepEqual(parseHash("#/nope"), { page: "stats", tab: "traffic" });
});

test("combined impact is none only when every inventory agrees", () => {
  const quiet = new Map([[1, { id: 1 }]]);
  const loud = new Map([[1, { id: 1, blocks: true }]]);
  assert.equal(combinedImpact(1, [quiet]), "none");
  assert.equal(combinedImpact(1, [quiet, loud]), "relaxes");
  assert.equal(combinedImpact(1, [quiet, new Map()]), "unknown");
  assert.equal(combinedImpact(1, []), "unknown");
  assert.equal(combinedImpact(1, null), "unknown");
});

test("exclusions are as narrow as the signal allows", () => {
  assert.deepEqual(proposeExclusion({ id: "rule-942100", location: "ARGS:q" }), { kind: "target", rule: 942100, target: "ARGS:q" });
  assert.deepEqual(proposeExclusion({ id: "rule-942100", location: "BODY" }), { kind: "rule", rule: 942100 });
  assert.deepEqual(proposeExclusion({ id: "semantic-sqli", location: "ARGS:q" }), { kind: "semantic", semantic: "sqli", target: "ARGS:q" });
});

test("what cannot be narrowed safely offers no exclusion", () => {
  assert.equal(proposeExclusion({ id: "rule-949110", location: "ARGS:q" }), null);
  assert.equal(proposeExclusion({ id: "semantic-sqli" }), null);
  assert.equal(proposeExclusion({ id: "semantic-sqli", location: "REQUEST_HEADERS:x" }), null);
  assert.equal(proposeExclusion({ id: "semantic-unknown", location: "ARGS:q" }), null);
  assert.equal(proposeExclusion({ id: "body-not-parsed" }), null);
  assert.equal(proposeExclusion({ id: "rule-942100x" }), null);
});

test("applying an exclusion twice changes nothing and keeps the rest", () => {
  const ex = { kind: "target", rule: 942100, target: "ARGS:q" } as const;
  const once = applyExclusion(waf({ mode: "Block" }), ex);
  assert.deepEqual(once.excludedTargets, [{ rule: 942100, target: "ARGS:q" }]);
  assert.equal(once.mode, "Block");
  assert.equal(applyExclusion(once, ex), once);
});

test("a higher behaviour threshold or milder action weakens", () => {
  const b = (threshold: number, action: "Record" | "Challenge" | "Ban") => waf({ behavior: { score: { threshold, action } } });
  assert.equal(wafWeakenings(b(50, "Ban"), b(80, "Ban"))[0]?.field, "behavior.score");
  assert.equal(wafWeakenings(b(50, "Ban"), b(50, "Record"))[0]?.field, "behavior.score");
  assert.deepEqual(wafWeakenings(b(50, "Record"), b(20, "Ban")), []);
  assert.equal(wafWeakenings(waf({ behavior: { mode: "On" } }), waf({ behavior: { mode: "Off" } }))[0]?.field, "behavior.mode");
});

test("a shorter ban, another login endpoint, fewer statuses or a replacing block weaken", () => {
  const ban = (s: number) => waf({ behavior: { mode: "On", score: { threshold: 50, action: "Ban", banSeconds: s } } });
  assert.equal(wafWeakenings(ban(600), ban(60))[0]?.field, "behavior.score");
  assert.deepEqual(wafWeakenings(ban(60), ban(600)), []);
  const login = (path: string, failureStatuses: number[]) => waf({ behavior: { mode: "On", login: { threshold: 5, action: "Record", method: "POST", path, failureStatuses } } });
  assert.deepEqual(wafWeakenings(login("/login", [401]), login("/signin", [401])).map((w) => w.field), ["behavior.login.endpoint"]);
  assert.deepEqual(wafWeakenings(login("/login", [401, 403]), login("/login", [401])).map((w) => w.field), ["behavior.login.failureStatuses"]);
  assert.deepEqual(wafWeakenings(login("/login", [401]), login("/login", [401, 403])), []);
  // Set over nothing, a block short of all-Ban replaces whatever is inherited.
  const replacing = wafWeakenings(waf({}), login("/login", [401]));
  assert.deepEqual(replacing.map((w) => [w.field, w.kind]), [["behavior", "inherited"]]);
  // All-Ban is no exemption: huge thresholds or one-second bans still ask for less.
  const lax = { threshold: 4294967295, action: "Ban" as const, banSeconds: 1 };
  const allBan = waf({ behavior: { mode: "On", score: lax, scan: { ...lax, threshold: 32 }, enumeration: lax, login: { ...lax, method: "POST", path: "/l", failureStatuses: [401] } } });
  assert.deepEqual(wafWeakenings(waf({}), allBan).map((w) => w.kind), ["inherited"]);
  // Turning the layer on where it is known to be off asks for more, not less.
  assert.deepEqual(wafWeakenings(waf({}), allBan, { behavior: { mode: "Off" } } as never), []);
});

test("behaviour needs a mode, a threshold when on, and narrow exemptions", () => {
  const t = (zh: string) => zh;
  assert.equal(behaviorProblems({}, t).length, 0);
  assert.equal(behaviorProblems({ score: { threshold: 5, action: "Record" } }, t).length, 1);
  assert.equal(behaviorProblems({ mode: "On" }, t).length, 1);
  assert.equal(behaviorProblems({ mode: "Off" }, t).length, 0);
  assert.equal(behaviorProblems({ mode: "Off", exempt: ["10.0.0.0/7"] }, t).length, 1);
  assert.equal(behaviorProblems({ mode: "Off", exempt: ["10.0.0.0/8", "2001:db8::/32"] }, t).length, 0);
  assert.equal(behaviorProblems({ mode: "Off", exempt: ["2001:db8::/31"] }, t).length, 1);
  assert.equal(recordOnly({ kind: "Namespace" }), true);
  assert.equal(recordOnly({ kind: "Namespace" }, true), false);
  assert.equal(recordOnly({ group: "gateway.networking.k8s.io", kind: "Gateway", name: "g" }), false);
});

const rule = (r: Partial<BehaviorRate> = {}): BehaviorRate => ({ name: "api", path: "/api/", threshold: 100, windowSeconds: 60, action: "Limit", ...r });
const rates = (...rate: BehaviorRate[]) => waf({ behavior: { mode: "On", rate } });
const rateFields = (before: BehaviorRate[], after: BehaviorRate[]) => wafWeakenings(rates(...before), rates(...after)).map((w) => w.field);

test("a rate rule removed or renamed weakens", () => {
  assert.deepEqual(rateFields([rule()], []), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ name: "api2" })]), ["behavior.rate.api"]);
  // A rule added asks for more.
  assert.deepEqual(rateFields([rule()], [rule(), rule({ name: "login", path: "/login" })]), []);
  // Off before counted nothing.
  assert.deepEqual(wafWeakenings(waf({ behavior: { mode: "Off", rate: [rule()] } }), rates()).map((w) => w.field), []);
});

test("a higher rate threshold or a shorter window weakens; the reverse does not", () => {
  assert.deepEqual(rateFields([rule()], [rule({ threshold: 101 })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ windowSeconds: 59 })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ threshold: 50, windowSeconds: 120 })]), []);
});

test("a narrower path or other methods weaken unless provably wider", () => {
  assert.deepEqual(rateFields([rule()], [rule({ path: "/api/v1/" })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ path: "/other/" })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ pathMatch: "Exact" })]), ["behavior.rate.api"]);
  // A shorter prefix, or Exact to Prefix on the same path, counts more.
  assert.deepEqual(rateFields([rule()], [rule({ path: "/" })]), []);
  assert.deepEqual(rateFields([rule({ pathMatch: "Exact" })], [rule()]), []);
  // Prefix is the default when unset.
  assert.deepEqual(rateFields([rule({ pathMatch: "Prefix" })], [rule()]), []);
  assert.deepEqual(rateFields([rule()], [rule({ methods: ["POST"] })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ methods: ["POST"] })], [rule({ methods: ["GET"] })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ methods: ["POST"] })], [rule({ methods: ["GET", "POST"] })]), []);
  assert.deepEqual(rateFields([rule({ methods: ["POST"] })], [rule()]), []);
});

test("a weaker rate action, a shorter ban or Network to Address weakens", () => {
  assert.deepEqual(rateFields([rule({ action: "Ban", banSeconds: 600 })], [rule({ action: "Challenge" })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ action: "Challenge" })], [rule({ action: "Limit" })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ action: "Limit" })], [rule({ action: "Record" })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ action: "Record" })], [rule({ action: "Limit" })]), []);
  assert.deepEqual(rateFields([rule({ action: "Ban", banSeconds: 600 })], [rule({ action: "Ban", banSeconds: 60 })]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule({ action: "Ban", banSeconds: 60 })], [rule({ action: "Ban", banSeconds: 600 })]), []);
  assert.deepEqual(rateFields([rule({ per: "Network" })], [rule({ per: "Address" })]), ["behavior.rate.api"]);
  // Address is the default when unset.
  assert.deepEqual(rateFields([rule({ per: "Network" })], [rule()]), ["behavior.rate.api"]);
  assert.deepEqual(rateFields([rule()], [rule({ per: "Network" })]), []);
});

test("a rate-only behaviour block set over nothing may replace a stricter one", () => {
  const w = wafWeakenings(waf({}), rates(rule()));
  assert.deepEqual(w.map((x) => [x.field, x.kind]), [["behavior", "inherited"]]);
  assert.deepEqual(wafWeakenings(waf({}), rates(rule()), { behavior: { mode: "Off" } } as never), []);
});

test("rate rules are checked as the module and control plane check them", () => {
  const t = (zh: string) => zh;
  assert.deepEqual(rateProblems([rule()], t), []);
  assert.equal(behaviorProblems({ mode: "On", rate: [rule()] }, t).length, 0);
  assert.equal(rateProblems(Array.from({ length: 17 }, (_, i) => rule({ name: `r${i}` })), t).length, 1);
  assert.equal(rateProblems([rule(), rule()], t).length, 1);
  for (const name of ["", "API", "a_b", "a".repeat(64), "规则"]) assert.equal(rateProblems([rule({ name })], t).length, 1, name);
  assert.equal(rateProblems([rule({ name: "a".repeat(63) })], t).length, 0);
  for (const path of ["api", "/a b", "/a?x", "/a#x", "/%61pi", "/a;b", "/a\\b", "/a//b", "/./a", "/a/..", "/a/../b", "/商品/", "/\u007f", "/" + "a".repeat(1024)]) {
    assert.notEqual(ratePathProblem(path), null, path);
  }
  for (const path of ["/", "/api/", "/login", "/a.b/c..d/", "/API", "/a-b_c~!$&'()*+,=:@"]) assert.equal(ratePathProblem(path), null, path);
  assert.equal(rateProblems([rule({ methods: ["get"] })], t).length, 1);
  assert.equal(rateProblems([rule({ methods: ["ABCDEFGHIJKLMNOPQ"] })], t).length, 1);
  assert.equal(rateProblems([rule({ methods: Array.from({ length: 17 }, (_, i) => `M${"ABCDEFGHIJKLMNOPQ"[i]}`.replace(/\d/g, "")) })], t).length, 1);
  assert.equal(rateProblems([rule({ methods: ["GET", "POST"] })], t).length, 0);
  for (const threshold of [0, 1_000_001, 1.5]) assert.equal(rateProblems([rule({ threshold })], t).length, 1, String(threshold));
  for (const windowSeconds of [0, 3601]) assert.equal(rateProblems([rule({ windowSeconds })], t).length, 1);
  assert.equal(rateProblems([rule({ threshold: 1_000_000, windowSeconds: 3600 })], t).length, 0);
  assert.equal(rateProblems([rule({ action: "Ban" })], t).length, 1);
  assert.equal(rateProblems([rule({ action: "Ban", banSeconds: 86401 })], t).length, 1);
  assert.equal(rateProblems([rule({ action: "Ban", banSeconds: 86400 })], t).length, 0);
  assert.equal(rateProblems([rule({ action: "Limit", banSeconds: 60 })], t).length, 1);
});

test("Limit is offered to every policy; Ban and Challenge to Gateway policies or with routeActions", () => {
  const route = { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: "r" } as const;
  assert.deepEqual(rateActionsOffered(route, false), ["Record", "Limit"]);
  assert.deepEqual(rateActionsOffered(route, false, "Ban"), ["Record", "Limit", "Ban"]);
  assert.deepEqual(rateActionsOffered(route, true), ["Record", "Limit", "Challenge", "Ban"]);
  assert.deepEqual(rateActionsOffered({ group: "gateway.networking.k8s.io", kind: "Gateway", name: "g" }, false), ["Record", "Limit", "Challenge", "Ban"]);
  assert.equal(usesActions({ mode: "On", rate: [rule({ action: "Limit" })] }), false);
  assert.equal(usesActions({ mode: "On", rate: [rule({ action: "Ban", banSeconds: 1 })] }), true);
});

test("whether rate rules reach the data plane comes from the effective view", () => {
  const routeWith = (name: string, behavior: object, state = "applied"): Route => ({
    metadata: { namespace: "ns", name },
    attachments: [{ rules: [{ state: state as "applied", waf: { behavior } }] }],
  });
  assert.equal(rateDelivery([]).state, "unknown");
  // The installation's switch, when reported, decides even without route evidence.
  assert.equal(rateDelivery([], false).state, "held");
  assert.equal(rateDelivery([], true).state, "applied");
  assert.equal(rateDelivery([routeWith("a", { mode: "On", rate: [rule()], rateApplied: true })], false).state, "held");
  assert.equal(rateDelivery([routeWith("a", { mode: "On", settings: "masked" })]).state, "unknown");
  assert.equal(rateDelivery([routeWith("a", { mode: "On", rate: [rule()], rateApplied: true })]).state, "applied");
  // An unavailable route says false for reasons of its own.
  assert.equal(rateDelivery([routeWith("a", { mode: "On", rate: [rule()], rateApplied: false }, "unavailable")]).state, "unknown");
  const held = rateDelivery([routeWith("a", { mode: "On", rate: [rule()], rateApplied: false }), routeWith("b", { mode: "Off", notInEffect: "x" })]);
  assert.equal(held.state, "held");
  assert.deepEqual(held.notInEffect, ["ns/b"]);
});

test("attacker-controlled text cannot become a spreadsheet formula", () => {
  assert.equal(csvCell("=cmd()"), "\"'=cmd()\"");
  assert.equal(csvCell("+1"), "\"'+1\"");
  assert.equal(csvCell("@x"), "\"'@x\"");
  assert.equal(csvCell("a\"b"), "\"a\"\"b\"");
  assert.equal(csvCell("/api"), "\"/api\"");
});

test("the first namespace is one the caller can read", () => {
  // A tenant token: Gateways refused, two namespaces listed.
  assert.equal(firstNamespace(undefined, { items: ["a", "c"], truncated: false }), "a");
  // The Gateway's namespace has no routes of the caller's.
  assert.equal(firstNamespace("infra", { items: ["a"], truncated: false }), "a");
  assert.equal(firstNamespace("a", { items: ["c", "a"], truncated: false }), "a");
  // A cut list or none says nothing against the Gateway's.
  assert.equal(firstNamespace("infra", { items: ["a"], truncated: true }), "infra");
  assert.equal(firstNamespace("infra", undefined), "infra");
  assert.equal(firstNamespace(undefined, { items: [], truncated: false }), "default");
  // Remembered, and still readable: kept; no longer readable: not.
  assert.equal(firstNamespace("infra", { items: ["infra", "shop"], truncated: false }, "shop"), "shop");
  assert.equal(firstNamespace("infra", { items: ["infra"], truncated: false }, "gone"), "infra");
  // Where the routes are, not the Gateway's own namespace with its one redirect.
  const r = (ns: string) => ({ metadata: { namespace: ns, name: "x" } });
  assert.equal(firstNamespace("infra", { items: ["demo", "infra"], truncated: false }, null, [r("infra"), r("demo"), r("demo")]), "demo");
  // Routes of a namespace the caller cannot read do not count.
  assert.equal(firstNamespace("infra", { items: ["infra"], truncated: false }, null, [r("hidden"), r("hidden")]), "infra");
});
