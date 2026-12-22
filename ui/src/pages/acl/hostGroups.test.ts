import assert from "node:assert/strict";
import { test } from "node:test";
import { accessText, setAccess, type HostDoc, type HostGateway } from "../host/model.ts";
import { hostGroupProblems, nameProblem, putGroup, removeGroup, usesOf } from "./hostGroups.ts";

const t = (_zh: string, en: string) => en;
const doc = (): HostDoc => ({
  gateways: [{
    name: "main",
    access: { denyGroups: ["bad"] },
    listeners: [{ name: "web", port: 443, routes: [{ name: "wiki", access: { allowGroups: ["office"] } }] }],
  }],
  ipGroups: [{ name: "office", description: "Office", entries: ["203.0.113.0/24"], note: "kept" }, { name: "bad", entries: [] }],
} as HostDoc);

test("group names follow the file's rule and do not repeat", () => {
  assert.equal(nameProblem("office-egress", [], t), null);
  for (const bad of ["", "-a", "a-", "Office", "a_b", "x".repeat(64)]) assert.ok(nameProblem(bad, [], t), bad);
  assert.ok(nameProblem("office", ["office"], t));
});

test("group contents are checked before the server", () => {
  assert.deepEqual(hostGroupProblems({ name: "g", entries: ["192.0.2.0/24", "2001:db8::/32"] }, t), []);
  assert.equal(hostGroupProblems({ name: "g", entries: ["192.0.2.1/33"] }, t).length, 1);
  assert.equal(hostGroupProblems({ name: "g", entries: ["192.0.2.1", "192.0.2.1"] }, t).length, 1);
  assert.equal(hostGroupProblems({ name: "g", entries: Array.from({ length: 1025 }, (_, i) => `10.0.${i >> 8}.${i & 255}`) }, t).length, 1);
  // Bytes, as the server counts: 256 ASCII fit, 86 Chinese characters do not.
  assert.deepEqual(hostGroupProblems({ name: "g", description: "a".repeat(256) }, t), []);
  assert.equal(hostGroupProblems({ name: "g", description: "a".repeat(257) }, t).length, 1);
  assert.equal(hostGroupProblems({ name: "g", description: "a\nb" }, t).length, 1);
});

test("a group's uses are every list naming it", () => {
  assert.deepEqual(usesOf(doc(), "office"), [{ where: "main/web/wiki", list: "allow" }]);
  assert.deepEqual(usesOf(doc(), "bad"), [{ where: "main", list: "deny" }]);
  assert.deepEqual(usesOf(doc(), "none"), []);
});

test("an edit keeps the name and unknown fields; the last removal drops the key", () => {
  const d = putGroup(doc(), 0, { name: "renamed", description: "", entries: ["198.51.100.0/24"] });
  assert.deepEqual(d.ipGroups?.[0], { name: "office", entries: ["198.51.100.0/24"], note: "kept" });
  const added = putGroup(doc(), null, { name: "new", entries: [] });
  assert.equal(added.ipGroups?.length, 3);
  const none = removeGroup(removeGroup(doc(), 0), 0);
  assert.equal("ipGroups" in none, false);
});

test("access lists with groups read and write", () => {
  const g = { name: "x" } as HostGateway;
  const onlyGroups = setAccess(g, null, [], { allow: ["office"], deny: ["bad"] });
  assert.deepEqual(onlyGroups.access, { allowGroups: ["office"], denyGroups: ["bad"] });
  assert.equal(accessText(onlyGroups.access, t), "Allow 1 group only · Deny 1 group");
  assert.equal(accessText({ allow: ["192.0.2.1"], allowGroups: ["a", "b"] }, t), "Allow 1 + 2 groups only");
  const cleared = setAccess(onlyGroups, null, [], { allow: null, deny: [] });
  assert.equal("access" in cleared, false);
  // Without groups given, the lists' groups stay.
  assert.deepEqual(setAccess(onlyGroups, ["192.0.2.1"], []).access, { allow: ["192.0.2.1"], allowGroups: ["office"], denyGroups: ["bad"] });
});

test("a description is limited in bytes, as the server counts", () => {
  const g = (description: string) => ({ name: "g", entries: ["10.0.0.0/8"], description });
  assert.equal(hostGroupProblems(g("中".repeat(85)), t).length, 0);
  assert.equal(hostGroupProblems(g("中".repeat(86)), t).length, 1);
  assert.equal(hostGroupProblems(g("a\u202Eb"), t).length, 1);
});
