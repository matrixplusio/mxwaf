import assert from "node:assert/strict";
import { test } from "node:test";
import type { HostDoc } from "../host/model.ts";
import { inspectProblem, inspectUnit, pageProblems, routesFollowing, setPages, setProxies, setWaf, sharedPages, sharedProxies, sharedWaf } from "./hostDefaults.ts";

const t = (_zh: string, en: string) => en;
const gw = (name: string, extra: object = {}) => ({ name, listeners: [{ name: "web", port: 80, routes: [{ name: "a" }, { name: "b", waf: { mode: "Block" } }] }], ...extra });
const doc = (...gateways: object[]): HostDoc => ({ gateways } as HostDoc);

test("a value the gateways share is shown; different ones are mixed", () => {
  assert.deepEqual(sharedWaf(doc(gw("a"), gw("b")), "mode"), { kind: "unset" });
  assert.deepEqual(sharedWaf(doc(gw("a", { waf: { mode: "Block" } }), gw("b", { waf: { mode: "Block" } })), "mode"), { kind: "same", value: "Block" });
  assert.deepEqual(sharedWaf(doc(gw("a", { waf: { mode: "Block" } }), gw("b")), "mode"), { kind: "mixed" });
  // Absent and empty both trust no proxy.
  assert.deepEqual(sharedProxies(doc(gw("a"), gw("b", { trustedProxies: [] }))), { kind: "unset" });
  assert.deepEqual(sharedProxies(doc(gw("a", { trustedProxies: ["192.0.2.0/24"] }), gw("b"))), { kind: "mixed" });
});

test("a save writes every gateway and keeps what it does not edit", () => {
  const d = doc(gw("a", { waf: { mode: "Observe", rawScan: "on" } }), gw("b"));
  const next = setWaf(d, "mode", "Block");
  assert.deepEqual(next.gateways.map((g) => g.waf), [{ mode: "Block", rawScan: "on" }, { mode: "Block" }]);
  const cleared = setWaf(next, "mode", undefined);
  assert.deepEqual(cleared.gateways[0]?.waf, { rawScan: "on" });
  assert.equal("waf" in (cleared.gateways[1] ?? {}), false);
  // The original is untouched.
  assert.equal(d.gateways[0]?.waf?.mode, "Observe");
  assert.deepEqual(setProxies(d, ["192.0.2.1"]).gateways.map((g) => g.trustedProxies), [["192.0.2.1"], ["192.0.2.1"]]);
  assert.equal("trustedProxies" in (setProxies(d, []).gateways[0] ?? {}), false);
});

test("routes with their own value do not follow the gateway", () => {
  assert.deepEqual(routesFollowing(doc(gw("a")), "mode"), { following: 1, total: 2 });
  assert.deepEqual(routesFollowing(doc(gw("a")), "level"), { following: 2, total: 2 });
});

test("the inspection limit stays within one byte and 16 MiB", () => {
  assert.equal(inspectProblem(undefined, t), null);
  // The file's bound is one byte, as the server and the CRD have it.
  assert.equal(inspectProblem(1, t), null);
  assert.equal(inspectProblem(1000, t), null);
  assert.equal(inspectProblem(16 * 1024 * 1024, t), null);
  assert.ok(inspectProblem(0, t));
  assert.ok(inspectProblem(1.5, t));
  assert.ok(inspectProblem(16 * 1024 * 1024 + 1, t));
});

test("error pages are checked as the control plane checks them", () => {
  assert.deepEqual(pageProblems([{ status: 404, contentType: "text/html", body: "<p>gone</p>" }], t), []);
  assert.equal(pageProblems([{ status: 500, contentType: "text/html", body: "x" }], t).length, 1);
  assert.equal(pageProblems([{ status: 404, contentType: "text/html", body: "x" }, { status: 404, contentType: "text/html", body: "y" }], t).length, 1);
  assert.equal(pageProblems([{ status: 404, contentType: "image/png", body: "x" }], t).length, 1);
  assert.equal(pageProblems([{ status: 404, contentType: "text/html", body: "" }], t).length, 1);
  // Bytes, not characters: 11000 three-byte characters are over 32 KiB; a default page of
  // some 18 KB is under it.
  assert.equal(pageProblems([{ status: 404, contentType: "text/plain", body: "页".repeat(11000) }], t).length, 1);
  assert.equal(pageProblems([{ status: 404, contentType: "text/html", body: "x".repeat(18_000) }], t).length, 0);
});

test("error pages are written sorted to every gateway, and cleared with the http block", () => {
  const d = doc(gw("a", { http: { http10: true } }), gw("b"));
  const next = setPages(d, [{ status: 503, contentType: "text/plain", body: "busy" }, { status: 404, contentType: "text/html", body: "gone" }]);
  assert.deepEqual(next.gateways[0]?.http, { http10: true, errorPages: [{ status: 404, contentType: "text/html", body: "gone" }, { status: 503, contentType: "text/plain", body: "busy" }] });
  assert.equal(sharedPages(next).kind, "same");
  const none = setPages(next, []);
  assert.deepEqual(none.gateways[0]?.http, { http10: true });
  assert.equal("http" in (none.gateways[1] ?? {}), false);
  assert.equal(sharedPages(none).kind, "unset");
});

test("the inspection limit shows in the largest whole unit", () => {
  assert.equal(inspectUnit(1000), "B");
  assert.equal(inspectUnit(65536), "KiB");
  assert.equal(inspectUnit(2 * 1024 * 1024), "MiB");
});
