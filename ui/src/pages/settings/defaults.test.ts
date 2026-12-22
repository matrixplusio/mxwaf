import assert from "node:assert/strict";
import { test } from "node:test";
import type { DefaultsSettings } from "../../api/types.ts";
import {
  KIB,
  MIB,
  canonical,
  changeNote,
  changeValue,
  changesOf,
  formOf,
  formProblems,
  formatBytes,
  hostProxyProblem,
  proxyLocal,
  proxyProblem,
  proxyWide,
  reasonProblem,
  revisionSummary,
  sameSettings,
  settingsOf,
  uncovered,
  valueText,
  warningText,
} from "./defaults.ts";

const t = (_zh: string, en: string) => en;
const zh = (z: string) => z;
const builtIn: DefaultsSettings = { mode: "Observe", level: "Balanced", inspectBodyBytes: MIB };
const limits = { minInspectBodyBytes: 64 * KIB, maxInspectBodyBytes: 16 * MIB, maxTrustedProxies: 64 };

test("sizes are shown exactly in KiB or MiB, bytes otherwise", () => {
  assert.equal(formatBytes(MIB), "1 MiB");
  assert.equal(formatBytes(16 * MIB), "16 MiB");
  assert.equal(formatBytes(1536 * KIB), "1536 KiB");
  assert.equal(formatBytes(64 * KIB), "64 KiB");
  assert.equal(formatBytes(100000), "100,000 B");
});

test("a form round-trips the settings, unset fields staying unset", () => {
  for (const s of [{}, { mode: "Block", level: "Strict", inspectBodyBytes: 256 * KIB, trustedProxies: ["192.0.2.0/24", "2001:db8::/32"] }] as DefaultsSettings[]) {
    assert.deepEqual(settingsOf(formOf(s, builtIn)), s);
  }
  const f = formOf({}, builtIn);
  assert.equal(f.mode, "");
  assert.equal(f.inspectSet, false);
  // The built-in limit fills the input, ready to change.
  assert.equal(f.amount, 1);
  assert.equal(f.unit, "MiB");
  // A list chosen but empty is no list.
  assert.deepEqual(settingsOf({ ...f, proxiesSet: true, proxies: " \n " }), {});
  // Commas and spaces separate too.
  assert.deepEqual(settingsOf({ ...f, proxiesSet: true, proxies: "192.0.2.1, 198.51.100.0/24\n" }).trustedProxies, ["192.0.2.1", "198.51.100.0/24"]);
  // Not a KiB multiple: kept in bytes.
  assert.equal(formOf({ inspectBodyBytes: 100000 }, builtIn).unit, "B");
});

test("trusted proxies are refused as the server refuses them", () => {
  for (const ok of ["192.0.2.10", "198.51.100.0/24", "10.0.0.0/16", "2001:db8::/48", "2001:db8::1"]) assert.equal(proxyProblem(ok, t), null, ok);
  for (const bad of ["0.0.0.0/0", "::/0", "127.0.0.1", "127.0.0.0/8", "::1", "169.254.1.1", "fe80::1", [224, 0, 0, 1].join("."), "ff02::1", "0.0.0.0", "::", "10.0.0.1/8", "::ffff:192.0.2.1", "fe80::1%eth0", "192.0.2.1/33", "example.com", ["010", "0", "0", "1"].join(".")]) {
    assert.notEqual(proxyProblem(bad, t), null, bad);
  }
});

test("form problems: limits, count, duplicates in any spelling", () => {
  const f = formOf({}, builtIn);
  assert.deepEqual(formProblems(f, limits, t), []);
  assert.equal(formProblems({ ...f, inspectSet: true, amount: 32, unit: "KiB" }, limits, t).length, 1);
  assert.equal(formProblems({ ...f, inspectSet: true, amount: 17, unit: "MiB" }, limits, t).length, 1);
  assert.equal(formProblems({ ...f, inspectSet: true, amount: undefined }, limits, t).length, 1);
  assert.deepEqual(formProblems({ ...f, inspectSet: true, amount: 16, unit: "MiB" }, limits, t), []);
  // Unset, the amount is not looked at.
  assert.deepEqual(formProblems({ ...f, inspectSet: false, amount: 1, unit: "KiB" }, limits, t), []);
  const dup = formProblems({ ...f, proxiesSet: true, proxies: "192.0.2.1\n192.0.2.1/32\n2001:db8::1\n2001:0db8:0:0::1" }, limits, t);
  assert.equal(dup.length, 2);
  const many = Array.from({ length: 65 }, (_, i) => `192.0.2.${i}`).join("\n");
  assert.ok(formProblems({ ...f, proxiesSet: true, proxies: many }, limits, t).some((p) => p.includes("At most 64")));
  assert.ok(formProblems({ ...f, proxiesSet: true, proxies: "0.0.0.0/0" }, limits, t)[0]?.startsWith("0.0.0.0/0: "));
});

test("wide ranges are flagged as the server warns", () => {
  assert.equal(proxyWide("10.0.0.0/8"), true);
  assert.equal(proxyWide("172.16.0.0/12"), true);
  assert.equal(proxyWide("192.168.0.0/16"), true);
  assert.equal(proxyWide(`${[100, 64, 0, 0].join(".")}/10`), true);
  assert.equal(proxyWide("fc00::/7"), true);
  assert.equal(proxyWide(`${[198, 18, 0, 0].join(".")}/15`), true);
  assert.equal(proxyWide("2001:db8::/31"), true);
  assert.equal(proxyWide("10.0.4.0/24"), false);
  assert.equal(proxyWide("192.168.1.0/24"), false);
  assert.equal(proxyWide("2001:db8::/48"), false);
  assert.equal(proxyWide("0.0.0.0/0"), false);
});

test("settings compare as stored: one spelling, any order", () => {
  assert.ok(sameSettings({ trustedProxies: ["192.0.2.1", "198.51.100.0/24"] }, { trustedProxies: ["198.51.100.0/24", "192.0.2.1/32"] }));
  assert.ok(!sameSettings({ mode: "Observe" }, {}));
  assert.equal(canonical({}), canonical({ trustedProxies: [] }));
});

test("a reason is one line of plain text with a letter or a number", () => {
  assert.equal(reasonProblem("换 CDN 出口 / new CDN egress", t), null);
  assert.notEqual(reasonProblem("", t), null);
  assert.notEqual(reasonProblem("   ", t), null);
  assert.notEqual(reasonProblem("line\nbreak", t), null);
  assert.notEqual(reasonProblem("tab\there", t), null);
  assert.notEqual(reasonProblem("!!!", t), null);
  assert.notEqual(reasonProblem("x".repeat(501), t), null);
  assert.equal(reasonProblem("字".repeat(500), t), null);
});

test("changes are worked out and worded as the server words them", () => {
  const c = changesOf({}, { mode: "Block", level: "Relaxed", inspectBodyBytes: 256 * KIB, trustedProxies: ["192.0.2.0/24"] }, builtIn);
  assert.deepEqual(c.map((x) => [x.field, x.from, x.to, x.kind]), [
    ["mode", "observe", "block", "tightens"],
    ["level", "balanced", "relaxed", "relaxes"],
    ["inspectBodyBytes", String(MIB), String(256 * KIB), "relaxes"],
    ["trustedProxies", "none", "192.0.2.0/24", "relaxes"],
  ]);
  // Built-in and set to the same: no change.
  assert.deepEqual(changesOf({}, { mode: "Observe", level: "Balanced", inspectBodyBytes: MIB }, builtIn), []);
  // A narrower range is held by a wider one: only availability.
  const narrow = changesOf({ trustedProxies: ["192.0.2.0/24"] }, { trustedProxies: ["192.0.2.0/26"] }, builtIn);
  assert.deepEqual(narrow.map((x) => x.kind), ["availability"]);
  assert.match(changeNote(narrow[0]!, t), /^Clients behind 192\.0\.2\.0\/24/);
  const swap = changesOf({ trustedProxies: ["192.0.2.0/24"] }, { trustedProxies: ["198.51.100.0/24"] }, builtIn);
  assert.deepEqual(swap.map((x) => x.kind), ["relaxes", "availability"]);
  assert.match(changeNote(swap[0]!, t), /^Hosts in 198\.51\.100\.0\/24/);
  assert.equal(changeValue("mode", "block", zh), "拦截");
  assert.equal(changeValue("inspectBodyBytes", String(MIB), t), "1 MiB");
  assert.equal(changeValue("trustedProxies", "none", t), "No proxy trusted");
  assert.deepEqual(uncovered(["192.0.2.0/26", "198.51.100.1"], ["192.0.2.0/24"]), ["198.51.100.1"]);
});

test("unknown notes and warnings are shown as sent", () => {
  assert.equal(changeNote({ field: "mode", from: "x", to: "y", kind: "availability", note: "as sent" }, t), "as sent");
  assert.equal(warningText("trusted proxy range 10.0.0.0/8 is wide: any host in it, pods of the cluster included, can name its own client address", zh), "可信代理 10.0.0.0/8 范围太宽：其中任何主机（包括集群里的 Pod）都能自报客户端地址");
  assert.equal(warningText("brand new", zh), "brand new");
});

test("a revision is summed up a line a field, unset as built-in", () => {
  const r = { time: "", by: "x", relaxes: false, before: {}, after: { mode: "Block", trustedProxies: ["192.0.2.1"] } } as const;
  assert.deepEqual(revisionSummary({ ...r, before: {}, after: { ...r.after, trustedProxies: [...r.after.trustedProxies] } }, builtIn, t), [
    "Default mode: built-in (Observe) → Block",
    "Trusted proxies: +192.0.2.1",
  ]);
  const many = { time: "", by: "x", relaxes: true, before: { trustedProxies: ["192.0.2.1", "192.0.2.2", "192.0.2.3"] }, after: { trustedProxies: ["192.0.2.4"] } };
  assert.deepEqual(revisionSummary(many, builtIn, t), ["Trusted proxies: +1 −3"]);
  const cleared = { time: "", by: "x", relaxes: false, before: { trustedProxies: ["192.0.2.1"] }, after: {} };
  assert.deepEqual(revisionSummary(cleared, builtIn, t), ["Trusted proxies: −192.0.2.1 (none trusted)"]);
  assert.equal(valueText("inspectBodyBytes", { inspectBodyBytes: 2 * MIB }, builtIn, t), "2 MiB");
});

test("the host takes a balancer on its own loopback, with a warning", () => {
  const t = (_zh: string, en: string) => en;
  for (const ok of ["127.0.0.1/32", "127.0.0.1", "::1", "169.254.1.1", "192.0.2.10", "2001:db8::/48"]) assert.equal(hostProxyProblem(ok, t), null, ok);
  for (const bad of ["0.0.0.0/0", "::/0", "0.0.0.0", "::", "192.0.2.300", "not-an-address"]) assert.notEqual(hostProxyProblem(bad, t), null, bad);
  assert.equal(proxyLocal("127.0.0.1/32"), true);
  assert.equal(proxyLocal("::1"), true);
  assert.equal(proxyLocal("192.0.2.10"), false);
  assert.notEqual(proxyProblem("127.0.0.1/32", t), null);
});
