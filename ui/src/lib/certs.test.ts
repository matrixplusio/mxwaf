import assert from "node:assert/strict";
import { test } from "node:test";
import type { ListenerCertificate } from "../api/types.ts";
import { certName, certStateLabel, daysText, expiryOf, firstNames } from "./certs.ts";

const t = (_zh: string, en: string) => en;
const zh = (z: string) => z;

test("certificate states: labels and tones", () => {
  assert.deepEqual(certStateLabel("expired", zh), { text: "已过期", tone: "bad" });
  assert.deepEqual(certStateLabel("critical", zh), { text: "严重", tone: "bad" });
  assert.deepEqual(certStateLabel("warning", zh), { text: "将到期", tone: "warn" });
  assert.deepEqual(certStateLabel("ok", zh), { text: "正常", tone: "good" });
  assert.deepEqual(certStateLabel("missing", zh), { text: "找不到 Secret", tone: "muted" });
  assert.deepEqual(certStateLabel("unreadable", zh), { text: "读不出证书", tone: "muted" });
  // One a newer control plane adds is not shown as OK.
  assert.equal(certStateLabel("revoked" as never, zh).tone, "muted");
});

test("certificate names: a Secret, or the control plane's own", () => {
  assert.equal(certName({ namespace: "edge", name: "wild" }, t), "edge/wild");
  assert.equal(certName({ file: "xDS" }, zh), "控制面：xDS");
  assert.equal(certName({ file: "management API" }, zh), "控制面：管理接口");
  assert.equal(certName({ file: "management API" }, t), "Control plane: management API");
  assert.equal(certName({ file: "other" }, zh), "控制面：other");
});

test("first few names", () => {
  assert.deepEqual(firstNames(undefined), { shown: [], rest: 0 });
  assert.deepEqual(firstNames(["a", "b"]), { shown: ["a", "b"], rest: 0 });
  assert.deepEqual(firstNames(["a", "b", "c", "d", "e"]), { shown: ["a", "b", "c"], rest: 2 });
});

test("a listener's name matches its expiry; bare names are the Gateway's namespace", () => {
  const list: ListenerCertificate[] = [
    { namespace: "edge", name: "wild", state: "ok", daysLeft: 70 },
    { namespace: "certs", name: "wild", state: "warning", daysLeft: 9 },
    { namespace: "certs", name: "gone", state: "missing" },
  ];
  assert.equal(expiryOf("wild", "edge", list)?.daysLeft, 70);
  assert.equal(expiryOf("certs/wild", "edge", list)?.daysLeft, 9);
  assert.equal(expiryOf("gone", "certs", list)?.state, "missing");
  assert.equal(expiryOf("gone", "edge", list), undefined);
  assert.equal(expiryOf("wild", "other", list), undefined);
  assert.equal(expiryOf("wild", "edge", undefined), undefined);
  assert.equal(expiryOf("wild", "edge", []), undefined);
});

test("days left", () => {
  assert.equal(daysText(undefined, "missing", t), "—");
  assert.equal(daysText(12, "warning", zh), "12 天");
  assert.equal(daysText(0, "critical", zh), "不到 1 天");
  // The API rounds toward zero: expired hours ago says 0.
  assert.equal(daysText(0, "expired", zh), "已过期");
  assert.equal(daysText(-3, "expired", zh), "已过期 3 天");
});

test("a host's listener certificates are named by listener", () => {
  assert.equal(certName({ namespace: "file", name: "https.c0" }, t), "Listener https · #1");
  assert.equal(certName({ namespace: "file", name: "web.tls.c2" }, t), "Listener web.tls · #3");
  assert.equal(certName({ namespace: "file", name: "odd" }, t), "file/odd");
  assert.equal(certStateLabel("missing", t, true).text, "File not found");
  assert.equal(certStateLabel("missing", t).text, "Secret not found");
});
