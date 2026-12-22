import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, PROBLEM_CHANGED, PROBLEM_RELAXES } from "../../api/backend.ts";
import { mockDigest, mockHost, relaxations } from "../../api/mockHost.ts";
import {
  accessText,
  asDoc,
  backendChanges,
  carriesConsole,
  changeCount,
  effectiveMode,
  expiryOf,
  frontOf,
  putRoute,
  removeListener,
  setFront,
  setAccess,
  setMode,
  withKind,
  type HostDoc,
  type HostGateway,
} from "./model.ts";

const doc = (): HostDoc =>
  asDoc({
    gateways: [{
      name: "main",
      settings: { kept: true },
      listeners: [{ name: "web", port: 443, extra: 1, tls: { certificates: [{ certFile: "/a", keyFile: "/b" }], minVersion: "1.3" }, routes: [{ name: "app", timeouts: { request: "10s" } }] }],
    }],
    unknownTop: [1, 2],
  }) as HostDoc;

test("a document the console cannot follow is not edited", () => {
  assert.equal(asDoc(null), null);
  assert.equal(asDoc({ gateways: {} }), null);
  assert.equal(asDoc({ gateways: [{ name: 1 }] }), null);
  assert.equal(asDoc({ gateways: [{ name: "g", listeners: [{ name: "l" }] }] }), null);
  assert.deepEqual(asDoc({ gateways: [{ name: "g" }] })?.gateways[0]?.listeners, []);
});

test("edits keep the fields the console does not know", () => {
  const d = doc();
  const next = putRoute(d, 0, 0, 0, { ...d.gateways[0]!.listeners[0]!.routes![0]!, hostnames: ["x.example"] });
  assert.deepEqual((next as Record<string, unknown>).unknownTop, [1, 2]);
  assert.deepEqual(next.gateways[0]!.settings, { kept: true });
  const l = next.gateways[0]!.listeners[0]!;
  assert.equal(l.extra, 1);
  assert.equal(l.tls?.minVersion, "1.3");
  assert.deepEqual(l.routes![0]!.timeouts, { request: "10s" });
  // The original is untouched.
  assert.equal(d.gateways[0]!.listeners[0]!.routes![0]!.hostnames, undefined);
  assert.equal(removeListener(d, 0, 0).gateways[0]!.listeners.length, 0);
  assert.equal(d.gateways[0]!.listeners.length, 1);
});

test("what is in front is one kind at a time", () => {
  const g: HostGateway = { name: "g", listeners: [], trustedProxies: ["10.0.0.0/8"] };
  assert.equal(frontOf(g), "l7");
  const l4 = setFront(g, "l4", ["10.0.0.0/24"]);
  assert.equal(frontOf(l4), "l4");
  assert.equal(l4.trustedProxies, undefined);
  assert.deepEqual(l4.proxyProtocol, { from: ["10.0.0.0/24"] });
  const none = setFront(l4, "none", []);
  assert.equal(frontOf(none), "none");
  assert.equal(none.proxyProtocol, undefined);
  assert.equal(frontOf({ ...g, proxyProtocol: { from: ["10.0.0.1"] } }), "both");
});

test("changing a listener's kind drops what the old kind had", () => {
  const l = doc().gateways[0]!.listeners[0]!;
  const tcp = withKind(l, "tcp");
  assert.equal(tcp.tls, undefined);
  assert.equal(tcp.routes, undefined);
  assert.equal(tcp.tcp?.name, "web");
  const http = withKind(tcp, "http");
  assert.equal(http.tcp, undefined);
  assert.equal(http.tls, undefined);
  assert.deepEqual(http.routes, []);
  assert.deepEqual(withKind(http, "https").tls, { certificates: [] });
});

test("a route's mode is its own, else its gateway's, else Observe", () => {
  const g: HostGateway = { name: "g", listeners: [] };
  assert.deepEqual(effectiveMode(g, undefined), { mode: "Observe", inherited: true });
  const blocking = setMode(g, "Block");
  assert.deepEqual(effectiveMode(blocking, { name: "r" }), { mode: "Block", inherited: true });
  assert.deepEqual(effectiveMode(blocking, { name: "r", waf: { mode: "Off" } }), { mode: "Off", inherited: false });
  // Clearing the mode keeps the rest of the WAF settings and drops an empty object.
  assert.deepEqual(setMode({ name: "r", waf: { mode: "Block", level: "Strict" } }, "").waf, { level: "Strict" });
  assert.equal(setMode({ name: "r", waf: { mode: "Block" } }, "").waf, undefined);
});

test("expiry is red within 3 days and when past, amber within 14", () => {
  const now = Date.parse("2026-12-19T00:00:00Z");
  const at = (days: number) => new Date(now + days * 86_400_000).toISOString();
  assert.equal(expiryOf(at(-1), now).tone, "bad");
  assert.equal(expiryOf(at(2.5), now).tone, "bad");
  assert.equal(expiryOf(at(10), now).tone, "warn");
  assert.equal(expiryOf(at(30), now).tone, "good");
  assert.equal(expiryOf(undefined, now).tone, "unknown");
  assert.equal(expiryOf("not a time", now).tone, "unknown");
});

test("the sample backend lists what relaxes and refuses a stale base", async () => {
  const before = { gateways: [{ name: "g", waf: { mode: "Block" }, listeners: [] }] };
  assert.deepEqual(relaxations(before, { gateways: [{ name: "g", waf: { mode: "Observe" }, listeners: [] }] }).map((r) => r.where), ["gateways[g].waf.mode"]);
  assert.deepEqual(relaxations(before, { gateways: [{ name: "g", waf: { mode: "Block" }, trustedProxies: ["10.0.0.0/8"], listeners: [] }] }).length, 1);
  assert.match(mockDigest("x"), /^[0-9a-f]{64}$/);

  const host = mockHost();
  const c = await host.hostConfig();
  await assert.rejects(host.putHostConfig({ document: c.document!, base: "0".repeat(64) }), (e: ApiError) => e.status === 409 && e.type === PROBLEM_CHANGED);
  const relaxed = JSON.parse(JSON.stringify(c.document)) as { gateways: { waf?: { mode: string } }[] };
  relaxed.gateways[0]!.waf = { mode: "Off" };
  await assert.rejects(host.putHostConfig({ document: relaxed, base: c.digest }),
    (e: ApiError) => e.status === 409 && e.type === PROBLEM_RELAXES && (e.relaxations ?? []).some((r) => r.where.endsWith(".waf.mode")));
  const w = await host.putHostConfig({ document: c.document!, base: c.digest });
  assert.equal(w.digest, c.digest);
  assert.equal((await host.hostHistory()).items.length, 2);
  // A file a listener names cannot be deleted.
  await assert.rejects(host.deleteHostFile("certificates", "intranet"), (e: { status: number }) => e.status === 409);
});

test("the sample backend asks to confirm replacing a CA in use, and previews a restore by id", async () => {
  const host = mockHost();
  const pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
  await assert.rejects(host.putHostFile("cas", "internal-ca", { certificate: pem }),
    (e: ApiError) => e.status === 409 && e.type === PROBLEM_RELAXES && (e.relaxations ?? []).length > 0);
  await assert.rejects(host.putHostFile("cas", "internal-ca", { certificate: pem, confirmRelax: true, reason: " " }),
    (e: ApiError) => e.type === PROBLEM_RELAXES);
  const f = await host.putHostFile("cas", "internal-ca", { certificate: pem, confirmRelax: true, reason: "rotated" });
  assert.equal(f.name, "internal-ca");
  // A CA nothing names, and a listener's certificate, are replaced without asking.
  await host.putHostFile("cas", "spare", { certificate: pem });
  await host.putHostFile("cas", "spare", { certificate: pem });
  await host.putHostFile("certificates", "intranet", { certificate: pem, privateKey: "-----BEGIN TEST-----" });

  const c = await host.hostConfig();
  await host.putHostConfig({ document: c.document!, base: c.digest });
  const [kept] = (await host.hostHistory()).items;
  assert.deepEqual(await host.checkHostRestore(kept!.id), { problems: [], relaxations: [] });
  await assert.rejects(host.checkHostRestore("1-" + "0".repeat(64)), (e: ApiError) => e.status === 404);
});

test("access lists: unset, a list, and an empty allow list are three different things", () => {
  const t = (zh: string) => zh;
  const g = { name: "main", listeners: [], access: { deny: ["203.0.113.9"], note: 1 } } as HostGateway;
  const narrowed = setAccess(g, ["10.0.0.0/24"], ["203.0.113.9"]);
  assert.deepEqual(narrowed.access, { deny: ["203.0.113.9"], note: 1, allow: ["10.0.0.0/24"] });
  const none = setAccess(narrowed, null, []);
  assert.deepEqual(none.access, { note: 1 });
  const cleared = setAccess({ name: "x", access: { allow: ["10.0.0.1"] } } as HostGateway, null, []);
  assert.equal(cleared.access, undefined);
  assert.deepEqual(setAccess({ name: "x" } as HostGateway, [], []).access, { allow: [] });
  assert.equal(accessText(undefined, t), null);
  assert.match(accessText({ allow: [] }, t) ?? "", /全部拒绝/);
});

test("the sample backend counts a wider allow list or a dropped deny entry as relaxing", () => {
  const gw = (access: unknown) => ({ gateways: [{ name: "main", access, listeners: [{ name: "web", port: 80, routes: [{ name: "app", access }] }] }] });
  const r = relaxations(gw({ allow: ["10.0.0.0/24"], deny: ["203.0.113.9"] }), gw({ allow: ["10.0.0.0/24", "10.0.0.99"] }));
  const where = r.map((x) => x.where);
  assert.ok(where.includes("gateways[main].access.allow"));
  assert.ok(where.includes("gateways[main].access.deny"));
  assert.ok(where.includes("gateways[main].listeners[web].routes[app].access.deny"));
  assert.deepEqual(relaxations(gw({ allow: ["10.0.0.0/24", "10.0.0.99"] }), gw({ allow: ["10.0.0.0/24"], deny: ["10.0.0.5"] })), []);
});

test("changeCount counts each gateway, listener and route touched once", () => {
  const base = {
    gateways: [{
      name: "main",
      listeners: [
        { name: "web", port: 80, routes: [{ name: "a", pathPrefix: "/" }, { name: "b", pathPrefix: "/b" }] },
        { name: "ssh", port: 2222 },
      ],
    }],
    ipGroups: [{ name: "office", entries: ["10.0.0.0/8"] }],
  };
  const loaded = asDoc(base)!;
  const same = asDoc(base)!;
  assert.equal(changeCount(same, loaded), 0);

  const d = asDoc(base)!;
  const g = d.gateways[0]!;
  const web = g.listeners[0]!;
  g.access = { allow: ["10.0.0.0/8"] };
  web.routes![1]!.pathPrefix = "/c";
  web.routes!.push({ name: "c", pathPrefix: "/x" });
  g.listeners.splice(1, 1);
  d.ipGroups![0]!.entries = ["203.0.113.0/24"];
  // gateway field, route b changed, route c added, listener ssh removed, ipGroups changed.
  assert.equal(changeCount(d, loaded), 5);
});

test("a route that may carry the console: loopback backend or the page's host name", () => {
  const ep = (host: string) => ({ name: "b", endpoints: [{ host, port: 9444 }] });
  for (const h of ["127.0.0.1", "127.1.2.3", "localhost", "LOCALHOST", "::1", "[::1]"]) assert.equal(carriesConsole({ name: "r", backend: ep(h) }), true, h);
  assert.equal(carriesConsole({ name: "r", backend: ep("10.0.0.21") }), false);
  assert.equal(carriesConsole({ name: "r", backends: [ep("10.0.0.21"), ep("127.0.0.1")] }), true);
  assert.equal(carriesConsole({ name: "r", hostnames: ["waf.example.com"], backend: ep("10.0.0.21") }, "WAF.example.com"), true);
  assert.equal(carriesConsole({ name: "r", hostnames: ["*.example.com"], backend: ep("10.0.0.21") }, "waf.example.com"), true);
  assert.equal(carriesConsole({ name: "r", hostnames: ["app.example.com"], backend: ep("10.0.0.21") }, "waf.example.com"), false);
  assert.equal(carriesConsole(undefined, "waf.example.com"), false);
});

test("backend changes: addresses, HTTPS on or off, CA, SNI", () => {
  const tls: { serverName?: string; caFile?: string; systemCA?: boolean } = { serverName: "localhost", caFile: "/etc/mxwaf-pki/server-ca.crt" };
  const was = { name: "console", backend: { name: "c", endpoints: [{ host: "127.0.0.1", port: 9444 }], tls } };
  const edit = (f: (r: typeof was) => void) => {
    const r = structuredClone(was);
    f(r);
    return backendChanges(was, r);
  };
  assert.deepEqual(edit(() => {}), []);
  assert.deepEqual(edit((r) => { (r as { name: string }).name = "x"; }), []);
  assert.deepEqual(edit((r) => { delete (r.backend as { tls?: unknown }).tls; }), ["tlsOff"]);
  assert.deepEqual(edit((r) => { r.backend.endpoints[0]!.port = 9443; }), ["endpoints"]);
  assert.deepEqual(edit((r) => { r.backend.tls = { serverName: "localhost", systemCA: true }; }), ["ca"]);
  assert.deepEqual(edit((r) => { r.backend.tls = { ...tls, serverName: "other" }; }), ["sni"]);
  assert.deepEqual(backendChanges({ name: "a", backend: { name: "c", endpoints: [] } }, { name: "a", backend: { name: "c", endpoints: [], tls } }), ["tlsOn"]);
});
