import assert from "node:assert/strict";
import { test } from "node:test";
import type { HostFile } from "../../api/types.ts";
import { asDoc, clone, type HostDoc, type HostRoute } from "./model.ts";
import { applySite, certsFor, covers, forwardsDiffer, isFixed, isHttpsRedirect, newBackendName, removeSite, siteName, sitesOf, uncovered, type SitePlan } from "./sites.ts";

const be = (name: string, port = 8080) => ({ name, endpoints: [{ host: "10.0.0.21", port }] });

// The shape of the test host: an HTTP listener with one site, an HTTPS one with the same site on
// several paths and a console route, and a TCP listener.
const doc = (): HostDoc =>
  asDoc({
    gateways: [{
      name: "main",
      listeners: [
        { name: "http", port: 80, routes: [{ name: "app", hostnames: ["site.test"], pathPrefix: "/", backend: be("echo") }] },
        {
          name: "https", port: 443, tls: { certificates: [{ certFile: "/c/site.pem", keyFile: "/c/site.key" }] },
          routes: [
            { name: "console", hostnames: ["console.test"], pathPrefix: "/", backend: { name: "console", endpoints: [{ host: "127.0.0.1", port: 9443 }], tls: { serverName: "localhost", caFile: "/x/ca.crt" } } },
            { name: "api", hostnames: ["site.test"], pathPrefix: "/api", backend: be("api") },
            { name: "app-tls", hostnames: ["Site.test"], pathPrefix: "/", backend: be("echo") },
          ],
        },
        { name: "ssh", port: 2222, tcp: { name: "ssh", backend: be("ssh", 22) } },
      ],
    }],
  }) as HostDoc;

const forward = (port = 8080): SitePlan["forward"] => (old, name) => ({ ...(old ? clone(old) : { name, pathPrefix: "/" }), backend: { ...(old?.backend ?? { name: "web" }), endpoints: [{ host: "10.0.0.21", port }] } });

test("sites group the HTTP and HTTPS routes by host names; TCP is not a site", () => {
  const s = sitesOf(doc().gateways[0]!);
  assert.deepEqual(s.map((x) => x.key), ["site.test", "console.test"]);
  const site = s[0]!;
  assert.equal(site.routes.length, 3);
  assert.equal(site.http?.route.name, "app");
  assert.equal(site.https?.route.name, "app-tls");
  assert.equal(s[1]!.http, undefined);
  assert.equal(isFixed(site), false);
  assert.equal(forwardsDiffer(site), false);
});

test("an untouched edit changes nothing in the file", () => {
  const d = doc();
  const site = sitesOf(d.gateways[0]!)[0]!;
  const { doc: out, changes } = applySite(d, 0, site, {
    hosts: site.hosts, https: { listener: "https" }, http: { listener: "http", redirect: false }, certs: [],
    // Rebuilt in another key order, as a form does.
    forward: (old, name) => Object.fromEntries(Object.entries(clone(old ?? { name })).reverse()) as HostRoute,
  });
  assert.deepEqual(changes, []);
  assert.deepEqual(out, d);
});

test("a new site makes the listeners it needs, adds the certificate, and redirects HTTP", () => {
  const d = asDoc({ gateways: [{ name: "main", listeners: [] }] }) as HostDoc;
  const cert: HostFile = { name: "shop", kind: "certificates", file: "/c/shop.pem", keyFile: "/c/shop.key", dnsNames: ["*.example.com"] };
  const { doc: out, changes } = applySite(d, 0, undefined, {
    hosts: ["Shop.Example.com"], https: { listener: null }, http: { listener: null, redirect: true }, certs: [cert], forward: forward(),
  });
  const [https, http] = out.gateways[0]!.listeners;
  assert.equal(https?.port, 443);
  assert.deepEqual(https?.tls?.certificates, [{ certFile: "/c/shop.pem", keyFile: "/c/shop.key" }]);
  assert.deepEqual(https?.routes?.[0]?.hostnames, ["shop.example.com"]);
  assert.equal(https?.routes?.[0]?.name, "shop-example-com");
  assert.equal(http?.port, 80);
  const r = http?.routes?.[0] as HostRoute;
  assert.equal(r.name, "shop-example-com-http");
  assert.deepEqual(r.redirect, { scheme: "https", status: 301 });
  assert.equal(r.backend, undefined);
  assert.deepEqual(changes.map((c) => c.what), ["listener", "cert", "add", "listener", "add"]);
});

test("redirect on and off swaps the HTTP route in place; other paths stay", () => {
  const d = doc();
  const site = sitesOf(d.gateways[0]!)[0]!;
  const on = applySite(d, 0, site, { hosts: site.hosts, https: { listener: "https" }, http: { listener: "http", redirect: true }, certs: [], forward: (o, n) => clone(o ?? { name: n }) });
  const r = on.doc.gateways[0]!.listeners[0]!.routes![0]!;
  assert.equal(r.name, "app");
  assert.equal(isHttpsRedirect(r), true);
  assert.deepEqual(on.changes, [{ what: "change", listener: "http", name: "app", redirect: true }]);
  assert.equal(on.doc.gateways[0]!.listeners[1]!.routes!.length, 3);

  const site2 = sitesOf(on.doc.gateways[0]!)[0]!;
  const off = applySite(on.doc, 0, site2, { hosts: site2.hosts, https: { listener: "https" }, http: { listener: "http", redirect: false }, certs: [], forward: forward() });
  const back = off.doc.gateways[0]!.listeners[0]!.routes![0]!;
  assert.equal(back.redirect, undefined);
  assert.equal(back.name, "app");
  assert.equal(back.pathPrefix, "/");
  assert.deepEqual(back.hostnames, ["site.test"]);
});

test("a redirect aims at the HTTPS listener's port and keeps one already aimed there", () => {
  const d = doc();
  d.gateways[0]!.listeners[1]!.port = 8443;
  const site = sitesOf(d.gateways[0]!)[0]!;
  const plan = (s: typeof site): SitePlan => ({ hosts: s.hosts, https: { listener: "https" }, http: { listener: "http", redirect: true }, certs: [], forward: (o, n) => clone(o ?? { name: n }) });
  const on = applySite(d, 0, site, plan(site));
  const r = on.doc.gateways[0]!.listeners[0]!.routes![0]!;
  assert.deepEqual(r.redirect, { scheme: "https", status: 301, port: 8443 });
  assert.equal(r.backend, undefined);

  // Written by hand with a 308 and the port left to the listener: an untouched save keeps it.
  const kept = clone(on.doc);
  kept.gateways[0]!.listeners[1]!.port = 443;
  kept.gateways[0]!.listeners[0]!.routes![0]!.redirect = { status: 308 };
  const again = applySite(kept, 0, sitesOf(kept.gateways[0]!)[0]!, plan(sitesOf(kept.gateways[0]!)[0]!));
  assert.deepEqual(again.changes, []);
  assert.deepEqual(again.doc, kept);
});

test("turning an entry off removes the site's routes on it; new host names reach every route", () => {
  const d = doc();
  const site = sitesOf(d.gateways[0]!)[0]!;
  const { doc: out, changes } = applySite(d, 0, site, { hosts: ["www.site.test"], https: null, http: { listener: "http", redirect: false }, certs: [], forward: (o, n) => clone(o ?? { name: n }) });
  const https = out.gateways[0]!.listeners[1]!;
  assert.deepEqual(https.routes!.map((r) => r.name), ["console"]);
  assert.deepEqual(out.gateways[0]!.listeners[0]!.routes![0]!.hostnames, ["www.site.test"]);
  assert.deepEqual(changes.filter((c) => c.what === "remove").map((c) => "name" in c && c.name), ["api", "app-tls"]);
  assert.equal(changes[0]!.what, "hosts");
});

test("a new site's route names are free in the whole file", () => {
  const d = doc();
  const { doc: out } = applySite(d, 0, undefined, { hosts: ["app"], https: { listener: "https" }, http: { listener: "http", redirect: false }, certs: [], forward: forward() });
  const names = out.gateways[0]!.listeners.flatMap((l) => (l.routes ?? []).map((r) => r.name));
  assert.equal(new Set(names).size, names.length);
  assert.ok(names.includes("app-2") && names.includes("app-2-http"));
});

test("names: from the host, free of those taken; certificates by host name", () => {
  assert.equal(siteName(["*.example.com"]), "wild-example-com");
  assert.equal(siteName([]), "site");
  assert.equal(newBackendName(doc().gateways[0]!, ["echo"]), "echo-2");
  assert.equal(covers("*.example.com", "a.example.com"), true);
  assert.equal(covers("*.example.com", "a.b.example.com"), false);
  assert.equal(covers("*.example.com", "example.com"), false);
  const files: HostFile[] = [{ name: "w", kind: "certificates", file: "/w", dnsNames: ["*.example.com"] }];
  assert.equal(certsFor(files, ["a.example.com"]).length, 1);
  assert.deepEqual(uncovered(files, ["a.example.com", "other.test"]), ["other.test"]);
});

test("removing a site leaves listeners and other sites", () => {
  const d = doc();
  const site = sitesOf(d.gateways[0]!)[0]!;
  const out = removeSite(d, 0, site);
  assert.deepEqual(out.gateways[0]!.listeners.map((l) => (l.routes ?? []).map((r) => r.name)), [[], ["console"], []]);
});

test("a redirect reads as its status and scheme, with the port only when set", async () => {
  const { redirectText } = await import("./sites.ts");
  assert.equal(redirectText({}), "301 → HTTPS");
  assert.equal(redirectText({ scheme: "https", status: 308, port: 8443 }), "308 → HTTPS :8443");
});
