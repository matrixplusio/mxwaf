import assert from "node:assert/strict";
import { test } from "node:test";
import type { Gateway } from "../api/types.ts";
import { editChanges, formFromSpec, hostnameClashes, hostnameCovered, listenerChoices, routeSpec, servicesOf, wizardProblems, type WizardForm } from "./wizard.ts";

const gw = (ns: string, name: string, listeners: Gateway["listeners"]): Gateway => ({ metadata: { namespace: ns, name }, listeners }) as Gateway;

test("only listeners a route of the namespace can attach to are offered", () => {
  const gws = [
    gw("edge", "public", [
      { name: "https", port: 443, protocol: "HTTPS", served: true, routesFrom: "All", certificates: ["shop"] },
      { name: "internal", port: 80, protocol: "HTTP", served: true, routesFrom: "Same" },
      { name: "labelled", port: 8080, protocol: "HTTP", served: true, routesFrom: "Selector" },
      { name: "tls", port: 8443, protocol: "TLS", served: false, routesFrom: "All" },
      { name: "tcp", port: 9000, protocol: "TCP", served: true, routesFrom: "All" },
    ]),
    gw("shop", "own", [{ name: "http", port: 80, protocol: "HTTP", served: true }]),
  ];
  const got = listenerChoices(gws, "shop").map((c) => `${c.gateway.name}/${c.listener}:${c.attach}:${c.certificates.join("+")}`);
  assert.deepEqual(got, ["public/https:yes:shop", "public/labelled:selector:", "own/http:yes:"]);
});

test("hostnames fall under the listener's, wildcards included", () => {
  assert.ok(hostnameCovered("shop.example.test", undefined));
  assert.ok(hostnameCovered("shop.example.test", "*.example.test"));
  assert.ok(hostnameCovered("*.a.example.test", "*.example.test"));
  assert.ok(!hostnameCovered("example.test", "*.example.test"));
  assert.ok(!hostnameCovered("shop.other.test", "shop.example.test"));
});

const rule = (path: string, service: string, port: string, weight = ""): WizardForm["rules"][number] => ({ paths: [{ type: "PathPrefix", value: path }], backends: [{ service, port, weight }] });
const form: WizardForm = { name: "web", gateway: { namespace: "edge", name: "public", listener: "https" }, hostnames: "shop.example.test, *.shop.example.test", rules: [rule("/", "web", "8080")] };

test("the form says early what the control plane would refuse", () => {
  assert.deepEqual(wizardProblems(form), []);
  const r0 = form.rules[0] as WizardForm["rules"][number];
  for (const [field, change] of [
    ["name", { name: "Web" }], ["hostnames", { hostnames: "10.0.0.3" }], ["hostnames", { hostnames: "Shop.example.test" }],
    ["path:0:0", { rules: [rule("api", "web", "8080")] }], ["path:0:0", { rules: [rule("/a//b", "web", "8080")] }], ["path:0:0", { rules: [rule("/a?b", "web", "8080")] }],
    ["service:0:0", { rules: [rule("/", "web.other", "8080")] }], ["port:0:0", { rules: [rule("/", "web", "0")] }], ["port:0:0", { rules: [rule("/", "web", "8080x")] }],
    ["weight:0:0", { rules: [rule("/", "web", "8080", "-1")] }], ["weight:0:0", { rules: [rule("/", "web", "8080", "1000001")] }],
    ["backends:0", { rules: [{ ...r0, backends: Array.from({ length: 5 }, () => ({ service: "web", port: "80", weight: "" })) }] }],
    ["paths:0", { rules: [{ ...r0, paths: Array.from({ length: 9 }, () => ({ type: "Exact" as const, value: "/" })) }] }],
    ["rules", { rules: Array.from({ length: 17 }, () => rule("/", "web", "80")) }], ["rules", { rules: [] }],
    ["gateway", { gateway: null }],
  ] as const) {
    assert.ok(wizardProblems({ ...form, ...change } as WizardForm).includes(field), `${field} ${JSON.stringify(change)}`);
  }
});

test("the spec is the wizard's subset; the route's own namespace is left out", () => {
  assert.deepEqual(routeSpec(form, "shop"), {
    parentRefs: [{ namespace: "edge", name: "public", sectionName: "https" }],
    hostnames: ["shop.example.test", "*.shop.example.test"],
    rules: [{ matches: [{ path: { type: "PathPrefix", value: "/" } }], backendRefs: [{ name: "web", port: 8080 }] }],
  });
  assert.deepEqual(routeSpec({ ...form, gateway: { namespace: "shop", name: "own", listener: "http" }, hostnames: "" }, "shop").parentRefs, [{ name: "own", sectionName: "http" }]);
  const split = routeSpec({ ...form, rules: [{ paths: [{ type: "Exact", value: "/health" }], backends: [{ service: "web", port: "80", weight: "90" }, { service: "canary", port: "80", weight: "10" }] }] }, "shop");
  assert.deepEqual(split.rules[0], { matches: [{ path: { type: "Exact", value: "/health" } }], backendRefs: [{ name: "web", port: 80, weight: 90 }, { name: "canary", port: 80, weight: 10 }] });
});

test("an edit starts from the stored spec and writes it back unchanged", () => {
  const stored = {
    parentRefs: [{ namespace: "edge", name: "public", port: 443 }],
    hostnames: ["shop.example.test"],
    rules: [{ backendRefs: [{ name: "web", port: 8080, weight: 3 }] }, { matches: [{ path: { type: "Exact" as const, value: "/a" } }], backendRefs: [{ name: "web", port: 8080 }] }],
  };
  const f = formFromSpec(stored, "shop", "web");
  assert.equal(f.gateway?.listener, "");
  assert.deepEqual(wizardProblems(f), []);
  const back = routeSpec(f, "shop");
  assert.deepEqual(back.parentRefs, [{ namespace: "edge", name: "public", port: 443 }]);
  // No match is every request: written back as the API server's own default.
  assert.deepEqual(back.rules[0]?.matches, [{ path: { type: "PathPrefix", value: "/" } }]);
  assert.deepEqual(back.rules[1], stored.rules[1]);
});

test("relaxations are named; weights alone are not one", () => {
  const f = formFromSpec(routeSpec(form, "shop"), "shop", "web");
  assert.deepEqual(editChanges(f, f), []);
  const weighted = { ...f, rules: f.rules.map((r) => ({ ...r, backends: r.backends.map((b) => ({ ...b, weight: "5" })) })) };
  assert.deepEqual(editChanges(f, weighted), []);
  assert.deepEqual(servicesOf(f), servicesOf(weighted));
  assert.deepEqual(editChanges(f, { ...f, hostnames: "other.example.test" }), ["hostnames"]);
  assert.deepEqual(editChanges(f, { ...f, gateway: { namespace: "edge", name: "public", listener: "http" } }), ["gateway"]);
  assert.deepEqual(editChanges(f, { ...f, rules: [rule("/api", "web", "8080")] }), ["matches"]);
  assert.deepEqual(editChanges(f, { ...f, hostnames: "*.shop.example.test shop.example.test" }), []);
});

test("routes already on a hostname are named", () => {
  assert.deepEqual(hostnameClashes(["shop.example.test"], [{ name: "old", hostnames: ["shop.example.test"] }, { name: "web", hostnames: ["shop.example.test"] }, { name: "x" }], "web"), ["old"]);
});
