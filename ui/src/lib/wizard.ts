import type { Gateway, WizardRedirectFilter, WizardRouteSpec } from "../api/types.ts";

// What the add-application wizard and the route editor ask for. The control plane accepts the
// same subset (docs/design/management-api.yaml, WizardRouteSpec) and checks it again; these
// checks only say early what it would refuse.
export type PathType = "PathPrefix" | "Exact";

export interface BackendForm {
  service: string;
  port: string;
  // Empty: left unset, which the API server reads as 1.
  weight: string;
}

export interface RuleForm {
  paths: { type: PathType; value: string }[];
  backends: BackendForm[];
}

export interface WizardForm {
  name: string;
  // listener empty: the route names no listener and attaches to every one it fits (only an
  // edited route can say so; the wizard always picks one). port is kept as the route had it.
  gateway: { namespace: string; name: string; listener: string; port?: number } | null;
  hostnames: string;
  rules: RuleForm[];
  // The HTTP side of an HTTPS application: one rule that redirects, no backends (rules empty).
  redirect?: true;
}

export const MAX_RULES = 16;
export const MAX_MATCHES = 8;
export const MAX_BACKENDS = 4;
const MAX_WEIGHT = 1_000_000;

export function emptyRule(): RuleForm {
  return { paths: [{ type: "PathPrefix", value: "/" }], backends: [{ service: "", port: "", weight: "" }] };
}

export interface ListenerChoice {
  gateway: { namespace: string; name: string };
  listener: string;
  port?: number;
  protocol: string;
  hostname?: string;
  certificates: string[];
  // Selector: whether the route may attach depends on the namespace's labels, which the
  // console does not read.
  attach: "yes" | "selector";
}

const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const OBJECT_NAME = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
const HOSTNAME = /^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

// Listeners an HTTPRoute of namespace ns can attach to and the console serves: HTTP and HTTPS,
// from the same namespace, from all, or by selector (flagged).
export function listenerChoices(gateways: Gateway[], ns: string): ListenerChoice[] {
  const out: ListenerChoice[] = [];
  for (const g of gateways) {
    const gns = g.metadata.namespace;
    for (const l of g.listeners ?? []) {
      // An HTTPRoute attaches to HTTP and HTTPS listeners only; TCP and TLS ones are served
      // now too, for their own route kinds.
      if (!l.served || !l.name || (l.protocol !== "HTTP" && l.protocol !== "HTTPS")) continue;
      const from = l.routesFrom ?? "Same";
      if (from === "Same" && gns !== ns) continue;
      out.push({
        gateway: { namespace: gns, name: g.metadata.name },
        listener: l.name,
        port: l.port,
        protocol: l.protocol ?? "",
        hostname: l.hostname,
        certificates: l.certificates ?? [],
        attach: from === "Selector" ? "selector" : "yes",
      });
    }
  }
  return out;
}

export function splitHostnames(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean))];
}

// Whether a route hostname falls under a listener's: equal, or under its wildcard. A route
// wildcard under a listener wildcard counts; a listener with no hostname takes any.
export function hostnameCovered(route: string, listener?: string): boolean {
  if (!listener) return true;
  if (route === listener) return true;
  if (listener.startsWith("*.")) {
    const suffix = listener.slice(1);
    const name = route.startsWith("*.") ? route.slice(1) : route;
    return name.endsWith(suffix) && name.length > suffix.length;
  }
  return false;
}

export function pathProblem(path: string): boolean {
  return path.length > 1024 || !path.startsWith("/") || /[?#%\\\s]/.test(path) || path.includes("//");
}

// Problems by field: name, gateway, hostnames, rules, and per rule i and entry j
// paths:i, path:i:j, backends:i, service:i:j, port:i:j, weight:i:j.
export function wizardProblems(f: WizardForm): string[] {
  const out: string[] = [];
  if (f.name.length > 253 || !OBJECT_NAME.test(f.name)) out.push("name");
  if (!f.gateway || !OBJECT_NAME.test(f.gateway.name) || !DNS_LABEL.test(f.gateway.namespace) || (f.gateway.listener !== "" && !OBJECT_NAME.test(f.gateway.listener))) out.push("gateway");
  const hosts = splitHostnames(f.hostnames);
  if (hosts.length > 16 || hosts.some((h) => h.length > 253 || IPV4.test(h) || !HOSTNAME.test(h))) out.push("hostnames");
  // A redirect names its hosts: on a listener of every host it would send all of them on.
  if (f.redirect) {
    if (hosts.length === 0 && !out.includes("hostnames")) out.push("hostnames");
    return out;
  }
  if (f.rules.length < 1 || f.rules.length > MAX_RULES) out.push("rules");
  f.rules.forEach((r, i) => {
    if (r.paths.length < 1 || r.paths.length > MAX_MATCHES) out.push(`paths:${i}`);
    r.paths.forEach((p, j) => {
      if (pathProblem(p.value)) out.push(`path:${i}:${j}`);
    });
    if (r.backends.length < 1 || r.backends.length > MAX_BACKENDS) out.push(`backends:${i}`);
    r.backends.forEach((b, j) => {
      if (b.service.length > 63 || !DNS_LABEL.test(b.service)) out.push(`service:${i}:${j}`);
      const port = Number(b.port);
      if (!/^\d+$/.test(b.port) || port < 1 || port > 65535) out.push(`port:${i}:${j}`);
      if (b.weight !== "" && (!/^\d+$/.test(b.weight) || Number(b.weight) > MAX_WEIGHT)) out.push(`weight:${i}:${j}`);
    });
  });
  return out;
}

// The spec sent; the gateway's namespace is left out when it is the route's own, and fields
// the API server defaults (group, kind) are not written.
export function routeSpec(f: WizardForm, ns: string): WizardRouteSpec {
  const g = f.gateway ?? { namespace: ns, name: "", listener: "" };
  const hostnames = splitHostnames(f.hostnames);
  return {
    parentRefs: [{ ...(g.namespace !== ns ? { namespace: g.namespace } : {}), name: g.name, ...(g.listener ? { sectionName: g.listener } : {}), ...(g.port !== undefined ? { port: g.port } : {}) }],
    ...(hostnames.length ? { hostnames } : {}),
    // No matches: the API server writes PathPrefix /, the only match a redirect may have.
    rules: f.redirect ? [{ filters: [HTTPS_REDIRECT] }] : f.rules.map((r) => ({
      matches: r.paths.map((p) => ({ path: { type: p.type, value: p.value } })),
      backendRefs: r.backends.map((b) => ({ name: b.service, port: Number(b.port), ...(b.weight !== "" ? { weight: Number(b.weight) } : {}) })),
    })),
  };
}

const HTTPS_REDIRECT: WizardRedirectFilter = { type: "RequestRedirect", requestRedirect: { scheme: "https", statusCode: 301 } };

export function isRedirectSpec(spec: WizardRouteSpec): boolean {
  return spec.rules.length > 0 && spec.rules.every((r) => (r.backendRefs ?? []).length === 0 && (r.filters ?? []).some((f) => f.type === "RequestRedirect"));
}

// The redirect route's name beside an application's: <name>-http, cut to an object name.
export function redirectName(name: string): string {
  return `${name.slice(0, 248).replace(/[-.]+$/, "")}-http`;
}

// The HTTP listeners of the picked HTTPS listener's Gateway a redirect can go on. None unless
// the pick is HTTPS on port 443: the redirect names no port, so it lands on 443, and the API
// refuses one on a Gateway without HTTPS there (or on a listener with TLS, where it would loop).
export function redirectChoices(choices: ListenerChoice[], picked: { namespace: string; name: string; listener: string } | null): ListenerChoice[] {
  if (!picked) return [];
  const same = (c: ListenerChoice) => c.gateway.namespace === picked.namespace && c.gateway.name === picked.name;
  const pick = choices.find((c) => same(c) && c.listener === picked.listener);
  if (pick?.protocol !== "HTTPS" || pick.port !== 443) return [];
  return choices.filter((c) => same(c) && c.protocol === "HTTP");
}

// The editor's start: the stored route in the form a replace takes (edit.wizardSpec).
export function formFromSpec(spec: WizardRouteSpec, ns: string, name: string): WizardForm {
  const p = spec.parentRefs[0];
  const redirect = isRedirectSpec(spec);
  return {
    ...(redirect ? { redirect: true as const } : {}),
    name,
    gateway: p ? { namespace: p.namespace ?? ns, name: p.name, listener: p.sectionName ?? "", ...(p.port !== undefined ? { port: p.port } : {}) } : null,
    hostnames: (spec.hostnames ?? []).join(", "),
    rules: redirect ? [] : spec.rules.map((r) => ({
      // No match is every request, which the API server writes as PathPrefix /.
      paths: (r.matches ?? []).length ? (r.matches ?? []).map((m) => ({ type: m.path?.type ?? "PathPrefix", value: m.path?.value ?? "/" })) : [{ type: "PathPrefix", value: "/" }],
      backends: (r.backendRefs ?? []).map((b) => ({ service: b.name, port: String(b.port), weight: b.weight === undefined ? "" : String(b.weight) })),
    })),
  };
}

// What an edit changes that the audit records as a relaxation: where the route attaches,
// which hosts it takes, and which requests it matches. Weights alone are not among them.
export type EditChange = "gateway" | "hostnames" | "matches";

export function editChanges(before: WizardForm, after: WizardForm): EditChange[] {
  const out: EditChange[] = [];
  const gw = (f: WizardForm) => (f.gateway ? `${f.gateway.namespace}/${f.gateway.name}/${f.gateway.listener}/${f.gateway.port ?? ""}` : "");
  if (gw(before) !== gw(after)) out.push("gateway");
  const hosts = (f: WizardForm) => [...splitHostnames(f.hostnames)].sort().join(",");
  if (hosts(before) !== hosts(after)) out.push("hostnames");
  const matches = (f: WizardForm) => JSON.stringify(f.rules.map((r) => r.paths));
  if (matches(before) !== matches(after)) out.push("matches");
  return out;
}

// The Services an edit must keep: the API refuses a change of backend Services (kubectl moves
// those), so the editor offers weights only.
export function servicesOf(f: WizardForm): string[] {
  return f.rules.map((r) => r.backends.map((b) => `${b.service}:${b.port}`).join(","));
}

// Routes of the namespace that already claim one of these hostnames on the same Gateway:
// the longer path prefix would take that traffic, so the wizard says so before writing.
export function hostnameClashes(hosts: string[], existing: { name: string; hostnames?: string[] }[], self: string): string[] {
  const want = new Set(hosts);
  return existing.filter((r) => r.name !== self && (r.hostnames ?? []).some((h) => want.has(h))).map((r) => r.name);
}
