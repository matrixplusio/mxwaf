import { ApiError, PROBLEM_SHORTENS, type Backend, type DraftApi } from "./backend.ts";
import { mockHost } from "./mockHost.ts";
import { mockPaths, mockRate, mockRegions, mockSeries, mockSummary, mockTop } from "./mockTraffic.ts";
import type {
  AccessLogSettingsView, HostRelaxation,
  CertificateUse,
  AlertDelivery,
  AlertingView,
  AlertSettings,
  AccessPolicy,
  AnyPolicy,
  IpGroup,
  IpGroupRef,
  IpGroupSpec,
  IpGroupSummary,
  ObjectMeta,
  AttackGroup,
  AuthPolicy,
  AuthPolicySpec,
  Appearance,
  AccessLogEntry,
  PageKey,
  DefaultsRevision,
  DefaultsSettings,
  DefaultsView,
  AuditEntry,
  DecisionEvent,
  Signal,
  EventQuery,
  Gateway,
  Mode,
  Page,
  PolicyKind,
  QuotaView,
  ReadOnlyPolicy,
  ReadOnlyPolicyKind,
  RateReport,
  Route,
  RouteSummary,
  RuleInventory,
  SeriesPoint,
  SourceAction,
  Stats,
  Totals,
  UninspectedEvent,
  WafEvent,
  WizardRouteSpec,
} from "./types.ts";
import { summarize } from "../lib/events.ts";
import { passReason } from "../lib/reasons.ts";
import { rateProblems } from "../pages/cc/rate.ts";
import { parseAllowed, secretProblem, settingsProblems, type SecretField } from "../pages/settings/alerts.ts";
import { cidrProblem } from "../pages/acl/cidr.ts";
import { changesOf, proxyKey, proxyProblem, proxyWide } from "../pages/settings/defaults.ts";
import type { ApiToken, EffectiveWAF, GeoIPView, HostRetention, HostRetentionSettings, RetentionShorten, WAFPolicy } from "./types.ts";

// Development only: main.tsx imports this behind import.meta.env.DEV, so it is not in a
// production bundle. Names use reserved example domains and documentation addresses.

const GW = "gateway.networking.k8s.io" as const;

// Installation switches, from the page's query so both states can be looked at:
// ?rate=off is a control plane with controlplane.behavior.rate off (rules kept, not sent);
// ?routeActions=1 lets namespace and route policies ban and challenge.
const query = typeof location === "undefined" ? new URLSearchParams() : new URLSearchParams(location.search);
const RATE_ENABLED = query.get("rate") !== "off";
const ROUTE_ACTIONS = query.get("routeActions") === "1";
// The host edition: one gateway from a file the console writes (?host=1).
const HOST = query.get("host") === "1";

// The host's stored retentions (PUT /settings/retention).
// Sample host API tokens: one in use, one expired (listed 30 days after).
const apiTokens: ApiToken[] = [
  { id: "3f9a0c1d2e4b5a67", name: "deploy-bot", hint: "mxwt_Q7kz", access: "write", createdBy: "admin", created: ago(9 * 24 * 60), expires: new Date(Date.now() + 21 * 86400_000).toISOString(), lastUsed: ago(3) },
  { id: "8b1c2d3e4f5a6b7c", name: "grafana", hint: "mxwt_x2Pa", access: "read", createdBy: "admin", created: ago(40 * 24 * 60), expires: ago(10 * 24 * 60) },
];
let hostRet: { settings: HostRetentionSettings; version: number } = { settings: { eventsHours: 168 }, version: 1 };
const hostRetentionView = (): HostRetention => ({
  settings: { ...hostRet.settings },
  resourceVersion: String(hostRet.version),
  file: "/var/lib/mxwaf/retention.json",
  limits: { minEventsHours: 1, maxEventsHours: 8760, minAuditHours: 24, maxAuditHours: 87600, minAccessLogHours: 1, maxAccessLogHours: 8760, minAccessLogMiB: 64, maxAccessLogMiB: 102400 },
  defaults: { auditHours: 4320, accessLogHours: 168, accessLogMaxMiB: 4096 },
  accessLog: {
    dir: "/var/log/mxwaf/access", on: !hostRet.settings.accessLogOff, bytes: 412 * 2 ** 20, files: 161,
    oldestHour: new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000 - 160 * 3_600_000).toISOString(), measuredAt: new Date(Date.now() - 40_000).toISOString(),
    keptHours: 160, limitedBySize: true, effectiveMaxBytes: 2.5 * 2 ** 30, limitedBy: "disk", diskFreeBytes: 2.6 * 2 ** 30,
    written: 1_284_310, dropped: { off: 0, "queue-full": 12, full: 0, "write-error": 0 },
  },
});

// A host's sample access log: a request each 20 s over the last 7 days, newest first.
const ACCESS_PATHS = [["GET", "/"], ["GET", "/api/products"], ["POST", "/api/cart"], ["GET", "/static/app.js"], ["POST", "/login"], ["GET", "/search"]] as const;
function sampleAccessLog(): AccessLogEntry[] {
  const out: AccessLogEntry[] = [];
  const top = Math.floor(Date.now() / 20_000) * 20_000;
  for (let i = 0; i < 7 * 24 * 180; i++) {
    const [method, path] = ACCESS_PATHS[i % ACCESS_PATHS.length]!;
    const status = i % 97 === 0 ? 502 : i % 41 === 0 ? 403 : i % 13 === 0 ? 404 : i % 6 === 2 ? 201 : 200;
    const ms = 4 + ((i * 37) % 180);
    out.push({
      time: new Date(top - i * 20_000).toISOString(), requestId: `req-${String(i).padStart(5, "0")}`, gateway: "main",
      client: DOC_IPS[i % DOC_IPS.length], peer: "10.0.0.5", method, host: i % 3 === 0 ? "api.example.test" : "shop.example.test", path,
      protocol: i % 4 === 0 ? "HTTP/2" : "HTTP/1.1", status, responseFlags: status === 502 ? "UF" : status === 403 ? "" : undefined,
      bytesIn: method === "POST" ? 320 + (i % 900) : 0, bytesOut: status === 200 ? 1200 + ((i * 53) % 40_000) : 180,
      durationMs: ms, upstreamMs: status === 403 || status === 502 ? undefined : Math.max(1, ms - 3),
      route: i % 3 === 0 ? "api" : "shop", upstreamCluster: status === 403 ? undefined : i % 3 === 0 ? "api" : "shop", upstreamHost: status === 403 || status === 502 ? undefined : "10.0.1.20:8080",
      ...(i % 53 === 7 ? { truncated: true } : {}),
      country: ACCESS_COUNTRIES[i % ACCESS_COUNTRIES.length], scheme: i % 5 === 0 ? "http" : "https", listenerPort: i % 5 === 0 ? 80 : 443,
      query: method === "GET" && i % 4 === 1 ? "page=2&token=***" : undefined,
      userAgent: "Mozilla/5.0 (X11; Linux x86_64)", referer: i % 2 === 0 ? "https://shop.example.test/" : undefined,
      ...(i % 5 === 0 ? {} : { tlsVersion: "TLSv1.3", tlsCipher: "TLS_AES_128_GCM_SHA256", sni: i % 3 === 0 ? "api.example.test" : "shop.example.test" }),
      requestHeaderBytes: 412, responseHeaderBytes: 236, attempts: status === 502 ? 2 : 1,
      upstreamFailure: status === 502 ? "connection refused" : undefined, responseDetails: status === 502 ? "upstream_reset_before_response_started{connection_refused}" : "via_upstream",
      timeToLastRxMs: 1, timeToFirstUpstreamTxMs: status === 403 ? undefined : 2, timeToFirstDownstreamTxMs: Math.max(1, ms - 1), timeToLastDownstreamTxMs: ms,
      headers: {
        accept: { value: "application/json", length: 16 },
        ...(i % 2 === 0 ? { authorization: { length: 151, redacted: true } } : {}),
        ...(i % 3 === 1 ? { cookie: { length: 412, redacted: true } } : {}),
      },
      ...(status === 403
        ? { waf: { action: "blocked" as const, status: 403, ruleIds: ["942100", "942190"], categories: ["sqli"], layers: ["rules"], route: "shop/shop", eventTime: new Date(top - i * 20_000).toISOString() } }
        : i % 29 === 0 ? { waf: { action: "flagged" as const, ruleIds: ["920350"], categories: ["protocol"], layers: ["rules"] } } : {}),
    });
  }
  return out;
}
let accessLogRows: AccessLogEntry[] | null = null;
let accessLogSettings: AccessLogSettingsView = {
  settings: { headers: ["accept", "authorization", "cookie"], query: "redact", redact: ["password", "token"] },
  resourceVersion: "1", file: "/etc/mxwaf/access-log.json",
  defaults: { query: "redact", redact: ["access_token", "password", "secret", "token"], sensitiveHeaders: ["authorization", "cookie", "proxy-authorization", "set-cookie"], sensitiveHeaderParts: ["token", "secret", "key", "auth"] },
  limits: { maxHeaders: 16, maxRedactNames: 64 },
};
const ACCESS_COUNTRIES = ["CN", "US", "JP", "DE", undefined, "SG", "internal"];
const DOC_IPS = ["203.0.113.7", "203.0.113.42", "198.51.100.23", "198.51.100.88", "192.0.2.15", "192.0.2.61", "203.0.113.130", "198.51.100.200"];

const gateways: Gateway[] = [
  {
    metadata: { namespace: "edge", name: "public", uid: "g1", resourceVersion: "812" },
    listeners: [
      { name: "http", port: 80, protocol: "HTTP", served: true, programmed: true, routesFrom: "All" },
      { name: "https", port: 443, protocol: "HTTPS", hostname: "*.example.test", served: true, programmed: true, tlsMode: "Terminate", certificates: ["wildcard-example-test"], routesFrom: "All" },
    ],
    conditions: [
      { type: "Accepted", status: "True", reason: "Accepted" },
      { type: "Programmed", status: "True", reason: "Programmed", message: "Configuration delivered to the proxies" },
    ],
    configVersion: "a41f09c2",
    trustedProxies: ["198.51.100.0/24"],
  },
  {
    metadata: { namespace: "edge", name: "internal", uid: "g2", resourceVersion: "455" },
    listeners: [
      { name: "https", port: 8443, protocol: "HTTPS", served: true, programmed: false, tlsMode: "Terminate", certificates: ["partner-api"], clientValidation: { mode: "AllowValidOnly", caCertificates: ["partner-ca"] }, routesFrom: "Same" },
      { name: "tcp", port: 9000, protocol: "TCP", served: true, programmed: false, routesFrom: "All" },
    ],
    conditions: [
      { type: "Accepted", status: "True", reason: "Accepted" },
      { type: "Programmed", status: "False", reason: "ConfigRefused", message: "A proxy refused the last configuration; an earlier one is still in use" },
    ],
    configVersion: "77c2e01b",
  },
];

const routes: Route[] = [
  {
    metadata: { namespace: "shop", name: "storefront", uid: "r1", resourceVersion: "301" },
    hostnames: ["shop.example.test"],
    spec: {
      rules: [
        {
          matches: [{ path: { type: "PathPrefix", value: "/" } }],
          backends: [{ name: "storefront", port: 8080, weight: 90 }, { name: "storefront-canary", port: 8080, weight: 10 }],
          filters: [{ type: "RequestHeaderModifier", set: ["X-Shop-Region"], remove: ["X-Debug"] }],
          timeouts: { request: "15s" },
          retry: true,
        },
        {
          matches: [{ path: { type: "PathPrefix", value: "/old" } }],
          backends: [],
          filters: [{ type: "RequestRedirect", scheme: "https", path: { type: "ReplacePrefixMatch", value: "/" }, statusCode: 301 }],
        },
      ],
    },
    attachments: [
      {
        gateway: { namespace: "edge", name: "public" },
        accepted: true,
        served: true,
        sectionNames: ["https"],
        rules: [
          {
            name: "shop.storefront.r0-m0",
            state: "applied",
            waf: { mode: "Block", level: "Balanced", onEngineError: "Allow", maxBodyBytes: 10485760, inspectBodyBytes: 1048576, overInspectLimit: "InspectPrefix", unparsedBody: "Record", semantic: "Combine", excludedRules: [942100], excludedElsewhere: true, context: { mode: "Off" }, behavior: { mode: "On" } },
            access: { allow: "unset", deny: ["203.0.113.7"], deniedElsewhere: true },
            origins: { mode: "edge", level: "shop/storefront-waf", semantic: "shop/storefront-waf", excludedRules: "shop/storefront-waf" },
            relaxations: [{ field: "excludedRules", from: "masked", to: "942100", against: "edge" }],
          },
        ],
      },
    ],
  },
  {
    metadata: { namespace: "shop", name: "checkout", uid: "r2", resourceVersion: "302" },
    hostnames: ["pay.example.test"],
    spec: {
      rules: [
        {
          matches: [{ path: { type: "PathPrefix", value: "/api" }, method: "POST", headers: ["X-Session"] }],
          backends: [{ name: "checkout", port: 8080 }],
          filters: [{ type: "RequestMirror", backend: { name: "checkout-shadow", port: 8080 }, percent: 5 }],
          sessionPersistence: true,
        },
        { matches: [{ path: { type: "PathPrefix", value: "/" } }], backends: [{ namespace: "payments", name: "pay-gateway", port: 443 }] },
      ],
    },
    attachments: [
      {
        gateway: { namespace: "edge", name: "public" },
        accepted: true,
        served: true,
        rules: [
          {
            name: "shop.checkout.r0-m0",
            state: "degraded",
            reasons: ["API definition unavailable; the context layer is skipped on this route"],
            waf: { mode: "Block", level: "Strict", onEngineError: "Deny", maxBodyBytes: 1048576, inspectBodyBytes: 1048576, overInspectLimit: "Reject", unparsedBody: "Block", semantic: "Block", context: { mode: "Block", unknownParameters: "Record", definition: { configMap: "checkout-openapi", key: "openapi.yaml" } }, behavior: { mode: "On" } },
            access: { allow: "masked" },
            origins: { mode: "shop/checkout-waf", level: "shop/checkout-waf", semantic: "shop/checkout-waf", onEngineError: "shop/checkout-waf", overInspectLimit: "shop/checkout-waf", unparsedBody: "shop/checkout-waf", maxBodyBytes: "edge", inspectBodyBytes: "edge" },
          },
          {
            name: "shop.checkout.r1-m0",
            state: "unavailable",
            reasons: ["No usable WAF configuration; requests pass uninspected and are counted"],
          },
        ],
      },
    ],
  },
  {
    metadata: { namespace: "shop", name: "assets", uid: "r3", resourceVersion: "303" },
    hostnames: ["static.example.test"],
    attachments: [{ gateway: { namespace: "edge", name: "internal" }, accepted: true, served: false }],
  },
  {
    metadata: { namespace: "shop", name: "partner-api", uid: "r4", resourceVersion: "304" },
    hostnames: ["api.example.test"],
    attachments: [
      {
        gateway: { namespace: "edge", name: "public" },
        accepted: true,
        served: true,
        rules: [
          {
            name: "shop.partner-api.r0-m0",
            state: "applied",
            waf: { mode: "Observe", level: "Balanced", onEngineError: "Allow", maxBodyBytes: 10485760, inspectBodyBytes: 1048576, overInspectLimit: "InspectPrefix", unparsedBody: "Record", semantic: "Record", context: { mode: "Record" }, behavior: { mode: "Off" } },
            access: { allow: "listed", allowEntries: ["198.51.100.0/24"] },
            origins: { mode: "edge" },
          },
        ],
      },
    ],
  },
];

// The effective behaviour as the control plane's effectiveBehavior gives it: the block of the
// most specific policy, masked when that policy is in another namespace (a platform's).
function effectiveBehavior(route: Route, gateway: { namespace?: string; name?: string } | undefined, state: string | undefined): { behavior: EffectiveWAF["behavior"]; origin: string } | null {
  const ns = route.metadata.namespace;
  const waf = policies.waf as WAFPolicy[];
  const p =
    waf.find((x) => x.metadata.namespace === ns && x.spec.targetRef.kind === "HTTPRoute" && x.spec.targetRef.name === route.metadata.name && x.spec.behavior) ??
    waf.find((x) => x.metadata.namespace === ns && x.spec.targetRef.kind === "Namespace" && x.spec.behavior) ??
    waf.find((x) => x.metadata.namespace === gateway?.namespace && x.spec.targetRef.kind === "Gateway" && x.spec.targetRef.name === gateway?.name && x.spec.behavior);
  const b = p?.spec.behavior;
  if (!p || !b) return null;
  const origin = `${p.metadata.namespace}/${p.metadata.name}`;
  if (b.mode !== "On") return { behavior: { mode: "Off" }, origin };
  const rate = b.rate ?? [];
  if (!b.score && !b.scan && !b.enumeration && !b.login && rate.length > 0 && !RATE_ENABLED) {
    return { behavior: { mode: "Off", notInEffect: "the policy switches the layer on with rate rules only, which the data plane does not take yet; the thresholds and bans of less specific policies do not apply either" }, origin };
  }
  if (p.metadata.namespace !== ns) return { behavior: { mode: "On", settings: "masked" }, origin };
  const { mode: _mode, ...rest } = b;
  void _mode;
  return {
    origin,
    behavior: {
      ...rest,
      mode: "On",
      rate: rate.map((r) => ({ ...r, per: r.per ?? "Address", pathMatch: r.pathMatch ?? "Prefix" })),
      rateApplied: rate.length > 0 && RATE_ENABLED && state !== "unavailable" && state !== "uninspected",
      exempt: b.exempt ?? [],
    },
  };
}

function withEffective(r: Route): Route {
  const out = structuredClone(r);
  for (const a of out.attachments ?? []) {
    for (const rule of a.rules ?? []) {
      if (!rule.waf) continue;
      const e = effectiveBehavior(out, a.gateway, rule.state);
      if (!e) continue;
      rule.waf.behavior = e.behavior;
      rule.origins = { ...rule.origins, behavior: e.origin };
      if (e.behavior?.notInEffect) rule.reasons = [...(rule.reasons ?? []), "the behaviour layer is not in effect on this route: it holds rate rules only, which this data plane does not take yet (controlplane.behavior.rate)"];
      else if ((e.behavior?.rate?.length ?? 0) > 0 && !RATE_ENABLED) rule.reasons = [...(rule.reasons ?? []), "the behaviour layer's rate rules are not applied: this data plane does not take them yet (controlplane.behavior.rate)"];
    }
  }
  return out;
}

function summaryOf(r: Route): RouteSummary {
  return {
    metadata: r.metadata,
    hostnames: r.hostnames,
    gateways: (r.attachments ?? []).map((a) => {
      const inspected = (a.rules ?? []).filter((x) => x.state !== "unavailable" && x.state !== "uninspected");
      const modes = [...new Set(inspected.map((x) => x.waf?.mode).filter((m): m is Mode => m !== undefined))].sort();
      return {
        gateway: a.gateway ?? {},
        accepted: a.accepted,
        served: a.served,
        ...(a.sectionNames ? { sectionNames: a.sectionNames } : {}),
        ...(a.served
          ? {
              unavailableRules: (a.rules ?? []).filter((x) => x.state === "unavailable").length,
              degradedRules: (a.rules ?? []).filter((x) => x.state === "degraded").length,
              uninspectedRules: (a.rules ?? []).filter((x) => x.state === "uninspected").length,
              ...(modes.length ? { wafModes: modes } : {}),
            }
          : {}),
      };
    }),
  };
}

// Read-only policies, as kubectl would have written them.
const accepted = (msg?: string) => [{ type: "Accepted", status: "True" as const, reason: "Accepted", ...(msg ? { message: msg } : {}) }];
const readOnlyPolicies: Record<ReadOnlyPolicyKind, ReadOnlyPolicy[]> = {
  backendpolicies: [{
    metadata: { namespace: "shop", name: "storefront-backend", uid: "b1", resourceVersion: "51" },
    spec: {
      targetRefs: [{ kind: "Service", name: "storefront" }, { kind: "Service", name: "storefront-canary" }],
      loadBalancer: { type: "LeastRequest", slowStart: { window: "30s" } },
      circuitBreaker: { maxConnections: 200, maxPendingRequests: 1024 },
      outlierDetection: { consecutive5xx: 5, interval: "10s", baseEjectionTime: "30s", maxEjectionPercent: 50 },
      healthCheck: { http: { path: "/healthz", expectedStatuses: [{ start: 200, end: 399 }] }, interval: "5s", timeout: "1s", unhealthyThreshold: 3 },
    },
    status: { targets: [{ target: "Service/storefront", conditions: accepted() }, { target: "Service/storefront-canary", conditions: accepted() }] },
  }],
  gatewaypolicies: [{
    metadata: { namespace: "edge", name: "public-listeners", uid: "gp1", resourceVersion: "61" },
    spec: { targetRef: { group: "gateway.networking.k8s.io", kind: "Gateway", name: "public" }, streamIdleTimeout: "30m", requestHeadersTimeout: "10s", http2: { maxConcurrentStreams: 50 }, maxConnections: 400 },
    status: { conditions: accepted("Applied to every listener; the proxies restart to take maxConnections") },
  }],
  backendtlspolicies: [{
    metadata: { namespace: "payments", name: "pay-gateway-tls", uid: "bt1", resourceVersion: "71" },
    spec: { targetRefs: [{ group: "", kind: "Service", name: "pay-gateway" }], validation: { caCertificateRefs: [{ group: "", kind: "ConfigMap", name: "pay-ca" }], hostname: "pay.internal.example.test" } },
    status: { targets: [{ target: "edge/public", conditions: accepted() }] },
  }],
};

// A TCP route: forwarded without rules, so served only says the replica has the Gateway.
const tcpRoutes: RouteSummary[] = [
  {
    kind: "TCPRoute",
    metadata: { namespace: "shop", name: "game-lobby", uid: "t1", resourceVersion: "401" },
    gateways: [{ gateway: { namespace: "edge", name: "internal" }, accepted: true, served: true, sectionNames: ["tcp"] }],
  },
];

// Routes of every kind on one Gateway, each with that Gateway's entry only.
function gatewayRoutes(ns: string, name: string): RouteSummary[] {
  const on = (s: RouteSummary): RouteSummary | null => {
    const g = (s.gateways ?? []).filter((x) => x.gateway.name === name && (x.gateway.namespace ?? s.metadata.namespace) === ns);
    return g.length ? { ...s, gateways: g } : null;
  };
  return [...routes.map(summaryOf), ...tcpRoutes]
    .map(on)
    .filter((s): s is RouteSummary => s !== null)
    .sort((a, b) => (a.kind ?? "HTTPRoute").localeCompare(b.kind ?? "HTTPRoute") || a.metadata.namespace.localeCompare(b.metadata.namespace) || a.metadata.name.localeCompare(b.metadata.name));
}

const ready = [{ type: "Accepted", status: "True", reason: "Accepted" }] as NonNullable<AnyPolicy["status"]>["conditions"];

// Sign-in policies: one written here, one with a JWT that only kubectl edits.
const authPolicies: AuthPolicy[] = [
  {
    metadata: { namespace: "shop", name: "console-login", uid: "a1", resourceVersion: "41" },
    spec: {
      targetRef: { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: "admin" },
      oidc: {
        issuer: "https://idp.example.com/realms/staff",
        authorizationEndpoint: "https://idp.example.com/realms/staff/protocol/openid-connect/auth",
        tokenEndpoint: "https://idp.example.com/realms/staff/protocol/openid-connect/token",
        caCertificateRefs: [{ name: "idp-ca" }],
        clientID: "shop-console",
        clientSecretRef: { name: "shop-console-oidc" },
        scopes: ["openid", "email"],
        jwks: { uri: "https://idp.example.com/realms/staff/protocol/openid-connect/certs", caCertificateRefs: [{ name: "idp-ca" }] },
        claimToHeaders: [{ claim: "email", header: "x-user-email" }],
      },
    },
    status: { conditions: [{ type: "Accepted", status: "True", reason: "Accepted" }] },
  },
  {
    metadata: { namespace: "shop", name: "api-token", uid: "a2", resourceVersion: "42" },
    spec: { targetRef: { group: "gateway.networking.k8s.io", kind: "HTTPRoute", name: "api" }, jwt: { providers: [{ name: "staff" }] } },
    status: { conditions: [{ type: "Accepted", status: "True", reason: "Accepted" }] },
  },
];

const policies: Record<PolicyKind, AnyPolicy[]> = {
  waf: [
    {
      metadata: { namespace: "shop", name: "storefront-waf", uid: "p1", resourceVersion: "11" },
      spec: {
        targetRef: { group: GW, kind: "HTTPRoute", name: "storefront" },
        level: "Balanced",
        semantic: "Combine",
        excludedRules: [942100],
        excludedTargets: [{ rule: 942200, target: "ARGS:search" }],
        behavior: {
          mode: "On",
          score: { threshold: 60, action: "Record" },
          login: { threshold: 5, action: "Record", method: "POST", path: "/api/login", failureStatuses: [401, 403] },
          rate: [{ name: "search-burst", path: "/search", threshold: 120, windowSeconds: 10, action: "Limit" }],
        },
      },
      status: { conditions: ready },
    },
    {
      metadata: { namespace: "edge", name: "public-behavior", uid: "p5", resourceVersion: "15" },
      spec: {
        targetRef: { group: GW, kind: "Gateway", name: "public" },
        behavior: {
          mode: "On",
          score: { threshold: 60, action: "Ban", banSeconds: 600 },
          scan: { threshold: 20, action: "Challenge" },
          login: { threshold: 5, action: "Ban", banSeconds: 3600, method: "POST", path: "/api/login", failureStatuses: [401, 403] },
          rate: [
            { name: "api-burst", per: "Address", pathMatch: "Prefix", path: "/api/", threshold: 300, windowSeconds: 10, action: "Limit" },
            { name: "login-slow", per: "Network", pathMatch: "Prefix", path: "/api/login", methods: ["POST"], threshold: 30, windowSeconds: 60, action: "Ban", banSeconds: 600 },
            { name: "crawl-watch", path: "/", threshold: 2000, windowSeconds: 60, action: "Record" },
          ],
          exempt: ["192.0.2.0/28"],
        },
      },
      status: { conditions: ready },
    },
    {
      // Rate rules alone: with the data plane switch off the layer is not in effect at all.
      metadata: { namespace: "shop", name: "partner-api-rate", uid: "p6", resourceVersion: "16" },
      spec: {
        targetRef: { group: GW, kind: "HTTPRoute", name: "partner-api" },
        behavior: {
          mode: "On",
          rate: [{ name: "orders-write", path: "/v1/orders", methods: ["POST", "PUT"], threshold: 60, windowSeconds: 60, action: "Limit" }],
        },
      },
      status: { conditions: ready },
    },
    {
      metadata: { namespace: "shop", name: "checkout-waf", uid: "p2", resourceVersion: "12" },
      spec: {
        targetRef: { group: GW, kind: "HTTPRoute", name: "checkout" },
        mode: "Block",
        level: "Strict",
        onEngineError: "Deny",
        overInspectLimit: "Reject",
        unparsedBody: "Block",
        semantic: "Block",
        context: { mode: "Block", unknownParameters: "Record", definition: { configMap: "checkout-openapi", key: "openapi.yaml" } },
      },
      status: {
        conditions: [{ type: "Accepted", status: "False", reason: "Pending", message: "The definition has not been confirmed by the proxies" }],
      },
    },
  ],
  access: [
    {
      metadata: { namespace: "shop", name: "checkout-access", uid: "p3", resourceVersion: "13" },
      spec: { targetRef: { group: GW, kind: "HTTPRoute", name: "checkout" }, deny: ["203.0.113.0/24"] },
      status: { conditions: ready },
    },
    {
      metadata: { namespace: "shop", name: "storefront-access", uid: "p4", resourceVersion: "14" },
      // Covers the sample deny-list hits, so the list pages can show which entry matched.
      spec: { targetRef: { group: GW, kind: "HTTPRoute", name: "storefront" }, deny: ["198.51.100.200/29", "203.0.113.7"] },
      status: { conditions: ready },
    },
  ],
};

const inventory: RuleInventory = {
  version: 1,
  sources: [{ path: "crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", sha256: "0".repeat(64) }],
  not_running: [{ id: 942999, reason: "uses an operator the engine does not support yet" }],
  rules: [
    { id: 942100, phase: 2, tags: ["attack-sqli"], severity: 2, blocks: false, control: false, steers: false, releases: ["libinjection"] },
    { id: 942200, phase: 2, tags: ["attack-sqli"], severity: 2, blocks: false, control: false, steers: false, releases: [] },
    { id: 932100, phase: 2, tags: ["attack-rce"], severity: 2, blocks: false, control: false, steers: false, releases: [] },
    { id: 941100, phase: 2, tags: ["attack-xss"], severity: 2, blocks: false, control: false, steers: false, releases: ["libinjection"] },
    { id: 930110, phase: 2, tags: ["attack-lfi"], severity: 2, blocks: false, control: false, steers: false, releases: [] },
    { id: 920350, phase: 1, tags: ["attack-protocol"], severity: 3, blocks: false, control: true, steers: false, releases: [] },
    { id: 949110, phase: 2, tags: ["anomaly-evaluation"], severity: 2, blocks: true, control: false, steers: false, releases: [] },
  ],
};


// Sample attacks with the variety a real feed has: several kinds, a few loud sources among
// many quiet ones, bursts over two days. Addresses stay in the documentation ranges.
const KINDS: { category: string; rule: number; semantic?: string; at: string; paths: string[]; weight: number }[] = [
  { category: "sqli", rule: 942100, semantic: "sqli", at: "ARGS:q", paths: ["/search", "/api/orders", "/login"], weight: 30 },
  { category: "xss", rule: 941100, semantic: "xss", at: "ARGS:comment", paths: ["/search", "/review", "/"], weight: 22 },
  { category: "path-traversal", rule: 930100, semantic: "path-traversal", at: "ARGS:file", paths: ["/download", "/static", "/api/files"], weight: 14 },
  { category: "command-injection", rule: 932100, at: "ARGS:host", paths: ["/api/ping", "/cgi-bin/status"], weight: 9 },
  { category: "file-inclusion", rule: 931100, at: "ARGS:page", paths: ["/index.php", "/view"], weight: 7 },
  { category: "template-injection", rule: 934100, semantic: "template-injection", at: "ARGS:name", paths: ["/greet", "/render"], weight: 5 },
  { category: "scanner", rule: 913100, at: "REQUEST_HEADERS:User-Agent", paths: ["/.env", "/wp-admin/admin-ajax.php", "/.git/config", "/actuator/env"], weight: 13 },
];

function attackEvents(now: number): WafEvent[] {
  const out: WafEvent[] = [];
  let seed = 7;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const loud = ["198.51.100.23", "203.0.113.77", "192.0.2.145", "198.51.100.4", "203.0.113.9"];
  const pickClient = (): string => (rnd() < 0.55 ? loud[Math.floor(rnd() * rnd() * loud.length)] ?? "198.51.100.23" : `${["192.0.2", "198.51.100", "203.0.113"][Math.floor(rnd() * 3)] ?? "192.0.2"}.${1 + Math.floor(rnd() * 250)}`);
  const total = KINDS.reduce((n, k) => n + k.weight, 0);
  const pickKind = () => {
    let r = rnd() * total;
    for (const k of KINDS) if ((r -= k.weight) < 0) return k;
    return KINDS[0]!;
  };
  const routes: [string, string][] = [["storefront", "shop.example.test"], ["checkout", "pay.example.test"], ["partner-api", "api.example.test"]];
  for (let n = 0; n < 420; n++) {
    // Bursts: most attacks fall in a few windows, the rest spread thin.
    const burst = [3, 9, 20, 31, 40][Math.floor(rnd() * 5)] ?? 3;
    const hoursAgo = rnd() < 0.7 ? burst + rnd() * 1.5 : rnd() * 48;
    const k = pickKind();
    const [route, host] = routes[rnd() < 0.6 ? 0 : rnd() < 0.6 ? 1 : 2] ?? routes[0]!;
    const blocked = route !== "partner-api" && rnd() > 0.12;
    const signals: Signal[] = [{ id: String(k.rule), layer: "rules", category: k.category, severity: 2, confidence: null, location: k.at }];
    if (k.semantic && rnd() > 0.3) signals.push({ id: `semantic-${k.semantic}`, layer: "semantic", category: k.category, severity: 2, confidence: rnd() > 0.4 ? "high" : "medium", location: k.at });
    signals.push({ id: "rule-949110", layer: "rules", category: "anomaly", severity: 2, confidence: null });
    out.push({
      version: 1,
      time: new Date(now - hoursAgo * 3_600_000).toISOString(),
      request_id: `req-a${String(n).padStart(4, "0")}`,
      config_version: "a41f09c2",
      client: pickClient(),
      method: rnd() < 0.7 ? "GET" : "POST",
      host,
      path: k.paths[Math.floor(rnd() * k.paths.length)] ?? "/",
      namespace: "shop",
      route,
      type: "decision",
      phase: "request",
      outcome: blocked ? "blocked" : "flagged",
      verdict_status: 403,
      cause: signals.length > 2 ? `combined-${k.semantic}-rule-${k.rule}` : "rule-949110",
      signals,
      signals_left_out: 0,
    });
  }
  // Deny-list hits and behaviour bans, so those modules have something to show.
  for (let n = 0; n < 36; n++) {
    const behaviour = n % 3 === 0;
    out.push({
      version: 1,
      time: new Date(now - rnd() * 48 * 3_600_000).toISOString(),
      request_id: `req-p${String(n).padStart(4, "0")}`,
      config_version: "a41f09c2",
      client: behaviour ? "203.0.113.42" : `198.51.100.${200 + (n % 9)}`,
      method: "GET",
      host: "shop.example.test",
      path: behaviour ? "/api/login" : "/",
      namespace: "shop",
      route: "storefront",
      type: "decision",
      phase: "request",
      outcome: "blocked",
      verdict_status: 403,
      cause: behaviour ? "behavior-score" : "access-denied",
      signals: [behaviour ? { id: "behavior-score", layer: "behavior", category: "behavior", severity: 2, confidence: null } : { id: "access-denied", layer: "policy", confidence: null }],
      signals_left_out: 0,
    });
  }
  return out;
}

// Rate reports as the module writes them: one when a source goes over, one a minute while it
// stays over, one when it falls back; limited requests are uninspected 429s.
function rateEvents(now: number): WafEvent[] {
  const at = (min: number) => new Date(now - min * 60_000).toISOString();
  const head = (n: number, min: number, client: string, route: string, host: string, method: string, path: string) => ({
    version: 1, time: at(min), request_id: `req-r${String(n).padStart(4, "0")}`, config_version: "a41f09c2", client, method, host, path, namespace: "shop", route,
  });
  const report = (rule: string, window: number, threshold: number, count: number, state: string, limited: number): RateReport => ({ rule, window, threshold, count, state, limited });
  const out: WafEvent[] = [];
  const burst = "198.51.100.23";
  const rows: [number, string, number, number][] = [[14, "over", 121, 1], [13, "still-over", 388, 2214], [12, "still-over", 402, 2390], [11, "still-over", 260, 1508]];
  rows.forEach(([min, state, count, limited], i) => {
    const e: UninspectedEvent = { ...head(i, min, burst, "storefront", "shop.example.test", "GET", "/search"), type: "uninspected", reason: "behavior-rate-limited", status: 429, rate: [report("search-burst", 10, 120, count, state, limited)] };
    out.push(e);
  });
  // Recovery is written into the next request's decision.
  out.push({
    ...head(10, 9, burst, "storefront", "shop.example.test", "GET", "/search"), type: "decision", phase: "request", outcome: "allowed", verdict_status: null, cause: "",
    signals: [{ id: "behavior-rate-released", layer: "behavior", category: "behavior", confidence: null }], signals_left_out: 0,
    rate: [report("search-burst", 10, 120, 98, "released", 412)],
  } satisfies DecisionEvent);
  // An observing route only records, and says what blocking would have done.
  out.push({
    ...head(11, 32, "203.0.113.77", "partner-api", "api.example.test", "POST", "/v1/orders"), type: "decision", phase: "request", outcome: "flagged", verdict_status: 429, cause: "behavior-rate",
    signals: [{ id: "behavior-rate", layer: "behavior", category: "behavior", severity: 2, confidence: null }], signals_left_out: 0,
    rate: [report("orders-write", 60, 60, 97, "over", 1)],
  } satisfies DecisionEvent);
  // A full table counts no new source: passed, with a trace.
  out.push({
    ...head(12, 75, "192.0.2.99", "storefront", "shop.example.test", "GET", "/"), type: "decision", phase: "request", outcome: "allowed", verdict_status: null, cause: "",
    signals: [{ id: "behavior-rate-table-full", layer: "behavior", category: "behavior", confidence: null }], signals_left_out: 0,
  } satisfies DecisionEvent);
  // A state the UI does not know still shows.
  out.push({ ...head(13, 140, "192.0.2.61", "storefront", "shop.example.test", "GET", "/api/cart"), type: "uninspected", reason: "behavior-rate-limited", status: 429, rate: [report("api-burst", 10, 300, 301, "paused", 3)] } satisfies UninspectedEvent);
  return out;
}

function makeEvents(): WafEvent[] {
  const out: WafEvent[] = [];
  const now = Date.now();
  const paths = ["/", "/search", "/api/orders", "/api/cart", "/upload", "/login"];
  const rows: [string, string, number, number | null][] = [
    ["response-body-off", "storefront", 90, null],
    ["body-truncated", "storefront", 24, null],
    ["body-not-parsed", "storefront", 17, null],
    ["context-unavailable", "checkout", 13, null],
    ["no-route-policy", "checkout", 8, null],
    ["engine-error", "checkout", 3, 500],
    ["engine-error", "storefront", 2, null],
    ["tunnel", "storefront", 6, null],
    ["behavior-challenge-missing", "storefront", 5, 302],
    ["body-too-large", "checkout", 2, 413],
    ["some-future-reason", "assets", 1, null],
  ];
  let i = 0;
  const head = (route: string) => {
    i++;
    return {
      version: 1,
      time: new Date(now - i * 410_000).toISOString(),
      request_id: `req-${String(i).padStart(5, "0")}`,
      config_version: "a41f09c2",
      client: `203.0.113.${(i * 7) % 250}`,
      method: i % 3 === 0 ? "POST" : "GET",
      host: `${route}.example.test`,
      path: paths[i % paths.length] ?? "/",
      namespace: "shop",
      route,
    };
  };
  for (const [reason, route, n, status] of rows) {
    for (let k = 0; k < n; k++) {
      if (reason === "body-truncated" || reason === "body-not-parsed" || reason === "context-unavailable") {
        const e: DecisionEvent = {
          ...head(route), type: "decision", phase: "request", outcome: "allowed", verdict_status: null, cause: "",
          signals: [{ id: reason, layer: reason === "context-unavailable" ? "context" : "parser", confidence: null }],
          signals_left_out: 0,
        };
        out.push(e);
      } else {
        const e: UninspectedEvent = { ...head(route), type: "uninspected", reason, status };
        out.push(e);
      }
    }
  }
  out.push(...rateEvents(now));
  out.push(...attackEvents(now));
  return out.sort((a, b) => b.time.localeCompare(a.time));
}

function page<T>(items: T[]): Page<T> {
  return { items };
}

// Routes the editor may change, in the form a replace takes; the others need kubectl (the
// checkout route mirrors and splits across namespaces, which the subset cannot say).
const wizardSpecs = new Map<string, WizardRouteSpec>([
  ["shop/storefront", {
    parentRefs: [{ namespace: "edge", name: "public", sectionName: "https" }],
    hostnames: ["shop.example.test"],
    rules: [{ matches: [{ path: { type: "PathPrefix", value: "/" } }], backendRefs: [{ name: "storefront", port: 8080, weight: 90 }, { name: "storefront-canary", port: 8080, weight: 10 }] }],
  }],
  ["shop/partner-api", {
    parentRefs: [{ namespace: "edge", name: "public" }],
    hostnames: ["api.example.test"],
    rules: [
      { matches: [{ path: { type: "Exact", value: "/v1/health" } }], backendRefs: [{ name: "partner-api", port: 8080 }] },
      { matches: [{ path: { type: "PathPrefix", value: "/v1" } }], backendRefs: [{ name: "partner-api", port: 8080 }] },
    ],
  }],
]);

function editOf(r: Route): NonNullable<Route["edit"]> {
  const w = wizardSpecs.get(`${r.metadata.namespace}/${r.metadata.name}`);
  return w ? { editable: true, wizardSpec: structuredClone(w) } : { editable: false, reason: "The route uses fields the console cannot edit (filters, other namespaces' backends); change it with kubectl." };
}

const serviceSet = (w: WizardRouteSpec) => JSON.stringify(w.rules.map((r) => (r.backendRefs ?? []).map((b) => `${b.name}:${b.port}`)));

function needRoute(ns: string, name: string): Route {
  const r = routes.find((x) => x.metadata.namespace === ns && x.metadata.name === name);
  if (!r) throw new ApiError(404, "No such route");
  return r;
}

// A repeatable wave, so that numbers stay put across reloads and screenshots.
function wave(i: number, base: number, swing: number, seed: number): number {
  const noise = Math.abs(Math.sin(i * 12.9898 + seed) * 43758.5453) % 1;
  return Math.round(base + swing * (Math.sin(i / 4 + seed) + 1) + base * 0.4 * noise);
}

function seriesFor(hours: number, scale: number, seed: number): SeriesPoint[] {
  const points = hours <= 1 ? 12 : hours <= 24 ? 48 : 56;
  const step = (hours * 3_600_000) / points;
  const now = Date.now();
  return Array.from({ length: points }, (_, i) => {
    const burst = i > points * 0.6 && i < points * 0.72 ? 6 : 1;
    return {
      time: new Date(now - (points - i) * step).toISOString(),
      requests: Math.round(wave(i, 1800, 900, seed) * scale * (hours / points)),
      blocked: Math.round(wave(i, 9, 6, seed + 1) * burst * scale * (hours / points)),
      flagged: Math.round(wave(i, 5, 3, seed + 2) * scale * (hours / points)),
      passed: Math.round(wave(i, 3, 2, seed + 3) * scale * (hours / points)),
    };
  });
}

function totalsOf(series: SeriesPoint[], sources: number): Totals {
  const sum = (k: "requests" | "blocked" | "flagged" | "passed") => series.reduce((n, p) => n + p[k], 0);
  const blocked = sum("blocked");
  return { requests: sum("requests"), blocked, flagged: sum("flagged"), passed: sum("passed"), refused: Math.round(blocked * 0.02), sources };
}

const SCALE: Record<string, number> = { storefront: 1, checkout: 0.34, "partner-api": 0.21, assets: 0.12 };

function statsFor(hours: number, route?: string): Stats {
  const scale = route ? (SCALE[route] ?? 0.1) : 1.67;
  const series = seriesFor(hours, scale, route ? route.length : 0);
  const totals = totalsOf(series, Math.round(4200 * scale * Math.sqrt(hours / 24)));
  const previous = totalsOf(seriesFor(hours, scale * 0.86, 5), Math.round(3800 * scale));
  const b = totals.blocked;
  const split = (rows: [string, number, string?][]): Stats["attackTypes"] =>
    rows.map(([key, share, detail]) => ({ key, count: Math.round(b * share), detail }));
  return {
    totals,
    previous,
    series,
    attackTypes: split([["sqli", 0.38], ["xss", 0.21], ["path-traversal", 0.14], ["command-injection", 0.09], ["template-injection", 0.05], ["behavior", 0.13]]),
    topRoutes: Object.entries(SCALE).filter(([k]) => !route || k === route).map(([key, s]) => ({ key, count: Math.round(b * s * 0.6) })),
    topSources: DOC_IPS.slice(0, 6).map((key, i) => ({ key, count: Math.round(b * 0.28 * 0.72 ** i), detail: ["NL", "US", "DE", "SG", "CN", "RO"][i] })),
    topRules: [[942100, "attack-sqli"], [941100, "attack-xss"], [930110, "attack-lfi"], [932100, "attack-rce"], [920350, "attack-protocol"]].map(([key, detail], i) => ({ key: String(key), detail: String(detail), count: Math.round(b * 0.36 * 0.7 ** i) })),
    topPaths: ["/search", "/api/orders", "/login", "/.env", "/upload", "/wp-login.php"].map((key, i) => ({ key, count: Math.round(b * 0.3 * 0.74 ** i) })),
    countries: [["CN", 0.42], ["US", 0.19], ["NL", 0.12], ["DE", 0.09], ["SG", 0.07], ["RO", 0.04], ["GB", 0.03]].map(([key, share]) => ({ key: String(key), count: Math.round(b * Number(share)) })),
    statuses: [["200", 0.86], ["304", 0.06], ["404", 0.04], ["403", b / totals.requests], ["429", 0.003], ["502", 0.001]].map(([key, share]) => ({ key: String(key), count: Math.round(totals.requests * Number(share)) })),
    layers: [["parser", 0.06], ["rules", 0.61], ["semantic", 0.44], ["context", 0.08], ["behavior", 0.13]].map(([key, share]) => ({ key: String(key), count: Math.round(b * Number(share)) })),
  };
}

function ago(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

// Certificates in use, as /settings/certificates reports them (never a key).
const DAY_MS = 86_400_000;
function mockCert(c: Omit<CertificateUse, "state" | "daysLeft">, days?: number): CertificateUse {
  if (c.problem) return { ...c, state: c.problem };
  const left = days ?? 0;
  const state = left <= 0 ? "expired" : left <= 7 ? "critical" : left <= 30 ? "warning" : "ok";
  return { ...c, notAfter: new Date(Date.now() + left * DAY_MS).toISOString(), state, daysLeft: Math.trunc(left) };
}
const CERTS: CertificateUse[] = [
  mockCert({ namespace: "edge", name: "partner-api", gateways: ["edge/internal"], dnsNames: ["partner.example.test"], platform: false }, 5),
  mockCert({ namespace: "shop", name: "old-promo", gateways: [], dnsNames: ["promo.example.test"], platform: false, problem: "missing" }),
  mockCert({ namespace: "edge", name: "wildcard-example-test", gateways: ["edge/public"], dnsNames: ["*.example.test", "example.test", "www.example.test", "api.example.test"], platform: false }, 21),
  mockCert({ file: "xDS", platform: true }, 64),
  mockCert({ file: "management API", platform: true }, 64),
];

// A host's: listener certificates from the file (namespace "file", <listener>.c<index>) and
// the control plane's own.
const HOST_CERTS: CertificateUse[] = [
  mockCert({ namespace: "file", name: "https.c0", gateways: ["file/main"], dnsNames: ["grafana.example.internal", "wiki.example.internal"], platform: true }, 10),
  mockCert({ namespace: "file", name: "legacy.c0", gateways: ["file/main"], dnsNames: [], platform: true, problem: "missing" }),
  mockCert({ file: "xDS", platform: true }, 300),
  mockCert({ file: "management API", platform: true }, 300),
];

function mockDraft(): DraftApi {
  let actions: SourceAction[] = [
    { id: "a1", client: "203.0.113.42", country: "NL", route: "storefront", action: "ban", signal: "behavior-score", observed: 62, windowSeconds: 60, since: ago(6), until: ago(-4), hits: 318, active: true },
    { id: "a2", client: "198.51.100.23", country: "US", route: "checkout", action: "challenge", signal: "behavior-login-failures", observed: 14, windowSeconds: 60, since: ago(18), until: ago(-12), hits: 41, active: true },
    { id: "a3", client: "192.0.2.61", country: "DE", route: "storefront", action: "ban", signal: "behavior-scan", observed: 27, windowSeconds: 60, since: ago(45), until: ago(-15), hits: 902, active: true },
    { id: "a4", client: "198.51.100.88", country: "SG", route: "storefront", action: "challenge", signal: "behavior-enumeration", observed: 133, windowSeconds: 60, since: ago(160), until: ago(100), hits: 77, active: false },
    { id: "a5", client: "203.0.113.130", country: "RO", route: "partner-api", action: "ban", signal: "behavior-score", observed: 55, windowSeconds: 60, since: ago(410), until: ago(350), hits: 64, active: false },
  ];
  return {
    stats: async (_ns, q) => statsFor(q.hours, q.route),
    attackGroups: async (_ns, q) => {
      const scale = q.hours / 24;
      return DOC_IPS.slice(0, 7).map((client, i): AttackGroup => ({
        id: `g${i}`,
        client,
        country: ["NL", "US", "DE", "SG", "CN", "RO", "GB"][i] ?? "",
        namespace: "shop",
        route: i % 3 === 2 ? "checkout" : "storefront",
        count: Math.round((920 * 0.62 ** i + 3) * Math.max(scale, 0.2)),
        blocked: Math.round((860 * 0.62 ** i + 2) * Math.max(scale, 0.2)),
        categories: [["sqli", "xss"], ["path-traversal"], ["sqli"], ["command-injection", "sqli"], ["xss"], ["template-injection"], ["behavior"]][i] ?? [],
        firstSeen: ago(40 + i * 75),
        lastSeen: ago(2 + i * 11),
      })).filter((g) => !q.route || g.route === q.route);
    },
    sourceActions: async () => structuredClone(actions),
    releaseSource: async (_ns, id) => {
      actions = actions.map((a) => (a.id === id ? { ...a, active: false, until: new Date().toISOString() } : a));
    },
    challengeStats: async () => [
      { client: "pc", issued: 1240, passed: 1012 },
      { client: "h5", issued: 860, passed: 611 },
      { client: "native", issued: 214, passed: 188 },
    ],
    authApps: async () => [
      { route: "admin-portal", methods: ["password", "oidc"], enabled: true, sessionMinutes: 480 },
      { route: "partner-api", methods: ["oidc"], enabled: false, sessionMinutes: 60 },
    ],
    authLogs: async () => [
      { id: "l1", time: ago(8), user: "alice@example.test", route: "admin-portal", method: "oidc", client: "198.51.100.23", success: true },
      { id: "l2", time: ago(33), user: "unknown", route: "admin-portal", method: "password", client: "203.0.113.42", success: false },
      { id: "l3", time: ago(140), user: "bob@example.test", route: "admin-portal", method: "password", client: "192.0.2.15", success: true },
    ],
    dynamicApps: async () => [
      { route: "storefront", html: true, js: false, excludedPaths: ["/api/", "/static/"], breakage: 3 },
      { route: "checkout", html: false, js: false, excludedPaths: [], breakage: 0 },
    ],
  };
}

// The visitor pages' look the sample backend keeps, and what a page shows with none set.
const LOOK_DEFAULTS: Appearance = {
  title: "请求已被拦截 · Request blocked",
  description: "出于安全原因，这次请求没有送达网站。\nThis request was stopped for security reasons and did not reach the site.",
  brandColor: "#165DFF",
  siteName: "",
  poweredBy: true,
  pages: {
    denied: { title: "访问被拒绝 · Access denied", message: "你的网络不在这个网站的允许范围内。\nYour network is not allowed to reach this site." },
    notFound: { title: "页面不存在 · Page not found", message: "这个地址没有内容。\nThere is nothing at this address." },
    badGateway: { title: "网站暂时出错 · Bad gateway", message: "网站后端回了错误的响应，请稍后再试。\nThe site's backend answered wrongly; try again later." },
    unavailable: { title: "网站暂时不可用 · Service unavailable", message: "网站后端暂时连不上，请稍后再试。\nThe site's backend cannot be reached; try again later." },
    timeout: { title: "网站响应超时 · Gateway timeout", message: "网站后端没有及时响应，请稍后再试。\nThe site's backend did not answer in time; try again later." },
    noSite: { title: "没有找到站点 · No site here", message: "这个域名还没有配置站点。\n检查域名是否解析到了这台网关，或在后台添加站点。\nNo site is set up for this host name." },
    welcome: { title: "网关已就绪 · The gateway is up", message: "MXWAF 已经装好并在运行。\n在后台添加站点后，这里会显示你的网站。\nMXWAF is installed and running; add a site to serve it here." },
  },
};

// The default error pages the sample backend builds from the look, as the control plane does
// (a sample page: the real one is the gateway's own default page template).
function lookErrorPages(a: Appearance): { status: number; contentType: string; body: string }[] {
  const esc = (x: string) => x.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const page = (k: PageKey) => {
    const title = a.pages?.[k]?.title || LOOK_DEFAULTS.pages?.[k]?.title || "";
    const message = a.pages?.[k]?.message || LOOK_DEFAULTS.pages?.[k]?.message || "";
    const brand = a.brandColor || LOOK_DEFAULTS.brandColor || "#165DFF";
    return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title></head><body style="margin:0;font-family:sans-serif;background:${brand};color:#fff;display:grid;place-items:center;min-height:100vh"><main style="max-width:560px;padding:32px"><p>${esc(a.siteName || "")}</p><h1>${esc(title)}</h1><p style="white-space:pre-line">${esc(message)}</p>${a.poweredBy === false ? "" : "<p style=\"opacity:.7\">安全检测能力由 MXWAF 驱动</p>"}</main></body></html>`;
  };
  return ([[404, "notFound"], [502, "badGateway"], [503, "unavailable"], [504, "timeout"]] as const).map(([status, k]) => ({ status, contentType: "text/html", body: page(k) }));
}

const SAMPLE_AUDIT: AuditEntry[] = [
  { time: ago(12), event: "write", actor: "mxwaf-account:ops-admin", source: "192.0.2.15", operation: "update", resource: "wafpolicies", namespace: "shop", name: "storefront-waf", result: "success", status: 200, relaxes: true, request: "req-7f3a91", record: { event: "write", relaxes: true } },
  { time: ago(38), event: "sign-in", actor: "mxwaf-account:sec-li", target: "sec-li", source: "198.51.100.23", result: "success", relaxes: false, request: "req-7f3a77", record: { event: "sign-in" } },
  { time: ago(95), event: "account create", actor: "mxwaf-account:ops-admin", target: "shop-viewer", source: "192.0.2.15", result: "success", relaxes: false, request: "req-7f3a52", record: { event: "account create" } },
  { time: ago(140), event: "sign-in refused", target: "shop-viewer", source: "203.0.113.42", result: "refused", status: 401, relaxes: false, request: "req-7f3a40", record: { event: "sign-in refused" } },
  { time: ago(240), event: "write refused", actor: "mxwaf-account:sec-li", source: "198.51.100.23", operation: "update", resource: "accesspolicies", namespace: "shop", name: "checkout-access", result: "refused", status: 409, relaxes: false, request: "req-7f3a2c", record: { event: "write refused" } },
  { time: ago(1470), event: "write", actor: "mxwaf-account:ops-admin", source: "192.0.2.15", operation: "delete", resource: "wafpolicies", namespace: "shop", name: "old-waf", result: "unknown", relaxes: true, request: "req-7f39f0", record: { event: "write" } },
  { time: ago(2900), event: "write", actor: "mxwaf-account:ops-admin", source: "192.0.2.15", operation: "update", resource: "settings/appearance", result: "success", relaxes: false, request: "req-7f39c8", record: { event: "write" } },
];

let look: { settings: Appearance; version: number } = { settings: {}, version: 1 };
// A host's traffic switch and region database, for the sample backend.
let trafficSwitch = { enabled: false, version: 0 };
let geo: GeoIPView = {
  available: true, source: "bundled", databaseType: "DBIP-Country-Lite", buildTime: "2026-12-01T00:00:00Z", size: 7_812_345,
  sha256: "3f9a1c0b7e2d4a5f6c8b9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c", updatedAt: "2026-12-19T08:00:00Z", fileName: "dbip-country-lite-2026-12.mmdb",
  attribution: "IP Geolocation by DB-IP", attributionURL: "https://db-ip.com", loaded: true,
};

// Alert notifications. ?alerting=off answers as an installation without them (503).
const ALERTING_OFF = query.get("alerting") === "off";
const ALERT_DEFAULTS: AlertSettings["rules"] = { attack: { min: 300, factor: 3 }, gateway: {}, certificate: { warnDays: 14, criticalDays: 3 }, events: {} };
const ALERT_HOSTS = ["hooks.example.com:443", "*.example.net:443", "smtp.example.com:465"];
const alerts: { settings: AlertSettings; secrets: Map<string, { value: string; updated: string }>; cmv: number; secv: number; lastTest: Map<string, number>; history: AlertDelivery[] } = {
  settings: {
    channels: [
      { id: "ops", type: "feishu", name: "运维值班群", enabled: true, categories: [], minSeverity: "" },
      { id: "sec-mail", type: "email", name: "安全组邮件", enabled: true, categories: ["attack", "certificate"], minSeverity: "critical", email: { host: "smtp.example.com", port: 465, username: "alerts@example.com", from: "alerts@example.com", to: ["sec@example.com", "oncall@example.com"] } },
      { id: "relay", type: "webhook", name: "", enabled: false, categories: ["gateway"], minSeverity: "" },
    ],
    rules: { attack: {}, gateway: {}, certificate: {}, events: {} },
  },
  secrets: new Map([
    ["ops.url", { value: "https://bot.example.net/open-apis/bot/v2/hook/0000-sample", updated: ago(60 * 24 * 3) }],
    ["ops.signingKey", { value: "sample-signing-key", updated: ago(60 * 24 * 3) }],
    ["sec-mail.password", { value: "sample-password", updated: ago(60 * 24 * 10) }],
  ]),
  cmv: 7,
  secv: 4,
  lastTest: new Map(),
  history: [
    { time: ago(12), channel: "ops", type: "feishu", category: "gateway", alerts: 2, attempt: 1, result: "sent" },
    { time: ago(95), channel: "sec-mail", type: "email", category: "certificate", alerts: 1, attempt: 3, result: "failed", detail: "smtp: 535 authentication failed" },
    { time: ago(96), channel: "sec-mail", type: "email", category: "certificate", alerts: 1, attempt: 2, result: "retrying", detail: "smtp: 535 authentication failed" },
    { time: ago(240), channel: "ops", type: "feishu", category: "attack", alerts: 14, digest: true, attempt: 1, result: "sent" },
    { time: ago(300), channel: "ops", type: "feishu", category: "test", alerts: 0, test: true, attempt: 1, result: "failed", code: "19021", detail: "the platform answered code 19021: sign match fail or timestamp is not within one hour from current time" },
  ],
};

function alertingView(): AlertingView {
  const secrets: AlertingView["secrets"] = {};
  const urls: Record<string, string> = {};
  for (const c of alerts.settings.channels) {
    const fields: SecretField[] = c.type === "email" ? ["password"] : c.type === "wecom" ? ["url"] : ["url", "signingKey"];
    for (const f of fields) {
      const v = alerts.secrets.get(`${c.id}.${f}`);
      secrets[`${c.id}.${f}`] = v ? { set: true, updated: v.updated } : { set: false };
      if (f === "url" && v) urls[c.id] = `${new URL(v.value).origin}/…`;
    }
  }
  return {
    settings: structuredClone(alerts.settings), secrets, urls, configMapVersion: String(alerts.cmv), secretVersion: String(alerts.secv),
    defaults: structuredClone(ALERT_DEFAULTS), configMap: HOST ? "file/alerting" : "mxwaf-system/mxwaf-controlplane-alerting", secret: HOST ? "file/alerting" : "mxwaf-system/mxwaf-controlplane-alerting",
    enabled: !HOST, allowedHosts: [...ALERT_HOSTS], types: ["webhook", "feishu", "wecom", "email"], unavailable: [],
  };
}

// The installation's defaults. ?defaults=off answers as a control plane without them.
const DEFAULTS_OFF = query.get("defaults") === "off";
const DEFAULTS_BUILT_IN: DefaultsSettings = { mode: "Observe", level: "Balanced", inspectBodyBytes: 1 << 20 };
const DEFAULTS_ROUTES = ["infra/console", "shop/checkout", "shop/storefront", "shop/search"];
const DEFAULTS_GATEWAYS = ["infra/edge", "shop/web"];
const dflt: { settings: DefaultsSettings; version: number; history: DefaultsRevision[] } = {
  settings: { inspectBodyBytes: 512 << 10, trustedProxies: ["192.0.2.0/24"] },
  version: 3,
  history: [
    { time: ago(60 * 26), by: "mxwaf-account:ops-admin", before: { inspectBodyBytes: 512 << 10 }, after: { inspectBodyBytes: 512 << 10, trustedProxies: ["192.0.2.0/24"] }, relaxes: true },
    { time: ago(60 * 24 * 6), by: "mxwaf-account:sec-li", before: {}, after: { inspectBodyBytes: 512 << 10 }, relaxes: true },
  ],
};

function defaultsReady() {
  if (DEFAULTS_OFF) throw new ApiError(503, "the installation keeps no defaults");
}

function defaultsWarnings(s: DefaultsSettings): string[] {
  return (s.trustedProxies ?? []).filter(proxyWide).map((p) => `trusted proxy range ${p} is wide: any host in it, pods of the cluster included, can name its own client address`);
}

function defaultsProblems(s: DefaultsSettings): string[] {
  const out: string[] = [];
  if (s.mode !== undefined && s.mode !== "Observe" && s.mode !== "Block") out.push("mode must be Observe or Block");
  if (s.level !== undefined && !["Relaxed", "Balanced", "Strict"].includes(s.level)) out.push("level must be Relaxed, Balanced or Strict");
  const b = s.inspectBodyBytes;
  if (b !== undefined && (!Number.isInteger(b) || b < 64 << 10 || b > 16 << 20)) out.push(`inspectBodyBytes must be from ${64 << 10} to ${16 << 20}`);
  const proxies = s.trustedProxies ?? [];
  if (proxies.length > 64) out.push("at most 64 trusted proxy ranges");
  const seen = new Set<string>();
  for (const p of proxies) {
    if (proxyProblem(p, (_z, en) => en)) out.push(`trusted proxy ${JSON.stringify(p.slice(0, 64))} is not an address or a range without host bits; /0, loopback, link-local, multicast and unspecified addresses are refused`);
    else if (seen.has(proxyKey(p))) out.push(`trusted proxy ${p} is listed twice`);
    seen.add(proxyKey(p));
  }
  return out;
}

function defaultsView(): DefaultsView {
  return {
    settings: structuredClone(dflt.settings), builtIn: { ...DEFAULTS_BUILT_IN }, warnings: defaultsWarnings(dflt.settings),
    limits: { minInspectBodyBytes: 64 << 10, maxInspectBodyBytes: 16 << 20, maxTrustedProxies: 64 },
    resourceVersion: String(dflt.version), configMap: "mxwaf-system/mxwaf-controlplane-defaults", history: structuredClone(dflt.history),
  };
}

function alertingReady() {
  if (ALERTING_OFF) throw new ApiError(503, "the installation has no alerting configured (alerting.enabled in the chart)");
}

// Quotas as an installation with per-namespace limits set: shop is past its route quota (the
// newest two left out), payments is near its WAF policies'. `?quota=off` answers as file mode.
const QUOTA_OFF = query.get("quota") === "off";
const QUOTA_LIMITS: Record<string, number> = { routes: 20, wafpolicies: 10, accesspolicies: 10, backendpolicies: 0, gatewaypolicies: 0, authpolicies: 5, backendtlspolicies: 0, ipgroups: 64, gateways: 2 };
const QUOTA_USED: Record<string, Record<string, [used: number, over?: number]>> = {
  edge: { gateways: [2], gatewaypolicies: [1], accesspolicies: [1] },
  payments: { routes: [6], wafpolicies: [9], backendpolicies: [3] },
  shop: { routes: [22, 2], wafpolicies: [4], accesspolicies: [2], ipgroups: [2], authpolicies: [1], backendtlspolicies: [1] },
};

function quotaView(ns: string | null): QuotaView {
  if (QUOTA_OFF) throw new ApiError(404, "not found");
  // A host: the file's one namespace, and the totals with the host's limits.
  if (HOST) {
    // The shape GET /quota has on a host: per-gateway kinds (the busiest gateway's use) and one total.
    return {
      namespaces: [{ namespace: "file", quotas: [
        { kind: "listeners", used: 2, limit: 64, over: 0 },
        { kind: "routes", used: 7, limit: 10_000, over: 0 },
        { kind: "hostnames", used: 3, limit: 20_000, over: 0 },
        { kind: "backends", used: 5, limit: 10_000, over: 0 },
        { kind: "endpoints", used: 6, limit: 100_000, over: 0 },
        { kind: "access_entries", used: 1_204, limit: 400_000, over: 0 },
      ] }],
      total: [{ kind: "gateways_total", used: 1, limit: 64, over: 0 }],
    };
  }
  const names = ns === null ? Object.keys(QUOTA_USED).sort() : [ns];
  const view: QuotaView = {
    namespaces: names.map((n) => ({
      namespace: n,
      quotas: Object.entries(QUOTA_LIMITS).map(([kind, limit]) => {
        const [used, over] = QUOTA_USED[n]?.[kind] ?? [0];
        return { kind, used, limit, over: over ?? 0 };
      }),
    })),
  };
  if (ns === null) {
    const gateways = Object.values(QUOTA_USED).reduce((a, u) => a + (u.gateways?.[0] ?? 0), 0);
    view.total = [
      { kind: "gateways_total", used: gateways, limit: 0, over: 0 },
      { kind: "access_entries_total", used: 352_118, limit: 400_000, over: 0 },
    ];
  }
  return view;
}

export function mockBackend(): Backend {
  const events = makeEvents();
  // A null namespace: every namespace, as a Gateway's events cross them.
  const inScope = (ns: string | null, q: Pick<EventQuery, "route" | "since" | "until">) =>
    events.filter(
      (e) =>
        (ns === null || e.namespace === ns) &&
        (!q.route || e.route === q.route) &&
        (!q.since || e.time >= q.since) &&
        (!q.until || e.time <= q.until),
    );
  let rv = 100;
  const GLOBAL_NS = "mxwaf-system";
  const groups: { metadata: ObjectMeta; spec: IpGroupSpec }[] = [
    { metadata: { namespace: "shop", name: "office", uid: "g1", resourceVersion: "11", creationTimestamp: ago(9000) }, spec: { description: "办公出口 / office exits", entries: ["198.51.100.0/24", "203.0.113.64/27", "2001:db8:10::/48"] } },
    { metadata: { namespace: "shop", name: "partners", uid: "g2", resourceVersion: "12", creationTimestamp: ago(3000) }, spec: { description: "合作方回调", entries: ["192.0.2.10", "192.0.2.11"] } },
    { metadata: { namespace: GLOBAL_NS, name: "scanners", uid: "g3", resourceVersion: "13", creationTimestamp: ago(90000) }, spec: { description: "已知扫描器 / known scanners", entries: ["203.0.113.0/24"] } },
  ];
  // As the API: the policies within reach that name the group, once per list.
  const groupUses = (g: { metadata: ObjectMeta }): IpGroup["usedBy"] =>
    (policies.access as AccessPolicy[]).flatMap((p) => {
      const { namespace, name } = p.metadata;
      if (namespace !== g.metadata.namespace && g.metadata.namespace !== GLOBAL_NS) return [];
      const names = (refs?: IpGroupRef[]) => (refs ?? []).some((r) => r.name === g.metadata.name && (r.namespace || namespace) === g.metadata.namespace);
      return (["allow", "deny"] as const).filter((list) => names(list === "allow" ? p.spec.allowGroups : p.spec.denyGroups)).map((list) => ({ namespace, name, list }));
    });
  const groupView = (g: { metadata: ObjectMeta; spec: IpGroupSpec }): IpGroup => {
    const usedBy = groupUses(g);
    return { ...structuredClone(g), usedBy, usedByCount: usedBy.length, global: g.metadata.namespace === GLOBAL_NS };
  };
  const groupSummary = (g: { metadata: ObjectMeta; spec: IpGroupSpec }): IpGroupSummary => {
    const v = groupView(g);
    return { metadata: v.metadata, description: g.spec.description, entries: g.spec.entries?.length ?? 0, sample: (g.spec.entries ?? []).slice(0, 3), usedBy: v.usedBy, usedByCount: v.usedByCount, global: v.global };
  };
  const checkGroup = (spec: IpGroupSpec) => {
    const bad = (spec.entries ?? []).filter((e) => cidrProblem(e) !== null);
    if (bad.length) throw new ApiError(422, "The group is not valid", bad.map((e) => `entry "${e}" is not an address or prefix without host bits`), "req-mock");
  };

  const find = (kind: PolicyKind, ns: string, name: string) =>
    policies[kind].find((p) => p.metadata.namespace === ns && p.metadata.name === name);

  const check = (spec: AnyPolicy["spec"]) => {
    if ("inspectBodyBytes" in spec && spec.inspectBodyBytes && spec.maxBodyBytes && spec.inspectBodyBytes > spec.maxBodyBytes) {
      throw new ApiError(422, "The policy is not valid", ["inspectBodyBytes must not exceed maxBodyBytes"], "req-mock");
    }
    const b = "behavior" in spec ? spec.behavior : undefined;
    // The control plane's own wording, in English, as a real 422 would carry it.
    const rate = rateProblems(b?.rate, (_zh, en) => en);
    if (rate.length > 0) throw new ApiError(422, "The policy is not valid", rate.map((p) => `spec.${p}`), "req-mock");
    // As BehaviorScopeProblems: bans and challenges are for Gateway policies unless routeActions,
    // and only a layer that is on reaches other routes.
    const acts = [b?.score, b?.scan, b?.enumeration, b?.login, ...(b?.rate ?? [])].some((x) => x && (x.action === "Ban" || x.action === "Challenge"));
    if (b?.mode === "On" && acts && spec.targetRef.kind !== "Gateway" && !ROUTE_ACTIONS) {
      throw new ApiError(422, "The policy is not valid", ["behavior: Ban and Challenge hold for a source on every route of the gateway, other namespaces' included, so only a Gateway policy may use them; a namespace or route policy may Record (the platform can allow them with controlplane.behavior.routeActions)"], "req-mock");
    }
  };

  // The control plane's own wording, as a real 422 carries it.
  const checkAuth = (spec: AuthPolicySpec) => {
    if (spec.jwt || spec.extAuth) throw new ApiError(422, "The policy is not valid", ["the API writes an AuthPolicy's sign-in (oidc) only; jwt and extAuth are written with kubectl"], "req-mock");
    if (!spec.oidc?.scopes.includes("openid")) throw new ApiError(422, "The policy is not valid", ["the scopes must include openid"], "req-mock");
  };

  const listEventsOf = async (ns: string | null, q: EventQuery): Promise<Page<WafEvent>> => {
    if (q.requestId !== undefined && !/^[0-9A-Za-z-]{1,64}$/.test(q.requestId)) throw new ApiError(400, "requestId is 1 to 64 letters, digits or hyphens");
    const rows = inScope(ns, q).filter((e) => {
      if (q.requestId && e.request_id !== q.requestId) return false;
      if (!q.type) return true;
      if (q.type === "uninspected") {
        const r = passReason(e);
        return r !== null && (!q.reason || r === q.reason);
      }
      if (q.type === "blocked") {
        if (q.reason) throw new ApiError(400, "reason does not apply to type blocked");
        return e.type === "decision" && e.outcome !== "allowed";
      }
      return e.type === "decision" && passReason(e) === null && (!q.reason || e.cause === q.reason);
    });
    return page(rows.slice(0, q.limit ?? 100));
  };

  return {
    draft: mockDraft(),
    ...mockHost(),
    info: async () => HOST
      ? ({ mode: "file", writable: false, hostConfig: true, eventStore: true, auditLog: true, appearance: true, loginSecurity: true, twoStep: true, retentionWrite: true, accessLog: true, apiTokens: true, signIn: true, behaviorRate: RATE_ENABLED, traffic: { enabled: trafficSwitch.enabled, regions: geo.available, switchable: true } })
      : ({ auditLog: true, appearance: true, loginSecurity: true, twoStep: true, ipGroups: true, defaults: !DEFAULTS_OFF, mode: "kubernetes", writable: true, eventStore: true, routeActions: ROUTE_ACTIONS, behaviorRate: RATE_ENABLED, traffic: { enabled: true, regions: false }, authPolicies: true, signIn: true, routeKinds: ["HTTPRoute", "TCPRoute"], readOnlyPolicies: ["backendpolicies", "gatewaypolicies", "backendtlspolicies"] }),
    trafficSummary: async (view, range) => mockSummary(view, range, Date.now()),
    trafficSeries: async (view, range, step, metrics) => mockSeries(view, range, step, metrics, Date.now()),
    trafficTop: async (view, range, dimension, limit) => mockTop(view, range, dimension, limit ?? 10, Date.now()),
    trafficRegions: async (view, range, kind) => mockRegions(view, range, kind, Date.now()),
    trafficPaths: async (view, range, sort, limit) => mockPaths(view, range, sort ?? "requests", limit ?? 50, Date.now()),
    trafficRate: async (view, seconds) => mockRate(view, seconds, Date.now()),
    namespaces: async () => ({ items: ["shop", "edge"], truncated: false }),
    quota: async (ns) => quotaView(ns),
    listEvents: listEventsOf,
    // The sample events carry no gateway: every sample event stands in for its own.
    listGatewayEvents: (_ns, _name, q) => listEventsOf(null, q),
    eventSummary: async (ns, q) => page(summarize(inScope(ns, q))),
    eventCounts: async (ns, q) => {
      const rows = ns === null ? events.filter((e) => (!q.since || e.time >= q.since) && (!q.until || e.time <= q.until)) : inScope(ns, q);
      const decided = (o: string) => rows.filter((e) => e.type === "decision" && e.outcome === o).length;
      return {
        since: q.since ?? "",
        until: q.until ?? "",
        counts: { blocked: decided("blocked"), flagged: decided("flagged"), unjudged: rows.filter((e) => e.type === "uninspected" || (e.type === "decision" && (e.pass_reasons?.length ?? 0) > 0)).length, total: rows.length },
        partial: false,
      };
    },
    listGateways: async () => page(gateways),
    getGateway: async (ns, name) => {
      const g = gateways.find((x) => x.metadata.namespace === ns && x.metadata.name === name);
      if (!g) throw new ApiError(404, "No such gateway");
      // A single Gateway's view says when its listeners' certificates expire; a list does not.
      return { ...g, listeners: (g.listeners ?? []).map((l) => {
        const expiry = (l.certificates ?? []).flatMap((c) => {
          const [cns, cn] = c.includes("/") ? c.split("/") : [ns, c];
          const m = CERTS.find((x) => !x.file && x.namespace === cns && x.name === cn);
          return m ? [{ namespace: cns ?? ns, name: cn ?? c, notAfter: m.notAfter, dnsNames: m.dnsNames, problem: m.problem, state: m.state, daysLeft: m.daysLeft }] : [];
        });
        return expiry.length ? { ...l, certificateExpiry: expiry } : l;
      }) };
    },
    getRules: async () => inventory,
    listRoutes: async (ns) => page(routes.filter((r) => r.metadata.namespace === ns).map(summaryOf)),
    listGatewayRoutes: async (ns, name) => {
      if (!gateways.some((g) => g.metadata.namespace === ns && g.metadata.name === name)) throw new ApiError(404, "not found");
      return { ...page(gatewayRoutes(ns, name)), truncated: false };
    },
    listKindRoutes: async (kind, ns) => {
      if (kind !== "TCPRoute") throw new ApiError(404, "not found");
      return page(tcpRoutes.filter((r) => r.metadata.namespace === ns));
    },
    getRoute: async (ns, name) => {
      const r = needRoute(ns, name);
      return { ...withEffective(r), edit: editOf(r) };
    },
    replaceRoute: async (ns, name, resourceVersion, spec) => {
      const r = needRoute(ns, name);
      const key = `${ns}/${name}`;
      const before = wizardSpecs.get(key);
      if (!before) throw new ApiError(409, "The stored route does not fit the wizard's subset; change it with kubectl");
      if (r.metadata.resourceVersion !== resourceVersion) throw new ApiError(409, "The route changed since it was read");
      if (serviceSet(before) !== serviceSet(spec)) throw new ApiError(409, "Backend Services cannot change here; use kubectl");
      wizardSpecs.set(key, structuredClone(spec));
      r.metadata = { ...r.metadata, resourceVersion: String(++rv) };
      r.hostnames = spec.hostnames;
      r.spec = { rules: spec.rules.map((x) => ({ matches: (x.matches ?? []).map((m) => ({ path: { type: m.path?.type ?? "PathPrefix", value: m.path?.value } })), backends: (x.backendRefs ?? []).map((b) => ({ name: b.name, port: b.port, weight: b.weight })) })) };
      const sec = spec.parentRefs[0]?.sectionName;
      for (const a of r.attachments ?? []) a.sectionNames = sec ? [sec] : undefined;
      return { metadata: structuredClone(r.metadata), spec: structuredClone(spec) };
    },
    listReadOnlyPolicies: async (kind, ns) => page(structuredClone(readOnlyPolicies[kind].filter((p) => p.metadata.namespace === ns))),
    getReadOnlyPolicy: async (kind, ns, name) => {
      const p = readOnlyPolicies[kind].find((x) => x.metadata.namespace === ns && x.metadata.name === name);
      if (!p) throw new ApiError(404, "not found");
      return structuredClone(p);
    },
    createRoute: async (ns, name, spec) => {
      if (routes.some((r) => r.metadata.namespace === ns && r.metadata.name === name)) throw new ApiError(409, "A route of this name already exists");
      const metadata = { namespace: ns, name, uid: `r${++rv}`, resourceVersion: String(++rv) };
      // Not yet attached: the sample has no control plane to accept it.
      const rules = spec.rules.map((x) => ({
        matches: (x.matches ?? []).map((m) => ({ path: { type: m.path?.type ?? "PathPrefix", value: m.path?.value } })),
        backends: (x.backendRefs ?? []).map((b) => ({ name: b.name, port: b.port, weight: b.weight })),
        ...(x.filters ? { filters: x.filters.map((f) => ({ type: f.type, ...f.requestRedirect })) } : {}),
      }));
      routes.push({ metadata, hostnames: spec.hostnames, attachments: [], spec: { rules } } as Route);
      wizardSpecs.set(`${ns}/${name}`, structuredClone(spec));
      return { metadata, spec: structuredClone(spec) };
    },
    listPolicies: async (kind, ns) => page(structuredClone(policies[kind].filter((p) => p.metadata.namespace === ns))),
    getPolicy: async (kind, ns, name) => {
      const p = find(kind, ns, name);
      if (!p) throw new ApiError(404, "No such policy");
      return structuredClone(p);
    },
    createPolicy: async (kind, ns, name, spec) => {
      if (find(kind, ns, name)) throw new ApiError(409, "A policy of this name already exists");
      check(spec);
      const p = { metadata: { namespace: ns, name, uid: `p${++rv}`, resourceVersion: String(++rv) }, spec } as AnyPolicy;
      policies[kind].push(p);
      return structuredClone(p);
    },
    replacePolicy: async (kind, ns, name, resourceVersion, spec) => {
      const p = find(kind, ns, name);
      if (!p) throw new ApiError(404, "No such policy");
      if (p.metadata.resourceVersion !== resourceVersion) throw new ApiError(409, "The policy changed since it was read");
      check(spec);
      p.spec = spec;
      p.metadata = { ...p.metadata, resourceVersion: String(++rv) };
      // A copy, as a real response is: the editor compares what it holds with what it edits.
      return structuredClone(p);
    },
    listAuthPolicies: async (ns) => page(structuredClone(authPolicies.filter((p) => p.metadata.namespace === ns))),
    createAuthPolicy: async (ns, name, spec) => {
      if (authPolicies.some((p) => p.metadata.namespace === ns && p.metadata.name === name)) throw new ApiError(409, "A policy of this name already exists");
      checkAuth(spec);
      const holder = authPolicies.find((x) => x.metadata.namespace === ns && x.spec.targetRef.name === spec.targetRef.name);
      if (holder) throw new ApiError(409, `AuthPolicy ${holder.metadata.name} already applies to HTTPRoute ${spec.targetRef.name}; a route takes one`);
      // As a real control plane: the Secret is not looked at when written, its status says.
      const p: AuthPolicy = { metadata: { namespace: ns, name, uid: `a${++rv}`, resourceVersion: String(++rv) }, spec, status: { conditions: [{ type: "Accepted", status: "False", reason: "Invalid", message: `Secret ${spec.oidc?.clientSecretRef.name} does not exist or is not of type mxwaf.matrixplus.io/oidc-client` }] } };
      authPolicies.push(p);
      return structuredClone(p);
    },
    replaceAuthPolicy: async (ns, name, resourceVersion, spec) => {
      const p = authPolicies.find((x) => x.metadata.namespace === ns && x.metadata.name === name);
      if (!p) throw new ApiError(404, "No such policy");
      if (p.metadata.resourceVersion !== resourceVersion) throw new ApiError(409, "The policy changed since it was read");
      if (p.spec.jwt || p.spec.extAuth) throw new ApiError(409, "this policy also has jwt or extAuth, which the API does not write; edit it with kubectl");
      checkAuth(spec);
      if (spec.targetRef.name !== p.spec.targetRef.name) throw new ApiError(409, "a sign-in keeps its route: delete it and create one for the other route");
      p.spec = spec;
      p.metadata = { ...p.metadata, resourceVersion: String(++rv) };
      return structuredClone(p);
    },
    listAudit: async (q) => {
      const until = q.until ?? new Date().toISOString();
      const since = q.since ?? new Date(Date.now() - 7 * 86_400_000).toISOString();
      const items = SAMPLE_AUDIT.filter((a) =>
        a.time >= since && a.time <= until && (!q.actor || a.actor === q.actor) && (!q.event || a.event === q.event)
        && (!q.resource || a.resource === q.resource) && (!q.operation || a.operation === q.operation) && (!q.result || a.result === q.result) && (q.relaxes === undefined || a.relaxes === q.relaxes));
      const from = q.continue ? Number(q.continue) : 0;
      const limit = q.limit ?? 100;
      const pageItems = items.slice(from, from + limit);
      return { since, until, items: structuredClone(pageItems), ...(from + limit < items.length ? { continue: String(from + limit) } : {}) };
    },
    auditDaily: async (tz) => {
      const day = 86_400_000;
      const local = Date.now() + tz * 60_000;
      const start = local - (local % day) - 6 * day;
      const days = Array.from({ length: 7 }, (_, i) => {
        const lo = start + i * day - tz * 60_000;
        const n = { success: 0, refused: 0, unknown: 0, intent: 0 };
        for (const a of SAMPLE_AUDIT) {
          const t = Date.parse(a.time);
          if (t >= lo && t < lo + day) n[a.result]++;
        }
        return { date: new Date(start + i * day).toISOString().slice(0, 10), ...n };
      });
      return { tz, since: new Date(start - tz * 60_000).toISOString(), until: new Date().toISOString(), days };
    },
    getAppearance: async () => ({ settings: structuredClone(look.settings), defaults: { ...LOOK_DEFAULTS }, resourceVersion: String(look.version), configMap: HOST ? "file/appearance" : "mxwaf-system/mxwaf-controlplane-appearance", errorPages: lookErrorPages(look.settings) }),
    getTrafficSwitch: async () => ({ enabled: trafficSwitch.enabled, resourceVersion: String(trafficSwitch.version) }),
    putTrafficSwitch: async (enabled, resourceVersion) => {
      if (resourceVersion !== (String(trafficSwitch.version))) throw new ApiError(409, "the settings changed since they were read");
      trafficSwitch = { enabled, version: trafficSwitch.version + 1 };
      return { enabled, resourceVersion: String(trafficSwitch.version) };
    },
    getGeoIP: async () => structuredClone(geo),
    downloadGeoIP: async (force) => {
      await new Promise((r) => setTimeout(r, 900));
      const time = new Date().toISOString();
      if (!force) {
        geo = { ...geo, lastAttempt: { time, kind: "download", ok: true } };
        return { ...structuredClone(geo), unchanged: true };
      }
      geo = { ...geo, source: "download", updatedAt: time, updatedBy: "admin", lastAttempt: { time, kind: "download", ok: true } };
      return structuredClone(geo);
    },
    uploadGeoIP: async (file, name) => {
      const time = new Date().toISOString();
      if (file.size > 64 << 20) throw new ApiError(413, "larger than 64 MiB");
      if (file.size < 16) {
        geo = { ...geo, lastAttempt: { time, kind: "upload", ok: false, error: "the file does not open as an mmdb" } };
        throw new ApiError(422, "the file does not open as an mmdb");
      }
      geo = { available: true, source: "upload", databaseType: "GeoLite2-Country", buildTime: "2026-12-10T00:00:00Z", size: file.size, sha256: "a".repeat(64), updatedAt: time, updatedBy: "admin", fileName: name, loaded: false, lastAttempt: { time, kind: "upload", ok: true } };
      return structuredClone(geo);
    },
    putAppearance: async (settings, resourceVersion) => {
      if (resourceVersion !== String(look.version)) throw new ApiError(409, "the settings changed since they were read");
      const problems: string[] = [];
      if (settings.brandColor && !/^#[0-9A-Fa-f]{6}$/.test(settings.brandColor)) problems.push("brandColor: must be #RRGGBB");
      if (settings.title && [...settings.title].length > 80) problems.push("title: at most 80 characters");
      if (settings.siteName && [...settings.siteName].length > 80) problems.push("siteName: at most 80 characters");
      if (settings.description && [...settings.description].length > 400) problems.push("description: at most 400 characters");
      if (problems.length) throw new ApiError(422, "the settings are not valid", problems);
      look = { settings: structuredClone(settings), version: look.version + 1 };
      return { settings: structuredClone(look.settings), defaults: { ...LOOK_DEFAULTS }, resourceVersion: String(look.version), configMap: HOST ? "file/appearance" : "mxwaf-system/mxwaf-controlplane-appearance" };
    },
    getDefaults: async () => {
      defaultsReady();
      return defaultsView();
    },
    previewDefaults: async (settings) => {
      defaultsReady();
      const problems = defaultsProblems(settings);
      if (problems.length) throw new ApiError(422, "the settings are not valid", problems);
      const changes = changesOf(dflt.settings, settings, DEFAULTS_BUILT_IN);
      const affected: Record<string, { count: number; sample: string[] }> = {};
      for (const c of changes) {
        const names = c.field === "trustedProxies" ? DEFAULTS_GATEWAYS : DEFAULTS_ROUTES;
        affected[c.field] = { count: names.length, sample: [...names] };
      }
      const toBlock = changes.some((c) => c.field === "mode" && c.to === "block");
      return {
        changes, warnings: defaultsWarnings(settings), relaxes: changes.some((c) => c.kind === "relaxes"), affected,
        ...(toBlock ? { flagged: { requests: 137, complete: false } } : {}),
        partial: false, reconnects: changes.some((c) => c.field === "trustedProxies"),
      };
    },
    putDefaults: async (body) => {
      defaultsReady();
      if (body.resourceVersion !== String(dflt.version)) throw new ApiError(409, "the defaults were changed since they were read; read them again");
      const problems = defaultsProblems(body.settings);
      if (problems.length) throw new ApiError(422, "the settings are not valid", problems);
      const relaxes = changesOf(dflt.settings, body.settings, DEFAULTS_BUILT_IN).some((c) => c.kind === "relaxes");
      if (relaxes && (!body.confirmRelax || !body.reason)) throw new ApiError(409, "the change relaxes protection: preview it, then send confirmRelax and a reason");
      dflt.history = [{ time: new Date().toISOString(), by: "mxwaf-account:sample", before: structuredClone(dflt.settings), after: structuredClone(body.settings), relaxes }, ...dflt.history].slice(0, 20);
      dflt.settings = structuredClone(body.settings);
      dflt.version++;
      return defaultsView();
    },
    getAlerting: async () => {
      alertingReady();
      return alertingView();
    },
    putAlerting: async (body) => {
      alertingReady();
      if (body.configMapVersion !== String(alerts.cmv) || body.secretVersion !== String(alerts.secv)) throw new ApiError(409, "the settings were changed since they were read; read them again");
      const en = (_zh: string, e: string) => e;
      const problems = settingsProblems(body.settings, ALERT_DEFAULTS, en);
      const keys = new Set(body.settings.channels.flatMap((c) => (c.type === "email" ? ["password"] : c.type === "wecom" ? ["url"] : ["url", "signingKey"]).map((f) => `${c.id}.${f}`)));
      if (problems.length === 0) {
        for (const [k, v] of Object.entries(body.secrets)) {
          if (!keys.has(k)) problems.push(`secrets: "${k}" is not a secret of any channel set`);
          const p = secretProblem(k.slice(k.indexOf(".") + 1) as SecretField, v, parseAllowed(ALERT_HOSTS), en);
          if (p) problems.push(`secrets.${k}: ${p}`);
        }
      }
      if (problems.length) throw new ApiError(422, "the settings are not valid", problems, "req-mock");
      alerts.settings = structuredClone(body.settings);
      alerts.cmv++;
      for (const [k, v] of Object.entries(body.secrets)) {
        if (v === "") alerts.secrets.delete(k);
        else alerts.secrets.set(k, { value: v, updated: new Date().toISOString() });
      }
      for (const k of [...alerts.secrets.keys()]) if (!keys.has(k)) alerts.secrets.delete(k);
      alerts.secv++;
      return alertingView();
    },
    testAlerting: async (channel) => {
      alertingReady();
      const c = alerts.settings.channels.find((x) => x.id === channel);
      if (!c) throw new ApiError(404, "no channel of that id is stored");
      const last = alerts.lastTest.get(channel);
      if (last !== undefined && Date.now() - last < 10_000) throw new ApiError(429, "a test was sent to this channel moments ago");
      alerts.lastTest.set(channel, Date.now());
      const missing = c.type === "email" ? (alerts.secrets.has(`${c.id}.password`) ? "" : "the channel's password is not set") : alerts.secrets.has(`${c.id}.url`) ? "" : "the channel's URL is not set";
      // Sample data: nothing leaves the browser.
      alerts.history.unshift({ time: new Date().toISOString(), channel, type: c.type, category: "test", alerts: 0, test: true, attempt: 1, result: missing ? "failed" : "sent", ...(missing ? { detail: missing } : {}) });
      return missing ? { sent: false, detail: missing } : { sent: true };
    },
    alertingHistory: async () => {
      alertingReady();
      return { items: structuredClone(alerts.history), sending: true, enabled: true };
    },
    listErrorPages: async () => ({ items: [
      { configMap: "mxwaf-system/mxwaf-class-edge", classes: ["mxwaf"], usable: true, pages: [
        { status: 404, contentType: "text/html", bytes: 1820 },
        { status: 503, contentType: "text/html", bytes: 2311 },
      ] },
    ] }),
    eventOutput: async () => ({
      store: { available: true, health: "ok", replicas: [{
        replica: "mxwaf-eventstore-7f6cb97849-x2k9p", started: ago(4000), updated: ago(0.2), stale: false,
        counts: { received: 1842211, ordinary: 1702001, written: { decision: 139210, uninspected: 979 }, dropped: { full: { decision: 21 } }, queued: 0, bytes: 212_000_000, databaseConnected: true },
      }] },
      forwarding: { available: true, health: "degraded", problems: [], gateways: [
        { gateway: "infra.edge", unreported: false, instances: [
          { instance: "mxwaf-gw-infra-edge-7bd9f799b5-ngbjr", started: ago(4000), updated: ago(0.5), kafka: false, stale: false, counts: { received: 141200, store_delivered: 141180, store_buffer_full: 20 } },
        ] },
        { gateway: "shop.web", unreported: true, unreportedSeen: ago(30), instances: [] },
      ] },
    }),
    retention: async () => ({
      ...(HOST ? { host: hostRetentionView() } : {}),
      events: {
        measured: ago(4), retentionSeconds: (hostRet.settings.eventsHours ?? 168) * 3600, maxBytes: 16 * 2 ** 30, bytes: 13.9 * 2 ** 30, passesStopAt: 0.9, full: false, passesStopped: false,
        traffic: { minuteRetentionSeconds: 86400, hourRetentionSeconds: 744 * 3600, maxBytes: 2 * 2 ** 30, bytes: 310 * 2 ** 20, full: false, oldestHour: ago(29 * 24 * 60) },
      },
      audit: { retentionSeconds: (hostRet.settings.auditHours ?? 4320) * 3600, classes: [
        { class: "normal", rows: 18_204, limit: 1_000_000, oldest: ago(26 * 24 * 60) },
        { class: "refused", rows: 96_500, limit: 100_000, oldest: ago(3 * 24 * 60) },
        { class: "signin", rows: 412, limit: 100_000, oldest: ago(9 * 24 * 60) },
      ] },
    }),
    listApiTokens: async () => {
      if (!HOST) throw new ApiError(404, "no API tokens here");
      const sorted = [...apiTokens].sort((a, b) => b.created.localeCompare(a.created));
      const now = Date.now();
      return {
        items: sorted.filter((x) => Date.parse(x.expires) > now),
        expired: sorted.filter((x) => Date.parse(x.expires) <= now).sort((a, b) => b.expires.localeCompare(a.expires)).slice(0, 20),
        max: 50, maxExpired: 20, minHours: 1, maxHours: 8784, defaultHours: 720,
      };
    },
    createApiToken: async ({ name, access, expiresHours }) => {
      if (!HOST) throw new ApiError(404, "no API tokens here");
      if (!/^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$/.test(name)) throw new ApiError(422, "name: lowercase letters, digits, '.', '_' or '-', at most 63");
      const hours = expiresHours ?? 720;
      if (!Number.isInteger(hours) || hours < 1 || hours > 8784) throw new ApiError(422, "expiresHours: 1 to 8784");
      if (apiTokens.filter((x) => Date.parse(x.expires) > Date.now()).length >= 50) throw new ApiError(409, "50 unexpired tokens already");
      const rand = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"[b % 64]).join("");
      const secret = `mxwt_${rand(43)}`;
      const token: ApiToken = { id: Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join(""), name, hint: secret.slice(0, 9), access, createdBy: "admin", created: new Date().toISOString(), expires: new Date(Date.now() + hours * 3600_000).toISOString() };
      apiTokens.push(token);
      return { token, secret };
    },
    revokeApiToken: async (id) => {
      const i = apiTokens.findIndex((x) => x.id === id);
      if (i < 0) throw new ApiError(404, "no such token");
      const [gone] = apiTokens.splice(i, 1);
      return gone as ApiToken;
    },
    accessLog: async (q) => {
      if (!HOST) throw new ApiError(503, "this control plane keeps no access log");
      await new Promise((r) => setTimeout(r, 300));
      accessLogRows ??= sampleAccessLog();
      const since = q.since ?? new Date(Date.now() - 3_600_000).toISOString();
      const until = q.until ?? new Date().toISOString();
      const status = q.status?.toLowerCase();
      const items = accessLogRows.filter((e) =>
        e.time >= since && e.time <= until &&
        (!q.requestId || e.requestId === q.requestId) &&
        (!q.host || e.host === q.host) &&
        (!q.path || (e.path ?? "").startsWith(q.path)) &&
        (!status || (status.endsWith("xx") ? String(e.status)[0] === status[0] : String(e.status) === status)) &&
        (!q.client || e.client === q.client || (q.client.includes("/") && (e.client ?? "").startsWith(q.client.split(".").slice(0, 3).join(".")))) &&
        (!q.method || e.method === q.method));
      // Past a day, the sample stops as a real search would on its read budget.
      const partial = Date.parse(until) - Date.parse(since) > 86_400_000;
      const from = partial ? new Date(Date.parse(until) - 86_400_000).toISOString() : since;
      const shown = items.filter((e) => e.time >= from).slice(0, q.limit ?? 100);
      return { since, until, items: structuredClone(shown), partial, ...(partial ? { reason: "budget" as const, scannedFrom: from } : {}), scannedBytes: 268_435_456, skippedLines: partial ? 2 : 0, wafUnavailable: false };
    },
    exportAccessLog: async (q, format, signal) => {
      if (!HOST) throw new ApiError(503, "this control plane keeps no access log");
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, 2500);
        signal?.addEventListener("abort", () => { clearTimeout(timer); reject(new ApiError(0, "request cancelled")); }, { once: true });
      });
      const since = q.since ?? new Date(Date.now() - 7 * 86_400_000).toISOString();
      const until = q.until ?? new Date().toISOString();
      const span = Date.parse(until) - Date.parse(since);
      if (span > 90 * 86_400_000) throw new ApiError(400, "the range is longer than 90 days");
      const narrowed = q.requestId || q.host || q.path || q.status || q.client || q.method;
      if (span > 3 * 86_400_000 && !narrowed) throw new ApiError(413, "the export would pass 1 GiB");
      accessLogRows ??= sampleAccessLog();
      const rows = accessLogRows.slice(0, 200).map(({ waf: _waf, ...e }) => e);
      const text = format === "csv"
        ? ["time,status,method,host,path,headers", ...rows.map((e) => [e.time, e.status, e.method, e.host, e.path, JSON.stringify(JSON.stringify(e.headers ?? {}))].join(","))].join("\n")
        : rows.map((e) => JSON.stringify(e)).join("\n");
      const stamp = (iso: string) => iso.slice(0, 19).replace(/[-:]/g, "");
      return { blob: new Blob([text], { type: "application/gzip" }), name: `access-log-${stamp(since)}-${stamp(until)}.${format}.gz` };
    },
    getAccessLogSettings: async () => {
      if (!HOST) throw new ApiError(404, "no access log here");
      return structuredClone(accessLogSettings);
    },
    putAccessLogSettings: async ({ settings, resourceVersion, confirmRelax, reason }) => {
      if (!HOST) throw new ApiError(404, "no access log here");
      if (resourceVersion !== accessLogSettings.resourceVersion) throw new ApiError(409, "the settings changed since they were read");
      const norm = (xs: string[]) => [...new Set(xs.map((x) => x.trim().toLowerCase()).filter(Boolean))].sort();
      const next = { headers: norm(settings.headers), query: settings.query, redact: norm(settings.redact) };
      const problems: string[] = [];
      if (next.headers.length > accessLogSettings.limits.maxHeaders) problems.push(`headers: at most ${accessLogSettings.limits.maxHeaders}`);
      if (next.redact.length > accessLogSettings.limits.maxRedactNames) problems.push(`redact: at most ${accessLogSettings.limits.maxRedactNames}`);
      if (next.headers.some((h) => !/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(h))) problems.push("headers: not a header name");
      if (problems.length) throw new ApiError(422, "invalid", problems);
      const was = accessLogSettings.settings;
      const relaxations = [];
      const added = next.headers.filter((h) => !was.headers.includes(h));
      if (added.length) relaxations.push({ field: "headers", names: added });
      const rank = { off: 0, redact: 1, full: 2 } as const;
      if (rank[next.query] > rank[was.query]) relaxations.push({ field: "query", from: was.query, to: next.query });
      const dropped = was.redact.filter((n) => !next.redact.includes(n));
      if (dropped.length) relaxations.push({ field: "redact", names: dropped });
      if (relaxations.length && !(confirmRelax && reason?.trim())) {
        throw new ApiError(409, "the change keeps more", [], undefined, { type: "urn:mxwaf:problem:relaxes", relaxations: relaxations as unknown as HostRelaxation[] });
      }
      accessLogSettings = { ...accessLogSettings, settings: next, resourceVersion: String(Number(accessLogSettings.resourceVersion) + 1) };
      return structuredClone(accessLogSettings);
    },
    putRetention: async ({ settings, resourceVersion, confirmShorten, reason }) => {
      if (!HOST) throw new ApiError(405, "not on a host");
      if (resourceVersion !== String(hostRet.version)) throw new ApiError(409, "the settings changed since they were read");
      const problems: string[] = [];
      const e = settings.eventsHours || undefined;
      const a = settings.auditHours || undefined;
      if (e !== undefined && (e < 1 || e > 8760)) problems.push("eventsHours: 1 to 8760");
      if (a !== undefined && (a < 24 || a > 87600)) problems.push("auditHours: 24 to 87600");
      if (problems.length) throw new ApiError(422, "invalid", problems);
      // The event store's own flag is not known here: unset reads as not known.
      const shortens: RetentionShorten[] = [];
      const ef = hostRet.settings.eventsHours ?? null;
      if ((e ?? null) !== ef && (e === undefined || ef === null || e < ef)) shortens.push({ field: "eventsHours", fromHours: ef, toHours: e ?? null });
      // The sample store has a 16 GiB bound: any longer retention may fill it.
      else if (e !== undefined && ef !== null && e > ef) shortens.push({ field: "eventsHours", fromHours: ef, toHours: e, fills: true, usedBytes: Math.round(13.9 * 2 ** 30), maxBytes: 16 * 2 ** 30, passesStopAt: 0.9, defaultBytesPerSecond: 64 * 1024 });
      const af = hostRet.settings.auditHours ?? 4320;
      const at = a ?? 4320;
      if (at < af) shortens.push({ field: "auditHours", fromHours: af, toHours: at });
      const lh = settings.accessLogHours || undefined;
      const lm = settings.accessLogMaxMiB || undefined;
      if (lh !== undefined && (lh < 1 || lh > 8760)) throw new ApiError(422, "invalid", ["accessLogHours: 1 to 8760"]);
      if (lm !== undefined && (lm < 64 || lm > 102400)) throw new ApiError(422, "invalid", ["accessLogMaxMiB: 64 to 102400"]);
      const lhf = hostRet.settings.accessLogHours ?? 168;
      if ((lh ?? 168) < lhf) shortens.push({ field: "accessLogHours", fromHours: lhf, toHours: lh ?? 168 });
      const lmf = hostRet.settings.accessLogMaxMiB ?? 1024;
      if ((lm ?? 1024) < lmf) shortens.push({ field: "accessLogMaxMiB", fromHours: null, toHours: null, fromMiB: lmf, toMiB: lm ?? 1024 });
      if (settings.accessLogOff && !hostRet.settings.accessLogOff) shortens.push({ field: "accessLogOff", fromHours: null, toHours: null });
      if (shortens.length && !(confirmShorten && reason?.trim())) throw new ApiError(409, "the change may delete records; confirm it and give a reason", [], undefined, { type: PROBLEM_SHORTENS, shortens });
      hostRet = { settings: { ...(e ? { eventsHours: e } : {}), ...(a ? { auditHours: a } : {}), ...(lh ? { accessLogHours: lh } : {}), ...(lm ? { accessLogMaxMiB: lm } : {}), ...(settings.accessLogOff ? { accessLogOff: true } : {}) }, version: hostRet.version + 1 };
      return hostRetentionView();
    },
    certificates: async () => ({ items: structuredClone(HOST ? HOST_CERTS : CERTS), warnDays: 30, criticalDays: 7 }),
    listIpGroups: async (ns) => ({ items: groups.filter((g) => g.metadata.namespace === ns).map(groupSummary).sort((a, b) => a.metadata.name.localeCompare(b.metadata.name)), truncated: false }),
    getIpGroup: async (ns, name) => {
      const g = groups.find((x) => x.metadata.namespace === ns && x.metadata.name === name);
      if (!g) throw new ApiError(404, "No such group");
      return groupView(g);
    },
    createIpGroup: async (ns, name, spec) => {
      if (groups.some((g) => g.metadata.namespace === ns && g.metadata.name === name)) throw new ApiError(409, "An IP group of this name already exists");
      checkGroup(spec);
      const g = { metadata: { namespace: ns, name, uid: `g${++rv}`, resourceVersion: String(++rv), creationTimestamp: new Date().toISOString() }, spec: structuredClone(spec) };
      groups.push(g);
      return groupView(g);
    },
    replaceIpGroup: async (ns, name, resourceVersion, spec) => {
      const g = groups.find((x) => x.metadata.namespace === ns && x.metadata.name === name);
      if (!g) throw new ApiError(404, "No such group");
      if (g.metadata.resourceVersion !== resourceVersion) throw new ApiError(409, "The group changed since it was read");
      checkGroup(spec);
      g.spec = structuredClone(spec);
      g.metadata = { ...g.metadata, resourceVersion: String(++rv) };
      return groupView(g);
    },
    deleteIpGroup: async (ns, name, resourceVersion, uid) => {
      const i = groups.findIndex((x) => x.metadata.namespace === ns && x.metadata.name === name);
      const g = groups[i];
      if (!g) throw new ApiError(404, "No such group");
      if (g.metadata.resourceVersion !== resourceVersion || g.metadata.uid !== uid) throw new ApiError(409, "The group changed since it was read");
      const uses = groupUses(g).length;
      if (uses > 0) throw new ApiError(409, `the group is used by ${uses} access policy references; remove them first`);
      groups.splice(i, 1);
    },
    globalIpGroups: async () => ({ namespace: GLOBAL_NS, items: groups.filter((g) => g.metadata.namespace === GLOBAL_NS).map((g) => ({ name: g.metadata.name, namespace: GLOBAL_NS, description: g.spec.description, entries: g.spec.entries?.length ?? 0 })) }),
    deleteAuthPolicy: async (ns, name, resourceVersion, uid) => {
      const i = authPolicies.findIndex((x) => x.metadata.namespace === ns && x.metadata.name === name);
      const p = authPolicies[i];
      if (!p) throw new ApiError(404, "No such policy");
      if (p.metadata.resourceVersion !== resourceVersion || p.metadata.uid !== uid) throw new ApiError(409, "The policy changed since it was read");
      if (p.spec.jwt !== undefined || p.spec.extAuth !== undefined) throw new ApiError(409, "this policy has jwt or extAuth, which the API does not write; delete it with kubectl");
      authPolicies.splice(i, 1);
    },
    deletePolicy: async (kind, ns, name, resourceVersion, uid) => {
      const p = find(kind, ns, name);
      if (!p) throw new ApiError(404, "No such policy");
      if (p.metadata.resourceVersion !== resourceVersion || p.metadata.uid !== uid) {
        throw new ApiError(409, "The policy changed since it was read");
      }
      policies[kind] = policies[kind].filter((x) => x !== p);
    },
  };
}
