import { ApiError, type Backend } from "./backend.ts";
import { CSRF_HEADER } from "./session.ts";
import { withReauth } from "./reauth.ts";
import type { HostConfig, HostConfigCheck, HostConfigHistoryEntry, HostConfigWritten, HostFile, HostFileKind, HostRelaxation } from "./types.ts";
import type { AccessLogList, AccessLogSettingsView, AlertHistory, AlertingView, DefaultsPreview, DefaultsSettings, DefaultsView, AlertTestResult, AnyPolicy, AppearanceView, AuditList, AuditNote, ErrorPageSet, EventOutputStatus, AuthPolicy, EventCounts, EventQuery, NamespaceList, Page, PolicyKind, ReadOnlyPolicyKind, ReasonCount, RouteKind, RouteSummary, TrafficPaths, TrafficRange, TrafficTop, TrafficView, WafEvent, GlobalIpGroups, IpGroup, IpGroupSummary, QuotaView, CertificateList, RetentionView, HostRetention, RetentionShorten, ApiToken, ApiTokenList, ApiTokenMade } from "./types.ts";

const COLLECTION: Record<PolicyKind, string> = { waf: "wafpolicies", access: "accesspolicies" };
const seg = encodeURIComponent;
// Fixed paths, never the caller's text.
const READ_ONLY_PATH: Record<ReadOnlyPolicyKind, string> = { backendpolicies: "backendpolicies", gatewaypolicies: "gatewaypolicies", backendtlspolicies: "backendtlspolicies" };
const KIND_PATH: Record<Exclude<RouteKind, "HTTPRoute">, string> = { GRPCRoute: "grpcroutes", TLSRoute: "tlsroutes", TCPRoute: "tcproutes" };

const MAX_PAGES = 50;
// The management API's event and traffic queries under way per caller (eventQueriesPerCaller).
const QUERIES_AT_ONCE = 2;

// A counting semaphore; a cancelled wait leaves the queue without taking a slot.
export function slots(n: number): (signal?: AbortSignal) => Promise<() => void> {
  let free = n;
  const waiting: (() => void)[] = [];
  const release = () => {
    const next = waiting.shift();
    if (next) next();
    else free++;
  };
  return (signal) =>
    new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(new ApiError(0, "request cancelled"));
      if (free > 0) {
        free--;
        return resolve(release);
      }
      const go = () => {
        signal?.removeEventListener("abort", stop);
        resolve(release);
      };
      const stop = () => {
        const i = waiting.indexOf(go);
        if (i >= 0) waiting.splice(i, 1);
        reject(new ApiError(0, "request cancelled"));
      };
      waiting.push(go);
      signal?.addEventListener("abort", stop, { once: true });
    });
}

// The session is the HttpOnly cookie the browser sends; csrf is the token every unsafe request
// carries, kept only in this closure.
export function httpBackend(csrf: string, onUnauthenticated: () => void): Backend {
  const queries = slots(QUERIES_AT_ONCE);

  // Event and traffic reads, and a Gateway's routes, queue here: the API answers 429 past
  // its per-caller bound rather than waiting, and a wall reads several namespaces at once.
  async function call<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const queued = path.startsWith("/traffic/") || path.startsWith("/host/access-log") || path.startsWith("/audit") || path === "/settings/event-output" || path === "/settings/retention" || path === "/settings/certificates" || /^(\/namespaces\/[^/]+)?\/quota$/.test(path) || /^\/namespaces\/[^/]+\/gateways\/[^/]+$/.test(path) || /\/events(\/|\?|$)/.test(path) || /^\/namespaces\/[^/]+\/gateways\/[^/]+\/routes(\?|$)/.test(path);
    if (method !== "GET" || !queued) return send<T>(method, path, body, signal);
    const release = await queries(signal);
    try {
      return await send<T>(method, path, body, signal);
    } finally {
      release();
    }
  }

  async function send<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    let res: Response;
    try {
      res = await withReauth(() =>
        fetch(`/api/v1${path}`, {
        method,
        headers: {
          ...(method === "GET" || method === "HEAD" ? {} : { [CSRF_HEADER]: csrf }),
          ...(body === undefined ? {} : { "Content-Type": body instanceof Blob ? "application/octet-stream" : "application/json" }),
        },
        // A file goes as it is: the region database's upload.
        body: body === undefined ? undefined : body instanceof Blob ? body : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        // A redirect could carry the request somewhere unexpected.
        redirect: "error",
        signal,
      }),
      );
    } catch {
      throw new ApiError(0, signal?.aborted ? "request cancelled" : "network error");
    }
    if (res.status === 401) onUnauthenticated();
    if (!res.ok) throw await toError(res);
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch {
      // Something other than the API answered, such as a proxy's or a static server's page.
      throw new ApiError(0, "the response is not from the management API");
    }
  }

  // A file the API writes in full before sending, such as an access log export: not queued
  // (the server allows one at a time and says so with 429), and read as bytes.
  async function file(path: string, signal?: AbortSignal): Promise<{ blob: Blob; name?: string }> {
    let res: Response;
    try {
      res = await withReauth(() => fetch(`/api/v1${path}`, { method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error", signal }));
    } catch {
      throw new ApiError(0, signal?.aborted ? "request cancelled" : "network error");
    }
    if (res.status === 401) onUnauthenticated();
    if (!res.ok) throw await toError(res);
    try {
      const deleted = /files-deleted=(\d+)/.exec(res.headers.get("Mxwaf-Export-Partial") ?? "");
      return { blob: await res.blob(), name: attachmentName(res.headers.get("Content-Disposition")), ...(deleted ? { filesDeleted: Number(deleted[1]) } : {}) };
    } catch {
      throw new ApiError(0, signal?.aborted ? "request cancelled" : "network error");
    }
  }

  // Every page below reads `items` as a list, and an empty one has come as null. Pages are
  // followed here: a route's policy missing from the first would read as no policy, and a
  // second one made for it would not take effect. `continue` is left only past this limit.
  const list = async <T,>(path: string, signal?: AbortSignal): Promise<Page<T>> => {
    const sep = path.includes("?") ? "&" : "?";
    let all = withItems(await call<Page<T>>("GET", path, undefined, signal));
    for (let n = 1; all.continue && n < MAX_PAGES; n++) {
      const next = withItems(await call<Page<T>>("GET", `${path}${sep}continue=${seg(all.continue)}`, undefined, signal));
      all = { ...next, items: [...all.items, ...next.items] };
    }
    return all;
  };

  const policyPath = (kind: PolicyKind, ns: string) => `/namespaces/${seg(ns)}/${COLLECTION[kind]}`;
  const authPath = (ns: string) => `/namespaces/${seg(ns)}/authpolicies`;

  return {
    info: () => call("GET", "/info"),
    trafficSummary: (view, range, signal) => call("GET", `/traffic/summary${trafficParams(view, range)}`, undefined, signal),
    trafficSeries: (view, range, step, metrics, signal) =>
      call("GET", `/traffic/series${trafficParams(view, range, { step, metrics: metrics.join(",") })}`, undefined, signal),
    trafficTop: async (view, range, dimension, limit) => {
      const top = await call<TrafficTop>("GET", `/traffic/top${trafficParams(view, range, { dimension, limit })}`);
      return { ...top, items: top.items ?? [] };
    },
    trafficPaths: async (view, range, sort, limit, signal) => {
      const paths = await call<TrafficPaths>("GET", `/traffic/paths${trafficParams(view, range, { sort, limit })}`, undefined, signal);
      return { ...paths, items: paths.items ?? [] };
    },
    trafficRegions: (view, range, kind) => call("GET", `/traffic/regions${trafficParams(view, range, { kind })}`),
    trafficRate: (view, seconds, signal) => call("GET", `/traffic/rate${trafficParams(view, {}, { last: seconds })}`, undefined, signal),
    namespaces: async (signal) => {
      const list = await call<NamespaceList>("GET", "/namespaces", undefined, signal);
      return { ...list, items: list.items ?? [] };
    },
    listEvents: async (ns, query, signal) =>
      withEventFields(withItems(await call<Page<WafEvent>>("GET", `/namespaces/${seg(ns)}/events${eventParams(query)}`, undefined, signal))),
    listGatewayEvents: async (ns, name, query, signal) =>
      withEventFields(withItems(await call<Page<WafEvent>>("GET", `/namespaces/${seg(ns)}/gateways/${seg(name)}/events${eventParams(query)}`, undefined, signal))),
    eventCounts: (ns, query, signal) =>
      call<EventCounts>("GET", `${ns === null ? "" : `/namespaces/${seg(ns)}`}/events/counts${eventParams(query)}`, undefined, signal),
    quota: async (ns, signal) => {
      const v = await call<QuotaView>("GET", `${ns === null ? "" : `/namespaces/${seg(ns)}`}/quota`, undefined, signal);
      return withQuotaFields(v);
    },
    eventSummary: async (ns, query) =>
      withItems(await call<Page<ReasonCount>>("GET", `/namespaces/${seg(ns)}/events/uninspected-summary${eventParams(query)}`)),
    listGateways: (_cont, signal) => list("/gateways", signal),
    getGateway: (ns, name) => call("GET", `/namespaces/${seg(ns)}/gateways/${seg(name)}`),
    getRules: (ns, gw) => call("GET", `/namespaces/${seg(ns)}/gateways/${seg(gw)}/rules`),
    listRoutes: (ns, _cont, signal) => list(`/namespaces/${seg(ns)}/httproutes`, signal),
    // Pages follow on: `truncated` is the same on each, so the last one's stands. Shares the
    // caller's slots with event queries, so it queues with them.
    listGatewayRoutes: async (ns, name, signal) => {
      const p = await list<RouteSummary>(`/namespaces/${seg(ns)}/gateways/${seg(name)}/routes`, signal);
      return { ...p, truncated: (p as Page<RouteSummary> & { truncated?: boolean }).truncated === true };
    },
    listKindRoutes: (kind, ns, signal) => list(`/namespaces/${seg(ns)}/${KIND_PATH[kind]}`, signal),
    getRoute: (ns, name) => call("GET", `/namespaces/${seg(ns)}/httproutes/${seg(name)}`),
    createRoute: (ns, name, spec) => call("POST", `/namespaces/${seg(ns)}/httproutes`, { metadata: { namespace: ns, name }, spec }),
    replaceRoute: (ns, name, resourceVersion, spec, audit) =>
      call("PUT", `/namespaces/${seg(ns)}/httproutes/${seg(name)}`, { metadata: { namespace: ns, name, resourceVersion }, spec, ...withAudit(audit) }),
    listReadOnlyPolicies: (kind, ns, signal) => list(`/namespaces/${seg(ns)}/${READ_ONLY_PATH[kind]}`, signal),
    getReadOnlyPolicy: (kind, ns, name) => call("GET", `/namespaces/${seg(ns)}/${READ_ONLY_PATH[kind]}/${seg(name)}`),
    listPolicies: (kind, ns): Promise<Page<AnyPolicy>> => list(policyPath(kind, ns)),
    getPolicy: (kind, ns, name) => call("GET", `${policyPath(kind, ns)}/${seg(name)}`),
    createPolicy: (kind, ns, name, spec, audit) =>
      call("POST", policyPath(kind, ns), { metadata: { namespace: ns, name }, spec, ...withAudit(audit) }),
    replacePolicy: (kind, ns, name, resourceVersion, spec, audit) =>
      call("PUT", `${policyPath(kind, ns)}/${seg(name)}`, { metadata: { namespace: ns, name, resourceVersion }, spec, ...withAudit(audit) }),
    deletePolicy: (kind, ns, name, resourceVersion, uid) =>
      call(
        "DELETE",
        `${policyPath(kind, ns)}/${seg(name)}?resourceVersion=${seg(resourceVersion)}&uid=${seg(uid)}`,
      ),
    listAuthPolicies: (ns): Promise<Page<AuthPolicy>> => list(authPath(ns)),
    createAuthPolicy: (ns, name, spec, audit) => call("POST", authPath(ns), { metadata: { namespace: ns, name }, spec, ...withAudit(audit) }),
    replaceAuthPolicy: (ns, name, resourceVersion, spec, audit) =>
      call("PUT", `${authPath(ns)}/${seg(name)}`, { metadata: { namespace: ns, name, resourceVersion }, spec, ...withAudit(audit) }),
    deleteAuthPolicy: (ns, name, resourceVersion, uid) =>
      call("DELETE", `${authPath(ns)}/${seg(name)}?resourceVersion=${seg(resourceVersion)}&uid=${seg(uid)}`),
    listIpGroups: async (ns, signal) => {
      const items: IpGroupSummary[] = [];
      let cont: string | undefined;
      for (let page = 0; page < 10; page++) {
        const l = await call<{ items: IpGroupSummary[] | null; continue?: string }>("GET", `/namespaces/${seg(ns)}/ipgroups${cont ? `?continue=${seg(cont)}` : ""}`, undefined, signal);
        items.push(...(l.items ?? []).map((g) => ({ ...g, sample: g.sample ?? [], usedBy: g.usedBy ?? [], usedByCount: g.usedByCount ?? 0, global: g.global ?? false })));
        cont = l.continue;
        if (!cont) return { items, truncated: false };
      }
      return { items, truncated: true };
    },
    getIpGroup: async (ns, name) => ipGroup(await call<IpGroup>("GET", `/namespaces/${seg(ns)}/ipgroups/${seg(name)}`)),
    createIpGroup: async (ns, name, spec, audit) => ipGroup(await call<IpGroup>("POST", `/namespaces/${seg(ns)}/ipgroups`, { metadata: { namespace: ns, name }, spec, ...withAudit(audit) })),
    replaceIpGroup: async (ns, name, resourceVersion, spec, audit) =>
      ipGroup(await call<IpGroup>("PUT", `/namespaces/${seg(ns)}/ipgroups/${seg(name)}`, { metadata: { namespace: ns, name, resourceVersion }, spec, ...withAudit(audit) })),
    deleteIpGroup: (ns, name, resourceVersion, uid) =>
      call("DELETE", `/namespaces/${seg(ns)}/ipgroups/${seg(name)}?resourceVersion=${seg(resourceVersion)}&uid=${seg(uid)}`),
    globalIpGroups: async (signal) => {
      const l = await call<GlobalIpGroups>("GET", "/ipgroups/global", undefined, signal);
      return { namespace: l.namespace ?? "", items: l.items ?? [] };
    },
    listAudit: async (query, signal) => {
      const l = await call<AuditList>("GET", `/audit${eventParams(query as Partial<EventQuery>)}`, undefined, signal);
      return { ...l, items: l.items ?? [] };
    },
    auditDaily: (tz) => call("GET", `/audit/daily?tz=${seg(String(tz))}`),
    getAppearance: async () => {
      const v = await call<AppearanceView>("GET", "/settings/appearance");
      return { ...v, settings: v.settings ?? {}, defaults: v.defaults ?? {} };
    },
    putAppearance: (settings, resourceVersion) => call("PUT", "/settings/appearance", { ...settings, resourceVersion }),
    getTrafficSwitch: () => call("GET", "/settings/traffic"),
    putTrafficSwitch: (enabled, resourceVersion) => call("PUT", "/settings/traffic", { enabled, resourceVersion }),
    getGeoIP: (signal) => call("GET", "/settings/geoip", undefined, signal),
    downloadGeoIP: (force) => call("POST", "/settings/geoip/download", force ? { force } : {}),
    uploadGeoIP: (file, name) => call("POST", `/settings/geoip/upload${name ? `?name=${seg(name.slice(0, 128))}` : ""}`, file),
    listErrorPages: async () => {
      const l = await call<{ items: ErrorPageSet[] | null }>("GET", "/settings/error-pages");
      return { items: (l.items ?? []).map((e) => ({ ...e, classes: e.classes ?? [], pages: e.pages ?? [] })) };
    },
    eventOutput: async (signal) => {
      const o = await call<EventOutputStatus>("GET", "/settings/event-output", undefined, signal);
      const f = o.forwarding ?? { available: false };
      return {
        store: { ...o.store, replicas: o.store?.replicas ?? [], problems: o.store?.problems ?? [] },
        forwarding: { ...f, problems: f.problems ?? [], gateways: (f.gateways ?? []).map((g) => ({ ...g, instances: g.instances ?? [] })) },
      };
    },
    retention: async (signal) => {
      const v = await call<RetentionView>("GET", "/settings/retention", undefined, signal);
      return v.audit ? { ...v, audit: { ...v.audit, classes: v.audit.classes ?? [] } } : v;
    },
    accessLog: async (query, signal) => {
      const l = await call<AccessLogList>("GET", `/host/access-log${eventParams(query as Record<string, string | number | undefined>)}`, undefined, signal);
      return { ...l, items: l.items ?? [], scannedBytes: l.scannedBytes ?? 0, skippedLines: l.skippedLines ?? 0, wafUnavailable: l.wafUnavailable === true };
    },
    exportAccessLog: (query, format, signal) =>
      file(`/host/access-log/export${eventParams({ ...(query as Record<string, string | number | undefined>), format })}`, signal),
    getAccessLogSettings: async (signal) => withAccessLogSettings(await call<AccessLogSettingsView>("GET", "/settings/access-log", undefined, signal)),
    putAccessLogSettings: async (body) => withAccessLogSettings(await call<AccessLogSettingsView>("PUT", "/settings/access-log", body)),
    putRetention: async (body) => {
      const h = await call<HostRetention>("PUT", "/settings/retention", body);
      return { ...h, settings: h.settings ?? {}, defaults: h.defaults ?? {} };
    },
    listApiTokens: async (signal) => {
      const l = await call<ApiTokenList>("GET", "/settings/api-tokens", undefined, signal);
      return { ...l, items: l.items ?? [], expired: l.expired ?? [], maxExpired: l.maxExpired ?? 0 };
    },
    createApiToken: (body) => call<ApiTokenMade>("POST", "/settings/api-tokens", body),
    revokeApiToken: (id) => call<ApiToken>("DELETE", `/settings/api-tokens/${encodeURIComponent(id)}`),
    certificates: async (signal) => {
      const l = await call<CertificateList>("GET", "/settings/certificates", undefined, signal);
      return { ...l, items: (l.items ?? []).map((c) => ({ ...c, gateways: c.gateways ?? [], dnsNames: c.dnsNames ?? [] })) };
    },
    getAlerting: async () => withAlertingFields(await call<AlertingView>("GET", "/settings/alerting")),
    putAlerting: async (body) => withAlertingFields(await call<AlertingView>("PUT", "/settings/alerting", body)),
    testAlerting: (channel) => call<AlertTestResult>("POST", "/settings/alerting/test", { channel }),
    alertingHistory: async (signal) => {
      const h = await call<AlertHistory>("GET", "/settings/alerting/history", undefined, signal);
      return { ...h, items: h.items ?? [] };
    },
    getDefaults: async () => withDefaultsFields(await call<DefaultsView>("GET", "/settings/defaults")),
    previewDefaults: async (settings) => {
      const p = await call<DefaultsPreview>("POST", "/settings/defaults/preview", { settings: defaultsBody(settings) });
      const affected: DefaultsPreview["affected"] = {};
      for (const [k, v] of Object.entries(p.affected ?? {})) if (v) affected[k as keyof DefaultsPreview["affected"]] = { count: v.count ?? 0, sample: v.sample ?? [] };
      return { ...p, changes: p.changes ?? [], warnings: p.warnings ?? [], affected, partial: p.partial === true, reconnects: p.reconnects === true, relaxes: p.relaxes === true };
    },
    putDefaults: async (body) => withDefaultsFields(await call<DefaultsView>("PUT", "/settings/defaults", { ...body, settings: defaultsBody(body.settings) })),
    hostConfig: () => call<HostConfig>("GET", "/host/config"),
    checkHostConfig: async (document) => {
      const c = await call<HostConfigCheck>("POST", "/host/config/check", { document });
      return { problems: c.problems ?? [], relaxations: c.relaxations ?? [] };
    },
    checkHostRestore: async (id) => {
      const c = await call<HostConfigCheck>("POST", "/host/config/check", { restoreOf: id });
      return { problems: c.problems ?? [], relaxations: c.relaxations ?? [] };
    },
    putHostConfig: (body) => call<HostConfigWritten>("PUT", "/host/config", body),
    hostHistory: async () => ({ items: (await call<{ items?: HostConfigHistoryEntry[] }>("GET", "/host/config/history")).items ?? [] }),
    hostHistoryEntry: (id) => call<HostConfig>("GET", `/host/config/history/${historyId(id)}`),
    restoreHostConfig: (id, base, relax) =>
      call<HostConfigWritten>("POST", `/host/config/history/${historyId(id)}/restore`, { base, ...(relax ? { confirmRelax: true, reason: relax.reason } : {}) }),
    hostFiles: async (kind) => ({ items: (await call<{ items?: HostFile[] }>("GET", `/host/files/${HOST_FILE_PATH[kind]}`)).items ?? [] }),
    putHostFile: (kind, name, body) => call<HostFile>("PUT", `/host/files/${HOST_FILE_PATH[kind]}/${hostFileName(name)}`, body),
    deleteHostFile: (kind, name) => call<void>("DELETE", `/host/files/${HOST_FILE_PATH[kind]}/${hostFileName(name)}`),
  };
}

// Fixed paths, never the caller's text.
const HOST_FILE_PATH: Record<HostFileKind, string> = { certificates: "certificates", cas: "cas" };

// Path segments of the /host paths, checked against the contract's patterns before they go
// into a URL: a name from a form is not trusted to stay one segment.
export function historyId(id: string): string {
  if (!/^[0-9]{1,20}-[0-9a-f]{64}$/.test(id)) throw new ApiError(400, "not a history entry");
  return id;
}
export function hostFileName(name: string): string {
  if (!HOST_FILE_NAME.test(name)) throw new ApiError(400, "not a file name");
  return name;
}
export const HOST_FILE_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

// Unset fields go as absent: an empty list or a zero is not a setting.
export function defaultsBody(s: DefaultsSettings): DefaultsSettings {
  const out: DefaultsSettings = {};
  if (s.mode) out.mode = s.mode;
  if (s.level) out.level = s.level;
  if (s.inspectBodyBytes) out.inspectBodyBytes = s.inspectBodyBytes;
  if (s.trustedProxies?.length) out.trustedProxies = [...s.trustedProxies];
  return out;
}

// The API leaves out empty lists; the page reads them as lists.
export function withDefaultsFields(v: DefaultsView): DefaultsView {
  const settings = (s: DefaultsSettings | undefined | null) => defaultsBody(s ?? {});
  return {
    ...v,
    settings: settings(v.settings),
    builtIn: settings(v.builtIn),
    warnings: v.warnings ?? [],
    history: (v.history ?? []).map((r) => ({ ...r, before: settings(r.before), after: settings(r.after), relaxes: r.relaxes === true })),
  };
}

// The API leaves out empty lists and unset rules; the page reads them as lists and objects.
export function withAlertingFields(v: AlertingView): AlertingView {
  const r = v.settings?.rules;
  const rules = (x: AlertingView["defaults"] | undefined) => ({ attack: { ...x?.attack }, gateway: { ...x?.gateway }, certificate: { ...x?.certificate }, events: { ...x?.events } });
  return {
    ...v,
    settings: {
      channels: (v.settings?.channels ?? []).map((c) => ({ ...c, categories: c.categories ?? [], ...(c.email ? { email: { ...c.email, to: c.email.to ?? [] } } : {}) })),
      rules: rules(r),
    },
    secrets: v.secrets ?? {},
    urls: v.urls ?? {},
    defaults: rules(v.defaults),
    allowedHosts: v.allowedHosts ?? [],
    types: v.types ?? [],
    unavailable: v.unavailable ?? [],
  };
}

// Empty lists may come as null; the page reads them as lists.
export function withQuotaFields(v: QuotaView): QuotaView {
  return {
    namespaces: (v.namespaces ?? []).map((n) => ({ namespace: n.namespace, quotas: n.quotas ?? [] })),
    ...(v.total ? { total: v.total } : {}),
  };
}

// A written group comes back as the API server stored it, without the uses and placement
// the list adds: those are filled in, empty, for the caller to read again.
function ipGroup(g: IpGroup): IpGroup {
  return { ...g, spec: { ...g.spec, entries: g.spec?.entries ?? [] }, usedBy: g.usedBy ?? [], usedByCount: g.usedByCount ?? g.usedBy?.length ?? 0, global: g.global ?? false };
}

// The namespaces view; from and to on whole minutes, as the API takes them.
export function trafficParams(view: TrafficView, range: TrafficRange, extra: Record<string, string | number | undefined> = {}): string {
  const params = new URLSearchParams({ namespaces: view.namespaces.join(",") });
  if (view.routes?.length) params.set("routes", view.routes.join(","));
  if (range.from) params.set("from", range.from);
  if (range.to) params.set("to", range.to);
  for (const [key, value] of Object.entries(extra)) if (value !== undefined && value !== "") params.set(key, String(value));
  return `?${params}`;
}

// Empty fields are left out: the API refuses an empty reason.
export function withAudit(audit?: AuditNote): { audit?: AuditNote } {
  const note: AuditNote = {};
  if (audit?.reason) note.reason = audit.reason;
  if (audit?.event) note.event = audit.event;
  return Object.keys(note).length ? { audit: note } : {};
}

export function eventParams(query: Partial<EventQuery> | Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

// The API leaves out what is empty, and the pages tell null from a value: a pass has no
// status, and an absent one must not read as a refusal.
export function withEventFields(page: Page<WafEvent>): Page<WafEvent> {
  return {
    ...page,
    items: page.items.map((e) =>
      e.type === "decision"
        ? {
            ...e,
            signals: e.signals ?? [],
            signals_left_out: e.signals_left_out ?? 0,
            cause: e.cause ?? "",
            verdict_status: e.verdict_status ?? null,
          }
        : { ...e, reason: e.reason ?? "", status: e.status ?? null },
    ),
  };
}

export function withItems<T>(page: Page<T>): Page<T> {
  return { ...page, items: page.items ?? [] };
}

// Lists the API leaves out when empty, filled in.
function withAccessLogSettings(v: AccessLogSettingsView): AccessLogSettingsView {
  return {
    ...v,
    settings: { ...v.settings, headers: v.settings?.headers ?? [], redact: v.settings?.redact ?? [] },
    defaults: { ...v.defaults, redact: v.defaults?.redact ?? [], sensitiveHeaders: v.defaults?.sensitiveHeaders ?? [], sensitiveHeaderParts: v.defaults?.sensitiveHeaderParts ?? [] },
  };
}

// The file name an attachment names, kept only if it is a plain one: no path, no quotes.
export function attachmentName(cd: string | null): string | undefined {
  const m = cd ? /filename="?([A-Za-z0-9._-]{1,200})"?/.exec(cd) : null;
  return m?.[1];
}

async function toError(res: Response): Promise<ApiError> {
  try {
    const p = (await res.json()) as { type?: string; title?: string; detail?: string; problems?: string[]; instance?: string; relaxations?: HostRelaxation[]; shortens?: RetentionShorten[] };
    const retry = Number(res.headers.get("Retry-After"));
    return new ApiError(res.status, p.detail ?? p.title ?? `HTTP ${res.status}`, p.problems ?? [], p.instance, {
      ...(retry > 0 ? { retryAfter: retry } : {}),
      ...(typeof p.type === "string" ? { type: p.type } : {}),
      ...(Array.isArray(p.relaxations) ? { relaxations: p.relaxations } : {}),
      ...(Array.isArray(p.shortens) ? { shortens: p.shortens } : {}),
    });
  } catch {
    return new ApiError(res.status, `HTTP ${res.status}`);
  }
}
