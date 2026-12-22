import type { HostRelaxation, EventCounts,
  AlertHistory,
  AlertingPut,
  AlertingView,
  AlertTestResult,
  AnyPolicy,
  AttackGroup,
  AuditNote,
  AuthApp,
  AuthPolicy,
  AuthPolicySpec,
  AuthLog,
  Appearance,
  AppearanceView,
  GeoIPView,
  TrafficSwitchView,
  AuditDaily,
  AuditList,
  AuditQuery,
  ChallengeStat,
  DefaultsPreview,
  DefaultsPut,
  DefaultsSettings,
  DefaultsView,
  DynamicApp,
  ErrorPageSet,
  EventOutputStatus,
  RetentionView,
  HostRetention,
  ApiToken,
  ApiTokenList,
  ApiTokenMade,
  HostRetentionSettings,
  RetentionShorten,
  CertificateList,
  EventQuery,
  AccessLogExport, AccessLogFormat, AccessLogList, AccessLogSettings, AccessLogSettingsView,
  AccessLogQuery,
  Gateway,
  HostConfig,
  HostConfigCheck,
  HostConfigHistoryEntry,
  HostConfigWrite,
  HostConfigWritten,
  HostFile,
  HostFileKind,
  HostFileUpload,
  Info,
  NamespaceList,
  GlobalIpGroups,
  IpGroup,
  IpGroupSpec,
  IpGroupSummary,
  Page,
  PolicyKind,
  QuotaView,
  ReadOnlyPolicy,
  ReadOnlyPolicyKind,
  ReasonCount,
  Route,
  WizardRouteSpec,
  WrittenRoute,
  RouteKind,
  RouteSummary,
  RuleInventory,
  SourceAction,
  Stats,
  StatsQuery,
  TrafficDimension,
  TrafficPathSort,
  TrafficPaths,
  TrafficRange,
  TrafficRate,
  TrafficRegions,
  TrafficSeries,
  TrafficStep,
  TrafficSummary,
  TrafficTop,
  TrafficView,
  WafEvent,
} from "./types.ts";

// RFC 9457 problem details from the API, reduced to what the UI shows.
// Problem types the host config endpoints return with 409.
export const PROBLEM_CHANGED = "urn:mxwaf:problem:changed";
export const PROBLEM_RELAXES = "urn:mxwaf:problem:relaxes";
export const PROBLEM_SHORTENS = "urn:mxwaf:problem:shortens";
// Why a password change was refused with 403: the current password, the account locked by
// failures, or the page's session or CSRF value no longer this session's.
export const PROBLEM_WRONG_PASSWORD = "urn:mxwaf:problem:wrong-password";
export const PROBLEM_LOCKED = "urn:mxwaf:problem:locked";
export const PROBLEM_STALE_PAGE = "urn:mxwaf:problem:stale-page";
// A new password the server refused as weak; `reason` says which rule (400).
export const PROBLEM_WEAK_PASSWORD = "urn:mxwaf:problem:weak-password";
// A new password that is the current one (400).
export const PROBLEM_SAME_PASSWORD = "urn:mxwaf:problem:same-password";

// The weak-password extension fields, kept only when they have the expected shape.
export function weakFields(p: { reason?: unknown; minLength?: unknown; charClasses?: unknown }): { reason?: string; minLength?: number; charClasses?: number } {
  return {
    reason: typeof p.reason === "string" ? p.reason : undefined,
    minLength: typeof p.minLength === "number" && Number.isInteger(p.minLength) && p.minLength > 0 ? p.minLength : undefined,
    charClasses: typeof p.charClasses === "number" && Number.isInteger(p.charClasses) && p.charClasses >= 1 && p.charClasses <= 4 ? p.charClasses : undefined,
  };
}

export class ApiError extends Error {
  readonly status: number;
  readonly problems: string[];
  readonly requestId?: string;
  // The problem type URI (RFC 9457), when the server sent one; pages branch on it, not on wording.
  readonly type?: string;
  // What a refused host config write would relax (type PROBLEM_RELAXES).
  readonly relaxations?: HostRelaxation[];
  // What a refused retention write would delete for good (type PROBLEM_SHORTENS).
  readonly shortens?: RetentionShorten[];
  // Seconds from a Retry-After header, when it was a whole number.
  readonly retryAfter?: number;
  // Which password rule failed, and the minimum length then (type PROBLEM_WEAK_PASSWORD).
  readonly reason?: string;
  readonly minLength?: number;
  readonly charClasses?: number;

  constructor(status: number, message: string, problems: string[] = [], requestId?: string, extra: { type?: string; relaxations?: HostRelaxation[]; shortens?: RetentionShorten[]; retryAfter?: number; reason?: string; minLength?: number; charClasses?: number } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.problems = problems;
    this.requestId = requestId;
    this.type = extra.type;
    this.relaxations = extra.relaxations;
    this.shortens = extra.shortens;
    this.retryAfter = extra.retryAfter;
    this.reason = extra.reason;
    this.minLength = extra.minLength;
    this.charClasses = extra.charClasses;
  }
}

// Not in the management API contract. Absent on a real control plane, so each page has to
// say so: an empty list would read as "nothing passed uninspected".
export interface DraftApi {
  stats(namespace: string, query: StatsQuery): Promise<Stats>;
  attackGroups(namespace: string, query: StatsQuery): Promise<AttackGroup[]>;
  sourceActions(namespace: string): Promise<SourceAction[]>;
  releaseSource(namespace: string, id: string): Promise<void>;
  challengeStats(namespace: string, hours: number): Promise<ChallengeStat[]>;
  authApps(): Promise<AuthApp[]>;
  authLogs(): Promise<AuthLog[]>;
  dynamicApps(): Promise<DynamicApp[]>;
}

export interface Backend {
  readonly draft?: DraftApi;
  info(): Promise<Info>;
  trafficSummary(view: TrafficView, range: TrafficRange, signal?: AbortSignal): Promise<TrafficSummary>;
  trafficSeries(view: TrafficView, range: TrafficRange, step: TrafficStep, metrics: string[], signal?: AbortSignal): Promise<TrafficSeries>;
  trafficTop(view: TrafficView, range: TrafficRange, dimension: TrafficDimension, limit?: number): Promise<TrafficTop>;
  trafficRegions(view: TrafficView, range: TrafficRange, kind: "all" | "blocked"): Promise<TrafficRegions>;
  // Requests and blocks per folded path, at most 128; estimates from hour rows.
  trafficPaths(view: TrafficView, range: TrafficRange, sort?: TrafficPathSort, limit?: number, signal?: AbortSignal): Promise<TrafficPaths>;
  // The last `seconds` (60 to 3600, a multiple of 5), every 5 seconds.
  trafficRate(view: TrafficView, seconds: number, signal?: AbortSignal): Promise<TrafficRate>;
  // The optional signal lets a view cancel reads it no longer needs (a wall that refreshes).
  namespaces(signal?: AbortSignal): Promise<NamespaceList>;
  listEvents(namespace: string, query: EventQuery, signal?: AbortSignal): Promise<Page<WafEvent>>;
  // All of one Gateway's events, also those naming no route; needs get on gateways/events.
  listGatewayEvents(namespace: string, name: string, query: EventQuery, signal?: AbortSignal): Promise<Page<WafEvent>>;
  eventSummary(namespace: string, query: Pick<EventQuery, "route" | "since" | "until">): Promise<Page<ReasonCount>>;
  // Counted on the server, at most 7 days. A null namespace counts every namespace,
  // for administrators of all of them.
  eventCounts(namespace: string | null, query: Pick<EventQuery, "route" | "since" | "until">, signal?: AbortSignal): Promise<EventCounts>;
  // How namespaces stand against the processing quotas; Kubernetes mode only. A namespace's
  // for its tenant; null is every namespace holding anything, with the control plane's
  // totals, for administrators of all of them.
  quota(namespace: string | null, signal?: AbortSignal): Promise<QuotaView>;
  listGateways(cont?: string, signal?: AbortSignal): Promise<Page<Gateway>>;
  getGateway(namespace: string, name: string): Promise<Gateway>;
  getRules(namespace: string, gateway: string): Promise<RuleInventory>;
  listRoutes(namespace: string, cont?: string, signal?: AbortSignal): Promise<Page<RouteSummary>>;
  // Routes of every kind on one Gateway, in any namespace the caller may list them; the
  // others are left out, not counted. Each item carries this Gateway's entry only.
  listGatewayRoutes(namespace: string, name: string, signal?: AbortSignal): Promise<Page<RouteSummary> & { truncated: boolean }>;
  // Read only; served for the kinds info.routeKinds lists.
  listKindRoutes(kind: Exclude<RouteKind, "HTTPRoute">, namespace: string, signal?: AbortSignal): Promise<Page<RouteSummary>>;
  getRoute(namespace: string, name: string): Promise<Route>;
  createRoute(namespace: string, name: string, spec: WizardRouteSpec): Promise<WrittenRoute>;
  // Replaces the whole spec at resourceVersion; 409 when the route changed, no longer fits the
  // wizard's subset, or its backend Services would change.
  replaceRoute(namespace: string, name: string, resourceVersion: string, spec: WizardRouteSpec, audit?: AuditNote): Promise<WrittenRoute>;
  // Read only: kubectl writes these. Served for the kinds info.readOnlyPolicies lists.
  listReadOnlyPolicies(kind: ReadOnlyPolicyKind, namespace: string, signal?: AbortSignal): Promise<Page<ReadOnlyPolicy>>;
  getReadOnlyPolicy(kind: ReadOnlyPolicyKind, namespace: string, name: string): Promise<ReadOnlyPolicy>;
  listPolicies(kind: PolicyKind, namespace: string, cont?: string): Promise<Page<AnyPolicy>>;
  getPolicy(kind: PolicyKind, namespace: string, name: string): Promise<AnyPolicy>;
  createPolicy(kind: PolicyKind, namespace: string, name: string, spec: AnyPolicy["spec"], audit?: AuditNote): Promise<AnyPolicy>;
  replacePolicy(
    kind: PolicyKind,
    namespace: string,
    name: string,
    resourceVersion: string,
    spec: AnyPolicy["spec"],
    audit?: AuditNote,
  ): Promise<AnyPolicy>;
  deletePolicy(kind: PolicyKind, namespace: string, name: string, resourceVersion: string, uid: string): Promise<void>;
  // Sign-in policies (AuthPolicy with oidc); served when info.authPolicies.
  listAuthPolicies(namespace: string): Promise<Page<AuthPolicy>>;
  createAuthPolicy(namespace: string, name: string, spec: AuthPolicySpec, audit?: AuditNote): Promise<AuthPolicy>;
  replaceAuthPolicy(namespace: string, name: string, resourceVersion: string, spec: AuthPolicySpec, audit?: AuditNote): Promise<AuthPolicy>;
  deleteAuthPolicy(namespace: string, name: string, resourceVersion: string, uid: string): Promise<void>;
  // IP groups; served when info.ipGroups. A namespace's, all of them; the control plane's
  // namespace holds the global ones, which only administrator accounts of all namespaces write.
  // Every page, at most 10 (a namespace holds at most 64 groups); truncated past them.
  listIpGroups(namespace: string, signal?: AbortSignal): Promise<{ items: IpGroupSummary[]; truncated: boolean }>;
  getIpGroup(namespace: string, name: string): Promise<IpGroup>;
  createIpGroup(namespace: string, name: string, spec: IpGroupSpec, audit?: AuditNote): Promise<IpGroup>;
  replaceIpGroup(namespace: string, name: string, resourceVersion: string, spec: IpGroupSpec, audit?: AuditNote): Promise<IpGroup>;
  // 409 while an access policy names the group.
  deleteIpGroup(namespace: string, name: string, resourceVersion: string, uid: string): Promise<void>;
  // Names, descriptions and counts of the global groups, for any signed-in caller.
  globalIpGroups(signal?: AbortSignal): Promise<GlobalIpGroups>;
  // The management API's audit log, newest first, for administrators of all namespaces;
  // at most 31 days, 100 a page. Served when info.auditLog.
  listAudit(query: AuditQuery, signal?: AbortSignal): Promise<AuditList>;
  // The last 7 days by result, days starting at midnight `tz` minutes east of UTC.
  auditDaily(tz: number): Promise<AuditDaily>;
  // The visitor pages' look. The write replaces the whole of it at resourceVersion, as an
  // administrator account of all namespaces; 409 when it changed or its ConfigMap is gone.
  getAppearance(): Promise<AppearanceView>;
  putAppearance(settings: Appearance, resourceVersion: string): Promise<AppearanceView>;
  // On a host: the traffic statistics switch, and the region database (mmdb) behind the
  // regions. Writes are a global administrator account's; download and upload one at a time.
  getTrafficSwitch(): Promise<TrafficSwitchView>;
  putTrafficSwitch(enabled: boolean, resourceVersion: string): Promise<TrafficSwitchView>;
  getGeoIP(signal?: AbortSignal): Promise<GeoIPView>;
  downloadGeoIP(force: boolean): Promise<GeoIPView>;
  // The file itself, .mmdb or .mmdb.gz, at most 64 MiB; name is for the record only.
  uploadGeoIP(file: Blob, name: string): Promise<GeoIPView>;
  // The error pages GatewayClass parameters hold, by status, type and size only.
  listErrorPages(): Promise<{ items: ErrorPageSet[] }>;
  // How events fare in the event store and on their way to it.
  eventOutput(signal?: AbortSignal): Promise<EventOutputStatus>;
  // Retentions and room of the event store, traffic summaries and audit log copy, for readers
  // of the platform; 404 in file mode.
  retention(signal?: AbortSignal): Promise<RetentionView>;
  // On a host, the retentions kept in the control plane's file; global administrators only.
  // One that may delete records is 409 PROBLEM_SHORTENS unless confirmed with a reason.
  // A host's access log, newest first; administrators only, 503 with none kept.
  accessLog(query: AccessLogQuery, signal?: AbortSignal): Promise<AccessLogList>;
  // The matching entries as one gzip file, written in full on the server before it is sent:
  // 413 past the size bound, 429 while another export runs.
  exportAccessLog(query: AccessLogQuery, format: AccessLogFormat, signal?: AbortSignal): Promise<AccessLogExport>;
  // What the access log keeps of each request (host, with an access log). Keeping more is a
  // 409 urn:mxwaf:problem:relaxes with the relaxations, sent again with confirmRelax and a reason.
  getAccessLogSettings(signal?: AbortSignal): Promise<AccessLogSettingsView>;
  putAccessLogSettings(body: { settings: AccessLogSettings; resourceVersion: string; confirmRelax?: boolean; reason?: string }): Promise<AccessLogSettingsView>;
  putRetention(body: { settings: HostRetentionSettings; resourceVersion: string; confirmShorten?: boolean; reason?: string }): Promise<HostRetention>;
  listApiTokens(signal?: AbortSignal): Promise<ApiTokenList>;
  createApiToken(body: { name: string; access: ApiToken["access"]; expiresHours?: number }): Promise<ApiTokenMade>;
  revokeApiToken(id: string): Promise<ApiToken>;
  // Every certificate in use, the worst first, for readers of the platform; 503 when the
  // installation reads none.
  certificates(signal?: AbortSignal): Promise<CertificateList>;
  // Alert notifications: read by readers of the platform, written and tested by administrator
  // accounts of all namespaces. 503 when the installation has none configured. The write
  // carries the settings in full and only the secrets being changed, at both versions.
  getAlerting(): Promise<AlertingView>;
  putAlerting(body: AlertingPut): Promise<AlertingView>;
  testAlerting(channel: string): Promise<AlertTestResult>;
  alertingHistory(signal?: AbortSignal): Promise<AlertHistory>;
  // The installation's defaults: read and previewed by readers of the platform, written by
  // administrator accounts of all namespaces. Served when info.defaults. The preview writes
  // nothing; the write replaces the whole of them at resourceVersion, 409 when they changed or
  // when it relaxes without confirmRelax and a reason.
  getDefaults(): Promise<DefaultsView>;
  previewDefaults(settings: DefaultsSettings): Promise<DefaultsPreview>;
  putDefaults(body: DefaultsPut): Promise<DefaultsView>;
  // The host edition's configuration file; served when info.hostConfig. Read by every account,
  // written by admin accounts. A write carries the whole document over the digest last read:
  // 409 when the file changed since, or when it relaxes without confirmRelax and a reason; 422
  // when it would not be accepted. check writes nothing and says what a write would relax.
  hostConfig(): Promise<HostConfig>;
  checkHostConfig(document: Record<string, unknown>): Promise<HostConfigCheck>;
  // What restoring a kept file would do, judged as the restore is (it may name paths a
  // written document may not); 404 for an id that is not kept.
  checkHostRestore(id: string): Promise<HostConfigCheck>;
  putHostConfig(body: HostConfigWrite): Promise<HostConfigWritten>;
  // The files writes replaced, newest first, the last 50; restoring one is a write like the
  // others, over the digest of the file last read.
  hostHistory(): Promise<{ items: HostConfigHistoryEntry[] }>;
  hostHistoryEntry(id: string): Promise<HostConfig>;
  restoreHostConfig(id: string, base: string, relax?: { reason: string }): Promise<HostConfigWritten>;
  // Uploaded certificates (keys never returned) and CA files; a configuration written through
  // the console may name only these. Deleting one the file in effect names is 409; replacing
  // one it names is 409 PROBLEM_RELAXES unless confirmRelax and a reason come with it.
  hostFiles(kind: HostFileKind): Promise<{ items: HostFile[] }>;
  putHostFile(kind: HostFileKind, name: string, body: HostFileUpload): Promise<HostFile>;
  deleteHostFile(kind: HostFileKind, name: string): Promise<void>;
}
