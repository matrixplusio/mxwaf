import type { EventCounts,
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
  CertificateList,
  EventQuery,
  Gateway,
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
export class ApiError extends Error {
  readonly status: number;
  readonly problems: string[];
  readonly requestId?: string;

  constructor(status: number, message: string, problems: string[] = [], requestId?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.problems = problems;
    this.requestId = requestId;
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
  // The error pages GatewayClass parameters hold, by status, type and size only.
  listErrorPages(): Promise<{ items: ErrorPageSet[] }>;
  // How events fare in the event store and on their way to it.
  eventOutput(signal?: AbortSignal): Promise<EventOutputStatus>;
  // Retentions and room of the event store, traffic summaries and audit log copy, for readers
  // of the platform; 404 in file mode.
  retention(signal?: AbortSignal): Promise<RetentionView>;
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
}
