// Mirrors docs/design/management-api.yaml. Absent policy fields mean "inherit",
// so optional properties are left out rather than set to null (null answers 400).

export interface Info {
  mode: "kubernetes" | "file";
  writable: boolean;
  eventStore: boolean;
  // Whether namespace and route policies may use the behaviour layer's Ban and Challenge;
  // absent from an older control plane, read as false.
  routeActions?: boolean;
  // Whether the installation sends rate rules to the data plane; absent from an older
  // control plane, in which case the routes' effective views are read instead.
  behaviorRate?: boolean;
  // Traffic statistics: the installation's switch, and whether the event store reads an
  // mmdb. Absent from an older control plane, read as off.
  // switchable, on a host: /settings/traffic and /settings/geoip are there.
  traffic?: { enabled: boolean; regions: boolean; switchable?: boolean };
  // The cluster serves AuthPolicy, and whether the installation allows sign-in providers
  // (controlplane.auth.oidcAllowedHosts). Absent from an older control plane, read as off.
  authPolicies?: boolean;
  signIn?: boolean;
  // The route kinds the API lists; HTTPRoute alone from an older control plane.
  routeKinds?: RouteKind[];
  // The read-only policy resources the cluster serves (kubectl writes them). Absent from an
  // older control plane, read as none.
  readOnlyPolicies?: ReadOnlyPolicyKind[];
  // /audit answers from the account database's copy; the visitor pages' look is kept and
  // PUT /settings/appearance is there. Absent from an older control plane, read as off.
  auditLog?: boolean;
  appearance?: boolean;
  // The cluster serves IP groups: /namespaces/{namespace}/ipgroups is there.
  ipGroups?: boolean;
  // The installation keeps its defaults: /settings/defaults is there.
  defaults?: boolean;
  // File mode on a host with writes on: the /host paths are there, as are accounts, the audit
  // log, events and alerting. Absent from an older control plane, read as off.
  hostConfig?: boolean;
  // The sign-in rules are kept and /settings/login-security is there; two-step verification
  // can be set up and checked (accounts on, and the control plane has its key).
  loginSecurity?: boolean;
  // PUT /settings/retention is there: a host started with a retention file.
  retentionWrite?: boolean;
  // GET /host/access-log answers: a host keeping an access log.
  accessLog?: boolean;
  apiTokens?: boolean;
  twoStep?: boolean;
}

export type ReadOnlyPolicyKind = "backendpolicies" | "gatewaypolicies" | "backendtlspolicies";

export type RouteKind = "HTTPRoute" | "GRPCRoute" | "TLSRoute" | "TCPRoute";

export interface ObjectMeta {
  namespace: string;
  name: string;
  uid?: string;
  resourceVersion?: string;
  creationTimestamp?: string;
}

export interface ObjectRef {
  namespace?: string;
  name?: string;
}

export interface Condition {
  type: string;
  status: "True" | "False" | "Unknown";
  reason: string;
  message?: string;
}

export interface Page<T> {
  items: T[];
  continue?: string;
  // What an event answer may lack, in the API's words.
  incomplete?: string[];
}

export interface NamespaceList {
  items: string[];
  // More exist than the API checked, so a name may have to be typed.
  truncated: boolean;
}

export type TargetRef =
  | { kind: "Namespace" }
  | { group: "gateway.networking.k8s.io"; kind: "Gateway" | "HTTPRoute"; name: string };

export type Mode = "Off" | "Observe" | "Block";
export type Level = "Relaxed" | "Balanced" | "Strict";
export type SemanticMode = "Off" | "Record" | "Combine" | "Block";
export type ContextMode = "Off" | "Record" | "Block";
export type UnknownParameters = "Allow" | "Record" | "Block";

export interface ExcludedTarget {
  rule: number;
  target: string;
}

export interface ExcludedSemantic {
  kind: string;
  target: string;
}

export interface ContextDefinition {
  configMap: string;
  key: string;
  base?: string;
}

export interface ContextSpec {
  mode?: ContextMode;
  unknownParameters?: UnknownParameters;
  definition?: ContextDefinition;
}

export type ReadFailure = "Scan" | "Block";

export interface WAFPolicySpec {
  targetRef: TargetRef;
  mode?: Mode;
  level?: Level;
  onEngineError?: "Allow" | "Deny";
  maxBodyBytes?: number;
  inspectBodyBytes?: number;
  overInspectLimit?: "Reject" | "InspectPrefix";
  unparsedBody?: "Block" | "Record";
  malformedBody?: ReadFailure;
  ambiguousContentType?: ReadFailure;
  tooManyArguments?: ReadFailure;
  encodedBody?: ReadFailure;
  rawScan?: "Off" | "Semantic";
  semantic?: SemanticMode;
  excludedRules?: number[];
  excludedTargets?: ExcludedTarget[];
  excludedSemantic?: ExcludedSemantic[];
  context?: ContextSpec;
  // Taken whole from the most specific policy that sets it (behavior.md, section 12).
  behavior?: BehaviorSpec;
  // Taken whole, like behavior; activeUsers 0 turns off a room set on a broader layer.
  waitingRoom?: WaitingRoomSpec;
}

export interface WaitingRoomSpec {
  activeUsers: number;
  // A Go duration, 1m to 1h; left out, 5m.
  idleTimeout?: string;
}

export type BehaviorAction = "Record" | "Challenge" | "Ban";

export interface BehaviorThreshold {
  threshold: number;
  action: BehaviorAction;
  banSeconds?: number;
}

export interface BehaviorSpec {
  // Required by the server whenever the block is set; optional here only while editing.
  mode?: "Off" | "On";
  score?: BehaviorThreshold;
  scan?: BehaviorThreshold;
  enumeration?: BehaviorThreshold;
  login?: BehaviorThreshold & { method: string; path: string; failureStatuses: number[] };
  // Request rate rules (behavior.md, section 13); never merged by name across layers.
  rate?: BehaviorRate[];
  exempt?: string[];
}

// Limit answers 429 on its own rule's requests only, so any policy may use it;
// Challenge and Ban go into the gateway-wide lists and follow the thresholds' scope rule.
export type RateAction = "Record" | "Limit" | "Challenge" | "Ban";

export interface BehaviorRate {
  name: string;
  // Unset is Address (a single address, an IPv6 /64); Network is an IPv4 /24 or IPv6 /48.
  per?: "Address" | "Network";
  // Unset is Prefix.
  pathMatch?: "Prefix" | "Exact";
  path: string;
  // Unset is every method.
  methods?: string[];
  threshold: number;
  windowSeconds: number;
  action: RateAction;
  banSeconds?: number;
}

export interface AccessPolicySpec {
  targetRef: TargetRef;
  allow?: string[];
  deny?: string[];
  // Set, allowGroups sets the allow list even when its groups are empty (nobody).
  allowGroups?: IpGroupRef[];
  denyGroups?: IpGroupRef[];
}

// An IP group of the policy's own namespace (namespace left out), or a global one in the
// control plane's namespace.
export interface IpGroupRef {
  name: string;
  namespace?: string;
}

export type PolicyKind = "waf" | "access";

// Carried into the write's audit record, never into the policy.
export interface AuditNote {
  reason?: string;
  event?: string;
}

export interface Policy<S> {
  metadata: ObjectMeta;
  spec: S;
  status?: { conditions?: Condition[] };
}

export type WAFPolicy = Policy<WAFPolicySpec>;
export type AccessPolicy = Policy<AccessPolicySpec>;
export type AnyPolicy = WAFPolicy | AccessPolicy;

// AuthPolicy, as docs/design/management-api.yaml has it. The API writes the sign-in (oidc)
// alone; jwt and extAuth come from kubectl and are only shown. No field holds a secret:
// clientSecretRef is the name of a Secret the installer makes.
export interface LocalRef {
  name: string;
}

export interface JWKSSource {
  configMapRef?: LocalRef;
  backendRef?: { name: string; namespace?: string; port: number };
  path?: string;
  uri?: string;
  caCertificateRefs?: LocalRef[];
}

export interface ClaimToHeader {
  claim: string;
  header: string;
}

export interface OIDCAuth {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  endSessionEndpoint?: string;
  caCertificateRefs: LocalRef[];
  clientID: string;
  clientSecretRef: LocalRef;
  scopes: string[];
  redirectPath?: string;
  signoutPath?: string;
  jwks: JWKSSource;
  claimToHeaders?: ClaimToHeader[];
}

export interface AuthPolicySpec {
  targetRef: { group: "gateway.networking.k8s.io"; kind: "HTTPRoute"; name: string };
  oidc?: OIDCAuth;
  // Read-only here.
  jwt?: unknown;
  extAuth?: unknown;
}

export type AuthPolicy = Policy<AuthPolicySpec>;

export interface Listener {
  name?: string;
  port?: number;
  protocol?: string;
  hostname?: string;
  // From the Gateway's status once it is of the current generation (Accepted, and Programmed
  // true or pending); before that, by protocol.
  served?: boolean;
  // Absent while the status is of an older generation or has no entry for the listener.
  programmed?: boolean;
  tlsMode?: "Terminate" | "Passthrough";
  // The client certificate check asked of the listener's port; CA ConfigMaps by name only.
  clientValidation?: { mode?: string; caCertificates?: string[] };
  // Names of the Secrets a terminating listener serves; never their contents.
  certificates?: string[];
  // When each of them expires, in a single Gateway's view only (absent from lists, and from a
  // control plane that reads no certificates).
  certificateExpiry?: ListenerCertificate[];
  routesFrom?: "Same" | "All" | "Selector";
}

// The subset of an HTTPRoute spec the wizard writes and a replace takes: one parent, up to 16
// rules of up to 8 path matches and up to 4 weighted Service backends.
export interface WizardRouteSpec {
  parentRefs: { group?: string; kind?: string; namespace?: string; name: string; sectionName?: string; port?: number }[];
  hostnames?: string[];
  rules: {
    matches?: { path?: { type?: "PathPrefix" | "Exact"; value?: string } }[];
    // Absent on the HTTP side of an HTTPS application, which only redirects.
    backendRefs?: { group?: string; kind?: string; name: string; port: number; weight?: number }[];
    filters?: WizardRedirectFilter[];
  }[];
}

// The one filter the wizard writes: HTTP sent on to HTTPS, host, path and query kept.
export interface WizardRedirectFilter {
  type: "RequestRedirect";
  requestRedirect: { scheme: "https"; statusCode: 301 };
}

// A BackendPolicy, GatewayPolicy or BackendTLSPolicy as stored, for reading only. The spec is
// the CRD's, field for field; it names Services and CA ConfigMaps, never their contents.
export interface ReadOnlyPolicy {
  metadata: ObjectMeta;
  spec: Record<string, unknown>;
  status?: {
    conditions?: Condition[];
    // BackendPolicy: one per targetRef ("Service/name" or "Service/name:section");
    // BackendTLSPolicy: one per Gateway ("namespace/name") this control plane wrote.
    targets?: { target?: string; conditions?: Condition[] }[];
  };
}

export interface WrittenRoute {
  metadata: ObjectMeta;
  spec: unknown;
}

export interface Gateway {
  metadata: ObjectMeta;
  listeners?: Listener[];
  conditions?: Condition[];
  configVersion?: string;
  trustedProxies?: string[];
  // A single Gateway's view: when its certificates' expiry was read, and whether a read since failed.
  certificatesMeasured?: string;
  certificatesStale?: boolean;
  // The installation's page look is left out of this Gateway, the defaults shown: with it the
  // Gateway's WAF configuration would not be valid. Absent when the look is in.
  pageLookLeftOut?: boolean;
  // The proxy replicas this control plane made for it, asked for and ready; absent for
  // another installation's Gateway, in file mode, or when they could not be read.
  proxies?: { desired: number; ready: number };
  // Where its sites are, for the dashboard's map; absent draws no point.
  location?: SiteLocation;
}

export interface SiteLocation {
  name: string;
  // ISO 3166-1 alpha-2.
  country?: string;
  lat: number;
  lon: number;
}

export interface RouteSummary {
  // Absent for an HTTPRoute.
  kind?: Exclude<RouteKind, "HTTPRoute">;
  metadata: ObjectMeta;
  hostnames?: string[];
  gateways?: {
    gateway: ObjectRef;
    accepted?: boolean;
    served?: boolean;
    unavailableRules?: number;
    degradedRules?: number;
    uninspectedRules?: number;
    // The listeners named, sorted; absent when the route attaches to every listener it fits.
    sectionNames?: string[];
    // Modes over the inspected rules, sorted, once each; absent when none is inspected.
    wafModes?: Mode[];
  }[];
}

export interface Relaxation {
  field?: string;
  from?: string;
  to?: string;
  against?: string;
}

export interface EffectiveWAF {
  mode?: Mode;
  level?: Level;
  onEngineError?: "Allow" | "Deny";
  maxBodyBytes?: number;
  inspectBodyBytes?: number;
  overInspectLimit?: "Reject" | "InspectPrefix";
  unparsedBody?: "Block" | "Record";
  semantic?: SemanticMode;
  excludedRules?: number[];
  excludedTargets?: ExcludedTarget[];
  excludedSemantic?: ExcludedSemantic[];
  excludedElsewhere?: boolean;
  context?: { mode?: ContextMode; unknownParameters?: UnknownParameters; definition?: ContextDefinition | "masked" };
  // Thresholds and exempt networks are withheld ("masked") when the caller may not read
  // the policy that set them: a platform's exemptions name its monitoring and egress.
  behavior?: {
    mode?: "Off" | "On";
    settings?: "masked";
    // Whether rate rules reach the gateways (controlplane.behavior.rate) on an inspected route.
    rateApplied?: boolean;
    // Set, with mode Off, when rate rules alone switch the layer on and the data plane does
    // not take them yet: the layer, inherited thresholds included, does not hold here.
    notInEffect?: string;
  } & Omit<BehaviorSpec, "mode">;
  // Present only when the room is on. idleTimeout is as Go prints it ("5m0s"); perProxy, each
  // proxy's share, is absent when the route has no data-plane configuration to count with.
  waitingRoom?: { activeUsers: number; idleTimeout: string; perProxy?: number };
}

export interface EffectiveAccess {
  allow: "unset" | "nobody" | "listed" | "masked";
  allowEntries?: string[];
  deny?: string[];
  deniedElsewhere?: boolean;
}

export interface EffectiveRule {
  name?: string;
  state?: "applied" | "degraded" | "unavailable" | "uninspected";
  reasons?: string[];
  waf?: EffectiveWAF;
  access?: EffectiveAccess;
  origins?: Record<string, string>;
  relaxations?: Relaxation[];
}

export interface RouteAttachment {
  gateway?: ObjectRef;
  accepted?: boolean;
  message?: string;
  served?: boolean;
  sectionNames?: string[];
  rules?: EffectiveRule[];
}

// What an HTTPRoute asks for. Header and query values are never given, only names; retry
// and session persistence only say whether a rule sets them.
export interface RoutePathView {
  type: string;
  value?: string;
}

export interface RouteBackendView {
  group?: string;
  // Absent for a Service; namespace absent for the route's own.
  kind?: string;
  namespace?: string;
  name: string;
  port?: number;
  weight?: number;
  filters?: string[];
}

export interface RouteFilterView {
  type: string;
  scheme?: string;
  hostname?: string;
  port?: number;
  path?: RoutePathView;
  statusCode?: number;
  set?: string[];
  add?: string[];
  remove?: string[];
  backend?: RouteBackendView;
  percent?: number;
  allowOrigins?: string[];
  allowCredentials?: boolean;
  extension?: { group?: string; kind?: string; name?: string };
}

export interface RouteRuleView {
  name?: string;
  matches: { path?: RoutePathView; method?: string; headers?: string[]; queryParams?: string[] }[];
  backends: RouteBackendView[];
  filters?: RouteFilterView[];
  timeouts?: { request?: string; backendRequest?: string };
  retry?: boolean;
  sessionPersistence?: boolean;
}

export interface Route {
  metadata: ObjectMeta;
  hostnames?: string[];
  attachments?: RouteAttachment[];
  // Absent from an older control plane.
  spec?: { rules: RouteRuleView[] };
  // Whether the console may change the route, by the test a replace is held to. Absent from
  // an older control plane: not editable.
  edit?: { editable: boolean; reason?: string; wizardSpec?: WizardRouteSpec };
  // Whether proxies refused this route's configuration, as this replica saw it.
  notAcceptedByProxies?: "no" | "refused" | "unconfirmed" | "unknown";
  notAcceptedByProxiesSeenFrom?: string;
}

export interface InventoryRule {
  id: number;
  phase?: number;
  tags?: string[];
  severity?: number | null;
  blocks?: boolean;
  control?: boolean;
  steers?: boolean;
  removed?: boolean;
  releases?: string[];
  agrees?: string[];
}

export interface RuleInventory {
  version: 1;
  sources: { path?: string; sha256?: string }[];
  rules: InventoryRule[];
  not_running?: { id?: number; reason?: string }[];
}

// Events follow docs/design/events.md. namespace and route are agreed with the
// control plane session but the module does not write them yet, and the query
// endpoints are a draft outside the contract until the event store is decided.
interface EventHead {
  version: number;
  time: string;
  request_id: string;
  config_version: string;
  client: string | null;
  method: string;
  host: string;
  path: string;
  namespace?: string;
  route?: string;
  // Where the client address is, from the region database the operator supplies; absent
  // without one.
  region?: { country?: string; subdivision?: string };
  // Rate rule reports (events.md), only on events that report one.
  rate?: RateReport[];
}

export interface RateReport {
  rule: string;
  window: number;
  threshold: number;
  // The count observed, this request included.
  count: number;
  // The store keeps any other value as "unknown"; typed as string so a new one still shows.
  state: "over" | "still-over" | "released" | "unknown" | (string & {});
  // Requests over the threshold since the last report, this one included.
  limited: number;
}

export interface Signal {
  id: string;
  layer: "parser" | "rules" | "policy" | "semantic" | "behavior" | "context";
  category?: string;
  severity?: number | string | null;
  confidence?: "high" | "medium" | null;
  location?: string;
}

export interface DecisionEvent extends EventHead {
  type: "decision";
  phase: "request" | "response";
  outcome: "allowed" | "flagged" | "blocked";
  verdict_status: number | null;
  cause: string;
  signals: Signal[];
  signals_left_out: number;
  // Set by the store when it cut the signal list or their fields to fit.
  shortened?: boolean;
  // Why this allowed decision counts among what passed unjudged.
  pass_reasons?: string[];
}

export interface UninspectedEvent extends EventHead {
  type: "uninspected";
  reason: string;
  status: number | null;
}

export type WafEvent = DecisionEvent | UninspectedEvent;

export interface EventQuery {
  // blocked: decisions that blocked or flagged. Left out only with requestId: every kind.
  type?: WafEvent["type"] | "blocked";
  reason?: string;
  route?: string;
  since?: string;
  until?: string;
  limit?: number;
  continue?: string;
  // One request's events, matched exactly; lists only (counts and summaries refuse it).
  requestId?: string;
}

// Events of a range counted by what they came to, on the server: every page's figure
// for the same range is the same. partial: some may be missing (see incomplete).
export interface EventCounts {
  since: string;
  until: string;
  counts: { blocked: number; flagged: number; unjudged: number; total: number };
  partial: boolean;
  incomplete?: string[];
}

export interface ReasonCount {
  reason: string;
  passed: number;
  refused: number;
}

// Everything below answers a question the management API cannot answer yet. These shapes
// are a draft: they exist so the pages can be built, and a production build has no source
// for them, so the pages say the API is missing instead of showing numbers.
export interface StatsQuery {
  hours: number;
  route?: string;
}

export interface Totals {
  requests: number;
  blocked: number;
  flagged: number;
  passed: number;
  refused: number;
  sources: number;
}

export interface SeriesPoint extends Pick<Totals, "requests" | "blocked" | "flagged" | "passed"> {
  time: string;
}

export interface Ranked {
  key: string;
  count: number;
  detail?: string;
}

export interface Stats {
  totals: Totals;
  previous: Totals;
  series: SeriesPoint[];
  attackTypes: Ranked[];
  topRoutes: Ranked[];
  topSources: Ranked[];
  topRules: Ranked[];
  topPaths: Ranked[];
  countries: Ranked[];
  statuses: Ranked[];
  layers: Ranked[];
}

export interface RouteMetrics extends Pick<Totals, "requests" | "blocked" | "flagged" | "passed"> {
  route: string;
  spark: number[];
}

export interface AttackGroup {
  id: string;
  client: string;
  country: string;
  namespace: string;
  route: string;
  count: number;
  blocked: number;
  categories: string[];
  firstSeen: string;
  lastSeen: string;
}

export interface SourceAction {
  id: string;
  client: string;
  country: string;
  route: string;
  action: "ban" | "challenge";
  signal: string;
  observed: number;
  windowSeconds: number;
  since: string;
  until: string;
  hits: number;
  active: boolean;
}

export interface ChallengeStat {
  client: "pc" | "h5" | "native";
  issued: number;
  passed: number;
}

export interface IpGroupSpec {
  description?: string;
  entries?: string[];
}

// Who uses a group: usedBy names only policies in namespaces where the caller may list
// access policies; usedByCount counts those alone. leftOut: past the namespace's 64 groups, so
// not read, and the policies naming it are invalid.
export interface IpGroupUsage {
  usedBy: { namespace: string; name: string; list: "allow" | "deny" }[];
  usedByCount: number;
  global: boolean;
  leftOut?: boolean;
}

// An IP group in full, as GET /namespaces/{ns}/ipgroups/{name} gives it.
export interface IpGroup extends IpGroupUsage {
  metadata: ObjectMeta;
  spec: IpGroupSpec;
}

// A group in a list: entries counted, a few shown.
export interface IpGroupSummary extends IpGroupUsage {
  metadata: ObjectMeta;
  description?: string;
  entries: number;
  sample: string[];
  // Past the namespace's share of groups the control plane caches whole:
  // entries and sample are not at hand; reading the group shows them.
  entriesUnknown?: boolean;
}

// What any signed-in caller is told of a global group: no addresses.
export interface GlobalIpGroup {
  name: string;
  namespace: string;
  description?: string;
  entries: number;
}

export interface GlobalIpGroups {
  // The control plane's namespace; empty when it has none.
  namespace: string;
  items: GlobalIpGroup[];
}

// One record of the management API's audit log, as GET /audit gives it.
export interface AuditEntry {
  time: string;
  event: string;
  // Who acted, as authenticated: an account as mxwaf-account:<name>, a token's user as
  // Kubernetes names it. Absent for a refused sign-in.
  actor?: string;
  // The account a record is about: signed into, managed, or (a refused sign-in) the name given.
  target?: string;
  source?: string;
  operation?: string;
  resource?: string;
  namespace?: string;
  name?: string;
  result: "success" | "refused" | "unknown" | "intent";
  // What the record's rate and row bound count it in: normal, refused (an authenticated caller
  // refused), signin (refused sign-ins and their challenges), read (access log searches not
  // refused).
  class?: "normal" | "refused" | "signin" | "read";
  status?: number;
  relaxes: boolean;
  // A write's intent and outcome share it.
  request?: string;
  // As written to standard output, specs before and after included (or their size and hash).
  record: Record<string, unknown> | null;
}

export interface AuditList {
  since: string;
  until: string;
  items: AuditEntry[];
  continue?: string;
}

export interface AuditQuery {
  since?: string;
  until?: string;
  actor?: string;
  event?: string;
  operation?: "create" | "update" | "delete";
  result?: AuditEntry["result"];
  relaxes?: boolean;
  // What it was done to, exactly: settings/login-security, host/config, ...
  resource?: string;
  limit?: number;
  continue?: string;
}

// Always 7 days, the oldest first.
export interface AuditDaily {
  tz: number;
  since: string;
  until: string;
  days: { date: string; success: number; refused: number; unknown: number; intent: number }[];
}

// The visitor pages' look; an empty or absent field leaves the default.
export interface Appearance {
  title?: string;
  description?: string;
  brandColor?: string;
  siteName?: string;
  poweredBy?: boolean;
  // The text of the pages the gateway answers by itself; an absent page or field is the default.
  pages?: Partial<Record<PageKey, PageText>>;
}

export type PageKey = "denied" | "notFound" | "badGateway" | "unavailable" | "timeout" | "noSite" | "welcome";

export interface PageText {
  title?: string;
  message?: string;
}

export interface TrafficSwitchView {
  enabled: boolean;
  // What a write names; "0" while the file is missing.
  resourceVersion: string;
  // no-key / no-event-log come with enabled true: the switch does nothing until fixed.
  problem?: "unreadable" | "no-key" | "no-event-log";
}

export interface GeoIPView {
  available: boolean;
  source: "bundled" | "download" | "upload" | "none";
  databaseType?: string;
  buildTime?: string;
  size?: number;
  sha256?: string;
  updatedAt?: string;
  updatedBy?: string;
  fileName?: string;
  // Shown, linked, wherever regions are shown, when set (the database's licence asks it).
  attribution?: string;
  attributionURL?: string;
  loaded?: boolean;
  unchanged?: boolean;
  lastAttempt?: { time: string; kind: "download" | "upload"; ok: boolean; error?: string };
}

export interface AppearanceView {
  settings: Appearance;
  defaults: Appearance;
  // What a write names; empty when the ConfigMap is missing.
  resourceVersion: string;
  configMap: string;
  problem?: "missing" | "unreadable" | "left-out";
  // With left-out: the gateways still on the default look, their WAF configuration having no room for it.
  leftOutOn?: string[];
  // The pages a gateway answers a browser with when no error page of its own is set, built
  // from the look, as bodies an error page may be saved as. Absent from an older control plane.
  errorPages?: { status: number; contentType: string; body: string }[];
}

// The error pages one GatewayClass parameter ConfigMap holds; never their content.
export interface ErrorPageSet {
  configMap: string;
  classes: string[];
  pages: { status: number; contentType: string; bytes: number }[];
  // False when the ConfigMap holds something the control plane refuses: none of it applies.
  usable: boolean;
  problem?: "missing" | "unreadable";
}

export interface EventOutputReplica {
  replica: string;
  started: string;
  updated: string;
  // Not updated for a minute.
  stale: boolean;
  counts: {
    received?: number;
    // Not kept as nothing was found: not a loss.
    ordinary?: number;
    written?: Record<string, number>;
    dropped?: Record<string, Record<string, number>>;
    refusedBatches?: Record<string, number>;
    queued?: number;
    bytes?: number;
    full?: boolean;
    passesStopped?: boolean;
    sizeUnknown?: boolean;
    databaseConnected?: boolean;
  };
}

// One sidecar's counts as it reports them, since it started: its own word, for operations.
export interface ForwardingInstance {
  instance: string;
  started: string;
  updated: string;
  kafka: boolean;
  // No batch for 10 minutes: idle, or not reaching the store.
  stale: boolean;
  // A sidecar that does not report sent since this one last did (the gateway went back to an
  // older version): its last numbers, left out of health, gone after a day.
  stopped?: boolean;
  counts: {
    received?: number;
    invalid?: number;
    store_delivered?: number;
    store_buffer_full?: number;
    store_failed?: number;
    store_skipped?: number;
    kafka_delivered?: number;
    kafka_buffer_full?: number;
    kafka_failed?: number;
  };
}

export interface ForwardingGateway {
  // namespace.name, as its certificate proved it.
  gateway: string;
  // Batches came in the last day from a sidecar of a version that does not report.
  unreported: boolean;
  unreportedSeen?: string;
  instances: ForwardingInstance[];
}

export interface EventOutputPart {
  available: boolean;
  reason?: string;
  // store: ok, degraded or down. forwarding: ok, degraded or unknown (none reported lately).
  health?: "ok" | "degraded" | "down" | "unknown";
  problems?: string[];
  // One code per problem, same order, to word in the UI's language; reasonCode names reason.
  codes?: string[];
  reasonCode?: string;
  // store only: each replica's counters.
  replicas?: EventOutputReplica[];
  // forwarding only: by Gateway, and whether more reports were there than read.
  gateways?: ForwardingGateway[];
  truncated?: boolean;
}

export interface EventOutputStatus {
  store: EventOutputPart;
  forwarding: EventOutputPart;
}

// GET /settings/retention: what the installation keeps and for how long, read only (the
// chart's values, changed with helm upgrade). A count that cannot be had is null, never 0.
export interface TrafficRetention {
  minuteRetentionSeconds: number;
  hourRetentionSeconds: number;
  maxBytes: number;
  bytes: number | null;
  full: boolean;
  oldestHour?: string;
  // The summaries' own measurement.
  measured?: string;
}

export interface EventRetention {
  measured?: string;
  retentionSeconds: number;
  maxBytes: number;
  bytes: number | null;
  // The share of maxBytes past which passes are no longer written (0.9 for 90%).
  passesStopAt?: number;
  full: boolean;
  passesStopped: boolean;
  // On a host: the stored setting cannot be read; nothing is deleted by age.
  retentionUnreadable?: boolean;
  // Absent with traffic statistics off.
  traffic?: TrafficRetention;
}

export type AuditClass = "normal" | "refused" | "signin" | "read";

export interface AuditRetention {
  retentionSeconds: number;
  classes: { class: AuditClass; rows: number | null; limit: number; oldest?: string }[];
  problem?: "not-reached" | "unreadable";
  retentionUnreadable?: boolean;
}

// On a host: how long events and the audit records' copy are kept, in whole hours; absent
// leaves the service's own flag.
export interface HostRetentionSettings {
  eventsHours?: number;
  auditHours?: number;
  // The access log's files: how long, the most they take (MiB), and writing paused.
  accessLogHours?: number;
  accessLogMaxMiB?: number;
  accessLogOff?: boolean;
}

// On a host keeping an access log, to the audit log's readers. Counts since the control
// plane started; a size not measured is null, never 0.
export interface AccessLogUsage {
  dir: string;
  on: boolean;
  bytes: number | null;
  files: number | null;
  oldestHour?: string;
  measuredAt?: string;
  problem?: "unknown";
  // Hours actually kept, and whether the size bound rather than the age set it.
  keptHours?: number;
  limitedBySize?: boolean;
  // The bound in effect: the setting, or less when the disk has less free.
  effectiveMaxBytes?: number;
  limitedBy?: "setting" | "disk";
  diskFreeBytes?: number;
  written: number;
  dropped: { off?: number; "queue-full"?: number; full?: number; "write-error"?: number };
}

export interface HostRetention {
  settings: HostRetentionSettings;
  resourceVersion: string;
  file: string;
  problem?: "unreadable" | "unavailable";
  // The access log's four are there only on a host keeping one.
  limits: { minEventsHours: number; maxEventsHours: number; minAuditHours: number; maxAuditHours: number; minAccessLogHours?: number; maxAccessLogHours?: number; minAccessLogMiB?: number; maxAccessLogMiB?: number };
  // What an unset field leaves, when the control plane knows it (not the event store's).
  defaults: { auditHours?: number; accessLogHours?: number; accessLogMaxMiB?: number };
  accessLog?: AccessLogUsage;
}

// A write that may delete for good (409 urn:mxwaf:problem:shortens); null is not known.
export interface RetentionShorten {
  // accessLogMaxMiB lowered or accessLogOff turned on: the hours are null, the MiB said apart.
  field: "eventsHours" | "auditHours" | "accessLogHours" | "accessLogMaxMiB" | "accessLogOff";
  fromMiB?: number;
  toMiB?: number;
  fromHours: number | null;
  toHours: number | null;
  // eventsHours lengthened on a size-bound store (or one with no report): it may fill. Not an
  // estimate; the store's figures, each absent when not known.
  fills?: boolean;
  usedBytes?: number;
  maxBytes?: number;
  passesStopAt?: number;
  defaultBytesPerSecond?: number;
}

export interface RetentionView {
  events?: EventRetention;
  // Why events is absent: no event store, or no replica has said yet.
  eventsProblem?: "off" | "unknown";
  // Absent without the account database.
  audit?: AuditRetention;
  // On a host only: the stored settings, changed with PUT.
  host?: HostRetention;
}

// Worst first, as the API sorts them.
export type CertificateState = "expired" | "critical" | "missing" | "unreadable" | "warning" | "ok";

// A certificate in use: a Secret's leaf, or the control plane's own (file: "xDS",
// "management API"). Never a key.
export interface CertificateUse {
  namespace?: string;
  name?: string;
  file?: string;
  // The first 32 of gatewaysTotal.
  gateways?: string[];
  gatewaysTotal?: number;
  notAfter?: string;
  dnsNames?: string[];
  problem?: "missing" | "unreadable";
  platform: boolean;
  state: CertificateState;
  daysLeft?: number;
}

export interface CertificateList {
  items: CertificateUse[];
  warnDays: number;
  criticalDays: number;
  truncated?: boolean;
  // When the list was read; stale: a read since failed, and it is older than it should be.
  measured?: string;
  stale?: boolean;
}

export interface ListenerCertificate {
  namespace: string;
  name: string;
  notAfter?: string;
  dnsNames?: string[];
  problem?: "missing" | "unreadable";
  state: CertificateState;
  daysLeft?: number;
}

// No backend exists for these two yet, on any side; the pages are placeholders for the design.
export interface AuthApp {
  route: string;
  methods: string[];
  enabled: boolean;
  sessionMinutes: number;
}

export interface AuthLog {
  id: string;
  time: string;
  user: string;
  route: string;
  method: string;
  client: string;
  success: boolean;
}

export interface DynamicApp {
  route: string;
  html: boolean;
  js: boolean;
  excludedPaths: string[];
  breakage: number;
}

// Traffic statistics (docs/design/traffic-stats.md): counts from the gateways' summaries a
// minute, visitors and addresses estimated. A view is the namespaces asked for, at most 20.
export interface TrafficView {
  namespaces: string[];
  routes?: string[];
}

// Whole minutes, RFC 3339; the last hour and the current minute when left out.
export interface TrafficRange {
  from?: string;
  to?: string;
}

export interface TrafficCoverage {
  expected: number;
  received: number;
  partsMissing: number;
  settledTo: string;
}

export interface TrafficStatusGroup {
  "1xx": number;
  "2xx": number;
  "3xx": number;
  "4xx": number;
  "5xx": number;
  none: number;
}

export interface TrafficSummary {
  from: string;
  to: string;
  requests: number;
  pageViews: number;
  visitors: { value: number; estimate: true };
  addresses: { value: number; estimate: true };
  outcomes: { blocked: number; recorded: number; unjudged: number };
  // waf: replies the module or the access list made; upstream: every other response.
  status: { waf: TrafficStatusGroup; upstream: TrafficStatusGroup };
  wafLatency: { p50Micros: number; p95Micros: number; p99Micros: number; overflow: boolean; estimate: true };
  coverage: TrafficCoverage;
  incomplete: string[];
}

export type TrafficStep = "minute" | "hour" | "day";

export interface TrafficSeries {
  step: TrafficStep;
  times: string[];
  series: Record<string, number[]>;
  coverage: { expected: number[]; received: number[]; partsMissing: number[]; settledTo: string };
  incomplete: string[];
}

export type TrafficDimension = "os" | "browser" | "status" | "referrer-host" | "referrer-page" | "host" | "page";

export interface TrafficTop {
  dimension: TrafficDimension;
  items: { key: string; group?: "waf" | "upstream"; count: number }[];
  other: number;
  total: number;
  coverage: TrafficCoverage;
  incomplete: string[];
}

export type TrafficPathSort = "requests" | "blocked" | "last-seen";

// Paths as the module folds them ({n}, {id}, no query string), from hour rows. lastSeen is
// the latest minute the path made that minute's top, not the time of its last request.
export interface TrafficPath {
  namespace: string;
  route: string;
  path: string;
  requests: number;
  blocked: number;
  lastSeen: string;
}

export interface TrafficPaths {
  sketchFrom: string;
  sketchTo: string;
  estimate: true;
  items: TrafficPath[];
  coverage: TrafficCoverage;
  incomplete: string[];
}

// Counts by region: an ISO 3166-1 country, or an ISO 3166-2 subdivision
// ("CN-BJ") where the region database has one. Unknown were not in the
// database; unresolved could not be looked up (no database, or folded).
export interface TrafficRegions {
  kind: "all" | "blocked";
  scope: string;
  available: boolean;
  items: { code: string; count: number }[];
  unknown: number;
  unresolved: number;
  // From private addresses (such as everyone behind one VPN address): no region to find.
  // Counted apart from unknown; absent from an older control plane.
  internal?: number;
  coverage: TrafficCoverage;
  incomplete: string[];
}

export interface TrafficRate {
  step: 5;
  times: string[];
  requests: number[];
  blocked: number[];
  instances: number[];
  expectedInstances: number;
  incomplete: string[];
}

// Alert notifications (/settings/alerting), mirroring controlplane/alerting. Nothing secret
// is in the settings: URLs, signing keys and passwords are in a Secret, shown only as set or
// not (and a URL as its scheme and host).
export type AlertCategory = "gateway" | "certificate" | "events" | "attack";
export type AlertChannelType = "webhook" | "feishu" | "wecom" | "email";
export type AlertSeverity = "" | "warning" | "critical";

export interface AlertEmail {
  host: string;
  // 465 is TLS from the start, 587 STARTTLS (required).
  port: number;
  username?: string;
  from: string;
  to: string[];
}

export interface AlertChannel {
  id: string;
  type: AlertChannelType;
  name?: string;
  enabled: boolean;
  // Empty sends every category.
  categories?: AlertCategory[];
  // Empty sends warnings too.
  minSeverity?: AlertSeverity;
  email?: AlertEmail;
}

// 0 or absent: the default (AlertingView.defaults).
export interface AlertRules {
  attack: { disabled?: boolean; min?: number; factor?: number };
  gateway: { disabled?: boolean };
  certificate: { disabled?: boolean; warnDays?: number; criticalDays?: number };
  events: { disabled?: boolean };
}

export interface AlertSettings {
  channels: AlertChannel[];
  rules: AlertRules;
}

export interface AlertingView {
  settings: AlertSettings;
  // By "<channel>.<field>".
  secrets: Record<string, { set: boolean; updated?: string }>;
  // By channel: the URL redacted to its scheme and host.
  urls: Record<string, string>;
  configMapVersion: string;
  secretVersion: string;
  // The stored settings could not be read; shown empty, a save replaces them.
  unreadable?: boolean;
  defaults: AlertRules;
  configMap: string;
  secret: string;
  // The installation's switch (alerting.enabled): off, nothing is sent.
  enabled: boolean;
  // host:port or *.domain:port, as the installation allows them (alerting.allowedHosts).
  allowedHosts: string[];
  types: string[];
  // Categories that cannot be looked at, the event store not being read.
  unavailable: AlertCategory[];
  // missing: the ConfigMap or Secret is gone.
  problem?: "missing";
}

export interface AlertingPut {
  settings: AlertSettings;
  // Only those being changed; an empty value clears.
  secrets: Record<string, string>;
  configMapVersion: string;
  secretVersion: string;
}

export interface AlertTestResult {
  sent: boolean;
  detail?: string;
}

export interface AlertDelivery {
  time: string;
  channel: string;
  type: string;
  // An AlertCategory, or "test".
  category: string;
  alerts: number;
  test?: boolean;
  digest?: boolean;
  attempt: number;
  result: "sent" | "retrying" | "failed" | "dropped";
  code?: string;
  detail?: string;
}

export interface AlertHistory {
  // Latest first, in memory on the replica that answered.
  items: AlertDelivery[];
  // Whether that replica is the one sending.
  sending: boolean;
  enabled: boolean;
}

// The installation's defaults (/settings/defaults), mirroring controlplane/defaults: the layer
// under every WAF policy, and the trusted proxies of Gateways without their own annotation.
// An absent field leaves the built-in value.
export type DefaultsMode = "Observe" | "Block";
export type DefaultsLevel = "Relaxed" | "Balanced" | "Strict";

export interface DefaultsSettings {
  mode?: DefaultsMode;
  level?: DefaultsLevel;
  inspectBodyBytes?: number;
  trustedProxies?: string[];
}

export interface DefaultsRevision {
  time: string;
  by: string;
  before: DefaultsSettings;
  // The stored settings did not read when this was made: before is not what was in effect.
  beforeUnknown?: boolean;
  after: DefaultsSettings;
  relaxes: boolean;
}

export interface DefaultsView {
  settings: DefaultsSettings;
  // What an unset field leaves.
  builtIn: DefaultsSettings;
  warnings: string[];
  limits: { minInspectBodyBytes: number; maxInspectBodyBytes: number; maxTrustedProxies: number };
  // What a write names; empty when the ConfigMap is missing.
  resourceVersion: string;
  configMap: string;
  problem?: "missing" | "unreadable";
  // Newest first, at most 20.
  history: DefaultsRevision[];
}

export type DefaultsField = "mode" | "level" | "inspectBodyBytes" | "trustedProxies";

// One difference, as routes and Gateways that inherit the field see it. Mode and level come in
// lower case (observe, block; relaxed, balanced, strict); the inspection limit in bytes; trusted
// proxies as canonical ranges joined by commas, or "none".
export interface DefaultsChange {
  field: DefaultsField;
  from: string;
  to: string;
  kind: "relaxes" | "tightens" | "availability" | "reconnects";
  note?: string;
}

export interface DefaultsPreview {
  changes: DefaultsChange[];
  warnings: string[];
  relaxes: boolean;
  // By field changed: routes, or Gateways for trustedProxies; at most 20 names.
  affected: Partial<Record<DefaultsField, { count: number; sample: string[] }>>;
  // When the mode goes to Block: requests of the last day those routes flagged and let through.
  flagged?: { requests: number; complete: boolean };
  partial: boolean;
  reconnects: boolean;
}

export interface DefaultsPut {
  settings: DefaultsSettings;
  resourceVersion: string;
  confirmRelax?: boolean;
  reason?: string;
}

// How a namespace stands against one processing quota. limit 0 is no limit; over counts the
// objects left out (their status says OverQuota), or for access_entries_total the routes
// closed (503) for it, where used counts entries. Kinds may be added: show them by name.
export interface QuotaUse {
  kind: string;
  used: number;
  limit: number;
  over: number;
}

export interface NamespaceQuota {
  namespace: string;
  quotas: QuotaUse[];
}

export interface QuotaView {
  namespaces: NamespaceQuota[];
  // Of the whole control plane: the platform's view alone.
  total?: QuotaUse[];
}

// The host edition's configuration file (docs/design/host.md), as /host/config serves it. The
// document is kept whole: the console changes the fields it knows and writes back the rest as
// it found it.
export interface HostConfig {
  // Null when the file is not JSON; raw then holds it.
  document: Record<string, unknown> | null;
  raw?: string;
  digest: string;
  // False when the file as it is now was refused (problem says why) and an earlier one is
  // still in effect.
  inEffect?: boolean;
  problem?: string;
  appliedAt?: string;
}

export interface HostConfigWrite {
  document: Record<string, unknown>;
  base: string;
  confirmRelax?: boolean;
  reason?: string;
}

export interface HostConfigWritten {
  digest: string;
  // Written but not yet delivered to the gateway; tried again at the next poll.
  applyError?: string;
  // What the gateways did with it (waited up to 5 seconds); absent with applyError or when
  // nothing new was delivered.
  proxies?: "accepted" | "refused" | "unconfirmed" | "unknown";
}

export interface HostRelaxation {
  where: string;
  what: string;
}

export interface HostConfigCheck {
  problems: string[];
  relaxations: HostRelaxation[];
}

export interface HostConfigHistoryEntry {
  id: string;
  time: string;
  digest: string;
  size: number;
}

export type HostFileKind = "certificates" | "cas";

export interface HostFile {
  name: string;
  kind: HostFileKind;
  // The path the configuration names: certFile (keyFile beside it) or caFile.
  file: string;
  keyFile?: string;
  dnsNames?: string[];
  subjects?: string[];
  notAfter?: string;
  fingerprint?: string;
  // Listeners (gateway/listener) or backends (gateway/route/backend) of the file in effect.
  usedBy?: string[];
}

export interface HostFileUpload {
  certificate: string;
  // Certificates only, required there; never read back.
  privateKey?: string;
  // Replacing a file the configuration in effect names: confirmed, with the reason audited.
  confirmRelax?: boolean;
  reason?: string;
}

// A host's API token, never its secret (management-api.yaml ApiToken).
export interface ApiToken {
  id: string;
  name: string;
  hint: string;
  access: "read" | "write";
  createdBy: string;
  created: string;
  expires: string;
  lastUsed?: string;
}

export interface ApiTokenList {
  // Every unexpired token, newest first.
  items: ApiToken[];
  // Apart: the latest to have expired, at most maxExpired, so they never push a live one out.
  expired: ApiToken[];
  max: number;
  maxExpired: number;
  minHours: number;
  maxHours: number;
  defaultHours: number;
}

export interface ApiTokenMade {
  token: ApiToken;
  secret: string;
}

// GET /host/access-log: one HTTP request, never a query string, header, cookie or body.
export interface AccessLogEntry {
  time: string;
  requestId?: string;
  gateway: string;
  client?: string;
  peer?: string;
  method?: string;
  host?: string;
  path?: string;
  protocol?: string;
  // 0 when no response was sent.
  status: number;
  responseFlags?: string;
  bytesIn: number;
  bytesOut: number;
  durationMs: number;
  upstreamMs?: number;
  route?: string;
  upstreamCluster?: string;
  upstreamHost?: string;
  // The query string as the host's settings keep it (masked, whole), without the "?".
  query?: string;
  scheme?: string;
  userAgent?: string;
  referer?: string;
  forwardedFor?: string;
  listenerPort?: number;
  // An ISO country code from the region database, or "internal" for a private address.
  country?: string;
  tlsVersion?: string;
  tlsCipher?: string;
  sni?: string;
  ja3?: string;
  requestHeaderBytes?: number;
  responseHeaderBytes?: number;
  attempts?: number;
  upstreamFailure?: string;
  responseDetails?: string;
  terminationDetails?: string;
  timeToLastRxMs?: number;
  timeToFirstUpstreamTxMs?: number;
  timeToLastUpstreamTxMs?: number;
  timeToLastUpstreamRxMs?: number;
  timeToFirstDownstreamTxMs?: number;
  timeToLastDownstreamTxMs?: number;
  // The line was too long: query, user agent, referer, forwarded-for and headers were dropped,
  // and the path cut to 256.
  truncated?: boolean;
  // The headers the host's settings keep, by lower-case name. A sensitive one has its length
  // and redacted, never its value.
  headers?: Record<string, AccessLogHeader>;
  // The WAF's judgement, from the event store; absent for a request it passed without one.
  waf?: AccessLogWaf;
}

export interface AccessLogHeader {
  value?: string;
  length: number;
  redacted?: boolean;
}

export interface AccessLogWaf {
  action: "blocked" | "flagged";
  status?: number;
  ruleIds: string[];
  categories: string[];
  layers: string[];
  route?: string;
  eventTime?: string;
}

export type AccessLogFormat = "ndjson" | "csv";

export interface AccessLogQuery {
  since?: string;
  until?: string;
  requestId?: string;
  host?: string;
  path?: string;
  status?: string;
  client?: string;
  method?: string;
  limit?: number;
}

export interface AccessLogList {
  since: string;
  until: string;
  // Newest first.
  items: AccessLogEntry[];
  // The search stopped early: older entries than scannedFrom may be missing.
  partial: boolean;
  reason?: "budget" | "timeout";
  scannedFrom?: string;
  scannedBytes: number;
  skippedLines: number;
  // The event store could not be read: no entry says what the WAF made of it.
  wafUnavailable: boolean;
  wafReason?: "not-configured" | "unavailable";
}

// What the access log keeps of each request, on a host.
export interface AccessLogSettings {
  headers: string[];
  query: "redact" | "full" | "off";
  redact: string[];
}

export interface AccessLogSettingsView {
  settings: AccessLogSettings;
  resourceVersion: string;
  file: string;
  problem?: "unreadable";
  defaults: { query: AccessLogSettings["query"]; redact: string[]; sensitiveHeaders: string[]; sensitiveHeaderParts: string[] };
  limits: { maxHeaders: number; maxRedactNames: number };
}

// One way a save would keep more than before, which needs a reason.
export interface AccessLogRelaxation {
  field: "query" | "headers" | "redact";
  from?: string;
  to?: string;
  names?: string[];
}

export interface AccessLogExport {
  blob: Blob;
  name?: string;
  // Files the retention deleted while the export read: the file misses what they held.
  filesDeleted?: number;
}
