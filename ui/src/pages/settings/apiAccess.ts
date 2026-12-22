import { isNamespace } from "../../lib/namespace.ts";
import { LABEL_RE, NAME_RE } from "../../lib/policy.ts";

// The settings page's API access and backup commands. Everything here is text the reader
// copies and runs with their own kubectl: the console writes nothing and never sees a token.
// Every value that goes into a command is checked against what Kubernetes accepts, so a
// strange name from the API or the form cannot turn into shell syntax.

export const PREFIX_PLACEHOLDER = "<release>-controlplane";
export const NS_PLACEHOLDER = "<ns>";
export const ORIGIN_PLACEHOLDER = "<console-address>";

const APPEARANCE_SUFFIX = "-appearance";

export interface ControlPlane {
  namespace: string;
  prefix: string;
}

// The appearance view names its ConfigMap `<namespace>/<prefix>-appearance`, the one way the
// console learns the control plane's name. Anything else (absent, no suffix, a name no object
// could have) gives null, and the commands keep placeholders.
export function controlPlaneOf(configMap: unknown): ControlPlane | null {
  if (typeof configMap !== "string") return null;
  const slash = configMap.indexOf("/");
  if (slash <= 0 || slash !== configMap.lastIndexOf("/")) return null;
  const namespace = configMap.slice(0, slash);
  const name = configMap.slice(slash + 1);
  if (!isNamespace(namespace) || !name.endsWith(APPEARANCE_SUFFIX)) return null;
  const prefix = name.slice(0, -APPEARANCE_SUFFIX.length);
  // `-api-editor` is the longest name made from it; object names stop at 253.
  if (prefix.length === 0 || prefix.length > 253 - "-api-editor".length || !NAME_RE.test(prefix)) return null;
  return { namespace, prefix };
}

export const MIN_HOURS = 1;
export const MAX_HOURS = 24 * 365;
export const DEFAULT_HOURS = 24 * 30;

export const DURATION_PRESETS: { key: string; hours: number }[] = [
  { key: "1h", hours: 1 },
  { key: "24h", hours: 24 },
  { key: "7d", hours: 24 * 7 },
  { key: "30d", hours: 24 * 30 },
  { key: "90d", hours: 24 * 90 },
  { key: "1y", hours: MAX_HOURS },
];

export function validHours(h: unknown): h is number {
  return typeof h === "number" && Number.isInteger(h) && h >= MIN_HOURS && h <= MAX_HOURS;
}

export type NameProblem = "empty" | "long" | "format";

// A ServiceAccount name as this page takes it: a DNS-1123 label.
export function saNameProblem(name: string): NameProblem | null {
  if (name.length === 0) return "empty";
  if (name.length > 63) return "long";
  return LABEL_RE.test(name) ? null : "format";
}

export const DEFAULT_SA = "waf-ci";

export type Access = "reader" | "editor";

export interface TokenForm {
  // null: every namespace, by a ClusterRoleBinding.
  namespace: string | null;
  // Where the ServiceAccount lives when bound for every namespace.
  home: string;
  access: Access;
  hours: number;
  sa: string;
}

// The commands, or null while any part of the form is not one Kubernetes takes.
export function tokenCommands(f: TokenForm, cp: ControlPlane | null): string[] | null {
  const ns = f.namespace ?? f.home;
  if (!isNamespace(ns) || saNameProblem(f.sa) !== null || !validHours(f.hours)) return null;
  const role = `${cp?.prefix ?? PREFIX_PLACEHOLDER}-api-${f.access}`;
  const bind = f.namespace === null
    ? `kubectl create clusterrolebinding ${f.sa}-${ns} --clusterrole=${role} --serviceaccount=${ns}:${f.sa}`
    : `kubectl -n ${ns} create rolebinding ${f.sa} --clusterrole=${role} --serviceaccount=${ns}:${f.sa}`;
  return [
    `kubectl -n ${ns} create serviceaccount ${f.sa}`,
    bind,
    `kubectl -n ${ns} create token ${f.sa} --duration=${f.hours}h`,
  ];
}

// How the binding is taken away again, to end a token before it expires.
export function revokeCommand(f: TokenForm): string | null {
  const ns = f.namespace ?? f.home;
  if (!isNamespace(ns) || saNameProblem(f.sa) !== null) return null;
  return f.namespace === null ? `kubectl delete clusterrolebinding ${f.sa}-${ns}` : `kubectl -n ${ns} delete rolebinding ${f.sa}`;
}

// The page's own origin, if it is one a shell line can carry as it is.
export function apiBase(origin: string): string {
  return /^https?:\/\/[A-Za-z0-9.\-[\]:]+$/.test(origin) ? `${origin}/api/v1` : `${ORIGIN_PLACEHOLDER}/api/v1`;
}

// Never a real token: $TOKEN is the reader's shell variable.
export function tryCommand(origin: string): string {
  return `curl -H "Authorization: Bearer $TOKEN" ${apiBase(origin)}/info`;
}

export interface BackupCommands {
  database: string;
  settings: string;
  secrets: string;
  objects: string;
}

// From docs/operations.md. The event store's names follow the Helm release, which the console
// does not learn, so `<release>` stays for the reader to fill in.
export function backupCommands(cp: ControlPlane | null): BackupCommands {
  const ns = cp?.namespace ?? NS_PLACEHOLDER;
  const p = cp?.prefix ?? PREFIX_PLACEHOLDER;
  return {
    database: `kubectl exec -n ${ns} <release>-eventstore-pg-0 -c postgres -- pg_dump -h /var/run/postgresql -U postgres -Fc mxwaf > mxwaf-$(date +%Y%m%d).dump`,
    settings: `kubectl get -n ${ns} configmap ${p}-defaults ${p}-appearance ${p}-alerting -o yaml > mxwaf-settings.yaml`,
    secrets: `kubectl get -n ${ns} secret ${p}-alerting <release>-eventstore-db -o yaml > mxwaf-secrets.yaml`,
    objects: "kubectl get wafpolicies,accesspolicies,ipgroups,authpolicies,gateways,httproutes -A -o yaml > mxwaf-objects.yaml",
  };
}

// ---------- host API tokens ----------

// The server's rule for a token's name (management-api.yaml createApiToken).
export const TOKEN_NAME_RE = /^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$/;

export type TokenNameProblem = "empty" | "form" | "taken";

// A name already on a live token is refused only to keep the list readable; the server
// tells tokens apart by id.
export function tokenNameProblem(name: string, taken: string[]): TokenNameProblem | null {
  if (name === "") return "empty";
  if (!TOKEN_NAME_RE.test(name)) return "form";
  return taken.includes(name) ? "taken" : null;
}

export function tokenExpired(expires: string, now = Date.now()): boolean {
  const at = Date.parse(expires);
  return !Number.isFinite(at) || at <= now;
}

// The presets the server's range allows; the host's top is 8784 hours, a leap year.
export function tokenPresets(min: number, max: number): { key: string; hours: number }[] {
  return DURATION_PRESETS.filter((p) => p.hours >= min && p.hours <= max);
}

export function tokenHoursValid(h: unknown, min: number, max: number): h is number {
  return typeof h === "number" && Number.isInteger(h) && h >= min && h <= max;
}

// The try-it line keeps the secret out of the command: it reads $MXWAF_TOKEN, so the secret
// does not land in shell history from a pasted line.
export function bearerTryCommand(origin: string): string {
  return `curl -sS -H "Authorization: Bearer $MXWAF_TOKEN" ${apiBase(origin)}/info`;
}

// Whole days to go, rounded down; 0 within the last day.
export function tokenDaysLeft(expires: string, now = Date.now()): number {
  const at = Date.parse(expires);
  return Number.isFinite(at) ? Math.max(0, Math.floor((at - now) / 86_400_000)) : 0;
}
