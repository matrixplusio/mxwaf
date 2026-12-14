import type { AccessPolicySpec, BehaviorRate, BehaviorSpec, BehaviorThreshold, EffectiveWAF, ExcludedSemantic, ExcludedTarget, InventoryRule, Signal, TargetRef, WAFPolicySpec, WafEvent } from "../api/types.ts";

export const RULE_TARGET_RE_PUBLIC = /^(ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.\-[\]$@~:]+$/;
export const NAME_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
export const LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const RULE_TARGET_RE = RULE_TARGET_RE_PUBLIC;
export const SEMANTIC_TARGET_RE = /^(ARGS|ARGS_NAMES|REQUEST_COOKIES):[A-Za-z0-9_.\-[\]$@~:]+$/;
export const SEMANTIC_KINDS = [
  "sqli",
  "xss",
  "path-traversal",
  "file-inclusion",
  "command-injection",
  "template-injection",
];
const RULE_MIN = 910000;
const RULE_MAX = 944999;

// Sets or, for undefined, removes a field: absent means "inherit" and null answers 400.
export function withField<S extends object, K extends keyof S>(spec: S, key: K, value: S[K] | undefined): S {
  const next = { ...spec };
  if (value === undefined) delete next[key];
  else next[key] = value;
  return next;
}

export interface Parsed<T> {
  values: T[];
  errors: string[];
}

function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
}

export function parseRuleIds(text: string): Parsed<number> {
  const values: number[] = [];
  const errors: string[] = [];
  for (const tok of text.split(/[\s,]+/).filter((t) => t !== "")) {
    const n = /^\d+$/.test(tok) ? Number(tok) : NaN;
    if (!(n >= RULE_MIN && n <= RULE_MAX)) errors.push(tok);
    else if (!values.includes(n)) values.push(n);
  }
  return { values, errors };
}

export function parseExcludedTargets(text: string): Parsed<ExcludedTarget> {
  const values: ExcludedTarget[] = [];
  const errors: string[] = [];
  for (const line of lines(text)) {
    const [rule, target, extra] = line.split(/\s+/);
    const id = parseRuleIds(rule ?? "");
    if (id.errors.length > 0 || id.values[0] === undefined || !target || extra || !RULE_TARGET_RE.test(target) || target.length > 256) {
      errors.push(line);
    } else values.push({ rule: id.values[0], target });
  }
  return { values, errors };
}

export function parseExcludedSemantic(text: string): Parsed<ExcludedSemantic> {
  const values: ExcludedSemantic[] = [];
  const errors: string[] = [];
  for (const line of lines(text)) {
    const [kind, target, extra] = line.split(/\s+/);
    if (!kind || !SEMANTIC_KINDS.includes(kind) || !target || extra || !SEMANTIC_TARGET_RE.test(target) || target.length > 256) {
      errors.push(line);
    } else values.push({ kind, target });
  }
  return { values, errors };
}

export function parseList(text: string): string[] {
  return [...new Set(lines(text))];
}

export interface Weakening {
  field: string;
  from: string;
  to: string;
  // "certain": asks for less than before. "inherited": may weaken a stricter layer above,
  // since the UI does not see effective values here; it errs on the side of marking.
  kind: "certain" | "inherited";
}

// Weakest first; the same order the audit's relaxes marks reason about.
const ORDERS: Record<string, string[]> = {
  mode: ["Off", "Observe", "Block"],
  level: ["Relaxed", "Balanced", "Strict"],
  onEngineError: ["Allow", "Deny"],
  overInspectLimit: ["InspectPrefix", "Reject"],
  unparsedBody: ["Record", "Block"],
  semantic: ["Off", "Record", "Combine", "Block"],
  "context.mode": ["Off", "Record", "Block"],
  "context.unknownParameters": ["Allow", "Record", "Block"],
  "behavior.mode": ["Off", "On"],
  // Scan lets an unreadable body through after scanning it; Block refuses it.
  malformedBody: ["Scan", "Block"],
  ambiguousContentType: ["Scan", "Block"],
  tooManyArguments: ["Scan", "Block"],
  encodedBody: ["Scan", "Block"],
  rawScan: ["Off", "Semantic"],
};

const ACTION_ORDER = ["Record", "Challenge", "Ban"];

function compareThreshold(field: string, before: BehaviorThreshold | undefined, after: BehaviorThreshold | undefined, out: Weakening[]): void {
  if (!before) return;
  const text = (t: BehaviorThreshold) => `${t.threshold} ${t.action}${t.action === "Ban" ? ` ${t.banSeconds ?? "?"}s` : ""}`;
  if (!after) out.push({ field, from: text(before), to: "(inherit)", kind: "certain" });
  // A higher threshold, a milder action or a shorter ban all let more through.
  else if (
    after.threshold > before.threshold ||
    ACTION_ORDER.indexOf(after.action) < ACTION_ORDER.indexOf(before.action) ||
    (before.action === "Ban" && after.action === "Ban" && (after.banSeconds ?? 0) < (before.banSeconds ?? 0))
  ) {
    out.push({ field, from: text(before), to: text(after), kind: "certain" });
  }
}

type Login = NonNullable<BehaviorSpec["login"]>;

// Counting another endpoint, or fewer failure statuses, stops counting what was counted.
function compareLogin(before: Login | undefined, after: Login | undefined, out: Weakening[]): void {
  compareThreshold("behavior.login", before, after, out);
  if (!before || !after) return;
  if (before.method !== after.method || before.path !== after.path) {
    out.push({ field: "behavior.login.endpoint", from: `${before.method} ${before.path}`, to: `${after.method} ${after.path}`, kind: "certain" });
  }
  const dropped = before.failureStatuses.filter((s) => !after.failureStatuses.includes(s));
  if (dropped.length > 0) out.push({ field: "behavior.login.failureStatuses", from: before.failureStatuses.join(","), to: after.failureStatuses.join(","), kind: "certain" });
}

// Weakest first, as the control plane's BehaviorAct order.
const RATE_ACTION_ORDER = ["Record", "Limit", "Challenge", "Ban"];

function rateText(r: BehaviorRate): string {
  const methods = r.methods?.length ? r.methods.join(",") : "*";
  return `${r.per ?? "Address"} ${r.pathMatch ?? "Prefix"} ${r.path} ${methods} ${r.threshold}/${r.windowSeconds}s ${r.action}${r.action === "Ban" ? ` ${r.banSeconds ?? "?"}s` : ""}`;
}

// Whether after counts at least the requests before did (the control plane's Rate.covers):
// anything not provably wider is a narrower path or other methods.
function rateCovers(after: BehaviorRate, before: BehaviorRate): boolean {
  const exact = (r: BehaviorRate) => r.pathMatch === "Exact";
  if (exact(after) && (!exact(before) || after.path !== before.path)) return false;
  if (!exact(after) && !before.path.startsWith(after.path)) return false;
  if (!after.methods?.length) return true;
  return (before.methods?.length ?? 0) > 0 && (before.methods ?? []).every((m) => after.methods?.includes(m));
}

// Rules are matched by name, so a rename reads as a rule removed (its counts start over too).
function compareRate(before: BehaviorRate[] | undefined, after: BehaviorRate[] | undefined, out: Weakening[]): void {
  for (const b of before ?? []) {
    const a = (after ?? []).find((r) => r.name === b.name);
    const field = `behavior.rate.${b.name}`;
    if (!a) {
      out.push({ field, from: rateText(b), to: "(removed)", kind: "certain" });
      continue;
    }
    const relaxed =
      a.threshold > b.threshold ||
      a.windowSeconds < b.windowSeconds ||
      RATE_ACTION_ORDER.indexOf(a.action) < RATE_ACTION_ORDER.indexOf(b.action) ||
      (a.action === "Ban" && b.action === "Ban" && (a.banSeconds ?? 0) < (b.banSeconds ?? 0)) ||
      !rateCovers(a, b) ||
      ((a.per ?? "Address") === "Address" && b.per === "Network");
    if (relaxed) out.push({ field, from: rateText(b), to: rateText(a), kind: "certain" });
  }
}

// A behaviour block replaces the one above it whole, rate rules included, so any block
// set where there was none may ask for less than what it replaces: even all-Ban signals
// can carry huge thresholds or one-second bans (the server marks it the same way).

// inForce is the value in effect when the policy leaves the field unset; when it is
// unknown, setting the field may still weaken whatever applies, so it is marked.
function compareOrdered(field: string, before: string | undefined, after: string | undefined, out: Weakening[], inForce?: string): void {
  const order = ORDERS[field];
  if (!order || before === after) return;
  const unset = "(inherit)";
  const rank = (v: string | undefined) => (v === undefined ? -1 : order.indexOf(v));
  if (after === undefined) {
    out.push({ field, from: before ?? unset, to: unset, kind: "certain" });
  } else if (rank(after) < 0) {
    // A value this table does not know cannot be ranked; say so rather than pass it.
    out.push({ field, from: before ?? unset, to: after, kind: "inherited" });
  } else if (before === undefined || rank(before) < 0) {
    const base = before === undefined ? inForce : undefined;
    if (base !== undefined && rank(base) >= 0) {
      if (rank(after) < rank(base)) out.push({ field, from: `${base} (${unset})`, to: after, kind: "certain" });
    } else if (after !== order[order.length - 1]) {
      out.push({ field, from: before ?? unset, to: after, kind: "inherited" });
    }
  } else if (rank(after) < rank(before)) {
    out.push({ field, from: before, to: after, kind: "certain" });
  }
}

// A smaller inspection window or a larger body limit lets more through. Unset before:
// compare with the value in force, or mark it when that is unknown.
function compareLimit(field: string, before: number | undefined, after: number | undefined, inForce: number | undefined, looser: (a: number, b: number) => boolean, out: Weakening[]): void {
  const unset = "(inherit)";
  if (before !== undefined) {
    if (after === undefined || looser(after, before)) out.push({ field, from: String(before), to: String(after ?? unset), kind: "certain" });
  } else if (after !== undefined) {
    if (inForce === undefined) out.push({ field, from: unset, to: String(after), kind: "inherited" });
    else if (looser(after, inForce)) out.push({ field, from: `${inForce} (${unset})`, to: String(after), kind: "certain" });
  }
}

function targetText(t: TargetRef): string {
  return t.kind === "Namespace" ? "Namespace" : `${t.kind}/${t.name}`;
}

function sameTarget(a: TargetRef, b: TargetRef): boolean {
  if (a.kind === "Namespace" || b.kind === "Namespace") return a.kind === b.kind;
  return a.kind === b.kind && a.name === b.name && a.group === b.group;
}

function newItems<T>(before: T[] | undefined, after: T[] | undefined, key: (v: T) => string): string[] {
  const seen = new Set((before ?? []).map(key));
  return (after ?? []).map(key).filter((k) => !seen.has(k));
}

// A client-side hint only; the server's audit marks are the record. effective is what
// the route runs now, where known: fields the policy leaves unset compare against it.
export function wafWeakenings(before: WAFPolicySpec | null, after: WAFPolicySpec, effective?: EffectiveWAF): Weakening[] {
  const b: Partial<WAFPolicySpec> = before ?? {};
  const e: Partial<EffectiveWAF> = effective ?? {};
  const out: Weakening[] = [];
  // Moving a policy takes its protection off one target, and may put a weaker one on another.
  if (before && !sameTarget(before.targetRef, after.targetRef)) {
    out.push({ field: "targetRef", from: targetText(before.targetRef), to: targetText(after.targetRef), kind: "certain" });
  }
  compareOrdered("mode", b.mode, after.mode, out, e.mode);
  compareOrdered("level", b.level, after.level, out, e.level);
  compareOrdered("onEngineError", b.onEngineError, after.onEngineError, out, e.onEngineError);
  compareOrdered("overInspectLimit", b.overInspectLimit, after.overInspectLimit, out, e.overInspectLimit);
  compareOrdered("unparsedBody", b.unparsedBody, after.unparsedBody, out, e.unparsedBody);
  compareOrdered("semantic", b.semantic, after.semantic, out, e.semantic);
  compareOrdered("malformedBody", b.malformedBody, after.malformedBody, out);
  compareOrdered("ambiguousContentType", b.ambiguousContentType, after.ambiguousContentType, out);
  compareOrdered("tooManyArguments", b.tooManyArguments, after.tooManyArguments, out);
  compareOrdered("encodedBody", b.encodedBody, after.encodedBody, out);
  compareOrdered("rawScan", b.rawScan, after.rawScan, out);
  compareOrdered("context.mode", b.context?.mode, after.context?.mode, out, e.context?.mode);
  compareOrdered("context.unknownParameters", b.context?.unknownParameters, after.context?.unknownParameters, out, e.context?.unknownParameters);
  compareOrdered("behavior.mode", b.behavior?.mode, after.behavior?.mode, out, e.behavior?.mode);
  compareThreshold("behavior.score", b.behavior?.score, after.behavior?.score, out);
  compareThreshold("behavior.scan", b.behavior?.scan, after.behavior?.scan, out);
  compareThreshold("behavior.enumeration", b.behavior?.enumeration, after.behavior?.enumeration, out);
  compareLogin(b.behavior?.login, after.behavior?.login, out);
  // Off before counted nothing, so no rule change under it lets more through.
  if (b.behavior?.mode !== "Off") compareRate(b.behavior?.rate, after.behavior?.rate, out);
  // Mode Off set over nothing is already marked by compareOrdered above.
  if (!b.behavior && after.behavior?.mode === "On" && e.behavior?.mode !== "Off") {
    out.push({ field: "behavior", from: "(inherit)", to: "replaces inherited block", kind: "inherited" });
  }
  compareLimit("inspectBodyBytes", b.inspectBodyBytes, after.inspectBodyBytes, e.inspectBodyBytes, (a, x) => a < x, out);
  // An effective hard limit of 0 is no limit: any limit set is stricter.
  compareLimit("maxBodyBytes", b.maxBodyBytes, after.maxBodyBytes, e.maxBodyBytes === 0 ? Infinity : e.maxBodyBytes, (a, x) => a > x, out);
  const added = (field: string, items: string[]) => {
    if (items.length > 0) out.push({ field, from: "", to: `+ ${items.join(", ")}`, kind: "certain" });
  };
  added("excludedRules", newItems(b.excludedRules, after.excludedRules, String));
  added("excludedTargets", newItems(b.excludedTargets, after.excludedTargets, (t) => `${t.rule} ${t.target}`));
  added("excludedSemantic", newItems(b.excludedSemantic, after.excludedSemantic, (t) => `${t.kind} ${t.target}`));
  added("behavior.exempt", newItems(b.behavior?.exempt, after.behavior?.exempt, String));
  return out;
}

export function accessWeakenings(before: AccessPolicySpec | null, after: AccessPolicySpec): Weakening[] {
  const out: Weakening[] = [];
  if (before && !sameTarget(before.targetRef, after.targetRef)) {
    out.push({ field: "targetRef", from: targetText(before.targetRef), to: targetText(after.targetRef), kind: "certain" });
  }
  const b: Partial<AccessPolicySpec> = before ?? {};
  // Groups set the allow list as entries do; what they hold is not looked at here, so
  // references are compared by name, as the server's audit marks do.
  const ref = (r: { name: string; namespace?: string }) => `${r.namespace ? `${r.namespace}/` : ""}${r.name}`;
  const allowWasSet = b.allow !== undefined || (b.allowGroups?.length ?? 0) > 0;
  const allowIsSet = after.allow !== undefined || (after.allowGroups?.length ?? 0) > 0;
  const allowAdded = [...newItems(b.allow, after.allow, String), ...newItems(b.allowGroups, after.allowGroups, ref).map((g) => `@${g}`)];
  if (allowWasSet && !allowIsSet) {
    out.push({ field: "allow", from: [...(b.allow ?? []), ...(b.allowGroups ?? []).map((g) => `@${ref(g)}`)].join(", "), to: "(inherit)", kind: "certain" });
  } else if (allowWasSet && allowAdded.length > 0) {
    out.push({ field: "allow", from: "", to: `+ ${allowAdded.join(", ")}`, kind: "certain" });
  }
  const denyRemoved = [...newItems(after.deny, b.deny, String), ...newItems(after.denyGroups, b.denyGroups, ref).map((g) => `@${g}`)];
  if (denyRemoved.length > 0) out.push({ field: "deny", from: `- ${denyRemoved.join(", ")}`, to: "", kind: "certain" });
  return out;
}

export type RuleImpact = "relaxes" | "none" | "unknown";

// The inventory's own rule (management-api.md, section 6). A rule it does not list
// could be anything, so callers treat "unknown" like "relaxes".
export function ruleImpact(rule: InventoryRule | undefined): RuleImpact {
  if (!rule) return "unknown";
  return rule.blocks || rule.control || rule.steers || (rule.releases?.length ?? 0) > 0 ? "relaxes" : "none";
}

// A policy's target does not say which rule set it ends up under, and Gateways can run
// different ones, so "does not weaken" has to hold on every inventory considered.
export function combinedImpact(id: number, inventories: Map<number, InventoryRule>[] | null): RuleImpact {
  if (!inventories || inventories.length === 0) return "unknown";
  const impacts = inventories.map((inv) => ruleImpact(inv.get(id)));
  if (impacts.includes("unknown")) return "unknown";
  return impacts.includes("relaxes") ? "relaxes" : "none";
}

export type Exclusion =
  | { kind: "target"; rule: number; target: string }
  | { kind: "semantic"; semantic: string; target: string }
  | { kind: "rule"; rule: number };

// The narrowest exclusion a signal allows. Only a rule id without a usable location falls
// back to the whole rule, and callers must show that as broad. Anything else, the anomaly
// evaluation rules among them (outside the CRD's range), offers nothing: switching those
// off would disable far more than the false positive.
export function proposeExclusion(signal: { id: string; layer?: string; location?: string }): Exclusion | null {
  const loc = signal.location;
  // The engine names a rule's signal by its bare id; "rule-" is how causes spell it.
  const rule = signal.layer === undefined || signal.layer === "rules" ? /^(?:rule-)?(\d+)$/.exec(signal.id) : null;
  if (rule) {
    const id = Number(rule[1]);
    if (!(id >= RULE_MIN && id <= RULE_MAX)) return null;
    if (loc && RULE_TARGET_RE.test(loc) && loc.length <= 256) return { kind: "target", rule: id, target: loc };
    return { kind: "rule", rule: id };
  }
  const semantic = /^semantic-(.+)$/.exec(signal.id)?.[1];
  // The semantic layer says where in the request a value was (ARGS_GET, ARGS_POST); its
  // exclusions, like the engine's matching, name both as ARGS.
  const target = loc?.replace(/^ARGS_(?:GET|POST)(_NAMES)?:/, (_m, names: string | undefined) => (names ? "ARGS_NAMES:" : "ARGS:"));
  if (semantic && SEMANTIC_KINDS.includes(semantic) && target && SEMANTIC_TARGET_RE.test(target) && target.length <= 256) {
    return { kind: "semantic", semantic, target };
  }
  return null;
}

export function applyExclusion(spec: WAFPolicySpec, ex: Exclusion): WAFPolicySpec {
  if (ex.kind === "rule") {
    const cur = spec.excludedRules ?? [];
    return cur.includes(ex.rule) ? spec : { ...spec, excludedRules: [...cur, ex.rule] };
  }
  if (ex.kind === "target") {
    const cur = spec.excludedTargets ?? [];
    // Names are compared as the control plane stores them, lower-cased.
    if (cur.some((t) => t.rule === ex.rule && t.target.toLowerCase() === ex.target.toLowerCase())) return spec;
    return { ...spec, excludedTargets: [...cur, { rule: ex.rule, target: ex.target }] };
  }
  const cur = spec.excludedSemantic ?? [];
  if (cur.some((t) => t.kind === ex.semantic && t.target.toLowerCase() === ex.target.toLowerCase())) return spec;
  return { ...spec, excludedSemantic: [...cur, { kind: ex.semantic, target: ex.target }] };
}

// One click may only add the narrowest exception: a rule or semantic kind on one
// parameter of one route. Disabling a whole rule goes through the editor.
// Parameters a client controls by design; headers and the like vary per client and an
// exception there reaches further than it looks, so those go through the editor.
const ONE_CLICK_TARGET = /^(ARGS|ARGS_NAMES|REQUEST_COOKIES)(:|$)/;

export function narrowExclusion(s: Signal): Exclusion | null {
  const ex = proposeExclusion(s);
  return ex && ex.kind !== "rule" && ONE_CLICK_TARGET.test(ex.target) ? ex : null;
}

// The one signal the footer button may act on: the high semantic finding the verdict names,
// found once, on a list nobody cut. A score verdict (rule-949110) names no signal, and a
// combined one names a rule whose signal carries only the last value it matched, so an
// attacker can steer which parameter it shows; both are left to the table, signal by signal.
export function bestSignal(e: WafEvent): Signal | undefined {
  if (e.type !== "decision" || e.outcome === "allowed" || e.signals_left_out > 0 || e.shortened) return undefined;
  if (e.signals.some((s) => s.id.endsWith("-left-out"))) return undefined;
  const semantic = /^semantic-([a-z-]+)$/.exec(e.cause)?.[1];
  if (!semantic || !SEMANTIC_KINDS.includes(semantic)) return undefined;
  const named = e.signals.filter((s) => s.layer === "semantic" && s.id === e.cause);
  // A kind found on several values leaves no telling which one blocked.
  const one = named.length === 1 ? named[0] : undefined;
  if (!one || one.confidence !== "high") return undefined;
  return narrowExclusion(one) ? one : undefined;
}
