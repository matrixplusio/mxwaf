import { Alert, Button, Form, Input, InputNumber, Message, Popconfirm, Radio, Select, Tooltip } from "@arco-design/web-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { ApiError } from "../api/backend.ts";
import { I, type IconName } from "../components/icons.tsx";
import { Async, Badge, ConditionBadge, ErrorBox, PageHead, Tip } from "../components/ui.tsx";
import type { AccessPolicySpec, AnyPolicy, BehaviorSpec, BehaviorThreshold, Condition, ContextSpec, InventoryRule, PolicyKind, TargetRef, WAFPolicySpec } from "../api/types.ts";
import { asApiError, readOnlyText, useApp, useLoad } from "../lib/app.tsx";
import { useLang } from "../lib/i18n.tsx";
import {
  NAME_RE,
  accessWeakenings,
  parseExcludedSemantic,
  parseExcludedTargets,
  parseList,
  parseRuleIds,
  combinedImpact,
  wafWeakenings,
  withField,
  type Weakening,
} from "../lib/policy.ts";
import { href } from "../lib/route.ts";
import { WeakeningAlert } from "./apps/parts.tsx";
import { currentVersion } from "../lib/write.ts";
import { behaviorProblems, recordOnly } from "./cc/behavior.ts";
import { fieldChanges, hunks, lineDiff, specLines } from "./policyDiff.ts";
import "./policyEdit.css";

const GW = "gateway.networking.k8s.io" as const;
const MAX_INVENTORIES = 10;

function Field({ label, help, error, children }: { label: string; help?: ReactNode; error?: ReactNode; children: ReactNode }) {
  return (
    <Form.Item label={help ? <>{label}<Tip>{help}</Tip></> : label} help={error} validateStatus={error ? "error" : undefined}>
      {children}
    </Form.Item>
  );
}

// A group of fields with what it is for, in the polished pages' panel style.
function Section({ icon, title, help, children, tone }: { icon: IconName; title: string; help?: ReactNode; children: ReactNode; tone?: "warn" }) {
  return (
    <section className={`panel pe-sec${tone ? ` ${tone}` : ""}`}>
      <header className="pe-sec-h">
        <span className="pe-sec-ic"><I name={icon} /></span>
        <div>
          <h3>{title}{help && <Tip>{help}</Tip>}</h3>
        </div>
      </header>
      <div className="pe-sec-b">{children}</div>
    </section>
  );
}

function Choice<V extends string>({
  label,
  help,
  value,
  options,
  disabled,
  onChange,
}: {
  label: string;
  help?: string;
  value: V | undefined;
  options: [NoInfer<V>, string][];
  disabled: boolean;
  onChange: (v: V | undefined) => void;
}) {
  const { t } = useLang();
  const all: [string, string][] = [["", t("继承", "Inherit")], ...options];
  return (
    <Field label={label} help={help}>
      <Radio.Group
        type="button"
        size="small"
        aria-label={label}
        disabled={disabled}
        value={value ?? ""}
        options={all.map(([v, text]) => ({ value: v, label: text }))}
        onChange={(v: string) => onChange((v || undefined) as V | undefined)}
      />
    </Field>
  );
}

function NumberField({
  label,
  help,
  value,
  max,
  disabled,
  onChange,
}: {
  label: string;
  help?: string;
  value: number | undefined;
  max: number;
  disabled: boolean;
  onChange: (v: number | undefined) => void;
}) {
  const { t } = useLang();
  return (
    <Field label={label} help={help}>
      <InputNumber
        min={1}
        max={max}
        precision={0}
        placeholder={t("继承上一层", "Inherit")}
        disabled={disabled}
        value={value}
        // Infinity would serialise as null, which the API refuses.
        onChange={(n) => onChange(typeof n === "number" && Number.isFinite(n) ? n : undefined)}
      />
    </Field>
  );
}

function ParsedArea({
  label,
  help,
  initial,
  disabled,
  errors,
  onChange,
}: {
  label: string;
  help?: string;
  initial: string;
  disabled: boolean;
  errors: string[];
  onChange: (text: string) => void;
}) {
  const { t } = useLang();
  return (
    <Field label={label} help={help} error={errors.length > 0 ? `${t("格式不对：", "Not valid: ")}${errors.join("；")}` : undefined}>
      <Input.TextArea
        rows={4} className="ta-grow"
        spellCheck={false}
        disabled={disabled}
        defaultValue={initial}
        status={errors.length > 0 ? "error" : undefined}
        style={{ fontFamily: "var(--mono)" }}
        onChange={(v) => onChange(v)}
      />
    </Field>
  );
}

function TargetFields({ value, disabled, onChange }: { value: TargetRef; disabled: boolean; onChange: (t: TargetRef) => void }) {
  const { t } = useLang();
  const nameBad = value.kind !== "Namespace" && value.name !== "" && !NAME_RE.test(value.name);
  return (
    <div className="grid">
      <Field label={t("作用范围", "Applies to")}>
        <Select
          disabled={disabled}
          value={value.kind}
          onChange={(kind: TargetRef["kind"]) => onChange(kind === "Namespace" ? { kind } : { group: GW, kind, name: value.kind === "Namespace" ? "" : value.name })}
          options={[
            { value: "HTTPRoute", label: t("一条路由（一个应用）", "One route (application)") },
            { value: "Gateway", label: t("一个网关", "One Gateway") },
            { value: "Namespace", label: t("整个命名空间", "The whole namespace") },
          ]}
        />
      </Field>
      {value.kind !== "Namespace" && (
        <Field label={value.kind === "Gateway" ? t("网关名", "Gateway name") : t("路由名", "Route name")} error={nameBad ? t("名称不合法", "Not a valid name") : undefined}>
          <Input spellCheck={false} disabled={disabled} value={value.name} status={nameBad ? "error" : undefined} onChange={(v) => onChange({ ...value, name: v })} />
        </Field>
      )}
    </div>
  );
}

function RuleImpacts({ ids, inventories }: { ids: number[]; inventories: Map<number, InventoryRule>[] | null }) {
  const { t } = useLang();
  if (ids.length === 0) return null;
  return (
    <ul className="pe-impact">
      {ids.map((id) => {
        const impact = combinedImpact(id, inventories);
        return (
          <li key={id}>
            <span className="mono">{id}</span>
            {impact === "none" ? (
              <Badge tone="good">{t("不削弱防护", "Does not weaken")}</Badge>
            ) : impact === "relaxes" ? (
              <Badge tone="warn">{t("会放宽", "Relaxes")}</Badge>
            ) : (
              <Badge tone="warn">{t("无法判断，按放宽对待", "Unknown; treated as relaxing")}</Badge>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function WafForm({ spec, setSpec, disabled, setInvalid }: { spec: WAFPolicySpec; setSpec: (s: WAFPolicySpec) => void; disabled: boolean; setInvalid: (b: boolean) => void }) {
  const { t } = useLang();
  const { backend, info } = useApp();
  const [ruleErrs, setRuleErrs] = useState<string[]>([]);
  const [targetErrs, setTargetErrs] = useState<string[]>([]);
  const [semErrs, setSemErrs] = useState<string[]>([]);
  useEffect(() => setInvalid(ruleErrs.length + targetErrs.length + semErrs.length > 0), [ruleErrs, targetErrs, semErrs, setInvalid]);

  const inventories = useLoad(async () => {
    const gws = await backend.listGateways();
    // More Gateways than are read here would make "does not weaken" a guess.
    if (gws.continue || gws.items.length > MAX_INVENTORIES) return null;
    const all = await Promise.all(gws.items.map((g) => backend.getRules(g.metadata.namespace, g.metadata.name)));
    return all.map((inv) => new Map(inv.rules.map((r) => [r.id, r])));
  }, [backend]);

  const set = <K extends keyof WAFPolicySpec,>(k: K) => (v: WAFPolicySpec[K] | undefined) => setSpec(withField(spec, k, v));
  const setCtx = <K extends keyof ContextSpec,>(k: K, v: ContextSpec[K] | undefined) => {
    const next = withField(spec.context ?? {}, k, v);
    setSpec(withField(spec, "context", Object.keys(next).length ? next : undefined));
  };

  const presets: { key: string; title: string; text: string; apply: Partial<WAFPolicySpec> }[] = [
    { key: "observe", title: t("先观测", "Observe first"), text: t("只记录不拦截，上线初期看误报", "Record without blocking, to see false positives first"), apply: { mode: "Observe", level: "Balanced", semantic: "Record" } },
    { key: "balanced", title: t("平衡", "Balanced"), text: t("拦明确的攻击，判断不了放行并采集", "Block clear attacks; pass and collect what cannot be judged"), apply: { mode: "Block", level: "Balanced", semantic: "Combine" } },
    { key: "strict", title: t("敏感路由", "Sensitive route"), text: t("更严，判断不了也拒绝，可能影响正常用户", "Stricter, and refuses what cannot be judged; may affect normal users"), apply: { mode: "Block", level: "Strict", semantic: "Block", onEngineError: "Deny", overInspectLimit: "Reject", unparsedBody: "Block" } },
  ];
  const b = spec.behavior ?? {};
  const limited = recordOnly(spec.targetRef, info.routeActions);
  const setB = (next: BehaviorSpec) => setSpec(withField(spec, "behavior", Object.keys(next).length ? next : undefined));
  const threshold = (key: "score" | "scan" | "enumeration", label: string, help: string) => {
    const cur = b[key];
    const setT = (v: BehaviorThreshold | undefined) => setB(withField(b, key, v));
    return (
      <div className="threshold">
        <NumberField label={label} help={help} value={cur?.threshold} max={100000} disabled={disabled} onChange={(n) => setT(n === undefined ? undefined : { threshold: n, action: cur?.action ?? "Record", banSeconds: cur?.banSeconds })} />
        {cur && (
          <Choice label={t("达到后", "Then")} value={cur.action} disabled={disabled} onChange={(a) => setT(a ? { ...cur, action: a, banSeconds: a === "Ban" ? (cur.banSeconds ?? 600) : undefined } : undefined)}
            options={([["Record", t("只记录", "Record")], ["Challenge", t("人机验证", "Check")], ["Ban", t("封禁", "Ban")]] as [BehaviorThreshold["action"], string][]).filter(([a]) => !limited || a === "Record" || a === cur.action)} />
        )}
      </div>
    );
  };

  return (
    <>
      {!disabled && (
        <div className="pe-presets">
          {presets.map((p, i) => (
            <button key={p.key} type="button" className={`pe-preset p${i}`} onClick={() => setSpec({ ...spec, ...p.apply })}>
              <b><I name={(["eye", "shield", "lock"] as const)[i] ?? "shield"} />{p.title}</b><span>{p.text}</span>
            </button>
          ))}
        </div>
      )}
      <Section icon="shield" title={t("检测", "Detection")} help={t("拦不拦、多严、语义层怎样参与。不填的项继承上一层的设置。", "Whether to block, how strict, and how the semantic layer takes part. Fields left empty inherit from the layer above.")}>
        <div className="grid">
          <Choice label={t("模式", "Mode")} value={spec.mode} disabled={disabled} onChange={set("mode")}
            options={[["Off", t("关闭", "Off")], ["Observe", t("观测：只记录", "Observe: record only")], ["Block", t("拦截", "Block")]]} />
          <Choice label={t("严格度", "Level")} value={spec.level} disabled={disabled} onChange={set("level")}
            options={[["Relaxed", t("宽松", "Relaxed")], ["Balanced", t("平衡", "Balanced")], ["Strict", t("严格", "Strict")]]} />
          <Choice label={t("语义层", "Semantic")} value={spec.semantic} disabled={disabled} onChange={set("semantic")}
            options={[["Off", t("关闭", "Off")], ["Record", t("只记录", "Record")], ["Combine", t("与规则组合判断", "Combine with rules")], ["Block", t("直接拦截", "Block")]]} />
        </div>
      </Section>
      <Section icon="eye" title={t("判断不了时", "When it cannot judge")} help={t(
            "默认放行并采集，放行原因在「放行采集」里回看。敏感路由可以在这里配成拒绝，代价是可能挡住正常用户。",
            "By default requests pass and are collected; review them under Passes. Sensitive routes can refuse here, at the risk of turning away normal users.",
          )}>
        <div className="grid">
          <Choice label={t("引擎出错", "Engine error")} value={spec.onEngineError} disabled={disabled} onChange={set("onEngineError")}
            options={[["Allow", t("放行", "Allow")], ["Deny", t("拒绝", "Deny")]]} />
          <Choice label={t("超过检查上限", "Over inspection limit")} value={spec.overInspectLimit} disabled={disabled} onChange={set("overInspectLimit")}
            options={[["InspectPrefix", t("检查开头，其余放行", "Inspect the start, pass the rest")], ["Reject", t("拒绝", "Reject")]]} />
          <Choice label={t("请求体格式无法解析", "Body format not parsed")} value={spec.unparsedBody} disabled={disabled} onChange={set("unparsedBody")}
            options={[["Record", t("放行并记录", "Pass and record")], ["Block", t("拒绝", "Block")]]} />
          <Choice label={t("请求体写坏", "Malformed body")} value={spec.malformedBody} disabled={disabled} onChange={set("malformedBody")}
            options={[["Scan", t("放行，扫原始内容", "Pass, scan the bytes")], ["Block", t("拒绝", "Block")]]} />
          <Choice label={t("类型含义不明", "Unclear Content-Type")} value={spec.ambiguousContentType} disabled={disabled} onChange={set("ambiguousContentType")}
            options={[["Scan", t("放行，扫原始内容", "Pass, scan the bytes")], ["Block", t("拒绝", "Block")]]} />
          <Choice label={t("参数太多", "Too many arguments")} value={spec.tooManyArguments} disabled={disabled} onChange={set("tooManyArguments")}
            options={[["Scan", t("放行，扫原始内容", "Pass, scan the bytes")], ["Block", t("拒绝", "Block")]]} />
          <Choice label={t("压缩的请求体", "Compressed body")} value={spec.encodedBody} disabled={disabled} onChange={set("encodedBody")}
            options={[["Scan", t("放行并记录", "Pass and record")], ["Block", t("拒绝", "Block")]]} />
          <Choice label={t("原始内容扫描", "Raw content scan")} value={spec.rawScan} disabled={disabled} onChange={set("rawScan")}
            options={[["Semantic", t("语义层扫描", "Semantic layer")], ["Off", t("关闭", "Off")]]} />
        </div>
      </Section>
      <Section icon="sliders" title={t("请求体上限（字节）", "Body limits (bytes)")} help={t("硬上限以内的请求体才会被转发；检查上限决定引擎看多少字节，超出部分按上面「超过检查上限」处理。", "Only bodies within the hard limit are forwarded; the inspection limit is how many bytes the engine reads, and the rest follows \"Over inspection limit\" above.")}>
        <div className="grid">
          <NumberField label={t("硬上限", "Hard limit")} value={spec.maxBodyBytes} max={1073741824} disabled={disabled} onChange={set("maxBodyBytes")} />
          <NumberField label={t("检查上限", "Inspection limit")} help={t("不能超过硬上限", "Must not exceed the hard limit")} value={spec.inspectBodyBytes} max={16777216} disabled={disabled} onChange={set("inspectBodyBytes")} />
        </div>
      </Section>
      <Section icon="layers" title={t("上下文层", "Context layer")} help={t("按接口定义校验请求：路径、方法、参数是否在定义之内。", "Checks requests against the API definition: whether path, method and parameters are in it.")}>
        <div className="grid">
          <Choice label={t("接口定义校验", "API definition check")} value={spec.context?.mode} disabled={disabled} onChange={(v) => setCtx("mode", v)}
            options={[["Off", t("关闭", "Off")], ["Record", t("只记录", "Record")], ["Block", t("拦截", "Block")]]} />
          <Choice label={t("定义外的参数", "Unknown parameters")} value={spec.context?.unknownParameters} disabled={disabled} onChange={(v) => setCtx("unknownParameters", v)}
            options={[["Allow", t("允许", "Allow")], ["Record", t("只记录", "Record")], ["Block", t("拦截", "Block")]]} />
        </div>
        {spec.context?.definition && (
          <p className="dim">
            {t("定义：", "Definition: ")}
            <span className="mono">{spec.context.definition.configMap}/{spec.context.definition.key}</span>
          </p>
        )}
      </Section>
      <Section icon="gauge" title={t("行为层", "Behaviour")} help={limited
        ? t("跨请求累计同一来源的异常。这条策略不作用在网关上，只能「只记录」：封禁与人机验证对整个网关的所有路由生效，只给网关层的策略用。", "Accumulates a source's anomalies across requests. This policy is not on a Gateway, so it can only record: bans and challenges hold on every route of the gateway and are for Gateway policies.")
        : t("跨请求累计同一来源的异常。观测模式下动作只记录，不执行。封禁与人机验证对整个网关的所有路由生效。", "Accumulates a source's anomalies across requests. While observing, actions are only recorded. Bans and challenges hold on every route of the gateway.")}>
        <Choice label={t("行为检测", "Behaviour detection")} value={b.mode} disabled={disabled} onChange={(v) => setB(withField(b, "mode", v))} options={[["Off", t("关闭", "Off")], ["On", t("开启", "On")]]} />
        {threshold("score", t("攻击分阈值", "Attack score threshold"), t("窗口内累计的攻击分", "Attack score accumulated in the window"))}
        {threshold("scan", t("扫描阈值", "Scan threshold"), t("窗口内命中的不同规则数，最多 32", "Distinct rules matched in the window, at most 32"))}
        {threshold("enumeration", t("枚举阈值", "Enumeration threshold"), t("窗口内 404 / 403 的请求数", "Requests answered 404 or 403 in the window"))}
        {(b.rate?.length ?? 0) > 0 && (
          <p className="dim">
            {t(`频率规则 ${b.rate?.length} 条：`, `${b.rate?.length} rate rules: `)}
            <span className="mono">{(b.rate ?? []).map((r) => r.name).join(", ")}</span>
            {" · "}<a href={href.rate}>{t("在「频率限制」页编辑", "edit them on the Rate limits page")}</a>
          </p>
        )}
        <ParsedArea label={t("豁免地址", "Exempt addresses")} help={t("每行一个地址或网段", "One address or range per line")} initial={(b.exempt ?? []).join("\n")} disabled={disabled} errors={[]}
          onChange={(text) => { const v = parseList(text); setB(withField(b, "exempt", v.length ? v : undefined)); }} />
      </Section>
      <Section icon="filter" tone="warn" title={t("排除（调误报用）", "Exclusions (for false positives)")} help={t("排除越窄越好：能按参数排除就不要整条规则排除。每条排除都会放宽防护，保存前要确认。", "Keep exclusions as narrow as possible: exclude by parameter rather than whole rules. Every exclusion relaxes protection and asks for confirmation before saving.")}>
        <ParsedArea label={t("排除的规则", "Excluded rules")} help={t("规则号，空格或逗号分隔", "Rule ids, separated by spaces or commas")}
          initial={(spec.excludedRules ?? []).join(" ")} disabled={disabled} errors={ruleErrs}
          onChange={(text) => { const p = parseRuleIds(text); setRuleErrs(p.errors); set("excludedRules")(p.values.length ? p.values : undefined); }} />
        <RuleImpacts ids={spec.excludedRules ?? []} inventories={inventories.data ?? null} />
        <ParsedArea label={t("按参数排除规则", "Rule exclusions by parameter")} help={t("每行：规则号 目标，例如 942100 ARGS:q", "One per line: rule target, e.g. 942100 ARGS:q")}
          initial={(spec.excludedTargets ?? []).map((x) => `${x.rule} ${x.target}`).join("\n")} disabled={disabled} errors={targetErrs}
          onChange={(text) => { const p = parseExcludedTargets(text); setTargetErrs(p.errors); set("excludedTargets")(p.values.length ? p.values : undefined); }} />
        <ParsedArea label={t("按参数排除语义检测", "Semantic exclusions by parameter")} help={t("每行：类别 目标，例如 sqli ARGS:q", "One per line: class target, e.g. sqli ARGS:q")}
          initial={(spec.excludedSemantic ?? []).map((x) => `${x.kind} ${x.target}`).join("\n")} disabled={disabled} errors={semErrs}
          onChange={(text) => { const p = parseExcludedSemantic(text); setSemErrs(p.errors); set("excludedSemantic")(p.values.length ? p.values : undefined); }} />
      </Section>
    </>
  );
}

function AccessForm({ spec, setSpec, disabled }: { spec: AccessPolicySpec; setSpec: (s: AccessPolicySpec) => void; disabled: boolean }) {
  const { t } = useLang();
  return (
    <Section icon="list" title={t("名单", "Lists")} help={t("按客户端地址放行或拒绝。客户端地址按网关的受信代理设置认定，不看客户端自己写的转发头。", "Allow or deny by client address. The client address follows the Gateway's trusted proxies, not forwarding headers the client writes itself.")}>
      <ParsedArea label={t("放行名单", "Allow list")} help={t("每行一个地址或网段。留空表示这里不设置；要全部拒绝不能靠空名单", "One address or range per line. Empty means not set here")}
        initial={(spec.allow ?? []).join("\n")} disabled={disabled} errors={[]}
        onChange={(text) => { const v = parseList(text); setSpec(withField(spec, "allow", v.length ? v : undefined)); }} />
      <ParsedArea label={t("拒绝名单", "Deny list")} help={t("每行一个地址或网段", "One address or range per line")}
        initial={(spec.deny ?? []).join("\n")} disabled={disabled} errors={[]}
        onChange={(text) => { const v = parseList(text); setSpec(withField(spec, "deny", v.length ? v : undefined)); }} />
    </Section>
  );
}

function Editor({ kind, namespace, existing, onReload, conditions }: { kind: PolicyKind; namespace: string; existing: AnyPolicy | null; onReload?: () => void; conditions?: Condition[] }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const [name, setName] = useState(existing?.metadata.name ?? "");
  const [current, setCurrent] = useState(existing);
  const [spec, setSpec] = useState<AnyPolicy["spec"]>(existing?.spec ?? { targetRef: { group: GW, kind: "HTTPRoute", name: "" } });
  const [invalid, setInvalid] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const readOnly = !info.writable;
  // A confirmation covers the change it was given for; any further edit asks again.
  useEffect(() => setConfirmed(false), [spec]);
  const weakenings = useMemo(
    () =>
      kind === "waf"
        ? wafWeakenings((current?.spec as WAFPolicySpec | undefined) ?? null, spec as WAFPolicySpec)
        : accessWeakenings((current?.spec as AccessPolicySpec | undefined) ?? null, spec as AccessPolicySpec),
    [kind, current, spec],
  );
  const target = spec.targetRef;
  const nameOk = NAME_RE.test(name) && name.length <= 253;
  const targetOk = target.kind === "Namespace" || NAME_RE.test(target.name);
  const changed = JSON.stringify(spec) !== JSON.stringify(current?.spec ?? null);
  const behaviorErrs = kind === "waf" ? behaviorProblems((spec as WAFPolicySpec).behavior ?? {}, t) : [];
  const canSave = !readOnly && !busy && !invalid && behaviorErrs.length === 0 && nameOk && targetOk && changed && (weakenings.length === 0 || confirmed);

  const run = async (op: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await op();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };

  const save = () =>
    run(async () => {
      if (current) {
        const next = await backend.replacePolicy(kind, namespace, name, await currentVersion(backend, kind, namespace, name, current.spec), spec);
        setCurrent(next);
      } else {
        await backend.createPolicy(kind, namespace, name, spec);
        location.hash = href.policy(kind, namespace, name);
      }
      setConfirmed(false);
      Message.success(t("已保存。生效情况看应用详情。", "Saved. Check the application for what took effect."));
    });

  const remove = () =>
    run(async () => {
      if (!current) return;
      // The status write after each save moves the version; delete against the current one.
      await backend.deletePolicy(kind, namespace, name, await currentVersion(backend, kind, namespace, name, current.spec), current.metadata.uid ?? "");
      location.hash = back(kind, namespace, current.spec.targetRef);
    });

  return (
    <Form
      className="pe pe-page"
      layout="vertical"
      disabled={readOnly}
      onSubmit={() => {
        if (canSave) void save();
      }}
    >
      {readOnly && <Alert type="info" content={readOnlyText(info, t)} />}
      <div className="pe-layout">
        <div className="pe-main">
          <Section icon="app" title={t("基本", "Basics")} help={t(`策略放在命名空间 ${namespace}，作用于下面选的目标。`, `The policy lives in namespace ${namespace} and acts on the target chosen below.`)}>
            {!current && (
              <Field label={t("名称", "Name")} help={t("小写字母、数字和连字符", "Lower-case letters, digits and hyphens")} error={name !== "" && !nameOk ? t("名称不合法", "Not a valid name") : undefined}>
                <Input spellCheck={false} value={name} status={name !== "" && !nameOk ? "error" : undefined} onChange={setName} />
              </Field>
            )}
            {/* Moving a policy takes its protection off the old target; that is a delete and a create. */}
            <TargetFields value={target} disabled={readOnly || Boolean(current)} onChange={(v) => setSpec({ ...spec, targetRef: v })} />
            {current && <p className="faint pe-note">{t("已有策略不能改作用目标：要换目标，请删除这条策略后新建。", "An existing policy keeps its target: to move it, delete it and create a new one.")}</p>}
          </Section>
          {kind === "waf" ? (
            <WafForm spec={spec as WAFPolicySpec} setSpec={setSpec} disabled={readOnly} setInvalid={setInvalid} />
          ) : (
            <AccessForm spec={spec as AccessPolicySpec} setSpec={setSpec} disabled={readOnly} />
          )}
          {changed && <DiffPreview before={current?.spec ?? null} after={spec} />}
          {!readOnly && <WeakeningAlert items={weakenings} confirmed={confirmed} setConfirmed={setConfirmed} />}
          {error && <ErrorBox error={error} />}
          {error?.status === 409 && onReload && (
            <div><Button icon={<I name="refresh" />} onClick={onReload}>{t("重新读取（放弃这里的修改）", "Reload (discards edits here)")}</Button></div>
          )}
          {!readOnly && (
            <div className="pe-actions">
              <Button type="primary" htmlType="submit" disabled={!canSave} loading={busy}>
                {t("保存", "Save")}
              </Button>
              <span className="faint">{changed ? t("有未保存的修改", "Unsaved changes") : t("没有修改", "No changes")}</span>
              <span className="grow" />
              {current && (
                <Popconfirm
                  title={t("删除这个策略？", "Delete this policy?")}
                  content={t("删除后这些设置回到继承，可能放宽防护。", "Its settings fall back to inherited, which may weaken protection.")}
                  okText={t("确认删除", "Confirm delete")}
                  cancelText={t("取消", "Cancel")}
                  okButtonProps={{ status: "danger" }}
                  onOk={() => void remove()}
                >
                  <Button status="danger" disabled={busy}>{t("删除", "Delete")}</Button>
                </Popconfirm>
              )}
            </div>
          )}
        </div>
        <Summary kind={kind} namespace={namespace} name={name} current={current} spec={spec} conditions={conditions}
          checks={[
            ...(current ? [] : [{ ok: nameOk, text: t("名称合法", "Valid name") }]),
            { ok: targetOk, text: t("作用目标已填", "Target given") },
            { ok: !invalid, text: t("填写的内容格式正确", "Fields parse") },
            ...behaviorErrs.map((text) => ({ ok: false, text })),
            { ok: changed, text: t("有修改", "Something changed") },
            ...(weakenings.length ? [{ ok: confirmed, text: t("已确认放宽", "Weakening confirmed") }] : []),
          ]}
          weakenings={weakenings} readOnly={readOnly} />
      </div>
    </Form>
  );
}

function targetText(tr: TargetRef, t: (zh: string, en: string) => string): string {
  if (tr.kind === "Namespace") return t("整个命名空间", "The whole namespace");
  return tr.kind === "Gateway" ? t("网关", "Gateway") : t("路由（应用）", "Route (application)");
}

// The sticky column: what the policy acts on, what this edit changes, and why Save may be off.
function Summary({ kind, namespace, name, current, spec, conditions, checks, weakenings, readOnly }: {
  kind: PolicyKind;
  namespace: string;
  name: string;
  current: AnyPolicy | null;
  spec: AnyPolicy["spec"];
  conditions?: Condition[];
  checks: { ok: boolean; text: string }[];
  weakenings: Weakening[];
  readOnly: boolean;
}) {
  const { t } = useLang();
  const tr = spec.targetRef;
  const link = tr.kind === "HTTPRoute" && tr.name ? href.app(namespace, tr.name) : tr.kind === "Gateway" && tr.name ? href.gateway(namespace, tr.name) : null;
  const changes = fieldChanges((current?.spec ?? null) as Record<string, unknown> | null, spec as unknown as Record<string, unknown>).filter((c) => !c.path.startsWith("targetRef"));
  const weak = new Set(weakenings.map((w) => w.field));
  return (
    <aside className="pe-side">
      <section className="panel pe-card pe-target">
        <div className="pe-target-hd">
          <span className="pe-sec-ic big"><I name={tr.kind === "Gateway" ? "server" : tr.kind === "Namespace" ? "layers" : "globe"} /></span>
          <div>
            <span className="faint">{t(kind === "waf" ? "WAF 策略作用于" : "访问策略作用于", kind === "waf" ? "WAF policy for" : "Access policy for")}</span>
            <b className="mono">{tr.kind === "Namespace" ? namespace : tr.name || "—"}</b>
          </div>
        </div>
        <dl className="pe-kv">
          <dt>{t("目标", "Target")}</dt><dd>{targetText(tr, t)}{link && <a className="pe-link" href={link}>{t("打开", "Open")} <I name="arrow" /></a>}</dd>
          <dt>{t("命名空间", "Namespace")}</dt><dd className="mono">{namespace}</dd>
          <dt>{t("策略", "Policy")}</dt><dd className="mono">{current ? name : name || <span className="faint">{t("新建", "New")}</span>}</dd>
          {current && <><dt>{t("版本", "Version")}</dt><dd className="mono">{current.metadata.resourceVersion ?? "?"}</dd></>}
        </dl>
        {(conditions ?? []).length > 0 && (
          <div className="pe-conds">{(conditions ?? []).map((c) => (
            <Tooltip key={c.type} content={c.message ?? c.reason}><span><ConditionBadge c={c} /></span></Tooltip>
          ))}</div>
        )}
      </section>

      <section className="panel pe-card">
        <h4>{t("这次的改动", "This change")}<span className="pe-count">{changes.length}</span></h4>
        {changes.length === 0 ? <p className="faint">{current ? t("还没有改动。", "Nothing changed yet.") : t("填写表单，改动会列在这里。", "Fill in the fields on the left; changes are listed here.")}</p> : (
          <ul className="pe-changes">
            {changes.map((c) => (
              <li key={c.path} className={weak.has(c.path) || weak.has(c.path.split(".")[0] ?? "") ? "weak" : ""}>
                <span className="k mono">{c.path}</span>
                <span className="v mono">
                  <span className={c.from === undefined ? "faint" : "from"}>{c.from ?? t("继承", "inherit")}</span>
                  <I name="arrow" />
                  <span className={c.to === undefined ? "faint" : "to"}>{c.to ?? t("继承", "inherit")}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className={`panel pe-card${weakenings.length ? " warn" : ""}`}>
        <h4><I name={weakenings.length ? "alert" : "shield"} />{t("放宽防护", "Weakening")}<span className="pe-count">{weakenings.length}</span></h4>
        {weakenings.length === 0 ? <p className="faint">{t("没有发现会放宽防护的改动。", "No change that weakens protection.")}</p> : (
          <>
            <ul className="pe-weaklist">
              {weakenings.map((w) => (
                <li key={w.field}>
                  <span className="mono">{w.field}</span>
                  <span className="mono dim">{w.from}{w.from && w.to ? " → " : ""}{w.to}</span>
                  <Badge tone="warn" icon={w.kind === "certain" ? "alert" : "info"}>{w.kind === "certain" ? t("确定放宽", "Weakens") : t("可能放宽上层", "May weaken above")}</Badge>
                </li>
              ))}
            </ul>
            {!readOnly && <p className="faint">{t("保存前要在下方勾选确认。", "Confirm below before saving.")}</p>}
          </>
        )}
      </section>

      {!readOnly && (
        <section className="panel pe-card">
          <h4>{t("保存前检查", "Before saving")}</h4>
          <ul className="pe-checks">
            {checks.map((c) => <li key={c.text} className={c.ok ? "ok" : ""}><I name={c.ok ? "check" : "minus"} />{c.text}</li>)}
          </ul>
        </section>
      )}
    </aside>
  );
}

// The spec as it will be sent, against what is stored now; React text only.
function DiffPreview({ before, after }: { before: AnyPolicy["spec"] | null; after: AnyPolicy["spec"] }) {
  const { t } = useLang();
  const [open, setOpen] = useState(true);
  const lines = useMemo(() => lineDiff(specLines(before), specLines(after)), [before, after]);
  const added = lines.filter((l) => l.op === "+").length;
  const removed = lines.filter((l) => l.op === "-").length;
  return (
    <section className="panel pe-sec pe-diff">
      <header className="pe-sec-h">
        <span className="pe-sec-ic"><I name="list" /></span>
        <div>
          <h3>{t("保存前预览", "Preview before saving")} <span className="pe-add">+{added}</span> <span className="pe-del">−{removed}</span></h3>
          <p>{before ? t("上面的表单会写成下面的 spec，与当前保存的版本对比。", "The form above becomes this spec, compared with the stored version.") : t("新建的策略会写成下面的 spec。", "The new policy is written as this spec.")}</p>
        </div>
        <Button size="small" type="text" className="pe-diff-t" onClick={() => setOpen((x) => !x)}>{open ? t("收起", "Hide") : t("展开", "Show")}</Button>
      </header>
      {open && (
        <pre className="pe-code" aria-label={t("spec 的改动", "Changes to the spec")}>
          {hunks(lines).map((h, i) => h.kind === "fold" ? (
            <span key={i} className="ln fold">{t(`… ${h.count} 行未变`, `… ${h.count} unchanged lines`)}</span>
          ) : h.lines.map((l, j) => (
            <span key={`${i}-${j}`} className={`ln${l.op === "+" ? " add" : l.op === "-" ? " del" : ""}`}><i>{l.op}</i>{l.text}</span>
          )))}
        </pre>
      )}
    </section>
  );
}

const TITLE = { waf: ["WAF 策略", "WAF policy"], access: ["访问策略", "Access policy"] } as const;

// Back to where the policy acts: its application, or the list it belongs to.
function back(kind: PolicyKind, namespace: string, target?: TargetRef): string {
  if (kind === "access") return href.acl("lists");
  if (target?.kind === "HTTPRoute" && target.name) return href.app(namespace, target.name);
  if (target?.kind === "Gateway" && target.name) return href.gateway(namespace, target.name);
  return href.apps;
}

export function PolicyEdit({ kind, namespace, name }: { kind: PolicyKind; namespace: string; name: string }) {
  const { backend } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.getPolicy(kind, namespace, name), [backend, kind, namespace, name]);
  const target = state.data?.spec.targetRef;
  return (
    <>
      <PageHead
        title={`${t(TITLE[kind][0], TITLE[kind][1])} ${namespace}/${name}`}
        sub={<a href={back(kind, namespace, target)}>{kind === "access" ? t("← 黑白名单", "← Allow and deny") : target?.kind === "HTTPRoute" ? t("← 应用详情", "← Application") : target?.kind === "Gateway" ? t("← 网关", "← Gateway") : t("← 返回", "← Back")}</a>}
        actions={state.data && <span className="badge outline">{t("版本", "version")} {state.data.metadata.resourceVersion ?? "?"}</span>}
      />
      <Async state={state}>
        {(p) => (
          <>
            <Editor key={`${p.metadata.uid}-${p.metadata.resourceVersion}`} kind={kind} namespace={namespace} existing={p} onReload={state.reload} conditions={p.status?.conditions} />
          </>
        )}
      </Async>
    </>
  );
}

export function PolicyNew({ kind, namespace }: { kind: PolicyKind; namespace: string }) {
  const { t } = useLang();
  return (
    <>
      <PageHead title={`${t("新建", "New")} ${t(TITLE[kind][0], TITLE[kind][1])}`} sub={<a href={back(kind, namespace)}>{t("← 返回", "← Back")}</a>} />
      <Editor kind={kind} namespace={namespace} existing={null} />
    </>
  );
}
