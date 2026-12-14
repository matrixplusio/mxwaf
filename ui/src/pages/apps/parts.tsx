import { Alert, Button, Checkbox, InputNumber, Message, Modal, Radio, Tooltip } from "@arco-design/web-react";
import { useMemo, useState, type ReactNode } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { Info, Mode, Page, ReadFailure, Route, WAFPolicy, WAFPolicySpec, Level, SemanticMode } from "../../api/types.ts";
import { I, type IconName } from "../../components/icons.tsx";
import { Badge, ErrorBox, NotWired, useDraft, type Tone } from "../../components/ui.tsx";
import { asApiError, readOnlyText, useApp } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { NAME_RE, wafWeakenings, withField, type Weakening } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { GW, MODE_ORDER, appMode, authKindsText, bytesText, effectiveWaf, firstWaf, modeWeakenings, ownPolicies, type AppState, type Features, type RouteAuth } from "./model.ts";
import { SAMPLE_SEMANTIC } from "./sample.ts";
import "./apps.css";
import { currentVersion } from "../../lib/write.ts";

type T = (zh: string, en: string) => string;

export function modeLabel(m: Mode | "mixed" | undefined, t: T): string {
  return m === "Block" ? t("防护", "Protect") : m === "Observe" ? t("观察", "Observe") : m === "Off" ? t("关闭", "Off") : m === "mixed" ? t("混合", "Mixed") : t("未知", "Unknown");
}

const MODE_TONE: Record<Mode, Tone> = { Block: "good", Observe: "warn", Off: "muted" };
const MODE_ICON: Record<Mode, IconName> = { Block: "shield", Observe: "eye", Off: "minus" };

export function ModeBadge({ mode }: { mode: Mode | "mixed" | undefined }) {
  const { t } = useLang();
  if (mode === undefined || mode === "mixed") return <Badge tone="muted" icon="info">{modeLabel(mode, t)}</Badge>;
  return <Badge tone={MODE_TONE[mode]} icon={MODE_ICON[mode]}>{t(`${modeLabel(mode, t)}模式`, `${modeLabel(mode, t)} mode`)}</Badge>;
}

export function StateBadge({ state }: { state: AppState }) {
  const { t } = useLang();
  if (state === "unavailable") return <Badge tone="bad" icon="alert">{t("有规则不可用", "Rule unavailable")}</Badge>;
  if (state === "degraded") return <Badge tone="warn" icon="alert">{t("已降级", "Degraded")}</Badge>;
  if (state === "applied") return <Badge tone="good">{t("配置已下发", "Delivered")}</Badge>;
  return (
    <Tooltip content={t("本副本还没有这个网关的配置，或路由没挂到网关；不代表没有问题。", "This replica has no configuration for the Gateway yet, or the route is not attached; not the same as no problems.")}>
      <span><Badge tone="muted">{t("状态未知", "State unknown")}</Badge></span>
    </Tooltip>
  );
}

export function Spark({ values, off }: { values: number[]; off?: boolean }) {
  if (values.length < 2) return null;
  const max = Math.max(1, ...values);
  const h = 32;
  const step = 100 / (values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)} ${(h - (v / max) * (h - 3)).toFixed(1)}`);
  const d = `M${pts.join(" L")}`;
  return (
    <svg className={`ap-spark${off ? " off" : ""}`} viewBox={`0 0 100 ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <path className="area" d={`${d} L100 ${h} L0 ${h} Z`} />
      <path d={d} />
    </svg>
  );
}

// auth: undefined is unknown (no AuthPolicy list read), null is none.
export function FeaturePills({ f, auth }: { f: Features; auth: RouteAuth | null | undefined }) {
  const { t } = useLang();
  const unknown = t("未知：没有读到生效配置或策略列表", "Unknown: no effective settings or policy list read");
  const pill = (icon: IconName, label: string, on: boolean | undefined, tip: string) => (
    <Tooltip key={label} content={on === undefined ? unknown : tip}>
      <span className={`feat${on ? " on" : ""}`}>
        <I name={icon} />{label}{on === undefined && " ?"}
      </span>
    </Tooltip>
  );
  return (
    <div className="feats">
      {pill("gauge", t("频率限制", "Rate limit"), f.rate, f.rate ? t("行为层已开启", "Behaviour layer on") : t("行为层未开启", "Behaviour layer off"))}
      {pill("user", t("人机验证", "Challenge"), f.captcha, f.captcha ? t("行为层有「人机验证」动作", "A behaviour threshold challenges") : t("没有「人机验证」动作", "No threshold challenges"))}
      <Tooltip content={auth === undefined ? t("未知：没有读到身份认证策略", "Unknown: no sign-in policies read")
        : auth === null ? t("没有身份认证策略，点按去配置", "No sign-in policy; click to set one up")
          : auth.failing ? t(`${authKindsText(auth.kinds)}：策略 ${auth.policy.metadata.name} 没有生效，点按查看`, `${authKindsText(auth.kinds)}: policy ${auth.policy.metadata.name} is not in force; click to see`)
            : t(`${authKindsText(auth.kinds)}：策略 ${auth.policy.metadata.name}`, `${authKindsText(auth.kinds)}: policy ${auth.policy.metadata.name}`)}>
        <a href={href.auth} className={`feat${auth && !auth.failing ? " on" : ""}${auth?.failing ? " warn" : ""}`}>
          <I name="key" />{t("身份认证", "Sign-in")}{auth === undefined && " ?"}{auth?.failing && " !"}
        </a>
      </Tooltip>
      {pill("shield", t("攻击防护", "Attack protection"), f.attack, f.attack ? t("WAF 模式不是关闭", "WAF mode is not Off") : t("WAF 已关闭", "WAF is off"))}
    </div>
  );
}

export function WeakeningAlert({ items, confirmed, setConfirmed }: { items: Weakening[]; confirmed: boolean; setConfirmed: (b: boolean) => void }) {
  const { t } = useLang();
  if (items.length === 0) return null;
  const certain = items.some((w) => w.kind === "certain");
  return (
    <Alert
      type="warning"
      className="pe-weak"
      title={certain ? t("这次修改会放宽防护", "This change weakens protection") : t("可能削弱上层更严的设置", "May weaken a stricter layer above")}
      content={
        <>
          <ul>
            {items.map((w) => (
              <li key={w.field} className="mono">{w.field}: {w.from} {w.from && w.to ? "→" : ""} {w.to}</li>
            ))}
          </ul>
          <Checkbox checked={confirmed} onChange={(c) => setConfirmed(c)}>{t("我知道，继续保存", "I understand; save anyway")}</Checkbox>
        </>
      }
    />
  );
}

// Writing needs exactly one policy aimed at this route, and a complete list to know that.
export function writeBlock(policies: Page<WAFPolicy> | undefined, route: string, info: Info, t: T): string | null {
  if (!info.writable) return readOnlyText(info, t);
  if (!policies) return t("还没读到策略列表。", "Policies not read yet.");
  if (policies.continue) return t("策略列表不完整，无法判断这条路由有没有自己的策略。", "The policy list is incomplete, so whether this route has its own policy is not known.");
  if (ownPolicies(policies.items, route).length > 1) return t("有多个策略指向这条路由，请在高级编辑里逐个修改。", "Several policies target this route; edit them one by one.");
  return null;
}

export function newPolicyName(route: string): string | null {
  const n = `${route}-waf`;
  return NAME_RE.test(n) && n.length <= 253 ? n : null;
}

interface Save {
  policy: WAFPolicy | undefined;
  namespace: string;
  route: string;
  spec: WAFPolicySpec;
}

export async function savePolicy(backend: ReturnType<typeof useApp>["backend"], s: Save): Promise<void> {
  if (s.policy) {
    await backend.replacePolicy("waf", s.namespace, s.policy.metadata.name, await currentVersion(backend, "waf", s.namespace, s.policy.metadata.name, s.policy.spec), s.spec);
    return;
  }
  const name = newPolicyName(s.route);
  if (!name) throw new Error("no valid policy name");
  await backend.createPolicy("waf", s.namespace, name, s.spec);
}

// The header's segmented control. It writes the route's own policy, creating one when there is none.
export function ModeSwitch({ route, policies, onChanged }: { route: Route; policies: Page<WAFPolicy> | undefined; onChanged: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const ns = route.metadata.namespace;
  const name = route.metadata.name;
  const current = appMode(route);
  const own = policies ? ownPolicies(policies.items, name)[0] : undefined;
  const blocked = writeBlock(policies, name, info, t) ?? (!own && !newPolicyName(name) ? t("路由名太长，无法自动命名策略。", "The route name is too long to name a policy after it.") : null);
  const [plan, setPlan] = useState<{ next: Mode; spec: WAFPolicySpec; weak: Weakening[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const propose = (next: Mode) => {
    const before = own?.spec ?? null;
    const spec: WAFPolicySpec = own ? withField(own.spec, "mode", next) : { targetRef: { group: GW, kind: "HTTPRoute", name }, mode: next };
    const weak = modeWeakenings(wafWeakenings(before, spec, effectiveWaf(route)), current, next);
    // Weakening always asks; so does creating an object the user did not see before.
    if (weak.length > 0 || !own) setPlan({ next, spec, weak });
    else void commit(spec);
  };

  const commit = async (spec: WAFPolicySpec) => {
    setBusy(true);
    setError(null);
    try {
      await savePolicy(backend, { policy: own, namespace: ns, route: name, spec });
      Message.success(t("已保存。生效情况以下发状态为准。", "Saved. What takes effect follows the delivery state."));
      setPlan(null);
      onChanged();
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 409) {
        Message.warning(t("策略刚被别人改过，已重新读取，请再选一次。", "The policy changed meanwhile; reloaded, choose again."));
        setPlan(null);
        onChanged();
      } else setError(err);
    } finally {
      setBusy(false);
    }
  };

  const note: Record<Mode, string> = {
    Block: t("发现攻击后拦截，并记录攻击事件", "Blocks attacks and records them"),
    Observe: t("只记录不拦截，适合上线初期看误报", "Records without blocking, to see false positives first"),
    Off: t("不检查，请求直接放行", "Nothing inspected; requests pass"),
  };
  const options = MODE_ORDER.slice().reverse().map((m) => ({ value: m, label: <><I name={MODE_ICON[m]} />{modeLabel(m, t)}</> }));
  const group = (
    <Radio.Group type="button" value={current === "mixed" ? undefined : current} disabled={busy || blocked !== null} options={options} onChange={(v: Mode) => v !== current && propose(v)} />
  );
  return (
    <div className={`ap-mode m-${current ?? "none"}`}>
      {blocked ? <Tooltip content={blocked}><span>{group}</span></Tooltip> : group}
      <span className="note">
        {current && current !== "mixed" ? note[current] : current === "mixed" ? t("各条规则模式不同，见下方生效配置", "Rules differ; see the effective settings below") : t("没有读到生效模式", "No effective mode read")}
        {firstWaf(route)?.origins?.mode && ` · ${t("来自", "set by")} ${firstWaf(route)?.origins?.mode}`}
      </span>
      {error && !plan && <ErrorBox error={error} />}
      <Modal
        visible={plan !== null}
        title={plan && !own ? t("新建这个应用的 WAF 策略", "Create this application's WAF policy") : t("确认切换模式", "Confirm the mode change")}
        onCancel={() => setPlan(null)}
        onOk={() => {
          if (plan) void commit(plan.spec);
        }}
        confirmLoading={busy}
        okText={t("确认", "Confirm")}
        cancelText={t("取消", "Cancel")}
        okButtonProps={{ status: plan && plan.weak.length > 0 ? "warning" : "default" }}
        unmountOnExit
      >
        {plan && (
          <div style={{ display: "grid", gap: 12 }}>
            <p>{t(`切换到「${modeLabel(plan.next, t)}」：${note[plan.next]}。`, `Switch to ${modeLabel(plan.next, t)}: ${note[plan.next]}.`)}</p>
            {!own && <p className="dim">{t(`这条路由还没有自己的策略，将新建 WAFPolicy ${ns}/${newPolicyName(name) ?? ""}，只设置 mode。`, `This route has no policy of its own; WAFPolicy ${ns}/${newPolicyName(name) ?? ""} is created, setting mode only.`)}</p>}
            {plan.weak.length > 0 && (
              <Alert type="warning" title={t("这会放宽防护", "This weakens protection")} content={<ul className="ap-list">{plan.weak.map((w) => <li key={w.field} className="mono">{w.field}: {w.from} → {w.to}</li>)}</ul>} />
            )}
            {error && <ErrorBox error={error} />}
          </div>
        )}
      </Modal>
    </div>
  );
}

function Pick<V extends string>({ value, options, disabled, onChange }: { value: V | undefined; options: [V, string][]; disabled?: boolean; onChange: (v: V | undefined) => void }) {
  const { t } = useLang();
  return (
    <Radio.Group
      type="button"
      size="small"
      disabled={disabled}
      value={value ?? ""}
      options={[{ value: "", label: t("继承", "Inherit") }, ...options.map(([v, l]) => ({ value: v, label: l }))]}
      onChange={(v: string) => onChange(v === "" ? undefined : (v as V))}
    />
  );
}

function SetRow({ title, help, children }: { title: ReactNode; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="set">
      <div><div className="t1">{title}</div>{help && <div className="t2">{help}</div>}</div>
      <div>{children}</div>
    </div>
  );
}

const INSPECT_MAX = 16777216;

// The attack protection dialog: the few fields a user changes most, on this route's own policy.
export function ProtectionModal({ route, policy, onClose, onSaved }: { route: Route; policy: WAFPolicy | undefined; onClose: () => void; onSaved: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  // Per-class levels are sample values; a real control plane has none, so nothing is selected.
  const draft = useDraft();
  const ns = route.metadata.namespace;
  const name = route.metadata.name;
  const start: WAFPolicySpec = policy?.spec ?? { targetRef: { group: GW, kind: "HTTPRoute", name } };
  const [spec, setSpec] = useState<WAFPolicySpec>(start);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const eff = firstWaf(route)?.waf;
  const weak = useMemo(() => wafWeakenings(policy?.spec ?? null, spec, effectiveWaf(route)), [policy, spec, route]);
  const set = <K extends keyof WAFPolicySpec>(k: K) => (v: WAFPolicySpec[K] | undefined) => {
    setSpec((s) => withField(s, k, v));
    setConfirmed(false);
  };
  // An effective hard limit of 0 means none (management-api.yaml EffectiveWAF).
  const hardLimit = spec.maxBodyBytes ?? (eff?.maxBodyBytes ? eff.maxBodyBytes : undefined);
  const inspectBad = spec.inspectBodyBytes !== undefined && (spec.inspectBodyBytes < 1 || spec.inspectBodyBytes > INSPECT_MAX || (hardLimit !== undefined && spec.inspectBodyBytes > hardLimit));
  const changed = JSON.stringify(spec) !== JSON.stringify(start);
  const canSave = info.writable && changed && !busy && !inspectBad && (weak.length === 0 || confirmed);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await savePolicy(backend, { policy, namespace: ns, route: name, spec });
      Message.success(t("已保存。生效情况以下发状态为准。", "Saved. What takes effect follows the delivery state."));
      onSaved();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };

  const read: [keyof WAFPolicySpec & ("malformedBody" | "ambiguousContentType" | "tooManyArguments" | "encodedBody"), string, string][] = [
    ["malformedBody", t("写坏的请求体", "Malformed body"), t("写坏的 JSON / XML / multipart：按原始内容扫描，命中才拦", "Broken JSON / XML / multipart: scanned as raw content, blocked on a hit")],
    ["ambiguousContentType", t("类型有歧义", "Ambiguous Content-Type"), t("未知、重复或缺失的 Content-Type", "Unknown, repeated or missing Content-Type")],
    ["tooManyArguments", t("参数太多、嵌套太深", "Too many arguments"), t("能解析的照查，其余按原始内容扫描", "What parses is inspected, the rest scanned as raw content")],
    ["encodedBody", t("压缩的请求体", "Compressed body"), t("gzip 等不解压（防压缩炸弹），放行并记录", "gzip and the like are not decompressed (bombs); passed and recorded")],
  ];
  const readOpts: [ReadFailure, string][] = [["Scan", t("放行并记录", "Pass and record")], ["Block", t("拒绝", "Refuse")]];
  const origin = (k: string) => {
    const rule = firstWaf(route);
    // No effective rule read (still loading, refused, or unavailable) is not "the default".
    if (!rule) return t("当前生效值未知：没读到这条路由的生效配置", "In force: unknown; the route's effective settings were not read");
    const o = rule.origins?.[k];
    return o ? `${t("当前生效来自", "In force from")} ${o}` : t("当前为默认值", "Currently the default");
  };

  return (
    <Modal
      visible
      style={{ width: 760 }}
      title={<span style={{ display: "inline-flex", gap: 8, alignItems: "center" }}><I name="shield" />{t("攻击防护", "Attack protection")} · {name}</span>}
      onCancel={onClose}
      unmountOnExit
      footer={
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <a href={policy ? href.policy("waf", ns, policy.metadata.name) : href.policyNew("waf", ns)} style={{ marginRight: "auto" }}>{t("高级编辑", "Full editor")} <I name="chev" /></a>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" disabled={!canSave} loading={busy} onClick={() => void save()}>{t("保存", "Save")}</Button>
        </div>
      }
    >
      <div style={{ maxHeight: "62vh", overflow: "auto", paddingRight: 4 }}>
        <p className="dim" style={{ marginBottom: 16 }}>
          {policy
            ? t(`修改 WAFPolicy ${ns}/${policy.metadata.name}，只对这个应用生效。「继承」表示由命名空间或网关的策略决定。`, `Edits WAFPolicy ${ns}/${policy.metadata.name}, for this application only. Inherit leaves it to the namespace or Gateway policy.`)
            : t(`这个应用还没有自己的策略，保存时新建 WAFPolicy ${ns}/${newPolicyName(name) ?? ""}。`, `This application has no policy of its own; saving creates WAFPolicy ${ns}/${newPolicyName(name) ?? ""}.`)}
        </p>
        <div className="ap-modal-sec">
          <div className="sec-t">{t("语义分析", "Semantic analysis")}<span className="faint">{origin("semantic")}</span></div>
          <SetRow title={t("语义层", "Semantic layer")} help={t("与规则组合：语义层与规则一起判断，误报更少", "Combine: decided together with the rules, fewer false positives")}>
            <Pick<SemanticMode> value={spec.semantic} onChange={set("semantic")}
              options={[["Off", t("关闭", "Off")], ["Record", t("仅记录", "Record")], ["Combine", t("与规则组合", "Combine")], ["Block", t("直接拦截", "Block")]]} />
          </SetRow>
          <div className="sec-t" style={{ marginTop: 8 }}>{t("按类别设档位", "Per class")} <NotWired hint={t("策略里还没有按类别的档位字段，这里是示例，不能保存", "Policies have no per-class level yet; sample only, not saved")} /></div>
          <table className="ap-sem">
            <tbody>
              {SAMPLE_SEMANTIC.map((s) => (
                <tr key={s.kind}>
                  <td>{t(s.zh, s.en)}</td>
                  <td>
                    <Radio.Group type="button" size="mini" disabled value={draft ? s.level : undefined}
                      options={[t("禁用", "Off"), t("仅记录", "Record"), t("平衡防护", "Balanced"), t("高强度", "Strict")].map((l, i) => ({ value: i, label: l }))} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="ap-modal-sec">
          <div className="sec-t">{t("规则引擎", "Rule engine")}<span className="faint">{origin("level")}</span></div>
          <SetRow title={t("严格度", "Level")} help={t("越严检出越多，误报也越多", "Stricter finds more, and has more false positives")}>
            <Pick<Level> value={spec.level} onChange={set("level")} options={[["Relaxed", t("宽松", "Relaxed")], ["Balanced", t("平衡", "Balanced")], ["Strict", t("严格", "Strict")]]} />
          </SetRow>
        </div>
        <div className="ap-modal-sec">
          <div className="sec-t">{t("判断不了时", "When it cannot judge")}<span className="faint">{t("默认放行并记录，敏感应用可改为拒绝", "Passes and records by default; sensitive applications can refuse")}</span></div>
          {read.map(([k, title, help]) => (
            <SetRow key={k} title={title} help={help}>
              <Pick<ReadFailure> value={spec[k]} onChange={set(k)} options={readOpts} />
            </SetRow>
          ))}
          <SetRow title={t("检查上限", "Inspection limit")} help={
            <>
              {t("超过时只检查开头部分。", "Beyond it only the start is inspected. ")}
              {t(`当前生效 ${bytesText(eff?.inspectBodyBytes)}，硬上限 ${hardLimit === undefined ? "不限" : bytesText(hardLimit)}。`, `In force: ${bytesText(eff?.inspectBodyBytes)}, hard limit ${hardLimit === undefined ? "none" : bytesText(hardLimit)}.`)}
              {inspectBad && <span style={{ color: "var(--bad)" }}> {t("须在 1 字节到 16 MiB 之间，且不超过硬上限。", "Must be 1 byte to 16 MiB and within the hard limit.")}</span>}
            </>
          }>
            <InputNumber style={{ width: 200 }} min={1} max={INSPECT_MAX} precision={0} placeholder={t("继承", "Inherit")} suffix={t("字节", "bytes")}
              error={inspectBad} value={spec.inspectBodyBytes}
              onChange={(n) => set("inspectBodyBytes")(typeof n === "number" && Number.isFinite(n) ? n : undefined)} />
          </SetRow>
        </div>
        {weak.length > 0 && <div style={{ marginTop: 16 }}><WeakeningAlert items={weak} confirmed={confirmed} setConfirmed={setConfirmed} /></div>}
        {error && (
          <div style={{ marginTop: 16, display: "grid", gap: 8 }}>
            <ErrorBox error={error} />
            {error.status === 409 && <Button size="small" icon={<I name="refresh" />} onClick={onSaved}>{t("重新读取", "Reload")}</Button>}
          </div>
        )}
      </div>
    </Modal>
  );
}
