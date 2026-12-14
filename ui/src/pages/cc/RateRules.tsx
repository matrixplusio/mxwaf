import { Alert, Button, Checkbox, Input, InputNumber, Message, Radio, Select, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useState, type ReactElement } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { BehaviorRate, BehaviorSpec, RateAction, WAFPolicy, WAFPolicySpec } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Badge, Drawer, Empty, ErrorBox, type Tone } from "../../components/ui.tsx";
import { asApiError, readOnlyText, useApp } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { wafWeakenings, withField, type Weakening } from "../../lib/policy.ts";
import { currentVersion } from "../../lib/write.ts";
import { WeakenModal } from "../acl/shared.tsx";
import { behaviorProblems, duration } from "./behavior.ts";
import {
  MAX_RATE_BAN,
  MAX_RATE_METHODS,
  MAX_RATE_RULES,
  MAX_RATE_THRESHOLD,
  MAX_RATE_WINDOW,
  loginLike,
  rateActionText,
  rateActionsOffered,
  rateRuleProblems,
  type RateDelivery,
} from "./rate.ts";

type T = (zh: string, en: string) => string;

const METHOD_OPTIONS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const ACTION_TONE: Record<RateAction, Tone> = { Record: "muted", Limit: "warn", Challenge: "warn", Ban: "bad" };
const ACTION_ICON = { Record: "eye", Limit: "pulse", Challenge: "user", Ban: "ban" } as const;

export function perText(per: BehaviorRate["per"], t: T): string {
  return per === "Network" ? t("按网段", "Per network") : t("按地址", "Per address");
}

function perHint(per: BehaviorRate["per"], t: T): string {
  return per === "Network"
    ? t("按 IPv4 /24、IPv6 /48 合计。更严，但同一运营商 NAT 或公司出口后的正常用户会一起被限。", "Counted per IPv4 /24 or IPv6 /48. Stricter, but ordinary users behind one carrier NAT or company egress are held back together.")
    : t("按单个地址计（IPv6 按 /64）。攻击者可以在一个网段里换地址把计数摊开：IPv6 一个 /48 里有 65 536 个 /64。", "Counted per address (IPv6 per /64). An attacker can spread its count over the addresses of one network: an IPv6 /48 holds 65,536 /64s.");
}

export function rateSentence(r: BehaviorRate, t: T): string {
  const methods = r.methods?.length ? r.methods.join(t("、", ", ")) : t("所有方法", "any method");
  const where = r.pathMatch === "Exact" ? t(`路径正好是 ${r.path}`, `the path ${r.path} exactly`) : t(`以 ${r.path} 开头的路径`, `paths under ${r.path}`);
  return t(
    `同一来源（${perText(r.per, t)}）在 ${r.windowSeconds} 秒内对${where}的 ${methods} 请求超过 ${r.threshold.toLocaleString()} 次：${rateActionText(r, t)}`,
    `One source (${perText(r.per, t).toLowerCase()}) sending more than ${r.threshold.toLocaleString()} ${methods} requests to ${where} in ${r.windowSeconds} s: ${rateActionText(r, t)}`,
  );
}

// Writes go through the same steps as every policy write: the version read just before, and
// a confirmation when anything is relaxed.
function usePolicyWrite(policy: WAFPolicy, onSaved: (p: WAFPolicy) => void) {
  const { backend } = useApp();
  const { t } = useLang();
  const [pending, setPending] = useState<{ spec: WAFPolicySpec; items: Weakening[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const write = async (spec: WAFPolicySpec) => {
    setBusy(true);
    setError(null);
    try {
      const ns = policy.metadata.namespace;
      const name = policy.metadata.name;
      const saved = (await backend.replacePolicy("waf", ns, name, await currentVersion(backend, "waf", ns, name, policy.spec), spec)) as WAFPolicy;
      Message.success(t("已保存，生效情况看应用详情", "Saved; see the application for what took effect"));
      onSaved(saved);
      return true;
    } catch (e) {
      setError(asApiError(e));
      return false;
    } finally {
      setBusy(false);
      setPending(null);
    }
  };
  const save = (spec: WAFPolicySpec) => {
    setError(null);
    const items = wafWeakenings(policy.spec, spec);
    if (items.length > 0) setPending({ spec, items });
    else void write(spec);
  };
  const modal = <WeakenModal items={pending?.items ?? null} busy={busy} onOk={() => { if (pending) void write(pending.spec); }} onCancel={() => setPending(null)} />;
  return { save, busy, error, modal, clearError: () => setError(null) };
}

function specWithRules(policy: WAFPolicy, rules: BehaviorRate[], switchOn: boolean): WAFPolicySpec {
  const b: BehaviorSpec = policy.spec.behavior ?? {};
  let next = withField(b, "rate", rules.length ? rules : undefined);
  // The server needs a mode once the block is set; a block set here for the first time is on.
  if (switchOn || next.mode === undefined) next = { ...next, mode: "On" };
  return withField(policy.spec, "behavior", next);
}

export function DeliveryBadge({ delivery }: { delivery: RateDelivery | undefined }) {
  const { t } = useLang();
  if (!delivery || delivery.state === "unknown") {
    return (
      <Tooltip content={t("这个命名空间里没有能读到的应用说明频率规则是否下发（策略可能在别处生效，或设置被遮蔽）。到应用详情看生效配置。", "No readable application in this namespace says whether rate rules are applied (the policy may hold elsewhere, or its settings are masked). See an application's effective configuration.")}>
        <span><Badge tone="muted" icon="info">{t("下发情况未知", "Delivery unknown")}</Badge></span>
      </Tooltip>
    );
  }
  if (delivery.state === "held") return <Badge tone="warn" icon="alert">{t("数据面未启用", "Not applied by the data plane")}</Badge>;
  return <Badge tone="good">{t("已下发到网关", "Applied on the gateways")}</Badge>;
}

export function RateRules({ policy, editable, delivery, onSaved, onConflict }: { policy: WAFPolicy; editable: boolean; delivery: RateDelivery | undefined; onSaved: (p: WAFPolicy) => void; onConflict: () => void }) {
  const { t } = useLang();
  const { info } = useApp();
  const rules = policy.spec.behavior?.rate ?? [];
  const [editing, setEditing] = useState<BehaviorRate | "new" | null>(null);
  const w = usePolicyWrite(policy, onSaved);
  const reason = readOnlyText(info, t);
  const b = policy.spec.behavior;
  const lone = !b?.score && !b?.scan && !b?.enumeration && !b?.login;

  const remove = (r: BehaviorRate) => {
    if (lone && rules.length === 1 && b?.mode === "On") {
      Message.warning(t("这是开着的行为层里唯一的一项。要停用，请在「编辑」里关闭行为检测。", "This is the only item of a layer that is on. To stop it, switch behaviour detection off under Edit."));
      return;
    }
    w.save(specWithRules(policy, rules.filter((x) => x !== r), false));
  };

  const guard = (node: ReactElement, extra?: string) => (editable && !extra ? node : <Tooltip content={extra ?? reason}><span>{node}</span></Tooltip>);
  const full = rules.length >= MAX_RATE_RULES;
  const columns: ColumnProps<BehaviorRate>[] = [
    { title: t("规则", "Rule"), render: (_, r) => <div className="cc-two"><span className="mono">{r.name}</span><small>{perText(r.per, t)}</small></div> },
    {
      title: t("路径", "Path"),
      render: (_, r) => (
        <span className="cc-rpath">
          <code>{r.path}</code>
          <span className={`cc-match${r.pathMatch === "Exact" ? " exact" : ""}`}>{r.pathMatch === "Exact" ? t("精确", "Exact") : t("前缀", "Prefix")}</span>
          {r.pathMatch === "Exact" && loginLike(r.path) && <Tooltip content={t("精确匹配挡不住 /login.php/x、/login.json 这类写法，登录一类建议用前缀", "Exact misses /login.php/x, /login.json and the like; use Prefix for login-like paths")}><span className="cc-rwarn"><I name="alert" /></span></Tooltip>}
        </span>
      ),
    },
    { title: t("方法", "Methods"), render: (_, r) => (r.methods?.length ? <span className="mono">{r.methods.join(", ")}</span> : <span className="faint">{t("全部", "All")}</span>) },
    {
      title: t("频率", "Rate"),
      render: (_, r) => (
        <Tooltip content={t(`超过 ${r.threshold.toLocaleString()} 次才处置；约每秒 ${(r.threshold / r.windowSeconds).toFixed(r.threshold / r.windowSeconds < 10 ? 1 : 0)} 次`, `Acted on above ${r.threshold.toLocaleString()}; about ${(r.threshold / r.windowSeconds).toFixed(r.threshold / r.windowSeconds < 10 ? 1 : 0)} a second`)}>
          <span className="num cc-rate-n">{t(`${r.threshold.toLocaleString()} 次 / ${r.windowSeconds} 秒`, `${r.threshold.toLocaleString()} / ${r.windowSeconds} s`)}</span>
        </Tooltip>
      ),
    },
    { title: t("超过后", "Then"), render: (_, r) => <Badge tone={ACTION_TONE[r.action] ?? "muted"} icon={ACTION_ICON[r.action] ?? null}>{rateActionText(r, t)}</Badge> },
    {
      title: "",
      align: "right",
      render: (_, r) => (
        <span className="cc-rowact">
          {guard(<Button size="mini" type="text" disabled={!editable} icon={<I name="sliders" />} onClick={() => setEditing(r)}>{t("编辑", "Edit")}</Button>)}
          {guard(<Button size="mini" type="text" status="danger" disabled={!editable || w.busy} icon={<I name="x" />} onClick={() => remove(r)}>{t("删除", "Delete")}</Button>)}
        </span>
      ),
    },
  ];

  return (
    <div className="cc-rate">
      <div className="cc-rate-h">
        <span className="sec-t"><I name="pulse" />{t("频率规则", "Rate rules")}<span className="faint num">{rules.length} / {MAX_RATE_RULES}</span></span>
        {rules.length > 0 && <DeliveryBadge delivery={delivery} />}
        <span className="grow" />
        {guard(
          <Button size="small" type="primary" disabled={!editable || full} icon={<I name="plus" />} onClick={() => setEditing("new")}>{t("添加规则", "Add rule")}</Button>,
          full ? t(`每条路由最多 ${MAX_RATE_RULES} 条`, `At most ${MAX_RATE_RULES} per route`) : undefined,
        )}
      </div>
      {rules.length === 0 ? (
        <div className="cc-rate-empty">
          <Empty kind="quiet">{t("还没有频率规则。频率规则按来源计所有请求（干净的也算），挡高频访问（CC）：例如同一地址 10 秒内对 /api/ 超过 300 次就限流。", "No rate rules yet. They count every request of a source, clean ones too, against high-rate access (CC): for example, limit one address sending more than 300 requests to /api/ in 10 seconds.")}</Empty>
        </div>
      ) : (
        <Table rowKey="name" columns={columns} data={rules} pagination={false} border={false} size="small" className="cc-rate-t" />
      )}
      {w.error && <ErrorBox error={w.error} />}
      {w.error?.status === 409 && <Button size="small" onClick={onConflict}>{t("重新读取", "Reload")}</Button>}
      {w.modal}
      {editing && (
        <RateRuleDrawer
          policy={policy}
          rule={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(p) => { setEditing(null); onSaved(p); }}
          onConflict={onConflict}
        />
      )}
    </div>
  );
}

function RateRuleDrawer({ policy, rule, onClose, onSaved, onConflict }: { policy: WAFPolicy; rule: BehaviorRate | null; onClose: () => void; onSaved: (p: WAFPolicy) => void; onConflict: () => void }) {
  const { t } = useLang();
  const { info } = useApp();
  const w = usePolicyWrite(policy, onSaved);
  const others = (policy.spec.behavior?.rate ?? []).filter((r) => r !== rule);
  const [r, setR] = useState<BehaviorRate>(() => rule ? structuredClone(rule) : { name: "", path: "/api/", threshold: 300, windowSeconds: 10, action: "Limit" });
  const mode = policy.spec.behavior?.mode;
  const [switchOn, setSwitchOn] = useState(mode !== "Off");
  const set = <K extends keyof BehaviorRate,>(k: K, v: BehaviorRate[K] | undefined) => setR((x) => withField(x, k, v));
  const offered = rateActionsOffered(policy.spec.targetRef, info.routeActions, rule?.action);
  const sourceWide = r.action === "Ban" || r.action === "Challenge";
  const limited = policy.spec.targetRef.kind !== "Gateway" && !info.routeActions;

  const list = rule ? (policy.spec.behavior?.rate ?? []).map((x) => (x === rule ? r : x)) : [...others, r];
  const nextSpec = specWithRules(policy, list, switchOn);
  // This rule first, then everything else the block holds: the server refuses the whole policy.
  const problems = [...new Set([...rateRuleProblems(r, t), ...behaviorProblems(nextSpec.behavior ?? {}, t)])];

  return (
    <Drawer
      width={600}
      title={<>{rule ? t("编辑频率规则", "Edit rate rule") : t("添加频率规则", "Add rate rule")} · <span className="mono">{policy.metadata.name}</span></>}
      onClose={onClose}
      footer={
        <div className="cc-foot">
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" loading={w.busy} disabled={!info.writable || problems.length > 0} onClick={() => w.save(nextSpec)}>{t("保存", "Save")}</Button>
        </div>
      }
    >
      {mode === undefined && (
        <Alert type="warning" content={t("这条策略还没有自己的行为层设置。保存会新建一块并开启行为检测，它整块替换上层策略（如网关策略）的阈值、频率规则与豁免，不按名字合并。", "This policy has no behaviour settings of its own. Saving creates a block with behaviour detection on, which replaces the less specific policy's thresholds, rate rules and exemptions whole, never merged by name.")} />
      )}
      {mode === "Off" && (
        <Checkbox checked={switchOn} onChange={setSwitchOn}>{t("同时开启行为检测（关着时规则只保存、不计数）", "Also switch behaviour detection on (while off, rules are kept but not counted)")}</Checkbox>
      )}
      {policy.spec.mode === "Observe" && <Alert type="info" content={t("策略处于观测模式：超过阈值只记录，并在事件里写明拦截会怎么做（429、403 或验证）。", "The policy observes: going over only records, and the event says what blocking would do (429, 403 or a challenge).")} />}

      <label className="cc-f"><span>{t("名称", "Name")}</span>
        <Input size="small" value={r.name} maxLength={63} placeholder="api-burst" onChange={(v) => set("name", v)} />
        <span className="faint cc-help">{rule && r.name !== rule.name
          ? t("改名等于删掉旧规则、加一条新规则：计数从零开始，保存时按放宽确认。", "A new name is the old rule removed and a new one added: counts start from zero, and the save is confirmed as relaxing.")
          : t("小写字母、数字与 -，最多 63 个，策略内不重复。", "Lower-case letters, digits and -, at most 63, unique in the policy.")}</span>
      </label>

      <div className="cc-grid2">
        <label className="cc-f"><span>{t("路径匹配", "Path match")}</span>
          <Radio.Group type="button" size="small" value={r.pathMatch ?? "Prefix"} onChange={(v: "Prefix" | "Exact") => set("pathMatch", v === "Exact" ? "Exact" : rule?.pathMatch ? "Prefix" : undefined)}
            options={[{ label: t("前缀", "Prefix"), value: "Prefix" }, { label: t("精确", "Exact"), value: "Exact" }]} />
        </label>
        <label className="cc-f"><span>{t("路径", "Path")}</span>
          <Input size="small" value={r.path} maxLength={1024} placeholder="/api/" className="mono" onChange={(v) => set("path", v)} />
        </label>
      </div>
      <div className="cc-hints">
        <p className="faint cc-help">{t("与去掉查询串、规范化之后的路径比较（解一次百分号编码、合并 /、去 ;参数、解析 . 与 ..），不分大小写。规则路径要直接写成规范形式。", "Compared with the path without its query, normalised (percent-decoded once, runs of / merged, ;parameters dropped, . and .. resolved), ignoring case. Write the rule's path in that form.")}</p>
        {(r.pathMatch ?? "Prefix") === "Prefix" && r.path.length > 1 && !r.path.endsWith("/") && (
          <p className="faint cc-help"><I name="info" />{t(`前缀按字节比较：${r.path} 也会命中 ${r.path}v2；要按段匹配写成 ${r.path}/`, `Prefixes compare bytes: ${r.path} also matches ${r.path}v2; write ${r.path}/ to match by segment`)}</p>
        )}
        {r.pathMatch === "Exact" && (
          <Alert type={loginLike(r.path) ? "warning" : "info"} content={t("精确匹配挡不住后端当作同一资源的其它写法：/login.php/x、/login%20、/login.、/login.json 与二次编码。登录一类的规则建议用前缀（如前缀 /login），精确只用于后端确实只认这一种写法的路径。", "Exact does not hold against other spellings a backend takes for the same resource: /login.php/x, /login%20, /login., /login.json and double encodings. For login-like rules use Prefix (Prefix /login, say); Exact only for paths the backend serves under that one spelling.")} />
        )}
      </div>

      <label className="cc-f"><span>{t("方法", "Methods")}</span>
        <Select size="small" mode="multiple" allowCreate allowClear placeholder={t("不选即全部方法", "None chosen is every method")} value={r.methods ?? []}
          options={METHOD_OPTIONS} onChange={(v: string[]) => { const m = [...new Set(v.map((x) => x.trim().toUpperCase()).filter((x) => x !== ""))].slice(0, MAX_RATE_METHODS + 1); set("methods", m.length ? m : undefined); }} />
        <span className="faint cc-help">{t(`最多 ${MAX_RATE_METHODS} 个，与请求比较时不分大小写。`, `At most ${MAX_RATE_METHODS}, compared with the request's ignoring case.`)}</span>
      </label>

      <div className="cc-grid2">
        <label className="cc-f"><span>{t("阈值（窗口内允许的次数）", "Threshold (allowed per window)")}</span>
          <InputNumber size="small" min={1} max={MAX_RATE_THRESHOLD} precision={0} value={r.threshold} onChange={(n) => set("threshold", Number.isFinite(n) ? n : 0)} />
        </label>
        <label className="cc-f"><span>{t("窗口（秒）", "Window (seconds)")}</span>
          <InputNumber size="small" min={1} max={MAX_RATE_WINDOW} precision={0} value={r.windowSeconds} suffix={r.windowSeconds >= 60 ? `= ${duration(r.windowSeconds, t)}` : undefined} onChange={(n) => set("windowSeconds", Number.isFinite(n) ? n : 0)} />
        </label>
      </div>

      <label className="cc-f"><span>{t("来源", "Source")}</span>
        <Radio.Group type="button" size="small" value={r.per ?? "Address"} onChange={(v: "Address" | "Network") => set("per", v === "Network" ? "Network" : rule?.per ? "Address" : undefined)}
          options={[{ label: t("按地址", "Per address"), value: "Address" }, { label: t("按网段", "Per network"), value: "Network" }]} />
        <span className="faint cc-help">{perHint(r.per, t)}</span>
      </label>

      <label className="cc-f"><span>{t("超过后", "Then")}</span>
        <Radio.Group type="button" size="small" value={r.action}
          onChange={(a: RateAction) => setR((x) => (a === "Ban" ? { ...x, action: a, banSeconds: x.banSeconds ?? 600 } : withField({ ...x, action: a }, "banSeconds", undefined)))}
          options={offered.map((a) => ({ label: { Record: t("只记录", "Record"), Limit: t("限流 429", "Limit (429)"), Challenge: t("人机验证", "Challenge"), Ban: t("封禁", "Ban") }[a], value: a }))} />
        <span className="faint cc-help">{{
          Record: t("只出信号和事件，不影响请求。新规则建议先用它看一段时间。", "Signals and events only; requests are not touched. Start new rules here for a while."),
          Limit: t("回 429（带 Retry-After），只限这条规则的请求，计数回落就恢复，不进封禁表。", "Answers 429 (with Retry-After) on this rule's requests only, until the count falls; never enters the ban list."),
          Challenge: t("要求人机验证。拿到令牌后有效期内（默认 30 分钟）不再因这条规则受阻；要硬上限用限流或封禁。", "Asks for a human check. With a valid pass (30 minutes by default) the rule no longer holds the source back; for a hard limit use Limit or Ban."),
          Ban: t("封禁一段时间，对整个网关的所有路由生效。", "Bans for a while, on every route of the gateway."),
        }[r.action]}</span>
      </label>
      {limited && <p className="faint cc-help"><I name="info" />{t("这条策略作用在命名空间或应用上：封禁与人机验证对整个网关生效，只给网关层的策略用（平台可在安装时放开）；限流只影响本路由，可以用。", "This policy targets a namespace or an application: bans and challenges hold on the whole gateway and are for Gateway policies (the platform can allow them at install); Limit holds on this route only and is allowed.")}</p>}
      {r.action === "Ban" && (
        <label className="cc-f"><span>{t("封禁时长（秒）", "Ban (seconds)")}</span>
          <InputNumber size="small" min={1} max={MAX_RATE_BAN} precision={0} value={r.banSeconds} suffix={r.banSeconds ? `= ${duration(r.banSeconds, t)}` : undefined} onChange={(n) => set("banSeconds", Number.isFinite(n) ? n : undefined)} />
        </label>
      )}
      {sourceWide && (r.per ?? "Address") === "Address" && <Alert type="warning" content={t("封禁与验证按网段生效（IPv4 /24、IPv6 /48），不是单个地址", "Bans and challenges hold for the network (IPv4 /24, IPv6 /48), not the single address")} />}
      {sourceWide && !limited && <Alert type="warning" content={t("封禁与人机验证对一个来源在整个网关的所有路由上生效，包括别的命名空间的路由。保存会在审计里标为「影响其他路由」。", "Bans and challenges hold for a source on every route of the gateway, other namespaces' included. The save is marked in the audit as affecting other routes.")} />}

      <div className="cc-preview"><I name="pulse" /><span>{rateSentence(r, t)}</span></div>
      {problems.length > 0 && <Alert type="error" content={<ul className="cc-list">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
      {w.error && <ErrorBox error={w.error} />}
      {w.error?.status === 409 && <Button size="small" onClick={onConflict}>{t("重新读取（放弃这里的修改）", "Reload (drops these edits)")}</Button>}
      {w.modal}
    </Drawer>
  );
}
