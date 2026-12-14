import { Alert, Button, Input, InputNumber, Message, Popconfirm, Radio, Select, Switch, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useMemo, useState } from "react";
import { hourLabels } from "../../components/chartOptions.ts";
import { RateArt } from "../../components/art/RateArt.tsx";
import { CountUp } from "../../components/CountUp.tsx";
import { EChart, tooltipBase, usePalette, type ChartOption } from "../../components/EChart.tsx";
import type { ApiError } from "../../api/backend.ts";
import type { AnyPolicy, BehaviorAction, BehaviorSpec, BehaviorThreshold, Page, SourceAction, WAFPolicy, WAFPolicySpec } from "../../api/types.ts";
import { I, type IconName } from "../../components/icons.tsx";
import { Async, Badge, Drawer, Empty, ErrorBox, Guide, NoApi, NotWired, PageHead, Panel, WiredEmpty, useDraft } from "../../components/ui.tsx";
import { asApiError, readOnlyText, useApp, useLoad, type Loaded } from "../../lib/app.tsx";
import { CopyButton, When } from "../attack/overview.tsx";
import { Cells, useTick } from "../stats/common.tsx";
import { Trend } from "../stats/widgets.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { wafWeakenings, withField, type Weakening } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { WeakenModal, targetText } from "../acl/shared.tsx";
import { MAX_BAN_SECONDS, MAX_SCAN, MAX_THRESHOLD, SIGNALS, behaviorProblems, describe, recordOnly, usesActions, duration, signalName, signalText, type SignalKey } from "./behavior.ts";
import "./cc.css";
import { SAMPLE_SCALE, sampleHourly } from "./sample.ts";
import { currentVersion } from "../../lib/write.ts";
import { rateDelivery, type RateDelivery } from "./rate.ts";
import { RateRules } from "./RateRules.tsx";

const ICON: Record<SignalKey, IconName> = { score: "shield", scan: "search", enumeration: "alert", login: "key" };

function ThresholdFields({ label, max, value, recordOnly = false, onChange }: { label: string; max: number; value: BehaviorThreshold | undefined; recordOnly?: boolean; onChange: (v: BehaviorThreshold | undefined) => void }) {
  const { t } = useLang();
  // A stronger action already stored stays selectable, so opening the editor never rewrites it.
  const offered = (a: BehaviorAction) => !recordOnly || a === "Record" || value?.action === a;
  return (
    <div className="cc-th">
      <label className="cc-th-h"><Switch size="small" checked={value !== undefined} onChange={(on) => onChange(on ? { threshold: 10, action: "Record" } : undefined)} />{label}</label>
      {value && (
        <div className="cc-th-b">
          <label className="cc-f"><span>{t("阈值", "Threshold")}</span>
            <InputNumber size="small" min={1} max={max} precision={0} value={value.threshold} onChange={(n) => onChange({ ...value, threshold: Number.isFinite(n) ? n : 0 })} />
          </label>
          <label className="cc-f"><span>{t("达到后", "Then")}</span>
            <Radio.Group type="button" size="small" value={value.action}
              onChange={(a: BehaviorAction) => onChange(a === "Ban" ? { threshold: value.threshold, action: a, banSeconds: value.banSeconds ?? 600 } : { threshold: value.threshold, action: a })}
              options={[{ label: t("只记录", "Record"), value: "Record" as BehaviorAction }, { label: t("人机验证", "Challenge"), value: "Challenge" as BehaviorAction }, { label: t("封禁", "Ban"), value: "Ban" as BehaviorAction }].filter((o) => offered(o.value))} />
          </label>
          {value.action === "Ban" && (
            <label className="cc-f"><span>{t("封禁时长（秒）", "Ban (seconds)")}</span>
              <InputNumber size="small" min={1} max={MAX_BAN_SECONDS} precision={0} value={value.banSeconds} suffix={value.banSeconds ? `= ${duration(value.banSeconds, t)}` : undefined} onChange={(n) => onChange({ ...value, banSeconds: Number.isFinite(n) ? n : undefined })} />
            </label>
          )}
        </div>
      )}
    </div>
  );
}

function BehaviorEditor({ policy, onClose, onSaved, onConflict }: { policy: WAFPolicy; onClose: () => void; onSaved: (p: WAFPolicy) => void; onConflict: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const [b, setB] = useState<BehaviorSpec>(structuredClone(policy.spec.behavior ?? {}));
  const [exempt, setExempt] = useState((policy.spec.behavior?.exempt ?? []).join("\n"));
  const [statuses, setStatuses] = useState((policy.spec.behavior?.login?.failureStatuses ?? [401, 403]).join(","));
  const [pending, setPending] = useState<Weakening[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const full: BehaviorSpec = useMemo(() => {
    const list = [...new Set(exempt.split("\n").map((s) => s.trim()).filter((s) => s !== ""))];
    let next = withField(b, "exempt", list.length ? list : undefined);
    if (next.login) next = { ...next, login: { ...next.login, failureStatuses: [...new Set(statuses.split(/[\s,]+/).filter((s) => s !== "").map(Number))] } };
    return next;
  }, [b, exempt, statuses]);
  const nextSpec: WAFPolicySpec = withField(policy.spec, "behavior", Object.keys(full).length ? full : undefined);
  const problems = behaviorProblems(full, t);
  const limited = recordOnly(policy.spec.targetRef, info.routeActions);
  const set = <K extends keyof BehaviorSpec,>(k: K, v: BehaviorSpec[K] | undefined) => setB(withField(b, k, v));

  const write = async () => {
    setBusy(true);
    setError(null);
    try {
      const saved = (await backend.replacePolicy("waf", policy.metadata.namespace, policy.metadata.name, await currentVersion(backend, "waf", policy.metadata.namespace, policy.metadata.name, policy.spec), nextSpec)) as WAFPolicy;
      Message.success(t("已保存，生效情况看应用详情", "Saved; see the application for what took effect"));
      onSaved(saved);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
      setPending(null);
    }
  };
  const save = () => {
    const w = wafWeakenings(policy.spec, nextSpec);
    if (w.length > 0) setPending(w);
    else void write();
  };

  return (
    <Drawer
      width={560}
      title={<>{t("行为阈值", "Behaviour thresholds")} · <span className="mono">{policy.metadata.name}</span></>}
      onClose={onClose}
      footer={
        <div className="cc-foot">
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" loading={busy} disabled={!info.writable || problems.length > 0} onClick={save}>{t("保存", "Save")}</Button>
        </div>
      }
    >
      <label className="cc-f"><span>{t("行为检测", "Behaviour detection")}</span>
        <Radio.Group type="button" size="small" value={b.mode ?? ""} onChange={(v: string) => set("mode", v === "On" || v === "Off" ? v : undefined)}
          options={[{ label: t("继承", "Inherit"), value: "" }, { label: t("关闭", "Off"), value: "Off" }, { label: t("开启", "On"), value: "On" }]} />
        <span className="faint cc-help">{t("策略处于观测模式时，动作只记录、不执行。每一项都要显式写阈值，没写的不计。", "While the policy observes, actions are only recorded. Each threshold is written out; one left out is not counted.")}</span>
      </label>
      {limited ? (
        <Alert type="info" className="cc-warn" content={t("这条策略作用在命名空间或应用上，阈值只能「只记录」（频率规则还可以限流）。封禁与人机验证按来源对整个网关的所有路由生效（包括别的命名空间），所以只有作用在网关上的策略能用；平台安装时可以放开，否则控制面会拒绝保存。", "This policy targets a namespace or an application, so its thresholds can only record (rate rules may also limit). Bans and challenges hold for a source on every route of the gateway, other namespaces' included, so only Gateway policies may use them; the platform can allow them at install time, otherwise the control plane refuses the save.")} />
      ) : usesActions(full) && (
        <Alert type="warning" className="cc-warn" content={t("封禁与人机验证对一个来源在整个网关的所有路由上生效，包括别的命名空间的路由。保存会在审计里标为「影响其他路由」。", "Bans and challenges hold for a source on every route of the gateway, other namespaces' included. The save is marked in the audit as affecting other routes.")} />
      )}
      <ThresholdFields label={signalName("score", t)} max={MAX_THRESHOLD} recordOnly={limited} value={b.score} onChange={(v) => set("score", v)} />
      <ThresholdFields label={`${signalName("scan", t)} ${t(`（最多 ${MAX_SCAN}）`, `(at most ${MAX_SCAN})`)}`} max={MAX_SCAN} recordOnly={limited} value={b.scan} onChange={(v) => set("scan", v)} />
      <div>
        <ThresholdFields label={signalName("enumeration", t)} max={MAX_THRESHOLD} recordOnly={limited} value={b.enumeration} onChange={(v) => set("enumeration", v)} />
        {b.enumeration && b.enumeration.action !== "Record" && (
          <Alert type="warning" className="cc-warn" content={t("枚举最容易误伤：它计这个来源收到的所有 404 / 403，公司出口或 NAT 后的大量用户会一起计数。建议先用「只记录」看一段时间。", "Enumeration misfires most: it counts every 404 / 403 the source receives, and many users behind one NAT count together. Record for a while first.")} />
        )}
      </div>
      <div className="cc-th">
        <ThresholdFields label={signalName("login", t)} max={MAX_THRESHOLD} recordOnly={limited} value={b.login}
          onChange={(v) => set("login", v ? { method: b.login?.method ?? "POST", path: b.login?.path ?? "/login", failureStatuses: b.login?.failureStatuses ?? [401, 403], ...v } : undefined)} />
        {b.login && (
          <div className="cc-th-b">
            <label className="cc-f"><span>{t("方法", "Method")}</span><Input size="small" value={b.login.method} maxLength={16} onChange={(v) => b.login && set("login", { ...b.login, method: v })} /></label>
            <label className="cc-f"><span>{t("登录路径", "Login path")}</span><Input size="small" value={b.login.path} maxLength={1024} onChange={(v) => b.login && set("login", { ...b.login, path: v })} /></label>
            <label className="cc-f"><span>{t("失败状态码", "Failure statuses")}</span><Input size="small" value={statuses} placeholder="401,403" onChange={setStatuses} /></label>
          </div>
        )}
      </div>
      <label className="cc-f"><span>{t("豁免地址", "Exempt addresses")}</span>
        <Input.TextArea rows={3} className="ta-grow" value={exempt} spellCheck={false} placeholder="198.51.100.0/24" onChange={setExempt} />
        <span className="faint cc-help">{t("每行一个地址或网段。豁免的来源不计数、不受动作约束，请求照常过规则与语义层。", "One address or prefix per line. Exempt sources are not counted or acted on; their requests still pass rules and the semantic layer.")}</span>
      </label>
      {problems.length > 0 && <Alert type="error" content={<ul className="cc-list">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
      {error && <ErrorBox error={error} />}
      {error?.status === 409 && <Button size="small" onClick={onConflict}>{t("重新读取（放弃这里的修改）", "Reload (drops these edits)")}</Button>}
      <WeakenModal items={pending} busy={busy} onOk={() => void write()} onCancel={() => setPending(null)} />
    </Drawer>
  );
}

function PolicyRules({ initial, editable, delivery, onConflict, onChanged }: { initial: WAFPolicy; editable: boolean; delivery: RateDelivery | undefined; onConflict: () => void; onChanged: () => void }) {
  const { t } = useLang();
  const { info } = useApp();
  const draft = useDraft();
  const [policy, setPolicy] = useState(initial);
  const [editing, setEditing] = useState(false);
  const b = policy.spec.behavior ?? {};
  const on = b.mode === "On";
  const observe = policy.spec.mode === "Observe";
  const reason = readOnlyText(info, t);
  return (
    <Panel
      title={<a href={href.policy("waf", policy.metadata.namespace, policy.metadata.name)}>{policy.metadata.name}</a>}
      sub={targetText(policy.spec.targetRef, t)}
      actions={
        <>
          {b.mode === undefined ? <Badge tone="muted">{t("行为检测：继承", "Behaviour: inherited")}</Badge> : on ? <Badge tone="good">{t("行为检测开启", "Behaviour on")}</Badge> : <Badge tone="muted">{t("行为检测关闭", "Behaviour off")}</Badge>}
          {observe && <Badge tone="warn">{t("观测模式：动作只记录", "Observing: actions recorded only")}</Badge>}
          {editable ? (
            <Button size="small" icon={<I name="sliders" />} onClick={() => setEditing(true)}>{t("编辑", "Edit")}</Button>
          ) : (
            <Tooltip content={reason}><span><Button size="small" disabled icon={<I name="sliders" />}>{t("编辑", "Edit")}</Button></span></Tooltip>
          )}
        </>
      }
    >
      <div className="tiles cc-tiles">
        {SIGNALS.map((k) => {
          const text = describe(k, b, t);
          return (
            <div key={k} className={`tile cc-tile${text ? "" : " off"}`}>
              <div className="hd"><span className="ic"><I name={ICON[k]} /></span>{signalName(k, t)}{text ? <Badge tone={on ? "good" : "muted"}>{t("已设置", "Set")}</Badge> : <Badge tone="muted">{t("未设置", "Not set")}</Badge>}</div>
              <p className="cc-text">{text ?? t("这一项不计数", "Not counted")}</p>
              {text && <TileTriggers k={k} policy={policy.metadata.name} sample={Boolean(draft)} threshold={b[k]?.threshold} />}
            </div>
          );
        })}
      </div>
      <RateRules policy={policy} editable={editable} delivery={delivery} onSaved={(p) => { setPolicy(p); onChanged(); }} onConflict={onConflict} />
      {(b.exempt ?? []).length > 0 && (
        <p className="faint cc-exempt">{t("豁免：", "Exempt: ")}<span className="mono">{(b.exempt ?? []).join(", ")}</span></p>
      )}
      {editing && (
        <BehaviorEditor policy={policy} onClose={() => setEditing(false)} onSaved={(p) => { setPolicy(p); setEditing(false); onChanged(); }} onConflict={onConflict} />
      )}
    </Panel>
  );
}

function Records() {
  const { namespace } = useApp();
  const { t } = useLang();
  const draft = useDraft();
  // null on a real control plane: no record API, so no invented sources or counts.
  const state = useLoad<SourceAction[] | null>(async () => (draft ? draft.sourceActions(namespace) : null), [draft, namespace]);
  const [active, setActive] = useState(true);
  const [q, setQ] = useState("");
  const [route, setRoute] = useState("");
  const [error, setError] = useState<string | null>(null);
  const noApi = t("未接入：控制面还没有解封接口", "Not wired: the control plane has no release API");
  const release = async (ids: string[]) => {
    if (!draft) return;
    setError(null);
    try {
      for (const id of ids) await draft.releaseSource(namespace, id);
      Message.success(t(`已解封 ${ids.length} 个来源`, `Released ${ids.length}`));
    } catch (e) {
      setError(asApiError(e).message);
    }
    state.reload();
  };
  const tick = useTick(1000);
  void tick;
  const columns: ColumnProps<SourceAction>[] = [
    { title: t("来源", "Source"), render: (_, a) => <div className="cc-two"><span className="cc-ip"><span className="mono">{a.client}</span><CopyButton text={a.client} label={t("复制地址", "Copy address")} /></span><small>{a.country}</small></div> },
    { title: t("应用", "Application"), render: (_, a) => a.route },
    { title: t("原因", "Why"), render: (_, a) => <div className="cc-two"><span>{signalText(a.signal, t)}</span><small>{t(`${a.windowSeconds} 秒内达到 ${a.observed}`, `reached ${a.observed} in ${a.windowSeconds} s`)}</small></div> },
    { title: t("处置", "Action"), render: (_, a) => (a.action === "ban" ? <Badge tone="bad" icon="ban">{t("封禁", "Ban")}</Badge> : <Badge tone="warn" icon="user">{t("人机验证", "Challenge")}</Badge>) },
    { title: t("期间拦截", "Refused"), align: "right", render: (_, a) => <span className="num">{a.hits.toLocaleString()}</span> },
    { title: t("触发时间", "Since"), render: (_, a) => <When iso={a.since} /> },
    { title: t("剩余", "Left"), width: 170, render: (_, a) => (a.active ? <Countdown since={a.since} until={a.until} /> : <span className="faint">{t("已解除", "Ended")}</span>) },
    {
      title: "", align: "right", render: (_, a) => a.active && (draft ? (
        <Popconfirm title={t(`解封 ${a.client}？`, `Release ${a.client}?`)} onOk={() => release([a.id])}><Button size="small">{t("解封", "Release")}</Button></Popconfirm>
      ) : (
        <Tooltip content={noApi}><span><Button size="small" disabled>{t("解封", "Release")}</Button></span></Tooltip>
      )),
    },
  ];
  return (
    <section className="panel">
      <header className="panel-h"><h3>{t("封禁与验证记录", "Bans and challenges")}</h3><span className="sub">{t("达到阈值的来源，到期自动解除", "Sources past a threshold; each ends on its own when it expires")}</span><div className="right"><NotWired /></div></header>
      {!draft && <div className="cc-noapi"><NoApi what={t("封禁与验证记录", "Ban and challenge records")} /></div>}
      <Async state={state}>
        {(rows) => {
          if (rows === null) return <WiredEmpty what={t("被封禁或要求验证的来源、原因、剩余时间，以及每小时触发次数", "Banned or challenged sources, why, time left, and triggers per hour")} missing={t("控制面还没有封禁与验证记录接口，也还不能解封", "The control plane has no ban and challenge record API, nor a release API, yet")} />;
          const routes = [...new Set(rows.map((r) => r.route))].sort();
          const shown = rows.filter((r) => (!active || r.active) && (!route || r.route === route) && (!q.trim() || r.client.includes(q.trim())));
          const live = rows.filter((r) => r.active);
          return (
            <>
              <TriggerChart rows={rows} />
              <div className="toolbar">
                <Radio.Group type="button" size="small" value={active ? "a" : "all"} onChange={(v: string) => setActive(v === "a")}
                  options={[{ label: `${t("生效中", "Active")} ${live.length}`, value: "a" }, { label: t("全部", "All"), value: "all" }]} />
                <Input allowClear size="small" style={{ width: 180 }} prefix={<I name="search" />} placeholder={t("源 IP", "Source IP")} value={q} onChange={setQ} />
                <Select size="small" style={{ width: 160 }} value={route} onChange={(v: string) => setRoute(v)} options={[{ label: t("全部应用", "All applications"), value: "" }, ...routes.map((r) => ({ label: r, value: r }))]} />
                <span className="grow" />
                {draft ? (
                  <Popconfirm title={t(`解封全部 ${live.length} 个生效中的来源？`, `Release all ${live.length} active sources?`)} disabled={live.length === 0} onOk={() => release(live.map((r) => r.id))}>
                    <Button size="small" status="danger" disabled={live.length === 0} icon={<I name="undo" />}>{t("解封全部", "Release all")}</Button>
                  </Popconfirm>
                ) : (
                  <Tooltip content={noApi}><span><Button size="small" status="danger" disabled icon={<I name="undo" />}>{t("解封全部", "Release all")}</Button></span></Tooltip>
                )}
              </div>
              {error && <Alert type="error" content={error} />}
              <Table rowKey="id" columns={columns} data={shown} pagination={shown.length > 20 ? { pageSize: 20 } : false} border={false} rowClassName={(r) => (r.active ? "cc-live" : "")}
                noDataElement={<Empty kind={active ? "quiet" : "records"}>{active ? t("现在没有生效中的封禁或验证。来源达到行为阈值后会出现在这里，切到「全部」看已解除的。", "Nothing is banned or challenged right now. Sources past a behaviour threshold show here; switch to All for ended ones.") : t("没有记录。开启行为检测并设好阈值后，被封禁或要求验证的来源会出现在这里。", "Nothing yet. Once behaviour detection is on with thresholds, banned or challenged sources show here.")}</Empty>} />
            </>
          );
        }}
      </Async>
    </section>
  );
}

// Route details carry the effective view, the only place that says whether the data plane
// takes rate rules; bounded so a namespace with many routes does not fan out without end.
const DELIVERY_ROUTES = 30;

function useDelivery(): Loaded<RateDelivery> {
  const { backend, namespace, info } = useApp();
  return useLoad(async () => {
    const list = await backend.listRoutes(namespace);
    const routes = await Promise.all(list.items.slice(0, DELIVERY_ROUTES).map((r) => backend.getRoute(namespace, r.metadata.name).catch(() => null)));
    return rateDelivery(routes.filter((r) => r !== null), info.behaviorRate);
  }, [backend, namespace, info.behaviorRate]);
}

function HeldBanner({ delivery }: { delivery: RateDelivery | undefined }) {
  const { t } = useLang();
  if (delivery?.state !== "held") return null;
  return (
    <Alert
      type="warning"
      className="cc-held"
      title={t("规则已保存，当前数据面未启用", "Rules are saved; the data plane does not apply them yet")}
      content={
        <div className="cc-held-b">
          <p>{t("这套安装没有向网关下发频率规则（安装项 controlplane.behavior.rate 关着，通常是还有不认这项配置的旧网关）。规则照常校验、保存，策略其余部分照常生效；网关都升级后由平台打开。", "This installation does not send rate rules to the gateways (controlplane.behavior.rate is off, usually while gateways that do not take them remain). Rules are still checked and kept, and the rest of each policy holds; the platform turns it on once the gateways are upgraded.")}</p>
          {delivery.notInEffect.length > 0 && (
            <p>
              {t("这些应用上行为层整体未生效：它们的策略只有频率规则，又整块顶掉了上层的阈值与封禁：", "On these applications the whole behaviour layer is not in effect: their policy holds rate rules only and replaces the thresholds and bans above it whole: ")}
              {delivery.notInEffect.map((r, i) => {
                const [ns, name] = r.split("/");
                return <span key={r}>{i > 0 && "、"}<a className="mono" href={href.app(ns ?? "", name ?? "")}>{name}</a></span>;
              })}
            </p>
          )}
        </div>
      }
    />
  );
}

export function RateLimit() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  const delivery = useDelivery();
  const editable = info.writable;
  return (
    <>
      <PageHead
        title={t("频率限制", "Rate limits")}
        sub={t("按来源跨请求累计异常与请求频率，超过后记录、限流、要求人机验证或封禁", "Count a source's anomalies and request rate across requests; past a limit, record, limit, challenge or ban")}
        actions={
          <Tooltip content={t("每个网关副本各自计数。N 个副本平均分流时，一个来源大约要 N 倍的量才会触发，封禁也只在看到它的副本上生效。频率规则按地址计时，攻击者还能在一个网段里换地址把计数摊开。共享存储在接口上预留，1.0 之后做。", "Each gateway replica counts on its own. With N replicas sharing load evenly, a source needs about N times as much to trip a threshold, and a ban holds on the replicas that saw it. Rate rules counted per address can also be spread by an attacker over the addresses of one network. A shared store is provided for and comes after 1.0.")}>
            <span className="cc-scope"><I name="server" />{t("计数方式：每副本本地", "Counting: per replica")}</span>
          </Tooltip>
        }
      />
      <Guide
        id="rate"
        title={t("「频率限制」", "Rate limits")}
        points={[
          t("按来源跨请求累计：攻击分、扫描、高频 404 / 403 与登录失败，在一个窗口内达到阈值就处置。", "Counted per source across requests: attack points, scanning, bursts of 404 / 403 and failed logins; past a threshold within one window, the source is acted on."),
          t("频率规则计所有请求（干净的也算）：同一来源在窗口内对某些路径超过次数，就限流（429）、验证或封禁，挡高频访问（CC）。", "Rate rules count every request, clean ones too: one source over a count on some paths within a window is limited (429), challenged or banned, against high-rate access (CC)."),
          t("处置：只记录、限流、要求人机验证、封禁一段时间；观测模式下一律只记录。", "Actions: record only, limit, ask for a human check, or ban for a while; while observing, everything is only recorded."),
          t("豁免地址不计数，适合办公出口与合作方回调。", "Exempt addresses are not counted, which suits office exits and partner callbacks."),
        ]}
        action={<Button type="primary" size="small" href={href.captcha}>{t("看人机验证", "See human checks")}</Button>}
        art={<RateArt />}
      />
      <RateKpis state={state} />
      <p className="faint cc-note">{t("行为阈值的来源按 IPv4 /24、IPv6 /48 计，窗口是网关全局设置（默认 60 秒）；频率规则按单个地址（IPv6 /64）或网段计，窗口每条自带。", "Behaviour thresholds count an IPv4 /24 or IPv6 /48, within a gateway-wide window (60 seconds by default); rate rules count one address (an IPv6 /64) or a network, each in its own window.")}</p>
      <HeldBanner delivery={delivery.data} />
      <Async state={state}>
        {(d) => d.items.length === 0 ? (
          <Panel><Empty>{t("这个命名空间没有 WAF 策略。行为阈值跟着 WAF 策略走。", "No WAF policies in this namespace. Behaviour thresholds belong to a WAF policy.")}</Empty></Panel>
        ) : (
          <div className="cc-policies">
            {(d.items as WAFPolicy[]).map((p) => <PolicyRules key={`${p.metadata.uid}-${p.metadata.resourceVersion}`} initial={p} editable={editable} delivery={delivery.data} onConflict={() => { state.reload(); delivery.reload(); }} onChanged={delivery.reload} />)}
          </div>
        )}
      </Async>
      <Records />
    </>
  );
}

function RateKpis({ state }: { state: Loaded<Page<AnyPolicy>> }) {
  const { t } = useLang();
  const { namespace } = useApp();
  const draft = useDraft();
  const actions = useLoad<SourceAction[] | null>(async () => (draft ? draft.sourceActions(namespace) : null), [draft, namespace]);
  const items = (state.data?.items ?? []) as WAFPolicy[];
  const on = items.filter((p) => p.spec.behavior?.mode === "On").length;
  const set = items.reduce((n, p) => n + SIGNALS.filter((k) => p.spec.behavior?.[k]).length, 0);
  const rules = items.reduce((n, p) => n + (p.spec.behavior?.rate?.length ?? 0), 0);
  const live = actions.data?.filter((a) => a.active);
  const dash = (why: string) => <Tooltip content={why}><span className="faint">—</span></Tooltip>;
  const noApi = t("控制面还没有封禁与验证记录的接口", "The control plane has no API for ban and challenge records");
  const triggers = SIGNALS.reduce((n, k) => n + sampleHourly(k, SAMPLE_SCALE[k] ?? 4).reduce((a, b) => a + b, 0), 0);
  return (
    <Cells items={[
      { icon: "pulse", label: t("行为检测开启", "Behaviour on"), value: state.data ? <CountUp value={on} /> : dash(t("读取中", "Loading")), unit: state.data ? t(` / ${items.length} 条策略`, ` of ${items.length} policies`) : undefined },
      { icon: "sliders", label: t("阈值 · 频率规则", "Thresholds · rate rules"), value: state.data ? <CountUp value={set} /> : dash(t("读取中", "Loading")), unit: state.data ? ` · ${rules}` : undefined },
      { icon: "ban", iconTone: "bad", label: t("生效中封禁", "Banned now"), value: live ? <CountUp value={live.filter((a) => a.action === "ban").length} /> : dash(noApi), notWired: true },
      { icon: "user", iconTone: "warn", label: t("生效中验证", "Challenged now"), value: live ? <CountUp value={live.filter((a) => a.action === "challenge").length} /> : dash(noApi), notWired: true },
      { icon: "alert", iconTone: "warn", label: t("近 24 小时触发", "Triggers, 24 h"), value: draft ? <CountUp value={triggers} /> : dash(noApi), notWired: true },
    ]} />
  );
}

// Triggers in the last day under a tile. Sample counts: shown only with the sample backend,
// as on a real control plane they would read as this policy's own.
function TileTriggers({ k, policy, sample, threshold }: { k: SignalKey; policy: string; sample: boolean; threshold: number | undefined }) {
  const { t } = useLang();
  const p = usePalette();
  const values = useMemo(() => sampleHourly(`${policy}/${k}`, SAMPLE_SCALE[k] ?? 4), [policy, k]);
  const option = useMemo<ChartOption>(() => ({
    grid: { left: 0, right: 0, top: 4, bottom: 0 },
    tooltip: { ...tooltipBase(p), trigger: "axis", axisPointer: { type: "none" } },
    xAxis: { type: "category", show: false, data: hourLabels(24) },
    yAxis: { type: "value", show: false },
    series: [{ type: "bar", name: t("触发", "Triggers"), data: values, barWidth: "60%", itemStyle: { color: p.series[0], borderRadius: [2, 2, 0, 0] } }],
  }), [p, values, t]);
  if (!sample) return <div className="cc-trig none"><span className="faint">{t("触发次数：未接入", "Triggers: not wired")}</span>{threshold !== undefined && <span className="faint">{t(`阈值 ${threshold}`, `threshold ${threshold}`)}</span>}</div>;
  const total = values.reduce((a, b) => a + b, 0);
  return (
    <div className="cc-trig">
      <div className="cc-trig-h"><span className="faint">{t("近 24 小时触发", "Triggers, 24 h")}</span><b className="num"><CountUp value={total} /></b><span className="cc-sample">{t("示例", "sample")}</span></div>
      <EChart option={option} height={40} label={t(`示例：${signalName(k, t)}每小时触发次数`, `Sample: ${signalName(k, t)} triggers per hour`)} />
    </div>
  );
}

function TriggerChart({ rows }: { rows: SourceAction[] }) {
  const { t } = useLang();
  const [now] = useState(() => Date.now());
  const step = 3_600_000;
  const times = Array.from({ length: 24 }, (_, i) => new Date(Math.floor(now / step) * step - (23 - i) * step).toISOString());
  const bans = SIGNALS.map((k) => sampleHourly(`ban/${k}`, (SAMPLE_SCALE[k] ?? 4) / 2));
  const sum = (xs: number[][]) => xs.reduce((a, b) => a.map((x, i) => x + (b[i] ?? 0)), new Array<number>(24).fill(0));
  const ban = sum(bans);
  const ch = sum(SIGNALS.map((k) => sampleHourly(`challenge/${k}`, (SAMPLE_SCALE[k] ?? 4) / 2)));
  return (
    <div className="cc-chart">
      <div className="cc-chart-h"><span className="sec-t">{t("每小时触发", "Triggers per hour")}<span className="faint">{t(`近 24 小时 · 当前列表 ${rows.length} 条`, `Last 24 hours · ${rows.length} in the list`)}</span></span></div>
      <Trend times={times} step={step} bars series={[{ name: t("封禁", "Ban"), values: ban, color: 0 }, { name: t("人机验证", "Challenge"), values: ch, color: 1 }]} height={170} label={t("示例：每小时封禁与人机验证触发次数", "Sample: bans and challenges triggered per hour")} />
    </div>
  );
}

// Time left on a ban, ticking, with a bar of how much of it has run.
function Countdown({ since, until }: { since: string; until: string }) {
  const { t } = useLang();
  const now = Date.now();
  const total = Math.max(1, Date.parse(until) - Date.parse(since));
  const left = Math.max(0, Date.parse(until) - now);
  const s = Math.ceil(left / 1000);
  const text = s >= 3600 ? `${Math.floor(s / 3600)}:${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}` : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  return (
    <Tooltip content={t(`到 ${new Date(until).toLocaleString()} 解除`, `Ends at ${new Date(until).toLocaleString()}`)}>
      <span className="cc-cd">
        <span className="health"><span className="dot bad" /><span className="num">{left > 0 ? text : t("即将解除", "ending")}</span></span>
        <span className="cc-cd-bar"><span style={{ width: `${(left / total) * 100}%` }} /></span>
      </span>
    </Tooltip>
  );
}
