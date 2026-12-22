import { blockedSince, type BlockCount } from "../../lib/blocks.ts";
import { Alert, Button, Input, Message, Radio, Table, Tooltip } from "@arco-design/web-react";
import type { EChartsType } from "echarts/core";
import { useEffect, useMemo, useRef, useState } from "react";
import type { AnyPolicy, DecisionEvent, EffectiveAccess, EffectiveRule, EffectiveWAF, Listener, Page, ReadOnlyPolicy, ReasonCount, Route, RouteBackendView, RouteFilterView, RoutePathView, TrafficPath, TrafficPathSort, WAFPolicy, WafEvent } from "../../api/types.ts";
import { EChart, usePalette } from "../../components/EChart.tsx";
import { areaLines, hourLabels, rings } from "../../components/chartOptions.ts";
import { I } from "../../components/icons.tsx";
import { App, asApiError, readOnlyText, useApp, useLoad, type Loaded } from "../../lib/app.tsx";
import { Async, Badge, ConditionBadge, Empty, NotEnabled, PageTabs, Panel, Strip, type Tone } from "../../components/ui.tsx";
import { compact, splitByConfig } from "../../lib/events.ts";
import { useLang } from "../../lib/i18n.tsx";
import { CATEGORIES, REASONS } from "../../lib/reasons.ts";
import { href, type TABS } from "../../lib/route.ts";
import { minuteIso, numbers, rangeFor, routeView, trafficOn } from "../../lib/traffic.ts";
import { Incomplete as TrafficIncomplete, TrafficOff } from "../stats/common.tsx";
import { ListenerState } from "../gateways/listener.tsx";
import { RouteEditor } from "./RouteEditor.tsx";
import { ReadOnlyPolicyCard, targetRefsOf } from "./readOnlyPolicy.tsx";
import { EventDrawer, Incomplete, ResultBadge, time } from "../attack/events.tsx";
import { RecentEvents } from "../attack/Attack.tsx";
import { HOUR, behaviourHits, classSlices, handFilter, hourly, matches, rankBy, takeFilter, today as todayOf, type EventFilter, type Loaded24 } from "./detailData.ts";
import { Kpi, ModuleRow, RankRows, ago } from "./detailParts.tsx";
import { authKindsText, bytesText, eventCategory, features, firstWaf, ownPolicies, routeAuth, routeState } from "./model.ts";
import { ModeBadge, ModeSwitch, ProtectionModal, StateBadge, writeBlock } from "./parts.tsx";
import "./apps.css";
import { dateTime } from "../../lib/time.ts";

type Tab = (typeof TABS)["app"][number];
type T = (zh: string, en: string) => string;
// The management API's page size cap; more than this in 24 hours makes the counts lower bounds.
const EVENT_LIMIT = 500;

interface Data {
  ns: string;
  name: string;
  since: string;
  now: number;
  events: Loaded<Loaded24 | null>;
  passes: Loaded<Page<ReasonCount> | null>;
  // Blocked over 24 hours, counted on the server (lib/blocks.ts).
  blocked24: Loaded<BlockCount | null>;
}

function catLabel(k: string, t: T): string {
  if (k === "_rest") return t("其他类别", "Other classes");
  const c = CATEGORIES[k];
  return c ? t(c.zh, c.en) : k === "other" ? t("未分类", "Unclassified") : k;
}

function reasonLabel(k: string, t: T): string {
  const r = REASONS[k];
  return r ? t(r.zh, r.en) : k;
}

function unjudged(p: Page<ReasonCount> | null | undefined): { total: number; rows: ReasonCount[] } | undefined {
  if (!p) return undefined;
  const rows = splitByConfig(p.items).review;
  return { total: rows.reduce((n, r) => n + r.passed, 0), rows };
}

function pct(n: number): string {
  return `${n.toFixed(n < 1 ? 2 : 1)}%`;
}

// A filtered look at this application's events lives on its own events tab.
function openEvents(d: Pick<Data, "ns" | "name">, filter: EventFilter) {
  handFilter(`${d.ns}/${d.name}`, filter);
  location.hash = href.app(d.ns, d.name, "events");
}

/* ---------------- Header ---------------- */

function Header({ route, policies, data, onChanged }: { route: Route; policies: Page<WAFPolicy> | undefined; data: Data; onChanged: () => void }) {
  const { t } = useLang();
  const { info, backend } = useApp();
  const { ns, name } = data;
  // Today's requests and blocks from the traffic statistics: both from the same summaries,
  // so the block rate divides like by like.
  const counting = trafficOn(info);
  const traffic = useLoad(async () => (counting ? numbers(await backend.trafficSummary(routeView(ns, name), { from: minuteIso(Date.parse(data.since)) })) : null),
    [backend, ns, name, counting, data.since]);
  const m = traffic.data ?? undefined;
  const noTraffic = !counting
    ? t("流量统计没有开启，数不出请求", "Traffic statistics are off, so requests are not counted")
    : traffic.error ? t(`读取流量失败：${traffic.error.message}`, `Reading traffic failed: ${traffic.error.message}`) : t("正在读取", "Reading");
  const today = data.events.data ? todayOf(data.events.data, data.since) : undefined;
  const pass = unjudged(data.passes.data);
  const gws = (route.attachments ?? []).map((a) => ({ ns: a.gateway?.namespace ?? ns, name: a.gateway?.name ?? "?" }));
  const noStore = t("没有事件存储，无法统计", "No event store to count from");
  const hosts = route.hostnames ?? [];
  const w = firstWaf(route)?.waf;
  return (
    <section className="panel ap-hero">
      <div className="ap-hero-top">
        <div className="ap-id">
          <div className="ap-id-ic"><I name="globe" /></div>
          <div className="ap-id-b">
            <div className="ap-id-t">
              <h1>{name}</h1>
              <StateBadge state={routeState(route)} />
              {w?.mode && <ModeBadge mode={w.mode} />}
            </div>
            <div className="ap-hosts">
              {hosts.length ? hosts.map((h) => <span className="ap-tag" key={h}>{h}</span>) : <span className="dim">{t("任意域名", "any host")}</span>}
            </div>
            <div className="ap-facts">
              <span><I name="route" />HTTPRoute <b className="mono">{ns}/{name}</b></span>
              <span><I name="server" />{gws.length ? gws.map((g, i) => <span key={`${g.ns}/${g.name}`}>{i > 0 && ", "}<a href={href.gateway(g.ns, g.name)}>{g.ns}/{g.name}</a></span>) : t("未挂接网关", "no Gateway")}</span>
              {w && <span><I name="layers" />{t(`严格度 ${w.level ?? "—"} · 语义 ${w.semantic ?? "—"}`, `Level ${w.level ?? "—"} · semantic ${w.semantic ?? "—"}`)}</span>}
            </div>
          </div>
        </div>
        <ModeSwitch route={route} policies={policies} onChanged={onChanged} />
      </div>
      <div className="ap-kpis">
        <Kpi icon="pulse" label={t("今日请求", "Requests today")} value={m?.requests} atLeast={m?.partial}
          missing={noTraffic} href={href.stats("traffic")}
          foot={m ? t("网关每分钟汇总，晚一两分钟", "From the gateways' minute summaries, a minute or two behind") : undefined} />
        <Kpi icon="shield" tone="bad" label={t("今日拦截", "Blocked today")} value={info.eventStore ? today?.blocked : undefined} atLeast={today?.partial}
          missing={noStore} href={href.app(ns, name, "events")}
          foot={today ? t(`另有 ${today.flagged.toLocaleString()} 次本来会拦`, `${today.flagged.toLocaleString()} more would have been blocked`) : undefined} />
        <Kpi icon="gauge" label={t("拦截率", "Block rate")} value={m && m.requests ? (m.blocked / m.requests) * 100 : undefined} format={pct}
          missing={m ? t("今日还没有请求", "No requests today yet") : noTraffic}
          foot={m ? t("今日拦截 ÷ 今日请求，都来自流量统计", "Blocked ÷ requests today, both from traffic statistics") : undefined} />
        <Kpi icon="users" tone="warn" label={t("攻击 IP", "Attacking IPs")} value={info.eventStore ? today?.clients : undefined} atLeast={today?.partial}
          missing={noStore} foot={t("今日拦截或本来会拦的来源", "sources blocked or flagged today")} />
        <Kpi icon="inbox" tone="warn" label={t("判断不了放行", "Passed unjudged")} value={info.eventStore ? pass?.total : undefined}
          missing={noStore} href={href.attack("passes")}
          foot={pass && pass.rows[0] ? `${reasonLabel(pass.rows[0].reason, t)} ${pass.rows[0].passed}` : pass ? t("今日没有", "none today") : undefined} />
      </div>
    </section>
  );
}

/* ---------------- Effective configuration ---------------- */

const STATE_TONE: Record<NonNullable<EffectiveRule["state"]>, Tone> = { applied: "good", degraded: "warn", unavailable: "bad", uninspected: "muted" };

type Row = [key: string, label: string, value: string | undefined];

function wafGroups(waf: EffectiveWAF, t: T): { title: string; rows: Row[] }[] {
  const def = waf.context?.definition;
  const groups: { title: string; rows: Row[] }[] = [
    {
      title: t("检测", "Detection"),
      rows: [
        ["mode", t("防护模式", "Mode"), waf.mode],
        ["level", t("严格度", "Level"), waf.level],
        ["semantic", t("语义层", "Semantic"), waf.semantic],
        ["context", t("上下文层", "Context"), waf.context?.mode],
        ["contextDefinition", t("接口定义", "API definition"), def === "masked" ? t("已遮蔽", "masked") : def && `${def.configMap}/${def.key}`],
        ["behavior", t("行为层", "Behaviour"), waf.behavior?.notInEffect ? t("Off（只有频率规则，数据面未启用）", "Off (rate rules only, not taken by the data plane)") : waf.behavior?.mode],
        // origins key the whole block, so the rate row reads the behaviour's origin.
        ["behavior.rate", t("频率规则", "Rate rules"), waf.behavior?.rate?.length ? `${waf.behavior.rate.length} · ${waf.behavior.rateApplied ? t("已下发", "applied") : t("已保存，数据面未启用", "saved, not applied by the data plane")}` : undefined],
      ],
    },
    {
      title: t("出错与上限", "Failures and limits"),
      rows: [
        ["onEngineError", t("引擎出错时", "On engine error"), waf.onEngineError],
        ["overInspectLimit", t("超过检查上限时", "Over inspection limit"), waf.overInspectLimit],
        ["unparsedBody", t("格式无法解析时", "Unparsed body"), waf.unparsedBody],
        ["inspectBodyBytes", t("检查上限", "Inspection limit"), waf.inspectBodyBytes === undefined ? undefined : bytesText(waf.inspectBodyBytes)],
        ["maxBodyBytes", t("请求体硬上限", "Max body"), waf.maxBodyBytes === undefined ? undefined : waf.maxBodyBytes === 0 ? t("不限", "None") : bytesText(waf.maxBodyBytes)],
      ],
    },
    {
      title: t("排除", "Exclusions"),
      rows: [
        ["excludedRules", t("排除的规则", "Excluded rules"), waf.excludedRules?.join(", ")],
        ["excludedTargets", t("按参数排除", "Excluded by parameter"), waf.excludedTargets?.map((x) => `${x.rule} ${x.target}`).join(", ")],
        ["excludedSemantic", t("语义排除", "Semantic exclusions"), waf.excludedSemantic?.map((x) => `${x.kind} ${x.target}`).join(", ")],
      ],
    },
  ];
  return groups.map((g) => ({ ...g, rows: g.rows.filter(([, , v]) => v !== undefined && v !== "") })).filter((g) => g.rows.length > 0);
}

function accessText(a: EffectiveAccess, t: T): string {
  return {
    unset: t("未限制", "Not restricted"),
    nobody: t("全部拒绝（空名单）", "Nobody (empty list)"),
    listed: (a.allowEntries ?? []).join(", "),
    masked: t("已被你读不到的策略限制", "Restricted by a policy you may not read"),
  }[a.allow];
}

function RuleBlock({ rule, own }: { rule: EffectiveRule; own: string | undefined }) {
  const { t } = useLang();
  const origins = rule.origins ?? {};
  const relaxed = new Map((rule.relaxations ?? []).filter((x) => x.field).map((x) => [x.field as string, x]));
  const groups = rule.waf ? wafGroups(rule.waf, t) : [];
  return (
    <div className="ap-rule">
      <div className="hd">
        <code>{rule.name ?? "—"}</code>
        {rule.state && <Badge tone={STATE_TONE[rule.state]}>{rule.state === "applied" ? t("已生效", "Applied") : rule.state === "degraded" ? t("已降级", "Degraded") : rule.state === "uninspected" ? t("不检查", "Uninspected") : t("不可用", "Unavailable")}</Badge>}
        {relaxed.size > 0 && <Badge tone="warn" icon="alert">{t(`${relaxed.size} 项比上层更松`, `${relaxed.size} looser than above`)}</Badge>}
      </div>
      {(rule.reasons ?? []).length > 0 && <ul className="ap-list dim">{rule.reasons?.map((r) => <li key={r}>{r}</li>)}</ul>}
      <div className="ap-cfg">
        {groups.map((g) => (
          <div className="grp" key={g.title}>
            <div className="gt">{g.title}</div>
            {g.rows.map(([k, label, v]) => {
              const o = origins[k] ?? origins[k.split(".")[0] ?? k];
              const r = relaxed.get(k);
              return (
                <div key={k} className={`kvr${r ? " relaxed" : ""}`}>
                  <span className="k">{r && <I name="alert" />}{label}</span>
                  <span className="v mono">{v}</span>
                  <Tooltip content={o ? (o === own ? t("由这个应用自己的策略设置", "Set by this application's own policy") : t("继承自上层对象", "Inherited from an object above")) : t("没有策略设置，使用默认值", "No policy sets it; the default applies")}>
                    <span className={`ap-origin${o ? (o === own ? " own" : " up") : ""}`}>{o ?? t("默认", "default")}</span>
                  </Tooltip>
                  {r && <span className="why">{t(`比 ${r.against ?? "上层"} 更松：${r.from ?? "?"} → ${r.to ?? "?"}。这一项放宽了上层的设置，可能放过上层会拦的请求。`, `Looser than ${r.against ?? "a layer above"}: ${r.from ?? "?"} → ${r.to ?? "?"}. It relaxes the layer above and may let through what that layer blocks.`)}</span>}
                </div>
              );
            })}
          </div>
        ))}
        {rule.access && (
          <div className="grp">
            <div className="gt">{t("访问名单", "Access lists")}</div>
            <div className="kvr"><span className="k">{t("放行名单", "Allow")}</span><span className="v mono">{accessText(rule.access, t)}</span><span /></div>
            <div className="kvr"><span className="k">{t("拒绝名单", "Deny")}</span><span className="v mono">{(rule.access.deny ?? []).join(", ") || "—"}{rule.access.deniedElsewhere && <span className="dim"> {t("（另有拒绝，来自你读不到的策略）", "(more, from a policy you may not read)")}</span>}</span><span /></div>
          </div>
        )}
      </div>
      {rule.waf?.excludedElsewhere && <p className="dim">{t("另有排除，来自你读不到的策略。", "Further exclusions come from a policy you may not read.")}</p>}
      {[...(rule.relaxations ?? [])].filter((x) => !x.field || !groups.some((g) => g.rows.some(([k]) => k === x.field))).map((x) => (
        <Alert key={`${x.field}-${x.against}`} type="warning" content={<span className="mono">{x.field}: {x.from} → {x.to} ({x.against})</span>} />
      ))}
    </div>
  );
}

function Effective({ route, own }: { route: Route; own: WAFPolicy | undefined }) {
  const { t } = useLang();
  const ns = route.metadata.namespace;
  const ownName = own ? `${ns}/${own.metadata.name}` : undefined;
  return (
    <Panel title={t("生效配置", "Effective configuration")} sub={t("只读；每项右侧是设置它的对象，橙色是比上层更松的项", "Read-only; each value names the object that set it; orange is looser than a layer above")}
      actions={<Button size="small" icon={<I name="sliders" />} href={own ? href.policy("waf", ns, own.metadata.name) : href.policyNew("waf", ns)}>{t("高级编辑", "Full editor")}</Button>}>
      <div className="ap-eff">
        <div className="ap-legend">
          <span><i className="ap-origin own">{t("本应用", "this app")}</i>{t("自己的策略", "own policy")}</span>
          <span><i className="ap-origin up">{t("上层", "above")}</i>{t("继承", "inherited")}</span>
          <span><i className="ap-origin">{t("默认", "default")}</i>{t("没人设置", "nobody set it")}</span>
          <span className="pol">{own ? <><a href={href.policy("waf", ns, own.metadata.name)}>WAFPolicy {ownName}</a> <span className="badge outline">{t("版本", "version")} {own.metadata.resourceVersion ?? "?"}</span></> : <span className="dim">{t("没有自己的策略，全部继承", "No policy of its own; all inherited")}</span>}</span>
        </div>
        {route.notAcceptedByProxies === "refused" && <Alert type="warning" content={t("代理拒绝了这条路由的配置，当前生效的不是下面这份。", "Proxies refused this route's configuration: what is in force is not what follows.")} />}
        {(route.notAcceptedByProxies === "unconfirmed" || route.notAcceptedByProxies === "unknown") && <Alert type="info" content={t("还不能确认代理是否接受了这份配置。", "Whether proxies accepted this configuration is not confirmed.")} />}
        {(route.attachments ?? []).length === 0 && <Empty>{t("没有挂接到网关。", "Not attached to a Gateway.")}</Empty>}
        {(route.attachments ?? []).map((a) => (
          <div key={`${a.gateway?.namespace}/${a.gateway?.name}`}>
            <div className="ap-gw">
              <I name="server" />{t("网关", "Gateway")} {a.gateway?.namespace}/{a.gateway?.name}
              {a.accepted === false && <Badge tone="bad">{t("未被接受", "Not accepted")}</Badge>}
              {a.message && <span className="dim" style={{ fontWeight: 400 }}>{a.message}</span>}
            </div>
            {a.served ? (a.rules ?? []).map((r) => <RuleBlock key={r.name} rule={r} own={ownName} />) : (
              <Alert type="info" content={t("本副本还没有这个网关的配置，规则状态未知（不代表没有问题）。", "This replica has no configuration for the Gateway yet, so rule state is unknown (not the same as no problems).")} />
            )}
          </div>
        ))}
      </div>
    </Panel>
  );
}

/* ---------------- Overview ---------------- */

function Trend({ data }: { data: Data }) {
  const { t } = useLang();
  const p = usePalette();
  const { info } = useApp();
  if (!info.eventStore) return <NotEnabled what={t("24 小时攻击趋势", "24-hour attack trend")} />;
  return (
    <Panel title={t("24 小时攻击", "Attacks, last 24 hours")} sub={t("按小时：拦截与本来会拦", "Per hour: blocked and would-block")}
      actions={<a className="dim" href={href.stats("security")}>{t("安全态势", "Security")} <I name="chev" /></a>}>
      <Async state={data.events}>
        {(d) => {
          const h = hourly(d?.events ?? [], data.now);
          const total = h.blocked.reduce((a, b) => a + b, 0) + h.flagged.reduce((a, b) => a + b, 0);
          return (
            <>
              <Incomplete reasons={d?.incomplete} />
              <EChart height={230} label={t("本应用 24 小时每小时的拦截与本来会拦", "This application's blocked and would-block per hour, 24 hours")}
                option={areaLines(p, hourLabels(24, data.now), [
                  { name: t("拦截", "Blocked"), values: h.blocked, color: 1 },
                  { name: t("本来会拦", "Would block"), values: h.flagged, color: 3 },
                ], { bars: true, stack: true })} />
              {total === 0 && <p className="faint ap-empty">{t("24 小时内没有攻击。", "No attacks in 24 hours.")}</p>}
              {d?.partial && <p className="faint ap-note">{t(`只统计了最近 ${EVENT_LIMIT} 条事件，更早的小时偏少。`, `Counted from the latest ${EVENT_LIMIT} events; earlier hours read low.`)}</p>}
            </>
          );
        }}
      </Async>
    </Panel>
  );
}

// Requests have their own chart: on one axis with blocks the attacks would flatten to nothing.
function Requests({ data }: { data: Data }) {
  const { t } = useLang();
  const p = usePalette();
  const { backend, info } = useApp();
  const counting = trafficOn(info);
  const series = useLoad(async () => (counting ? backend.trafficSeries(routeView(data.ns, data.name), rangeFor(24, data.now), "hour", ["requests"]) : null),
    [backend, data.ns, data.name, counting, data.now]);
  // Without an event store the attack panels already say so; traffic needs it too.
  if (!counting) return info.eventStore ? <TrafficOff /> : null;
  return (
    <Panel title={t("24 小时请求", "Requests, last 24 hours")} sub={t("按小时，来自网关每分钟的汇总", "Per hour, from the gateways' minute summaries")}
      actions={<a className="dim" href={href.stats("traffic")}>{t("流量分析", "Traffic")} <I name="chev" /></a>}>
      <Async state={series}>
        {(s) => s && (
          <>
            <TrafficIncomplete codes={s.incomplete} />
            <EChart height={170} label={t("本应用 24 小时每小时请求数", "This application's requests per hour, 24 hours")}
              option={areaLines(p, s.times.map((x) => `${String(new Date(x).getHours()).padStart(2, "0")}:00`), [{ name: t("请求", "Requests"), values: s.series.requests ?? s.times.map(() => 0), color: 0 }])} />
          </>
        )}
      </Async>
    </Panel>
  );
}

function Classes({ data }: { data: Data }) {
  const { t } = useLang();
  const p = usePalette();
  const chart = useRef<EChartsType | null>(null);
  const last = useRef<number | null>(null);
  const hover = (i: number | null) => {
    const c = chart.current;
    if (!c) return;
    if (last.current !== null) c.dispatchAction({ type: "downplay", seriesIndex: 0, dataIndex: last.current });
    if (i !== null) c.dispatchAction({ type: "highlight", seriesIndex: 0, dataIndex: i });
    last.current = i;
  };
  const pal = [...p.series, p.text3];
  return (
    <Panel title={t("攻击类型", "Attack types")} sub={t("24 小时，按事件的攻击类别", "24 hours, by each event's class")}>
      <Async state={data.events}>
        {(d) => {
          const rows = classSlices(d?.events ?? []);
          const total = rows.reduce((n, r) => n + r.count, 0);
          if (total === 0) return <p className="faint ap-empty">{t("24 小时内没有攻击。", "No attacks in 24 hours.")}</p>;
          return (
            <div className="ap-ring">
              <EChart height={150} label={t("攻击类型分布", "Attack types")} onReady={(c) => { chart.current = c; }}
                onClick={(x) => { const r = x.dataIndex === undefined ? undefined : rows[x.dataIndex]; if (r && r.key !== "_rest") openEvents(data, { kind: "category", value: r.key }); }}
                option={rings(p, rows.map((r) => ({ name: catLabel(r.key, t), value: r.count })), undefined, { value: `${d?.partial ? "≥" : ""}${compact(total)}`, label: t("次攻击", "attacks") })} />
              <RankRows rows={rows} label={(k) => catLabel(k, t)} color={(i) => pal[i]} empty="" onHover={hover}
                onPick={(k) => k !== "_rest" && openEvents(data, { kind: "category", value: k })} />
            </div>
          );
        }}
      </Async>
    </Panel>
  );
}

function Ranked({ data, kind }: { data: Data; kind: "path" | "client" }) {
  const { t } = useLang();
  return (
    <Panel title={kind === "path" ? t("受攻击路径", "Attacked paths") : t("攻击来源 IP", "Attacking IPs")} sub={t("24 小时；点一行看这些事件", "24 hours; click a row for its events")}>
      <Async state={data.events}>
        {(d) => (
          <RankRows rows={rankBy(d?.events ?? [], (e) => (kind === "path" ? e.path : e.client))} empty={t("没有。", "None.")}
            onPick={(k) => openEvents(data, { kind, value: k })} />
        )}
      </Async>
      <div className="ap-keys"><span><i className="blk" />{t("拦截", "Blocked")}</span><span><i />{t("本来会拦", "Would block")}</span></div>
    </Panel>
  );
}

function Modules({ route, policies, data, onEdit }: { route: Route; policies: Page<WAFPolicy> | undefined; data: Data; onEdit: () => void }) {
  const { info, backend } = useApp();
  // Without AuthPolicy in the cluster the sign-in row says unknown rather than off.
  const authList = useLoad(async () => (info.authPolicies ? backend.listAuthPolicies(data.ns) : null), [backend, data.ns, info.authPolicies]);
  const auth = routeAuth(authList.data && !authList.data.continue ? authList.data.items : undefined, data.name);
  const { t } = useLang();
  const own = policies ? ownPolicies(policies.items, data.name) : [];
  const f = features(route, policies && !policies.continue ? policies.items : undefined);
  const waf = firstWaf(route)?.waf;
  const blocked = writeBlock(policies, data.name, info, t);
  const ev = data.events.data?.events;
  const atLeast = data.blocked24.data?.partial ? "≥" : "";
  const on = (b: boolean | undefined) => (b === undefined ? <Badge tone="muted">{t("未知", "Unknown")}</Badge> : b ? <Badge tone="good">{t("已开启", "On")}</Badge> : <Badge tone="muted">{t("未开启", "Off")}</Badge>);
  const hits = data.blocked24.data?.count;
  return (
    <Panel title={t("高级防护", "Protection modules")} sub={t("点开配置", "Open to configure")}
      foot={<div className="ap-links"><span className="dim">{t("数据统计", "Statistics")}</span>
        <Button size="small" type="text" icon={<I name="pulse" />} href={href.stats("traffic")}>{t("流量分析", "Traffic")}</Button>
        <Button size="small" type="text" icon={<I name="shield" />} href={href.stats("security")}>{t("安全态势", "Security")}</Button>
        <Button size="small" type="text" icon={<I name="list" />} href={href.attack("log")}>{t("攻击日志", "Attack log")}</Button></div>}>
      <div className="ap-modules">
        <ModuleRow main icon="shield" title={t("攻击防护", "Attack protection")} onClick={onEdit} disabled={blocked !== null} tip={blocked}
          badge={own.length === 1 ? <Badge tone="info" icon={null}>{t("自定义", "Custom")}</Badge> : <Badge tone="muted" icon={null}>{t("跟随上层", "Inherited")}</Badge>}
          summary={waf ? t(`规则、语义（${waf.semantic ?? "—"}）、上下文；严格度 ${waf.level ?? "—"}`, `Rules, semantic (${waf.semantic ?? "—"}), context; level ${waf.level ?? "—"}`) : t("没有读到生效配置", "No effective settings read")}
          stat={hits === undefined ? "—" : `${atLeast}${hits.toLocaleString()}`} statLabel={t("24 小时拦截", "blocked, 24 h")} />
        <ModuleRow icon="gauge" title={t("频率限制", "Rate limit")} href={href.rate} badge={on(f.rate)}
          summary={t("行为层：攻击分、扫描、枚举阈值", "Behaviour: score, scan and enumeration thresholds")}
          stat={ev ? `${atLeast}${behaviourHits(ev).toLocaleString()}` : "—"} statLabel={t("行为层命中", "behaviour hits")} />
        <ModuleRow icon="user" title={t("人机验证", "Challenge")} href={href.captcha} badge={on(f.captcha)}
          summary={t("行为层达到阈值时出验证，支持浏览器、H5 与原生应用", "Challenges at a behaviour threshold; browsers, H5 and native apps")}
          stat={<Tooltip content={t("管理接口还没有验证次数", "No challenge counts in the API yet")}><span className="faint">—</span></Tooltip>} statLabel={t("验证次数", "challenges")} />
        <ModuleRow icon="key" title={t("身份认证", "Sign-in")} href={href.auth} badge={<AuthBadge auth={auth} />}
          summary={auth ? t(`${authKindsText(auth.kinds)}，策略 ${auth.policy.metadata.name}`, `${authKindsText(auth.kinds)}, policy ${auth.policy.metadata.name}`)
            : auth === null ? t("没有身份认证策略，访问不需要登录", "No sign-in policy; visitors need not sign in")
              : !info.authPolicies ? t("集群里没有 AuthPolicy，读不到身份认证", "No AuthPolicy in the cluster, so sign-in cannot be read")
                : authList.error ? t(`读取身份认证策略失败：${authList.error.message}`, `Reading sign-in policies failed: ${authList.error.message}`) : t("正在读取", "Reading")} />
      </div>
    </Panel>
  );
}

function AuthBadge({ auth }: { auth: ReturnType<typeof routeAuth> }) {
  const { t } = useLang();
  if (auth === undefined) return <Badge tone="muted">{t("未知", "Unknown")}</Badge>;
  if (auth === null) return <Badge tone="muted">{t("未开启", "Off")}</Badge>;
  const c = auth.policy.status?.conditions?.[0];
  if (auth.failing) return <Tooltip content={c?.message ?? c?.reason}><span><Badge tone="warn" icon="alert">{t("没有生效", "Not in force")}</Badge></span></Tooltip>;
  return <Badge tone="good">{t("已开启", "On")}</Badge>;
}

function Passes({ data }: { data: Data }) {
  const { t } = useLang();
  const { info } = useApp();
  if (!info.eventStore) return null;
  return (
    <Async state={data.passes} rows={1}>
      {(p) => {
        const u = unjudged(p);
        if (!u || u.total === 0) return <Alert type="success" content={t("今日没有判断不了而放行的请求。", "Nothing passed unjudged today.")} />;
        const max = Math.max(1, ...u.rows.map((r) => r.passed));
        return (
          <Panel className="ap-pass" title={<><I name="inbox" />{t(`今日 ${u.total.toLocaleString()} 个请求判断不了而放行`, `${u.total.toLocaleString()} passed unjudged today`)}</>}
            sub={t("放行了，也都记下了", "Let through, and all recorded")}
            actions={<Button size="small" type="outline" status="warning" href={href.attack("passes")}>{t("复查", "Review")}</Button>}>
            <div className="hbar">
              {u.rows.slice(0, 4).map((r) => (
                <div className="it ap-it" key={r.reason}>
                  <span title={reasonLabel(r.reason, t)}>{reasonLabel(r.reason, t)}</span>
                  <div className="track"><div className="fill" style={{ width: `${(r.passed / max) * 100}%` }} /></div>
                  <span className="v num">{r.passed.toLocaleString()}</span>
                </div>
              ))}
            </div>
          </Panel>
        );
      }}
    </Async>
  );
}

function Basic({ route, policies, data, onChanged }: { route: Route; policies: Page<WAFPolicy> | undefined; data: Data; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const own = policies ? ownPolicies(policies.items, data.name) : [];
  return (
    <>
      <div className="row c21">
        <div className="ap-stack">
          <Trend data={data} />
          <Requests data={data} />
        </div>
        <div className="ap-stack">
          <Modules route={route} policies={policies} data={data} onEdit={() => setEditing(true)} />
          <Passes data={data} />
        </div>
      </div>
      <div className="row c3">
        <Classes data={data} />
        <Ranked data={data} kind="path" />
        <Ranked data={data} kind="client" />
      </div>
      <RecentEvents route={data.name} limit={8} />
      <Effective route={route} own={own.length === 1 ? own[0] : undefined} />
      {editing && <ProtectionModal route={route} policy={own.length === 1 ? own[0] : undefined} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); onChanged(); }} />}
    </>
  );
}

/* ---------------- Paths ---------------- */

// The most paths one answer holds.
const PATH_LIMIT = 128;

function Paths({ data }: { data: Data }) {
  const { t } = useLang();
  const { backend, info } = useApp();
  const [sort, setSort] = useState<TrafficPathSort>("requests");
  const [q, setQ] = useState("");
  const counting = trafficOn(info);
  // The API keeps the top paths for the order asked, so a new order is a new read.
  const state = useLoad(async () => (counting ? backend.trafficPaths(routeView(data.ns, data.name), rangeFor(24, data.now), sort, PATH_LIMIT) : null),
    [backend, data.ns, data.name, counting, sort, data.now]);
  if (!counting) return info.eventStore ? <TrafficOff /> : <NotEnabled what={t("接口与路径", "Paths")} />;
  return (
    <Async state={state}>
      {(p) => {
        const all = p?.items ?? [];
        const needle = q.trim().toLowerCase();
        const rows = needle ? all.filter((r) => r.path.toLowerCase().includes(needle)) : all;
        const total = all.reduce((n, r) => n + r.requests, 0);
        const blocked = all.reduce((n, r) => n + r.blocked, 0);
        const more = all.length >= PATH_LIMIT ? "≥" : "";
        return (
          <>
            <TrafficIncomplete codes={p?.incomplete ?? []} />
            <Strip items={[
              { label: t("观察到的路径", "Observed paths"), value: `${more}${all.length}` },
              { label: t("24 小时请求", "Requests, 24 h"), value: `${more}${compact(total)}` },
              { label: t("24 小时拦截", "Blocked, 24 h"), value: `${more}${blocked.toLocaleString()}`, tone: "bad" },
            ]} />
            <Panel title={t("应用路由", "Observed routes")}
              sub={t("网关看到的路径，按 24 小时；数字是估算，路径里的数字和编号折成 {n}、{id}，不含查询串", "Paths the gateway saw over 24 hours; counts are estimates, numbers and ids folded to {n} and {id}, no query string")} flush>
              <div className="ap-toolbar">
                <Radio.Group type="button" size="small" value={sort} onChange={(v: TrafficPathSort) => setSort(v)}
                  options={[{ value: "requests", label: t("按请求", "By requests") }, { value: "blocked", label: t("按拦截", "By blocks") }, { value: "last-seen", label: t("按最近", "By last seen") }]} />
                <Input size="small" allowClear prefix={<I name="search" />} placeholder={t("按路径搜索", "Search paths")} value={q} onChange={setQ} style={{ width: 220 }} />
                {more && <span className="faint grow-r">{t(`只列出前 ${PATH_LIMIT} 条`, `First ${PATH_LIMIT} only`)}</span>}
              </div>
              <Table<TrafficPath> rowKey={(r) => `${r.namespace}/${r.route} ${r.path}`} data={rows} pagination={rows.length > 20 ? { pageSize: 20, size: "small" } : false} hover size="small"
                noDataElement={<Empty kind={needle ? "filter" : "quiet"}>{needle ? t("没有匹配的路径。", "No matching paths.") : t("24 小时内没有记下路径。有请求经过后，路径会出现在这里。", "No paths recorded in 24 hours. They appear here once requests pass.")}</Empty>}
                columns={[
                  { title: t("路径", "Path"), dataIndex: "path", render: (v: string) => <span className="ap-path" title={v}>{v}</span> },
                  { title: t("24 小时请求", "Requests, 24 h"), dataIndex: "requests", width: 160, align: "right", render: (v: number) => <span className="num">{compact(v)}</span> },
                  { title: t("拦截", "Blocked"), dataIndex: "blocked", width: 150, align: "right",
                    render: (v: number, r) => <span className={`num${v ? " ap-bad" : " faint"}`}>{v.toLocaleString()}{v > 0 && r.requests > 0 && <small className="faint"> {pct((v / r.requests) * 100)}</small>}</span> },
                  { title: t("最近出现", "Last seen"), dataIndex: "lastSeen", width: 130,
                    render: (v: string) => <Tooltip content={t("这条路径最近一次进入那一分钟的热门路径，不是最后一次请求的时间", "The latest minute the path made that minute's top paths, not its last request")}>
                      <span className="dim nowrap">{ago(Math.max(0, Math.floor((data.now - Date.parse(v)) / 60_000)), t)}</span>
                    </Tooltip> },
                ]} />
            </Panel>
          </>
        );
      }}
    </Async>
  );
}

/* ---------------- Events ---------------- */

function Events({ data }: { data: Data }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const { ns, name } = data;
  const [open, setOpen] = useState<WafEvent | null>(null);
  const [filter, setFilter] = useState<EventFilter | null>(() => takeFilter(`${ns}/${name}`));
  const [outcome, setOutcome] = useState<"all" | "blocked" | "flagged">("all");
  const state = useLoad(async () => (info.eventStore ? backend.listEvents(ns, { type: "blocked", route: name, limit: 200 }) : null), [backend, ns, name, info.eventStore]);
  if (!info.eventStore) return <NotEnabled what={t("这个应用的攻击事件", "This application's attack events")} />;
  const filterText = filter ? `${filter.kind === "client" ? t("来源", "Client") : filter.kind === "path" ? t("路径", "Path") : t("类型", "Type")}: ${filter.kind === "category" ? catLabel(filter.value, t) : filter.value}` : "";
  return (
    <Async state={state}>
      {(p) => {
        const all = (p?.items ?? []).filter((e): e is DecisionEvent => e.type === "decision");
        const rows = all.filter((e) => matches(e, filter) && (outcome === "all" || e.outcome === outcome));
        const more = p?.continue ? "≥" : "";
        return (
          <>
            <Strip items={[
              { label: t("已加载的事件", "Events loaded"), value: `${more}${all.length.toLocaleString()}` },
              { label: t("拦截", "Blocked"), value: all.filter((e) => e.outcome === "blocked").length.toLocaleString(), tone: "bad" },
              { label: t("本来会拦", "Would block"), value: all.filter((e) => e.outcome === "flagged").length.toLocaleString() },
              { label: t("来源 IP", "Source IPs"), value: new Set(all.map((e) => e.client).filter(Boolean)).size.toLocaleString() },
            ]} />
            <Panel title={t("攻击事件", "Attack events")} sub={t("拦截与本来会拦，最近 200 条", "Blocked and would-block, latest 200")} flush
              actions={<Button size="small" href={href.attack("log")} icon={<I name="list" />}>{t("攻击日志", "Attack log")}</Button>}>
              <div className="ap-toolbar">
                <Radio.Group type="button" size="small" value={outcome} onChange={(v: typeof outcome) => setOutcome(v)}
                  options={[{ value: "all", label: t("全部", "All") }, { value: "blocked", label: t("已拦截", "Blocked") }, { value: "flagged", label: t("本来会拦", "Would block") }]} />
                {filter && (
                  <span className="ap-chip"><I name="filter" />{filterText}<button type="button" aria-label={t("清除筛选", "Clear filter")} onClick={() => setFilter(null)}><I name="x" /></button></span>
                )}
                <span className="faint grow-r">{t(`显示 ${rows.length} 条`, `${rows.length} shown`)}</span>
              </div>
              <Incomplete reasons={p?.incomplete} />
              <Table<DecisionEvent> rowKey={(e) => `${e.request_id}-${e.time}`} data={rows} pagination={rows.length > 20 ? { pageSize: 20, size: "small" } : false} hover size="small"
                noDataElement={<Empty kind={filter ? "filter" : "quiet"}>{filter ? t("没有符合筛选的事件。", "No events match the filter.") : t("没有攻击事件。", "No attack events.")}</Empty>}
                onRow={(r) => ({ onClick: () => setOpen(r), className: "ap-row" })}
                columns={[
                  { title: t("动作", "Action"), width: 120, render: (_: unknown, e) => <ResultBadge e={e} /> },
                  { title: t("攻击地址", "Request"), render: (_: unknown, e) => <span className="ap-path" title={`${e.method} ${e.host}${e.path}`}><b>{e.method}</b> {e.path}</span> },
                  { title: t("类型", "Type"), width: 130, render: (_: unknown, e) => catLabel(eventCategory(e), t) },
                  { title: t("源 IP", "Source IP"), width: 150, render: (_: unknown, e) => e.client ? <button type="button" className="ap-linkbtn mono" onClick={(ev) => { ev.stopPropagation(); setFilter({ kind: "client", value: e.client ?? "" }); }}>{e.client}</button> : <span className="faint">—</span> },
                  { title: t("时间", "Time"), width: 190, render: (_: unknown, e) => <span className="num dim nowrap">{time(e.time)}</span> },
                ]} />
              {p?.continue && <p className="faint ap-note">{t("还有更早的事件，在攻击日志里查看。", "Older events exist; see the attack log.")}</p>}
              {open && <EventDrawer event={open} onClose={() => setOpen(null)} onClient={(ip) => { setOpen(null); setFilter({ kind: "client", value: ip }); }} />}
            </Panel>
          </>
        );
      }}
    </Async>
  );
}

/* ---------------- Advanced ---------------- */

// The Gateway's listeners this route is on: those its parentRefs name, or all of them when
// some parent names none (it then attaches to every listener it fits).
function GatewayFacts({ namespace, name, sections }: { namespace: string; name: string; sections: string[] | undefined }) {
  const { backend } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.getGateway(namespace, name), [backend, namespace, name]);
  return (
    <Panel title={<><I name="server" /> <a href={href.gateway(namespace, name)}>{namespace}/{name}</a></>}
      sub={sections ? t(`这个应用挂在监听 ${sections.join("、")} 上`, `This application is on listener ${sections.join(", ")}`) : t("没有指定监听：挂在它能挂的每个监听上", "No listener named: on every listener it fits")} flush>
      <Async state={state}>
        {(g) => {
          const all = g.listeners ?? [];
          const mine = sections ? all.filter((l) => l.name !== undefined && sections.includes(l.name)) : all;
          return (
            <>
              <div className="ap-conds">{(g.conditions ?? []).map((c) => <ConditionBadge key={c.type} c={c} />)}</div>
              <Table rowKey={(l) => l.name ?? `${l.protocol}-${l.port}`} data={mine} pagination={false} size="small"
                noDataElement={<Empty>{t("网关上没有它指定的监听。", "The Gateway has none of the listeners it names.")}</Empty>}
                columns={[
                  { title: t("监听", "Listener"), dataIndex: "name", render: (v?: string) => <span className="mono">{v ?? "—"}</span> },
                  { title: t("协议", "Protocol"), dataIndex: "protocol", render: (v: string, l: Listener) => <span className="ap-tag">{v}{l.tlsMode === "Passthrough" ? ` · ${t("透传", "Passthrough")}` : ""}</span> },
                  { title: t("端口", "Port"), dataIndex: "port", render: (v: number) => <span className="num">{v}</span> },
                  { title: t("域名", "Hostname"), dataIndex: "hostname", render: (v?: string) => <span className="mono">{v ?? t("任意", "Any")}</span> },
                  { title: t("证书", "Certificates"), dataIndex: "certificates", render: (v?: string[]) => (v ?? []).length ? <span className="mono" title={t("Secret 名；证书内容不经过控制台", "A Secret's name; its contents never pass the console")}>{(v ?? []).join(", ")}</span> : <span className="faint">—</span> },
                  { title: t("客户端证书", "Client certificates"), dataIndex: "clientValidation", render: (v?: Listener["clientValidation"]) => v ? <span className="mono">{v.mode ?? "AllowValidOnly"}{(v.caCertificates ?? []).length ? ` · ${(v.caCertificates ?? []).join(", ")}` : ""}</span> : <span className="faint">{t("不校验", "Not checked")}</span> },
                  { title: t("状态", "State"), dataIndex: "served", render: (_: unknown, l: Listener) => <ListenerState l={l} /> },
                ]} />
              <div className="ap-cfg ap-pad">
                <div className="kvr"><span className="k">{t("受信代理", "Trusted proxies")}</span><span className="v mono">{(g.trustedProxies ?? []).join(", ") || t("无（直接使用连接地址）", "none (the connection address is used)")}</span><span /></div>
                <div className="kvr"><span className="k">{t("配置版本", "Config version")}</span><span className="v mono">{g.configVersion ?? "—"}</span><span /></div>
              </div>
            </>
          );
        }}
      </Async>
    </Panel>
  );
}

/* ---------------- Backend policies ---------------- */

// Namespaces whose policies are read for one route's backends; beyond it the panel says so.
const MAX_BACKEND_NAMESPACES = 5;

// The BackendPolicies and BackendTLSPolicies on the Services this route sends to, read from
// each Service's namespace. Read-only: kubectl writes them.
function BackendPolicies({ route }: { route: Route }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const ns = route.metadata.namespace;
  const services = [...new Set((route.spec?.rules ?? []).flatMap((r) => r.backends).filter((b) => !b.kind || b.kind === "Service").map((b) => `${b.namespace ?? ns}/${b.name}`))].sort();
  const all = [...new Set(services.map((s) => s.split("/")[0] ?? ns))].sort();
  const namespaces = all.slice(0, MAX_BACKEND_NAMESPACES);
  const kinds = (["backendpolicies", "backendtlspolicies"] as const).filter((k) => info.readOnlyPolicies?.includes(k));
  const key = `${namespaces.join(",")}|${kinds.join(",")}`;
  const state = useLoad(async () => {
    const jobs = kinds.flatMap((k) => namespaces.map((n) => ({ k, n })));
    return Promise.all(jobs.map(({ k, n }) => backend.listReadOnlyPolicies(k, n).then((p) => ({ k, n, items: p.items, more: Boolean(p.continue), error: undefined as string | undefined }), (e: unknown) => ({ k, n, items: [] as ReadOnlyPolicy[], more: false, error: asApiError(e).message as string | undefined }))));
    // eslint-disable-next-line
  }, [backend, key]);
  if (kinds.length === 0 || !route.spec) return null;
  // A policy's Service, in its own namespace; a section is a port name, kept as written.
  const onMine = (policyNs: string, spec: Record<string, unknown>) =>
    targetRefsOf(spec).some((r) => (!r.kind || r.kind === "Service") && r.name !== undefined && services.includes(`${policyNs}/${r.name}`));
  return (
    <Panel title={<><I name="sliders" /> {t("后端策略", "Backend policies")}</>}
      sub={t("这条路由的后端 Service 上的负载均衡、熔断、异常剔除、健康检查与后端 TLS；只读，用 kubectl 修改", "Load balancing, circuit breaking, outlier detection, health checks and backend TLS on this route's Services; read-only, change with kubectl")}>
      <Async state={state}>
        {(lists) => {
          const found = lists.flatMap((l) => l.items.filter((p) => onMine(p.metadata.namespace, p.spec)).map((p) => ({ kind: l.k, p })));
          const failed = lists.filter((l) => l.error);
          return (
            <div className="ap-eff">
              {failed.map((l) => <p key={`${l.k}/${l.n}`} className="faint">{t(`读不到命名空间 ${l.n} 的 ${l.k}：${l.error}`, `${l.k} in ${l.n} could not be read: ${l.error}`)}</p>)}
              {lists.some((l) => l.more) && <p className="faint">{t("策略较多，只看了前几页。", "Only the first pages of policies were read.")}</p>}
              {all.length > namespaces.length && <p className="faint">{t(`后端分布在 ${all.length} 个命名空间，只读了前 ${namespaces.length} 个。`, `Backends span ${all.length} namespaces; the first ${namespaces.length} were read.`)}</p>}
              {found.length === 0 && failed.length === 0 && <Empty>{t("后端 Service 上没有这类策略，按默认值转发（默认负载均衡、没有健康检查）。", "No such policy on the backend Services; defaults apply (default balancing, no health checks).")}</Empty>}
              {found.map(({ kind, p }) => (
                <ReadOnlyPolicyCard key={`${kind}/${p.metadata.namespace}/${p.metadata.name}`} kind={kind} policy={p}
                  targets={kind === "backendpolicies" ? (x) => services.some((s) => s.split("/")[0] === p.metadata.namespace && (x === `Service/${s.split("/")[1]}` || x.startsWith(`Service/${s.split("/")[1]}:`))) : undefined} />
              ))}
            </div>
          );
        }}
      </Async>
    </Panel>
  );
}

/* ---------------- Route rules ---------------- */

function backendText(b: RouteBackendView, ns: string): string {
  const kind = b.kind ? `${b.kind} ` : "";
  const where = b.namespace && b.namespace !== ns ? `${b.namespace}/` : "";
  return `${kind}${where}${b.name}${b.port !== undefined ? `:${b.port}` : ""}`;
}

function pathText(p: RoutePathView | undefined): string {
  if (!p) return "";
  return `${p.type}${p.value !== undefined ? ` ${p.value}` : ""}`;
}

// Header filters and matches carry names only: the API never gives their values.
function filterText(f: RouteFilterView, ns: string, t: T): string {
  const names = (label: string, xs: string[] | undefined) => (xs?.length ? `${label} ${xs.join(", ")}` : "");
  switch (f.type) {
    case "RequestRedirect":
      return [t("重定向", "Redirect"), f.scheme && `${f.scheme}://`, f.hostname, f.port !== undefined && `:${f.port}`, f.path && pathText(f.path), f.statusCode !== undefined && `→ ${f.statusCode}`].filter(Boolean).join(" ");
    case "URLRewrite":
      return [t("改写", "Rewrite"), f.hostname && t(`域名 ${f.hostname}`, `host ${f.hostname}`), f.path && pathText(f.path)].filter(Boolean).join(" ");
    case "RequestHeaderModifier":
    case "ResponseHeaderModifier":
      return [f.type === "RequestHeaderModifier" ? t("改请求头", "Request headers") : t("改响应头", "Response headers"), names(t("设", "set"), f.set), names(t("加", "add"), f.add), names(t("删", "remove"), f.remove)].filter(Boolean).join(" · ");
    case "RequestMirror":
      return `${t("镜像到", "Mirror to")} ${f.backend ? backendText(f.backend, ns) : "?"}${f.percent !== undefined ? ` ${f.percent}%` : ""}`;
    case "CORS":
      return `CORS ${(f.allowOrigins ?? []).join(", ") || "—"}${f.allowCredentials ? t("（带凭据）", " (credentials)") : ""}`;
    case "ExternalAuth":
      return t("外部认证", "External auth");
    case "ExtensionRef":
      return `${t("扩展", "Extension")} ${[f.extension?.group, f.extension?.kind, f.extension?.name].filter(Boolean).join("/")}`;
    default:
      return f.type;
  }
}

function RouteRules({ route, onChanged }: { route: Route; onChanged: () => void }) {
  const { t } = useLang();
  const { info } = useApp();
  const [editing, setEditing] = useState(false);
  const ns = route.metadata.namespace;
  const rules = route.spec?.rules;
  // The API decides, by the test its write applies: no edit offered that the write would refuse.
  const e = route.edit;
  const why = !info.writable ? readOnlyText(info, t)
    : !e ? t("这个控制面不提供路由编辑", "This control plane does not edit routes")
      : !e.editable ? (e.reason ?? t("这条路由要用 kubectl 修改", "Change this route with kubectl")) : null;
  return (
    <Panel title={<><I name="route" /> {t("路由规则", "Route rules")}</>} sub={t("匹配、后端与过滤器；请求头与查询参数只显示名字，不显示值", "Matches, backends and filters; headers and query parameters by name only, never their values")}
      actions={why === null
        ? <Button size="small" icon={<I name="sliders" />} onClick={() => setEditing(true)}>{t("编辑路由", "Edit the route")}</Button>
        : <Tooltip content={why}><span><Button size="small" icon={<I name="lock" />} disabled>{t("编辑路由", "Edit the route")}</Button></span></Tooltip>}>
      {editing && <RouteEditor route={route} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); Message.success(t("已保存。网关接受后生效。", "Saved; in force once the Gateway accepts it.")); onChanged(); }} />}
      {!rules ? <p className="faint">{t("这个控制面没有给出路由规则。", "This control plane does not give the route's rules.")}</p>
        : rules.length === 0 ? <Empty>{t("这条路由没有规则。", "This route has no rules.")}</Empty> : (
          <div className="ap-eff">
            {rules.map((r, i) => (
              <div className="ap-rule" key={r.name ?? i}>
                <div className="hd"><code>{r.name ?? t(`规则 ${i + 1}`, `Rule ${i + 1}`)}</code>
                  {r.timeouts?.request && <Badge tone="muted" icon="clock">{t(`超时 ${r.timeouts.request}`, `timeout ${r.timeouts.request}`)}</Badge>}
                  {r.timeouts?.backendRequest && <Badge tone="muted" icon="clock">{t(`后端超时 ${r.timeouts.backendRequest}`, `backend timeout ${r.timeouts.backendRequest}`)}</Badge>}
                  {r.retry && <Badge tone="info" icon="refresh">{t("重试", "Retry")}</Badge>}
                  {r.sessionPersistence && <Badge tone="info" icon="user">{t("会话保持", "Session persistence")}</Badge>}
                </div>
                <div className="ap-cfg">
                  <div className="kvr"><span className="k">{t("匹配", "Matches")}</span><span className="v mono">
                    {r.matches.length === 0 ? t("全部请求", "Every request") : r.matches.map((m, j) => (
                      <div key={j}>{[m.method, pathText(m.path) || "PathPrefix /", m.headers?.length && t(`头 ${m.headers.join(", ")}`, `headers ${m.headers.join(", ")}`), m.queryParams?.length && t(`参数 ${m.queryParams.join(", ")}`, `query ${m.queryParams.join(", ")}`)].filter(Boolean).join(" · ")}</div>
                    ))}
                  </span><span /></div>
                  <div className="kvr"><span className="k">{t("后端", "Backends")}</span><span className="v mono">
                    {r.backends.length === 0 ? <span className="faint">{t("没有后端（由过滤器作答）", "None (a filter answers)")}</span> : r.backends.map((b, j) => {
                      const total = r.backends.reduce((n, x) => n + (x.weight ?? 1), 0);
                      return <div key={j}>{backendText(b, ns)}{r.backends.length > 1 && <span className="dim"> · {t("权重", "weight")} {b.weight ?? 1}{total > 0 ? ` (${Math.round(((b.weight ?? 1) / total) * 100)}%)` : ""}</span>}{(b.filters ?? []).length > 0 && <span className="dim"> · {(b.filters ?? []).join(", ")}</span>}</div>;
                    })}
                  </span><span /></div>
                  {(r.filters ?? []).length > 0 && (
                    <div className="kvr"><span className="k">{t("过滤器", "Filters")}</span><span className="v mono">{(r.filters ?? []).map((f, j) => <div key={j}>{filterText(f, ns, t)}</div>)}</span><span /></div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
    </Panel>
  );
}

function Advanced({ route, onChanged }: { route: Route; onChanged: () => void }) {
  const { t } = useLang();
  const m = route.metadata;
  return (
    <>
      <Alert type="info" content={t("监听、证书、受信代理、超时和上游等代理设置在 Kubernetes 的 Gateway 与 HTTPRoute 里修改，这里只读。", "Listeners, certificates, trusted proxies, timeouts and upstreams are proxy settings changed in the Kubernetes Gateway and HTTPRoute; read-only here.")} />
      <Panel title={<><I name="route" /> {t("路由对象", "Route object")}</>}>
        <div className="ap-cfg">
          <div className="kvr"><span className="k">{t("对象", "Object")}</span><span className="v mono">HTTPRoute {m.namespace}/{m.name}</span><span /></div>
          <div className="kvr"><span className="k">UID</span><span className="v mono">{m.uid ?? "—"}</span><span /></div>
          <div className="kvr"><span className="k">{t("资源版本", "Resource version")}</span><span className="v mono">{m.resourceVersion ?? "—"}</span><span /></div>
          <div className="kvr"><span className="k">{t("创建时间", "Created")}</span><span className="v">{m.creationTimestamp ? dateTime(m.creationTimestamp) : "—"}</span><span /></div>
          <div className="kvr"><span className="k">{t("代理是否接受", "Accepted by proxies")}</span>
            <span className="v">{route.notAcceptedByProxies === "refused" ? <Badge tone="bad">{t("被拒绝", "Refused")}</Badge> : route.notAcceptedByProxies === "no" ? <Badge tone="good">{t("已接受", "Accepted")}</Badge> : <Badge tone="muted">{t("未确认", "Unconfirmed")}</Badge>}
              {route.notAcceptedByProxiesSeenFrom && <span className="faint"> · {t("观察自", "seen from")} {route.notAcceptedByProxiesSeenFrom}</span>}</span><span /></div>
        </div>
      </Panel>
      <RouteRules route={route} onChanged={onChanged} />
      <BackendPolicies route={route} />
      {(route.attachments ?? []).map((a) => a.gateway?.name && <GatewayFacts key={`${a.gateway.namespace}/${a.gateway.name}`} namespace={a.gateway.namespace ?? m.namespace} name={a.gateway.name} sections={a.sectionNames} />)}
    </>
  );
}

/* ---------------- Page ---------------- */

export function AppDetail({ namespace, name, tab }: { namespace: string; name: string; tab: Tab }) {
  const app = useApp();
  const { backend, info } = app;
  const { t } = useLang();
  // Links out of this page (statistics, attack log, review) read the top bar's namespace;
  // an application seen from another namespace would otherwise send them to the wrong one.
  useEffect(() => {
    if (info.mode !== "file" && app.namespace !== namespace) app.setNamespace(namespace);
    // eslint-disable-next-line
  }, [namespace]);
  const ctx = useMemo(() => ({ ...app, namespace }), [app, namespace]);

  const route = useLoad(() => backend.getRoute(namespace, name), [backend, namespace, name]);
  const policies = useLoad(() => backend.listPolicies("waf", namespace) as Promise<Page<AnyPolicy>>, [backend, namespace]);
  // Fixed per visit, so re-rendering does not refetch with a moving window.
  const { now, since, since24 } = useMemo(() => {
    const n = Date.now();
    const d = new Date(n);
    d.setHours(0, 0, 0, 0);
    return { now: n, since: d.toISOString(), since24: new Date(n - 24 * HOUR).toISOString() };
  }, []);
  const events = useLoad(async (): Promise<Loaded24 | null> => {
    if (!info.eventStore) return null;
    const p = await backend.listEvents(namespace, { type: "blocked", route: name, since: since24, limit: EVENT_LIMIT });
    return { events: p.items, partial: Boolean(p.continue), incomplete: p.incomplete };
  }, [backend, namespace, name, info.eventStore, since24]);
  const passes = useLoad(async () => (info.eventStore ? backend.eventSummary(namespace, { route: name, since }) : null), [backend, namespace, name, info.eventStore, since]);
  const blocked24 = useLoad(async () => (info.eventStore ? blockedSince(backend, info, namespace, since24, name) : null), [backend, namespace, name, info.eventStore, since24]);
  const data: Data = { ns: namespace, name, since, now, events, passes, blocked24 };

  const reload = () => {
    route.reload();
    policies.reload();
  };
  const wafPolicies = policies.data as Page<WAFPolicy> | undefined;
  const items: { key: Tab; label: string }[] = [
    { key: "basic", label: t("基本信息", "Overview") },
    { key: "paths", label: t("接口与路径", "Paths") },
    { key: "events", label: t("攻击事件", "Attack events") },
    { key: "advanced", label: t("高级配置", "Advanced") },
  ];
  return (
    <App.Provider value={ctx}>
      <Async state={route}>
        {(r) => (
          <div className="ap-detail">
            <Header route={r} policies={wafPolicies} data={data} onChanged={reload} />
            <PageTabs active={tab} items={items.map((i) => ({ ...i, href: href.app(namespace, name, i.key) }))}
              right={<a href={href.apps} className="dim">{t("← 全部应用", "← All applications")}</a>} />
            {policies.error && <Alert type="warning" content={t("没有读到策略列表，模式切换与攻击防护设置暂不可用。", "Policies could not be read; the mode switch and protection settings are unavailable.")} />}
            {tab === "basic" && <Basic route={r} policies={wafPolicies} data={data} onChanged={reload} />}
            {tab === "paths" && <Paths data={data} />}
            {tab === "events" && <Events data={data} />}
            {tab === "advanced" && <Advanced route={r} onChanged={reload} />}
          </div>
        )}
      </Async>
    </App.Provider>
  );
}
