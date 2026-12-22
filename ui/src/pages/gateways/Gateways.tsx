import { Alert, Button, Table, Tooltip } from "@arco-design/web-react";
import { useCallback, useMemo, useState } from "react";
import type { EventQuery, AccessPolicySpec, AnyPolicy, AuthPolicy, Condition, Gateway, InventoryRule, Level, Listener, Mode, Route, RouteSummary, RuleInventory, WAFPolicySpec } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, ConditionBadge, Empty, NotEnabled, PageHead, Panel } from "../../components/ui.tsx";
import { compact } from "../../lib/events.ts";
import { useApp, useLoad, type Loaded } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { perSecond, trafficOn } from "../../lib/traffic.ts";
import { CopyButton } from "../attack/overview.tsx";
import { RequestIdBox, RequestLookup } from "../attack/RequestLookup.tsx";
import { Kpi } from "../apps/detailParts.tsx";
import { HOUR, listEvents, sumHourly, type ListEvents } from "../apps/listData.ts";
import { authKindsText, routeAuth, summaryState } from "../apps/model.ts";
import { ModeBadge, Spark, StateBadge } from "../apps/parts.tsx";
import { RingLegend, Trend } from "../stats/widgets.tsx";
import { GROUP_LABELS, attachedTo, condition, foldGroups, ruleGroup, ruleGroups } from "./data.ts";
import { CertExpiry, ListenerState, RoutesFrom } from "./listener.tsx";
import { expiryOf } from "../../lib/certs.ts";
import { ReadOnlyPolicyCard, targetRefsOf } from "../apps/readOnlyPolicy.tsx";
import "../apps/list.css";
import "../stats/stats.css";
import "./gateways.css";

// One page of the management API: the curves count what one page holds.
const EVENT_LIMIT = 500;
// The traffic API narrows a view to at most this many routes.
const RATE_ROUTES = 20;
// Attached routes whose effective settings the detail reads, within the caller's rate limit.
const MAX_ROUTE_DETAILS = 24;

type T = (zh: string, en: string) => string;

// Fixed per visit, so re-rendering does not refetch with a moving window.
function useWindow() {
  return useMemo(() => {
    const n = Date.now();
    const d = new Date(n);
    d.setHours(0, 0, 0, 0);
    return { now: n, since: d.toISOString(), since24: new Date(n - 24 * HOUR).toISOString() };
  }, []);
}

// Events can only be read for the namespace picked in the top bar, and they name a route, not a
// Gateway: a Gateway's curve is the hits on that namespace's routes attached to it.
function useNamespaceEvents(): Loaded<ListEvents | null> {
  const { backend, namespace, info } = useApp();
  const { now, since, since24 } = useWindow();
  return useLoad(async () => {
    if (!info.eventStore) return null;
    const p = await backend.listEvents(namespace, { type: "blocked", since: since24, limit: EVENT_LIMIT });
    return listEvents(p.items, Boolean(p.continue), now, since);
  }, [backend, namespace, info.eventStore, since24, since, now]);
}

// Ready of asked for; amber while fewer are ready than asked.
function ProxyCount({ g }: { g: Gateway }) {
  const { t } = useLang();
  const p = g.proxies;
  if (!p) return <Tooltip content={t("没有读到这个网关的代理（可能不是本控制面创建的）", "No proxies read for this Gateway (it may not be this control plane's)")}><b className="faint">—</b></Tooltip>;
  return (
    <Tooltip content={t(`就绪 ${p.ready} 个，期望 ${p.desired} 个`, `${p.ready} ready of ${p.desired}`)}>
      <b className={`num${p.ready < p.desired ? " warn" : ""}`}>{p.ready}/{p.desired}</b>
    </Tooltip>
  );
}

function ListenerChip({ l }: { l: Listener }) {
  const { t } = useLang();
  const tls = (l.protocol ?? "").toUpperCase().endsWith("S");
  return (
    <Tooltip content={l.served ? `${l.name ?? ""}${l.hostname ? ` · ${l.hostname}` : ""}`.trim() || t("提供", "Served") : t("没有提供，原因看网关的监听状态", "Not served; see the Gateway's listener status")}>
      <span className={`gw-chip${l.served ? "" : " off"}${tls ? " tls" : ""}`}>
        {tls && <I name="lock" />}
        <b>{l.protocol ?? "?"}</b>
        <span className="num">{l.port ?? "?"}</span>
        {l.hostname && <span className="h">{l.hostname}</span>}
      </span>
    </Tooltip>
  );
}

// Requests a second through a Gateway, counted on the current namespace's routes attached
// to it: the traffic API answers a namespace view, and a Gateway's other tenants are not
// this caller's to see. undefined while reading; null when there is nothing to count.
interface Rate {
  value: number | null | undefined;
  why: string;
  partial: boolean;
}

// HTTP routes only: the namespace views count GRPCRoutes as the Gateway's own, in no namespace.
function useRate(attached: RouteSummary[] | undefined, scope: string): Rate {
  const { backend, info } = useApp();
  const { t } = useLang();
  const counting = trafficOn(info);
  const http = (attached ?? []).filter((r) => !r.kind);
  const names = http.slice(0, RATE_ROUTES).map((r) => `${r.metadata.namespace}/${r.metadata.name}`);
  const namespaces = [...new Set(http.slice(0, RATE_ROUTES).map((r) => r.metadata.namespace))];
  const key = names.join(",");
  const state = useLoad(async () => (counting && names.length ? perSecond(await backend.trafficRate({ namespaces, routes: names }, 60)).current : null),
    // eslint-disable-next-line
    [backend, counting, key]);
  const partial = http.length > RATE_ROUTES;
  if (!counting) return { value: null, why: t("流量统计没有开启", "Traffic statistics are off"), partial };
  if (!attached) return { value: undefined, why: t("正在读取路由", "Reading routes"), partial };
  if (http.length === 0) return { value: null, why: t("没有可以计数的 HTTP 路由", "No HTTP route to count"), partial };
  if (state.error) return { value: null, why: t(`读取流量失败：${state.error.message}`, `Reading traffic failed: ${state.error.message}`), partial };
  const every = t(`${scope}，每 5 秒`, `${scope}, every 5 seconds`);
  return {
    value: state.data === undefined ? undefined : state.data,
    why: state.data === null ? t("最近一分钟没有网关上报", "No gateway reported in the last minute") : partial ? `${every}${t(`；只算了前 ${RATE_ROUTES} 条路由`, `; the first ${RATE_ROUTES} routes only`)}` : every,
    partial,
  };
}

function RateValue({ rate }: { rate: Rate }) {
  return (
    <Tooltip content={rate.why}>
      <b className={`num${rate.value === null || rate.value === undefined ? " dim" : ""}`}>{rate.value === null || rate.value === undefined ? "—" : `${rate.partial ? "≥" : ""}${rate.value.toLocaleString()}`}</b>
    </Tooltip>
  );
}

function hitsOf(ev: ListEvents | null | undefined, routes: RouteSummary[]): number[] | null {
  if (!ev) return null;
  return sumHourly(routes.map((r) => ev.byRoute.get(r.metadata.name)));
}

function GatewayCard({ g, routes, ev, noHits }: { g: Gateway; routes: RouteSummary[] | undefined; ev: ListEvents | null | undefined; noHits: string | null }) {
  const { t } = useLang();
  const { namespace } = useApp();
  const ns = g.metadata.namespace;
  const name = g.metadata.name;
  const p = condition(g, "Programmed");
  const listeners = g.listeners ?? [];
  const served = listeners.filter((l) => l.served).length;
  const attached = routes ? attachedTo(routes, ns, name) : undefined;
  const hourly = attached ? hitsOf(ev, attached) : null;
  const total = hourly?.reduce((a, b) => a + b, 0) ?? 0;
  const rate = useRate(attached, t(`命名空间 ${namespace} 中挂到它的 HTTP 路由`, `Its HTTP routes in ${namespace}`));
  const tone = p?.status === "True" ? "ok" : p?.status === "False" ? "bad" : "unknown";
  return (
    <article className={`gw-card s-${tone}`}>
      <div className="gw-hd">
        <span className="gw-ic"><I name="server" /></span>
        <div className="gw-id">
          <a className="gw-name" href={href.gateway(ns, name)}>{name}</a>
          <span className="faint mono">{ns}</span>
        </div>
        <ConditionBadge c={p} />
      </div>
      <div className="gw-chips">
        {listeners.map((l) => <ListenerChip key={l.name ?? `${l.protocol}-${l.port}`} l={l} />)}
        {listeners.length === 0 && <span className="faint">{t("没有监听", "No listeners")}</span>}
      </div>
      <div className="gw-facts">
        <div>
          <span className="l">{t("提供的监听", "Listeners served")}</span>
          <b className={`num${served < listeners.length ? " warn" : ""}`}>{served}<small>/{listeners.length}</small></b>
        </div>
        <div>
          <span className="l">{t("挂接的路由", "Routes")}</span>
          <Tooltip content={t(`命名空间 ${namespace} 中挂到它的路由；其他命名空间的看不到`, `Routes in namespace ${namespace} attached to it; other namespaces are not visible here`)}>
            <b className="num">{attached ? attached.length : "—"}</b>
          </Tooltip>
        </div>
        <div>
          <span className="l">QPS</span>
          <RateValue rate={rate} />
        </div>
        <div>
          <span className="l">{t("代理副本", "Proxies")}</span>
          <ProxyCount g={g} />
        </div>
        <div className="ver">
          <span className="l">{t("配置版本", "Config version")}</span>
          <span className="mono">{g.configVersion ?? "—"}{g.configVersion && <CopyButton text={g.configVersion} label={t("复制配置版本", "Copy config version")} />}</span>
        </div>
      </div>
      {p?.status === "False" && p.message && <p className="gw-msg"><I name="alert" />{p.message}</p>}
      <div className="gw-foot">
        <span className="ls-foot-l"><I name="pulse" />{t("24 小时攻击", "Attacks, 24 h")}</span>
        {hourly ? (
          <Tooltip content={t(`命名空间 ${namespace} 中经它的路由：拦截与本来会拦 ${total} 次`, `Through its routes in ${namespace}: ${total} blocked or would-block`)}>
            <span className="ls-spark"><Spark values={hourly} off={total === 0} /></span>
          </Tooltip>
        ) : <span className="faint">{noHits}</span>}
        <b className={`num${total ? " bad" : " faint"}`}>{hourly ? compact(total) : "—"}</b>
      </div>
    </article>
  );
}

function noHitsText(info: { eventStore: boolean }, ev: Loaded<ListEvents | null>, t: T): string | null {
  if (!info.eventStore) return t("没有事件存储", "No event store");
  if (ev.error) return t("读取事件失败", "Reading events failed");
  return ev.data ? null : t("读取中…", "Reading…");
}

export function Gateways() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.listGateways(), [backend]);
  const routes = useLoad(() => backend.listRoutes(namespace), [backend, namespace]);
  const ev = useNamespaceEvents();
  const items = state.data?.items ?? [];
  const ok = items.filter((g) => condition(g, "Programmed")?.status === "True").length;
  const bad = items.filter((g) => condition(g, "Programmed")?.status === "False").length;
  const listeners = items.flatMap((g) => g.listeners ?? []);
  const routeItems = routes.data?.items;
  const onAny = routeItems?.filter((r) => items.some((g) => attachedTo([r], g.metadata.namespace, g.metadata.name).length > 0));
  const hits = ev.data && onAny ? sumHourly(onAny.map((r) => ev.data?.byRoute.get(r.metadata.name))).reduce((a, b) => a + b, 0) : undefined;
  return (
    <div className="gw">
      <PageHead title={t("网关节点", "Gateways")} sub={t("配置是否已交给代理，代理监听什么，以及经它的流量", "Whether configuration reached the proxies, what they listen on, and what goes through them")}
        actions={<Button icon={<I name="book" />} href={href.rules}>{t("规则库", "Rule library")}</Button>} />
      <section className="panel ls-kpis">
        <Kpi icon="server" label={t("网关", "Gateways")} value={state.data ? items.length : undefined} atLeast={Boolean(state.data?.continue)} missing={t("正在读取", "Reading")} foot={t("你能看到的全部网关", "Every Gateway visible to you")} />
        <Kpi icon="check" tone="ok" label={t("配置已下发", "Programmed")} value={state.data ? ok : undefined} missing={t("正在读取", "Reading")}
          foot={bad ? t(`${bad} 个下发失败`, `${bad} failed`) : t("代理已接受最新配置", "Proxies took the latest configuration")} />
        <Kpi icon="layers" label={t("监听", "Listeners")} value={state.data ? listeners.filter((l) => l.served).length : undefined} missing={t("正在读取", "Reading")}
          foot={t(`共 ${listeners.length} 个`, `${listeners.length} in all`)} />
        <Kpi icon="route" label={t("挂接的路由", "Attached routes")} value={onAny?.length} missing={routes.error ? routes.error.message : t("正在读取", "Reading")} foot={t(`命名空间 ${namespace}`, `Namespace ${namespace}`)} />
        <Kpi icon="pulse" tone="bad" label={t("24 小时攻击", "Attacks, 24 h")} value={hits} atLeast={ev.data?.partial}
          missing={noHitsText(info, ev, t) ?? ""} href={href.attack("log")} foot={t(`经这些网关、命名空间 ${namespace} 中的拦截与本来会拦`, `Blocked or would-block in ${namespace} through these Gateways`)} />
      </section>
      {!info.eventStore && <NotEnabled what={t("网关的攻击曲线", "Gateway attack curves")} />}
      <Async state={state} rows={6}>
        {(d) => d.items.length === 0 ? (
          <div className="panel gw-empty"><Empty>{t("没有你能看到的网关。在 Kubernetes 里创建 gatewayClassName 指向 mxwaf 的 Gateway，或在文件配置里写 gateways，它就会出现在这里。", "No Gateway visible to you. Create a Gateway whose gatewayClassName points at mxwaf in Kubernetes, or list gateways in the file configuration, and it appears here.")}</Empty></div>
        ) : (
          <>
            {d.continue && <p className="dim">{t("网关较多，只显示了第一页。", "Only the first page of Gateways is shown.")}</p>}
            <div className="gw-grid">
              {d.items.map((g) => <GatewayCard key={`${g.metadata.namespace}/${g.metadata.name}`} g={g} routes={routeItems} ev={ev.data} noHits={noHitsText(info, ev, t)} />)}
            </div>
          </>
        )}
      </Async>
    </div>
  );
}

// ---------- Detail ----------

function Conditions({ list }: { list: Condition[] }) {
  const { t } = useLang();
  if (list.length === 0) return <p className="faint">{t("还没有状态：这个副本可能还没构建过它的配置。", "No conditions yet: this replica may not have built its configuration.")}</p>;
  return (
    <ol className="gw-tl">
      {list.map((c) => (
        <li key={c.type} className={c.status === "True" ? "ok" : c.status === "False" ? "bad" : ""}>
          <span className="dot" aria-hidden="true" />
          <div className="b">
            <div className="hd">
              <b>{c.type}</b>
              {c.status === "True" ? <Badge tone="good">{t("是", "True")}</Badge> : c.status === "False" ? <Badge tone="bad" icon="alert">{t("否", "False")}</Badge> : <Badge tone="muted">{t("未知", "Unknown")}</Badge>}
            </div>
            <span className="mono faint">{c.reason}</span>
            {c.message && <p>{c.message}</p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

const SEVERITY: Record<number, [string, string]> = { 0: ["紧急", "Emergency"], 1: ["警报", "Alert"], 2: ["严重", "Critical"], 3: ["错误", "Error"], 4: ["警告", "Warning"], 5: ["提示", "Notice"] };

function RuleTable({ rules, group }: { rules: InventoryRule[]; group: string | null }) {
  const { t } = useLang();
  const label = (k: string) => { const l = GROUP_LABELS[k]; return l ? t(l[0], l[1]) : k; };
  const shown = group ? rules.filter((r) => (group === "_rest" ? !foldGroups(ruleGroups(rules)).some((g) => g.key === ruleGroup(r)) : ruleGroup(r) === group)) : rules;
  return (
    <Table rowKey={(r) => String(r.id)} data={shown} size="small" hover border={false}
      pagination={{ pageSize: 10, sizeCanChange: false, hideOnSinglePage: true, showTotal: true }}
      noDataElement={<Empty>{t("这个网关没有加载规则。", "This Gateway loaded no rules.")}</Empty>}
      columns={[
        { title: t("规则号", "Rule"), dataIndex: "id", width: 120, render: (id: number) => <span className="gw-id-cell"><span className="mono">{id}</span><CopyButton text={String(id)} label={t("复制规则号", "Copy rule id")} /></span> },
        { title: t("类别", "Class"), dataIndex: "group", render: (_: unknown, r: InventoryRule) => label(ruleGroup(r)) },
        { title: t("阶段", "Phase"), dataIndex: "phase", width: 70, render: (v?: number) => <span className="num">{v ?? "—"}</span> },
        { title: t("严重度", "Severity"), dataIndex: "severity", width: 90, render: (v?: number | null) => {
          if (v === null || v === undefined) return <span className="faint">—</span>;
          const s = SEVERITY[v];
          return <span className={v <= 2 ? "gw-sev hi" : "gw-sev"}>{s ? t(s[0], s[1]) : v}</span>;
        } },
        { title: t("作用", "Effect"), dataIndex: "blocks", render: (_: unknown, r: InventoryRule) => (
          <span className="gw-eff">
            {r.removed && <Badge tone="muted" icon="minus">{t("已移除", "Removed")}</Badge>}
            {!r.removed && r.blocks && <Badge tone="bad" icon="ban">{t("会拦截", "Blocks")}</Badge>}
            {!r.removed && (r.control || r.steers) && <Badge tone="info" icon="sliders">{t("控制流程", "Control")}</Badge>}
            {!r.removed && !r.blocks && !r.control && !r.steers && <span className="faint">{t("计分", "Scores")}</span>}
          </span>
        ) },
        { title: t("标签", "Tags"), dataIndex: "tags", render: (v?: string[]) => <span className="gw-tagline mono" title={(v ?? []).join(" ")}>{(v ?? []).join("  ") || "—"}</span> },
      ]} />
  );
}

function Inventory({ inv }: { inv: RuleInventory }) {
  const { t } = useLang();
  const [group, setGroup] = useState<string | null>(null);
  const rules = inv.rules;
  const groups = foldGroups(ruleGroups(rules));
  const live = rules.filter((r) => !r.removed).length;
  const label = (k: string) => { const l = GROUP_LABELS[k]; return l ? t(l[0], l[1]) : k; };
  const notRunning = inv.not_running ?? [];
  return (
    <div className="gw-inv">
      <div className="gw-inv-top">
        <div className="gw-ring">
          {groups.length > 0 ? (
            <RingLegend label={t("规则按类别", "Rules by class")} outer={groups.map((g) => ({ key: g.key, label: label(g.key), count: g.count }))}
              center={{ value: compact(live), label: t("条在用", "in use") }} onPick={(k) => setGroup((cur) => (cur === k ? null : k))} />
          ) : <p className="faint">{t("没有在用的规则。", "No rule in use.")}</p>}
        </div>
        <dl className="gw-counts">
          <dt>{t("会拦截", "Can block")}</dt><dd className="num">{rules.filter((r) => !r.removed && r.blocks).length}</dd>
          <dt>{t("控制流程", "Control")}</dt><dd className="num">{rules.filter((r) => !r.removed && (r.control || r.steers)).length}</dd>
          <dt>{t("已移除", "Removed")}</dt><dd className="num">{rules.filter((r) => r.removed).length}</dd>
          <dt>{t("没有运行", "Not running")}</dt><dd className={`num${notRunning.length ? " bad" : ""}`}>{notRunning.length}</dd>
        </dl>
      </div>
      {notRunning.length > 0 && (
        <Alert type="warning" title={t("这些规则没有运行，相应的攻击不会被它们检出", "These rules do not run; what they detect is not detected by them")}
          content={<ul className="gw-list">{notRunning.map((r, i) => <li key={`${r.id}-${i}`}><span className="mono">{r.id ?? "?"}</span> <span className="dim">{r.reason}</span></li>)}</ul>} />
      )}
      <div className="gw-inv-bar">
        <span className="sec-t">{t("规则", "Rules")}</span>
        {group && (
          <span className="ap-chip">{label(group)}<button type="button" aria-label={t("清除这个筛选", "Clear this filter")} onClick={() => setGroup(null)}><I name="x" /></button></span>
        )}
        <span className="faint">{t("点环图或图例按类别筛选", "Click the ring or legend to filter by class")}</span>
      </div>
      <RuleTable rules={rules} group={group} />
      <div>
        <div className="sec-t">{t("规则来源", "Sources")}</div>
        <ul className="gw-src">
          {inv.sources.map((s, i) => (
            <li key={`${s.path}-${i}`}>
              <I name="book" /><span className="mono">{s.path ?? "—"}</span>
              {s.sha256 && <Tooltip content={s.sha256}><span className="faint mono">{s.sha256.slice(0, 12)}</span></Tooltip>}
              {s.sha256 && <CopyButton text={s.sha256} label={t("复制 SHA-256", "Copy SHA-256")} />}
            </li>
          ))}
          {inv.sources.length === 0 && <li className="faint">{t("没有记录来源", "No sources recorded")}</li>}
        </ul>
      </div>
    </div>
  );
}

// The effective settings of the attached routes, read once each, bounded like the app list.
// Keyed namespace/name: the Gateway's routes come from several namespaces. HTTP routes only,
// the one kind with a detail read; for the level, since the summary gives modes alone.
function useRouteDetails(attached: RouteSummary[] | undefined): Loaded<Map<string, Route | undefined>> {
  const { backend } = useApp();
  const list = (attached ?? []).filter((r) => !r.kind).slice(0, MAX_ROUTE_DETAILS);
  const key = list.map(routeKey).join(",");
  return useLoad(async () => {
    const got = await Promise.all(list.map((r) => backend.getRoute(r.metadata.namespace, r.metadata.name).catch(() => undefined)));
    return new Map(list.map((r, i) => [routeKey(r), got[i]]));
    // eslint-disable-next-line
  }, [backend, key]);
}

function routeKey(r: { metadata: { namespace: string; name: string } }): string {
  return `${r.metadata.namespace}/${r.metadata.name}`;
}

// Sign-in policies of each namespace the Gateway's HTTP routes live in. A namespace whose list
// fails or runs past a page maps to undefined, so its routes read as unknown, not as off.
const MAX_AUTH_NAMESPACES = 10;

function useAuthByNamespace(attached: RouteSummary[] | undefined): Loaded<Map<string, AuthPolicy[] | undefined> | null> {
  const { backend, info } = useApp();
  const namespaces = [...new Set((attached ?? []).filter((r) => !r.kind).map((r) => r.metadata.namespace))].sort().slice(0, MAX_AUTH_NAMESPACES);
  const key = namespaces.join(",");
  return useLoad(async () => {
    if (!info.authPolicies) return null;
    const got = await Promise.all(namespaces.map((ns) => backend.listAuthPolicies(ns).then((p) => (p.continue ? undefined : p.items), () => undefined)));
    return new Map(namespaces.map((ns, i) => [ns, got[i]]));
    // eslint-disable-next-line
  }, [backend, info.authPolicies, key]);
}

// A route's WAF mode and level on one Gateway. Rules may differ: one label would hide the
// weaker mode, so several read as mixed. undefined when this replica has no configuration
// for the Gateway yet, or nothing was read.
function levelOn(route: Route | undefined, gns: string, gname: string): string | undefined {
  const a = (route?.attachments ?? []).find((x) => x.gateway?.name === gname && (x.gateway?.namespace ?? route?.metadata.namespace) === gns);
  if (!a?.served) return undefined;
  const levels = [...new Set((a.rules ?? []).map((r) => r.waf?.level).filter((l): l is Level => l !== undefined))];
  return levels.length ? levels.join(" / ") : undefined;
}

// The summary's modes over inspected rules: several read as mixed, so the weaker one shows.
function modeOf(modes: Mode[] | undefined): Mode | "mixed" | undefined {
  if (!modes || modes.length === 0) return undefined;
  return modes.length === 1 ? modes[0] : "mixed";
}

// GatewayPolicies on this Gateway: listener parameters (timeouts, HTTP/2, header and
// connection limits). Read-only: kubectl writes them, within the bounds the API enforces.
function GatewayParams({ namespace, name }: { namespace: string; name: string }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const on = info.readOnlyPolicies?.includes("gatewaypolicies") ?? false;
  const state = useLoad(async () => (on ? backend.listReadOnlyPolicies("gatewaypolicies", namespace) : null), [backend, namespace, on]);
  if (!on) return null;
  return (
    <Panel title={t("网关参数", "Gateway parameters")} sub={t("指向本网关的 GatewayPolicy：超时、HTTP/2、请求头与连接数上限；只读，用 kubectl 修改", "GatewayPolicies on this Gateway: timeouts, HTTP/2, header and connection limits; read-only, change with kubectl")}>
      <Async state={state}>
        {(p) => {
          const mine = (p?.items ?? []).filter((x) => targetRefsOf(x.spec).some((r) => r.kind === "Gateway" && r.name === name));
          return (
            <div className="ap-eff">
              {p?.continue && <p className="faint">{t("策略较多，只看了前几页。", "Only the first pages of policies were read.")}</p>}
              {mine.length === 0 ? <Empty>{t("没有指向它的 GatewayPolicy，监听参数用安装时的默认值。", "No GatewayPolicy targets it; listener parameters are the installation's defaults.")}</Empty>
                : mine.map((x) => <ReadOnlyPolicyCard key={x.metadata.name} kind="gatewaypolicies" policy={x} />)}
            </div>
          );
        }}
      </Async>
    </Panel>
  );
}

interface PolicyRow {
  kind: "waf" | "access" | "auth";
  namespace: string;
  name: string;
  target: string;
  condition?: Condition;
  summary: string;
  link: string;
}

function targetsGateway(p: AnyPolicy, name: string): boolean {
  const r = p.spec.targetRef;
  return r.kind === "Gateway" && r.name === name;
}

function wafSummary(s: WAFPolicySpec, t: T): string {
  const parts = [s.mode && t(`模式 ${s.mode}`, `mode ${s.mode}`), s.level && t(`严格度 ${s.level}`, `level ${s.level}`)].filter(Boolean);
  return parts.length ? parts.join(" · ") : t("只改了其他字段", "Other fields only");
}

function accessSummary(s: AccessPolicySpec, t: T): string {
  return t(`放行 ${s.allow?.length ?? "未设"} · 拒绝 ${s.deny?.length ?? 0}`, `allow ${s.allow?.length ?? "unset"} · deny ${s.deny?.length ?? 0}`);
}

// Policies read from the Gateway's namespace and sign-in from the current one; a namespace
// the caller may not read says so rather than reading as "none".
function GatewayPolicies({ namespace, name, attached, auth, authError }: {
  namespace: string;
  name: string;
  attached: RouteSummary[] | undefined;
  auth: Map<string, AuthPolicy[] | undefined> | null | undefined;
  authError: string | undefined;
}) {
  const { backend } = useApp();
  const { t } = useLang();
  const waf = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  const access = useLoad(() => backend.listPolicies("access", namespace), [backend, namespace]);
  const routes = new Set((attached ?? []).filter((r) => !r.kind).map(routeKey));
  const authPolicies = [...(auth?.values() ?? [])].flatMap((x) => x ?? []);
  const authMissing = [...(auth?.entries() ?? [])].filter(([, x]) => x === undefined).map(([ns]) => ns);
  const rows: PolicyRow[] = [
    ...(waf.data?.items ?? []).filter((p) => targetsGateway(p, name)).map((p): PolicyRow => ({
      kind: "waf", namespace, name: p.metadata.name, target: `Gateway ${name}`, condition: p.status?.conditions?.[0],
      summary: wafSummary(p.spec as WAFPolicySpec, t), link: href.policy("waf", namespace, p.metadata.name),
    })),
    ...(access.data?.items ?? []).filter((p) => targetsGateway(p, name)).map((p): PolicyRow => ({
      kind: "access", namespace, name: p.metadata.name, target: `Gateway ${name}`, condition: p.status?.conditions?.[0],
      summary: accessSummary(p.spec as AccessPolicySpec, t), link: href.policy("access", namespace, p.metadata.name),
    })),
    ...authPolicies.filter((p) => routes.has(`${p.metadata.namespace}/${p.spec.targetRef.name}`)).map((p): PolicyRow => {
      const a = routeAuth([p], p.spec.targetRef.name);
      return {
        kind: "auth", namespace: p.metadata.namespace, name: p.metadata.name, target: `HTTPRoute ${p.spec.targetRef.name}`, condition: p.status?.conditions?.[0],
        summary: a ? authKindsText(a.kinds) : "—", link: href.auth,
      };
    }),
  ];
  const kindText = { waf: t("WAF", "WAF"), access: t("访问名单", "Access"), auth: t("身份认证", "Sign-in") };
  const problems = [
    waf.error && t(`读不到命名空间 ${namespace} 的 WAF 策略：${waf.error.message}`, `WAF policies in ${namespace} could not be read: ${waf.error.message}`),
    access.error && t(`读不到命名空间 ${namespace} 的访问策略：${access.error.message}`, `Access policies in ${namespace} could not be read: ${access.error.message}`),
    authError && t(`读不到身份认证策略：${authError}`, `Sign-in policies could not be read: ${authError}`),
    authMissing.length > 0 && t(`读不全这些命名空间的身份认证策略：${authMissing.join(", ")}`, `Sign-in policies could not be read in full for: ${authMissing.join(", ")}`),
    (waf.data?.continue || access.data?.continue) && t("策略较多，只看了第一页。", "Only the first page of policies was read."),
  ].filter((x): x is string => Boolean(x));
  return (
    <>
      {problems.map((m) => <p key={m} className="faint gw-pad">{m}</p>)}
      <Table rowKey={(r: PolicyRow) => `${r.kind}/${r.namespace}/${r.name}`} data={rows} pagination={false} hover border={false} loading={waf.loading || access.loading}
        noDataElement={<Empty>{t("没有直接指向这个网关的策略。它的路由仍按命名空间与路由自己的策略防护，见各应用的生效配置。", "No policy targets this Gateway directly. Its routes are still protected by namespace and route policies; see each application's effective settings.")}</Empty>}
        columns={[
          { title: t("类型", "Kind"), dataIndex: "kind", width: 110, render: (_: unknown, r: PolicyRow) => <Badge tone="info" icon={r.kind === "auth" ? "key" : r.kind === "access" ? "list" : "shield"}>{kindText[r.kind]}</Badge> },
          { title: t("策略", "Policy"), dataIndex: "name", render: (_: unknown, r: PolicyRow) => <a className="mono" href={r.link}>{r.namespace}/{r.name}</a> },
          { title: t("作用对象", "Target"), dataIndex: "target", render: (v: string) => <span className="mono">{v}</span> },
          { title: t("内容", "Settings"), dataIndex: "summary", render: (v: string) => <span className="dim">{v}</span> },
          { title: t("状态", "Status"), dataIndex: "condition", render: (_: unknown, r: PolicyRow) => <ConditionBadge c={r.condition} /> },
        ]} />
    </>
  );
}

// One request's events through this Gateway, of every route and namespace, also those naming
// no route (refused before routing); the server checks the caller may read them.
function GatewayRequestLookup({ namespace, name }: { namespace: string; name: string }) {
  const { backend } = useApp();
  const { t } = useLang();
  const [rid, setRid] = useState("");
  const list = useCallback((q: EventQuery) => backend.listGatewayEvents(namespace, name, q), [backend, namespace, name]);
  return (
    <Panel title={t("按请求 ID 查找", "Find by request ID")} sub={t("拦截页上的请求 ID；查经这个网关的事件，含没匹配到路由的", "The request ID on a block page; looks through this Gateway's events, also those matching no route")} flush>
      <RequestIdBox rid={rid} onFind={setRid} />
      {rid && <RequestLookup key={rid} rid={rid} list={list} />}
    </Panel>
  );
}

export function GatewayDetail({ namespace, name }: { namespace: string; name: string }) {
  const { backend, namespace: current, info } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.getGateway(namespace, name), [backend, namespace, name]);
  const rules = useLoad(() => backend.getRules(namespace, name), [backend, namespace, name]);
  // Routes of every kind and namespace on this Gateway, as far as the caller may list them;
  // the API leaves the rest out without counting them.
  const routes = useLoad(() => backend.listGatewayRoutes(namespace, name), [backend, namespace, name]);
  const ev = useNamespaceEvents();
  const { now } = useWindow();
  const attached = routes.data?.items;
  // Events are read for the top bar's namespace and name a route by name alone.
  const local = attached?.filter((r) => !r.kind && r.metadata.namespace === current);
  const hourly = local ? hitsOf(ev.data, local) : null;
  const total = hourly?.reduce((a, b) => a + b, 0);
  const times = useMemo(() => Array.from({ length: 24 }, (_, i) => new Date(Math.floor(now / HOUR) * HOUR - (23 - i) * HOUR).toISOString()), [now]);
  const noHits = noHitsText(info, ev, t);
  const rate = useRate(attached, t("你能看到的、挂到它的 HTTP 路由", "Its HTTP routes visible to you"));
  const details = useRouteDetails(attached);
  const auth = useAuthByNamespace(attached);
  return (
    <div className="gw">
      <Async state={state} rows={8}>
        {(g) => {
          const p = condition(g, "Programmed");
          const listeners = g.listeners ?? [];
          const served = listeners.filter((l) => l.served).length;
          const inv = rules.data;
          return (
            <>
              <section className="panel ap-hero">
                <div className="ap-hero-top">
                  <div className="ap-id">
                    <div className="ap-id-ic"><I name="server" /></div>
                    <div className="ap-id-b">
                      <div className="ap-id-t">
                        <h1>{name}</h1>
                        <ConditionBadge c={condition(g, "Accepted")} />
                        <ConditionBadge c={p} />
                      </div>
                      <div className="ap-facts">
                        <span><I name="layers" />{t("命名空间", "Namespace")} <b className="mono">{namespace}</b></span>
                        <span><I name="refresh" />{t("配置版本", "Config version")} <b className="mono">{g.configVersion ?? "—"}</b>{g.configVersion && <CopyButton text={g.configVersion} label={t("复制配置版本", "Copy config version")} />}</span>
                        <span><I name="lock" />{t("受信代理", "Trusted proxies")} <b>{(g.trustedProxies ?? []).length}</b></span>
                      </div>
                    </div>
                  </div>
                  <div className="gw-hero-r">
                    <span className="gw-qps">QPS <RateValue rate={rate} /></span>
                    <span className="gw-qps">{t("代理副本", "Proxies")} <ProxyCount g={g} /></span>
                    <a className="ap-linkbtn" href={href.gateways}>{t("← 全部网关", "← All Gateways")}</a>
                  </div>
                </div>
                {p?.status === "False" && p.message && <p className="gw-msg gw-pad"><I name="alert" />{p.message}</p>}
                <div className="ap-kpis gw-kpis">
                  <Kpi icon="layers" label={t("提供的监听", "Listeners served")} value={served} tone={served < listeners.length ? "warn" : undefined} foot={t(`共 ${listeners.length} 个`, `${listeners.length} in all`)} />
                  <Kpi icon="route" label={t("挂接的路由", "Attached routes")} value={attached?.length} atLeast={Boolean(routes.data?.continue || routes.data?.truncated)} missing={routes.error?.message ?? t("正在读取", "Reading")} foot={routes.data?.truncated ? t("你能看到的；只统计了前 100 个命名空间", "Visible to you; the first 100 namespaces only") : t("你能看到的，各种类、各命名空间", "Visible to you, of every kind and namespace")} />
                  <Kpi icon="book" label={t("在用规则", "Rules in use")} value={inv ? inv.rules.filter((r) => !r.removed).length : undefined} missing={rules.error?.message ?? t("正在读取", "Reading")} foot={inv ? t(`来自 ${inv.sources.length} 个文件`, `From ${inv.sources.length} files`) : ""} />
                  <Kpi icon="alert" tone="warn" label={t("没有运行", "Not running")} value={inv ? (inv.not_running ?? []).length : undefined} missing={rules.error?.message ?? t("正在读取", "Reading")} foot={t("引擎还不支持的规则", "Rules the engine cannot run yet")} />
                  <Kpi icon="pulse" tone="bad" label={t("24 小时攻击", "Attacks, 24 h")} value={total} atLeast={ev.data?.partial} missing={noHits ?? ""} href={href.attack("log")} foot={t(`经它、命名空间 ${current} 中的路由`, `Through its routes in ${current}`)} />
                </div>
              </section>

              <div className="row c21">
                <Panel title={t("24 小时攻击", "Attacks, 24 h")} sub={t(`按小时：命名空间 ${current} 中挂到它的路由上，拦截与本来会拦的请求`, `Per hour: blocked or would-block on its routes in ${current}`)}
                  actions={<a className="ap-linkbtn" href={href.attack("log")}>{t("攻击日志 →", "Attack log →")}</a>}>
                  {!info.eventStore ? <NotEnabled what={t("攻击曲线", "Attack curve")} />
                    : hourly ? (total ? <Trend times={times} step={HOUR} series={[{ name: t("攻击", "Attacks"), values: hourly, color: 1 }]} height={220} label={t("24 小时攻击", "Attacks over 24 hours")} />
                      : <Empty kind="quiet">{t("过去 24 小时没有经它的攻击。有拦截或本来会拦的请求时，曲线会出现在这里。", "No attacks through it in the last 24 hours. Blocked or would-block requests appear here as a curve.")}</Empty>)
                    : ev.error ? <p className="faint">{t(`读取事件失败：${ev.error.message}`, `Reading events failed: ${ev.error.message}`)}</p> : <p className="faint">{t("读取中…", "Reading…")}</p>}
                </Panel>
                <Panel title={t("状态", "Conditions")} sub={t("本副本最近一次构建的结果", "This replica's last build")}>
                  <Conditions list={g.conditions ?? []} />
                </Panel>
              </div>

              {info.eventStore && <GatewayRequestLookup namespace={namespace} name={name} />}

              <Panel title={t("监听", "Listeners")} sub={t("协议、端口、域名、证书与客户端证书校验；状态来自网关的监听状态", "Protocol, port, host, certificates and client certificate checks; state from the Gateway's listener status")} flush>
                <Table rowKey={(l) => l.name ?? `${l.protocol}-${l.port}`} data={listeners} pagination={false} hover border={false}
                  noDataElement={<Empty>{t("这个网关没有监听。", "This Gateway has no listeners.")}</Empty>}
                  columns={[
                    { title: t("名称", "Name"), dataIndex: "name", render: (v?: string) => <span className="mono">{v ?? "—"}</span> },
                    { title: t("协议", "Protocol"), dataIndex: "protocol", render: (_: unknown, l: Listener) => (
                      <span className="gw-waf"><ListenerChip l={{ ...l, hostname: undefined }} />{l.tlsMode && <span className="dim">{l.tlsMode === "Passthrough" ? t("透传", "Passthrough") : t("终结", "Terminate")}</span>}</span>
                    ) },
                    { title: t("端口", "Port"), dataIndex: "port", render: (v?: number) => <span className="num">{v ?? "—"}</span> },
                    { title: t("域名", "Hostname"), dataIndex: "hostname", render: (v?: string) => v ? <span className="gw-id-cell"><span className="mono">{v}</span><CopyButton text={v} /></span> : <span className="faint">{t("任意", "Any")}</span> },
                    { title: t("证书", "Certificates"), dataIndex: "certificates", render: (v: string[] | undefined, l: Listener) => (v ?? []).length
                      ? <span className="gw-certs">{(v ?? []).map((c) => <span key={c}><span className="mono" title={t("Secret 名；证书内容不经过控制台", "A Secret's name; its contents never pass the console")}><I name="lock" />{c}</span><CertExpiry e={expiryOf(c, g.metadata.namespace, l.certificateExpiry)} /></span>)}{g.certificatesStale && <span className="faint" title={t("证书列表没能重新读取，到期时间是之前读到的", "The certificates could not be read again; the expiry shown was read before")}>{t("（可能已过时）", " (may be out of date)")}</span>}</span>
                      : <span className="faint">—</span> },
                    { title: t("客户端证书", "Client certificates"), dataIndex: "clientValidation", render: (v?: Listener["clientValidation"]) => v
                      ? <Tooltip content={t("校验客户端证书（mTLS）；CA 只显示 ConfigMap 名", "Client certificates are checked (mTLS); CAs by ConfigMap name only")}>
                          <span className="gw-certs"><Badge tone="info" icon="lock">{v.mode ?? "AllowValidOnly"}</Badge>{(v.caCertificates ?? []).map((c) => <span key={c} className="mono">{c}</span>)}</span>
                        </Tooltip>
                      : <span className="faint">{t("不校验", "Not checked")}</span> },
                    { title: t("允许的路由", "Routes from"), dataIndex: "routesFrom", render: (v?: Listener["routesFrom"]) => <RoutesFrom v={v} /> },
                    { title: t("状态", "State"), dataIndex: "served", render: (_: unknown, l: Listener) => <ListenerState l={l} /> },
                  ]} />
              </Panel>

              <Panel title={t("指向本网关的策略", "Policies on this Gateway")}
                sub={t(`目标是这个网关的 WAF 与访问策略（命名空间 ${namespace}），以及挂到它的 HTTP 路由的身份认证`, `WAF and access policies targeting this Gateway (namespace ${namespace}), and sign-in on its HTTP routes`)} flush>
                <GatewayPolicies namespace={namespace} name={name} attached={attached} auth={auth.data} authError={auth.error?.message} />
              </Panel>

              <GatewayParams namespace={namespace} name={name} />

              <Panel title={t("挂接的路由", "Attached routes")} sub={t("挂到这个网关的各种路由，跨命名空间；你没有权限看的不显示也不计数", "Routes of every kind on this Gateway, across namespaces; those you may not see are neither shown nor counted")} flush>
                <Async state={routes}>
                  {() => (
                    <Table rowKey={(r: RouteSummary) => `${r.kind ?? "HTTPRoute"}/${routeKey(r)}`} data={attached ?? []} pagination={(attached?.length ?? 0) > 20 ? { pageSize: 20, size: "small" } : false} hover border={false}
                      noDataElement={<Empty>{t("没有你能看到的、挂到它的路由。", "No route visible to you is attached to it.")}</Empty>}
                      columns={[
                        { title: t("路由", "Route"), dataIndex: "metadata.name", render: (_: unknown, r: RouteSummary) => (
                          <span className="gw-route">
                            <span className="ap-tag">{r.kind ?? "HTTPRoute"}</span>
                            {r.kind ? <span className="mono">{routeKey(r)}</span> : <a className="mono" href={href.app(r.metadata.namespace, r.metadata.name)}>{routeKey(r)}</a>}
                          </span>
                        ) },
                        { title: t("监听", "Listeners"), dataIndex: "sections", render: (_: unknown, r: RouteSummary) => {
                          const s = r.gateways?.[0]?.sectionNames;
                          return s ? <span className="mono">{s.join(", ")}</span> : <Tooltip content={t("没有指定监听：挂到它能挂的每个监听", "No listener named: attached to every listener it fits")}><span className="faint">{t("全部", "All")}</span></Tooltip>;
                        } },
                        { title: t("域名", "Hosts"), dataIndex: "hostnames", render: (v?: string[]) => <span className="mono">{(v ?? []).join(", ") || "—"}</span> },
                        { title: t("被接受", "Accepted"), dataIndex: "gateways", render: (_: unknown, r: RouteSummary) => (r.gateways?.[0]?.accepted ? <Badge tone="good">{t("是", "Yes")}</Badge> : <Badge tone="bad">{t("否", "No")}</Badge>) },
                        { title: t("状态", "State"), dataIndex: "state", render: (_: unknown, r: RouteSummary) => r.kind === "TLSRoute" || r.kind === "TCPRoute"
                          ? <Tooltip content={t("TLS、TCP 路由直接转发，不过 WAF，没有规则状态", "TLS and TCP routes forward without the WAF, so they have no rule state")}>
                              <span>{r.gateways?.[0]?.served ? <Badge tone="muted">{t("只转发", "Forwarded")}</Badge> : <Badge tone="muted">{t("未知", "Unknown")}</Badge>}</span>
                            </Tooltip>
                          : <StateBadge state={summaryState(r)} /> },
                        { title: t("WAF 模式", "WAF mode"), dataIndex: "mode", render: (_: unknown, r: RouteSummary) => {
                          if (r.kind === "TLSRoute" || r.kind === "TCPRoute") return <span className="faint">{t("不检查", "Not inspected")}</span>;
                          const g0 = r.gateways?.[0];
                          if (!g0?.served) return <Tooltip content={t("本副本还没有这个网关的配置", "This replica has no configuration for the Gateway yet")}><span className="faint">—</span></Tooltip>;
                          const mode = modeOf(g0.wafModes);
                          if (!mode) return <Tooltip content={t("没有被检查的规则", "No rule is inspected")}><span className="faint">{t("不检查", "Not inspected")}</span></Tooltip>;
                          const level = r.kind ? undefined : levelOn(details.data?.get(routeKey(r)), namespace, name);
                          return (
                            <Tooltip content={mode === "mixed" ? t(`各规则模式不同：${(g0.wafModes ?? []).join("、")}`, `Rules differ: ${(g0.wafModes ?? []).join(", ")}`) : undefined}>
                              <span className="gw-waf"><ModeBadge mode={mode} />{level && <span className="dim">{level}</span>}</span>
                            </Tooltip>
                          );
                        } },
                        { title: t("身份认证", "Sign-in"), dataIndex: "auth", render: (_: unknown, r: RouteSummary) => {
                          if (r.kind) return <span className="faint">—</span>;
                          const a = routeAuth(auth.data?.get(r.metadata.namespace), r.metadata.name);
                          if (a === undefined) return <Tooltip content={!info.authPolicies ? t("集群里没有 AuthPolicy", "No AuthPolicy in the cluster") : auth.error ? auth.error.message : auth.data ? t("读不到这个命名空间的身份认证策略", "This namespace's sign-in policies could not be read") : t("正在读取", "Reading")}><span className="faint">—</span></Tooltip>;
                          if (a === null) return <span className="faint">{t("未开启", "Off")}</span>;
                          return <a href={href.auth}><Badge tone={a.failing ? "warn" : "good"} icon={a.failing ? "alert" : "key"}>{authKindsText(a.kinds)}</Badge></a>;
                        } },
                        { title: t("24 小时攻击", "Attacks, 24 h"), dataIndex: "attacks", width: 200, render: (_: unknown, r: RouteSummary) => {
                          if (r.kind || r.metadata.namespace !== current) return <Tooltip content={r.kind ? t("只统计 HTTP 路由", "HTTP routes only") : t(`攻击按顶栏的命名空间读，切到 ${r.metadata.namespace} 可以看`, `Attacks are read for the top bar's namespace; switch to ${r.metadata.namespace} to see these`)}><span className="faint">—</span></Tooltip>;
                          if (!ev.data) return <span className="faint">{noHits}</span>;
                          const h = ev.data.byRoute.get(r.metadata.name);
                          return (
                            <span className="ap-sparkcell">
                              <span className="ls-spark"><Spark values={h?.hourly ?? new Array<number>(24).fill(0)} off={!h?.total} /></span>
                              <span className={`num${h?.total ? " ap-bad" : " faint"}`}>{h?.total ?? 0}</span>
                            </span>
                          );
                        } },
                      ]} />
                  )}
                </Async>
                {routes.data?.continue && <p className="faint gw-pad">{t("路由较多，只看了前几页。", "Only the first pages of routes were read.")}</p>}
                {routes.data?.truncated && <p className="faint gw-pad">{t("只统计了前 100 个命名空间（按名字排序）里你能看到的路由，更多命名空间里的没有列出。", "Only routes visible to you in the first 100 namespaces by name are listed; those in further namespaces are not.")}</p>}
              </Panel>

              <Panel title={t("规则清单", "Rule inventory")} sub={t("这个网关实际加载的规则", "The rules this Gateway actually loaded")}
                actions={<Button size="small" href={href.rules} icon={<I name="book" />}>{t("规则库", "Rule library")}</Button>}>
                <Async state={rules}>{(i) => <Inventory inv={i} />}</Async>
              </Panel>

              <Panel title={t("受信代理", "Trusted proxies")} sub={t("网关前面的代理的地址段。只有连接的对端落在这些地址段里，才从右往左读 X-Forwarded-For 认定客户端地址；直连网关的客户端写什么转发头都没用。只填代理自己的地址。", "Address ranges of the proxies in front of the Gateway. Only when the connection's peer is in these ranges is X-Forwarded-For read, from the right, to find the client; a client connecting directly is its own connection whatever it sends. List the proxies' own addresses only.")}>
                {(g.trustedProxies ?? []).length === 0 ? (
                  <p className="faint">{t("没有配置：客户端地址就是连接的对端。", "None configured: the client address is the connection's peer.")}</p>
                ) : (
                  <ul className="gw-proxies">
                    {(g.trustedProxies ?? []).map((c) => <li key={c}><span className="mono">{c}</span><CopyButton text={c} /></li>)}
                  </ul>
                )}
              </Panel>
            </>
          );
        }}
      </Async>
    </div>
  );
}
