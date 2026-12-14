import { Button, Dropdown, Input, Menu, Message, Radio, Select, Tooltip } from "@arco-design/web-react";
import { useMemo, useState } from "react";
import type { AnyPolicy, AuthPolicy, Gateway, Mode, Route, RouteSummary } from "../../api/types.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { I, type IconName } from "../../components/icons.tsx";
import { Async, Badge, Empty, KpiIcon, NotEnabled, PageHead } from "../../components/ui.tsx";
import { compact } from "../../lib/events.ts";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { CATEGORIES } from "../../lib/reasons.ts";
import { href } from "../../lib/route.ts";
import { minuteIso, routeTotals, trafficOn, type TrafficNumbers } from "../../lib/traffic.ts";
import { Kpi } from "./detailParts.tsx";
import { HOUR, listEvents, modeCounts, type ListEvents, type RouteHits } from "./listData.ts";
import { blockedPerRoute, blockedSince, blockSourceText, type BlockCount } from "../../lib/blocks.ts";
import { appMode, features, ownPolicies, redirectOnly, routeAuth, summaryState } from "./model.ts";
import { AppWizard } from "./AppWizard.tsx";
import { OtherRoutes } from "./OtherRoutes.tsx";
import { FeaturePills, ModeBadge, Spark, StateBadge, modeLabel } from "./parts.tsx";
import "./list.css";

// The route list carries no effective settings, so cards read each route once. Bounded, to stay
// within the caller's rate limit; beyond it cards say "unknown" rather than guess.
const MAX_CARD_DETAILS = 24;
// One page of the management API: the sparklines count what one page holds.
const EVENT_LIMIT = 500;

type Filter = "all" | Mode;
type Sort = "name" | "attacks";

type Blocks = BlockCount;

// The listeners the route is on: those it names, or every served one when it names none.
function listenersOf(g: Gateway | undefined, sections: string[] | undefined): string {
  return (g?.listeners ?? [])
    .filter((l) => l.served && (!sections || (l.name !== undefined && sections.includes(l.name))))
    .map((l) => `${l.port ?? "?"}/${l.protocol ?? "?"}`).join("  ");
}

function AppCard({ s, route, policies, auth, gateways, traffic, noTraffic, blocks, noBlocks, hits, noHits }: {
  s: RouteSummary;
  route: Route | undefined;
  policies: AnyPolicy[] | undefined;
  auth: AuthPolicy[] | undefined;
  gateways: Map<string, Gateway>;
  // null: nothing to show, so the card says why (noTraffic) instead of guessing.
  traffic: TrafficNumbers | null;
  noTraffic: string;
  blocks: Blocks | null;
  // Why blocks is null: no store, still loading, or the read failed.
  noBlocks: string;
  hits: RouteHits | null | undefined;
  noHits: string | null;
}) {
  const { t } = useLang();
  const ns = s.metadata.namespace;
  const name = s.metadata.name;
  const mode = appMode(route);
  const own = policies ? ownPolicies(policies, name)[0] : undefined;
  const open = href.app(ns, name);
  const go = (key: string) => {
    if (key === "open") location.hash = open;
    else if (key === "events") location.hash = href.app(ns, name, "events");
    else if (key === "advanced") location.hash = href.app(ns, name, "advanced");
    else if (key === "policy" && own) location.hash = href.policy("waf", ns, own.metadata.name);
  };
  const atk = hits?.total ?? 0;
  const catText = (k: string) => {
    const c = CATEGORIES[k];
    return c ? t(c.zh, c.en) : k === "other" ? t("其他", "Other") : k;
  };
  return (
    <article className={`ls-card m-${mode ?? "unknown"}`}>
      <div className="ls-side">
        <span className="ls-ic"><I name="globe" /></span>
        {redirectOnly(route) ? <Badge tone="muted" icon={null}>{t("仅跳转", "Redirect only")}</Badge> : <ModeBadge mode={mode} />}
        <div className="ls-nums">
          <div>
            <span className="lbl">{t("今日请求", "Requests")}</span>
            {traffic
              ? <Tooltip content={t(`今日 ${traffic.requests.toLocaleString()} 个请求，来自网关每分钟的汇总，晚一两分钟${traffic.partial ? "；有网关的汇总没到，是下限" : ""}`, `${traffic.requests.toLocaleString()} today, from the gateways' summaries a minute, a minute or two behind${traffic.partial ? "; some summaries are missing, so at least this" : ""}`)}><b className="num">{traffic.partial ? "≥" : ""}{compact(traffic.requests)}</b></Tooltip>
              : <Tooltip content={noTraffic}><b className="faint">—</b></Tooltip>}
          </div>
          <div>
            <span className="lbl">{t("今日拦截", "Blocked")}</span>
            {blocks ? (
              <Tooltip content={t(`今日拦截 ${blocks.count.toLocaleString()} 次，`, `${blocks.count.toLocaleString()} blocked today, `) + blockSourceText(blocks, t)}>
                <b className={`num${blocks.count ? " bad" : ""}`}>{blocks.partial ? "≥" : ""}{compact(blocks.count)}</b>
              </Tooltip>
            ) : <Tooltip content={noBlocks}><b className="faint">—</b></Tooltip>}
          </div>
        </div>
      </div>
      <div className="ls-main">
        <div className="ls-hd">
          {/* The name link stretches over the card; the buttons sit above it. */}
          <a className="ls-name" href={open} title={name}>{name}</a>
          <StateBadge state={summaryState(s)} />
          <span className="grow" />
          <Tooltip content={t("攻击日志", "Attack log")}>
            <a className="ls-act" href={href.app(ns, name, "events")} aria-label={t("这个应用的攻击日志", "This application's attack log")}><I name="list" /></a>
          </Tooltip>
          <Dropdown trigger="click" position="br" droplist={
            <Menu onClickMenuItem={go}>
              <Menu.Item key="open">{t("打开详情", "Open")}</Menu.Item>
              <Menu.Item key="events">{t("攻击日志", "Attack log")}</Menu.Item>
              <Menu.Item key="advanced">{t("生效配置", "Effective settings")}</Menu.Item>
              <Menu.Item key="policy" disabled={!own}>{own ? t("编辑它的 WAF 策略", "Edit its WAF policy") : t("没有自己的 WAF 策略", "No WAF policy of its own")}</Menu.Item>
            </Menu>
          }>
            <button type="button" className="ls-act" aria-label={t("更多操作", "More actions")}><I name="more" /></button>
          </Dropdown>
        </div>
        <dl className="ls-meta">
          <dt><I name="globe" />{t("域名", "Hosts")}</dt>
          <dd className="mono" title={(s.hostnames ?? []).join(", ")}>{(s.hostnames ?? []).join(", ") || t("所有域名", "Any host")}</dd>
          <dt><I name="server" />{t("网关", "Gateway")}</dt>
          <dd>
            {(s.gateways ?? []).length === 0 && <span className="faint">{t("未挂接", "Not attached")}</span>}
            {(s.gateways ?? []).map((g) => {
              const gns = g.gateway.namespace ?? ns;
              const key = `${gns}/${g.gateway.name ?? "?"}`;
              const ports = listenersOf(gateways.get(key), g.sectionNames);
              return (
                <span key={key} className="ls-gw">
                  {g.gateway.name
                    ? <a className="mono ls-gwlink" href={href.gateway(gns, g.gateway.name)} title={key}>{g.gateway.name}</a>
                    : <span className="mono">?</span>}
                  {ports && <span className="ls-ports mono">{ports}</span>}
                </span>
              );
            })}
          </dd>
          {hits && hits.classes.length > 0 && (
            <>
              <dt><I name="alert" />{t("主要攻击", "Top attacks")}</dt>
              <dd>
                {hits.classes.slice(0, 3).map((c) => (
                  <span key={c.key} className="ls-top">{catText(c.key)} <b>{c.count}</b></span>
                ))}
              </dd>
            </>
          )}
        </dl>
        <FeaturePills f={features(route, policies)} auth={routeAuth(auth, name)} />
      </div>
      <div className="ls-foot">
        <span className="ls-foot-l"><I name="pulse" />{t("24 小时攻击", "Attacks, 24 h")}</span>
        {hits !== null && noHits === null ? (
          <Tooltip content={t(`拦截与本来会拦 ${atk.toLocaleString()} 次，按小时`, `${atk.toLocaleString()} blocked or would-block, per hour`)}>
            <span className="ls-spark"><Spark values={hits?.hourly ?? new Array<number>(24).fill(0)} off={atk === 0} /></span>
          </Tooltip>
        ) : <span className="ls-spark faint">{noHits}</span>}
        <b className={`num${atk ? " bad" : " faint"}`}>{hits !== null && noHits === null ? compact(atk) : "—"}</b>
      </div>
    </article>
  );
}

function ModeTile({ icon, tone, label, value, on, onClick, foot }: { icon: IconName; tone: "brand" | "ok" | "warn"; label: string; value: number | undefined; on: boolean; onClick: () => void; foot: string }) {
  return (
    <button type="button" className={`ap-kpi ls-kpi${on ? " on" : ""}`} aria-pressed={on} onClick={onClick}>
      <span className="l"><KpiIcon name={icon} tone={tone} />{label}</span>
      <span className="v">{value === undefined ? <span className="faint">—</span> : <CountUp value={value} />}</span>
      <span className="f">{foot}</span>
    </button>
  );
}

export function AppList() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [sort, setSort] = useState<Sort>("name");
  const [adding, setAdding] = useState(false);
  const routes = useLoad(() => backend.listRoutes(namespace), [backend, namespace]);
  const names = useMemo(() => (routes.data?.items ?? []).slice(0, MAX_CARD_DETAILS).map((r) => r.metadata.name), [routes.data]);
  const key = names.join("\n");
  const details = useLoad(async () => {
    const got = await Promise.all(names.map((n) => backend.getRoute(namespace, n).catch(() => undefined)));
    return new Map(names.map((n, i) => [n, got[i]]));
    // eslint-disable-next-line
  }, [backend, namespace, key]);
  const policies = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  // Listener ports on the cards; a failed read only leaves them out.
  const gateways = useLoad(async () => {
    const p = await backend.listGateways().catch(() => null);
    return new Map((p?.items ?? []).map((g) => [`${g.metadata.namespace}/${g.metadata.name}`, g]));
  }, [backend]);
  // Fixed per visit, so re-rendering does not refetch with a moving window.
  const { now, since, since24 } = useMemo(() => {
    const n = Date.now();
    const d = new Date(n);
    d.setHours(0, 0, 0, 0);
    return { now: n, since: d.toISOString(), since24: new Date(n - 24 * HOUR).toISOString() };
  }, []);
  const events = useLoad(async (): Promise<ListEvents | null> => {
    if (!info.eventStore) return null;
    const p = await backend.listEvents(namespace, { type: "blocked", since: since24, limit: EVENT_LIMIT });
    return listEvents(p.items, Boolean(p.continue), now, since);
  }, [backend, namespace, info.eventStore, since24, since, now]);
  // Requests per card from the traffic statistics, for the routes whose details are read.
  const counting = trafficOn(info);
  const totals = useLoad(async () => (counting ? routeTotals(backend, namespace, names, minuteIso(Date.parse(since))) : null),
    // eslint-disable-next-line
    [backend, namespace, key, counting, since]);
  // Sign-in per card; without AuthPolicy in the cluster the pills say unknown.
  const auth = useLoad(async () => (info.authPolicies ? backend.listAuthPolicies(namespace) : null), [backend, namespace, info.authPolicies]);
  const authItems = auth.data && !auth.data.continue ? auth.data.items : undefined;
  const traffic = (name: string): TrafficNumbers | null => totals.data?.get(name) ?? null;
  const noTraffic = (name: string): string => {
    if (!counting) return t("流量统计没有开启，数不出请求", "Traffic statistics are off, so requests are not counted");
    if (totals.error) return t(`读取流量失败：${totals.error.message}`, `Reading traffic failed: ${totals.error.message}`);
    if (!totals.data) return t("正在读取流量…", "Reading traffic…");
    if (!names.includes(name)) return t(`只读了前 ${MAX_CARD_DETAILS} 个应用的流量`, `Traffic was read for the first ${MAX_CARD_DETAILS} applications`);
    return t("读取这个应用的流量失败", "Reading this application's traffic failed");
  };
  // Counted on the server, per card and for the namespace: the same figure as every other
  // page shows for the same range.
  const cardBlocks = useLoad(async () => (info.eventStore ? blockedPerRoute(backend, info, namespace, names, since) : null),
    // eslint-disable-next-line
    [backend, namespace, key, info.eventStore, since]);
  const allBlocks = useLoad(async () => (info.eventStore ? blockedSince(backend, info, namespace, since) : null), [backend, namespace, info.eventStore, since]);
  const blocks = (name: string): Blocks | null => cardBlocks.data?.get(name) ?? null;
  const blockError = cardBlocks.error ?? allBlocks.error;
  const noBlocks = !info.eventStore
    ? t("没有事件存储，数不出拦截", "No event store to count blocks from")
    : blockError
      ? t(`读取拦截数失败：${blockError.message}`, `Reading the blocks failed: ${blockError.message}`)
      : cardBlocks.data
        ? t(`只数了前 ${MAX_CARD_DETAILS} 个应用`, `Counted for the first ${MAX_CARD_DETAILS} applications`)
        : t("正在读取拦截数…", "Reading the blocks…");
  const noHits = !info.eventStore ? t("没有事件存储", "No event store") : events.error ? t("读取失败", "Read failed") : events.data ? null : t("读取中…", "Reading…");
  // An incomplete list cannot say "no challenge anywhere", so pills fall back to unknown.
  const policyItems = policies.data && !policies.data.continue ? policies.data.items : undefined;

  const all = routes.data?.items ?? [];
  const counts = useMemo(() => modeCounts(all.map((r) => r.metadata.name), details.data), [all, details.data]);
  // Known only for the routes whose details are read.
  const redirects = useMemo(() => all.filter((r) => redirectOnly(details.data?.get(r.metadata.name))).length, [all, details.data]);
  const modesKnown = details.data !== undefined;
  const otherFoot = (n: number) => (n ? t(`另有 ${n} 个混合或未知`, `${n} more mixed or unknown`) : t("点按只看这些", "Click to show only these"));

  return (
    <div className="ls">
      {adding && (
        <AppWizard existing={routes.data?.items ?? []} onClose={() => setAdding(false)}
          onDone={(name) => { setAdding(false); Message.success(t(`已创建应用 ${name}，挂上网关后会出现在列表里。`, `Application ${name} created; it shows here once a Gateway accepts it.`)); routes.reload(); policies.reload(); }} />
      )}
      <PageHead
        title={t("防护应用", "Applications")}
        sub={t("每个应用对应一条路由（HTTPRoute）及其防护配置", "Each application is a route (HTTPRoute) and its protection")}
        actions={
          <>
            <Button icon={<I name="gear" />} href={href.settings("protection")}>{t("全局配置", "Global settings")}</Button>
            <Button icon={<I name="plus" />} href={href.policyNew("waf", namespace)} disabled={!info.writable}>{t("添加防护策略", "Add a WAF policy")}</Button>
            <Button type="primary" icon={<I name="plus" />} onClick={() => setAdding(true)} disabled={!info.writable || info.mode === "file"}>{t("添加应用", "Add an application")}</Button>
          </>
        }
      />
      <section className="panel ls-kpis">
        <Kpi icon="app" label={t("应用", "Applications")} value={routes.data ? all.length - redirects : undefined} atLeast={Boolean(routes.data?.continue)}
          missing={t("正在读取", "Reading")} foot={redirects ? t(`命名空间 ${namespace}；另有 ${redirects} 条仅跳转的路由不算`, `Namespace ${namespace}; ${redirects} redirect-only routes not counted`) : t(`命名空间 ${namespace}`, `Namespace ${namespace}`)} />
        <ModeTile icon="shield" tone="ok" label={t("防护中", "Protecting")} value={modesKnown ? counts.Block : undefined} on={filter === "Block"} onClick={() => setFilter(filter === "Block" ? "all" : "Block")} foot={t("发现攻击即拦截", "Attacks are blocked")} />
        <ModeTile icon="eye" tone="warn" label={t("观察中", "Observing")} value={modesKnown ? counts.Observe : undefined} on={filter === "Observe"} onClick={() => setFilter(filter === "Observe" ? "all" : "Observe")} foot={t("只记录不拦截", "Recorded, not blocked")} />
        <ModeTile icon="minus" tone="brand" label={t("已关闭", "Off")} value={modesKnown ? counts.Off : undefined} on={filter === "Off"} onClick={() => setFilter(filter === "Off" ? "all" : "Off")} foot={otherFoot(counts.other)} />
        <Kpi icon="ban" tone="bad" label={t("今日拦截", "Blocked today")} value={allBlocks.data ? allBlocks.data.count : undefined} atLeast={allBlocks.data?.partial}
          missing={noBlocks} href={href.attack("log")}
          foot={allBlocks.data ? blockSourceText(allBlocks.data, t) : t("需要事件存储", "Needs the event store")} />
      </section>
      {!info.eventStore && <NotEnabled what={t("今日拦截与攻击曲线", "Blocks today and attack curves")} />}
      <div className="panel ls-bar">
        <span className="ls-count">{t(`共 ${all.length}${routes.data?.continue ? "+" : ""} 个应用`, `${all.length}${routes.data?.continue ? "+" : ""} applications`)}</span>
        <Input allowClear prefix={<I name="search" />} className="ls-search" placeholder={t("搜索名称、域名", "Search names, hosts")} value={q} onChange={setQ} />
        <Radio.Group type="button" value={filter} onChange={(v: Filter) => setFilter(v)}
          options={[
            { value: "all", label: t("全部", "All") },
            { value: "Block", label: `${modeLabel("Block", t)}${modesKnown ? ` ${counts.Block}` : ""}` },
            { value: "Observe", label: `${modeLabel("Observe", t)}${modesKnown ? ` ${counts.Observe}` : ""}` },
            { value: "Off", label: `${modeLabel("Off", t)}${modesKnown ? ` ${counts.Off}` : ""}` },
          ]} />
        <span className="grow" />
        <Select className="ls-sort" value={sort} onChange={(v: Sort) => setSort(v)} disabled={!events.data && sort === "name"}
          options={[{ value: "name", label: t("按名称", "By name") }, { value: "attacks", label: t("按 24 小时攻击", "By attacks, 24 h") }]} />
      </div>
      <Async state={routes} rows={6}>
        {(d) => {
          if (d.items.length === 0) {
            return (
              <div className="panel ls-empty">
                <Empty>{t(`命名空间 ${namespace} 下没有路由。在 Kubernetes 里创建 HTTPRoute 并挂到网关后，它会作为一个应用出现在这里。`, `No routes in ${namespace}. Create an HTTPRoute attached to a Gateway in Kubernetes and it appears here as an application.`)}</Empty>
              </div>
            );
          }
          const needle = q.trim().toLowerCase();
          const rows = d.items.filter((r) => {
            const textOk = !needle || r.metadata.name.toLowerCase().includes(needle) || (r.hostnames ?? []).some((h) => h.toLowerCase().includes(needle));
            return textOk && (filter === "all" || appMode(details.data?.get(r.metadata.name)) === filter);
          });
          if (sort === "attacks" && events.data) {
            const n = (r: RouteSummary) => events.data?.byRoute.get(r.metadata.name)?.total ?? 0;
            rows.sort((a, b) => n(b) - n(a) || a.metadata.name.localeCompare(b.metadata.name));
          }
          return (
            <>
              {d.items.length > MAX_CARD_DETAILS && (
                <p className="dim">{t(`只读了前 ${MAX_CARD_DETAILS} 条路由的生效配置，其余卡片的模式显示为未知。`, `Effective settings were read for the first ${MAX_CARD_DETAILS} routes; the rest show an unknown mode.`)}</p>
              )}
              {events.data?.partial && (
                <p className="dim">{t(`过去 24 小时的事件超过一页（${EVENT_LIMIT} 条），卡片上的攻击数是下限。`, `More than one page (${EVENT_LIMIT}) of events in the last 24 hours; attack counts on the cards are lower bounds.`)}</p>
              )}
              <div className="ls-grid">
                {rows.map((r) => (
                  <AppCard key={r.metadata.name} s={r} route={details.data?.get(r.metadata.name)} policies={policyItems} auth={authItems} gateways={gateways.data ?? new Map()}
                    traffic={traffic(r.metadata.name)} noTraffic={noTraffic(r.metadata.name)} blocks={blocks(r.metadata.name)} noBlocks={noBlocks}
                    hits={events.data ? (events.data.byRoute.get(r.metadata.name) ?? undefined) : null} noHits={noHits} />
                ))}
                <div className="ap-add ls-add">
                  <span className="ic"><I name="plus" /></span>
                  <b>{t("添加应用", "Add an application")}</b>
                  <p>{t("应用就是 Kubernetes 里的路由（HTTPRoute）。向导选一个网关监听器、填域名和后端 Service，就建好路由和观察模式的 WAF 策略；用 kubectl 建的也会自动出现。", "An application is a Kubernetes route (HTTPRoute). The wizard takes a Gateway listener, hostnames and a backend Service, and creates the route with a WAF policy in Observe mode; routes made with kubectl appear too.")}</p>
                  <Button size="small" type="outline" onClick={() => setAdding(true)} disabled={!info.writable || info.mode === "file"}>{t("添加应用", "Add an application")}</Button>
                </div>
              </div>
              {rows.length === 0 && (
                <div className="panel ls-empty">
                  <Empty kind="filter">
                    {t("没有符合条件的应用。换个关键词，或把模式筛选切回「全部」。", "No application matches. Try other words, or set the mode filter back to All.")}
                    {" "}
                    <Button size="mini" type="text" onClick={() => { setQ(""); setFilter("all"); }}>{t("清除筛选", "Clear filters")}</Button>
                  </Empty>
                </div>
              )}
            </>
          );
        }}
      </Async>
      <OtherRoutes />
    </div>
  );
}
