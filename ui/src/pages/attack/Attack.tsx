import { Button, Input, Select, Table, Tooltip } from "@arco-design/web-react";
import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { Sparkline } from "../../components/charts.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Empty, Guide, NotEnabled, PageTabs, Panel, Tip } from "../../components/ui.tsx";
import type { Loaded } from "../../lib/app.tsx";
import type { Page, ReasonCount, WafEvent } from "../../api/types.ts";
import { compact, eventsToCsv, splitByConfig } from "../../lib/events.ts";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import {
  AppLink,
  download,
  EventDrawer,
  eventCategory,
  Incomplete,
  MoreBar,
  RateChips,
  ResultBadge,
  time,
  useCategoryText,
  useMoreEvents,
  type More,
} from "./events.tsx";
import {
  AttackCharts,
  bucketOf,
  bucketText,
  categoryScale,
  catKey,
  CopyButton,
  Dot,
  FilterChips,
  makeBuckets,
  ReqLine,
  useCatLabel,
  When,
  ago,
  type Buckets,
  type CategoryScale,
  type Chip,
} from "./overview.tsx";
import { Passes, PassesGuide } from "./Passes.tsx";
import { RequestIdBox, RequestLookup } from "./RequestLookup.tsx";
import { AttackArt } from "../../components/art/AttackArt.tsx";
import "./attack.css";

type AttackTab = "events" | "log" | "passes";

// The shell remounts the page on every hash change, so a filter handed from the
// aggregation to the log tab travels here rather than in component state or the URL.
let handoff: { client?: string; route?: string; rid?: string } | null = null;

function openLog(client?: string, route?: string) {
  handoff = { client, route };
  location.hash = href.attack("log");
}

// The access log's link to the events of one request: the log tab, looked up by its ID.
export function openRequestEvents(rid: string) {
  handoff = { rid };
  location.hash = href.attack("log");
}

function useSince(): string {
  const { hours } = useApp();
  // Fixed per range, so that re-rendering does not refetch with a moving window.
  return useMemo(() => new Date(Date.now() - hours * 3_600_000).toISOString(), [hours]);
}

// The management API's page limit: the charts count what is loaded, so load as much as one page allows.
const PAGE = 500;

function PeriodSelect() {
  const { hours, setHours } = useApp();
  const { t } = useLang();
  return (
    <Select size="small" style={{ width: 130 }} value={hours} onChange={(v: number) => setHours(v)} options={[
      { label: t("近 1 小时", "Last hour"), value: 1 },
      { label: t("近 24 小时", "Last 24 hours"), value: 24 },
      { label: t("近 7 天", "Last 7 days"), value: 168 },
    ]} />
  );
}

function reviewCount(rows: ReasonCount[]): number {
  return splitByConfig(rows).review.reduce((n, r) => n + r.passed, 0);
}

function AttackGuide() {
  const { t } = useLang();
  return (
    <Guide
      id="attack"
      title={t("「攻击防护」", "Attack protection")}
      points={[
        t("每个请求经过五层检测：解析层把请求拆成参数，规则层按核心规则集打分，语义层分析 SQL 注入、XSS、命令注入等五类攻击，上下文层对照接口定义，行为层看来源的频率。决策层把各层信号合起来裁决，并在详情里说明理由。", "Every request goes through five layers: the parser splits it into parameters, the rules score it against the core rule set, the semantic layer analyses five kinds of attack such as SQL injection, XSS and command injection, the context layer checks it against the API definition, and the behaviour layer looks at how often a source comes. The decision layer weighs the signals and explains its verdict in the details."),
        t("拦截：明确命中就返回拦截页，记为「已拦截」。", "Block: a clear hit gets the block page and is listed as Blocked."),
        t("观察：只记录不拦，记为「本来会拦」，适合上线前先看误报。", "Observe: recorded but let through, listed as Would block; the way to look for false positives before blocking."),
        t("判断不了的请求放行并留痕，在「放行采集」里复查。", "Requests that cannot be judged pass and leave a record, to review under Passes."),
      ]}
      action={
        <>
          <Button type="primary" size="small" onClick={() => { location.hash = href.semantic; }}>{t("语义分析", "Semantic analysis")}</Button>
          <Button size="small" onClick={() => { location.hash = href.rules; }}>{t("规则库", "Rule library")}</Button>
        </>
      }
      art={<AttackArt />}
    />
  );
}

export function Attack({ tab }: { tab: AttackTab }) {
  const { info, namespace, backend } = useApp();
  const { t } = useLang();
  const since = useSince();
  const summary = useLoad(async () => (info.eventStore ? backend.eventSummary(namespace, { since }) : null), [backend, namespace, since, info.eventStore]);
  const pending = summary.data ? reviewCount(summary.data.items) : undefined;
  const items = [
    { key: "events", label: t("攻击事件", "Attacks"), href: href.attack("events") },
    { key: "log", label: t("攻击日志", "Attack log"), href: href.attack("log") },
    {
      key: "passes",
      href: href.attack("passes"),
      label: (
        <>
          {t("放行采集", "Passes")}
          {pending !== undefined && pending > 0 && (
            <Tooltip content={t(`待复查原因的计数之和：${pending.toLocaleString()}。按原因计数，可能多于请求数。`, `Sum of counts over reasons to review: ${pending.toLocaleString()}. Counted by reason, so it can exceed the requests.`)}>
              <span className="badge warn" style={{ height: 18 }}>{compact(pending)}</span>
            </Tooltip>
          )}
        </>
      ),
    },
  ];
  return (
    <>
      {tab === "passes" ? <PassesGuide /> : <AttackGuide />}
      <PageTabs items={items} active={tab} right={<PeriodSelect />} />
      {!info.eventStore ? (
        <NotEnabled what={tab === "passes" ? t("放行采集", "Passes") : t("攻击事件查询", "Attack event queries")} />
      ) : tab === "events" ? (
        <Aggregation since={since} />
      ) : tab === "log" ? (
        <AttackLog since={since} />
      ) : (
        <Passes since={since} summary={summary} />
      )}
    </>
  );
}

// ---------- What the charts pick, shared by the aggregation and the log ----------

function useChartPick(since: string, items: WafEvent[]) {
  const { hours } = useApp();
  const label = useCatLabel();
  // Keyed by the period, so a bucket picked under another range does not linger as an empty filter.
  const [pick, setPick] = useState<{ since: string; start: number } | null>(null);
  const [category, setCategory] = useState("");
  const bucket = pick && pick.since === since ? pick.start : null;
  const buckets = useMemo(() => makeBuckets(since, hours), [since, hours]);
  const scale = useMemo(() => categoryScale(items), [items]);
  const keep = (e: WafEvent) =>
    (!category || scale.matches(category, e)) && (bucket === null || bucketOf(buckets, e.time) === buckets.starts.indexOf(bucket));
  const chips: Chip[] = [];
  if (bucket !== null) chips.push({ key: "time", label: <><I name="clock" />{bucketText(buckets, bucket)}</>, clear: () => setPick(null) });
  if (category) chips.push({ key: "cat", label: <><Dot i={scale.slices.findIndex((s) => s.key === category)} />{label(category)}</>, clear: () => setCategory("") });
  return {
    buckets,
    scale,
    bucket,
    category,
    setCategory,
    setBucket: (start: number | null) => setPick(start === null ? null : { since, start }),
    keep,
    chips,
    clear: () => { setPick(null); setCategory(""); },
  };
}

type Pick = ReturnType<typeof useChartPick>;

function Charts({ pick, more }: { pick: Pick; more: More }) {
  return (
    <AttackCharts
      events={more.items}
      buckets={pick.buckets}
      scale={pick.scale}
      bucket={pick.bucket}
      category={pick.category}
      onBucket={pick.setBucket}
      onCategory={pick.setCategory}
      partial={Boolean(more.next)}
    />
  );
}

// useMoreEvents builds a new array on every render; the charts only need a new one when the data did.
function useStableItems(first: Page<WafEvent> | undefined, more: More): WafEvent[] {
  // eslint-disable-next-line
  return useMemo(() => more.items, [first, more.items.length]);
}

// ---------- Aggregation ----------

interface Group {
  key: string;
  client: string | null;
  namespace?: string;
  route?: string;
  count: number;
  blocked: number;
  flagged: number;
  categories: string[];
  first: string;
  last: string;
  spark: number[];
}

function group(events: WafEvent[], buckets: Buckets): Group[] {
  const by = new Map<string, Omit<Group, "categories"> & { cats: Set<string> }>();
  for (const e of events) {
    if (e.type !== "decision") continue;
    const key = `${e.client ?? ""}|${e.namespace ?? ""}/${e.route ?? ""}`;
    const g = by.get(key) ?? { key, client: e.client, namespace: e.namespace, route: e.route, count: 0, blocked: 0, flagged: 0, cats: new Set<string>(), first: e.time, last: e.time, spark: buckets.starts.map(() => 0) };
    g.count++;
    if (e.outcome === "blocked") g.blocked++;
    else if (e.outcome === "flagged") g.flagged++;
    g.cats.add(catKey(e));
    if (e.time < g.first) g.first = e.time;
    if (e.time > g.last) g.last = e.time;
    const i = bucketOf(buckets, e.time);
    if (i >= 0) g.spark[i] = (g.spark[i] ?? 0) + 1;
    by.set(key, g);
  }
  return [...by.values()]
    .map(({ cats, ...g }) => ({ ...g, categories: [...cats].sort() }))
    .sort((a, b) => b.count - a.count || b.last.localeCompare(a.last));
}

function duration(first: string, last: string, t: (z: string, e: string) => string): string {
  const min = Math.max(0, Math.round((Date.parse(last) - Date.parse(first)) / 60_000));
  if (min < 1) return t("不到 1 分钟", "under a minute");
  if (min < 120) return t(`${min} 分钟`, `${min} min`);
  return t(`${Math.round(min / 60)} 小时`, `${Math.round(min / 60)} h`);
}

function CatTags({ keys, scale }: { keys: string[]; scale: CategoryScale }) {
  const label = useCatLabel();
  if (keys.length === 0) return <span className="faint">—</span>;
  // Three at most, so the row keeps one line; the rest are counted and listed on hover.
  const tag = (c: string) => <span key={c} className="atk-tag"><Dot i={scale.index(c === "__none" ? undefined : c)} />{label(c)}</span>;
  const ordered = [...keys].sort((a, b) => scale.index(a) - scale.index(b));
  const rest = ordered.slice(3);
  return (
    <span className="atk-tags nowrap">
      {ordered.slice(0, 3).map(tag)}
      {rest.length > 0 && (
        <Tooltip content={rest.map(label).join("、")}>
          <span className="atk-tag more">+{rest.length}</span>
        </Tooltip>
      )}
    </span>
  );
}

function Aggregation({ since }: { since: string }) {
  const { backend, namespace } = useApp();
  const { t } = useLang();
  const query = { since, type: "blocked" as const, limit: PAGE };
  const state = useLoad(() => backend.listEvents(namespace, query), [backend, namespace, since]);
  const more = useMoreEvents(state.data, query);
  const items = useStableItems(state.data, more);
  const pick = useChartPick(since, items);
  const rows = useMemo(() => group(items.filter(pick.keep), pick.buckets), [items, pick.keep, pick.buckets]);
  const maxCount = Math.max(1, ...rows.map((r) => r.count));
  return (
    <Async state={state} rows={8}>
      {() => (
        <>
          <Charts pick={pick} more={more} />
          <Panel flush title={t("攻击事件", "Attacks")} sub={t("同一来源对同一应用的攻击合并成一条", "Attacks from one source on one application, as one line")}>
            <Incomplete reasons={more.incomplete} />
            <FilterChips chips={pick.chips} onClearAll={pick.clear} />
            <div className="atk-note">
              <span>{t(`按已加载的 ${items.length} 条聚合`, `Grouped over the ${items.length} loaded`)}</span>
              <Tip>{t(`按已加载的 ${items.length} 条拦截与本来会拦的事件聚合；加载更多后次数和时间会变。趋势线是这段时间内每${pick.buckets.size === 300_000 ? " 5 分钟" : pick.buckets.size === 3_600_000 ? "小时" : " 6 小时"}的次数。`, `Grouped over the ${items.length} blocked and would-block events loaded; loading more changes counts and times. The trend line counts per ${pick.buckets.size === 300_000 ? "5 minutes" : pick.buckets.size === 3_600_000 ? "hour" : "6 hours"} over the period.`)}</Tip>
            </div>
            {rows.length === 0 ? (
              <Empty kind={pick.chips.length ? "filter" : more.next ? "records" : "quiet"}>{pick.chips.length ? t("筛选后没有攻击。", "Nothing matches the filters.") : more.next ? t("已加载的部分里没有攻击，后面还有没加载的。", "Nothing in what is loaded, and more is not loaded yet.") : t("这段时间没有攻击。", "No attacks in this period.")}</Empty>
            ) : (
              <Table
                className="atk-table"
                rowKey="key"
                data={rows}
                pagination={{ pageSize: 20, hideOnSinglePage: true, size: "small", showTotal: true }}
                onRow={(g: Group) => ({ onClick: () => openLog(g.client ?? undefined, g.route), onKeyDown: (k: KeyboardEvent) => { if (k.key === "Enter") openLog(g.client ?? undefined, g.route); }, tabIndex: 0 })}
                columns={[
                  {
                    title: t("源 IP", "Source IP"),
                    render: (_: unknown, g: Group) => g.client ? (
                      <span className="atk-ip"><span className="mono">{g.client}</span><CopyButton text={g.client} label={t("复制地址", "Copy address")} /></span>
                    ) : <span className="faint">{t("未知", "unknown")}</span>,
                  },
                  { title: t("应用", "Application"), render: (_: unknown, g: Group) => <AppLink e={g} /> },
                  { title: t("攻击类型", "Types"), render: (_: unknown, g: Group) => <CatTags keys={g.categories} scale={pick.scale} /> },
                  {
                    title: t("趋势", "Trend"),
                    render: (_: unknown, g: Group) => (
                      <Tooltip content={t(`这个来源在这段时间里每段的次数，最多 ${Math.max(...g.spark)}`, `This source's attacks per slot over the period, at most ${Math.max(...g.spark)}`)}>
                        <span className="atk-spark"><Sparkline values={g.spark} tone="s2" /></span>
                      </Tooltip>
                    ),
                  },
                  {
                    title: t("攻击次数", "Attacks"),
                    align: "right",
                    sorter: (a: Group, b: Group) => a.count - b.count,
                    render: (_: unknown, g: Group) => (
                      <Tooltip content={t(`已拦截 ${g.blocked} · 本来会拦 ${g.flagged}`, `blocked ${g.blocked} · would block ${g.flagged}`)}>
                        <span className="atk-count">
                          <span className="num">{g.count.toLocaleString()}</span>
                          <span className="atk-split" aria-hidden="true">
                            <i className="b" style={{ width: `${(g.blocked / maxCount) * 100}%` }} />
                            <i className="f" style={{ width: `${(g.flagged / maxCount) * 100}%` }} />
                          </span>
                        </span>
                      </Tooltip>
                    ),
                  },
                  { title: t("持续", "Duration"), render: (_: unknown, g: Group) => <span className="dim nowrap">{duration(g.first, g.last, t)}</span> },
                  {
                    title: t("开始 / 最近", "First / last"),
                    sorter: (a: Group, b: Group) => a.last.localeCompare(b.last),
                    render: (_: unknown, g: Group) => <span className="atk-two nowrap"><When iso={g.last} /><small><Tooltip content={time(g.first)}><span>{t("起", "from")} {ago(g.first, t)}</span></Tooltip></small></span>,
                  },
                  {
                    title: "",
                    align: "right",
                    render: (_: unknown, g: Group) => (
                      <span className="nowrap">
                        <Button size="mini" type="text" onClick={(ev) => { ev.stopPropagation(); openLog(g.client ?? undefined, g.route); }}>{t("查看日志", "View log")}</Button>
                        <Tooltip content={t("到名单页把这个地址加进访问策略的拒绝名单", "Add this address to an access policy's deny list on the lists page")}>
                          <Button size="mini" type="text" disabled={!g.client} onClick={(ev) => { ev.stopPropagation(); location.hash = href.acl("lists"); }}>{t("加入黑名单", "Deny list")}</Button>
                        </Tooltip>
                      </span>
                    ),
                  },
                ]}
              />
            )}
            <MoreBar more={more} />
          </Panel>
        </>
      )}
    </Async>
  );
}

// ---------- Attack log ----------

const REFRESH = [0, 5, 10, 30, 60] as const;

function AttackLog({ since }: { since: string }) {
  const { backend, namespace } = useApp();
  const { t } = useLang();
  const label = useCatLabel();
  const [init] = useState(() => handoff ?? {});
  useEffect(() => { handoff = null; }, []);
  const [outcome, setOutcome] = useState("");
  const [client, setClient] = useState(init.client ?? "");
  const [route, setRoute] = useState(init.route ?? "");
  const [every, setEvery] = useState<number>(0);
  const [open, setOpen] = useState<WafEvent | null>(null);
  // A request ID looked up on the server, set on Enter; while set, it replaces the list.
  const [rid, setRid] = useState(init.rid ?? "");
  // Decisions that blocked or flagged only: passes without a judgement, and
  // requests the module refused (size, lists), are listed under passes.
  // The application filter goes to the server: filtering loaded events by route would hide
  // that the route's older events were never loaded.
  const query = { since, type: "blocked" as const, route: route || undefined, limit: PAGE };
  const state = useLoad(() => backend.listEvents(namespace, query), [backend, namespace, since, route]);
  const more = useMoreEvents(state.data, query);
  const items = useStableItems(state.data, more);
  const pick = useChartPick(since, items);
  const routeList = useLoad(() => backend.listRoutes(namespace), [backend, namespace]);
  const { reload } = state;
  useInterval(every, reload);

  const routes = useMemo(() => {
    const names = new Set((routeList.data?.items ?? []).map((r) => r.metadata.name));
    if (route) names.add(route);
    return [...names].sort();
  }, [routeList.data, route]);
  const shown = items.filter(
    (e) =>
      (!outcome || (e.type === "decision" && e.outcome === outcome)) &&
      (!client || (e.client ?? "").includes(client)) &&
      pick.keep(e),
  );
  const chips: Chip[] = [...pick.chips];
  if (client) chips.push({ key: "ip", label: <><I name="user" /><span className="mono">{client}</span></>, clear: () => setClient("") });
  if (outcome) chips.push({ key: "out", label: outcome === "blocked" ? t("已拦截", "Blocked") : t("本来会拦", "Would block"), clear: () => setOutcome("") });
  if (route) chips.push({ key: "route", label: <><I name="app" />{route}</>, clear: () => setRoute("") });
  const filtered = Boolean(outcome || client || pick.category || pick.bucket !== null);
  const partial = Boolean(more.next) || more.incomplete.length > 0 || filtered;

  return (
    <>
      {!rid && <Async state={state} rows={6}>{() => <Charts pick={pick} more={more} />}</Async>}
      <div className="panel">
        <RequestIdBox rid={rid} onFind={setRid} back={t("返回攻击日志", "Back to the log")} />
        {rid ? <RequestLookup key={rid} rid={rid} /> : <>
        <div className="atk-filters">
          <Input size="small" allowClear style={{ width: 180 }} prefix={<I name="search" />} placeholder={t("源 IP", "Source IP")} value={client} onChange={(v) => setClient(v.trim())} />
          <Select size="small" style={{ width: 160 }} value={route} onChange={(v: string) => setRoute(v ?? "")} showSearch
            options={[{ label: t("全部应用", "All applications"), value: "" }, ...routes.map((r) => ({ label: r, value: r }))]} />
          <Select size="small" style={{ width: 130 }} value={outcome} onChange={(v: string) => setOutcome(v ?? "")}
            options={[{ label: t("全部动作", "All actions"), value: "" }, { label: t("已拦截", "Blocked"), value: "blocked" }, { label: t("本来会拦", "Would block"), value: "flagged" }]} />
          <Select size="small" style={{ width: 150 }} value={pick.category} onChange={(v: string) => pick.setCategory(v ?? "")}
            options={[{ label: t("全部攻击类型", "All types"), value: "" }, ...pick.scale.slices.map((s) => ({ label: label(s.key), value: s.key }))]} />
          <span className="grow" />
          <Tooltip content={every ? t(`每 ${every} 秒重新读取最新一页；加载过的后续页会丢掉`, `Re-reads the latest page every ${every} s; pages loaded beyond it are dropped`) : t("默认关闭", "Off by default")}>
            <span className={`live${every ? "" : " off"}`}><i />{t("自动刷新", "Auto refresh")}</span>
          </Tooltip>
          <Select size="small" style={{ width: 96 }} value={every} onChange={(v: number) => setEvery(v)} aria-label={t("自动刷新间隔", "Auto refresh interval")}
            options={REFRESH.map((s) => ({ value: s, label: s === 0 ? t("关闭", "Off") : s < 60 ? t(`${s} 秒`, `${s} s`) : t("1 分钟", "1 min") }))} />
          <Tooltip content={t("重新读取", "Reload")}>
            <Button size="small" icon={<I name="refresh" />} aria-label={t("重新读取", "Reload")} onClick={reload} />
          </Tooltip>
          <Tooltip content={partial ? t("只导出已加载并符合筛选的部分", "Only what is loaded and matches the filters is exported") : undefined}>
            <Button size="small" icon={<I name="download" />} disabled={!state.data} onClick={() => download(partial ? "mxwaf-events-partial.csv" : "mxwaf-events.csv", eventsToCsv(shown))}>{t("导出", "Export")}</Button>
          </Tooltip>
        </div>
        <FilterChips chips={chips} onClearAll={() => { pick.clear(); setClient(""); setOutcome(""); setRoute(""); }} />
        <Async state={state}>
          {() => (
            <>
              <Incomplete reasons={more.incomplete} />
              <Table
                className="atk-table"
                rowKey={(e: WafEvent) => `${e.request_id}-${e.type}-${e.time}`}
                data={shown}
                noDataElement={<Empty kind="filter">{more.next ? t("已加载的部分里没有符合条件的事件，后面还有没加载的。", "None of what is loaded matches, and more is not loaded yet.") : t("这段时间没有符合条件的事件。", "No matching events in this period.")}</Empty>}
                pagination={{ pageSize: 20, hideOnSinglePage: true, size: "small", showTotal: true }}
                rowClassName={(e: WafEvent) => (open === e ? "sel" : "")}
                onRow={(e: WafEvent) => ({ onClick: () => setOpen(e), onKeyDown: (k: KeyboardEvent) => { if (k.key === "Enter") setOpen(e); }, tabIndex: 0 })}
                columns={[
                  { title: t("动作", "Action"), width: 104, render: (_: unknown, e: WafEvent) => <ResultBadge e={e} /> },
                  {
                    title: t("攻击地址", "Request"),
                    render: (_: unknown, e: WafEvent) => (
                      <Tooltip content={`${e.method} ${e.host}${e.path}`}>
                        <span><ReqLine e={e} /></span>
                      </Tooltip>
                    ),
                  },
                  { title: t("攻击类型", "Type"), render: (_: unknown, e: WafEvent) => <span className="atk-type"><Dot i={pick.scale.index(eventCategory(e))} />{label(catKey(e))}<RateChips e={e} /></span> },
                  {
                    title: t("源 IP", "Source IP"),
                    render: (_: unknown, e: WafEvent) => e.client ? (
                      <span className="atk-ip">
                        <span className="mono">{e.client}</span>
                        <CopyButton text={e.client} label={t("复制地址", "Copy address")} />
                        <Tooltip content={t("只看这个地址的事件", "Only this address's events")}>
                          <button type="button" className="atk-icon-btn" aria-label={t("只看这个地址的事件", "Only this address's events")} onClick={(ev) => { ev.stopPropagation(); setClient(e.client ?? ""); }}><I name="filter" /></button>
                        </Tooltip>
                      </span>
                    ) : <span className="faint">—</span>,
                  },
                  { title: t("应用", "Application"), render: (_: unknown, e: WafEvent) => <AppLink e={e} /> },
                  { title: t("时间", "Time"), render: (_: unknown, e: WafEvent) => <When iso={e.time} /> },
                  { title: "", align: "right", render: (_: unknown, e: WafEvent) => <Button size="mini" type="text" onClick={(ev) => { ev.stopPropagation(); setOpen(e); }}>{t("详情", "Details")}</Button> },
                ]}
              />
              <MoreBar more={more}>{filtered && <span>{t(`筛选后 ${shown.length} 条（只筛已加载的）`, `${shown.length} after filtering (loaded only)`)}</span>}</MoreBar>
            </>
          )}
        </Async>
        {open && <EventDrawer event={open} related={items} onPick={setOpen} onClose={() => setOpen(null)} onClient={(ip) => { setClient(ip); setOpen(null); }} />}
        </>}
      </div>
    </>
  );
}

function useInterval(seconds: number, fn: () => void) {
  useEffect(() => {
    if (!seconds) return;
    const id = setInterval(fn, seconds * 1000);
    return () => clearInterval(id);
  }, [seconds, fn]);
}

// For other pages (an application's detail): the latest attacks on one route, linked to the log.
export function RecentEvents({ route, limit = 10 }: { route?: string; limit?: number }) {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const cat = useCategoryText();
  const since = useSince();
  const [open, setOpen] = useState<WafEvent | null>(null);
  const state = useLoad(async () => (info.eventStore ? backend.listEvents(namespace, { since, route, type: "blocked", limit }) : null), [backend, namespace, since, route, limit, info.eventStore]);
  if (!info.eventStore) return <NotEnabled what={t("攻击事件查询", "Attack event queries")} />;
  return (
    <Panel
      flush
      title={t("最近攻击", "Recent attacks")}
      sub={t(`最新 ${limit} 条拦截与本来会拦的事件`, `The latest ${limit} blocked or would-block events`)}
      actions={<Button size="mini" type="text" onClick={() => openLog(undefined, route)}>{t("全部攻击日志", "Full attack log")} <I name="chev" /></Button>}
    >
      <Async state={state}>
        {(page) => (
          <>
            <Incomplete reasons={page?.incomplete} />
            <Table
              className="atk-table"
              size="small"
              rowKey={(e: WafEvent) => `${e.request_id}-${e.type}-${e.time}`}
              data={page?.items ?? []}
              pagination={false}
              noDataElement={<Empty kind="quiet">{t("这段时间没有攻击。", "No attacks in this period.")}</Empty>}
              onRow={(e: WafEvent) => ({ onClick: () => setOpen(e) })}
              columns={[
                { title: t("动作", "Action"), render: (_: unknown, e: WafEvent) => <ResultBadge e={e} /> },
                { title: t("攻击地址", "Request"), render: (_: unknown, e: WafEvent) => <ReqLine e={{ method: e.method, host: "", path: e.path }} /> },
                { title: t("攻击类型", "Type"), render: (_: unknown, e: WafEvent) => cat(eventCategory(e)) },
                { title: t("源 IP", "Source IP"), render: (_: unknown, e: WafEvent) => <span className="mono">{e.client ?? "—"}</span> },
                { title: t("时间", "Time"), render: (_: unknown, e: WafEvent) => <When iso={e.time} /> },
              ]}
            />
          </>
        )}
      </Async>
      {open && <EventDrawer event={open} related={itemsOf(state)} onPick={setOpen} onClose={() => setOpen(null)} onClient={(ip) => openLog(ip, route)} />}
    </Panel>
  );
}

function itemsOf(state: Loaded<Page<WafEvent> | null>): WafEvent[] {
  return state.data?.items ?? [];
}
