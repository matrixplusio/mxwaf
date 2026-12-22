import { useMemo, useState } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import { Alert } from "@arco-design/web-react";
import { Async, Badge, Empty, NotEnabled, NotWired, Panel, WiredEmpty } from "../../components/ui.tsx";
import { compact } from "../../lib/events.ts";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { CATEGORIES } from "../../lib/reasons.ts";
import { href } from "../../lib/route.ts";
import type { Ranked, TrafficTop } from "../../api/types.ts";
import { loadTrafficPage, perSecond, rangeFor, regionLabel, trafficOn, unplacedLines } from "../../lib/traffic.ts";
import { Cells, Incomplete, StatsTabs, TrafficOff, useTick } from "./common.tsx";
import { ago, bucketize, categoryOf, distinct, loadBlocked, loadPasses, perStep, sinceHours } from "./data.ts";
import { LiveBars, RankList, RingLegend, Trend, type LegendRow } from "./widgets.tsx";

const pct = (n: number, d: number) => `${d ? ((n / d) * 100).toFixed(2) : "0.00"}%`;
const roll = (n: number) => compact(Math.round(n));
const whole = (n: number) => Math.round(n).toLocaleString();

// Six slices at most: the ring's palette has five colours and grey for the rest.
function top6(rows: Ranked[], other: string): LegendRow[] {
  const sorted = [...rows].sort((a, b) => b.count - a.count);
  const head = sorted.slice(0, sorted.length > 6 ? 5 : 6).map((r) => ({ key: r.key, label: r.key, count: r.count }));
  if (sorted.length > 6) head.push({ key: "_rest", label: other, count: sorted.slice(5).reduce((n, r) => n + r.count, 0) });
  return head;
}

const ranked = (top: TrafficTop | undefined): Ranked[] => (top?.items ?? []).map((x) => ({ key: x.key, count: x.count }));

// Bars of the live rate: the last 200 seconds, 5 seconds a bar.
const LIVE_BARS = 40;

export function Traffic() {
  const { t, lang } = useLang();
  const { backend, info, namespace, hours } = useApp();
  const [route, setRoute] = useState("");
  // Refreshes every 30 s; the moment is fixed per refresh so buckets agree.
  const tick = useTick(30_000);
  const now = useMemo(() => Date.now(), [tick, hours, route, namespace]);
  const since = sinceHours(hours, now);
  const r = route || undefined;

  const store = info.eventStore;
  const on = trafficOn(info);
  const view = useMemo(() => ({ namespaces: [namespace], routes: r ? [`${namespace}/${r}`] : undefined }), [namespace, r]);
  const blocked = useLoad(async () => (store ? loadBlocked(backend, namespace, since, r) : null), [backend, store, namespace, since, r]);
  const passes = useLoad(async () => (store ? loadPasses(backend, namespace, since, r) : null), [backend, store, namespace, since, r]);
  // null where statistics are off: dashes and empty panels, never invented numbers.
  const traffic = useLoad(async () => (on ? loadTrafficPage(backend, view, hours, now) : null), [backend, on, view, hours, now]);
  const second5 = useTick(5_000);
  const rate = useLoad(async () => (on ? perSecond(await backend.trafficRate(view, 300)) : null), [backend, on, view, second5]);
  const off = t("流量统计没有开启", "Traffic statistics are off");
  // Regions only with a region database the event store has read (/info).
  const regionsOn = on && !!info.traffic?.regions;
  const regions = useLoad(async () => (regionsOn ? backend.trafficRegions(view, rangeFor(hours, now), "all") : null), [backend, regionsOn, view, hours, now]);

  const real = blocked.data;
  const ev = useMemo(() => real?.events ?? [], [real]);
  const stopped = useMemo(() => ev.filter((e) => e.outcome === "blocked"), [ev]);
  const hourly = useMemo(() => bucketize(ev, hours, now, (e) => e.type === "decision" && e.outcome === "blocked"), [ev, hours, now]);
  const flagged = useMemo(() => bucketize(ev, hours, now, (e) => e.type === "decision" && e.outcome === "flagged"), [ev, hours, now]);
  const floor = (n: number) => <>{real?.capped && "≥ "}<CountUp value={n} format={whole} /></>;
  const dash = "—";
  const log = href.attack("log");
  const other = t("其他", "Other");
  const n = traffic.data?.numbers;
  // Without the traffic statistics, the event store's count, on the server: the same figure
  // the other pages show, not the events this page happened to load.
  const counted = useLoad(async () => (!trafficOn(info) && info.eventStore ? backend.eventCounts(namespace, { since }) : null), [backend, info, namespace, since]);
  // Counts of a partial answer are lower bounds; estimates say so.
  const atLeast = (v: number, format: (x: number) => string) => <>{n?.partial && "≥ "}<CountUp value={v} format={format} /></>;
  // 2048 registers: about 2% typically, up to about 10% high from 5,000 to 10,000 (traffic-stats.md, section 15).
  const estimate = t("估算值（HyperLogLog），通常误差约 2%，五千到一万之间可能偏高约 10%", "An estimate (HyperLogLog): usually about 2% off, up to about 10% high between 5,000 and 10,000");
  const live = rate.data?.values.slice(-LIVE_BARS) ?? [];

  return (
    <>
      <StatsTabs active="traffic" route={route} setRoute={setRoute} />
      {!store && <NotEnabled what={t("拦截与放行统计", "Block and pass statistics")} />}
      {store && !on && <TrafficOff />}
      {(real || traffic.data) && <Incomplete codes={[...(real?.incomplete ?? []), ...(passes.data?.incomplete ?? []), ...(traffic.data?.incomplete ?? [])].filter((c, i, a) => a.indexOf(c) === i)} />}
      {n?.partial && <Alert type="warning" title={t("部分网关的汇总没有送达，计数是下限。", "Some gateways' summaries did not arrive; counts are lower bounds.")} />}

      <div className="row stats-top">
        <Async state={traffic} rows={1}>
          {() => (
            <Cells
              items={[
                { icon: "pulse", label: t("请求次数", "Requests"), value: n ? atLeast(n.requests, roll) : dash },
                { icon: "eye", label: t("访问次数 PV", "Page views"), value: n ? atLeast(n.pageViews, roll) : dash, hint: t("GET 且返回 2xx 的 HTML 页面", "GET answered 2xx with HTML") },
                { icon: "user", label: t("独立访客 UV（估算）", "Unique visitors (est.)"), value: n ? <CountUp value={n.visitors} format={roll} /> : dash, hint: t("按「地址 + UA」估算，不下发 Cookie。", "Estimated from address and user agent; no cookie is set.") + " " + estimate },
                { icon: "globe", label: t("独立 IP（估算）", "Unique IPs (est.)"), value: n ? <CountUp value={n.addresses} format={whole} /> : dash, hint: estimate },
              ]}
            />
          )}
        </Async>
        <Cells
          items={[
            {
              icon: "shield",
              iconTone: "bad",
              label: <a className="stats-lnk" href={log}>{t("拦截次数", "Blocked")}</a>,
              value: n ? atLeast(n.blocked, whole) : counted.data ? <>{counted.data.partial && "≥"}{whole(counted.data.counts.blocked)}</> : counted.error ? t("读取失败", "Not read") : dash,
              tone: "bad",
              // A count that failed says so, rather than the dash of one not asked for.
              hint: n ? t("来自网关汇总，含访问名单与频率限制", "From the gateways' summaries, access lists and rate limits included") : counted.data ? t("来自事件存储的拦截计数", "From the event store's count of blocks") : counted.error ? t(`拦截计数读取失败：${counted.error.message}`, `The count of blocks could not be read: ${counted.error.message}`) : undefined,
            },
            { icon: "alert", iconTone: "bad", label: t("攻击 IP", "Attacking IPs"), value: real ? floor(distinct(ev, (e) => e.client)) : dash, hint: t("按已存的安全事件", "Over the security events stored") },
          ]}
        />
        <Cells
          items={[
            {
              icon: "inbox",
              iconTone: "warn",
              label: <a className="stats-lnk" href={href.attack("passes")}>{t("判断不了放行", "Passed unjudged")}</a>,
              value: passes.data ? <CountUp value={passes.data.passed} format={whole} /> : dash,
              hint: t("没能判断而放行的请求，已采集供复查", "Requests let through because they could not be judged, collected for review"),
            },
            {
              icon: "clock",
              label: t("WAF 延迟 P99（估算）", "WAF latency P99 (est.)"),
              value: n ? <>{n.p99Overflow && "≥ "}<CountUp value={n.p99ms} format={(x) => x.toFixed(1)} /></> : dash,
              unit: n ? " ms" : undefined,
              hint: t("模块回调里花的时间，按分桶上界估算", "Time in the module's callbacks, by bucket upper bounds"),
            },
          ]}
        />
      </div>

      <Async state={traffic} rows={1}>
        {() => (
          <Cells
            items={[
              { icon: "alert", iconTone: "warn", label: t("4xx 响应数", "4xx responses"), value: n ? atLeast(n.e4xx, roll) : dash },
              { icon: "alert", iconTone: "warn", label: t("4xx 占比", "4xx rate"), value: n ? pct(n.e4xx, n.requests) : dash },
              { icon: "ban", iconTone: "warn", label: t("WAF 回的 4xx", "4xx by the WAF"), value: n ? atLeast(n.byWaf4xx, roll) : dash, hint: t("模块或访问名单回的 4xx", "4xx the module or the access list answered") },
              { icon: "ban", iconTone: "warn", label: t("其中 WAF 占比", "Share by the WAF"), value: n ? pct(n.byWaf4xx, n.e4xx) : dash },
              { icon: "server", iconTone: "bad", label: t("5xx 响应数", "5xx responses"), value: n ? atLeast(n.e5xx, roll) : dash },
              { icon: "server", iconTone: "bad", label: t("5xx 占比", "5xx rate"), value: n ? pct(n.e5xx, n.requests) : dash },
            ]}
          />
        )}
      </Async>

      <div className="row c21">
        <Panel title={t("地理位置", "Geography")} sub={t("按请求来源地区，估算值", "By where requests come from; estimates")}>
          {!on ? (
            <WiredEmpty what={t("按国家与省份的请求", "Requests by country and province")} missing={store ? off : t("未启用事件存储。", "No event store.")} />
          ) : !regionsOn ? (
            <WiredEmpty
              what={t("按国家与省份的请求", "Requests by country and province")}
              missing={t("地区要用你自己的 mmdb（Helm 里的 eventStore.traffic.mmdb）；还没有配置或读取失败，地区一律未知。", "Regions need an mmdb of your own (eventStore.traffic.mmdb in Helm); none is set, or it could not be read, so every region is unknown.")}
            />
          ) : (
            <Async state={regions} rows={3}>
              {() => {
                const g = regions.data;
                const rows = (g?.items ?? []).map((x) => ({ key: x.code, label: regionLabel(x.code, lang), title: x.code, count: x.count }));
                const internal = g?.internal ?? 0;
                const rest = (g?.unknown ?? 0) + (g?.unresolved ?? 0);
                const placed = rows.reduce((a, r) => a + r.count, 0);
                const lines = unplacedLines(placed, internal, rest, t);
                return (
                  <>
                    {placed > 0 || lines.length === 0
                      ? <RankList rows={rows} total={placed + internal + rest} initial={8} empty={t("这段时间没有能定位的来源。", "Nothing in this period could be placed.")} />
                      : <Empty kind="quiet">{lines[0]}</Empty>}
                    {(placed > 0 ? lines : lines.slice(1)).map((l) => <p key={l} className="faint small">{l}</p>)}
                  </>
                );
              }}
            </Async>
          )}
        </Panel>

        <Panel title={t("实时 QPS", "Live QPS")} actions={on ? <span className="live"><i />{t("每 5 秒刷新，约晚 5–10 秒", "Every 5 s, about 5–10 s behind")}</span> : undefined}>
          {rate.data && live.length > 0 ? (
            <div className="qps">
              <div className="qps-h">
                <b className="num-xl">{rate.data.current === null ? dash : <CountUp value={rate.data.current} format={whole} />}</b>
                <span className="faint">{t(`近 200 秒峰值 ${Math.max(...live)} · 平均 ${Math.round(live.reduce((a, v) => a + v, 0) / live.length)}`, `200 s peak ${Math.max(...live)} · mean ${Math.round(live.reduce((a, v) => a + v, 0) / live.length)}`)}</span>
              </div>
              <LiveBars values={live} height={72} label={t("实时 QPS", "Live QPS")} />
            </div>
          ) : (
            <div className="qps">
              <div className="qps-h"><b className="num-xl faint">—</b></div>
              <p className="faint small">{on ? (rate.error ? t("实时速率读取失败。", "The live rate could not be read.") : t("正在读取……", "Loading…")) : off}</p>
            </div>
          )}
          <div className="sec-t recent-t">{t("最近拦截", "Recent blocks")}<a className="faint" href={log}>{t("全部", "All")}</a></div>
          {!store ? (
            <p className="faint small">{t("未启用事件存储。", "No event store.")}</p>
          ) : (
            <Async state={blocked} rows={3}>
              {() =>
                stopped.length === 0 ? (
                  <p className="faint small">{t("这段时间没有拦截。", "Nothing blocked in this period.")}</p>
                ) : (
                  <div className="recent">
                    {stopped.slice(0, 6).map((e) => {
                      const c = categoryOf(e);
                      return (
                        <a key={`${e.request_id}-${e.time}`} href={log} title={`${e.method} ${e.host}${e.path}`}>
                          <Badge tone="bad">{CATEGORIES[c]?.[lang] ?? (c === "access" ? t("黑白名单", "Access list") : c === "other" ? other : c)}</Badge>
                          <span className="mono dim">{e.client ?? "—"}</span>
                          <span className="faint push">{ago(e.time, Date.now(), t)}</span>
                        </a>
                      );
                    })}
                  </div>
                )
              }
            </Async>
          )}
        </Panel>
      </div>

      <div className="row c2">
        <Async state={traffic}>
          {(p) => !p ? (
            <Panel title={t("访问情况", "Requests")}>
              <WiredEmpty what={t("每个时间段的请求数", "Requests per interval")} missing={store ? off : t("未启用事件存储。", "No event store.")} />
            </Panel>
          ) : (
            <Panel
              title={t("访问情况", "Requests")}
              actions={<span className="dim">{t("峰值", "Peak")} <b className="num strong">{compact(Math.max(0, ...p.series.values))}</b> / {perStep(p.series.step, t)}</span>}
            >
              <Trend times={p.series.times} step={p.series.step} series={[{ name: t("请求", "Requests"), color: 0, values: p.series.values }]} label={t("访问情况", "Requests")} />
            </Panel>
          )}
        </Async>
        <Panel
          title={t("拦截情况", "Blocks")}
          sub={real?.capped ? t(`按已加载的 ${ev.length} 条事件`, `Over the ${ev.length} events loaded`) : undefined}
          actions={real && <span className="dim">{t("峰值", "Peak")} <b className="num strong">{Math.max(0, ...hourly.values).toLocaleString()}</b> / {perStep(hourly.step, t)}</span>}
        >
          {!store ? (
            <p className="faint small">{t("未启用事件存储。", "No event store.")}</p>
          ) : (
            <Async state={blocked}>
              {() => (
                <Trend
                  times={hourly.times}
                  step={hourly.step}
                  series={[
                    { name: t("拦截", "Blocked"), color: 1, values: hourly.values },
                    { name: t("观测命中", "Would block"), color: 3, values: flagged.values },
                  ]}
                  label={t("拦截情况", "Blocks")}
                />
              )}
            </Async>
          )}
        </Panel>
      </div>

      <Async state={traffic}>
        {(p) => {
          if (!p) return <NoBreakdowns missing={store ? off : t("未启用事件存储。", "No event store.")} />;
          const statuses = p.tops.status.items;
          const classes = ["2", "3", "4", "5"].map((c) => ({ key: `${c}xx`, label: `${c}xx`, count: statuses.filter((x) => x.key.startsWith(c)).reduce((a, x) => a + x.count, 0) })).filter((x) => x.count > 0);
          // The same code can come from the WAF and from upstream: one slice each.
          const codes = top6(statuses.map((x) => ({ key: `${x.key}-${x.group ?? ""}`, count: x.count })), other).map((x) => {
            const [code, group] = x.key.split("-");
            return x.key === "_rest" ? x : { ...x, label: group === "waf" ? t(`${code} WAF`, `${code} WAF`) : code ?? x.key };
          });
          const est = t("（估算，按每分钟 Top 合并）", " (estimated, from each minute's top)");
          return (
            <>
              <div className="row c2">
                <Panel title={t("客户端", "Clients")} sub={t("外环系统 · 内环浏览器", "Outer: systems · inner: browsers") + est}>
                  <RingLegend outer={top6(ranked(p.tops.os), other)} inner={top6(ranked(p.tops.browser), other)} outerTitle={t("系统", "Systems")} innerTitle={t("浏览器", "Browsers")} label={t("客户端分布", "Clients")} />
                </Panel>
                <Panel title={t("响应状态", "Response status")} sub={t("外环分类 · 内环状态码", "Outer: classes · inner: codes") + est}>
                  <RingLegend outer={classes} inner={codes} outerTitle={t("分类", "Classes")} innerTitle={t("状态码", "Codes")} label={t("响应状态分布", "Response status")} />
                </Panel>
              </div>
              <div className="row c2">
                <Panel title={t("来源域名", "Referring domains")}>
                  <RankList rows={ranked(p.tops["referrer-host"]).map((x) => ({ key: x.key, label: x.key, count: x.count }))} />
                </Panel>
                <Panel title={t("来源页面", "Referring pages")}>
                  <RankList tone="s2" rows={ranked(p.tops["referrer-page"]).map((x) => ({ key: x.key, label: x.key, title: x.key, count: x.count }))} />
                </Panel>
                <Panel title={t("受访域名", "Hosts visited")}>
                  <RankList rows={ranked(p.tops.host).map((x) => ({ key: x.key, label: x.key, count: x.count }))} />
                </Panel>
                <Panel title={t("受访页面", "Pages visited")} sub={t("路径按模块归并（{n}、{id}，不含查询串）", "Paths folded as the module folds them ({n}, {id}, no query)")}>
                  <RankList tone="s2" mono rows={ranked(p.tops.page).map((x) => ({ key: x.key, label: x.key, title: x.key, count: x.count }))} />
                </Panel>
              </div>
            </>
          );
        }}
      </Async>
    </>
  );
}

// The breakdown panels on a real control plane: same layout, nothing invented in them.
function NoBreakdowns({ missing }: { missing: string }) {
  const { t } = useLang();
  const panel = (title: string, what: string) => (
    <Panel title={<>{title} <NotWired /></>}>
      <WiredEmpty what={what} missing={missing} />
    </Panel>
  );
  return (
    <>
      <div className="row c2">
        {panel(t("客户端", "Clients"), t("请求的系统与浏览器分布", "Requests by system and browser"))}
        {panel(t("响应状态", "Response status"), t("响应状态码分布", "Responses by status code"))}
      </div>
      <div className="row c2">
        {panel(t("来源域名", "Referring domains"), t("请求来源域名排行", "Top referring domains"))}
        {panel(t("来源页面", "Referring pages"), t("请求来源页面排行", "Top referring pages"))}
        {panel(t("受访域名", "Hosts visited"), t("受访域名排行", "Top hosts visited"))}
        {panel(t("受访页面", "Pages visited"), t("受访页面排行", "Top pages visited"))}
      </div>
    </>
  );
}
