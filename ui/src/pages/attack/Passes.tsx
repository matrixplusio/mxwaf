import { Button, Input, Table, Tooltip } from "@arco-design/web-react";
import { PassesArt } from "../../components/art/PassesArt.tsx";
import { useMemo, useState, type KeyboardEvent } from "react";
import { areaLines } from "../../components/chartOptions.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { EChart, usePalette, type ChartOption } from "../../components/EChart.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Empty, Guide, Panel, Tip } from "../../components/ui.tsx";
import type { Page, ReasonCount, WafEvent } from "../../api/types.ts";
import type { Loaded } from "../../lib/app.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { eventsToCsv, sortCounts, splitByConfig } from "../../lib/events.ts";
import { useLang } from "../../lib/i18n.tsx";
import { isByConfig, passReason, wasPassed } from "../../lib/reasons.ts";
import { Cells } from "../stats/common.tsx";
import { AppLink, download, EventDrawer, Incomplete, MoreBar, RateChips, useMoreEvents, useReasonText } from "./events.tsx";
import { bucketOf, CopyButton, FilterChips, makeBuckets, ReqLine, When, type Chip } from "./overview.tsx";
import "./attack.css";
import "./passes.css";

const PAGE = 500;
const OTHER = "__other";
// Four reasons get their own colour in the chart; the rest share one, so colours stay readable.
const TOP = 4;

type Kind = "review" | "config" | "refused";

function kindOf(e: WafEvent, reason: string | null): Kind {
  if (!wasPassed(e)) return "refused";
  return reason && isByConfig(reason) ? "config" : "review";
}

function ReasonBadge({ e }: { e: WafEvent }) {
  const { t } = useLang();
  const text = useReasonText();
  const r = passReason(e);
  const k = kindOf(e, r);
  return (
    <span className="ps-reason">
      <span className={`ps-tag ${k}`}>
        <I name={k === "refused" ? "ban" : k === "config" ? "minus" : "eye"} />
        {k === "refused" ? t(`拒绝 ${e.type === "uninspected" && e.status ? e.status : ""}`, `Refused ${e.type === "uninspected" && e.status ? e.status : ""}`) : k === "config" ? t("按配置", "By config") : t("待复查", "Review")}
      </span>
      <span className="atk-two">
        <span>{r ? text(r) : "—"}</span>
        {r && <small className="mono">{r}</small>}
      </span>
    </span>
  );
}

// Reasons ranked, with a picked state: clicking one filters the events below.
function ReasonRank({ rows, picked, onPick, empty, tone }: { rows: ReasonCount[]; picked: string; onPick: (r: string) => void; empty: string; tone: "warn" | "mute" }) {
  const { t } = useLang();
  const text = useReasonText();
  if (rows.length === 0) return <p className="faint ps-empty">{empty}</p>;
  const max = Math.max(1, ...rows.map((r) => r.passed + r.refused));
  const sum = rows.reduce((n, r) => n + r.passed + r.refused, 0);
  return (
    <div className={`ps-rank ${tone}`}>
      {rows.map((r, i) => {
        const n = r.passed + r.refused;
        const on = picked === r.reason;
        return (
          <Tooltip key={r.reason} content={t(`放行 ${r.passed.toLocaleString()} · 拒绝 ${r.refused.toLocaleString()}，点击只看这个原因`, `passed ${r.passed.toLocaleString()} · refused ${r.refused.toLocaleString()}; click to see only this reason`)}>
            <button type="button" className={`ps-it${on ? " on" : ""}`} aria-pressed={on} onClick={() => onPick(r.reason)}>
              <span className={`ix${i < 3 ? " lead" : ""}`}>{i + 1}</span>
              <span className="lab">
                <span className="n">{text(r.reason)}</span>
                <small className="mono">{r.reason}{r.refused ? ` · ${t("拒绝", "refused")} ${r.refused.toLocaleString()}` : ""}</small>
              </span>
              <span className="v num">{n.toLocaleString()}</span>
              <span className="pc num">{sum ? Math.round((n / sum) * 100) : 0}%</span>
              <span className="tr">
                <span className="fl" style={{ width: `${(n / max) * 100}%` }}>
                  <span className="rf" style={{ width: `${n ? (r.refused / n) * 100 : 0}%` }} />
                </span>
              </span>
            </button>
          </Tooltip>
        );
      })}
    </div>
  );
}

function PassTrend({ items, since, partial, picked, onPick }: { items: WafEvent[]; since: string; partial: boolean; picked: string; onPick: (r: string) => void }) {
  const { t } = useLang();
  const { hours } = useApp();
  const text = useReasonText();
  const p = usePalette();
  const buckets = useMemo(() => makeBuckets(since, hours), [since, hours]);
  const { top, series } = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of items) {
      const r = passReason(e);
      if (r) counts.set(r, (counts.get(r) ?? 0) + 1);
    }
    const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const top = ranked.slice(0, TOP).map(([k]) => k);
    const keys = ranked.length > TOP ? [...top, OTHER] : top;
    const rows = new Map(keys.map((k) => [k, buckets.starts.map(() => 0)]));
    for (const e of items) {
      const r = passReason(e);
      if (!r) continue;
      const i = bucketOf(buckets, e.time);
      const row = rows.get(top.includes(r) ? r : OTHER);
      if (i >= 0 && row) row[i] = (row[i] ?? 0) + 1;
    }
    return { top: keys, series: keys.map((k) => ({ key: k, values: rows.get(k) ?? [] })) };
  }, [items, buckets]);
  const name = (k: string) => (k === OTHER ? t("其他原因", "Other reasons") : text(k));
  const option: ChartOption = useMemo(() => {
    const o = areaLines(p, buckets.labels, series.map((s, i) => ({ name: name(s.key), values: s.values, color: s.key === OTHER ? 5 : i })), { bars: true, stack: true });
    const list = (o.series ?? []) as Record<string, unknown>[];
    // Picked reason stays solid, the others fade, so the chart shows what the table shows.
    return {
      ...o,
      color: series.map((s, i) => (s.key === OTHER ? p.text3 : p.series[i] ?? p.brand)),
      series: list.map((s, i) => {
        const key = series[i]?.key;
        const fade = picked !== "" && key !== picked && !(key === OTHER && !top.includes(picked));
        const c = key === OTHER ? p.text3 : p.series[i] ?? p.brand;
        return { ...s, cursor: key === OTHER ? "default" : "pointer", itemStyle: { ...(s.itemStyle as object), color: c, opacity: fade ? 0.25 : 1 } };
      }),
    };
    // name depends on the language only, which t tracks.
    // eslint-disable-next-line
  }, [p, buckets.labels, series, picked, top, t]);
  const total = items.filter((e) => passReason(e)).length;
  const unit = buckets.size === 300_000 ? t("5 分钟", "5 min") : buckets.size === 3_600_000 ? t("小时", "hour") : t("6 小时", "6 h");
  return (
    <Panel
      title={t("放行趋势", "Passes over time")}
      sub={t(`每${unit}的事件数，按原因堆叠；点颜色块只看那个原因`, `Events per ${unit}, stacked by reason; click a band to see only that reason`)}
      actions={<span className="atk-ministats"><span><small>{t("已加载事件", "Events loaded")}</small><b><CountUp value={total} /></b></span></span>}
    >
      {total === 0 ? (
        <Empty kind="quiet">{t("这段时间没有放行或拒绝的事件。有请求因为读不懂、超过检查上限或配置跳过检查时，会出现在这里。", "No passes or refusals in this period. Requests that could not be read, went over the inspection limit or were skipped by configuration appear here.")}</Empty>
      ) : (
        <>
          <EChart
            option={option}
            height={220}
            label={t(`每${unit}按原因的放行与拒绝事件，共 ${total} 条`, `Passes and refusals per ${unit} by reason, ${total} in all`)}
            onClick={(ev) => {
              const k = series.find((s) => name(s.key) === ev.seriesName)?.key;
              if (k && k !== OTHER) onPick(k);
            }}
          />
          {partial && <p className="atk-partial"><I name="info" />{t(`只统计已加载的 ${total} 条；还有更多，图是下限。`, `Counts only the ${total} loaded; more exist, so the chart is a floor.`)}</p>}
        </>
      )}
    </Panel>
  );
}

// Shown instead of the attack guide on this tab.
export function PassesGuide() {
  const { t } = useLang();
  return (
    <Guide
      id="passes"
      title={t("「放行采集」", "Passes")}
      points={[
        t("请求体读不懂、超过检查上限、接口定义不可用时，引擎判断不了，默认放行，同时记一条事件并计数，不会悄悄放过。", "When the engine cannot judge a request (an unreadable body, a body over the inspection limit, an unavailable API definition), it passes by default and is recorded as an event and counted, never silently."),
        t("「待复查」是判断不了而放行的，优化误报和漏报从这里开始；「按配置不检查」是配置决定跳过的，通常不用处理。", "To review lists what passed because it could not be judged, where tuning starts; Not inspected by configuration is what configuration skipped, usually nothing to do."),
        t("敏感路由可以在 WAF 策略里配成拒绝，代价是可能挡住正常用户。", "Sensitive routes can refuse instead in the WAF policy, at the risk of turning away normal users."),
      ]}
      art={<PassesArt />}
    />
  );
}

export function Passes({ since, summary }: { since: string; summary: Loaded<Page<ReasonCount> | null> }) {
  const { namespace, backend } = useApp();
  const { t } = useLang();
  const text = useReasonText();
  const [reason, setReason] = useState("");
  const [client, setClient] = useState("");
  const [open, setOpen] = useState<WafEvent | null>(null);
  // Every reason, for the chart and the counts; the table asks the server for one reason when
  // one is picked, since filtering what is loaded would hide that reason's older events.
  const allQuery = { since, type: "uninspected" as const, limit: PAGE };
  const all = useLoad(() => backend.listEvents(namespace, allQuery), [backend, namespace, since]);
  const oneQuery = { ...allQuery, reason: reason || undefined };
  const one = useLoad(async () => (reason ? backend.listEvents(namespace, oneQuery) : null), [backend, namespace, since, reason]);
  const tableState: Loaded<Page<WafEvent>> = reason ? { ...one, data: one.data ?? undefined } : all;
  const more = useMoreEvents(tableState.data, reason ? oneQuery : allQuery);
  const allItems = all.data?.items ?? [];
  const pick = (r: string) => setReason(reason === r ? "" : r);

  const shown = more.items.filter((e) => !client || (e.client ?? "").includes(client));
  const chips: Chip[] = [];
  if (reason) chips.push({ key: "reason", label: <><I name="filter" />{text(reason)} <code className="faint">{reason}</code></>, clear: () => setReason("") });
  if (client) chips.push({ key: "ip", label: <><I name="user" /><span className="mono">{client}</span></>, clear: () => setClient("") });

  return (
    <Async state={summary}>
      {(page) => {
        const rows = sortCounts(page?.items ?? []);
        const { review, byConfig } = splitByConfig(rows);
        const unjudged = review.reduce((n, r) => n + r.passed, 0);
        const configured = byConfig.reduce((n, r) => n + r.passed, 0);
        const refused = rows.reduce((n, r) => n + r.refused, 0);
        const routes = new Set(allItems.map((e) => `${e.namespace ?? ""}/${e.route ?? ""}`).filter((k) => k !== "/"));
        const routesCapped = Boolean(all.data?.continue);
        return (
          <>
            <Incomplete reasons={page?.incomplete} />
            <Cells items={[
              { icon: "eye", iconTone: "warn", label: t("判断不了而放行", "Passed without a judgement"), value: <CountUp value={unjudged} />, hint: t("待复查原因的放行计数之和", "Sum of passes over reasons to review") },
              { icon: "minus", label: t("按配置不检查", "Not inspected by configuration"), value: <CountUp value={configured} />, hint: t("配置决定跳过检查的放行计数之和", "Sum of passes skipped by configuration") },
              { icon: "ban", iconTone: "bad", label: t("模块拒绝", "Refused by the module"), value: <CountUp value={refused} />, tone: refused ? "bad" : undefined, hint: t("没交给引擎、由模块直接返回错误的计数（如超过硬上限）", "Answered with an error by the module without the engine (over the hard limit, say)") },
              { icon: "list", label: t("原因", "Reasons"), value: <CountUp value={rows.length} />, unit: t(` 种 · 待复查 ${review.length}`, ` · ${review.length} to review`) },
              {
                icon: "app",
                label: t("涉及应用", "Applications affected"),
                value: all.data ? <>{routesCapped && <small>≥</small>}<CountUp value={routes.size} /></> : "—",
                hint: routesCapped ? t("按已加载的事件数，还有没加载的，是下限", "From the events loaded; more exist, so a floor") : t("按这段时间的事件", "From this period's events"),
              },
            ]} />
            <PassTrend items={allItems} since={since} partial={Boolean(all.data?.continue)} picked={reason} onPick={pick} />
            <div className="row c2">
              <Panel title={<span className="ps-h"><span className="ps-sw warn" />{t("待复查", "To review")}</span>} sub={t("判断不了而放行，优化误报和漏报从这里开始", "Passed because it could not be judged; tuning starts here")}>
                <ReasonRank tone="warn" rows={review} picked={reason} onPick={pick} empty={t("这段时间没有判断不了的请求。请求体读不懂、超过检查上限或接口定义不可用时会记在这里。", "Nothing went unjudged in this period. Unreadable bodies, bodies over the inspection limit and unavailable API definitions are recorded here.")} />
              </Panel>
              <Panel title={<span className="ps-h"><span className="ps-sw mute" />{t("按配置不检查", "Not inspected by configuration")}</span>} sub={t("配置决定的，通常不用处理", "Decided by configuration; usually nothing to do")}>
                <ReasonRank tone="mute" rows={byConfig} picked={reason} onPick={pick} empty={t("没有。路由关闭 WAF、协议升级或响应体不检查时会记在这里。", "None. Routes with WAF off, upgraded connections and uninspected responses are recorded here.")} />
              </Panel>
            </div>
            <p className="ps-note">{t("按原因计数，数字是下限", "Counted per reason; lower bounds")}<Tip>{t("一个请求可有多个原因，合计可能多于请求数。事件可能在输出时丢弃（见指标 mxwaf_events_dropped），这里的数字是下限。", "One request can have several reasons, so the total can exceed the requests. Events can be dropped on output (see mxwaf_events_dropped), so these counts are lower bounds.")}</Tip></p>
            <div className="panel">
              <div className="atk-filters">
                <b className="ps-tt">{reason ? text(reason) : t("明细", "Events")}</b>
                <Input size="small" allowClear style={{ width: 180 }} prefix={<I name="search" />} placeholder={t("源 IP", "Source IP")} value={client} onChange={(v) => setClient(v.trim())} />
                <span className="grow" />
                <Tooltip content={t("重新读取", "Reload")}>
                  <Button size="small" icon={<I name="refresh" />} aria-label={t("重新读取", "Reload")} onClick={() => { all.reload(); one.reload(); summary.reload(); }} />
                </Tooltip>
                <Tooltip content={t("只导出已加载并符合筛选的部分", "Only what is loaded and matches the filters is exported")}>
                  <Button size="small" icon={<I name="download" />} disabled={!tableState.data} onClick={() => download("mxwaf-passes.csv", eventsToCsv(shown))}>{t("导出", "Export")}</Button>
                </Tooltip>
              </div>
              <FilterChips chips={chips} onClearAll={() => { setReason(""); setClient(""); }} />
              <Async state={tableState} rows={6}>
                {() => (
                  <>
                    <Incomplete reasons={more.incomplete} />
                    <Table
                      className="atk-table"
                      rowKey={(e: WafEvent) => `${e.request_id}-${e.type}-${e.time}`}
                      data={shown}
                      noDataElement={<Empty kind="filter">{more.next ? t("已加载的部分里没有符合条件的事件，后面还有没加载的。", "None of what is loaded matches, and more is not loaded yet.") : t("这段时间没有符合条件的放行。换个时间范围或清除筛选再看。", "No matching passes in this period. Try another period or clear the filters.")}</Empty>}
                      pagination={{ pageSize: 20, hideOnSinglePage: true, size: "small", showTotal: true }}
                      rowClassName={(e: WafEvent) => (open === e ? "sel" : "")}
                      onRow={(e: WafEvent) => ({ onClick: () => setOpen(e), onKeyDown: (k: KeyboardEvent) => { if (k.key === "Enter") setOpen(e); }, tabIndex: 0 })}
                      columns={[
                        { title: t("原因", "Reason"), render: (_: unknown, e: WafEvent) => <><ReasonBadge e={e} /><RateChips e={e} /></> },
                        { title: t("请求", "Request"), render: (_: unknown, e: WafEvent) => <Tooltip content={`${e.method} ${e.host}${e.path}`}><span><ReqLine e={e} /></span></Tooltip> },
                        { title: t("应用", "Application"), render: (_: unknown, e: WafEvent) => <AppLink e={e} /> },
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
                        { title: t("时间", "Time"), render: (_: unknown, e: WafEvent) => <When iso={e.time} /> },
                        { title: "", align: "right", render: (_: unknown, e: WafEvent) => <Button size="mini" type="text" onClick={(ev) => { ev.stopPropagation(); setOpen(e); }}>{t("详情", "Details")}</Button> },
                      ]}
                    />
                    <MoreBar more={more}>{client && <span>{t(`筛选后 ${shown.length} 条（只筛已加载的）`, `${shown.length} after filtering (loaded only)`)}</span>}</MoreBar>
                  </>
                )}
              </Async>
            </div>
            {open && <EventDrawer event={open} related={more.items} onPick={setOpen} onClose={() => setOpen(null)} onClient={(ip) => { setClient(ip); setOpen(null); }} />}
          </>
        );
      }}
    </Async>
  );
}
