import { Button, Message, Tooltip } from "@arco-design/web-react";
import { useMemo, useRef, type ReactNode } from "react";
import type { EChartsType } from "echarts/core";
import { areaLines, rings } from "../../components/chartOptions.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { EChart, usePalette, type ChartOption } from "../../components/EChart.tsx";
import { I } from "../../components/icons.tsx";
import type { WafEvent } from "../../api/types.ts";
import { useLang } from "../../lib/i18n.tsx";
import { eventCategory, time, useCategoryText } from "./events.tsx";
import { dateTime } from "../../lib/time.ts";

type T = (zh: string, en: string) => string;

// ---------- Time buckets over the selected period ----------

export interface Buckets {
  size: number;
  starts: number[];
  labels: string[];
}

// Bars stay readable for every period: 5 minutes over an hour, hours over a day, 6 hours over a week.
export function makeBuckets(since: string, hours: number): Buckets {
  const from = Date.parse(since);
  const now = from + hours * 3_600_000;
  const size = hours <= 1 ? 300_000 : hours <= 24 ? 3_600_000 : 6 * 3_600_000;
  const end = Math.ceil(now / size) * size;
  // One more bucket when the window does not start on a boundary, so its first minutes still count.
  const n = Math.ceil((end - from) / size);
  const starts = Array.from({ length: n }, (_, i) => end - (n - i) * size);
  const pad = (v: number) => String(v).padStart(2, "0");
  const labels = starts.map((s) => {
    const d = new Date(s);
    const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    return size > 3_600_000 ? `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}` : hm;
  });
  return { size, starts, labels };
}

export function bucketOf(b: Buckets, iso: string): number {
  const ms = Date.parse(iso);
  const first = b.starts[0] ?? 0;
  const i = Math.floor((ms - first) / b.size);
  return i >= 0 && i < b.starts.length ? i : -1;
}

export function bucketText(b: Buckets, start: number): string {
  const i = b.starts.indexOf(start);
  const a = b.labels[i] ?? dateTime(start);
  const end = new Date(start + b.size);
  const pad = (v: number) => String(v).padStart(2, "0");
  return `${a} – ${pad(end.getHours())}:${pad(end.getMinutes())}`;
}

// ---------- Category colours ----------

// The five most frequent kinds in what is loaded get the five series colours, in rank order,
// and everything else shares one grey "other": the ring and the dots in the table read alike.
export const OTHER = "__other";
const UNCLASSIFIED = "__none";

export interface CategoryScale {
  slices: { key: string; count: number }[];
  index: (c: string | undefined) => number;
  matches: (pick: string, e: WafEvent) => boolean;
}

export function catKey(e: WafEvent): string {
  return eventCategory(e) ?? UNCLASSIFIED;
}

export function categoryScale(events: WafEvent[]): CategoryScale {
  const counts = new Map<string, number>();
  for (const e of events) counts.set(catKey(e), (counts.get(catKey(e)) ?? 0) + 1);
  const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const top = ranked.slice(0, 5);
  const rest = ranked.slice(5).reduce((n, [, c]) => n + c, 0);
  const slices = top.map(([key, count]) => ({ key, count }));
  if (rest > 0) slices.push({ key: OTHER, count: rest });
  const pos = new Map(top.map(([k], i) => [k, i]));
  return {
    slices,
    index: (c) => pos.get(c ?? UNCLASSIFIED) ?? 5,
    matches: (pick, e) => (pick === OTHER ? !pos.has(catKey(e)) : catKey(e) === pick),
  };
}

export function useCatLabel() {
  const { t } = useLang();
  const cat = useCategoryText();
  return (key: string) => (key === OTHER ? t("其他", "Other") : key === UNCLASSIFIED ? cat(undefined) : cat(key));
}

export function Dot({ i }: { i: number }) {
  return <i className={`atk-dot c${Math.min(5, Math.max(0, i))}`} aria-hidden="true" />;
}

// ---------- Charts above the tables ----------

function faded<V>(data: V[], picked: number | null): (V | { value: V; itemStyle: { opacity: number } })[] {
  return data.map((v, i) => (picked === null || picked === i ? v : { value: v, itemStyle: { opacity: 0.28 } }));
}

export function AttackCharts({ events, buckets, scale, bucket, category, onBucket, onCategory, partial }: {
  events: WafEvent[];
  buckets: Buckets;
  scale: CategoryScale;
  bucket: number | null;
  category: string;
  onBucket: (start: number | null) => void;
  onCategory: (key: string) => void;
  partial: boolean;
}) {
  const { t } = useLang();
  const p = usePalette();
  const label = useCatLabel();
  const ring = useRef<EChartsType | null>(null);

  const series = useMemo(() => {
    const blocked = buckets.starts.map(() => 0);
    const flagged = buckets.starts.map(() => 0);
    for (const e of events) {
      if (e.type !== "decision") continue;
      const i = bucketOf(buckets, e.time);
      if (i < 0) continue;
      if (e.outcome === "blocked") blocked[i] = (blocked[i] ?? 0) + 1;
      else if (e.outcome === "flagged") flagged[i] = (flagged[i] ?? 0) + 1;
    }
    return { blocked, flagged };
  }, [events, buckets]);

  const pickedIndex = bucket === null ? null : buckets.starts.indexOf(bucket);
  const bars: ChartOption = useMemo(() => {
    const o = areaLines(p, buckets.labels, [
      { name: t("已拦截", "Blocked"), values: series.blocked, color: 1 },
      { name: t("本来会拦", "Would block"), values: series.flagged, color: 3 },
    ], { bars: true, stack: true });
    const list = (o.series ?? []) as Record<string, unknown>[];
    return { ...o, series: list.map((s) => ({ ...s, cursor: "pointer", data: faded(s.data as number[], pickedIndex !== null && pickedIndex >= 0 ? pickedIndex : null) })) };
  }, [p, buckets.labels, series, pickedIndex, t]);

  const total = scale.slices.reduce((n, s) => n + s.count, 0);
  const pickedSlice = scale.slices.findIndex((s) => s.key === category);
  const donut: ChartOption = useMemo(() => {
    const o = rings(p, scale.slices.map((s) => ({ name: label(s.key), value: s.count })), undefined, { value: total.toLocaleString(), label: t("次攻击", "attacks") });
    const list = (o.series ?? []) as Record<string, unknown>[];
    return {
      ...o,
      series: list.map((s) => ({
        ...s,
        data: (s.data as Record<string, unknown>[]).map((d, i) => (pickedSlice < 0 || pickedSlice === i ? d : { ...d, itemStyle: { ...(d.itemStyle as object), opacity: 0.3 } })),
      })),
    };
    // label is rebuilt every render but only changes with the language, which t already tracks.
  }, [p, scale, total, pickedSlice, t]);

  const hl = (type: "highlight" | "downplay", i: number) => ring.current?.dispatchAction({ type, seriesIndex: 0, dataIndex: i });
  const sum = series.blocked.reduce((a, b) => a + b, 0) + series.flagged.reduce((a, b) => a + b, 0);
  const peak = Math.max(0, ...series.blocked.map((b, i) => b + (series.flagged[i] ?? 0)));
  const unit = buckets.size === 300_000 ? t("5 分钟", "5 min") : buckets.size === 3_600_000 ? t("小时", "hour") : t("6 小时", "6 h");

  return (
    <div className="atk-overview">
      <section className="panel">
        <header className="panel-h">
          <h3>{t("攻击趋势", "Attacks over time")}</h3>
          <span className="sub">{t(`每${unit}，点柱子只看那段时间`, `Per ${unit}; click a bar to see only that slot`)}</span>
          <div className="right atk-ministats">
            <span><small>{t("合计", "Total")}</small><b><CountUp value={sum} /></b></span>
            <span><small>{t(`峰值 / ${unit}`, `Peak / ${unit}`)}</small><b><CountUp value={peak} /></b></span>
          </div>
        </header>
        <div className="panel-b">
          <EChart
            option={bars}
            height={196}
            label={t(`每${unit}的已拦截与本来会拦次数，共 ${sum} 次`, `Blocked and would-block per ${unit}, ${sum} in all`)}
            onClick={(ev) => {
              const s = ev.dataIndex === undefined ? undefined : buckets.starts[ev.dataIndex];
              if (s !== undefined) onBucket(s === bucket ? null : s);
            }}
          />
          {partial && <p className="atk-partial"><I name="info" />{t(`只统计已加载的 ${events.length} 条；还有没加载的，加载更多后图会变。`, `Counts only the ${events.length} loaded; more exist, and loading them changes the chart.`)}</p>}
        </div>
      </section>
      <section className="panel">
        <header className="panel-h">
          <h3>{t("攻击类型", "Attack types")}</h3>
          <span className="sub">{t("点类型筛选", "Click to filter")}</span>
        </header>
        <div className="panel-b atk-ring">
          {total === 0 ? <p className="atk-empty">{t("没有可统计的攻击。", "No attacks to count.")}</p> : (
            <>
              <EChart
                option={donut}
                height={168}
                label={t("按攻击类型的次数", "Attacks by type")}
                onReady={(c) => { ring.current = c; }}
                onClick={(ev) => { const s = ev.dataIndex === undefined ? undefined : scale.slices[ev.dataIndex]; if (s) onCategory(s.key === category ? "" : s.key); }}
              />
              <ul className="atk-ring-legend">
                {scale.slices.map((s, i) => (
                  <li key={s.key}>
                    <button
                      type="button"
                      className={category === s.key ? "on" : ""}
                      aria-pressed={category === s.key}
                      onMouseEnter={() => hl("highlight", i)}
                      onMouseLeave={() => hl("downplay", i)}
                      onFocus={() => hl("highlight", i)}
                      onBlur={() => hl("downplay", i)}
                      onClick={() => onCategory(category === s.key ? "" : s.key)}
                    >
                      <Dot i={i} />
                      <span className="n">{label(s.key)}</span>
                      <span className="v num">{s.count.toLocaleString()}</span>
                      <span className="pct num">{total ? Math.round((s.count / total) * 100) : 0}%</span>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </section>
    </div>
  );
}

// ---------- Small shared pieces ----------

export interface Chip {
  key: string;
  label: ReactNode;
  clear: () => void;
}

export function FilterChips({ chips, onClearAll }: { chips: Chip[]; onClearAll: () => void }) {
  const { t } = useLang();
  if (chips.length === 0) return null;
  return (
    <div className="atk-chips" role="group" aria-label={t("生效的筛选", "Active filters")}>
      <span className="faint">{t("筛选", "Filters")}</span>
      {chips.map((c) => (
        <span key={c.key} className="atk-chip">
          {c.label}
          <button type="button" aria-label={t("清除这个筛选", "Clear this filter")} onClick={c.clear}><I name="x" /></button>
        </span>
      ))}
      {chips.length > 1 && <Button size="mini" type="text" onClick={onClearAll}>{t("全部清除", "Clear all")}</Button>}
    </div>
  );
}

export function copy(text: string, t: T) {
  // The clipboard API exists only in secure contexts; say so rather than fail silently.
  if (!navigator.clipboard) {
    Message.warning(t("这个页面不能写剪贴板，请手动复制", "This page cannot use the clipboard; copy by hand"));
    return;
  }
  navigator.clipboard.writeText(text).then(
    () => Message.success(t(`已复制 ${text}`, `Copied ${text}`)),
    () => Message.error(t("复制失败", "Copy failed")),
  );
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const { t } = useLang();
  return (
    <Tooltip content={label ?? t("复制", "Copy")}>
      <button type="button" className="atk-icon-btn" aria-label={label ?? t("复制", "Copy")} onClick={(ev) => { ev.stopPropagation(); copy(text, t); }}>
        <I name="copy" />
      </button>
    </Tooltip>
  );
}

export function ago(iso: string, t: T, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return t("刚刚", "just now");
  const m = Math.round(s / 60);
  if (m < 60) return t(`${m} 分钟前`, `${m} min ago`);
  const h = Math.round(m / 60);
  if (h < 48) return t(`${h} 小时前`, `${h} h ago`);
  return t(`${Math.round(h / 24)} 天前`, `${Math.round(h / 24)} d ago`);
}

export function When({ iso }: { iso: string }) {
  const { t } = useLang();
  return (
    <Tooltip content={time(iso)}>
      <span className="dim num nowrap">{ago(iso, t)}</span>
    </Tooltip>
  );
}

// Method and path in the usual request-line colours; the host is dimmed, it repeats per application.
export function ReqLine({ e, big }: { e: Pick<WafEvent, "method" | "host" | "path">; big?: boolean }) {
  return (
    <span className={`atk-req${big ? " big" : ""}`}>
      <span className={`m m-${e.method.toLowerCase()}`}>{e.method}</span>
      <span className="u">
        <span className="h">{e.host}</span>
        <span className="p">{e.path}</span>
      </span>
    </span>
  );
}
