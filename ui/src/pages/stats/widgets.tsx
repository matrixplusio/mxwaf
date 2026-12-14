import type { EChartsType } from "echarts/core";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { areaLines, liveBars, rings, type Slice, type TimeSeries } from "../../components/chartOptions.ts";
import { EChart, type ChartOption, type Palette, usePalette } from "../../components/EChart.tsx";
import { useLang } from "../../lib/i18n.tsx";

// Axis labels short enough to fit: minutes within an hour, hours within two days, dates beyond.
export function timeLabels(times: string[], step: number): string[] {
  const two = (n: number) => String(n).padStart(2, "0");
  return times.map((iso) => {
    const d = new Date(iso);
    const hm = `${two(d.getHours())}:${two(d.getMinutes())}`;
    return step >= 6 * 3_600_000 || times.length > 30 ? `${two(d.getMonth() + 1)}-${two(d.getDate())} ${hm}` : hm;
  });
}

// A smooth area chart with a crosshair and the peak marked on the first series.
export function Trend({ times, step, series, height = 240, label, bars, peak = true, palette }: {
  times: string[];
  step: number;
  series: TimeSeries[];
  height?: number | string;
  label: string;
  bars?: boolean;
  peak?: boolean;
  palette?: Palette;
}) {
  const { t } = useLang();
  const own = usePalette();
  const p = palette ?? own;
  const key = JSON.stringify([times, series]);
  const option = useMemo<ChartOption>(() => {
    const o = areaLines(p, timeLabels(times, step), series, { bars }) as { series: Record<string, unknown>[] } & ChartOption;
    // Room on the right for a peak label on the last bucket.
    (o as { grid?: Record<string, unknown> }).grid = { left: 8, right: 24, top: 28, bottom: 4, containLabel: true };
    const first = o.series[0];
    const top = Math.max(0, ...(series[0]?.values ?? []));
    if (first && peak && top > 0) {
      first.markPoint = {
        symbol: "circle",
        symbolSize: 8,
        itemStyle: { color: p.series[series[0]?.color ?? 0] ?? p.brand, borderColor: p.surface, borderWidth: 2 },
        label: { position: "top", distance: 6, color: p.text2, fontSize: 11, formatter: `${t("峰值", "Peak")} {c}` },
        data: [{ type: "max", name: t("峰值", "Peak") }],
      };
    }
    return o;
    // key stands in for the arrays, which are rebuilt on every render.
    // eslint-disable-next-line
  }, [p, key, step, bars, peak, t]);
  return <EChart option={option} height={height} label={label} />;
}

export interface LegendRow {
  key: string;
  label: string;
  count: number;
}

const fmt = (n: number) => (n >= 10_000 ? `${(n / 1000).toFixed(n >= 100_000 ? 0 : 1)}k` : n.toLocaleString());

// One or two rings with a legend beside them that names every slice and its value.
// Hovering a legend row lights up its slice; clicking a row or a slice calls onPick.
export function RingLegend({ outer, inner, outerTitle, innerTitle, center, label, onPick, height = 190, palette }: {
  outer: LegendRow[];
  inner?: LegendRow[];
  outerTitle?: string;
  innerTitle?: string;
  center?: { value: string; label: string };
  label: string;
  onPick?: (key: string) => void;
  height?: number;
  palette?: Palette;
}) {
  const own = usePalette();
  const p = palette ?? own;
  const chart = useRef<EChartsType | null>(null);
  const key = JSON.stringify([outer, inner, center]);
  const option = useMemo<ChartOption>(() => {
    const slice = (r: LegendRow): Slice => ({ name: r.label, value: r.count });
    return rings(p, outer.map(slice), inner?.map(slice), center);
    // eslint-disable-next-line
  }, [p, key]);
  const light = (seriesIndex: number, dataIndex: number, on: boolean) => {
    const c = chart.current;
    if (!c) return;
    c.dispatchAction({ type: on ? "highlight" : "downplay", seriesIndex, dataIndex });
    if (on) c.dispatchAction({ type: "showTip", seriesIndex, dataIndex });
    else c.dispatchAction({ type: "hideTip" });
  };
  const byName = (name?: string) => [...outer, ...(inner ?? [])].find((r) => r.label === name)?.key;
  const col = (rows: LegendRow[], si: number, title?: string) => (
    <div className="rl-col">
      {title && <div className="rl-t">{title}</div>}
      {rows.map((r, i) => {
        const body = (
          <>
            {/* Same colour order as the ring: s1..s5, then grey. */}
            <i className={`dot d${Math.min(i, 5)}`} />
            <span className="n" title={r.label}>{r.label}</span>
            <b className="num">{fmt(r.count)}</b>
          </>
        );
        const hover = { onMouseEnter: () => light(si, i, true), onMouseLeave: () => light(si, i, false), onFocus: () => light(si, i, true), onBlur: () => light(si, i, false) };
        return onPick ? (
          <button type="button" key={r.key} className="rl-row" onClick={() => onPick(r.key)} {...hover}>{body}</button>
        ) : (
          <div key={r.key} className="rl-row" tabIndex={0} {...hover}>{body}</div>
        );
      })}
    </div>
  );
  return (
    <div className="rl">
      <div className="rl-chart">
        <EChart option={option} height={height} label={label} onReady={(c) => (chart.current = c)} onClick={onPick ? (e) => { const k = byName(e.name); if (k) onPick(k); } : undefined} />
      </div>
      <div className={`rl-legend${inner ? " two" : ""}`}>
        {col(outer, 0, inner ? outerTitle : undefined)}
        {inner && col(inner, 1, innerTitle)}
      </div>
    </div>
  );
}

export interface RankRow {
  key: string;
  label: ReactNode;
  title?: string;
  count: number;
}

// Ranked bars with the share of the whole; long lists open in place.
export function RankList({ rows, tone = "s1", total, onPick, empty, initial = 5, mono }: {
  rows: RankRow[];
  tone?: "s1" | "s2" | "s3" | "s4" | "s5" | "bad";
  total?: number;
  onPick?: (key: string) => void;
  empty?: string;
  initial?: number;
  mono?: boolean;
}) {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  if (rows.length === 0) return <p className="faint rk-empty">{empty ?? t("没有", "None")}</p>;
  const max = Math.max(1, ...rows.map((r) => r.count));
  const sum = total ?? rows.reduce((n, r) => n + r.count, 0);
  const shown = open ? rows : rows.slice(0, initial);
  return (
    <div className={`rk ${tone}`}>
      {shown.map((r, i) => {
        const share = sum ? (r.count / sum) * 100 : 0;
        const body = (
          <>
            <span className={`ix${i < 3 ? " lead" : ""}`}>{i + 1}</span>
            <span className={`n${mono ? " mono" : ""}`} title={r.title}>{r.label}</span>
            <span className="v num">{r.count.toLocaleString()}</span>
            <span className="pc num">{share >= 10 ? share.toFixed(0) : share.toFixed(1)}%</span>
            <span className="tr"><span className="fl" style={{ width: `${(r.count / max) * 100}%` }} /></span>
          </>
        );
        return onPick ? (
          <button type="button" key={r.key} className="rk-it" onClick={() => onPick(r.key)}>{body}</button>
        ) : (
          <div key={r.key} className="rk-it">{body}</div>
        );
      })}
      {rows.length > initial && (
        <button type="button" className="rk-more" onClick={() => setOpen((x) => !x)}>
          {open ? t("收起", "Show less") : t(`查看更多（${rows.length}）`, `Show all (${rows.length})`)}
        </button>
      )}
    </div>
  );
}

export function LiveBars({ values, height = 64, label, palette }: { values: number[]; height?: number; label: string; palette?: Palette }) {
  const own = usePalette();
  const p = palette ?? own;
  const key = values.join(",");
  // eslint-disable-next-line
  const option = useMemo(() => liveBars(p, values), [p, key]);
  return <EChart option={option} height={height} label={label} />;
}

export function go(to: string) {
  window.location.hash = to;
}
