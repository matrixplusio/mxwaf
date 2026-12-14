import type { ChartOption, Palette } from "./EChart.tsx";
import { axisBase, plainRich, tooltipBase } from "./EChart.tsx";

// Option builders shared by the pages, so every chart reads the same: smooth lines,
// gradient areas, a crosshair with exact values, labelled rings.

export interface TimeSeries {
  name: string;
  values: number[];
  // Index into the palette's series colours; fixed per meaning, never cycled.
  color: number;
}

function hexA(color: string, alpha: number): string {
  const m = /^#([0-9a-f]{6})$/i.exec(color.trim());
  if (!m) return color;
  const n = parseInt(m[1] ?? "000000", 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

export function areaLines(p: Palette, times: string[], series: TimeSeries[], opts: { height?: number; stack?: boolean; bars?: boolean; yName?: string } = {}): ChartOption {
  const ax = axisBase(p);
  return {
    color: series.map((s) => p.series[s.color] ?? p.brand),
    grid: { left: 8, right: 12, top: 28, bottom: 4, containLabel: true },
    tooltip: { ...tooltipBase(p), trigger: "axis", axisPointer: { type: opts.bars ? "shadow" : "line", lineStyle: { color: p.text3, type: "dashed" }, shadowStyle: { color: hexA(p.text3, 0.08) } } },
    legend: series.length > 1 ? { top: 0, right: 0, icon: "roundRect", itemWidth: 10, itemHeight: 10, textStyle: { color: p.text2, fontSize: 12 } } : undefined,
    xAxis: { type: "category", data: times, boundaryGap: Boolean(opts.bars), ...ax, splitLine: { show: false } },
    yAxis: { type: "value", name: opts.yName, nameTextStyle: { color: p.text3, fontSize: 11 }, minInterval: 1, ...ax, axisLine: { show: false } },
    series: series.map((s) => {
      const c = p.series[s.color] ?? p.brand;
      return opts.bars
        ? { name: s.name, type: "bar", stack: opts.stack ? "total" : undefined, data: s.values, barMaxWidth: 14, itemStyle: { borderRadius: [3, 3, 0, 0], color: c }, emphasis: { focus: "series" } }
        : {
            name: s.name,
            type: "line",
            smooth: 0.35,
            symbol: "circle",
            symbolSize: 6,
            showSymbol: false,
            stack: opts.stack ? "total" : undefined,
            data: s.values,
            lineStyle: { width: 2, color: c },
            itemStyle: { color: c, borderColor: p.surface, borderWidth: 2 },
            areaStyle: { color: { type: "linear", x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: hexA(c, 0.32) }, { offset: 1, color: hexA(c, 0.02) }] } },
            emphasis: { focus: "series" },
          };
    }),
  };
}

export interface Slice {
  name: string;
  value: number;
}

// One or two rings; the inner ring is a second breakdown (for example browsers inside systems).
// Labels live in the page's own legend, so the ring stays clean.
export function rings(p: Palette, outer: Slice[], inner?: Slice[], center?: { value: string; label: string }): ChartOption {
  const pal = [...p.series, p.text3];
  const ring = (data: Slice[], radius: [string, string]) => ({
    type: "pie",
    radius,
    center: ["50%", "50%"],
    avoidLabelOverlap: false,
    label: { show: false },
    labelLine: { show: false },
    itemStyle: { borderColor: p.surface, borderWidth: 2, borderRadius: 3 },
    emphasis: { scale: true, scaleSize: 4 },
    data: data.map((d, i) => ({ ...d, itemStyle: { color: pal[i] ?? p.text3 } })),
  });
  return {
    tooltip: { ...tooltipBase(p), trigger: "item", formatter: (x: { name: string; value: number; percent: number }) => `${plainRich(x.name)}\n${x.value}  (${x.percent}%)` },
    graphic: center
      ? [
          { type: "text", left: "center", top: "42%", style: { text: center.value, fill: p.text, fontSize: 22, fontWeight: 650 } },
          { type: "text", left: "center", top: "56%", style: { text: center.label, fill: p.text3, fontSize: 12 } },
        ]
      : undefined,
    series: inner ? [ring(outer, ["72%", "90%"]), ring(inner, ["48%", "64%"])] : [ring(outer, ["64%", "88%"])],
  };
}

// Narrow live bars, newest on the right.
export function liveBars(p: Palette, values: number[]): ChartOption {
  return {
    grid: { left: 0, right: 0, top: 4, bottom: 0 },
    tooltip: { ...tooltipBase(p), trigger: "axis", axisPointer: { type: "none" } },
    xAxis: { type: "category", show: false, data: values.map((_, i) => `${(values.length - 1 - i) * 5}s`) },
    yAxis: { type: "value", show: false },
    series: [{ type: "bar", data: values, barWidth: "55%", itemStyle: { color: p.series[0] ?? p.brand, borderRadius: [2, 2, 0, 0] } }],
  };
}

export function hourLabels(hours: number, now = Date.now(), step = 1): string[] {
  return Array.from({ length: Math.ceil(hours / step) }, (_, i) => {
    const d = new Date(now - (hours - 1 - i * step) * 3_600_000);
    return `${String(d.getHours()).padStart(2, "0")}:00`;
  });
}
