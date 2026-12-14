import { BarChart, GaugeChart, HeatmapChart, LineChart, PieChart } from "echarts/charts";
import { GraphicComponent, GridComponent, LegendComponent, MarkLineComponent, MarkPointComponent, TooltipComponent, VisualMapComponent } from "echarts/components";
import * as echarts from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { useEffect, useRef, useState } from "react";

// Only what the pages draw, so the bundle stays small.
echarts.use([LineChart, BarChart, PieChart, GaugeChart, HeatmapChart, GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, MarkPointComponent, VisualMapComponent, GraphicComponent, CanvasRenderer]);

export type ChartOption = echarts.EChartsCoreOption;

// Colours come from tokens.css at draw time, so a theme switch redraws in the new palette.
export interface Palette {
  text: string;
  text2: string;
  text3: string;
  grid: string;
  border: string;
  surface: string;
  surface2: string;
  brand: string;
  ok: string;
  warn: string;
  bad: string;
  series: string[];
  seq: string[];
  dark: boolean;
}

function readPalette(): Palette {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    text: v("--text"),
    text2: v("--text-2"),
    text3: v("--text-3"),
    grid: v("--grid"),
    border: v("--border"),
    surface: v("--surface"),
    surface2: v("--surface-2"),
    brand: v("--brand"),
    ok: v("--ok"),
    warn: v("--warn"),
    bad: v("--bad"),
    series: [v("--s1"), v("--s2"), v("--s3"), v("--s4"), v("--s5")],
    seq: [v("--seq-1"), v("--seq-2"), v("--seq-3"), v("--seq-4"), v("--seq-5")],
    dark: document.documentElement.dataset.theme === "dark",
  };
}

// Re-read the palette when the theme attribute changes.
export function usePalette(): Palette {
  const [p, setP] = useState(readPalette);
  useEffect(() => {
    const obs = new MutationObserver(() => setP(readPalette()));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => obs.disconnect();
  }, []);
  return p;
}

export function reducedMotion(): boolean {
  return matchMedia("(prefers-reduced-motion: reduce)").matches;
}

// Tooltips are drawn on the canvas: the HTML ones write style attributes, which the
// UI's Content-Security-Policy (style-src 'self') refuses.
// Rich text reads "{style|text}" as markup. Untrusted text (paths, user agents) goes
// through this so it shows as sent: a zero-width space after "{" breaks the pattern.
export function plainRich(s: string): string {
  return s.replace(/\{/g, "{\u200b");
}

export function tooltipBase(p: Palette): Record<string, unknown> {
  return {
    renderMode: "richText",
    backgroundColor: p.surface,
    borderColor: p.border,
    borderWidth: 1,
    padding: [8, 12],
    textStyle: { color: p.text, fontSize: 12, lineHeight: 18 },
  };
}

// Axis styling shared by time and category charts.
export function axisBase(p: Palette): Record<string, unknown> {
  return {
    axisLine: { lineStyle: { color: p.border } },
    axisTick: { show: false },
    axisLabel: { color: p.text3, fontSize: 11 },
    splitLine: { lineStyle: { color: p.grid } },
  };
}

export function EChart({ option, height = 240, onClick, onReady, label }: {
  option: ChartOption;
  height?: number | string;
  onClick?: (params: { name?: string; seriesName?: string; dataIndex?: number; data?: unknown }) => void;
  onReady?: (chart: echarts.EChartsType) => void;
  // Read by screen readers in place of the canvas.
  label: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const chart = useRef<echarts.EChartsType | null>(null);
  const click = useRef(onClick);
  click.current = onClick;

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const c = echarts.init(el, undefined, { renderer: "canvas" });
    chart.current = c;
    c.on("click", (params) => click.current?.(params as Parameters<NonNullable<typeof onClick>>[0]));
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(el);
    onReady?.(c);
    return () => {
      ro.disconnect();
      c.dispose();
      chart.current = null;
    };
    // eslint-disable-next-line
  }, []);

  // The first option draws with the entry animation; later ones (a refresh) merge, so the
  // chart moves to the new values instead of replaying its entrance. Series are replaced
  // whole, so a series that went away does not linger.
  const drawn = useRef(false);
  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    const motion = !reducedMotion();
    const full: ChartOption = { animation: motion, animationDuration: 700, animationEasing: "cubicOut", animationDurationUpdate: 400, ...option };
    if (!drawn.current) c.setOption(full, { notMerge: true });
    else c.setOption(full, { replaceMerge: ["series", "graphic"] });
    drawn.current = true;
  }, [option]);

  return <div ref={box} role="img" aria-label={label} style={{ width: "100%", height }} />;
}
