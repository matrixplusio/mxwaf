import { useId, useState, type CSSProperties, type ReactNode } from "react";
import { compact } from "../lib/events.ts";
import { useLang } from "../lib/i18n.tsx";

// Series colours in their fixed order; "accent" is the brand colour for a lone series.
export type Tone = "s1" | "s2" | "s3" | "s4" | "s5" | "accent";

export interface Series {
  key: string;
  label: string;
  tone: Tone;
  values: number[];
}

export function toneVar(tone: Tone): string {
  return tone === "accent" ? "var(--brand)" : `var(--${tone})`;
}

const W = 1000;

// Rounds the top of the axis up to a readable step so grid labels are whole numbers.
function niceMax(v: number): number {
  if (v <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(v));
  const f = v / p;
  const n = f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10;
  return n * p;
}

function svgId(raw: string): string {
  return `c${raw.replace(/[^a-zA-Z0-9]/g, "")}`;
}

function timeLabel(iso: string, spanMs: number): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return spanMs > 2 * 86_400_000
    ? d.toLocaleDateString(undefined, { month: "2-digit", day: "2-digit" })
    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

const S = {
  wrap: { display: "grid", gridTemplateColumns: "auto minmax(0, 1fr)", columnGap: 8 } satisfies CSSProperties,
  yAxis: { position: "relative", minWidth: 28, fontSize: 11, color: "var(--text-3)", fontVariantNumeric: "tabular-nums" } satisfies CSSProperties,
  plot: { position: "relative", cursor: "crosshair", touchAction: "none" } satisfies CSSProperties,
  xAxis: { position: "relative", height: 18, fontSize: 11, color: "var(--text-3)" } satisfies CSSProperties,
  tip: {
    position: "absolute", top: 4, zIndex: 2, pointerEvents: "none", whiteSpace: "nowrap",
    background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--r-m)",
    boxShadow: "var(--shadow-2)", padding: "6px 10px", fontSize: 12, display: "grid", gap: 2, color: "var(--text)",
  } satisfies CSSProperties,
  row: { display: "flex", gap: 12, justifyContent: "space-between", alignItems: "center" } satisfies CSSProperties,
  sw: { width: 8, height: 8, borderRadius: 2, display: "inline-block", marginRight: 6 } satisfies CSSProperties,
};

export interface TimeChartProps {
  times: string[];
  series: Series[];
  kind?: "line" | "area" | "bar";
  height?: number;
  // Hides the x axis, for charts whose times are self-evident (a live strip).
  noXAxis?: boolean;
  legend?: boolean;
}

// One y axis with grid lines and labels, time on x, a crosshair and a tooltip with the exact
// value of every series at the hovered point, and a reveal on first render.
export function TimeChart({ times, series, kind = "line", height = 160, noXAxis, legend }: TimeChartProps) {
  const { t } = useLang();
  const id = svgId(useId());
  const [hover, setHover] = useState<number | null>(null);
  const n = times.length;
  const max = niceMax(Math.max(0, ...series.flatMap((s) => s.values)));
  const H = height;
  const span = n > 1 ? Date.parse(times[n - 1] ?? "") - Date.parse(times[0] ?? "") : 0;
  // Bars sit in slots; lines run edge to edge.
  const x = (i: number) => (kind === "bar" ? ((i + 0.5) / Math.max(1, n)) * W : n > 1 ? (i / (n - 1)) * W : W / 2);
  const y = (v: number) => H - (v / max) * (H - 4);
  const pct = (i: number) => (x(i) / W) * 100;
  const line = (vals: number[]) => vals.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(" ");
  const ticks = n > 1 ? [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(f * (n - 1))) : n ? [0] : [];
  const slot = W / Math.max(1, n);
  const barW = Math.max(1, (slot * 0.7) / Math.max(1, series.length));

  if (n === 0) return <p className="faint" style={{ fontSize: 12 }}>{t("这段时间没有数据。", "No data in this period.")}</p>;

  return (
    <div style={{ display: "grid", gap: 8 }}>
      {(legend ?? series.length > 1) && (
        <div className="legend">
          {series.map((s) => (
            <span key={s.key}><i style={{ background: toneVar(s.tone) }} />{s.label}</span>
          ))}
        </div>
      )}
      <div style={S.wrap}>
        <div style={{ ...S.yAxis, height: H }} aria-hidden="true">
          {[0, 0.5, 1].map((f) => (
            <span key={f} style={{ position: "absolute", right: 0, top: `${(1 - f) * 100}%`, transform: "translateY(-50%)" }}>{compact(max * f)}</span>
          ))}
        </div>
        <div
          style={{ ...S.plot, height: H }}
          onPointerMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect();
            const f = (e.clientX - r.left) / r.width;
            const i = kind === "bar" ? Math.floor(f * n) : Math.round(f * (n - 1));
            setHover(Math.max(0, Math.min(n - 1, i)));
          }}
          onPointerLeave={() => setHover(null)}
        >
          <svg className="chart" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" width="100%" height={H} role="img" aria-label={series.map((s) => s.label).join(", ")}>
            <defs>
              <clipPath id={id}>
                <rect x="0" y="-4" width="0" height={H + 8}>
                  <animate attributeName="width" from="0" to={W} dur="0.7s" fill="freeze" calcMode="spline" keySplines="0.34 0.69 0.1 1" keyTimes="0;1" />
                </rect>
              </clipPath>
            </defs>
            {[0, 0.25, 0.5, 0.75, 1].map((f) => (
              <line key={f} className="gl" x1="0" x2={W} y1={y(max * f)} y2={y(max * f)} vectorEffect="non-scaling-stroke" />
            ))}
            <g clipPath={`url(#${id})`}>
              {kind === "bar"
                ? series.map((s, si) =>
                    s.values.map((v, i) => (
                      <rect
                        key={`${s.key}-${i}`}
                        x={i * slot + (slot - barW * series.length) / 2 + si * barW}
                        y={y(v)}
                        width={barW}
                        height={Math.max(0, H - y(v))}
                        fill={toneVar(s.tone)}
                        opacity={hover === null || hover === i ? 1 : 0.45}
                        style={{ transition: "opacity var(--t-fast) var(--ease)" }}
                      >
                        <title>{`${new Date(times[i] ?? "").toLocaleString()} · ${s.label}: ${v.toLocaleString()}`}</title>
                      </rect>
                    )),
                  )
                : series.map((s) => (
                    <g key={s.key}>
                      {kind === "area" && <path d={`${line(s.values)} L${x(n - 1)} ${H} L${x(0)} ${H} Z`} fill={toneVar(s.tone)} opacity={0.12} />}
                      <path d={line(s.values)} fill="none" stroke={toneVar(s.tone)} strokeWidth={2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
                    </g>
                  ))}
            </g>
          </svg>
          {hover !== null && (
            <>
              {kind !== "bar" && <div style={{ position: "absolute", top: 0, bottom: 0, left: `${pct(hover)}%`, width: 1, background: "var(--border-strong)", pointerEvents: "none" }} />}
              {kind !== "bar" &&
                series.map((s) => (
                  <span
                    key={s.key}
                    style={{
                      position: "absolute", left: `${pct(hover)}%`, top: `${(y(s.values[hover] ?? 0) / H) * 100}%`, width: 8, height: 8,
                      borderRadius: "50%", background: toneVar(s.tone), border: "2px solid var(--surface)", transform: "translate(-50%, -50%)", pointerEvents: "none",
                    }}
                  />
                ))}
              <div style={{ ...S.tip, left: `${pct(hover)}%`, transform: pct(hover) > 60 ? "translateX(calc(-100% - 10px))" : "translateX(10px)" }}>
                <span className="faint">{new Date(times[hover] ?? "").toLocaleString()}</span>
                {series.map((s) => (
                  <span key={s.key} style={S.row}>
                    <span><i style={{ ...S.sw, background: toneVar(s.tone) }} />{s.label}</span>
                    <b className="num">{(s.values[hover] ?? 0).toLocaleString()}</b>
                  </span>
                ))}
              </div>
            </>
          )}
        </div>
        {!noXAxis && (
          <>
            <span />
            <div style={S.xAxis} aria-hidden="true">
              {ticks.map((i, k) => (
                <span key={k} style={{ position: "absolute", top: 2, left: `${pct(i)}%`, transform: k === 0 && ticks.length > 1 ? `translateX(-${Math.min(50, pct(i))}%)` : k === ticks.length - 1 && ticks.length > 1 ? `translateX(-${Math.max(50, pct(i))}%)` : "translateX(-50%)", whiteSpace: "nowrap" }}>
                  {timeLabel(times[i] ?? "", span)}
                </span>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

// Kept for pages written against the earlier chart: a line chart with a data table.
export function TrendChart({ series, times, area }: { series: Series[]; times: string[]; area?: boolean }) {
  const { t } = useLang();
  return (
    <div style={{ display: "grid", gap: 8 }}>
      <TimeChart times={times} series={series} kind={area ? "area" : "line"} />
      <details>
        <summary className="faint" style={{ fontSize: 12, cursor: "pointer" }}>{t("查看数据", "View data")}</summary>
        <div style={{ maxHeight: 240, overflow: "auto", marginTop: 8 }}>
          <table style={{ width: "100%", fontSize: 12, borderCollapse: "collapse" }}>
            <thead>
              <tr><th style={{ textAlign: "left" }}>{t("时间", "Time")}</th>{series.map((s) => <th key={s.key} style={{ textAlign: "right" }}>{s.label}</th>)}</tr>
            </thead>
            <tbody>
              {times.map((time, i) => (
                <tr key={time}><td className="mono">{new Date(time).toLocaleString()}</td>{series.map((s) => <td key={s.key} className="num" style={{ textAlign: "right" }}>{s.values[i]}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

export function Sparkline({ values, tone = "accent" }: { values: number[]; tone?: Tone }) {
  if (values.length < 2) return null;
  const max = Math.max(1, ...values);
  const h = 32;
  const step = 100 / (values.length - 1);
  const d = values.map((v, i) => `${i ? "L" : "M"}${(i * step).toFixed(1)} ${(h - (v / max) * (h - 3)).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 100 ${h}`} preserveAspectRatio="none" width="100%" height={h} aria-hidden="true">
      <path d={d} fill="none" stroke={toneVar(tone)} strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export interface RankRow {
  key: string;
  label: string;
  sub?: string;
  count: number;
  href?: string;
  tone?: Tone;
}

// Magnitude within one measure: one hue, the exact number beside it and in the title.
// "stacked" puts the label above its bar, as the top lists in the mockups do.
export function RankBars({ rows, empty, onPick, picked, stacked, tone = "s1", labelWidth = 112 }: {
  rows: RankRow[];
  empty?: string;
  onPick?: (key: string) => void;
  picked?: string;
  stacked?: boolean;
  tone?: Tone;
  labelWidth?: number;
}) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  if (rows.length === 0) return <p className="faint" style={{ fontSize: 13 }}>{empty ?? "—"}</p>;
  return (
    <div className="hbar">
      {rows.map((r, i) => {
        const track = (
          <div className="track">
            <div className="fill" style={{ width: `${Math.max((r.count / max) * 100, 1.5)}%`, background: toneVar(r.tone ?? tone), animationDelay: `${i * 40}ms` }} />
          </div>
        );
        const name: ReactNode = (
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }} title={r.label}>
            {r.label}
            {r.sub && <span className="faint" style={{ marginLeft: 6, fontSize: 12 }}>{r.sub}</span>}
          </span>
        );
        const body = stacked ? (
          <>
            <div style={{ display: "grid", gap: 6, minWidth: 0 }}>{name}{track}</div>
            <span className="v" title={r.count.toLocaleString()}>{r.count.toLocaleString()}</span>
          </>
        ) : (
          <>
            {name}
            {track}
            <span className="v" title={r.count.toLocaleString()}>{compact(r.count)}</span>
          </>
        );
        const cols: CSSProperties = { gridTemplateColumns: stacked ? "minmax(0, 1fr) 72px" : `${labelWidth}px minmax(0, 1fr) 64px` };
        if (onPick) {
          return (
            <button type="button" key={r.key} className={`it${picked === r.key ? " on" : ""}`} style={cols} aria-pressed={picked === r.key} onClick={() => onPick(r.key)}>
              {body}
            </button>
          );
        }
        if (r.href) {
          return <a key={r.key} className="it rank-link" style={{ ...cols, color: "inherit" }} href={r.href}>{body}</a>;
        }
        return <div key={r.key} className="it" style={cols}>{body}</div>;
      })}
    </div>
  );
}

export interface Slice {
  key: string;
  label: string;
  count: number;
}

// Shares of one whole. Every slice is listed with its count and share, so colour is not
// the only way to tell them apart; hovering a slice or a row picks out both.
export function Donut({ slices, size = 148, center }: { slices: Slice[]; size?: number; center?: ReactNode }) {
  const [hover, setHover] = useState<string | null>(null);
  const total = slices.reduce((n, s) => n + s.count, 0);
  const r = 40;
  const c = 2 * Math.PI * r;
  const tones: Tone[] = ["s1", "s2", "s3", "s4", "s5"];
  let at = 0;
  const pctOf = (n: number) => (total ? `${((n / total) * 100).toFixed(1)}%` : "0%");
  return (
    <div style={{ display: "grid", gridTemplateColumns: `${size}px minmax(0, 1fr)`, gap: 20, alignItems: "center" }}>
      <div style={{ position: "relative", width: size, height: size }}>
        <svg viewBox="0 0 100 100" width={size} height={size} role="img" aria-label={slices.map((s) => `${s.label} ${s.count}`).join(", ")} style={{ transform: "rotate(-90deg)" }}>
          <circle cx="50" cy="50" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="14" />
          {slices.map((s, i) => {
            const len = total ? (s.count / total) * c : 0;
            const el = (
              <circle
                key={s.key}
                cx="50" cy="50" r={r} fill="none"
                stroke={toneVar(tones[i % tones.length] ?? "s1")}
                strokeWidth={hover === s.key ? 18 : 14}
                strokeDasharray={`${len} ${c - len}`}
                strokeDashoffset={-at}
                opacity={hover === null || hover === s.key ? 1 : 0.4}
                style={{ transition: "opacity var(--t-fast) var(--ease), stroke-width var(--t-fast) var(--ease)", cursor: "default" }}
                onPointerEnter={() => setHover(s.key)}
                onPointerLeave={() => setHover(null)}
              >
                <animate attributeName="stroke-dasharray" from={`0 ${c}`} to={`${len} ${c - len}`} dur="0.7s" fill="freeze" />
                <title>{`${s.label}: ${s.count.toLocaleString()} (${pctOf(s.count)})`}</title>
              </circle>
            );
            at += len;
            return el;
          })}
        </svg>
        <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", textAlign: "center", pointerEvents: "none" }}>
          {center ?? <div><b className="num" style={{ fontSize: 20 }}>{compact(total)}</b></div>}
        </div>
      </div>
      <div style={{ display: "grid", gap: 8, fontSize: 13, minWidth: 0 }}>
        {slices.map((s, i) => (
          <div
            key={s.key}
            onPointerEnter={() => setHover(s.key)}
            onPointerLeave={() => setHover(null)}
            style={{ display: "grid", gridTemplateColumns: "10px minmax(0, 1fr) auto 52px", gap: 8, alignItems: "center", opacity: hover === null || hover === s.key ? 1 : 0.55, transition: "opacity var(--t-fast) var(--ease)" }}
          >
            <i style={{ width: 10, height: 10, borderRadius: 3, background: toneVar(tones[i % tones.length] ?? "s1") }} />
            <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.label}</span>
            <b className="num">{s.count.toLocaleString()}</b>
            <span className="faint num" style={{ textAlign: "right" }}>{pctOf(s.count)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
