// The isometric basics every illustration shares: projection, scene, box, shadow
// and badge. Kept apart from the guide scenes (iso.tsx) because the empty and
// loading spots draw with them on every page, so they ride in the entry chunk.
import { createContext, useContext, useId, useSyncExternalStore, type ReactNode } from "react";
import "./iso-core.css";

/** Pixels per world unit. Keyframes in art.css are derived from it; change both together. */
export const U = 14;
export const C = U * Math.cos(Math.PI / 6);
export const r2 = (n: number) => Math.round(n * 100) / 100;

export type Tone = "ground" | "n" | "m" | "srv" | "gate" | "bad" | "ok" | "warn";
export type P = [number, number, number];

export function iso(x: number, y: number, z = 0): [number, number] {
  return [r2((x - y) * C), r2(((x + y) * U) / 2 - z * U)];
}
export const poly = (ps: P[]) => ps.map((p) => iso(...p).join(",")).join(" ");
export const quad = (x: number, y: number, w: number, d: number, z = 0) => poly([[x, y, z], [x + w, y, z], [x + w, y + d, z], [x, y + d, z]]);

const Ids = createContext("iso");
const Still = createContext(false);
export const useUrl = () => {
  const id = useContext(Ids);
  return (name: string) => `url(#${id}-${name})`;
};
/** Whether the enclosing scene is drawn still (reduced motion). */
export const useParked = () => useContext(Still);

const MQ = "(prefers-reduced-motion: reduce)";
const subscribe = (cb: () => void) => {
  const m = matchMedia(MQ);
  m.addEventListener("change", cb);
  return () => m.removeEventListener("change", cb);
};
/** True when motion is reduced; scenes then park packets at fixed, telling spots. */
export function useStill() {
  return useSyncExternalStore(subscribe, () => matchMedia(MQ).matches, () => false);
}

export function IsoScene({ width, height, origin, className, children }: { width: number; height: number; origin: [number, number]; className?: string; children: ReactNode }) {
  // useId output carries characters that url(#…) references do not survive.
  const id = `iso${useId().replace(/[^\w-]/g, "")}`;
  const still = useStill();
  return (
    <svg className={`iso-scene${className ? ` ${className}` : ""}`} viewBox={`0 0 ${width} ${height}`} aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id={`${id}-sheen`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" className="iso-st-sheen" /><stop offset="1" className="iso-st-none" /></linearGradient>
        <linearGradient id={`${id}-shade`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" className="iso-st-none" /><stop offset="1" className="iso-st-shade" /></linearGradient>
        <radialGradient id={`${id}-dot`}><stop offset="0" className="iso-st-shadow" /><stop offset="1" className="iso-st-none" /></radialGradient>
        <radialGradient id={`${id}-warm`}><stop offset="0" className="iso-st-warm" /><stop offset="1" className="iso-st-none" /></radialGradient>
        <radialGradient id={`${id}-brand`}><stop offset="0" className="iso-st-brand" /><stop offset="1" className="iso-st-none" /></radialGradient>
        <filter id={`${id}-blur`} x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="2.4" /></filter>
      </defs>
      <Ids.Provider value={id}>
        <Still.Provider value={still}>
          <g transform={`translate(${origin[0]} ${origin[1]})`}>{children}</g>
        </Still.Provider>
      </Ids.Provider>
    </svg>
  );
}

type Box = { x: number; y: number; z?: number; w: number; d: number; h: number };

/** A cuboid: top lightest, left (front) face mid, right face darkest. */
export function IsoBox({ x, y, z = 0, w, d, h, tone, gloss, className }: Box & { tone: Tone; gloss?: boolean; className?: string }) {
  const url = useUrl();
  const top = quad(x, y, w, d, z + h);
  const left = poly([[x, y + d, z + h], [x + w, y + d, z + h], [x + w, y + d, z], [x, y + d, z]]);
  const right = poly([[x + w, y, z + h], [x + w, y + d, z + h], [x + w, y + d, z], [x + w, y, z]]);
  return (
    <g className={`iso-box tone-${tone}${className ? ` ${className}` : ""}`}>
      <polygon className="l" points={left} />
      <polygon className="r" points={right} />
      {gloss && <polygon points={left} fill={url("shade")} />}
      {gloss && <polygon points={right} fill={url("shade")} />}
      <polygon className="t" points={top} />
      {gloss && <polygon points={top} fill={url("sheen")} />}
    </g>
  );
}

/** A soft contact shadow, cast toward the front-right. */
export function IsoShadow({ x, y, w, d, off = 0.6 }: { x: number; y: number; w: number; d: number; off?: number }) {
  const url = useUrl();
  const pts = poly([[x, y, 0], [x + w + off, y + off * 0.2, 0], [x + w + off, y + d + off * 0.5, 0], [x, y + d, 0]]);
  return <polygon className="iso-shadow" points={pts} filter={url("blur")} />;
}

/** A thin floor slab with tile seams. */
export function Ground({ w, d, step = 1, t = 0.35 }: { w: number; d: number; step?: number; t?: number }) {
  const seams: string[] = [];
  for (let i = step; i < w; i += step) seams.push(`M${iso(i, 0).join(",")}L${iso(i, d).join(",")}`);
  for (let j = step; j < d; j += step) seams.push(`M${iso(0, j).join(",")}L${iso(w, j).join(",")}`);
  return (
    <g>
      <IsoBox x={0} y={0} z={-t} w={w} d={d} h={t} tone="ground" gloss />
      <path className="iso-seam" d={seams.join("")} />
    </g>
  );
}

// Small line marks, drawn around (0, 0) within a radius of about 4.5 in screen
// orientation (y down). Badges draw them as they are; faces flip and shrink them.
export type Mark = "bang" | "check" | "x" | "shield" | "lens" | "lock" | "clock" | "layers" | "list" | "comb" | "key" | "user" | "bot" | "code" | "quote" | "ask";
export const MARKS: Record<Mark, string> = {
  bang: "M0 -3.6V0.6M0 3.2v0.1",
  check: "M-3 0l2.1 2.2l4-4.4",
  x: "M-2.6 -2.6L2.6 2.6M2.6 -2.6L-2.6 2.6",
  shield: "M0 -4L3.2 -2.8V0Q3.2 3 0 4.4Q-3.2 3 -3.2 0V-2.8Z",
  lens: "M1.2 1.2L3.6 3.6M-0.8 -3.4A2.6 2.6 0 1 0 -0.79 -3.4Z",
  lock: "M-3 -0.6H3V3.6H-3ZM-1.8 -0.6V-2A1.8 1.8 0 0 1 1.8 -2V-0.6",
  clock: "M0 -3.6A3.6 3.6 0 1 0 0.01 -3.6ZM0 -2V0L1.6 1",
  layers: "M-3.8 -1L0 -3L3.8 -1L0 1ZM-3.8 1.4L0 3.4L3.8 1.4",
  list: "M-3.4 -2.6H3.4M-3.4 0H3.4M-3.4 2.6H1",
  comb: "M-3.6 -3.4H3.6M-2.4 -3.4V3.4M0 -3.4V1.4M2.4 -3.4V3.4",
  key: "M-1.8 -1.6A1.6 1.6 0 1 0 -1.79 -1.6M-0.2 0H3.8M2.6 0V1.8",
  user: "M0 -3.1A1.5 1.5 0 1 0 0.01 -3.1M-3 3.6Q0 -0.6 3 3.6",
  bot: "M-2 -0.6h0.01M2 -0.6h0.01M-1.8 2.2H1.8",
  code: "M-1.4 -2.6L-3.6 0L-1.4 2.6M1.4 -2.6L3.6 0L1.4 2.6",
  quote: "M-3.2 -3V-0.4M-0.8 -1.2H3.6M-0.8 1.6H3.6",
  ask: "M-1.9 -1.6Q-1.9 -3.6 0 -3.6Q1.9 -3.6 1.9 -1.8Q1.9 -0.4 0 0.2V1.2M0 3.4v0.1",
};
export type BadgeTone = "bad" | "ok" | "warn" | "gate" | "n";

/** A round marker floating at world point (x, y, z), with a dotted stem down to `foot`. */
export function IsoBadge({ x, y, z, foot, mark, tone }: { x: number; y: number; z: number; foot?: number; mark: Mark; tone: BadgeTone }) {
  const [bx, by] = iso(x, y, z);
  return (
    <g className={`iso-badge bt-${tone}`}>
      {foot !== undefined && <line className="stem" x1={bx} y1={by + 7} x2={bx} y2={iso(x, y, foot)[1]} />}
      <g transform={`translate(${bx} ${by})`}>
        <circle r={7} />
        <path className="mark" d={MARKS[mark]} />
      </g>
    </g>
  );
}
