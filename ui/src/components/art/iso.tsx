// Isometric primitives for the guide-card illustrations. Scenes are drawn in
// world units (x right-forward, y left-forward, z up) and projected here, so a
// new module's scene is a list of parts, not hand-placed coordinates.
// Colours come from iso-core.css through tone classes, so both themes recolour
// the same nodes; the basics live in iso-core.tsx and are re-exported here.
import type { ReactNode } from "react";
import "./art.css";
import { C, IsoBadge, IsoBox, IsoScene, IsoShadow, Ground, MARKS, iso, poly, quad, r2, U, useParked, useUrl, type BadgeTone, type Mark } from "./iso-core.tsx";

export { Ground, iso, IsoBadge, IsoBox, IsoScene, IsoShadow, U, useStill, type BadgeTone, type Mark, type Tone } from "./iso-core.tsx";

export type PacketTone = "bad" | "ok" | "warn" | "gate";

/** Offset for moving `l` units toward the back (−y), the direction traffic flows. */
export function along(l: number) {
  return `translate(${r2(l * C)} ${r2((-l * U) / 2)})`;
}

/** Maps face-local (u along x, v up) onto the front (+y) face whose corner is (x, y, z). */
export function frontFace(x: number, y: number, z = 0) {
  const [e, f] = iso(x, y, z);
  return `matrix(${r2(C)} ${U / 2} 0 ${-U} ${e} ${f})`;
}

/** A flowing dashed track on the floor, from y0 back to y1, centred on x. */
export function Lane({ x, y0, y1, tone }: { x: number; y0: number; y1: number; tone: PacketTone }) {
  const d = `M${iso(x, y0).join(",")}L${iso(x, y1).join(",")}`;
  return (
    <g className={`iso-lane tone-${tone}`}>
      <path className="glow" d={d} />
      <path className="dash" d={d} />
    </g>
  );
}

/** A mark painted on a front face; (u, v) is its centre in face units, `s` its half-size. */
function FaceMark({ u, v, mark, s = 0.5, className }: { u: number; v: number; mark: Mark; s?: number; className: string }) {
  const k = s / 4.5;
  return <path className={className} d={MARKS[mark]} transform={`translate(${u} ${v}) scale(${r2(k * 1000) / 1000} ${-r2(k * 1000) / 1000})`} />;
}

export const PK = 0.6;

// Layout every comparison scene shares: two lanes from the sources at the front
// to the server at the back, with the checkpoint across them in the middle.
export const LANES = { a: 1.5, b: 4.1 } as const;
export type LaneId = keyof typeof LANES;
const START = 9.4;
export const GATE = { x: 0.5, y: 5.6, w: 5.5, d: 0.45, h: 2 };
const SRV = { x: 1, y: 1, w: 4.4, d: 2, h: 3 };
const VIEW = { width: 240, height: 184, origin: [153, 46] as [number, number] };
/** Distance along a lane at which a packet's front reaches the checkpoint face. */
const CROSS = START - (GATE.y + GATE.d);

/** Animations in art.css; "hold" stands still at `rest` (a queue). */
export type Run = "pass" | "flood" | "stop" | "front" | "back" | "hold";

/**
 * A request packet on a lane. `run` and `delay` pick its animation (art.css);
 * `rest` is where it parks, in units along the lane, when motion is reduced; a
 * packet without one is left out then. A `front` / `back` pair is one packet
 * crossing the checkpoint, drawn in front of it and behind it.
 */
export function Packet({ lane, tone, mark, run, delay = 0, rest, burst, okay, disguise }: {
  lane: LaneId;
  tone: PacketTone;
  mark?: Mark;
  run: Run;
  delay?: number;
  rest?: number;
  /** A flash when it hits the checkpoint (stop runs). */
  burst?: boolean;
  /** A small tick rising once it is through (back runs). */
  okay?: boolean;
  /** Looks benign: a shell of this tone around a red core; "unwrap" strips it at the checkpoint. */
  disguise?: "keep" | "unwrap";
}) {
  const url = useUrl();
  const still = useParked();
  const parked = still || run === "hold";
  if (parked && (rest === undefined || (run === "front" && rest >= CROSS) || (run === "back" && rest < CROSS))) return null;
  const x = LANES[lane];
  const y = START;
  const [cx, cy] = iso(x + PK / 2, y + PK / 2);
  const z = 0.35;
  const top = iso(x + PK / 2, y + PK / 2, z + PK + 0.15);
  const cls = parked ? "iso-pk parked" : `iso-pk iso-run-${run} ${run === "flood" ? "fl" : "dl"}-${delay}`;
  return (
    <g className={cls} transform={parked && rest !== undefined ? along(rest) : undefined}>
      <ellipse cx={cx} cy={cy + 1} rx={PK * U * 0.95} ry={PK * U * 0.55} fill={url("dot")} />
      {disguise ? (
        <>
          <IsoBox x={x + 0.12} y={y + 0.12} z={z + 0.12} w={PK - 0.24} d={PK - 0.24} h={PK - 0.24} tone="bad" />
          <g className={`iso-sync iso-shell${disguise === "unwrap" ? " unwrap" : ""}`}>
            <IsoBox x={x} y={y} z={z} w={PK} d={PK} h={PK} tone={tone} />
          </g>
        </>
      ) : (
        <IsoBox x={x} y={y} z={z} w={PK} d={PK} h={PK} tone={tone} />
      )}
      {mark && (
        <g transform={frontFace(x, y + PK, z)}>
          <FaceMark u={PK / 2} v={PK / 2} mark={mark} s={0.24} className={`iso-pk-mark${disguise === "unwrap" ? " iso-sync iso-shell unwrap" : ""}`} />
        </g>
      )}
      {mark === "bot" && <path className="iso-antenna" d={`M${top[0]} ${top[1] + 2}v-5`} />}
      {burst && (!parked || (rest ?? 0) >= CROSS - 0.2) && <ellipse className="iso-sync iso-burst" cx={cx} cy={cy - PK * U * 0.9} rx={PK * U * 1.2} ry={PK * U * 0.9} />}
      {okay && (
        <g className="iso-sync iso-okay">
          <g transform={`translate(${top[0]} ${top[1] - 6}) scale(0.72)`}>
            <circle r={7} />
            <path className="mark" d={MARKS.check} />
          </g>
        </g>
      )}
    </g>
  );
}

type Crossing = Omit<Parameters<typeof Packet>[0], "run">;
/** Packets that go through the checkpoint: the copies to draw behind it and in front of it. */
export function crossing(list: Crossing[]) {
  return {
    back: list.map((p, i) => <Packet key={`b${i}`} run="back" {...p} />),
    front: list.map((p, i) => <Packet key={`f${i}`} run="front" {...p} okay={false} />),
  };
}

/** The checkpoint slab. `mark` is painted on its face (a shield by default); `port` lights the lane it lets through. */
export function Gateway({ mark = "shield", tone = "gate", port }: { mark?: Mark; tone?: "gate" | "m"; port?: LaneId }) {
  const url = useUrl();
  const { x, y, w, d, h } = GATE;
  const [gx, gy] = iso(x + w / 2, y + d / 2, h * 0.5);
  const cu = w / 2;
  const cv = h / 2;
  return (
    <g className={`iso-gate g-${tone}`}>
      {tone === "gate" && <ellipse className="iso-gate-halo" cx={gx} cy={gy} rx={w * U * 0.9} ry={h * U * 1.1} fill={url("brand")} />}
      <IsoShadow x={x} y={y} w={w} d={d} off={0.9} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone={tone} gloss />
      <polyline className="iso-gate-edge" points={poly([[x, y + d, h], [x + w, y + d, h], [x + w, y, h]])} />
      <g transform={frontFace(x, y + d)}>
        {port && <rect className="iso-port" x={LANES[port] - x - 0.05} y={0.25} width={PK + 0.1} height={1.05} rx={0.12} />}
        {mark === "shield" ? (
          <>
            <path className="iso-emblem" d={`M${cu - 0.42} ${cv + 0.5}L${cu} ${cv + 0.66}L${cu + 0.42} ${cv + 0.5}V${cv + 0.02}Q${cu + 0.42} ${cv - 0.42} ${cu} ${cv - 0.62}Q${cu - 0.42} ${cv - 0.42} ${cu - 0.42} ${cv + 0.02}Z`} />
            <path className="iso-emblem-tick" d={`M${cu - 0.2} ${cv + 0.02}L${cu - 0.04} ${cv - 0.16}L${cu + 0.22} ${cv + 0.22}`} />
          </>
        ) : (
          <>
            <rect className="iso-emblem" x={cu - 0.6} y={cv - 0.6} width={1.2} height={1.2} rx={0.22} />
            <FaceMark u={cu} v={cv} mark={mark} s={0.42} className="iso-emblem-tick" />
          </>
        )}
      </g>
    </g>
  );
}

/** A scanning arch over both lanes: two posts, a beam with a badge, and a light curtain between. */
export function Arch({ mark }: { mark: Mark }) {
  const { x, y, w, d, h } = GATE;
  const post = 0.42;
  const top = h + 0.2;
  const [sx, sy] = [x + post, y + d / 2];
  return (
    <g className="iso-arch">
      <IsoShadow x={x} y={y} w={w} d={d} off={0.7} />
      <polygon className="iso-curtain" points={poly([[sx, sy, 0], [x + w - post, sy, 0], [x + w - post, sy, top], [sx, sy, top]])} />
      <g transform={frontFace(sx, sy)}>
        <rect className="iso-scan" x={0} y={0.15} width={w - 2 * post} height={0.08} />
      </g>
      <IsoBox x={x} y={y} w={post} d={d} h={top} tone="gate" gloss />
      <IsoBox x={x + w - post} y={y} w={post} d={d} h={top} tone="gate" gloss />
      <IsoBox x={x} y={y} z={top} w={w} d={d} h={0.38} tone="gate" gloss />
      <polyline className="iso-gate-edge" points={poly([[x, y + d, top + 0.38], [x + w, y + d, top + 0.38], [x + w, y, top + 0.38]])} />
      <IsoBadge x={x + w / 2} y={y + d / 2} z={top + 1.5} foot={top + 0.38} mark={mark} tone="gate" />
    </g>
  );
}

/** The checkpoint as a stack of thin layers, for a set of rules rather than one. */
export function LayerStack({ layers = 4, mark, h = GATE.h }: { layers?: number; mark?: Mark; h?: number }) {
  const { x, y, w, d } = GATE;
  const gap = 0.12;
  const t = (h - gap * (layers - 1)) / layers;
  return (
    <g className="iso-stack">
      <IsoShadow x={x} y={y} w={w} d={d} off={0.9} />
      {Array.from({ length: layers }, (_, i) => (
        <IsoBox key={i} x={x} y={y} z={i * (t + gap)} w={w} d={d} h={t} tone="gate" gloss className={`lv${i}`} />
      ))}
      <polyline className="iso-gate-edge" points={poly([[x, y + d, h], [x + w, y + d, h], [x + w, y, h]])} />
      {mark && <IsoBadge x={x + w / 2} y={y + d / 2} z={h + 1.3} foot={h} mark={mark} tone="gate" />}
    </g>
  );
}

/** Where the checkpoint would stand, when there is none. */
function GateGhost() {
  return <polygon className="iso-ghost" points={quad(GATE.x, GATE.y, GATE.w, GATE.d)} />;
}

/** A server tower with rack slots; strained, it glows warm and shows a warning badge. */
export function Server({ strained }: { strained: boolean }) {
  const url = useUrl();
  const { x, y, w, d, h } = SRV;
  const [hx, hy] = iso(x + w / 2, y + d / 2, h * 0.6);
  const slots = [0.45, 1.15, 1.85];
  return (
    <g className={`iso-srv${strained ? " strained" : ""}`}>
      {strained && <ellipse className="iso-heat" cx={hx} cy={hy} rx={w * U * 1.05} ry={h * U * 0.95} fill={url("warm")} />}
      <IsoShadow x={x} y={y} w={w} d={d} off={1.1} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone="srv" gloss />
      <g transform={frontFace(x, y + d)}>
        {slots.map((v) => (
          <g key={v}>
            <rect className="iso-slot" x={0.35} y={v} width={w - 1.3} height={0.42} />
            <rect className={`iso-led ${strained ? "bad" : "ok"}`} x={w - 0.75} y={v + 0.1} width={0.22} height={0.22} />
            <rect className={`iso-led ${strained ? "bad" : "ok"} b`} x={w - 0.45} y={v + 0.1} width={0.22} height={0.22} />
          </g>
        ))}
      </g>
      <g className="iso-bob">
        <IsoBadge x={x + w / 2} y={y + d / 2} z={h + 1.25} foot={h} mark={strained ? "bang" : "check"} tone={strained ? "bad" : "ok"} />
      </g>
    </g>
  );
}

/** A traffic source: a block with a coloured panel saying which kind it sends, and an optional tag. */
export function Source({ lane, tone, h = 1, tag, tagTone }: { lane: LaneId; tone: PacketTone; h?: number; tag?: Mark; tagTone?: BadgeTone }) {
  const x = LANES[lane] - 0.7;
  const y = 9.6;
  const w = 2;
  const d = 1.7;
  return (
    <g>
      <IsoShadow x={x} y={y} w={w} d={d} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone="n" gloss />
      <IsoBox x={x + 0.3} y={y + 0.3} z={h} w={w - 0.6} d={d - 0.6} h={0.14} tone={tone} />
      {tag && <IsoBadge x={x + w / 2} y={y + d / 2} z={h + 1.4} foot={h + 0.14} mark={tag} tone={tagTone ?? (tone === "gate" ? "gate" : tone)} />}
    </g>
  );
}

/** An open tray where copies of let-through requests pile up for review. */
export function Tray({ x, y, w = 1.8, d = 1.4 }: { x: number; y: number; w?: number; d?: number }) {
  const h = 0.55;
  return (
    <g className="iso-tray">
      <IsoShadow x={x} y={y} w={w} d={d} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone="n" gloss />
      <polygon className="iso-tray-in" points={quad(x + 0.14, y + 0.14, w - 0.28, d - 0.28, h)} />
      {[0, 1, 2].map((i) => (
        <IsoBox key={i} x={x + 0.32 + i * 0.05} y={y + 0.3 - i * 0.04} z={h - 0.3 + i * 0.12} w={w - 0.7} d={d - 0.6} h={0.07} tone="warn" />
      ))}
      <g className="iso-card">
        <IsoBox x={x + 0.47} y={y + 0.18} z={h + 0.06} w={w - 0.7} d={d - 0.6} h={0.07} tone="warn" />
      </g>
    </g>
  );
}

export type LaneSpec = { tone: PacketTone; to: "gate" | "server"; source?: { tone: PacketTone; h?: number; tag?: Mark; tagTone?: BadgeTone } };

/**
 * One half of a comparison: floor, lanes, server and sources in the shared
 * layout. `gate` stands across the lanes (null leaves its outline); `back`
 * holds packets behind it, `front` packets and props in front of it.
 */
export function Stage({ a, b, strained, gate, back, front, className }: { a?: LaneSpec; b?: LaneSpec; strained: boolean; gate: ReactNode | null; back?: ReactNode; front?: ReactNode; className?: string }) {
  const end = (to: LaneSpec["to"]) => (to === "gate" ? GATE.y + GATE.d : SRV.y + SRV.d);
  const lanes = ([["a", a], ["b", b]] as const).filter((e): e is ["a" | "b", LaneSpec] => Boolean(e[1]));
  return (
    <IsoScene {...VIEW} className={className}>
      <Ground w={6.5} d={12} />
      {lanes.map(([id, s]) => <Lane key={id} x={LANES[id] + PK / 2} y0={START} y1={end(s.to)} tone={s.tone} />)}
      {gate === null && <GateGhost />}
      <Server strained={strained} />
      {back}
      {gate}
      {front}
      {lanes.map(([id, s]) => s.source && <Source key={id} lane={id} {...s.source} />)}
    </IsoScene>
  );
}

/** The two halves side by side with their captions, read out as one image. */
export function IsoCompare({ label, off, on }: { label: string; off: { title: string; caption: string; scene: ReactNode }; on: { title: string; caption: string; scene: ReactNode } }) {
  return (
    <div className="iso-art" role="img" aria-label={label}>
      {([["off", off], ["on", on]] as const).map(([k, s]) => (
        <div key={k} className={`iso-half ${k}`}>
          {s.scene}
          <div className="iso-cap">
            <b><i />{s.title}</b>
            <span>{s.caption}</span>
          </div>
        </div>
      ))}
    </div>
  );
}
