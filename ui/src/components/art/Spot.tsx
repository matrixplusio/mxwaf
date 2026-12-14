// Small isometric spots for empty, not-wired, no-match and error states, and the
// loader for whole-page loads. Same parts and palette as the guide scenes, on a
// single floor tile; motion is one slow idle loop at most.
import type { ComponentType } from "react";
import { Ground, IsoBadge, IsoBox, IsoScene, IsoShadow, iso, poly, quad } from "./iso-core.tsx";
import "./spot.css";

/**
 * records: nothing recorded yet (an empty tray). quiet: nothing happened (a calm
 * checkpoint). wired: no API behind it yet (an outline block). filter: nothing
 * matches the filter (a sieve that kept everything). error: could not load (a
 * cable pulled apart).
 */
export type SpotKind = "records" | "quiet" | "wired" | "filter" | "error";

const line = (pts: [number, number, number][]) => `M${pts.map((p) => iso(...p).join(",")).join("L")}`;

function Records() {
  const [x, y, w, d, h] = [1.2, 1.2, 2.6, 2.6, 0.8];
  return (
    <>
      <IsoShadow x={x} y={y} w={w} d={d} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone="n" gloss />
      <polygon className="sp-in" points={quad(x + 0.2, y + 0.2, w - 0.4, d - 0.4, h)} />
      <polygon className="sp-ghost sp-float" points={quad(x + 0.55, y + 0.55, w - 1.1, d - 1.1, h + 1.5)} />
    </>
  );
}

function Quiet() {
  const [x, y, w, d, h] = [0.5, 2.1, 4, 0.45, 1.9];
  return (
    <>
      <path className="sp-lane" d={line([[2.5, y + d, 0], [2.5, 4.9, 0]])} />
      <IsoShadow x={x} y={y} w={w} d={d} off={0.8} />
      <IsoBox x={x} y={y} w={w} d={d} h={h} tone="gate" gloss />
      <polyline className="sp-edge" points={poly([[x, y + d, h], [x + w, y + d, h], [x + w, y, h]])} />
      <g className="sp-float"><IsoBadge x={2.5} y={y + d / 2} z={h + 1.3} foot={h} mark="check" tone="ok" /></g>
    </>
  );
}

function Wired() {
  const [x, y, w, d, h] = [1.5, 1.5, 2, 2, 1.8];
  const [X, Y, T] = [x + w, y + d, h + 0.12];
  return (
    <>
      <IsoBox x={x - 0.3} y={y - 0.3} w={w + 0.6} d={d + 0.6} h={0.12} tone="n" gloss />
      <polygon className="sp-wire-top" points={quad(x, y, w, d, T)} />
      <path className="sp-wire" d={`${line([[x, y, T], [X, y, T], [X, Y, T], [x, Y, T], [x, y, T]])}${line([[X, y, T], [X, y, 0.12], [X, Y, 0.12], [x, Y, 0.12], [x, Y, T]])}${line([[X, Y, T], [X, Y, 0.12]])}`} />
    </>
  );
}

function Filter() {
  const [x, y, s, z] = [1.2, 1.2, 2.6, 1.5];
  // Posts first: the slab covers their tops.
  const post = (px: number, py: number) => <IsoBox x={px} y={py} w={0.2} d={0.2} h={z} tone="m" />;
  return (
    <>
      <polygon className="sp-ghost" points={quad(x + 0.4, y + 0.4, s - 0.8, s - 0.8)} />
      {post(x + s - 0.2, y)}
      {post(x, y + s - 0.2)}
      {post(x + s - 0.2, y + s - 0.2)}
      <IsoBox x={x} y={y} z={z} w={s} d={s} h={0.2} tone="gate" gloss />
      <path className="sp-mesh" d={[0.65, 1.3, 1.95].map((k) => line([[x + k, y, z + 0.2], [x + k, y + s, z + 0.2]]) + line([[x, y + k, z + 0.2], [x + s, y + k, z + 0.2]])).join("")} />
      {([[1.5, 1.6], [2.4, 1.45], [1.85, 2.5]] as const).map(([cx, cy]) => <IsoBox key={cx} x={cx} y={cy} z={z + 0.2} w={0.5} d={0.5} h={0.5} tone="n" gloss />)}
      <g className="sp-float"><IsoBadge x={x + s / 2} y={y + s / 2} z={z + 2.5} foot={z + 0.9} mark="lens" tone="gate" /></g>
    </>
  );
}

function Broken() {
  const cx = 2.5;
  return (
    <>
      <IsoShadow x={1.8} y={0.3} w={1.4} d={1.4} />
      <IsoBox x={1.8} y={0.3} w={1.4} d={1.4} h={2} tone="srv" gloss />
      <path className="sp-cable" d={line([[cx, 1.7, 0.08], [cx, 2.1, 0.08]]) + line([[cx, 3.1, 0.08], [cx, 3.6, 0.08]])} />
      <IsoBox x={cx - 0.15} y={2.1} w={0.3} d={0.3} h={0.3} tone="m" />
      <ellipse className="sp-spark" cx={iso(cx, 2.58)[0]} cy={iso(cx, 2.58)[1] - 2} rx={6} ry={3.5} />
      <IsoBox x={cx - 0.15} y={2.8} w={0.3} d={0.3} h={0.3} tone="m" />
      <IsoShadow x={1.8} y={3.6} w={1.4} d={1.1} />
      <IsoBox x={1.8} y={3.6} w={1.4} d={1.1} h={0.9} tone="n" gloss />
      <g className="sp-float"><IsoBadge x={cx} y={2.58} z={1.9} foot={0.5} mark="bang" tone="bad" /></g>
    </>
  );
}

const SCENES: Record<SpotKind, ComponentType> = { records: Records, quiet: Quiet, wired: Wired, filter: Filter, error: Broken };

/** One spot; `small` is the 48 px version beside a banner's text. */
export function Spot({ kind, small }: { kind: SpotKind; small?: boolean }) {
  const Scene = SCENES[kind];
  return (
    <IsoScene width={132} height={118} origin={[66, 40]} className={`spot k-${kind}${small ? " small" : ""}`}>
      <Ground w={5} d={5} />
      <Scene />
    </IsoScene>
  );
}

// Assembly order; drawn back to front, so the stacked cube comes second.
const CUBES = [
  { x: 0.6, y: 0.6, z: 0, tone: "n", n: 0 },
  { x: 0.6, y: 0.6, z: 1.15, tone: "gate", n: 3 },
  { x: 2.25, y: 0.6, z: 0, tone: "n", n: 1 },
  { x: 0.6, y: 2.25, z: 0, tone: "gate", n: 2 },
] as const;

/** Blocks dropping into place one by one, for a page that is still loading. */
export function Assemble() {
  return (
    <IsoScene width={104} height={100} origin={[52, 46]} className="spot assemble">
      <Ground w={4} d={4} />
      {CUBES.map((c) => (
        <g key={c.n} className={`sp-drop d${c.n}`}>
          <IsoBox x={c.x} y={c.y} z={c.z} w={1.15} d={1.15} h={1.15} tone={c.tone} gloss />
        </g>
      ))}
    </IsoScene>
  );
}
