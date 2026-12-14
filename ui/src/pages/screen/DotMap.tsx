import { useEffect, useRef } from "react";
import { GRID, RUNS } from "./world-dots.ts";

export interface MapSource {
  lon: number;
  lat: number;
  label: string;
  count: number;
}

// Projected height of the grid, half a row of margin above the first row and below the last.
const SPAN = GRID.row * GRID.rows;
const merc = (lat: number) => Math.log(Math.tan(Math.PI / 4 + (Math.max(GRID.latMin, Math.min(GRID.latMax, lat)) * Math.PI) / 360));
// One source launches every SLOT ms; its line and label live for LIFE ms.
const SLOT = 1300;
const LIFE = 2800;

interface Frame {
  ox: number;
  oy: number;
  w: number;
  h: number;
}

// Mercator (as the generator), scaled by the limiting side to fit the box without stretching.
function fit(cw: number, ch: number): Frame {
  const ratio = (2 * Math.PI) / SPAN;
  const w = Math.min(cw, ch * ratio);
  const h = w / ratio;
  return { ox: (cw - w) / 2, oy: (ch - h) / 2, w, h };
}

function at(f: Frame, lon: number, lat: number): [number, number] {
  return [f.ox + ((lon - GRID.lonMin) / 360) * f.w, f.oy + ((GRID.yMax - merc(lat) + GRID.row / 2) / SPAN) * f.h];
}

function bezier(a: [number, number], c: [number, number], b: [number, number], k: number): [number, number] {
  const u = 1 - k;
  return [u * u * a[0] + 2 * u * k * c[0] + k * k * b[0], u * u * a[1] + 2 * u * k * c[1] + k * k * b[1]];
}

function control(a: [number, number], b: [number, number]): [number, number] {
  const d = Math.hypot(b[0] - a[0], b[1] - a[1]);
  return [(a[0] + b[0]) / 2, Math.min(a[1], b[1]) - d * 0.28];
}

// The land as a hex dot matrix with fly lines from sources to the protected point, all on
// one canvas: no DOM nodes are positioned with inline styles, and nothing is fetched.
export function DotMap({ sources, target, targetLabel, label }: {
  sources: MapSource[];
  target: { lon: number; lat: number } | null;
  targetLabel: string;
  label: string;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const land = document.createElement("canvas");
    let frame = 0;
    let f: Frame = { ox: 0, oy: 0, w: 0, h: 0 };
    let size = { w: 0, h: 0, dpr: 1 };
    const css = getComputedStyle(canvas);
    const color = (name: string) => css.getPropertyValue(name).trim();
    const max = Math.max(1, ...sources.map((s) => s.count));

    // The dot layer only changes with the box size, so it is drawn once per resize.
    const layout = () => {
      const dpr = devicePixelRatio || 1;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      size = { w, h, dpr };
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      land.width = canvas.width;
      land.height = canvas.height;
      f = fit(w, h);
      const lc = land.getContext("2d");
      if (!lc) return;
      lc.setTransform(dpr, 0, 0, dpr, 0, 0);
      lc.clearRect(0, 0, w, h);
      const cell = f.w / GRID.cols;
      const r = Math.max(0.6, cell * 0.34);
      lc.fillStyle = color("--map-dot");
      lc.beginPath();
      RUNS.forEach((runs, row) => {
        const y = f.oy + ((row + 0.5) / GRID.rows) * f.h;
        const shift = row % 2 ? cell / 2 : 0;
        for (let i = 0; i + 1 < runs.length; i += 2) {
          const start = runs[i] ?? 0;
          const len = runs[i + 1] ?? 0;
          for (let c = start; c < start + len; c++) {
            const x = f.ox + c * cell + cell / 2 + shift;
            lc.moveTo(x + r, y);
            lc.arc(x, y, r, 0, Math.PI * 2);
          }
        }
      });
      lc.fill();
    };

    // Boxes of the labels drawn this frame; a label that would cover one is skipped.
    let taken: [number, number, number, number][] = [];
    const pill = (x: number, y: number, text: string, alpha: number, scale: number) => {
      ctx.save();
      ctx.globalAlpha = alpha;
      ctx.font = `500 12px ${color("--font") || "sans-serif"}`;
      const tw = ctx.measureText(text).width;
      const pw = tw + 20;
      const ph = 24;
      // Kept inside the map box so a label at the edge stays readable.
      const px = Math.min(Math.max(x - pw / 2, 4), size.w - pw - 4);
      const py = Math.max(y - ph - 12, 4);
      if (taken.some(([bx, by, bw, bh]) => px < bx + bw && bx < px + pw && py < by + bh && by < py + ph)) {
        ctx.restore();
        return;
      }
      taken.push([px, py, pw, ph]);
      ctx.translate(px + pw / 2, py + ph);
      ctx.scale(scale, scale);
      ctx.translate(-(px + pw / 2), -(py + ph));
      ctx.shadowColor = color("--map-shadow");
      ctx.shadowBlur = 10;
      ctx.shadowOffsetY = 2;
      ctx.fillStyle = color("--map-label-bg");
      ctx.beginPath();
      ctx.roundRect(px, py, pw, ph, 12);
      ctx.fill();
      ctx.shadowColor = "transparent";
      ctx.fillStyle = color("--map-label-text");
      ctx.textBaseline = "middle";
      ctx.fillText(text, px + 10, py + ph / 2 + 0.5);
      ctx.restore();
    };

    const draw = (now: number) => {
      const { w, h, dpr } = size;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(land, 0, 0);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (!w || !h) return;
      taken = [];
      const hot = color("--map-hot");
      const line = color("--map-line");
      const tgt = target ? at(f, target.lon, target.lat) : null;
      const cycle = Math.max(1, sources.length) * SLOT;

      sources.forEach((s, i) => {
        const a = at(f, s.lon, s.lat);
        const rad = 2.5 + 4 * Math.sqrt(s.count / max);
        let age = still ? -1 : (now - i * SLOT) % cycle;
        if (age < 0) age += cycle;
        const live = !still && age < LIFE;
        if (tgt) {
          const c = control(a, tgt);
          // A faint resting arc for every source, so the picture holds still too.
          ctx.strokeStyle = line;
          ctx.globalAlpha = still ? 0.55 : 0.22;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(a[0], a[1]);
          ctx.quadraticCurveTo(c[0], c[1], tgt[0], tgt[1]);
          ctx.stroke();
          if (live) {
            const k = Math.min(1, age / (LIFE * 0.5));
            const tail = Math.max(0, k - 0.35);
            ctx.globalAlpha = age > LIFE * 0.75 ? Math.max(0, 1 - (age - LIFE * 0.75) / (LIFE * 0.25)) : 1;
            ctx.strokeStyle = hot;
            ctx.lineWidth = 2;
            ctx.beginPath();
            const steps = 18;
            for (let j = 0; j <= steps; j++) {
              const p = bezier(a, c, tgt, tail + ((k - tail) * j) / steps);
              if (j === 0) ctx.moveTo(p[0], p[1]);
              else ctx.lineTo(p[0], p[1]);
            }
            ctx.stroke();
            const head = bezier(a, c, tgt, k);
            ctx.fillStyle = hot;
            ctx.beginPath();
            ctx.arc(head[0], head[1], 2.6, 0, Math.PI * 2);
            ctx.fill();
          }
        }
        ctx.globalAlpha = 0.9;
        ctx.fillStyle = hot;
        ctx.beginPath();
        ctx.arc(a[0], a[1], rad, 0, Math.PI * 2);
        ctx.fill();
        if (live) {
          const k = age / LIFE;
          ctx.globalAlpha = 0.5 * (1 - k);
          ctx.strokeStyle = hot;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(a[0], a[1], rad + 14 * k, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
      });

      if (tgt) {
        const brand = color("--brand");
        // Idle: wide, slow ripples from the protected point, so an empty wall still reads as live.
        if (sources.length === 0) {
          const reach = Math.min(w, h) * 0.32;
          ctx.strokeStyle = brand;
          ctx.lineWidth = 1;
          for (let ring = 0; ring < 3; ring++) {
            const k = still ? (ring + 1) / 3.5 : (now / 6000 + ring / 3) % 1;
            ctx.globalAlpha = still ? 0.16 : 0.3 * (1 - k);
            ctx.beginPath();
            ctx.arc(tgt[0], tgt[1], 8 + reach * k, 0, Math.PI * 2);
            ctx.stroke();
          }
          ctx.globalAlpha = 1;
        }
        ctx.fillStyle = brand;
        for (let ring = 0; ring < 2 && !still; ring++) {
          const k = ((now / 1800 + ring / 2) % 1);
          ctx.globalAlpha = 0.35 * (1 - k);
          ctx.beginPath();
          ctx.arc(tgt[0], tgt[1], 5 + 22 * k, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 1;
        ctx.beginPath();
        ctx.arc(tgt[0], tgt[1], 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = color("--surface");
        ctx.lineWidth = 2;
        ctx.stroke();
        pill(tgt[0], tgt[1] + 62, targetLabel, 1, 1);
      }

      // Labels last, over the lines. Still: the largest three stay up.
      sources.forEach((s, i) => {
        const a = at(f, s.lon, s.lat);
        if (still) {
          if (i < 3) pill(a[0], a[1], s.label, 1, 1);
          return;
        }
        let age = (now - i * SLOT) % cycle;
        if (age < 0) age += cycle;
        if (age >= LIFE * 0.85) return;
        const pop = Math.min(1, age / 180);
        const fade = age > LIFE * 0.65 ? 1 - (age - LIFE * 0.65) / (LIFE * 0.2) : 1;
        pill(a[0], a[1], s.label, Math.max(0, fade), 0.7 + 0.3 * (1 - Math.pow(1 - pop, 3)));
      });
    };

    // Fly lines need full frame rate; the idle ripple is slow, so about 12 frames a second do.
    // Nothing is drawn while the tab is hidden.
    let timer = 0;
    const stop = () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    };
    const schedule = () => {
      if (document.hidden) return;
      if (sources.length) frame = requestAnimationFrame(loop);
      else timer = window.setTimeout(() => (frame = requestAnimationFrame(loop)), 80);
    };
    const loop = (now: number) => {
      draw(now);
      schedule();
    };
    const visible = () => {
      stop();
      if (!still) schedule();
    };
    const ro = new ResizeObserver(() => {
      layout();
      if (still || document.hidden) draw(performance.now());
    });
    ro.observe(canvas);
    layout();
    if (still) draw(0);
    else schedule();
    if (!still) document.addEventListener("visibilitychange", visible);
    return () => {
      ro.disconnect();
      stop();
      document.removeEventListener("visibilitychange", visible);
    };
  }, [sources, target, targetLabel]);
  return <canvas ref={ref} className="dot-map" role="img" aria-label={label} />;
}
