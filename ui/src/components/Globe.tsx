import { useEffect, useRef } from "react";

// Approximate centres; only used to place a dot, never to state where a client is exactly.
const CENTRES: Record<string, [number, number]> = {
  CN: [104, 35], US: [-98, 39], NL: [5, 52], DE: [10, 51], SG: [104, 1], RO: [25, 46], GB: [-2, 54], JP: [138, 37], BR: [-53, -10], IN: [79, 21], RU: [90, 60],
};

function project(lon: number, lat: number, rot: number, r: number): { x: number; y: number; front: boolean } {
  const la = (lat * Math.PI) / 180;
  const lo = ((lon + rot) * Math.PI) / 180;
  return { x: r * Math.cos(la) * Math.sin(lo), y: -r * Math.sin(la) + r * 0.2 * Math.cos(la) * Math.cos(lo), front: Math.cos(la) * Math.cos(lo) > 0 };
}

// A graticule with data dots, drawn by hand: no map data or 3D library has to be vetted for it.
// It has no coastlines; the country list beside it carries the actual numbers.
export function Globe({ points }: { points: { key: string; count: number }[] }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const max = Math.max(1, ...points.map((p) => p.count));
    let rot = -60;
    let frame = 0;
    const draw = () => {
      const size = canvas.clientWidth;
      const dpr = devicePixelRatio || 1;
      if (canvas.width !== size * dpr) {
        canvas.width = size * dpr;
        canvas.height = size * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, size / 2 * dpr, size / 2 * dpr);
      ctx.clearRect(-size, -size, size * 2, size * 2);
      const r = size * 0.44;
      const style = getComputedStyle(canvas);
      ctx.strokeStyle = style.getPropertyValue("--line");
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(0, 0, r, 0, Math.PI * 2);
      ctx.stroke();
      const line = (pts: [number, number][]) => {
        ctx.beginPath();
        let pen = false;
        for (const [lon, lat] of pts) {
          const p = project(lon, lat, rot, r);
          if (p.front && pen) ctx.lineTo(p.x, p.y);
          else if (p.front) ctx.moveTo(p.x, p.y);
          pen = p.front;
        }
        ctx.stroke();
      };
      for (let lon = -180; lon < 180; lon += 30) line(Array.from({ length: 37 }, (_, i) => [lon, -90 + i * 5] as [number, number]));
      for (let lat = -60; lat <= 60; lat += 30) line(Array.from({ length: 73 }, (_, i) => [-180 + i * 5, lat] as [number, number]));
      ctx.fillStyle = style.getPropertyValue("--accent");
      for (const pt of points) {
        const c = CENTRES[pt.key];
        if (!c) continue;
        const p = project(c[0], c[1], rot, r);
        if (!p.front) continue;
        ctx.globalAlpha = 0.85;
        ctx.beginPath();
        ctx.arc(p.x, p.y, 3 + 9 * Math.sqrt(pt.count / max), 0, Math.PI * 2);
        ctx.fill();
        ctx.globalAlpha = 1;
      }
      rot += 0.12;
      if (!still) frame = requestAnimationFrame(draw);
    };
    draw();
    return () => cancelAnimationFrame(frame);
  }, [points]);
  return <canvas ref={ref} className="globe" role="img" aria-label="Sources by country" />;
}
