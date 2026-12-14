import type { SourceAction } from "../../api/types.ts";

// Ban and challenge records: no API exists, so these stand beside a "not wired" mark.
const at = (min: number) => new Date(Date.now() - min * 60_000).toISOString();

export const SAMPLE_ACTIONS: SourceAction[] = [
  { id: "s1", client: "198.51.100.23", country: "NL", route: "storefront", action: "challenge", signal: "behavior-enumeration", observed: 312, windowSeconds: 60, since: at(4), until: at(-6), hits: 977, active: true },
  { id: "s2", client: "203.0.113.77", country: "US", route: "partner-api", action: "ban", signal: "behavior-score", observed: 64, windowSeconds: 60, since: at(9), until: at(-21), hits: 1520, active: true },
  { id: "s3", client: "192.0.2.145", country: "SG", route: "storefront", action: "ban", signal: "behavior-login-failures", observed: 25, windowSeconds: 60, since: at(28), until: at(-32), hits: 1317, active: true },
  { id: "s4", client: "198.51.100.4", country: "DE", route: "blog", action: "challenge", signal: "behavior-scan", observed: 40, windowSeconds: 60, since: at(110), until: at(100), hits: 22, active: false },
  { id: "s5", client: "203.0.113.9", country: "JP", route: "admin-portal", action: "ban", signal: "behavior-score", observed: 140, windowSeconds: 60, since: at(250), until: at(240), hits: 2, active: false },
];

// Sample triggers per hour over the last day, per signal; stable across renders.
export function sampleHourly(key: string, scale: number): number[] {
  let seed = [...key].reduce((n, c) => n * 31 + c.charCodeAt(0), 11) >>> 0;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  return Array.from({ length: 24 }, (_, h) => {
    const base = 0.5 + Math.sin(((h - 8) / 24) * Math.PI * 2) * 0.35;
    const burst = rnd() > 0.88 ? 2.5 : 1;
    return Math.max(0, Math.round(base * burst * scale * (0.6 + rnd() * 0.8)));
  });
}

export const SAMPLE_SCALE: Record<string, number> = { score: 9, scan: 4, enumeration: 6, login: 3 };
