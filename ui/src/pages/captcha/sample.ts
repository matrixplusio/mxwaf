import type { ChallengeStat } from "../../api/types.ts";

// No API reports challenges yet; shown only beside a "not wired" mark.
export const SAMPLE_STATS: ChallengeStat[] = [
  { client: "pc", issued: 1240, passed: 1012 },
  { client: "h5", issued: 860, passed: 611 },
  { client: "native", issued: 214, passed: 188 },
];

export const SAMPLE_LIFETIME_MINUTES = 30;

// Sample checks per hour over the last day; passes follow issues at a steady rate with dips.
export function sampleHourly(): { issued: number[]; passed: number[] } {
  let seed = 20261102;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  const issued: number[] = [];
  const passed: number[] = [];
  for (let h = 0; h < 24; h++) {
    const base = 60 + Math.sin(((h - 7) / 24) * Math.PI * 2) * 40;
    const burst = rnd() > 0.85 ? 2.4 : 1;
    const n = Math.round(base * burst * (0.7 + rnd() * 0.6));
    // A burst is mostly automated clients, which fail.
    const rate = burst > 1 ? 0.45 + rnd() * 0.15 : 0.78 + rnd() * 0.12;
    issued.push(n);
    passed.push(Math.round(n * rate));
  }
  return { issued, passed };
}

export const SAMPLE_FAILED_IPS = 37;
