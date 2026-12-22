// Dates and times shown the one way everywhere: 2026-12-21 14:05:09. Browser locales gave
// 12/21/2026, 2:05:09 PM under an English system, which reads wrong on a Chinese page.

type When = string | number | Date;

const pad = (n: number) => String(n).padStart(2, "0");

function at(v: When): Date | null {
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function dateOnly(v: When): string {
  const d = at(v);
  return d ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` : String(v);
}

export function timeOnly(v: When): string {
  const d = at(v);
  return d ? `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}` : String(v);
}

export function dateTime(v: When): string {
  const d = at(v);
  return d ? `${dateOnly(d)} ${timeOnly(d)}` : String(v);
}
