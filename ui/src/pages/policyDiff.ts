// What a policy edit changes, for the editor's summary and its preview before saving.
// Plain data only: the page renders it as React text.

// Keys sorted at every level, so an edit that only moves a key is not shown as a change.
export function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) out[k] = canonical((v as Record<string, unknown>)[k]);
    return out;
  }
  return v;
}

export function specLines(spec: unknown): string[] {
  if (spec === null || spec === undefined) return [];
  return JSON.stringify(canonical(spec), null, 2).split("\n");
}

export interface DiffLine {
  op: " " | "+" | "-";
  text: string;
}

// Longest common subsequence over lines. Specs are small (a few hundred lines at most), so the
// quadratic table is fine; past the cap the preview falls back to "all removed, all added".
const MAX_CELLS = 400_000;

export function lineDiff(a: string[], b: string[]): DiffLine[] {
  if (a.length * b.length > MAX_CELLS) return [...a.map((text) => ({ op: "-" as const, text })), ...b.map((text) => ({ op: "+" as const, text }))];
  const n = a.length;
  const m = b.length;
  const w = m + 1;
  const len = new Uint32Array((n + 1) * w);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      len[i * w + j] = a[i] === b[j] ? (len[(i + 1) * w + j + 1] ?? 0) + 1 : Math.max(len[(i + 1) * w + j] ?? 0, len[i * w + j + 1] ?? 0);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ op: " ", text: a[i] ?? "" });
      i++;
      j++;
    } else if ((len[(i + 1) * w + j] ?? 0) >= (len[i * w + j + 1] ?? 0)) {
      out.push({ op: "-", text: a[i] ?? "" });
      i++;
    } else {
      out.push({ op: "+", text: b[j] ?? "" });
      j++;
    }
  }
  while (i < n) out.push({ op: "-", text: a[i++] ?? "" });
  while (j < m) out.push({ op: "+", text: b[j++] ?? "" });
  return out;
}

export type Hunk = { kind: "lines"; lines: DiffLine[] } | { kind: "fold"; count: number };

// Unchanged runs longer than twice the context fold into one "n lines unchanged" marker.
export function hunks(lines: DiffLine[], context = 2): Hunk[] {
  const out: Hunk[] = [];
  let run: DiffLine[] = [];
  const flush = (first: boolean, last: boolean) => {
    if (run.length === 0) return;
    const head = first ? 0 : context;
    const tail = last ? 0 : context;
    if (run.length > head + tail + 1) {
      if (head) out.push({ kind: "lines", lines: run.slice(0, head) });
      out.push({ kind: "fold", count: run.length - head - tail });
      if (tail) out.push({ kind: "lines", lines: run.slice(run.length - tail) });
    } else out.push({ kind: "lines", lines: run });
    run = [];
  };
  let seen = false;
  for (const l of lines) {
    if (l.op === " ") {
      run.push(l);
      continue;
    }
    flush(!seen, false);
    seen = true;
    out.push({ kind: "lines", lines: [l] });
  }
  flush(!seen, true);
  return out;
}

export interface FieldChange {
  path: string;
  from: string | undefined;
  to: string | undefined;
}

function show(v: unknown): string | undefined {
  if (v === undefined) return undefined;
  return typeof v === "string" ? v : JSON.stringify(canonical(v));
}

// Field by field, one level into objects (context.mode, behavior.score); arrays and deeper
// objects compare whole, so a list edit reads as one change.
export function fieldChanges(before: Record<string, unknown> | null, after: Record<string, unknown>): FieldChange[] {
  const out: FieldChange[] = [];
  const b = before ?? {};
  const keys = [...new Set([...Object.keys(b), ...Object.keys(after)])].sort();
  for (const k of keys) {
    const x = b[k];
    const y = after[k];
    const plain = (v: unknown) => v && typeof v === "object" && !Array.isArray(v);
    if (plain(x) || plain(y)) {
      const xo = (plain(x) ? x : {}) as Record<string, unknown>;
      const yo = (plain(y) ? y : {}) as Record<string, unknown>;
      for (const s of [...new Set([...Object.keys(xo), ...Object.keys(yo)])].sort()) {
        if (show(xo[s]) !== show(yo[s])) out.push({ path: `${k}.${s}`, from: show(xo[s]), to: show(yo[s]) });
      }
    } else if (show(x) !== show(y)) out.push({ path: k, from: show(x), to: show(y) });
  }
  return out;
}
