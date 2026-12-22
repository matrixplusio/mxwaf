// A QR code encoder (ISO/IEC 18004) for the one thing the console draws as a code: the
// otpauth:// address of two-step verification. Byte mode, error correction level M,
// versions 1 to 15, the mask with the lowest penalty. Written here rather than taken as a
// dependency: the address holds the account's secret, and it must not leave the page.
// The structure follows the public algorithm description (Project Nayuki's write-up).

// Level M, per version 1..15 (index 0 unused).
const ECC_PER_BLOCK = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24];
const BLOCKS = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10];
export const MAX_VERSION = 15;
// The level's two format bits (M is 00).
const LEVEL_BITS = 0;

function rawModules(ver: number): number {
  let n = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const align = Math.floor(ver / 7) + 2;
    n -= (25 * align - 10) * align - 55;
    if (ver >= 7) n -= 36;
  }
  return n;
}

const eccPerBlock = (ver: number): number => ECC_PER_BLOCK[ver] ?? 0;
const blockCount = (ver: number): number => BLOCKS[ver] ?? 1;

function dataCodewords(ver: number): number {
  return Math.floor(rawModules(ver) / 8) - eccPerBlock(ver) * blockCount(ver);
}

// Byte-mode bits for a version: mode, count, data.
function bitsNeeded(len: number, ver: number): number {
  return 4 + (ver <= 9 ? 8 : 16) + len * 8;
}

// GF(256) with the polynomial 0x11D.
function mul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xff;
}

function divisor(degree: number): number[] {
  const r = new Array<number>(degree).fill(0);
  r[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < r.length; j++) {
      r[j] = mul(r[j] ?? 0, root) ^ (j + 1 < r.length ? (r[j + 1] ?? 0) : 0);
    }
    root = mul(root, 0x02);
  }
  return r;
}

function remainder(data: number[], div: number[]): number[] {
  const r = new Array<number>(div.length).fill(0);
  for (const b of data) {
    const factor = b ^ (r.shift() ?? 0);
    r.push(0);
    div.forEach((coef, i) => {
      r[i] = (r[i] ?? 0) ^ mul(coef, factor);
    });
  }
  return r;
}

function alignPositions(ver: number, size: number): number[] {
  if (ver === 1) return [];
  const n = Math.floor(ver / 7) + 2;
  const step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
  const r = [6];
  for (let pos = size - 7; r.length < n; pos -= step) r.splice(1, 0, pos);
  return r;
}

class Grid {
  readonly ver: number;
  readonly size: number;
  readonly dark: Uint8Array;
  readonly fixed: Uint8Array;
  constructor(ver: number) {
    this.ver = ver;
    this.size = ver * 4 + 17;
    this.dark = new Uint8Array(this.size * this.size);
    this.fixed = new Uint8Array(this.size * this.size);
  }
  isDark(x: number, y: number): boolean {
    return this.dark[y * this.size + x] === 1;
  }
  isFixed(x: number, y: number): boolean {
    return this.fixed[y * this.size + x] === 1;
  }
  put(x: number, y: number, on: boolean) {
    this.dark[y * this.size + x] = on ? 1 : 0;
  }
  set(x: number, y: number, on: boolean) {
    this.put(x, y, on);
    this.fixed[y * this.size + x] = 1;
  }
  rows(): boolean[][] {
    return Array.from({ length: this.size }, (_, y) => Array.from({ length: this.size }, (_, x) => this.isDark(x, y)));
  }
}

function finder(g: Grid, x: number, y: number) {
  for (let dy = -4; dy <= 4; dy++) {
    for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      const xx = x + dx;
      const yy = y + dy;
      if (xx >= 0 && xx < g.size && yy >= 0 && yy < g.size) g.set(xx, yy, d !== 2 && d !== 4);
    }
  }
}

function functionPatterns(g: Grid) {
  for (let i = 0; i < g.size; i++) {
    g.set(6, i, i % 2 === 0);
    g.set(i, 6, i % 2 === 0);
  }
  finder(g, 3, 3);
  finder(g, g.size - 4, 3);
  finder(g, 3, g.size - 4);
  const align = alignPositions(g.ver, g.size);
  const n = align.length;
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === n - 1) || (i === n - 1 && j === 0)) continue;
      const ax = align[i] ?? 0;
      const ay = align[j] ?? 0;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) g.set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  }
  formatBits(g, 0);
  versionBits(g);
}

function formatBits(g: Grid, mask: number) {
  const data = (LEVEL_BITS << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | rem) ^ 0x5412;
  const bit = (i: number) => ((bits >>> i) & 1) !== 0;
  for (let i = 0; i <= 5; i++) g.set(8, i, bit(i));
  g.set(8, 7, bit(6));
  g.set(8, 8, bit(7));
  g.set(7, 8, bit(8));
  for (let i = 9; i < 15; i++) g.set(14 - i, 8, bit(i));
  for (let i = 0; i < 8; i++) g.set(g.size - 1 - i, 8, bit(i));
  for (let i = 8; i < 15; i++) g.set(8, g.size - 15 + i, bit(i));
  g.set(8, g.size - 8, true);
}

function versionBits(g: Grid) {
  if (g.ver < 7) return;
  let rem = g.ver;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  const bits = (g.ver << 12) | rem;
  for (let i = 0; i < 18; i++) {
    const on = ((bits >>> i) & 1) !== 0;
    const a = g.size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    g.set(a, b, on);
    g.set(b, a, on);
  }
}

function codewords(data: Uint8Array, ver: number): number[] {
  const bits: number[] = [];
  const push = (v: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1);
  };
  push(0b0100, 4);
  push(data.length, ver <= 9 ? 8 : 16);
  for (const b of data) push(b, 8);
  const capacity = dataCodewords(ver) * 8;
  push(0, Math.min(4, capacity - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) push(pad, 8);
  const bytes: number[] = [];
  for (let i = 0; i < bits.length; i += 8) bytes.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));

  // Split into blocks, add each block's correction, interleave.
  const blocks = blockCount(ver);
  const ecc = eccPerBlock(ver);
  const raw = Math.floor(rawModules(ver) / 8);
  const shortBlocks = blocks - (raw % blocks);
  const shortLen = Math.floor(raw / blocks);
  const div = divisor(ecc);
  const all: number[][] = [];
  for (let i = 0, k = 0; i < blocks; i++) {
    const len = shortLen - ecc + (i < shortBlocks ? 0 : 1);
    const d = bytes.slice(k, k + len);
    k += len;
    const block = [...d, ...remainder(d, div)];
    if (i < shortBlocks) block.splice(len, 0, 0);
    all.push(block);
  }
  const out: number[] = [];
  for (let i = 0; i < shortLen + 1; i++) {
    all.forEach((b, j) => {
      if (i !== shortLen - ecc || j >= shortBlocks) out.push(b[i] ?? 0);
    });
  }
  return out;
}

function place(g: Grid, words: number[]) {
  let i = 0;
  for (let right = g.size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < g.size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? g.size - 1 - vert : vert;
        if (!g.isFixed(x, y) && i < words.length * 8) {
          g.put(x, y, (((words[i >>> 3] ?? 0) >>> (7 - (i & 7))) & 1) !== 0);
          i++;
        }
      }
    }
  }
}

const MASKS: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_x, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

function applyMask(g: Grid, mask: number) {
  const m = MASKS[mask];
  if (!m) return;
  for (let y = 0; y < g.size; y++) for (let x = 0; x < g.size; x++) if (!g.isFixed(x, y) && m(x, y)) g.put(x, y, !g.isDark(x, y));
}

// The standard's penalty: runs, 2x2 blocks, finder-like patterns, dark balance.
function penalty(g: Grid): number {
  const n = g.size;
  const at2 = (x: number, y: number) => g.isDark(x, y);
  let score = 0;
  const line = (get: (i: number) => boolean) => {
    let run = 1;
    for (let i = 1; i <= n; i++) {
      if (i < n && get(i) === get(i - 1)) run++;
      else {
        if (run >= 5) score += run - 2;
        run = 1;
      }
    }
    // 1:1:3:1:1 with four light modules on a side (outside the grid counts as light).
    const at = (i: number) => (i >= 0 && i < n ? get(i) : false);
    for (let i = -4; i < n; i++) {
      const core = at(i) && !at(i + 1) && at(i + 2) && at(i + 3) && at(i + 4) && !at(i + 5) && at(i + 6);
      if (!core) continue;
      const before = !at(i - 1) && !at(i - 2) && !at(i - 3) && !at(i - 4);
      const after = !at(i + 7) && !at(i + 8) && !at(i + 9) && !at(i + 10);
      if (before || after) score += 40;
    }
  };
  for (let y = 0; y < n; y++) line((x) => at2(x, y));
  for (let x = 0; x < n; x++) line((y) => at2(x, y));
  for (let y = 0; y < n - 1; y++) for (let x = 0; x < n - 1; x++) {
    const c = at2(x, y);
    if (c === at2(x + 1, y) && c === at2(x, y + 1) && c === at2(x + 1, y + 1)) score += 3;
  }
  const dark = g.dark.reduce((a, v) => a + v, 0);
  const total = n * n;
  score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
  return score;
}

// encode returns the modules, dark true, row by row; null when the text does not fit.
export function encode(text: string): boolean[][] | null {
  const data = new TextEncoder().encode(text);
  let ver = 1;
  while (ver <= MAX_VERSION && bitsNeeded(data.length, ver) > dataCodewords(ver) * 8) ver++;
  if (ver > MAX_VERSION) return null;
  const words = codewords(data, ver);
  let best: boolean[][] | null = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const g = new Grid(ver);
    functionPatterns(g);
    place(g, words);
    applyMask(g, mask);
    formatBits(g, mask);
    const s = penalty(g);
    if (s < bestScore) {
      bestScore = s;
      best = g.rows();
    }
  }
  return best;
}

// One SVG path for the dark modules, in module units, with a 4-module quiet zone.
export function svgPath(m: boolean[][]): string {
  const parts: string[] = [];
  m.forEach((row, y) => row.forEach((on, x) => on && parts.push(`M${x + 4} ${y + 4}h1v1h-1z`)));
  return parts.join("");
}
