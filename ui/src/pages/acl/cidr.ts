// A client-side hint mirroring controlplane/policy/access.go parsePrefix; the
// server checks again, and a policy with a bad entry closes its routes there.

export const MAX_ENTRY = 64;
export const MAX_ENTRIES = 1024;

export type CidrProblem = "empty" | "long" | "syntax" | "zone" | "mapped" | "hostbits";

function v4(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    // Leading zeros are refused, as Go's netip does: 010 is octal to some parsers.
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function v6(s: string): number[] | null {
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (h: string): number[] | null => {
    if (h === "") return [];
    const out: number[] = [];
    const parts = h.split(":");
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i] ?? "";
      if (i === parts.length - 1 && p.includes(".")) {
        const four = v4(p);
        if (!four) return null;
        out.push(...four);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
        const n = parseInt(p, 16);
        out.push(n >> 8, n & 0xff);
      }
    }
    return out;
  };
  const head = groups(halves[0] ?? "");
  const tail = halves.length === 2 ? groups(halves[1] ?? "") : [];
  if (!head || !tail) return null;
  // An embedded IPv4 is only allowed at the very end.
  if (halves.length === 2 && (halves[0] ?? "").includes(".")) return null;
  if (halves.length === 1) return head.length === 16 ? head : null;
  const fill = 16 - head.length - tail.length;
  if (fill < 2) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...tail];
}

function mapped(b: number[]): boolean {
  return b.length === 16 && b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
}

export function cidrProblem(raw: string): CidrProblem | null {
  const s = raw.trim();
  if (s === "") return "empty";
  if (s.length > MAX_ENTRY) return "long";
  if (s.includes("%")) return "zone";
  const [addr = "", bits, extra] = s.split("/");
  if (extra !== undefined) return "syntax";
  const bytes = addr.includes(":") ? v6(addr) : v4(addr);
  if (!bytes) return "syntax";
  if (bytes.length === 16 && mapped(bytes)) return "mapped";
  if (bits === undefined) return null;
  if (!/^(0|[1-9]\d{0,2})$/.test(bits)) return "syntax";
  const len = Number(bits);
  if (len > bytes.length * 8) return "syntax";
  for (let i = len; i < bytes.length * 8; i++) {
    if (((bytes[i >> 3] ?? 0) >> (7 - (i & 7))) & 1) return "hostbits";
  }
  return null;
}

export function problemText(p: CidrProblem, t: (zh: string, en: string) => string): string {
  switch (p) {
    case "empty": return t("不能为空", "Empty");
    case "long": return t(`超过 ${MAX_ENTRY} 个字符`, `Longer than ${MAX_ENTRY} characters`);
    case "syntax": return t("不是 IP 地址或网段", "Not an address or prefix");
    case "zone": return t("不能带网卡区域（%）", "Zones (%) are not allowed");
    case "mapped": return t("IPv4 请按 IPv4 写法", "Write IPv4 in IPv4 form");
    case "hostbits": return t("网段的主机位不为 0，例如应写 10.0.0.0/8", "Host bits are set; write e.g. 10.0.0.0/8");
  }
}

// A valid entry as bytes and prefix length; null for anything cidrProblem refuses.
export function parseEntry(raw: string): { bytes: number[]; bits: number } | null {
  if (cidrProblem(raw) !== null) return null;
  const [addr = "", bits] = raw.trim().split("/");
  const bytes = addr.includes(":") ? v6(addr) : v4(addr);
  if (!bytes) return null;
  return { bytes, bits: bits === undefined ? bytes.length * 8 : Number(bits) };
}

// How many addresses an entry covers, as text: exact for IPv4, a power of two for IPv6.
export function entrySize(raw: string): string | null {
  const p = parseEntry(raw);
  if (!p) return null;
  const free = p.bytes.length * 8 - p.bits;
  if (p.bytes.length === 4) return (2 ** free).toLocaleString();
  return free === 0 ? "1" : `2^${free}`;
}

// Whether an address falls inside an entry. Only for display (hit counts beside a chip);
// the gateway decides what an entry matches.
export function entryContains(raw: string, ip: string): boolean {
  const e = parseEntry(raw);
  const a = parseEntry(ip);
  if (!e || !a || e.bytes.length !== a.bytes.length) return false;
  for (let i = 0; i < e.bits; i++) {
    const bit = (b: number[]) => ((b[i >> 3] ?? 0) >> (7 - (i & 7))) & 1;
    if (bit(e.bytes) !== bit(a.bytes)) return false;
  }
  return true;
}
