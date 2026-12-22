import { ApiError, PROBLEM_CHANGED, PROBLEM_RELAXES, type Backend } from "./backend.ts";
import type { HostConfig, HostConfigCheck, HostConfigHistoryEntry, HostFile, HostFileKind, HostRelaxation } from "./types.ts";

// The host edition's /host endpoints over sample data, for the console without a control
// plane (?host=1). The checks are a small part of the control plane's: enough to show each
// answer the console handles (422, 409, relaxations), not a statement of what it accepts.

type Doc = Record<string, unknown>;
type HostApi = Pick<Backend, "hostConfig" | "checkHostConfig" | "checkHostRestore" | "putHostConfig" | "hostHistory" | "hostHistoryEntry" | "restoreHostConfig" | "hostFiles" | "putHostFile" | "deleteHostFile">;

const DIR = "/etc/mxwaf/certs";
const DAY = 86_400_000;

// A stand-in for the file's SHA-256: 64 hex digits that change with the content.
export function mockDigest(text: string): string {
  let out = "";
  for (let seed = 0; out.length < 64; seed++) {
    let h = 0x811c9dc5 ^ seed;
    for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

const SAMPLE: Doc = {
  gateways: [
    {
      name: "main",
      allowLoopbackBackends: true,
      trustedProxies: ["10.0.0.0/16"],
      waf: { mode: "Observe" },
      listeners: [
        {
          name: "http",
          port: 80,
          routes: [{ name: "health", pathExact: "/healthz", directResponse: { status: 200, contentType: "text/plain", body: "ok" } }],
        },
        {
          name: "https",
          port: 443,
          tls: { certificates: [{ certFile: `${DIR}/certificates/intranet.crt`, keyFile: `${DIR}/certificates/intranet.key` }] },
          routes: [
            { name: "grafana", hostnames: ["grafana.example.internal"], pathPrefix: "/", backend: { name: "grafana", endpoints: [{ host: "127.0.0.1", port: 3000 }] } },
            {
              name: "wiki",
              hostnames: ["wiki.example.internal"],
              pathPrefix: "/",
              waf: { mode: "Block" },
              access: { allowGroups: ["office"] },
              backend: { name: "wiki", endpoints: [{ host: "10.0.0.21", port: 8443 }], tls: { serverName: "wiki.example.internal", caFile: `${DIR}/cas/internal-ca.crt` } },
            },
          ],
        },
        { name: "ssh", port: 2222, tcp: { name: "jump", backend: { name: "jump", endpoints: [{ host: "10.0.0.40", port: 22 }] } } },
      ],
    },
  ],
  ipGroups: [
    { name: "office", description: "Office egress", entries: ["203.0.113.0/24", "198.51.100.7"] },
    { name: "scanners", entries: ["192.0.2.0/28"] },
  ],
};

interface Kept {
  text: string;
  time: string;
}

interface Stored extends HostFile {
  stored: string;
}

export function mockHost(now = Date.now()): HostApi {
  let text = JSON.stringify(SAMPLE, null, 2);
  // Oldest first; served newest first.
  const history: Kept[] = [
    { text: JSON.stringify({ ...SAMPLE, gateways: [{ ...(SAMPLE.gateways as Doc[])[0], waf: { mode: "Block" } }] }, null, 2), time: new Date(now - 3 * DAY).toISOString() },
  ];
  const files: Record<HostFileKind, Stored[]> = {
    certificates: [
      { name: "intranet", kind: "certificates", file: `${DIR}/certificates/intranet.crt`, keyFile: `${DIR}/certificates/intranet.key`, dnsNames: ["*.example.internal", "example.internal"], subjects: ["CN=*.example.internal"], notAfter: new Date(now + 10 * DAY).toISOString(), fingerprint: mockDigest("intranet"), stored: "" },
      { name: "old-portal", kind: "certificates", file: `${DIR}/certificates/old-portal.crt`, keyFile: `${DIR}/certificates/old-portal.key`, dnsNames: ["portal.example.internal"], subjects: ["CN=portal.example.internal"], notAfter: new Date(now - 2 * DAY).toISOString(), fingerprint: mockDigest("old-portal"), stored: "" },
    ],
    cas: [
      { name: "internal-ca", kind: "cas", file: `${DIR}/cas/internal-ca.crt`, subjects: ["CN=Example Internal CA"], notAfter: new Date(now + 900 * DAY).toISOString(), fingerprint: mockDigest("internal-ca"), stored: "" },
    ],
  };

  const parsed = (): Doc => JSON.parse(text) as Doc;
  const current = (): HostConfig => ({ document: parsed(), digest: mockDigest(text), inEffect: true, appliedAt: new Date(now).toISOString() });
  const idOf = (k: Kept, i: number) => `${Date.parse(k.time) + i}-${mockDigest(k.text)}`;
  const kept = (id: string): Kept => {
    const k = history.find((x, j) => idOf(x, j) === id);
    if (!k) throw new ApiError(404, "No such file");
    return k;
  };

  // Which listeners and backends name each uploaded file, as the API reports them.
  const uses = (path: string): string[] => {
    const out: string[] = [];
    for (const g of (parsed().gateways ?? []) as Doc[]) {
      for (const l of (g.listeners ?? []) as Doc[]) {
        const certs = ((l.tls as Doc | undefined)?.certificates ?? []) as Doc[];
        if (certs.some((c) => c.certFile === path)) out.push(`${g.name}/${l.name}`);
        for (const r of (l.routes ?? []) as Doc[]) {
          for (const b of [r.backend, ...((r.backends ?? []) as Doc[])] as (Doc | undefined)[]) {
            if ((b?.tls as Doc | undefined)?.caFile === path) out.push(`${g.name}/${r.name}/${b?.name}`);
          }
        }
      }
    }
    return out;
  };
  const view = (f: Stored): HostFile => {
    const { stored: _stored, ...rest } = f;
    return { ...rest, usedBy: uses(f.file) };
  };

  // Paths a document written here may name: uploaded files, the system store, and what the
  // file in effect already names.
  const named = (d: Doc): string[] => {
    const out: string[] = [];
    for (const g of (d.gateways ?? []) as Doc[]) {
      for (const l of (g.listeners ?? []) as Doc[]) {
        for (const c of ((l.tls as Doc | undefined)?.certificates ?? []) as Doc[]) out.push(String(c.certFile), String(c.keyFile));
        for (const r of (l.routes ?? []) as Doc[]) {
          for (const b of [r.backend, ...((r.backends ?? []) as Doc[])] as (Doc | undefined)[]) {
            const ca = (b?.tls as Doc | undefined)?.caFile;
            if (typeof ca === "string") out.push(ca);
          }
        }
      }
    }
    return out;
  };

  const check = (d: Doc): HostConfigCheck => {
    const problems: string[] = [];
    if (!Array.isArray(d.gateways) || d.gateways.length === 0) problems.push("gateways: at least one gateway is required");
    const allowed = new Set([...named(parsed()), ...files.certificates.flatMap((f) => [f.file, f.keyFile ?? ""]), ...files.cas.map((f) => f.file)]);
    for (const p of named(d)) if (!allowed.has(p)) problems.push(`${p}: the console names uploaded files only`);
    for (const g of (d.gateways ?? []) as Doc[]) {
      const ports = new Set<number>();
      for (const l of (g.listeners ?? []) as Doc[]) {
        if (ports.has(l.port as number)) problems.push(`gateways[${g.name}].listeners[${l.name}]: port ${l.port} is used twice`);
        ports.add(l.port as number);
        if (l.tcp && (l.tcp as Doc).backend && ((l.tcp as Doc).backend as Doc).tls) problems.push(`gateways[${g.name}].listeners[${l.name}]: a TCP backend cannot have tls`);
      }
    }
    return { problems, relaxations: relaxations(parsed(), d) };
  };

  const write = (d: Doc, base: string, relax: { confirmRelax?: boolean; reason?: string }) => {
    if (base !== mockDigest(text)) throw new ApiError(409, "the file changed since it was read", [], undefined, { type: PROBLEM_CHANGED });
    const c = check(d);
    if (c.problems.length) throw new ApiError(422, "The configuration is not valid", c.problems, "req-mock");
    if (c.relaxations.length && !(relax.confirmRelax && relax.reason?.trim())) throw new ApiError(409, "the change relaxes protection; confirm it and give a reason", [], undefined, { type: PROBLEM_RELAXES, relaxations: c.relaxations });
    history.push({ text, time: new Date().toISOString() });
    if (history.length > 50) history.shift();
    text = JSON.stringify(d, null, 2);
    return { digest: mockDigest(text) };
  };

  return {
    hostConfig: async () => current(),
    checkHostConfig: async (document) => check(document),
    checkHostRestore: async (id) => check(JSON.parse(kept(id).text) as Doc),
    putHostConfig: async ({ document, base, confirmRelax, reason }) => write(document, base, { confirmRelax, reason }),
    hostHistory: async () => ({
      items: history.map((k, i): HostConfigHistoryEntry => ({ id: idOf(k, i), time: k.time, digest: mockDigest(k.text), size: k.text.length })).reverse(),
    }),
    hostHistoryEntry: async (id) => {
      const k = kept(id);
      return { document: JSON.parse(k.text) as Doc, digest: mockDigest(k.text) };
    },
    restoreHostConfig: async (id, base, relax) => write(JSON.parse(kept(id).text) as Doc, base, { confirmRelax: relax !== undefined, reason: relax?.reason }),
    hostFiles: async (kind) => ({ items: files[kind].map(view) }),
    putHostFile: async (kind, name, body) => {
      if (!body.certificate.includes("-----BEGIN CERTIFICATE-----")) throw new ApiError(422, "The file is not valid", ["certificate: not a PEM certificate"], "req-mock");
      if (kind === "certificates" && !body.privateKey?.includes("-----BEGIN")) throw new ApiError(422, "The file is not valid", ["privateKey: a PEM private key is required"], "req-mock");
      const f: Stored = {
        name,
        kind,
        file: `${DIR}/${kind}/${name}.crt`,
        ...(kind === "certificates" ? { keyFile: `${DIR}/${kind}/${name}.key`, dnsNames: [`${name}.example.internal`] } : {}),
        subjects: [`CN=${name}`],
        notAfter: new Date(Date.now() + 365 * DAY).toISOString(),
        fingerprint: mockDigest(body.certificate),
        stored: body.certificate,
      };
      const list = files[kind];
      const i = list.findIndex((x) => x.name === name);
      const old = i >= 0 ? list[i] : undefined;
      // A CA backends are checked against changes what they trust; a listener's certificate does not.
      const used = old && kind === "cas" ? uses(old.file) : [];
      if (used.length && !(body.confirmRelax && body.reason?.trim())) {
        throw new ApiError(409, "replacing a file in use relaxes protection; confirm it and give a reason", [], undefined, {
          type: PROBLEM_RELAXES,
          relaxations: used.map((where) => ({ where, what: `${old?.file} replaced while in use` })),
        });
      }
      if (i >= 0) list[i] = f;
      else list.push(f);
      return view(f);
    },
    deleteHostFile: async (kind, name) => {
      const list = files[kind];
      const i = list.findIndex((x) => x.name === name);
      const f = list[i];
      if (!f) throw new ApiError(404, "No such file");
      const used = uses(f.file);
      if (used.length) throw new ApiError(409, `the file is in use by ${used.join(", ")}`);
      list.splice(i, 1);
    },
  };
}

const RANK: Record<string, number> = { Off: 0, Observe: 1, Block: 2 };
const rank = (m: string) => RANK[m] ?? 1;

// What a document relaxes against the one in effect: a WAF mode lowered, and addresses newly
// trusted to say where a client is. Keyed as the control plane words its own list.
// Mirrors the server roughly: an allow list newly removed or grown, or a deny entry dropped.
function accessRelaxed(where: string, old: Doc | undefined, now: Doc | undefined, out: HostRelaxation[]) {
  const o = (old?.access ?? {}) as Doc;
  const n = (now?.access ?? {}) as Doc;
  const oa = o.allow as string[] | undefined;
  const na = n.allow as string[] | undefined;
  if (oa && !na) out.push({ where: `${where}.access.allow`, what: "allow list removed" });
  else if (oa && na) {
    const added = na.filter((e) => !oa.includes(e));
    if (added.length) out.push({ where: `${where}.access.allow`, what: `allows ${added.join(", ")}` });
  }
  const od = (o.deny ?? []) as string[];
  const nd = (n.deny ?? []) as string[];
  const dropped = od.filter((e) => !nd.includes(e));
  if (dropped.length) out.push({ where: `${where}.access.deny`, what: `no longer refuses ${dropped.join(", ")}` });
}

export function relaxations(before: Doc, after: Doc): HostRelaxation[] {
  const out: HostRelaxation[] = [];
  const gws = (d: Doc) => new Map(((d.gateways ?? []) as Doc[]).map((g) => [String(g.name), g]));
  const mode = (o: Doc | undefined, inherited: string) => String(((o?.waf as Doc | undefined)?.mode as string | undefined) ?? inherited);
  const was = gws(before);
  for (const [name, g] of gws(after)) {
    const old = was.get(name);
    if (!old) continue;
    const gm = mode(g, "Observe");
    const om = mode(old, "Observe");
    if (rank(gm) < rank(om)) out.push({ where: `gateways[${name}].waf.mode`, what: `${om} to ${gm}` });
    const trusted = (x: Doc) => [...((x.trustedProxies ?? []) as string[]), ...(((x.proxyProtocol as Doc | undefined)?.from ?? []) as string[])];
    const added = trusted(g).filter((r) => !trusted(old).includes(r));
    if (added.length) out.push({ where: `gateways[${name}]`, what: `trusts ${added.join(", ")} to give the client's address` });
    accessRelaxed(`gateways[${name}]`, old, g, out);
    const routes = (x: Doc) => new Map(((x.listeners ?? []) as Doc[]).flatMap((l) => ((l.routes ?? []) as Doc[]).map((r) => [`${l.name}/${r.name}`, r] as const)));
    const oldRoutes = routes(old);
    for (const [key, r] of routes(g)) {
      const o = oldRoutes.get(key);
      if (!o) continue;
      const rm = mode(r, gm);
      const orm = mode(o, om);
      const at = `gateways[${name}].listeners[${key.split("/")[0]}].routes[${key.split("/")[1]}]`;
      if (rank(rm) < rank(orm)) out.push({ where: `${at}.waf.mode`, what: `${orm} to ${rm}` });
      accessRelaxed(at, o, r, out);
    }
  }
  return out;
}
