import type { HostAccess, HostDoc, HostIpGroup } from "../host/model.ts";
import { MAX_ENTRIES, cidrProblem, problemText } from "./cidr.ts";

// IP groups of the host edition: the configuration file's top-level ipGroups, named by the
// gateways' and routes' access lists (controlplane/fileconfig). The control plane checks the
// whole file again: a missing group, a bad entry or too long a list refuses it.

type T = (zh: string, en: string) => string;

export const MAX_HOST_GROUPS = 64;
export const MAX_HOST_DESCRIPTION = 256;
const NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function groupsOf(doc: HostDoc): HostIpGroup[] {
  return Array.isArray(doc.ipGroups) ? doc.ipGroups : [];
}

export function nameProblem(name: string, taken: string[], t: T): string | null {
  if (!NAME_RE.test(name)) return t("名称是 1–63 个小写字母、数字或 -，不以 - 开头或结尾", "A name is 1–63 lowercase letters, digits or -, not starting or ending with -");
  if (taken.includes(name)) return t("已有同名的组", "A group of this name exists");
  return null;
}

export function hostGroupProblems(g: HostIpGroup, t: T): string[] {
  const out: string[] = [];
  const entries = g.entries ?? [];
  if (entries.length > MAX_ENTRIES) out.push(t(`一个组最多 ${MAX_ENTRIES} 条`, `At most ${MAX_ENTRIES} entries per group`));
  for (const e of entries) {
    const p = cidrProblem(e);
    if (p) out.push(`${e}: ${problemText(p, t)}`);
  }
  if (new Set(entries).size !== entries.length) out.push(t("有重复的条目", "Some entries repeat"));
  const d = g.description ?? "";
  // The server counts UTF-8 bytes: about 85 Chinese characters.
  if (new TextEncoder().encode(d).length > MAX_HOST_DESCRIPTION) out.push(t(`说明最多 ${MAX_HOST_DESCRIPTION} 字节（中文约 85 个字）`, `The description takes at most ${MAX_HOST_DESCRIPTION} bytes`));
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(d)) out.push(t("说明只能是一行可打印的文字", "The description is printable text on one line"));
  return out;
}

// Where a group is named: each gateway's and route's allow or deny list.
export interface Use {
  where: string;
  list: "allow" | "deny";
}

export function usesOf(doc: HostDoc, name: string): Use[] {
  const out: Use[] = [];
  const look = (a: HostAccess | undefined, where: string) => {
    if (a?.allowGroups?.includes(name)) out.push({ where, list: "allow" });
    if (a?.denyGroups?.includes(name)) out.push({ where, list: "deny" });
  };
  for (const g of doc.gateways) {
    look(g.access, g.name);
    for (const l of g.listeners) for (const r of l.routes ?? []) look(r.access, `${g.name}/${l.name}/${r.name}`);
  }
  return out;
}

// Adds (index null) or replaces a group; the name of an existing one is kept, as access lists
// name it.
export function putGroup(doc: HostDoc, index: number | null, g: HostIpGroup): HostDoc {
  const list = [...groupsOf(doc)];
  const clean: HostIpGroup = { ...(index === null ? {} : list[index]), name: g.name, entries: g.entries ?? [] };
  if (g.description) clean.description = g.description;
  else delete clean.description;
  if (index === null) list.push(clean);
  else list[index] = { ...clean, name: list[index]?.name ?? g.name };
  return { ...doc, ipGroups: list };
}

export function removeGroup(doc: HostDoc, index: number): HostDoc {
  const list = groupsOf(doc).filter((_, i) => i !== index);
  const out: HostDoc = { ...doc, ipGroups: list };
  if (list.length === 0) delete out.ipGroups;
  return out;
}
