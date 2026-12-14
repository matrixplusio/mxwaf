// Client-side hints for IP groups, mirroring controlplane/mgmtapi/ipgroups.go; the server
// checks again and its audit marks are the record.
import type { IpGroup, IpGroupRef, IpGroupSpec } from "../../api/types.ts";
import type { Weakening } from "../../lib/policy.ts";
import { MAX_ENTRIES, cidrProblem, parseEntry, problemText } from "./cidr.ts";

export const MAX_DESCRIPTION = 256;
export const MAX_GROUP_REFS = 32;
// A namespace's bounds, as the control plane's (kube.MaxGroupsPerNamespace and
// MaxGroupPoliciesPerNamespace).
export const MAX_GROUPS = 64;
export const MAX_GROUP_POLICIES = 64;

// Problems with a group's spec, as the API would answer 422.
export function groupProblems(spec: IpGroupSpec, t: (zh: string, en: string) => string): string[] {
  const out: string[] = [];
  const entries = spec.entries ?? [];
  if (entries.length > MAX_ENTRIES) out.push(t(`一个组最多 ${MAX_ENTRIES} 条`, `At most ${MAX_ENTRIES} entries per group`));
  for (const e of entries) {
    const p = cidrProblem(e);
    if (p) out.push(`${e}: ${problemText(p, t)}`);
  }
  if (new Set(entries).size !== entries.length) out.push(t("有重复的条目", "Some entries repeat"));
  const d = spec.description ?? "";
  if (new TextEncoder().encode(d).length > MAX_DESCRIPTION) out.push(t(`说明最多 ${MAX_DESCRIPTION} 字节`, `The description takes at most ${MAX_DESCRIPTION} bytes`));
  // Line breaks and other control or format characters, as the server's unicode.IsPrint.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(d)) out.push(t("说明只能是一行可打印的文字", "The description is printable text on one line"));
  return out;
}

// Entries pasted one per line, or separated by spaces or commas.
export function parseEntries(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter((s) => s !== ""))];
}

// Whether every address of entry lies in one of list.
function covered(entry: string, list: string[]): boolean {
  const p = parseEntry(entry);
  if (!p) return false;
  return list.some((raw) => {
    const q = parseEntry(raw);
    if (!q || q.bytes.length !== p.bytes.length || q.bits > p.bits) return false;
    for (let i = 0; i < q.bits; i++) {
      const bit = (b: number[]) => ((b[i >> 3] ?? 0) >> (7 - (i & 7))) & 1;
      if (bit(q.bytes) !== bit(p.bytes)) return false;
    }
    return true;
  });
}

// What a change to a group lets in, by how the policies use it: addresses added to a group
// some policy allows, or removed from one some policy denies.
export function groupWeakenings(before: string[], after: string[], usedBy: IpGroup["usedBy"]): Weakening[] {
  const out: Weakening[] = [];
  const added = after.filter((e) => !covered(e, before));
  const removed = before.filter((e) => !covered(e, after));
  if (usedBy.some((u) => u.list === "allow") && added.length > 0) out.push({ field: "allow", from: "", to: `+ ${added.join(", ")}`, kind: "certain" });
  if (usedBy.some((u) => u.list === "deny") && removed.length > 0) out.push({ field: "deny", from: `- ${removed.join(", ")}`, to: "", kind: "certain" });
  return out;
}

export function refKey(r: IpGroupRef, ownNamespace: string): string {
  return `${r.namespace || ownNamespace}/${r.name}`;
}

// The reference to write for a group: none for the policy's own namespace.
export function refTo(groupNamespace: string, name: string, policyNamespace: string): IpGroupRef {
  return groupNamespace === policyNamespace ? { name } : { name, namespace: groupNamespace };
}
