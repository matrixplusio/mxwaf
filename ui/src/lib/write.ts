import { ApiError, type Backend } from "../api/backend.ts";
import type { AnyPolicy, PolicyKind } from "../api/types.ts";

// The control plane writes a policy's status after every change, which moves its
// resourceVersion: a second save from the same page would then always conflict. Read the
// object again just before writing: if only the status moved, write over the new version;
// if the spec changed, someone else edited it, and that conflict is the user's to see.
export async function currentVersion(backend: Backend, kind: PolicyKind, namespace: string, name: string, known: AnyPolicy["spec"]): Promise<string> {
  const fresh = await backend.getPolicy(kind, namespace, name);
  if (!sameSpec(fresh.spec, known)) {
    throw new ApiError(409, "the policy was changed by someone else; reload it before editing");
  }
  return fresh.metadata.resourceVersion ?? "";
}

// Key order is not meaning: compare as sorted JSON.
export function sameSpec(a: unknown, b: unknown): boolean {
  return stable(a) === stable(b);
}

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (v && typeof v === "object") {
    // A field set to undefined is a field left out, as the server returns it.
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stable(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}
