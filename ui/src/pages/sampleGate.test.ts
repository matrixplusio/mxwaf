import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { test } from "node:test";

// Sample numbers may only come from the sample backend (backend.draft). Spotting the bad
// branch by its shape (`draft ? draft.x() : SAMPLE_X`, `draft?.x() ?? SAMPLE_X`,
// `if (!draft) return SAMPLE_X`, ...) misses too many spellings, so the rule is about
// references instead: a file that names anything a sample module exports, or any SAMPLE_*
// constant, must be on the list below, with the reason its use stays behind `draft`.
// A new use means reading that code and adding it here on purpose.
const SRC = new URL("..", import.meta.url).pathname;
const SCANNED = ["pages", "components"];

// Files that hold sample data themselves.
const isSampleModule = (rel: string) => /(^|\/)sample\.ts$/.test(rel) || rel === "api/accountSample.ts";

const ALLOW: Record<string, string> = {
  "pages/acl/Acl.tsx": "the rule-hit count renders only when draft",
  "pages/acl/CustomRules.tsx": "draft ? SAMPLE_RULES : []",
  "pages/attack/Semantic.tsx": "SEMANTIC_CLASSES gives class names; the sample level shows only with draft, controls disabled",
  "pages/apps/parts.tsx": "SAMPLE_SEMANTIC gives class names only; levels show only with draft and the controls are disabled",
  "pages/captcha/Captcha.tsx": "figures render from draft.challengeStats() rows; the lifetime value only when draft",
  "pages/cc/RateLimit.tsx": "trigger counts render only when draft; TriggerChart gets rows from draft.sourceActions()",
  "pages/screen/LightScreen.tsx": "sampleSources, samplePlace only with draft; SAMPLE_TARGET is a marked illustrative position, not a number",
  "pages/settings/Accounts.tsx": "sampleAccountApi only in a DEV build with the demo flag",
  "pages/stats/Security.tsx": "draft ? trafficSample(...) : null",
};

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return files(p);
    return /\.tsx?$/.test(n) && !/\.test\.ts$/.test(n) ? [p] : [];
  });
}

// Names the sample modules export.
function sampleNames(): string[] {
  const out = new Set<string>();
  for (const f of files(SRC).filter((f) => isSampleModule(relative(SRC, f)))) {
    for (const m of readFileSync(f, "utf8").matchAll(/export\s+(?:async\s+)?(?:const|let|function)\s+([A-Za-z_]\w*)/g)) if (m[1]) out.add(m[1]);
  }
  return [...out];
}

function references(src: string, names: string[]): string[] {
  const hits = new Set<string>();
  for (const m of src.matchAll(/\bSAMPLE_[A-Z0-9_]+\b/g)) hits.add(m[0]);
  for (const n of names) if (new RegExp(`\\b${n}\\b`).test(src)) hits.add(n);
  return [...hits];
}

test("only allow-listed files reference sample data", () => {
  const names = sampleNames();
  assert.ok(names.includes("trafficSample") && names.includes("SAMPLE_TARGET"), "sample exports were not found");
  const bad = SCANNED.flatMap((d) => files(join(SRC, d)))
    .map((f) => relative(SRC, f))
    .filter((rel) => !isSampleModule(rel) && !(rel in ALLOW))
    .filter((rel) => references(readFileSync(join(SRC, rel), "utf8"), names).length > 0);
  assert.deepEqual(bad, []);
});

test("every allow-listed file exists and still needs its entry", () => {
  const names = sampleNames();
  for (const rel of Object.keys(ALLOW)) assert.ok(references(readFileSync(join(SRC, rel), "utf8"), names).length > 0, `${rel} no longer uses samples; drop it from ALLOW`);
});

test("the rule sees every spelling of the fallback", () => {
  const names = ["sampleAudit", "trafficSample"];
  for (const src of [
    "useLoad(async () => (draft ? draft.ipGroups() : SAMPLE_GROUPS), [draft])",
    "const x = draft?.audit() ?? SAMPLE_AUDIT;",
    "const x = !draft ? SAMPLE_CERTS : await draft.certificates();",
    "if (!draft) return SAMPLE_BLOCK;",
    "draft ? draft.stats(f(g(h))) : sampleAudit()",
    "const s = await trafficSample(undefined, ns, 24, undefined, now);",
  ]) assert.ok(references(src, names).length > 0, src);
  assert.deepEqual(references("useLoad(async () => (draft ? draft.ipGroups() : null), [draft])", names), []);
});
