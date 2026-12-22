import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { test } from "node:test";

const SRC = new URL(".", import.meta.url).pathname;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return files(p);
    return /\.tsx?$/.test(n) && !/\.test\.ts$/.test(n) ? [p] : [];
  });
}

const sources = files(SRC).map((p) => ({ rel: relative(SRC, p), text: readFileSync(p, "utf8") }));

// Arco's autoSize measures with a hidden textarea and writes a style attribute; the
// Content-Security-Policy (style-src 'self') refuses it, and the measuring textarea is left
// on the page. Use className="ta-grow" (CSS field-sizing) instead.
test("no text area uses autoSize", () => {
  const bad = sources.filter((f) => /\bautoSize\b/.test(f.text)).map((f) => f.rel);
  assert.deepEqual(bad, []);
});

// A <label> forwards a click on it to its first control: a select opened inside one is closed
// again at once, and a radio group gets its first option picked. Wrap those in a <div>.
const POPUP = /<(Select|Radio\.Group|DatePicker|Cascader|TreeSelect|AutoComplete)\b/;
test("no select or radio group sits inside a label", () => {
  const bad: string[] = [];
  for (const f of sources) {
    // Helpers in the same file that build one of those controls (const choice = (...) => <Select …)
    // count as the control itself.
    const helpers: string[] = [];
    const def = /(?:const|function)\s+(\w+)\s*(?:=\s*\([^)]*\)\s*(?::[^=]+)?=>|\()/g;
    let d: RegExpExecArray | null;
    while ((d = def.exec(f.text))) {
      const body = f.text.slice(d.index, d.index + 600);
      if (POPUP.test(body) && d[1]) helpers.push(d[1]);
    }
    const call = helpers.length ? new RegExp(`\\{\\s*(${helpers.join("|")})\\(`) : null;
    const re = /<label\b[^>]*>/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(f.text))) {
      const end = f.text.indexOf("</label>", m.index);
      if (end < 0) continue;
      const inner = f.text.slice(m.index, end);
      if (POPUP.test(inner) || (call && call.test(inner))) bad.push(`${f.rel}:${f.text.slice(0, m.index).split("\n").length}`);
    }
  }
  assert.deepEqual(bad, []);
});
