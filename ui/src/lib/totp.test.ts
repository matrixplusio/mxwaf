import assert from "node:assert/strict";
import { test } from "node:test";
import { encode, MAX_VERSION, svgPath } from "./qr.ts";
import { codeOf, grouped, isCode, pausedText, waitText } from "./totp.ts";

test("codes are six digits, spaces ignored", () => {
  assert.equal(codeOf(" 123 456 "), "123456");
  assert.ok(isCode("123 456"));
  for (const bad of ["12345", "1234567", "12a456", ""]) assert.ok(!isCode(bad), bad);
  assert.equal(grouped("JBSWY3DPEHPK3PXP"), "JBSW Y3DP EHPK 3PXP");
  assert.equal(grouped("JBSWY"), "JBSW Y");
});

test("a QR code is square, sized by its version, with the finder patterns in place", () => {
  for (const [text, version] of [["a", 1], ["x".repeat(14), 1], ["x".repeat(15), 2], ["x".repeat(410), 15]] as const) {
    const m = encode(text);
    assert.ok(m, text.length.toString());
    const size = 17 + 4 * version;
    assert.equal(m.length, size);
    for (const row of m) assert.equal(row.length, size);
    // The finder's corner and its inner square; the separator is light.
    for (const [x, y] of [[0, 0], [size - 7, 0], [0, size - 7]] as const) {
      assert.ok(m[y]?.[x]);
      assert.ok(m[y + 3]?.[x + 3]);
      assert.ok(!m[y + 1]?.[x + 1]);
    }
  }
  assert.equal(MAX_VERSION, 15);
});

test("text past the largest version is refused, not cut", () => {
  assert.equal(encode("x".repeat(420)), null);
  // Bytes, not characters: three-byte characters fill it sooner.
  assert.equal(encode("运".repeat(140)), null);
});

test("the same text always draws the same code", () => {
  const a = encode("otpauth://totp/MXWAF:ops?secret=JBSWY3DPEHPK3PXP&issuer=MXWAF");
  assert.ok(a);
  assert.deepEqual(encode("otpauth://totp/MXWAF:ops?secret=JBSWY3DPEHPK3PXP&issuer=MXWAF"), a);
  assert.match(svgPath(a), /^(M\d+ \d+h1v1h-1z)+$/);
});

test("waits read in seconds under a minute, whole minutes above", () => {
  const en = (_z: string, e: string) => e;
  assert.equal(waitText(undefined, en), "later");
  assert.equal(waitText(0, en), "in about 1 s");
  assert.equal(waitText(45, en), "in about 45 s");
  assert.equal(waitText(61, en), "in about 2 min");
  assert.equal(waitText(900, en), "in about 15 min");
  assert.match(pausedText(900, en), /paused; try again in about 15 min, or ask an administrator/);
});

test("long pauses read in hours, up to a day", () => {
  const en = (_z: string, e: string) => e;
  assert.equal(waitText(3600, en), "in about 60 min");
  assert.equal(waitText(7200, en), "in about 2 h");
  assert.equal(waitText(86400, en), "in about 24 h");
});
