import assert from "node:assert/strict";
import { test } from "node:test";
import { cidrProblem } from "./cidr.ts";

test("cidr entries the control plane accepts", () => {
  for (const s of ["10.0.0.0/8", "192.0.2.1", "0.0.0.0/0", "::/0", "2001:db8::/32", "::1", "2001:db8::1/128", "1:2:3:4:5:6:7::", "64:ff9b::192.0.2.1"]) {
    assert.equal(cidrProblem(s), null, s);
  }
});

test("cidr entries the control plane refuses", () => {
  const cases: [string, string][] = [
    ["", "empty"],
    ["10.0.0.1/8", "hostbits"],
    ["2001:db8::1/32", "hostbits"],
    ["203.0.113.010", "syntax"],
    ["203.0.113.256", "syntax"],
    ["10.0.0.0/33", "syntax"],
    ["10.0.0.0/08", "syntax"],
    ["1::2::3", "syntax"],
    ["fe80::1%eth0", "zone"],
    ["::ffff:192.0.2.1", "mapped"],
    ["10.0.0.0/8/1", "syntax"],
    ["example.test", "syntax"],
    ["1".repeat(65), "long"],
  ];
  for (const [s, want] of cases) assert.equal(cidrProblem(s), want, s);
});

test("entry size and containment", async () => {
  const { entrySize, entryContains } = await import("./cidr.ts");
  assert.equal(entrySize("192.0.2.0/24"), (256).toLocaleString());
  assert.equal(entrySize("192.0.2.1"), "1");
  assert.equal(entrySize("2001:db8::/32"), "2^96");
  assert.equal(entrySize("bad"), null);
  assert.equal(entryContains("198.51.100.0/24", "198.51.100.23"), true);
  assert.equal(entryContains("198.51.100.0/24", "203.0.113.1"), false);
  assert.equal(entryContains("0.0.0.0/0", "203.0.113.9"), true);
  assert.equal(entryContains("::/0", "203.0.113.9"), false);
  assert.equal(entryContains("2001:db8::/32", "2001:db8::1"), true);
});
