import assert from "node:assert/strict";
import { test } from "node:test";
import type { AccessLogEntry } from "../../api/types.ts";
import { buildQuery, curlOf, emptyForm, exportName, rawRequest, shq, statusTone } from "./query.ts";

const t = (zh: string) => zh;
const NOW = Date.UTC(2026, 0, 1, 12);

test("an empty form asks for the range and the limit only", () => {
  const { query, problems } = buildQuery(emptyForm(), t, NOW);
  assert.deepEqual(problems, []);
  assert.deepEqual(query, { since: "2026-01-01T11:00:00.000Z", until: "2026-01-01T12:00:00.000Z", limit: 100 });
});

test("fields are checked as the API checks them", () => {
  const ok = buildQuery({ ...emptyForm(), requestId: " abc-1 ", host: "Shop.Example.test:443", path: "/api/", status: "5XX", client: "203.0.113.0/24", method: "post" }, t, NOW);
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.query.requestId, "abc-1");
  assert.equal(ok.query.host, "shop.example.test:443");
  assert.equal(ok.query.status, "5xx");
  assert.equal(ok.query.method, "POST");
  const bad = buildQuery({ ...emptyForm(), requestId: "a_b", host: "a b", path: "api", status: "600", client: "x", method: "GE T" }, t, NOW);
  assert.equal(bad.problems.length, 6);
  assert.equal(buildQuery({ ...emptyForm(), path: "/a?b=1" }, t, NOW).problems.length, 1);
  assert.equal(buildQuery({ ...emptyForm(), path: "/a\u0000" }, t, NOW).problems.length, 1);
});

test("status tones", () => {
  assert.equal(statusTone(0), "bad");
  assert.equal(statusTone(503), "bad");
  assert.equal(statusTone(404), "warn");
  assert.equal(statusTone(200), "good");
});

const ENTRY: AccessLogEntry = {
  time: "2026-01-01T12:00:00Z", gateway: "main", status: 200, bytesIn: 0, bytesOut: 10, durationMs: 3,
  method: "POST", host: "shop.example.test", path: "/api/cart", query: "id=1&token=***", protocol: "HTTP/1.1", scheme: "https",
  userAgent: "x'y",
  headers: { "x-note": { value: "a\nb", length: 3 }, authorization: { length: 151, redacted: true } },
};

test("the raw request has the line, the host and the kept headers, a length-only one marked", () => {
  assert.equal(rawRequest(ENTRY, t), [
    "POST /api/cart?id=1&token=*** HTTP/1.1",
    "host: shop.example.test",
    "user-agent: x'y",
    "authorization: <未记录，151 字节>",
    "x-note: a\\x0ab",
  ].join("\n"));
});

test("curl quotes every value and leaves out headers kept only by length", () => {
  assert.equal(curlOf(ENTRY), `curl -X 'POST' -H 'user-agent: x'\\''y' -H $'x-note: a\\x0ab' 'https://shop.example.test/api/cart?id=1&token=***'`);
  assert.equal(curlOf({ ...ENTRY, host: undefined }), null);
  assert.equal(curlOf({ ...ENTRY, method: "GET", headers: {}, userAgent: undefined, query: undefined, scheme: "http" }), "curl 'http://shop.example.test/api/cart'");
});

test("shell quoting cannot be closed from inside", () => {
  assert.equal(shq("a'; rm -rf /; '"), `'a'\\''; rm -rf /; '\\'''`);
  assert.equal(shq("x\\'\u0007"), `$'x\\\\\\'\\x07'`);
});

test("the export file is named by format and time", () => {
  assert.equal(exportName("csv", new Date(Date.UTC(2026, 0, 2, 3, 4, 5))), "access-log-20260102-030405.csv.gz");
});
