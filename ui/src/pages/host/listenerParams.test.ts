import assert from "node:assert/strict";
import { test } from "node:test";
import { EMPTY_FORM, TEMPLATES, durationSeconds, formOf, paramProblems, settingsOf, templateOf } from "./listenerParams.ts";

const zh = (z: string) => z;

test("durations are written the Gateway API way", () => {
  assert.equal(durationSeconds("10s"), 10);
  assert.equal(durationSeconds("5m"), 300);
  assert.equal(durationSeconds("1h30m"), 5400);
  assert.equal(durationSeconds("1500ms"), 1.5);
  for (const bad of ["", "10", "1.5s", "10 s", "1d", "-5s", "1h1m1s1ms1h", "123456s"]) assert.equal(durationSeconds(bad), null, bad);
});

test("out of range or badly written values are named", () => {
  assert.deepEqual(paramProblems(EMPTY_FORM, zh), []);
  assert.deepEqual(paramProblems({ ...EMPTY_FORM, streamIdleTimeout: "1h" }, zh), []);
  assert.deepEqual(paramProblems({ ...EMPTY_FORM, streamIdleTimeout: "2h" }, zh), ["请求空闲超时：范围 1 秒–1 小时"]);
  assert.deepEqual(paramProblems({ ...EMPTY_FORM, connectTimeout: "5" }, zh), ["连接后端超时：写法如 10s、5m、1h、1h30m"]);
  assert.deepEqual(paramProblems({ ...EMPTY_FORM, maxConcurrentStreams: 101 }, zh), ["HTTP/2 并发流：范围 1–100"]);
  assert.deepEqual(paramProblems({ ...EMPTY_FORM, connectionWindowBytes: 1000 }, zh), ["HTTP/2 连接窗口：范围 65536–1048576"]);
});

test("every template is within range", () => {
  for (const x of TEMPLATES) assert.deepEqual(paramProblems(x.form, zh), [], x.key);
});

test("the settings keep what the console does not know and drop what is cleared", () => {
  const old = { connectTimeout: "3s", future: 1, http2: { maxConcurrentStreams: 50, other: true } };
  const f = formOf(old);
  assert.equal(f.connectTimeout, "3s");
  assert.equal(f.maxConcurrentStreams, 50);
  assert.deepEqual(settingsOf(old, EMPTY_FORM), { future: 1, http2: { other: true } });
  assert.equal(settingsOf(undefined, EMPTY_FORM), undefined);
  assert.deepEqual(settingsOf(undefined, TEMPLATES.find((x) => x.key === "strict")!.form), {
    connectTimeout: "3s", idleConnectionTimeout: "30s", requestHeadersTimeout: "5s", streamIdleTimeout: "1m", maxRequestHeaders: 64,
    http2: { connectionWindowBytes: 262144, maxConcurrentStreams: 50 },
  });
});

test("the form names its template until it is changed by hand", () => {
  assert.equal(templateOf(EMPTY_FORM), "default");
  const long = TEMPLATES.find((x) => x.key === "long")!.form;
  assert.equal(templateOf(long), "long");
  assert.equal(templateOf({ ...long, connectTimeout: "4s" }), null);
});
