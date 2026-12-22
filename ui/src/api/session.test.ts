import assert from "node:assert/strict";
import { test } from "node:test";
import { beginTOTP, confirmTOTP, currentSession, problem, reauthenticate, retryAfterOf, signIn, signInSecondStep } from "./session.ts";
import { passwordProblem } from "../lib/password.ts";

async function withFetch(res: (url?: unknown, init?: RequestInit) => Response, f: () => Promise<void>) {
  const real = globalThis.fetch;
  globalThis.fetch = (async (u: unknown, init?: RequestInit) => res(u, init)) as unknown as typeof fetch;
  try {
    await f();
  } finally {
    globalThis.fetch = real;
  }
}

test("no session reads as null, from a 200 with no account", async () => {
  await withFetch(
    () => new Response(JSON.stringify({ account: null })),
    async () => assert.equal(await currentSession(), null),
  );
});

test("a session reads as itself", async () => {
  const s = { account: { name: "a", role: "viewer", allNamespaces: true, namespaces: [], mustChangePassword: false }, csrfToken: "c" };
  await withFetch(
    () => new Response(JSON.stringify(s)),
    async () => assert.deepEqual(await currentSession(), s),
  );
});

test("anything else is an error, not a missing session", async () => {
  await withFetch(
    () => new Response("<html>", { status: 200 }),
    async () => assert.rejects(currentSession()),
  );
  await withFetch(
    () => new Response(JSON.stringify({ title: "Service Unavailable" }), { status: 503 }),
    async () => assert.rejects(currentSession(), (e: { status?: number }) => e.status === 503),
  );
  await withFetch(
    () => new Response(JSON.stringify({ account: { name: "a" } })),
    async () => assert.rejects(currentSession()),
  );
});

test("a challenge is solved and the sign-in sent again with the answer", async () => {
  const s = { account: { name: "a", role: "viewer", allNamespaces: true, namespaces: [], mustChangePassword: false }, csrfToken: "c" };
  const bodies: unknown[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (_: unknown, init: { body?: string }) => {
    bodies.push(JSON.parse(init.body ?? "{}"));
    return bodies.length === 1
      ? new Response(JSON.stringify({ type: "challenge-required", challenge: "c1.k.p.m", difficulty: 16 }), { status: 428 })
      : new Response(JSON.stringify(s));
  }) as unknown as typeof fetch;
  try {
    let told = 0;
    const got = await signIn("a", "pw", { solve: async (c, d) => `${c}-${d}`, onChallenge: () => told++ });
    assert.deepEqual(got, s);
    assert.equal(told, 1);
    assert.deepEqual(bodies[1], { name: "a", password: "pw", challenge: "c1.k.p.m", nonce: "c1.k.p.m-16" });
  } finally {
    globalThis.fetch = real;
  }
});

test("a server that keeps asking is given up on", async () => {
  await withFetch(
    () => new Response(JSON.stringify({ type: "challenge-required", challenge: "c", difficulty: 16 }), { status: 428 }),
    async () => assert.rejects(signIn("a", "pw", { solve: async () => "n" }), (e: { status?: number }) => e.status === 428),
  );
  await withFetch(
    () => new Response(JSON.stringify({ type: "challenge-required", challenge: "c", difficulty: 16 }), { status: 428 }),
    async () => assert.rejects(signIn("a", "pw"), (e: { status?: number }) => e.status === 428),
  );
});

test("the worker is the visitors' challenge worker", async () => {
  const { readFile } = await import("node:fs/promises");
  const here = new URL("../login-pow.worker.js", import.meta.url);
  const there = new URL("../../../controlplane/challenge/page/worker.js", import.meta.url);
  assert.equal(await readFile(here, "utf8"), await readFile(there, "utf8"));
});

test("a 202 is the second step, not a session", async () => {
  const st = { token: "t1", expires: "2026-12-20T00:05:00Z", methods: ["totp", "recovery"] };
  await withFetch(
    () => new Response(JSON.stringify({ secondStep: st }), { status: 202 }),
    async () => assert.deepEqual(await signIn("a", "pw"), { secondStep: st }),
  );
  for (const bad of [{}, { secondStep: { token: 1, expires: "x", methods: [] } }, { secondStep: { token: "t", expires: "x" } }]) {
    await withFetch(
      () => new Response(JSON.stringify(bad), { status: 202 }),
      async () => assert.rejects(signIn("a", "pw"), (e: { status?: number }) => e.status === 0),
    );
  }
});

test("the second step sends the token with one proof", async () => {
  const s = { account: { name: "a", role: "admin", allNamespaces: true, namespaces: [], mustChangePassword: false }, csrfToken: "c" };
  const real = globalThis.fetch;
  const sent: { url: string; body: unknown }[] = [];
  globalThis.fetch = (async (url: string, init: { body?: string }) => {
    sent.push({ url: String(url), body: JSON.parse(init.body ?? "{}") });
    return new Response(JSON.stringify(s));
  }) as unknown as typeof fetch;
  try {
    assert.deepEqual(await signInSecondStep("t1", { code: "123456" }), s);
    await signInSecondStep("t1", { recoveryCode: "abcd-efgh" });
    assert.ok(sent[0]?.url.endsWith("/session/second-step"));
    assert.deepEqual(sent[0]?.body, { token: "t1", code: "123456" });
    assert.deepEqual(sent[1]?.body, { token: "t1", recoveryCode: "abcd-efgh" });
  } finally {
    globalThis.fetch = real;
  }
  await withFetch(
    () => new Response(JSON.stringify({ title: "wrong" }), { status: 401 }),
    async () => assert.rejects(signInSecondStep("t1", { code: "000000" }), (e: { status?: number }) => e.status === 401),
  );
});

test("enrollment answers are checked before use", async () => {
  await withFetch(
    () => new Response(JSON.stringify({ secret: "JBSW", uri: "otpauth://totp/MXWAF:a?secret=JBSW", expires: "x" })),
    async () => assert.equal((await beginTOTP("c", "pw")).secret, "JBSW"),
  );
  // Only an otpauth URI is drawn as a code: anything else could send the phone somewhere.
  await withFetch(
    () => new Response(JSON.stringify({ secret: "JBSW", uri: "https://example.test/", expires: "x" })),
    async () => assert.rejects(beginTOTP("c", "pw"), (e: { status?: number }) => e.status === 0),
  );
  await withFetch(
    () => new Response(JSON.stringify({ recoveryCodes: ["a", "b"] })),
    async () => assert.rejects(confirmTOTP("c", "123456"), (e: { status?: number }) => e.status === 0),
  );
});

test("enrollment sends the password; pauses carry Retry-After", async () => {
  let body: unknown;
  await withFetch(
    (_u, init) => {
      body = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ secret: "JBSW", uri: "otpauth://totp/MXWAF:a?secret=JBSW", expires: "x" }));
    },
    async () => void (await beginTOTP("c", "hunter2-long")),
  );
  assert.deepEqual(body, { password: "hunter2-long" });
  await withFetch(
    () => new Response(JSON.stringify({ title: "paused" }), { status: 429, headers: { "Retry-After": "540" } }),
    async () => assert.rejects(signInSecondStep("t1", { code: "000000" }), (e: { status?: number; retryAfter?: number }) => e.status === 429 && e.retryAfter === 540),
  );
});

test("Retry-After is read as whole seconds only", () => {
  assert.equal(retryAfterOf("120"), 120);
  assert.equal(retryAfterOf(" 5 "), 5);
  assert.equal(retryAfterOf(null), undefined);
  assert.equal(retryAfterOf("Wed, 21 Oct 2026 07:28:00 GMT"), undefined);
  assert.equal(retryAfterOf("-1"), undefined);
});

test("a re-authentication asked for a challenge is sent again with the answer", async () => {
  const bodies: unknown[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (_: unknown, init: { body?: string }) => {
    bodies.push(JSON.parse(init.body ?? "{}"));
    return bodies.length === 1
      ? new Response(JSON.stringify({ type: "challenge-required", challenge: "c2", difficulty: 12 }), { status: 428 })
      : new Response(null, { status: 204 });
  }) as unknown as typeof fetch;
  try {
    await reauthenticate("csrf", { password: "pw" }, { solve: async (c, d) => `${c}-${d}` });
    assert.deepEqual(bodies[1], { password: "pw", challenge: "c2", nonce: "c2-12" });
  } finally {
    globalThis.fetch = real;
  }
});

test("a refused password change keeps its problem type, so the page names the cause", async () => {
  const t = (zh: string) => zh;
  const of = (type: string) => problem(new Response(JSON.stringify({ type, title: "Forbidden", status: 403 }), { status: 403, headers: { "Content-Type": "application/problem+json" } }));
  assert.equal(passwordProblem(await of("urn:mxwaf:problem:wrong-password"), t), "没有改成：当前密码不对。");
  assert.equal(passwordProblem(await of("urn:mxwaf:problem:stale-page"), t), "没有改成：页面已过期，请刷新后重试。");
  assert.equal((await of("about:blank")).type, undefined);
});
