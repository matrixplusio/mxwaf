import assert from "node:assert/strict";
import { test } from "node:test";
import { currentSession, signIn } from "./session.ts";

async function withFetch(res: () => Response, f: () => Promise<void>) {
  const real = globalThis.fetch;
  globalThis.fetch = (async () => res()) as unknown as typeof fetch;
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
