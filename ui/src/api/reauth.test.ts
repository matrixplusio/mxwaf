import assert from "node:assert/strict";
import { test } from "node:test";
import { needsReauth, reauthKind, setReauthPrompt, withReauth, type ReauthKind } from "./reauth.ts";

const answer = (status: number, reauth?: string) => new Response(null, { status, headers: reauth === undefined ? {} : { "Mxwaf-Reauth": reauth } });

test("only a 403 that asks for it means re-authentication", () => {
  assert.ok(needsReauth(answer(403, "required")));
  assert.ok(needsReauth(answer(403, " Required ")));
  assert.ok(!needsReauth(answer(403)));
  assert.ok(!needsReauth(answer(401, "required")));
  assert.ok(!needsReauth(answer(200, "required")));
});

test("asked once, then the same request goes again", async () => {
  let asked = 0;
  setReauthPrompt(async () => (asked++, true));
  let sent = 0;
  const res = await withReauth(async () => (sent++ === 0 ? answer(403, "required") : answer(204)));
  assert.equal(res.status, 204);
  assert.equal(sent, 2);
  assert.equal(asked, 1);
  setReauthPrompt(null);
});

test("turned down or no prompt: the 403 comes back, nothing sent again", async () => {
  let sent = 0;
  setReauthPrompt(async () => false);
  assert.equal((await withReauth(async () => (sent++, answer(403, "required")))).status, 403);
  assert.equal(sent, 1);
  setReauthPrompt(null);
  assert.equal((await withReauth(async () => (sent++, answer(403, "required")))).status, 403);
  assert.equal(sent, 2);
});

test("a second request for proof after proving is not asked again", async () => {
  let asked = 0;
  setReauthPrompt(async () => (asked++, true));
  let sent = 0;
  const res = await withReauth(async () => (sent++, answer(403, "required")));
  assert.equal(res.status, 403);
  assert.equal(sent, 2);
  assert.equal(asked, 1);
  setReauthPrompt(null);
});

test("requests at the same time share one prompt", async () => {
  let asked = 0;
  let release: (b: boolean) => void = () => {};
  setReauthPrompt(() => (asked++, new Promise<boolean>((r) => (release = r))));
  const tries: number[] = [0, 0];
  const go = (i: number) => withReauth(async () => ((tries[i] = (tries[i] ?? 0) + 1) === 1 ? answer(403, "required") : answer(200)));
  const both = Promise.all([go(0), go(1)]);
  await new Promise((r) => setTimeout(r, 0));
  release(true);
  const [a, b] = await both;
  assert.equal(a.status, 200);
  assert.equal(b.status, 200);
  assert.equal(asked, 1);
  setReauthPrompt(null);
});

test("the second factor's kind is told apart, and asked for as such", async () => {
  assert.equal(reauthKind(answer(403, "second-factor")), "second-factor");
  assert.equal(reauthKind(answer(403, "required")), "required");
  assert.equal(reauthKind(answer(403, "other")), null);
  const kinds: ReauthKind[] = [];
  setReauthPrompt(async (k) => (kinds.push(k), true));
  let sent = 0;
  await withReauth(async () => (sent++ === 0 ? answer(403, "second-factor") : answer(200)));
  assert.deepEqual(kinds, ["second-factor"]);
  setReauthPrompt(null);
});
