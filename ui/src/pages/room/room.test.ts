import assert from "node:assert/strict";
import { test } from "node:test";
import type { Route } from "../../api/types.ts";
import { choiceOf, durationSeconds, nextRoom, roomOf, roomProblems } from "./room.ts";

const t = (_zh: string, en: string) => en;

test("durationSeconds reads Go durations and refuses the rest", () => {
  assert.equal(durationSeconds("5m0s"), 300);
  assert.equal(durationSeconds("1h0m0s"), 3600);
  assert.equal(durationSeconds("90s"), 90);
  assert.equal(durationSeconds("0"), 0);
  assert.equal(durationSeconds("5 minutes"), null);
  assert.equal(durationSeconds(""), null);
  assert.equal(durationSeconds("-5m"), null);
});

test("roomProblems bounds users and idle minutes only when on", () => {
  assert.deepEqual(roomProblems("off", undefined, undefined, t), []);
  assert.deepEqual(roomProblems("on", 1, undefined, t), []);
  assert.deepEqual(roomProblems("on", 1_000_000, 60, t), []);
  assert.equal(roomProblems("on", 0, undefined, t).length, 1);
  assert.equal(roomProblems("on", 1_000_001, undefined, t).length, 1);
  assert.equal(roomProblems("on", 1.5, undefined, t).length, 1);
  assert.equal(roomProblems("on", undefined, undefined, t).length, 1);
  assert.equal(roomProblems("on", 10, 0, t).length, 1);
  assert.equal(roomProblems("on", 10, 61, t).length, 1);
});

test("nextRoom writes 0 for off and leaves inherit out", () => {
  assert.equal(nextRoom("inherit", 10, 5), undefined);
  assert.deepEqual(nextRoom("off", 10, 5), { activeUsers: 0 });
  assert.deepEqual(nextRoom("on", 10, undefined), { activeUsers: 10 });
  assert.deepEqual(nextRoom("on", 10, 15), { activeUsers: 10, idleTimeout: "15m" });
  assert.equal(choiceOf(undefined), "inherit");
  assert.equal(choiceOf({ activeUsers: 0 }), "off");
  assert.equal(choiceOf({ activeUsers: 3 }), "on");
});

function route(rooms: ({ activeUsers: number; idleTimeout: string; perProxy?: number } | undefined)[], served = true): Route {
  return {
    metadata: { namespace: "ns", name: "web" },
    attachments: rooms.map((w) => ({ served, rules: [{ waf: { mode: "Block", ...(w ? { waitingRoom: w } : {}) }, origins: (w ? { waitingRoom: "WAFPolicy ns/web-waf" } : {}) as Record<string, string> }] })),
  };
}

test("roomOf tells unknown, off, on and mixed apart", () => {
  assert.equal(roomOf(undefined).state, "unknown");
  assert.equal(roomOf(route([{ activeUsers: 10, idleTimeout: "5m0s" }], false)).state, "unknown");
  assert.equal(roomOf(route([undefined])).state, "off");
  const on = roomOf(route([{ activeUsers: 10, idleTimeout: "5m0s", perProxy: 5 }, { activeUsers: 10, idleTimeout: "5m0s", perProxy: 4 }]));
  assert.equal(on.state, "on");
  assert.equal(on.activeUsers, 10);
  assert.equal(on.idleSeconds, 300);
  assert.deepEqual(on.perProxy, [5, 4]);
  assert.equal(on.mixed, false);
  assert.equal(on.origin, "WAFPolicy ns/web-waf");
  assert.equal(roomOf(route([{ activeUsers: 10, idleTimeout: "5m0s" }, undefined])).mixed, true);
});
