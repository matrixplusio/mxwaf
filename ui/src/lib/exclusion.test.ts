import assert from "node:assert/strict";
import { test } from "node:test";
import type { Signal, WafEvent } from "../api/types.ts";
import { bestSignal, proposeExclusion } from "./policy.ts";

const sig = (id: string, layer: Signal["layer"], location?: string, confidence: Signal["confidence"] = null): Signal =>
  ({ id, layer, location, confidence }) as Signal;
const ev = (cause: string, signals: Signal[], more: Partial<{ signals_left_out: number; shortened: boolean }> = {}): WafEvent =>
  ({ type: "decision", outcome: "blocked", cause, signals, signals_left_out: 0, request_id: "r", ...more }) as unknown as WafEvent;

test("the engine's bare rule ids are excludable, other layers' numbers are not", () => {
  assert.deepEqual(proposeExclusion({ id: "942100", layer: "rules", location: "ARGS:q" }), { kind: "target", rule: 942100, target: "ARGS:q" });
  assert.equal(proposeExclusion({ id: "942100", layer: "context", location: "ARGS:q" }), null);
});

test("a score verdict offers nothing: which hit brought it is a guess", () => {
  assert.equal(bestSignal(ev("rule-949110", [sig("942100", "rules", "ARGS:q")])), undefined);
});

test("a combined verdict offers nothing: its rule signal shows only the last value matched", () => {
  assert.equal(bestSignal(ev("combined-sqli-rule-942100", [sig("942100", "rules", "ARGS:q"), sig("semantic-sqli", "semantic", "ARGS_GET:a", "high")])), undefined);
});

test("semantic findings in the query or body are excluded as ARGS", () => {
  assert.deepEqual(proposeExclusion({ id: "semantic-sqli", layer: "semantic", location: "ARGS_GET:q" }), { kind: "semantic", semantic: "sqli", target: "ARGS:q" });
  assert.deepEqual(proposeExclusion({ id: "semantic-xss", layer: "semantic", location: "ARGS_POST_NAMES:q" }), { kind: "semantic", semantic: "xss", target: "ARGS_NAMES:q" });
  const high = sig("semantic-sqli", "semantic", "ARGS_POST:q", "high");
  assert.equal(bestSignal(ev("semantic-sqli", [high])), high);
});

test("a semantic verdict offers its high finding, not a medium decoy", () => {
  // The high finding sits where one click cannot reach; the decoy is medium.
  const decoy = sig("semantic-sqli", "semantic", "ARGS:q", "medium");
  assert.equal(bestSignal(ev("semantic-sqli", [sig("semantic-sqli", "semantic", "ARGS", "high"), decoy])), undefined);
  assert.equal(bestSignal(ev("semantic-sqli", [decoy])), undefined);
  const high = sig("semantic-sqli", "semantic", "ARGS:q", "high");
  assert.equal(bestSignal(ev("semantic-sqli", [high])), high);
});

test("verdicts from other layers, cut lists and repeats offer nothing", () => {
  const s = sig("semantic-sqli", "semantic", "ARGS:q", "high");
  for (const e of [ev("context-schema", [s]), ev("behavior-rate", [s]), ev("body-malformed", [s]), ev("semantic-incomplete", [s]),
    ev("semantic-sqli", [s], { signals_left_out: 1 }), ev("semantic-sqli", [s], { shortened: true }),
    ev("semantic-sqli", [s, sig("semantic-findings-left-out", "semantic")]),
    ev("combined-sqli-rule-942100", [sig("942100", "rules", "ARGS:q"), sig("942100", "rules", "ARGS:p")])]) {
    assert.equal(bestSignal(e), undefined, e.request_id);
  }
});
