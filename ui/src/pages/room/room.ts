import type { Route, WaitingRoomSpec } from "../../api/types.ts";
import { wafRules } from "../apps/model.ts";

type T = (zh: string, en: string) => string;

// Bounds the control plane enforces (controlplane/policy/waitingroom.go); checked here so a
// save is not refused later.
export const MAX_USERS = 1_000_000;
export const MIN_IDLE_MINUTES = 1;
export const MAX_IDLE_MINUTES = 60;
export const DEFAULT_IDLE_MINUTES = 5;

const UNIT: Record<string, number> = { h: 3600, m: 60, s: 1, ms: 1e-3, us: 1e-6, "µs": 1e-6, "μs": 1e-6, ns: 1e-9 };

// Go duration text, both as the API prints it ("5m0s") and as a person writes it with
// kubectl ("90s", "1h"); null for anything else rather than a guess.
export function durationSeconds(text: string): number | null {
  if (text === "0") return 0;
  if (!/^(\d+(\.\d+)?(h|ms|m|s|us|µs|μs|ns))+$/.test(text)) return null;
  let total = 0;
  for (const m of text.matchAll(/(\d+(?:\.\d+)?)(h|ms|m|s|us|µs|μs|ns)/g)) total += Number(m[1]) * (UNIT[m[2] ?? ""] ?? NaN);
  return Number.isFinite(total) ? total : null;
}

export function idleText(seconds: number | null, raw: string, t: T): string {
  if (seconds === null) return raw;
  if (seconds % 60 === 0) return t(`${seconds / 60} 分钟`, `${seconds / 60} min`);
  return t(`${seconds} 秒`, `${seconds} s`);
}

export interface RoomView {
  // unknown: no effective settings were read for a served rule, so on or off is not known.
  state: "unknown" | "off" | "on";
  activeUsers?: number;
  idleSeconds?: number | null;
  idleRaw?: string;
  // One share per gateway the route is served on; the counts differ with replica numbers.
  perProxy: number[];
  // Some rules have a room and others not, or with different numbers.
  mixed: boolean;
  origin?: string;
}

export function roomOf(route: Route | undefined): RoomView {
  const rules = wafRules(route);
  if (rules.length === 0) return { state: "unknown", perProxy: [], mixed: false };
  const rooms = rules.map((r) => r.waf?.waitingRoom);
  const on = rooms.filter((r) => r !== undefined);
  const origin = rules.map((r) => r.origins?.waitingRoom).find((o) => o !== undefined);
  if (on.length === 0) return { state: "off", perProxy: [], mixed: false, origin };
  const first = on[0];
  const keys = new Set(on.map((r) => `${r.activeUsers}/${r.idleTimeout}`));
  return {
    state: "on",
    activeUsers: first?.activeUsers,
    idleSeconds: first ? durationSeconds(first.idleTimeout) : null,
    idleRaw: first?.idleTimeout,
    perProxy: [...new Set(on.map((r) => r.perProxy).filter((n): n is number => n !== undefined))],
    mixed: on.length !== rooms.length || keys.size > 1,
    origin,
  };
}

// Inherit leaves the field out; Off writes 0, which is how a broader layer's room is turned off.
export type Choice = "inherit" | "off" | "on";

export function choiceOf(spec: WaitingRoomSpec | undefined): Choice {
  if (!spec) return "inherit";
  return spec.activeUsers > 0 ? "on" : "off";
}

export function roomProblems(choice: Choice, users: number | undefined, idleMinutes: number | undefined, t: T): string[] {
  if (choice !== "on") return [];
  const out: string[] = [];
  if (users === undefined || !Number.isInteger(users) || users < 1 || users > MAX_USERS) {
    out.push(t(`同时在线人数应为 1 到 ${MAX_USERS.toLocaleString()} 的整数`, `Active users is a whole number from 1 to ${MAX_USERS.toLocaleString()}`));
  }
  if (idleMinutes !== undefined && (!Number.isInteger(idleMinutes) || idleMinutes < MIN_IDLE_MINUTES || idleMinutes > MAX_IDLE_MINUTES)) {
    out.push(t(`空闲超时应为 ${MIN_IDLE_MINUTES} 到 ${MAX_IDLE_MINUTES} 分钟的整数`, `Idle timeout is a whole number of minutes from ${MIN_IDLE_MINUTES} to ${MAX_IDLE_MINUTES}`));
  }
  return out;
}

export function nextRoom(choice: Choice, users: number | undefined, idleMinutes: number | undefined): WaitingRoomSpec | undefined {
  if (choice === "inherit") return undefined;
  if (choice === "off") return { activeUsers: 0 };
  return idleMinutes === undefined ? { activeUsers: users ?? 0 } : { activeUsers: users ?? 0, idleTimeout: `${idleMinutes}m` };
}
