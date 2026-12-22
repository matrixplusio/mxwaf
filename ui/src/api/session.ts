import { ApiError, weakFields } from "./backend.ts";
import { withReauth } from "./reauth.ts";

// The session lives in an HttpOnly cookie the page cannot read; what the page holds is the
// CSRF token its unsafe requests carry (docs/design/ui-accounts.md).

export interface Account {
  name: string;
  role: "admin" | "viewer";
  allNamespaces: boolean;
  namespaces: string[];
  mustChangePassword: boolean;
  // Two-step verification: on for this account; required for all and not yet set up (the
  // session may then only set it up). Absent from a control plane before it.
  totpEnabled?: boolean;
  mustEnrollTOTP?: boolean;
}

export interface TwoStepState {
  available: boolean;
  reason?: string;
  // Recovery codes left, with two-step verification on; absent otherwise and before 6e.
  recoveryCodesLeft?: number;
}

// One of the account's own sessions (section 6e). The id is derived, not the cookie.
export interface OwnSession {
  id: string;
  created: string;
  lastSeen?: string;
  expires: string;
  source?: string;
  userAgent?: string;
  current: boolean;
}

export interface Session {
  account: Account;
  csrfToken: string;
  // The shortest new password now (the sign-in rules); 12 before they were configurable.
  minPasswordLength?: number;
  // The pattern rules are off; absent is false.
  allowWeakPasswords?: boolean;
  // Kinds of character a new password must have, 0–4; absent is 0.
  passwordCharClasses?: number;
  twoStep?: TwoStepState;
}

// The 202 of a sign-in whose account uses two-step verification: no session yet.
export interface SecondStep {
  token: string;
  expires: string;
  methods: ("totp" | "recovery")[];
}

export interface TOTPEnrollment {
  secret: string;
  uri: string;
  expires: string;
}

export const CSRF_HEADER = "X-MXWAF-CSRF";

async function send(method: string, path: string, body?: unknown, csrf?: string): Promise<Response> {
  try {
    return await withReauth(() =>
        fetch(`/api/v1${path}`, {
      method,
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(csrf ? { [CSRF_HEADER]: csrf } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    }),
      );
  } catch {
    throw new ApiError(0, "network error");
  }
}

// Retry-After in seconds; the HTTP-date form and anything odd are dropped.
export function retryAfterOf(header: string | null): number | undefined {
  if (header === null || !/^\d{1,9}$/.test(header.trim())) return undefined;
  return Number(header.trim());
}

// The problem type is kept: a refused password change says which of wrong password, locked
// account or stale page it was only through it.
export async function problem(res: Response): Promise<ApiError> {
  const retryAfter = retryAfterOf(res.headers.get("Retry-After"));
  try {
    const p = (await res.json()) as { type?: unknown; title?: string; detail?: string; reason?: unknown; minLength?: unknown };
    const type = typeof p.type === "string" && p.type !== "about:blank" ? p.type : undefined;
    return new ApiError(res.status, p.detail ?? p.title ?? `HTTP ${res.status}`, [], undefined, { retryAfter, type, ...weakFields(p) });
  } catch {
    return new ApiError(res.status, `HTTP ${res.status}`, [], undefined, { retryAfter });
  }
}

async function session(res: Response): Promise<Session> {
  if (!res.ok) throw await problem(res);
  let body: Session;
  try {
    body = (await res.json()) as Session;
  } catch {
    throw new ApiError(0, "the response is not from the management API");
  }
  if (!body || typeof body.account !== "object") throw new ApiError(0, "the response is not from the management API");
  return body;
}

// currentSession is null when there is none: the API answers {"account": null}, not 401, so that
// the sign-in page's question is not logged as a failure.
export async function currentSession(): Promise<Session | null> {
  const res = await send("GET", "/session");
  if (!res.ok) throw await problem(res);
  let body: { account?: unknown; csrfToken?: unknown };
  try {
    body = (await res.json()) as typeof body;
  } catch {
    throw new ApiError(0, "the response is not from the management API");
  }
  if (body.account === null) return null;
  if (!body.account || typeof body.account !== "object" || typeof body.csrfToken !== "string") {
    throw new ApiError(0, "the response is not from the management API");
  }
  return body as unknown as Session;
}

// After failures the server asks for a solved proof-of-work challenge before it looks at the
// password: 428, type challenge-required (docs/design/ui-accounts.md). solve finds the nonce;
// onChallenge tells the page it is working on one.
export type Solver = (challenge: string, difficulty: number) => Promise<string>;

export interface Challenger {
  solve: Solver;
  onChallenge?: () => void;
}

// A wrong or stale answer gets a new challenge; past this many rounds the server is not
// answering as it should, and the page stops rather than spinning.
const CHALLENGE_ROUNDS = 3;

async function withChallenge(post: (answer: object) => Promise<Response>, challenger?: Challenger): Promise<Session> {
  const r = await challenged(post, challenger);
  return session(r);
}

// challenged sends until the answer is not a challenge, and returns that answer.
async function challenged(post: (answer: object) => Promise<Response>, challenger?: Challenger): Promise<Response> {
  let answer = {};
  for (let round = 0; ; round++) {
    const res = await post(answer);
    if (res.status !== 428) return res;
    let asked: { type?: unknown; challenge?: unknown; difficulty?: unknown };
    try {
      asked = (await res.json()) as typeof asked;
    } catch {
      throw new ApiError(0, "the response is not from the management API");
    }
    if (asked.type !== "challenge-required" || typeof asked.challenge !== "string" || typeof asked.difficulty !== "number") {
      throw new ApiError(0, "the response is not from the management API");
    }
    if (!challenger || round >= CHALLENGE_ROUNDS) throw new ApiError(428, "the challenge was not accepted");
    challenger.onChallenge?.();
    const nonce = await challenger.solve(asked.challenge, asked.difficulty);
    answer = { challenge: asked.challenge, nonce };
  }
}

// signIn gives the session, or the second step due when the account uses two-step verification.
export async function signIn(name: string, password: string, challenger?: Challenger): Promise<Session | { secondStep: SecondStep }> {
  const res = await challenged((answer) => send("POST", "/session", { name, password, ...answer }), challenger);
  if (res.status !== 202) return session(res);
  let body: { secondStep?: Partial<SecondStep> };
  try {
    body = (await res.json()) as typeof body;
  } catch {
    throw new ApiError(0, "the response is not from the management API");
  }
  const st = body.secondStep;
  if (!st || typeof st.token !== "string" || typeof st.expires !== "string" || !Array.isArray(st.methods)) {
    throw new ApiError(0, "the response is not from the management API");
  }
  return { secondStep: st as SecondStep };
}

// The second step: exactly one of a code and a recovery code. Any answer but 200 spends the
// token, and the sign-in starts again from the password.
export async function signInSecondStep(token: string, proof: { code: string } | { recoveryCode: string }): Promise<Session> {
  return session(await send("POST", "/session/second-step", { token, ...proof }));
}

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) throw await problem(res);
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(0, "the response is not from the management API");
  }
}

// beginTOTP needs the account's current password: a session cookie alone must not turn the
// second step on. A wrong one is 403 and counts toward the lock.
export async function beginTOTP(csrf: string, password: string): Promise<TOTPEnrollment> {
  const e = await json<TOTPEnrollment>(await send("POST", "/session/totp/enrollment", { password }, csrf));
  if (typeof e.secret !== "string" || typeof e.uri !== "string" || !e.uri.startsWith("otpauth://")) throw new ApiError(0, "the response is not from the management API");
  return e;
}

// confirmTOTP turns it on; the other sessions end and this one is replaced (a new CSRF token).
export async function confirmTOTP(csrf: string, code: string): Promise<{ recoveryCodes: string[]; session: Session }> {
  const r = await json<{ recoveryCodes?: unknown; session?: Session }>(await send("POST", "/session/totp/enrollment/confirm", { code }, csrf));
  if (!Array.isArray(r.recoveryCodes) || !r.session || typeof r.session.csrfToken !== "string") throw new ApiError(0, "the response is not from the management API");
  return { recoveryCodes: r.recoveryCodes.map(String), session: r.session };
}

export async function disableTOTP(csrf: string, proof: { code: string } | { password: string }): Promise<void> {
  const res = await send("POST", "/session/totp/disable", proof, csrf);
  if (!res.ok) throw await problem(res);
}

export async function changePassword(csrf: string, current: string, next: string, challenger?: Challenger): Promise<Session> {
  return withChallenge((answer) => send("PUT", "/session/password", { current, new: next, ...answer }, csrf), challenger);
}

export async function signOut(csrf: string): Promise<void> {
  const res = await send("DELETE", "/session", undefined, csrf);
  if (!res.ok && res.status !== 401) throw await problem(res);
}

// A fresh proof for the operations that ask for one: the password, or with two-step
// verification on a code or a recovery code (spent once used). The second factor's own
// settings take only the latter two. 204 when right; 403 counts as a failure.
// Limited like sign-in: after failures from the source it asks for a solved challenge (428).
export async function reauthenticate(csrf: string, proof: { password: string } | { code: string } | { recoveryCode: string }, challenger?: Challenger): Promise<void> {
  const res = await challenged((answer) => send("POST", "/session/reauth", { ...proof, ...answer }, csrf), challenger);
  if (!res.ok) throw await problem(res);
}

const SESSION_ID = /^[0-9a-f]{16}$/;

export async function ownSessions(): Promise<OwnSession[]> {
  const r = await json<{ items?: unknown }>(await send("GET", "/session/sessions"));
  if (!Array.isArray(r.items)) throw new ApiError(0, "the response is not from the management API");
  return (r.items as OwnSession[]).filter((x) => x && typeof x.id === "string" && SESSION_ID.test(x.id));
}

export async function endOwnSession(csrf: string, id: string): Promise<void> {
  if (!SESSION_ID.test(id)) throw new ApiError(0, "not a session id");
  const res = await send("DELETE", `/session/sessions/${id}`, undefined, csrf);
  if (!res.ok) throw await problem(res);
}

export async function endOtherSessions(csrf: string): Promise<number> {
  const r = await json<{ ended?: unknown }>(await send("POST", "/session/sessions/end-others", undefined, csrf));
  return typeof r.ended === "number" ? r.ended : 0;
}

// Ten new recovery codes; the old ones stop working. Shown once.
export async function newRecoveryCodes(csrf: string): Promise<string[]> {
  const r = await json<{ recoveryCodes?: unknown }>(await send("POST", "/session/totp/recovery-codes", undefined, csrf));
  if (!Array.isArray(r.recoveryCodes)) throw new ApiError(0, "the response is not from the management API");
  return r.recoveryCodes.map(String);
}

// A new authenticator: a new secret now, swapped in only when a code from it is confirmed.
export async function beginRebind(csrf: string): Promise<TOTPEnrollment> {
  const e = await json<TOTPEnrollment>(await send("POST", "/session/totp/rebind", undefined, csrf));
  if (typeof e.secret !== "string" || typeof e.uri !== "string" || !e.uri.startsWith("otpauth://")) throw new ApiError(0, "the response is not from the management API");
  return e;
}

// The swap ends the other sessions and renews this one; the page reloads to take it up.
export async function confirmRebind(csrf: string, code: string): Promise<void> {
  const res = await send("POST", "/session/totp/rebind/confirm", { code }, csrf);
  if (!res.ok) throw await problem(res);
}
