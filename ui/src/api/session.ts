import { ApiError } from "./backend.ts";

// The session lives in an HttpOnly cookie the page cannot read; what the page holds is the
// CSRF token its unsafe requests carry (docs/design/ui-accounts.md).

export interface Account {
  name: string;
  role: "admin" | "viewer";
  allNamespaces: boolean;
  namespaces: string[];
  mustChangePassword: boolean;
}

export interface Session {
  account: Account;
  csrfToken: string;
}

export const CSRF_HEADER = "X-MXWAF-CSRF";

async function send(method: string, path: string, body?: unknown, csrf?: string): Promise<Response> {
  try {
    return await fetch(`/api/v1${path}`, {
      method,
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(csrf ? { [CSRF_HEADER]: csrf } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
  } catch {
    throw new ApiError(0, "network error");
  }
}

async function problem(res: Response): Promise<ApiError> {
  try {
    const p = (await res.json()) as { title?: string; detail?: string };
    return new ApiError(res.status, p.detail ?? p.title ?? `HTTP ${res.status}`);
  } catch {
    return new ApiError(res.status, `HTTP ${res.status}`);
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
  let answer = {};
  for (let round = 0; ; round++) {
    const res = await post(answer);
    if (res.status !== 428) return session(res);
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

export async function signIn(name: string, password: string, challenger?: Challenger): Promise<Session> {
  return withChallenge((answer) => send("POST", "/session", { name, password, ...answer }), challenger);
}

export async function changePassword(csrf: string, current: string, next: string, challenger?: Challenger): Promise<Session> {
  return withChallenge((answer) => send("PUT", "/session/password", { current, new: next, ...answer }, csrf), challenger);
}

export async function signOut(csrf: string): Promise<void> {
  const res = await send("DELETE", "/session", undefined, csrf);
  if (!res.ok && res.status !== 401) throw await problem(res);
}
