// Re-authentication (docs/design/ui-accounts.md section 6e): an operation that wants a fresh
// proof answers 403 with Mxwaf-Reauth and does nothing. "required" takes the password or a
// code; "second-factor" (the second factor's own settings) takes only a code or a recovery
// code. The console asks once and sends the same request again. Requests that meet the answer
// at the same time share one prompt.

export const REAUTH_HEADER = "Mxwaf-Reauth";

export type ReauthKind = "required" | "second-factor";

// Resolves true once proven, false when the person gives up.
export type ReauthPrompt = (kind: ReauthKind) => Promise<boolean>;

let prompt: ReauthPrompt | null = null;
let asking: { kind: ReauthKind; proven: Promise<boolean> } | null = null;

export function setReauthPrompt(p: ReauthPrompt | null): void {
  prompt = p;
}

export function reauthKind(res: Response): ReauthKind | null {
  if (res.status !== 403) return null;
  const v = (res.headers.get(REAUTH_HEADER) ?? "").trim().toLowerCase();
  return v === "required" || v === "second-factor" ? v : null;
}

export function needsReauth(res: Response): boolean {
  return reauthKind(res) !== null;
}

// A second-factor proof also answers "required"; a password does not answer "second-factor",
// so that one waits for the current prompt and then asks its own.
async function ask(p: ReauthPrompt, kind: ReauthKind): Promise<boolean> {
  if (asking && (asking.kind === kind || asking.kind === "second-factor")) return asking.proven;
  if (asking) await asking.proven.catch(() => false);
  const proven = p(kind).finally(() => {
    if (asking?.proven === proven) asking = null;
  });
  asking = { kind, proven };
  return proven;
}

// Sends; on a request for re-authentication asks and sends again, once. Without a prompt, or
// when it is turned down, the 403 goes back to the caller as it came.
export async function withReauth(send: () => Promise<Response>): Promise<Response> {
  const res = await send();
  const kind = reauthKind(res);
  if (kind === null || prompt === null) return res;
  let proven = false;
  try {
    proven = await ask(prompt, kind);
  } catch {
    proven = false;
  }
  return proven ? send() : res;
}
