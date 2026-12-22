// What the management API takes as a request ID to look events up by.
export const REQUEST_ID = /^[0-9A-Za-z-]{1,64}$/;

export function isRequestId(v: string): boolean {
  return REQUEST_ID.test(v);
}

// How far back a request ID is looked for: the API allows 31 days at most.
export const RID_DAYS = [7, 31] as const;

export function ridSince(days: number, now = Date.now()): string {
  return new Date(now - days * 86_400_000).toISOString();
}
