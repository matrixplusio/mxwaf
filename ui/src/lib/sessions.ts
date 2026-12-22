// A short name for a session's User-Agent: browser and system, enough to tell devices apart.
// The full string stays in the tooltip. Unknown ones show the first 40 characters.
export function browserOf(ua: string | undefined): string | null {
  if (!ua) return null;
  const browser =
    /Edg\//.test(ua) ? "Edge" :
    /OPR\/|Opera/.test(ua) ? "Opera" :
    /Firefox\//.test(ua) ? "Firefox" :
    /Chrome\//.test(ua) ? "Chrome" :
    /Safari\//.test(ua) && /Version\//.test(ua) ? "Safari" :
    /^curl\//.test(ua) ? "curl" :
    null;
  const system =
    /iPhone|iPad/.test(ua) ? "iOS" :
    /Android/.test(ua) ? "Android" :
    /Mac OS X|Macintosh/.test(ua) ? "macOS" :
    /Windows/.test(ua) ? "Windows" :
    /Linux/.test(ua) ? "Linux" :
    null;
  if (browser) return system ? `${browser} · ${system}` : browser;
  return ua.length > 40 ? `${ua.slice(0, 40)}…` : ua;
}
