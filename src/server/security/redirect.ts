import "server-only";

export const DEFAULT_REDIRECT_PATH = "/en/app";

const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const DUMMY_ORIGIN = "https://sentineldesk.invalid";

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isSafeDecodedPath(pathSegment: string): boolean {
  let current = pathSegment;
  for (let round = 0; round < 3; round++) {
    if (
      hasControlChar(current) ||
      current.includes("\\") ||
      !current.startsWith("/") ||
      current.startsWith("//") ||
      current.startsWith("/@") ||
      SCHEME_PREFIX_RE.test(current) ||
      SCHEME_PREFIX_RE.test(current.slice(1))
    ) {
      return false;
    }
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
    } catch {
      return false;
    }
  }
  return (
    !hasControlChar(current) &&
    !current.includes("\\") &&
    current.startsWith("/") &&
    !current.startsWith("//") &&
    !current.startsWith("/@")
  );
}

function trySanitizeSingle(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") {
    return null;
  }
  if (raw.length > 2048 || hasControlChar(raw) || raw.includes("\\")) {
    return null;
  }

  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/@") ||
    SCHEME_PREFIX_RE.test(trimmed)
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, DUMMY_ORIGIN);
  } catch {
    return null;
  }

  if (
    parsed.origin !== DUMMY_ORIGIN ||
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    return null;
  }

  if (!isSafeDecodedPath(parsed.pathname)) {
    return null;
  }

  const normalized = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  if (hasControlChar(normalized) || normalized.includes("\\")) {
    return null;
  }

  return normalized;
}

export function sanitizeRedirectPath(
  raw: string | null | undefined,
  fallback: string = DEFAULT_REDIRECT_PATH,
): string {
  const sanitized = trySanitizeSingle(raw);
  if (sanitized !== null) {
    return sanitized;
  }
  return trySanitizeSingle(fallback) ?? DEFAULT_REDIRECT_PATH;
}
