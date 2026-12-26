export type RouteZone = "public" | "auth" | "auth_token" | "private" | "api";

const ZONE_STRICTNESS: Record<RouteZone, number> = {
  public: 0,
  auth: 1,
  auth_token: 2,
  private: 3,
  api: 4,
};

const UNTRUSTED_EXACT_HEADERS = new Set([
  "x-user-id",
  "x-role",
  "x-nonce",
  "x-request-id",
  "x-next-intl-locale",
  "content-security-policy",
]);

const FORWARDED_HOST_HEADERS = new Set([
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
]);

const UNTRUSTED_HEADER_PREFIXES = ["x-middleware-", "x-invoke-", "x-nextjs-"] as const;

const LOCALE_PREFIX_RE = /^\/(?:en|th)(?=\/|$)/i;
const EXPLICIT_PUBLIC_PATHS = new Set(["/", "/credits"]);

export function mostRestrictiveZone(a: RouteZone, b: RouteZone): RouteZone {
  const rankA = ZONE_STRICTNESS[a];
  const rankB = ZONE_STRICTNESS[b];
  return rankA >= rankB ? a : b;
}

export function canonicalizeRoutePath(pathname: string): string | null {
  let current = pathname;
  for (let round = 0; round < 2; round++) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) {
        break;
      }
      current = decoded;
    } catch {
      return null;
    }
  }

  // Fail closed if path is still percent-encoded past 2 rounds
  try {
    if (decodeURIComponent(current) !== current) {
      return null;
    }
  } catch {
    return null;
  }

  // Match next-intl sanitizePathname stripping of tab/CR/LF and collapse slashes
  const cleaned = current
    .replace(/[\t\r\n]/g, "")
    .replace(/\/{2,}/g, "/")
    .toLowerCase();

  const normalized = cleaned.startsWith("/") ? cleaned : `/${cleaned}`;

  // EX-K: Fail closed to "private" zone on any dot-segment traversal (e.g., /en/auth%2F..%2Fapp)
  const segments = normalized.split("/");
  if (segments.some((seg) => seg === "." || seg === "..")) {
    return null;
  }

  return normalized;
}

export function classifyRouteZone(pathname: string): RouteZone {
  const canonical = canonicalizeRoutePath(pathname);
  if (canonical === null) {
    return "private";
  }

  if (
    canonical === "/api" ||
    canonical.startsWith("/api/") ||
    canonical.startsWith("/.well-known/")
  ) {
    return "api";
  }

  const stripped = canonical.replace(LOCALE_PREFIX_RE, "") || "/";

  if (
    stripped === "/auth/reset-password" ||
    stripped.startsWith("/auth/reset-password/") ||
    stripped === "/auth/verify-email" ||
    stripped.startsWith("/auth/verify-email/") ||
    stripped === "/auth/confirm-email-change" ||
    stripped.startsWith("/auth/confirm-email-change/") ||
    stripped === "/auth/revert-email-change" ||
    stripped.startsWith("/auth/revert-email-change/") ||
    stripped === "/auth/confirm-mfa-disable" ||
    stripped.startsWith("/auth/confirm-mfa-disable/")
  ) {
    return "auth_token";
  }

  if (stripped === "/auth" || stripped.startsWith("/auth/")) {
    return "auth";
  }

  if (
    stripped === "/app" ||
    stripped.startsWith("/app/") ||
    stripped === "/admin" ||
    stripped.startsWith("/admin/")
  ) {
    return "private";
  }

  // Allowlist explicit public pages; fail closed to "private" for unknown routes
  const normalizedPublic =
    stripped.length > 1 && stripped.endsWith("/") ? stripped.slice(0, -1) : stripped;
  return EXPLICIT_PUBLIC_PATHS.has(normalizedPublic) ? "public" : "private";
}

export interface StripHeaderOptions {
  stripForwardedHost?: boolean;
}

export function stripUntrustedRequestHeaders(
  incoming: Headers,
  options: StripHeaderOptions = {},
): Headers {
  const stripForwardedHost = options.stripForwardedHost ?? true;
  const sanitized = new Headers();
  incoming.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (UNTRUSTED_EXACT_HEADERS.has(lower)) {
      return;
    }
    if (stripForwardedHost && FORWARDED_HOST_HEADERS.has(lower)) {
      return;
    }
    if (UNTRUSTED_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
      return;
    }
    sanitized.set(key, value);
  });
  return sanitized;
}

export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary);
}

export interface CspBuildOptions {
  zone: RouteZone;
  nonce: string;
  isDev: boolean;
  isHttps: boolean;
  forceNoReferrer?: boolean;
}

export function buildCspHeader(options: CspBuildOptions): string {
  if (options.zone === "api") {
    return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
  }

  const allowTurnstile = options.zone === "auth" || options.zone === "auth_token";
  const scriptParts = ["'self'", `'nonce-${options.nonce}'`, "'strict-dynamic'"];
  if (allowTurnstile) {
    scriptParts.push("https://challenges.cloudflare.com");
  }
  if (options.isDev) {
    scriptParts.push("'unsafe-eval'");
  }

  const directives = [
    "default-src 'self'",
    `script-src ${scriptParts.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    allowTurnstile ? "connect-src 'self' https://challenges.cloudflare.com" : "connect-src 'self'",
    allowTurnstile ? "frame-src https://challenges.cloudflare.com" : "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ];

  if (options.isHttps) {
    directives.push("upgrade-insecure-requests");
  }

  return directives.join("; ");
}

export function buildSecurityHeaders(options: CspBuildOptions): Headers {
  const headers = new Headers();
  headers.set("Content-Security-Policy", buildCspHeader(options));
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-DNS-Prefetch-Control", "off");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
  );

  const referrerPolicy =
    options.forceNoReferrer || options.zone === "auth_token" || options.zone === "api"
      ? "no-referrer"
      : "strict-origin-when-cross-origin";
  headers.set("Referrer-Policy", referrerPolicy);

  // Per ADR-01 Mutation M1: every per-request nonced HTML / API response MUST be non-cacheable
  headers.set("Cache-Control", "no-store, private");

  // M11 / DG5-04: Prevent search engine indexing on all private workspace, Super-Admin, and Auth routes
  if (options.zone === "private" || options.zone === "auth" || options.zone === "auth_token") {
    headers.set("X-Robots-Tag", "noindex, nofollow");
  }

  if (options.isHttps) {
    headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  }

  return headers;
}
