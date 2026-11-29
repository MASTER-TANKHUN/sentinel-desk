export type RouteZone = "public" | "auth" | "auth_token" | "private" | "api";

const UNTRUSTED_EXACT_HEADERS = new Set([
  "x-user-id",
  "x-role",
  "x-nonce",
  "x-invoke-path",
  "x-invoke-query",
  "x-forwarded-host",
]);

const LOCALE_PREFIX_RE = /^\/(?:en|th)(?=\/|$)/;

export function classifyRouteZone(pathname: string): RouteZone {
  if (pathname === "/api" || pathname.startsWith("/api/") || pathname.startsWith("/.well-known/")) {
    return "api";
  }

  const stripped = pathname.replace(LOCALE_PREFIX_RE, "") || "/";

  if (
    stripped === "/auth/reset-password" ||
    stripped.startsWith("/auth/reset-password/") ||
    stripped === "/auth/verify-email" ||
    stripped.startsWith("/auth/verify-email/")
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

  return "public";
}

export function stripUntrustedRequestHeaders(incoming: Headers): Headers {
  const sanitized = new Headers();
  incoming.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (UNTRUSTED_EXACT_HEADERS.has(lower) || lower.startsWith("x-middleware-")) {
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
    options.zone === "auth_token" || options.zone === "api"
      ? "no-referrer"
      : "strict-origin-when-cross-origin";
  headers.set("Referrer-Policy", referrerPolicy);

  const cacheControl =
    options.zone === "public" ? "public, max-age=0, must-revalidate" : "no-store, private";
  headers.set("Cache-Control", cacheControl);

  if (options.isHttps) {
    headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  }

  return headers;
}
