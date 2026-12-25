import { NextRequest, NextResponse } from "next/server";
import createIntlMiddleware from "next-intl/middleware";
import { routing } from "@/i18n/routing";
import {
  buildSecurityHeaders,
  classifyRouteZone,
  generateCspNonce,
  mostRestrictiveZone,
  type RouteZone,
  stripUntrustedRequestHeaders,
} from "@/server/security/headers";

const intlMiddleware = createIntlMiddleware(routing);

function getCanonicalOrigin(request: NextRequest): string {
  const baseUrl = process.env.APP_BASE_URL;
  if (baseUrl) {
    try {
      return new URL(baseUrl).origin;
    } catch {
      // Fall back to request URL origin when APP_BASE_URL is unset/invalid in tests
    }
  }
  return request.nextUrl.origin;
}

function isHttpsRequest(request: NextRequest): boolean {
  const baseUrl = process.env.APP_BASE_URL ?? "";
  if (baseUrl.startsWith("https://")) {
    return true;
  }
  return request.nextUrl.protocol === "https:";
}

function sanitizeAlternateLinkHeader(
  rawLink: string | null,
  expectedOrigin: string,
  rawPathname: string,
): string | null {
  if (!rawLink || rawPathname.includes("//")) {
    return null;
  }
  const urlMatches = rawLink.match(/<([^>]+)>/g);
  if (!urlMatches || urlMatches.length === 0) {
    return null;
  }
  for (const bracketed of urlMatches) {
    const inner = bracketed.slice(1, -1);
    try {
      if (new URL(inner).origin !== expectedOrigin) {
        return null;
      }
    } catch {
      return null;
    }
  }
  return rawLink;
}

function anchorRedirectLocation(rawLocation: string, canonicalOrigin: string): string {
  const safeUrl = new URL(canonicalOrigin);
  try {
    const parsed = new URL(rawLocation, canonicalOrigin);
    safeUrl.pathname = parsed.pathname.replace(/^\/{2,}/, "/");
    safeUrl.search = parsed.search;
    safeUrl.hash = parsed.hash;
    return safeUrl.toString();
  } catch {
    return safeUrl.toString();
  }
}

function applySecurityHeaders(
  response: NextResponse,
  secHeaders: Headers,
  requestId: string,
): void {
  secHeaders.forEach((value, key) => {
    response.headers.set(key, value);
  });
  response.headers.set("X-Request-Id", requestId);
}

export function proxy(request: NextRequest): NextResponse {
  const pathname = request.nextUrl.pathname;
  const rawZone = classifyRouteZone(pathname);
  const nonce = generateCspNonce();
  const requestId = globalThis.crypto.randomUUID();
  const isDev = process.env.NODE_ENV === "development";
  const isHttps = isHttpsRequest(request);
  const canonicalOrigin = getCanonicalOrigin(request);

  const stripForwardedOnApp = (process.env.TRUST_PROXY_MODE ?? "none") === "none";
  const sanitizedRequestHeaders = stripUntrustedRequestHeaders(request.headers, {
    stripForwardedHost: stripForwardedOnApp,
  });
  sanitizedRequestHeaders.set("x-nonce", nonce);
  sanitizedRequestHeaders.set("x-request-id", requestId);
  sanitizedRequestHeaders.set("x-sd-pathname", pathname);

  if (rawZone === "api") {
    const apiSecHeaders = buildSecurityHeaders({ zone: "api", nonce, isDev, isHttps });
    // DG3-B-M4: Central API edge guard against query-string token leakage & PATs on non-/api/v1/* routes
    let queryHasForbiddenToken = false;
    for (const [qKey, qVal] of request.nextUrl.searchParams.entries()) {
      const k = qKey.trim().toLowerCase();
      if (
        k === "token" ||
        k === "api_key" ||
        k === "api-key" ||
        k === "apikey" ||
        k === "access_token" ||
        k === "access-token" ||
        k === "pat" ||
        k === "bearer" ||
        k === "authorization" ||
        qVal.trim().startsWith("sd_live_")
      ) {
        queryHasForbiddenToken = true;
        break;
      }
    }
    if (queryHasForbiddenToken) {
      const blocked = NextResponse.json(
        { ok: false, code: "TOKEN_IN_QUERY_FORBIDDEN" },
        { status: 400 },
      );
      applySecurityHeaders(blocked, apiSecHeaders, requestId);
      return blocked;
    }
    const authHeader = request.headers.get("authorization") ?? "";
    if (/^Bearer\s+sd_live_/i.test(authHeader.trim()) && !pathname.startsWith("/api/v1/")) {
      const blocked = NextResponse.json({ ok: false, code: "PAT_NOT_ALLOWED" }, { status: 403 });
      applySecurityHeaders(blocked, apiSecHeaders, requestId);
      return blocked;
    }

    sanitizedRequestHeaders.set(
      "content-security-policy",
      apiSecHeaders.get("Content-Security-Policy") ?? "",
    );
    const apiResponse = NextResponse.next({
      request: { headers: sanitizedRequestHeaders },
    });
    applySecurityHeaders(apiResponse, apiSecHeaders, requestId);
    return apiResponse;
  }

  // Pass a canonicalized, sanitized NextRequest (no spoofed Host / x-forwarded-host/proto/port / x-next-intl-locale) to next-intl
  const intlHeaders = stripUntrustedRequestHeaders(request.headers, { stripForwardedHost: true });
  const canonicalRequestUrl = new URL(canonicalOrigin);
  canonicalRequestUrl.pathname = request.nextUrl.pathname;
  canonicalRequestUrl.search = request.nextUrl.search;
  intlHeaders.set("host", canonicalRequestUrl.host);
  const intlRequest = new NextRequest(canonicalRequestUrl, {
    method: request.method,
    headers: intlHeaders,
  });
  const intlResponse = intlMiddleware(intlRequest);

  const locationHeader = intlResponse.headers.get("location");
  const rewriteUrl = intlResponse.headers.get("x-middleware-rewrite");

  let postIntlZone: RouteZone = rawZone;
  if (locationHeader) {
    try {
      postIntlZone = classifyRouteZone(new URL(locationHeader, canonicalOrigin).pathname);
    } catch {
      postIntlZone = "private";
    }
  } else if (rewriteUrl) {
    try {
      postIntlZone = classifyRouteZone(new URL(rewriteUrl, canonicalOrigin).pathname);
    } catch {
      postIntlZone = "private";
    }
  }

  const targetZone = mostRestrictiveZone(rawZone, postIntlZone);
  const forceNoReferrer =
    rawZone === "auth_token" || postIntlZone === "auth_token" || targetZone === "api";
  const securityHeaders = buildSecurityHeaders({
    zone: targetZone,
    nonce,
    isDev,
    isHttps,
    forceNoReferrer,
  });
  sanitizedRequestHeaders.set(
    "content-security-policy",
    securityHeaders.get("Content-Security-Policy") ?? "",
  );

  // Preserve redirects (e.g., / -> /en or /th) while anchoring Location origin to APP_BASE_URL and adding strictest security headers
  if (locationHeader) {
    intlResponse.headers.set("Location", anchorRedirectLocation(locationHeader, canonicalOrigin));
    applySecurityHeaders(intlResponse, securityHeaders, requestId);
    return intlResponse;
  }

  const resolvedLocale = intlResponse.headers.get("x-middleware-request-x-next-intl-locale");
  if (resolvedLocale) {
    sanitizedRequestHeaders.set("x-next-intl-locale", resolvedLocale);
  }

  const finalResponse = rewriteUrl
    ? NextResponse.rewrite(rewriteUrl, { request: { headers: sanitizedRequestHeaders } })
    : NextResponse.next({ request: { headers: sanitizedRequestHeaders } });

  if (targetZone === "public") {
    const safeLink = sanitizeAlternateLinkHeader(
      intlResponse.headers.get("link"),
      canonicalOrigin,
      pathname,
    );
    if (safeLink) {
      finalResponse.headers.set("Link", safeLink);
    }
  }
  for (const cookieHeader of intlResponse.headers.getSetCookie()) {
    finalResponse.headers.append("Set-Cookie", cookieHeader);
  }

  applySecurityHeaders(finalResponse, securityHeaders, requestId);
  return finalResponse;
}

export const config = {
  matcher: [
    "/((?!_next/static/|_next/image(?:/|$)|(?:favicon\\.ico|robots\\.txt|sitemap\\.xml|opengraph-image)$).*)",
  ],
};
