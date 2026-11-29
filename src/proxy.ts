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

  const sanitizedRequestHeaders = stripUntrustedRequestHeaders(request.headers);
  sanitizedRequestHeaders.set("x-nonce", nonce);
  sanitizedRequestHeaders.set("x-request-id", requestId);

  if (rawZone === "api") {
    const apiSecHeaders = buildSecurityHeaders({ zone: "api", nonce, isDev, isHttps });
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

  // Pass a sanitized NextRequest (no spoofed x-forwarded-host/proto/port/x-next-intl-locale) to next-intl
  const intlHeaders = stripUntrustedRequestHeaders(request.headers);
  const intlRequest = new NextRequest(request.url, {
    method: request.method,
    headers: intlHeaders,
  });
  const intlResponse = intlMiddleware(intlRequest);

  const locationHeader = intlResponse.headers.get("location");
  const rewriteUrl = intlResponse.headers.get("x-middleware-rewrite");

  let targetZone: RouteZone = rawZone;
  if (locationHeader) {
    try {
      targetZone = mostRestrictiveZone(
        rawZone,
        classifyRouteZone(new URL(locationHeader, canonicalOrigin).pathname),
      );
    } catch {
      targetZone = mostRestrictiveZone(rawZone, "private");
    }
  } else if (rewriteUrl) {
    try {
      targetZone = mostRestrictiveZone(
        rawZone,
        classifyRouteZone(new URL(rewriteUrl, canonicalOrigin).pathname),
      );
    } catch {
      targetZone = mostRestrictiveZone(rawZone, "private");
    }
  }

  const securityHeaders = buildSecurityHeaders({ zone: targetZone, nonce, isDev, isHttps });
  sanitizedRequestHeaders.set(
    "content-security-policy",
    securityHeaders.get("Content-Security-Policy") ?? "",
  );

  // Preserve redirects (e.g., / -> /en or /th) while adding strictest security headers
  if (locationHeader) {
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
    "/((?!_next/static/|_next/image(?:/|$)|(?:favicon\\.ico|robots\\.txt|sitemap\\.xml)$).*)",
  ],
};
