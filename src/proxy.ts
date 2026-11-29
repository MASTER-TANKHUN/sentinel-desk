import { type NextRequest, NextResponse } from "next/server";
import createIntlMiddleware from "next-intl/middleware";
import { routing } from "@/i18n/routing";
import {
  buildSecurityHeaders,
  classifyRouteZone,
  generateCspNonce,
  stripUntrustedRequestHeaders,
} from "@/server/security/headers";

const intlMiddleware = createIntlMiddleware(routing);

function isHttpsRequest(request: NextRequest): boolean {
  const baseUrl = process.env.APP_BASE_URL ?? "";
  if (baseUrl.startsWith("https://")) {
    return true;
  }
  return request.nextUrl.protocol === "https:";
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
  const zone = classifyRouteZone(pathname);
  const nonce = generateCspNonce();
  const requestId = globalThis.crypto.randomUUID();
  const isDev = process.env.NODE_ENV === "development";
  const isHttps = isHttpsRequest(request);

  const securityHeaders = buildSecurityHeaders({ zone, nonce, isDev, isHttps });
  const cspHeader = securityHeaders.get("Content-Security-Policy") ?? "";

  const sanitizedRequestHeaders = stripUntrustedRequestHeaders(request.headers);
  sanitizedRequestHeaders.set("x-nonce", nonce);
  sanitizedRequestHeaders.set("x-request-id", requestId);
  sanitizedRequestHeaders.set("content-security-policy", cspHeader);

  if (zone === "api") {
    const apiResponse = NextResponse.next({
      request: { headers: sanitizedRequestHeaders },
    });
    applySecurityHeaders(apiResponse, securityHeaders, requestId);
    return apiResponse;
  }

  const intlResponse = intlMiddleware(request);

  // Preserve redirects (e.g., / -> /en or /th) while adding security headers
  if (intlResponse.headers.get("location")) {
    applySecurityHeaders(intlResponse, securityHeaders, requestId);
    return intlResponse;
  }

  // Propagate next-intl resolved locale header while keeping strictly sanitized request headers
  const resolvedLocale = intlResponse.headers.get("x-middleware-request-x-next-intl-locale");
  if (resolvedLocale) {
    sanitizedRequestHeaders.set("x-next-intl-locale", resolvedLocale);
  }

  const rewriteUrl = intlResponse.headers.get("x-middleware-rewrite");
  const finalResponse = rewriteUrl
    ? NextResponse.rewrite(rewriteUrl, { request: { headers: sanitizedRequestHeaders } })
    : NextResponse.next({ request: { headers: sanitizedRequestHeaders } });

  const linkHeader = intlResponse.headers.get("link");
  if (linkHeader) {
    finalResponse.headers.set("Link", linkHeader);
  }
  for (const cookieHeader of intlResponse.headers.getSetCookie()) {
    finalResponse.headers.append("Set-Cookie", cookieHeader);
  }

  applySecurityHeaders(finalResponse, securityHeaders, requestId);
  return finalResponse;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|robots\\.txt|sitemap\\.xml|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|woff2?)$).*)",
  ],
};
