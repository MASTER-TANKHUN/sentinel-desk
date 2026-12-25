import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import { proxy, config as proxyConfig } from "@/proxy";
import {
  buildCspHeader,
  buildSecurityHeaders,
  canonicalizeRoutePath,
  classifyRouteZone,
  generateCspNonce,
  mostRestrictiveZone,
  stripUntrustedRequestHeaders,
} from "@/server/security/headers";

describe("security headers and Split CSP policy (ADR-01 / ASVS 5.0 V3 & V14)", () => {
  it("classifies canonical, encoded, double-slash, uppercase-locale, and malformed routes fail-closed", () => {
    expect(classifyRouteZone("/")).toBe("public");
    expect(classifyRouteZone("/en")).toBe("public");
    expect(classifyRouteZone("/th")).toBe("public");
    expect(classifyRouteZone("/en/credits")).toBe("public");
    expect(classifyRouteZone("/th/credits")).toBe("public");

    expect(classifyRouteZone("/en/auth")).toBe("auth");
    expect(classifyRouteZone("/en/auth/login")).toBe("auth");
    expect(classifyRouteZone("/th/auth/signup")).toBe("auth");
    expect(classifyRouteZone("/en/auth/mfa")).toBe("auth");

    expect(classifyRouteZone("/en/auth/reset-password")).toBe("auth_token");
    expect(classifyRouteZone("/en/auth/reset-password/tok")).toBe("auth_token");
    expect(classifyRouteZone("/th/auth/verify-email")).toBe("auth_token");
    expect(classifyRouteZone("/th/auth/verify-email/tok")).toBe("auth_token");

    // F02 canonicalization desync defenses
    expect(classifyRouteZone("/en//admin")).toBe("private");
    expect(classifyRouteZone("/en/%61pp")).toBe("private");
    expect(classifyRouteZone("/en/%61dmin")).toBe("private");
    expect(classifyRouteZone("/en/auth/%72eset-password")).toBe("auth_token");
    expect(classifyRouteZone("/en/auth/reset-%09password")).toBe("auth_token");
    expect(classifyRouteZone("/EN/auth/reset-password")).toBe("auth_token");
    expect(classifyRouteZone("/%61pi/v1/assets")).toBe("api");
    expect(classifyRouteZone("/en/%ZZbad-encoding")).toBe("private");
    expect(classifyRouteZone("/en/%252561dmin")).toBe("private");

    expect(classifyRouteZone("/en/app")).toBe("private");
    expect(classifyRouteZone("/th/app/findings/123")).toBe("private");
    expect(classifyRouteZone("/en/admin")).toBe("private");
    expect(classifyRouteZone("/th/admin/audit")).toBe("private");

    expect(classifyRouteZone("/api")).toBe("api");
    expect(classifyRouteZone("/api/v1/assets")).toBe("api");
    expect(classifyRouteZone("/api/auth/login")).toBe("api");
    expect(classifyRouteZone("/.well-known/security.txt")).toBe("api");
  });

  it("orders route zones by CSP strictness without widening private/api CSP via mostRestrictiveZone", () => {
    expect(mostRestrictiveZone("public", "private")).toBe("private");
    expect(mostRestrictiveZone("auth", "auth_token")).toBe("auth_token");
    expect(mostRestrictiveZone("private", "auth_token")).toBe("private");
    expect(mostRestrictiveZone("api", "auth_token")).toBe("api");
    expect(mostRestrictiveZone("api", "public")).toBe("api");
    expect(mostRestrictiveZone("public", "auth")).toBe("auth");
  });

  it("strips spoofed identity, nonce, forwarded-*, next-intl, invoke-*, nextjs-*, and middleware-* headers", () => {
    const incoming = new Headers({
      accept: "text/html",
      "x-user-id": "admin-spoof",
      "x-role": "admin",
      "x-nonce": "attacker-nonce",
      "x-forwarded-host": "evil.example",
      "x-forwarded-proto": "http",
      "x-forwarded-port": "8080",
      "x-next-intl-locale": "th",
      "x-request-id": "spoofed-req-id",
      "content-security-policy": "default-src *",
      "x-middleware-subrequest": "src/proxy:src/proxy",
      "x-invoke-path": "/en/admin",
      "x-invoke-query": "all=1",
      "x-invoke-status": "200",
      "x-nextjs-rewrite": "/en/admin",
      "x-nextjs-matched-path": "/en/admin",
      "x-middleware-override-headers": "x-role",
      "x-middleware-request-x-role": "admin",
    });

    const sanitized = stripUntrustedRequestHeaders(incoming);
    expect(sanitized.get("accept")).toBe("text/html");
    for (const h of [
      "x-user-id",
      "x-role",
      "x-nonce",
      "x-forwarded-host",
      "x-forwarded-proto",
      "x-forwarded-port",
      "x-next-intl-locale",
      "x-request-id",
      "content-security-policy",
      "x-middleware-subrequest",
      "x-invoke-path",
      "x-invoke-query",
      "x-invoke-status",
      "x-nextjs-rewrite",
      "x-nextjs-matched-path",
      "x-middleware-override-headers",
      "x-middleware-request-x-role",
    ]) {
      expect(sanitized.get(h), `Header ${h} must be stripped`).toBeNull();
    }

    // Trusted proxy mode option preserves x-forwarded-host/proto/port for Next.js 16 Server Actions while still stripping spoofed identity/internal headers
    const trustedProxySanitized = stripUntrustedRequestHeaders(incoming, {
      stripForwardedHost: false,
    });
    expect(trustedProxySanitized.get("x-forwarded-host")).toBe("evil.example");
    expect(trustedProxySanitized.get("x-forwarded-proto")).toBe("http");
    expect(trustedProxySanitized.get("x-forwarded-port")).toBe("8080");
    expect(trustedProxySanitized.get("x-user-id")).toBeNull();
    expect(trustedProxySanitized.get("x-middleware-subrequest")).toBeNull();
  });

  it("generates distinct cryptographic base64 nonces of at least 128 bits", () => {
    const n1 = generateCspNonce();
    const n2 = generateCspNonce();
    expect(n1).not.toBe(n2);
    expect(Buffer.from(n1, "base64").length).toBe(16);
  });

  it("builds Split CSP policies with exact directives for every zone", () => {
    const nonce = "dGVzdG5vbmNlMTIzNDU2";

    const publicCsp = buildCspHeader({
      zone: "public",
      nonce,
      isDev: false,
      isHttps: false,
    });
    expect(publicCsp).toBe(
      [
        "default-src 'self'",
        `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
      ].join("; "),
    );

    const devCsp = buildCspHeader({ zone: "public", nonce, isDev: true, isHttps: false });
    expect(devCsp).toContain(`script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'unsafe-eval'`);

    const authCsp = buildCspHeader({
      zone: "auth",
      nonce,
      isDev: false,
      isHttps: true,
    });
    expect(authCsp).toContain(
      `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' https://challenges.cloudflare.com`,
    );
    expect(authCsp).toContain("connect-src 'self' https://challenges.cloudflare.com");
    expect(authCsp).toContain("frame-src https://challenges.cloudflare.com");
    expect(authCsp).toContain("upgrade-insecure-requests");

    const authTokenCsp = buildCspHeader({
      zone: "auth_token",
      nonce,
      isDev: false,
      isHttps: false,
    });
    expect(authTokenCsp).toContain("frame-src https://challenges.cloudflare.com");

    const privateCsp = buildCspHeader({
      zone: "private",
      nonce,
      isDev: false,
      isHttps: true,
    });
    expect(privateCsp).not.toContain("challenges.cloudflare.com");
    expect(privateCsp).toContain("frame-src 'none'");

    const apiCsp = buildCspHeader({
      zone: "api",
      nonce,
      isDev: false,
      isHttps: true,
    });
    expect(apiCsp).toBe(
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    );
  });

  it("sets Cache-Control: no-store, private on all nonced zones (M1 / F09) and enables HSTS only on HTTPS", () => {
    const nonce = "dGVzdG5vbmNlMTIzNDU2";

    const tokenHeaders = buildSecurityHeaders({
      zone: "auth_token",
      nonce,
      isDev: false,
      isHttps: true,
    });
    expect(tokenHeaders.get("Referrer-Policy")).toBe("no-referrer");
    expect(tokenHeaders.get("Cache-Control")).toBe("no-store, private");
    expect(tokenHeaders.get("X-Robots-Tag")).toBe("noindex, nofollow");
    expect(tokenHeaders.get("Strict-Transport-Security")).toBe(
      "max-age=63072000; includeSubDomains; preload",
    );
    expect(tokenHeaders.get("X-Frame-Options")).toBe("DENY");
    expect(tokenHeaders.get("X-Content-Type-Options")).toBe("nosniff");
    expect(tokenHeaders.get("X-DNS-Prefetch-Control")).toBe("off");
    expect(tokenHeaders.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
    expect(tokenHeaders.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    expect(tokenHeaders.get("Permissions-Policy")).toBe(
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    );

    const authHeaders = buildSecurityHeaders({
      zone: "auth",
      nonce,
      isDev: false,
      isHttps: false,
    });
    expect(authHeaders.get("X-Robots-Tag")).toBe("noindex, nofollow");

    const privateHeaders = buildSecurityHeaders({
      zone: "private",
      nonce,
      isDev: false,
      isHttps: false,
    });
    expect(privateHeaders.get("X-Robots-Tag")).toBe("noindex, nofollow");

    const apiHeaders = buildSecurityHeaders({ zone: "api", nonce, isDev: false, isHttps: false });
    expect(apiHeaders.get("Referrer-Policy")).toBe("no-referrer");
    expect(apiHeaders.get("Cache-Control")).toBe("no-store, private");

    const localPublicHeaders = buildSecurityHeaders({
      zone: "public",
      nonce,
      isDev: false,
      isHttps: false,
    });
    expect(localPublicHeaders.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(localPublicHeaders.get("Cache-Control")).toBe("no-store, private");
    expect(localPublicHeaders.get("X-Robots-Tag")).toBeNull();
    expect(localPublicHeaders.get("Strict-Transport-Security")).toBeNull();
  });

  it("matches dynamic/API extension paths in proxy matcher while skipping only Next internals and anchored root static files (F03)", () => {
    const expectedPattern =
      "/((?!_next/static/|_next/image(?:/|$)|(?:favicon\\.ico|robots\\.txt|sitemap\\.xml|opengraph-image)$).*)";
    expect(proxyConfig.matcher[0]).toBe(expectedPattern);
    const re =
      /^\/((?!_next\/static\/|_next\/image(?:\/|$)|(?:favicon\.ico|robots\.txt|sitemap\.xml|opengraph-image)$).*)$/;

    // Must be intercepted by proxy.ts
    for (const mustMatch of [
      "/api/v1/assets/foo.png",
      "/en/app/assets/host.svg",
      "/en/auth/reset-password/tok.ico",
      "/en/nonexistent.svg",
      "/robots.txt/anything",
      "/sitemap.xml/evil",
      "/favicon.ico/evil",
      "/opengraph-image/evil",
      "/en",
      "/.well-known/security.txt",
    ]) {
      expect(re.test(mustMatch), `Expected proxy matcher to match: ${mustMatch}`).toBe(true);
    }

    // Must be skipped by proxy.ts
    for (const mustSkip of [
      "/_next/static/chunks/app.js",
      "/_next/image?url=/a.png",
      "/favicon.ico",
      "/robots.txt",
      "/sitemap.xml",
      "/opengraph-image",
    ]) {
      const pathOnly = mustSkip.split("?")[0] ?? mustSkip;
      expect(re.test(pathOnly), `Expected proxy matcher to skip: ${pathOnly}`).toBe(false);
    }
  });

  it("prevents X-Forwarded-Host / double-slash Link poisoning and enforces post-intl zone headers in proxy() (F02, F04)", () => {
    // X-Forwarded-Host must NOT poison Link header
    const forgedHostReq = new NextRequest("http://localhost:3000/en", {
      headers: {
        "x-forwarded-host": "evil.example",
        "x-forwarded-proto": "https",
      },
    });
    const forgedHostRes = proxy(forgedHostReq);
    expect(forgedHostRes.headers.get("link") ?? "").not.toContain("evil.example");
    expect(forgedHostRes.headers.get("cache-control")).toBe("no-store, private");

    // Double-slash //evil.example must NOT emit off-origin Link header
    const doubleSlashReq = new NextRequest("http://localhost:3000/en//evil.example");
    const doubleSlashRes = proxy(doubleSlashReq);
    expect(doubleSlashRes.headers.get("link") ?? "").not.toContain("evil.example");

    // Canonicalization desync paths must receive private / auth_token headers
    const adminDoubleSlash = proxy(new NextRequest("http://localhost:3000/en//admin"));
    expect(adminDoubleSlash.headers.get("cache-control")).toBe("no-store, private");

    const encodedApp = proxy(new NextRequest("http://localhost:3000/en/%61pp"));
    expect(encodedApp.headers.get("cache-control")).toBe("no-store, private");

    // Host-header open redirect defense on non-Vercel / next start: anchor Location to APP_BASE_URL
    const prevBase = process.env.APP_BASE_URL;
    const prevTrust = process.env.TRUST_PROXY_MODE;
    try {
      process.env.APP_BASE_URL = "http://localhost:3000";
      const spoofedHostRedirect = proxy(
        new NextRequest("http://evil.example/", {
          headers: { host: "evil.example" },
        }),
      );
      expect(spoofedHostRedirect.status).toBe(307);
      expect(spoofedHostRedirect.headers.get("location")).toBe("http://localhost:3000/en");

      // Behind TRUST_PROXY_MODE=whitelist, App Router keeps x-forwarded-host for Server Actions while next-intl Link stays clean
      process.env.TRUST_PROXY_MODE = "whitelist";
      const proxiedReq = new NextRequest("http://127.0.0.1:3000/en", {
        headers: {
          "x-forwarded-host": "sentineldesk.example",
          "x-forwarded-proto": "https",
        },
      });
      const proxiedRes = proxy(proxiedReq);
      expect(proxiedRes.headers.get("x-middleware-request-x-forwarded-host")).toBe(
        "sentineldesk.example",
      );
      expect(proxiedRes.headers.get("link") ?? "").not.toContain("sentineldesk.example");
    } finally {
      if (prevBase === undefined) {
        delete process.env.APP_BASE_URL;
      } else {
        process.env.APP_BASE_URL = prevBase;
      }
      if (prevTrust === undefined) {
        delete process.env.TRUST_PROXY_MODE;
      } else {
        process.env.TRUST_PROXY_MODE = prevTrust;
      }
    }

    const encodedReset = proxy(new NextRequest("http://localhost:3000/en/auth/%72eset-password"));
    expect(encodedReset.headers.get("referrer-policy")).toBe("no-referrer");
    expect(encodedReset.headers.get("cache-control")).toBe("no-store, private");

    const tabReset = proxy(new NextRequest("http://localhost:3000/en/auth/reset-%09password"));
    expect(tabReset.headers.get("referrer-policy")).toBe("no-referrer");
    expect(tabReset.headers.get("cache-control")).toBe("no-store, private");
  });

  it("rejects dot-segments (.. and .) by failing closed to private zone (EX-K)", () => {
    expect(canonicalizeRoutePath("/en/auth%2F..%2Fapp")).toBeNull();
    expect(canonicalizeRoutePath("/en/auth/../app")).toBeNull();
    expect(canonicalizeRoutePath("/en/./credits")).toBeNull();
    expect(classifyRouteZone("/en/auth%2F..%2Fapp")).toBe("private");
  });
});
