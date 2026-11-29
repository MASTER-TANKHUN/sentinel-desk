import { describe, expect, it } from "vitest";
import {
  buildCspHeader,
  buildSecurityHeaders,
  classifyRouteZone,
  generateCspNonce,
  stripUntrustedRequestHeaders,
} from "@/server/security/headers";

describe("security headers and Split CSP policy (ADR-01 / ASVS 5.0 V3 & V14)", () => {
  it("classifies public, auth, auth_token, private, and api routes accurately across en/th locales", () => {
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

    expect(classifyRouteZone("/en/app")).toBe("private");
    expect(classifyRouteZone("/th/app/findings/123")).toBe("private");
    expect(classifyRouteZone("/en/admin")).toBe("private");
    expect(classifyRouteZone("/th/admin/audit")).toBe("private");

    expect(classifyRouteZone("/api")).toBe("api");
    expect(classifyRouteZone("/api/v1/assets")).toBe("api");
    expect(classifyRouteZone("/api/auth/login")).toBe("api");
    expect(classifyRouteZone("/.well-known/security.txt")).toBe("api");
  });

  it("strips spoofed identity, nonce, forwarded-host, and middleware-subrequest headers", () => {
    const incoming = new Headers({
      accept: "text/html",
      "x-user-id": "admin-spoof",
      "x-role": "admin",
      "x-nonce": "attacker-nonce",
      "x-forwarded-host": "evil.example",
      "x-middleware-subrequest": "src/proxy:src/proxy",
      "x-invoke-path": "/en/admin",
      "x-invoke-query": "all=1",
      "x-middleware-override-headers": "x-role",
      "x-middleware-request-x-role": "admin",
    });

    const sanitized = stripUntrustedRequestHeaders(incoming);
    expect(sanitized.get("accept")).toBe("text/html");
    expect(sanitized.get("x-user-id")).toBeNull();
    expect(sanitized.get("x-role")).toBeNull();
    expect(sanitized.get("x-nonce")).toBeNull();
    expect(sanitized.get("x-forwarded-host")).toBeNull();
    expect(sanitized.get("x-middleware-subrequest")).toBeNull();
    expect(sanitized.get("x-invoke-path")).toBeNull();
    expect(sanitized.get("x-invoke-query")).toBeNull();
    expect(sanitized.get("x-middleware-override-headers")).toBeNull();
    expect(sanitized.get("x-middleware-request-x-role")).toBeNull();
  });

  it("generates distinct cryptographic base64 nonces of at least 128 bits", () => {
    const n1 = generateCspNonce();
    const n2 = generateCspNonce();
    expect(n1).not.toBe(n2);
    expect(Buffer.from(n1, "base64").length).toBe(16);
  });

  it("builds Split CSP policies with exact directives for public, auth, auth_token, private, api, and dev mode", () => {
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

  it("sets exact security headers for every zone and enables HSTS only on HTTPS", () => {
    const nonce = "dGVzdG5vbmNlMTIzNDU2";

    const tokenHeaders = buildSecurityHeaders({
      zone: "auth_token",
      nonce,
      isDev: false,
      isHttps: true,
    });
    expect(tokenHeaders.get("Referrer-Policy")).toBe("no-referrer");
    expect(tokenHeaders.get("Cache-Control")).toBe("no-store, private");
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
    expect(localPublicHeaders.get("Cache-Control")).toBe("public, max-age=0, must-revalidate");
    expect(localPublicHeaders.get("Strict-Transport-Security")).toBeNull();
  });
});
