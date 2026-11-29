import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { DEFAULT_REDIRECT_PATH, sanitizeRedirectPath } from "@/server/security/redirect";

describe("redirect security module (open-redirect defense + PBT)", () => {
  it("allows clean relative application paths with query, hash, and trimmed edges", () => {
    expect(sanitizeRedirectPath("/en/app")).toBe("/en/app");
    expect(sanitizeRedirectPath("  /en/app  ")).toBe("/en/app");
    expect(sanitizeRedirectPath("/th/app/findings?status=open#top")).toBe(
      "/th/app/findings?status=open#top",
    );
    expect(sanitizeRedirectPath("/en/app/assets/asset-123")).toBe("/en/app/assets/asset-123");
    expect(sanitizeRedirectPath(`/${"a".repeat(2047)}`)).toBe(`/${"a".repeat(2047)}`);
  });

  it("blocks classic, multi-encoded, scheme, API/auth-loop, double-slash, control-char, and oversized vectors (F13)", () => {
    const attacks = [
      "",
      "   ",
      `/${"a".repeat(2048)}`,
      "//evil.com",
      "///evil.com",
      "/\\evil.com",
      "\\evil.com",
      "https://evil.com",
      "https:evil.com",
      "http://evil.com/en/app",
      "javascript:alert(1)",
      "/javascript:alert(1)",
      "JAVASCRIPT:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "/%2F%2Fevil.com",
      "/%2f%2fevil.com",
      "/%5Cevil.com",
      "/%252F%252Fevil.com",
      "/%25252F%25252Fevil.com",
      "/%252540evil.com",
      // F13a: triple-encoded schemes
      "/%25256aavascript:alert(1)",
      "/%25256aavascript%25253aalert(1)",
      "/%252568ttps://evil.com",
      // F13b: 4x-encoded path
      "/%2525252Fevil.com",
      "/%2525255Cevil.com",
      // F13c: disallowed internal/loop destinations & double slashes
      "/api/v1/assets",
      "/api/auth/logout",
      "/_next/static/chunk.js",
      "/en/auth/login",
      "/th/auth/reset-password",
      "/auth/login",
      "/en//evil.com",
      "/en//app",
      "/%ZZinvalid-percent",
      "/en/app\r\nSet-Cookie: evil=1",
      "/en/app\x00evil",
      "/en/app\x1fevil",
      "/en/app\x7fevil",
      "//evil.com@localhost/en/app",
      "/@evil.com",
      "/\t/evil.com",
    ];

    for (const attack of attacks) {
      expect(sanitizeRedirectPath(attack), `Expected blocked: ${JSON.stringify(attack)}`).toBe(
        DEFAULT_REDIRECT_PATH,
      );
    }
  });

  it("falls back safely when null, undefined, non-string, or invalid fallback is passed", () => {
    expect(sanitizeRedirectPath(null)).toBe(DEFAULT_REDIRECT_PATH);
    expect(sanitizeRedirectPath(undefined)).toBe(DEFAULT_REDIRECT_PATH);
    expect(sanitizeRedirectPath(123 as unknown as string)).toBe(DEFAULT_REDIRECT_PATH);
    expect(sanitizeRedirectPath("//evil.com", "/th/app")).toBe("/th/app");
    expect(sanitizeRedirectPath("//evil.com", "https://evil.com")).toBe(DEFAULT_REDIRECT_PATH);
  });

  it("PBT (F24): full binary/encoded adversarial generator always returns safe non-API/non-auth relative path and is idempotent", () => {
    const adversarial = fc.oneof(
      fc.string({ unit: "binary", maxLength: 150 }),
      fc
        .array(
          fc.constantFrom(
            "/",
            "//",
            "\\",
            "%2f",
            "%25",
            "%5c",
            "%00",
            "javascript:",
            "en",
            "th",
            "auth",
            "api",
            "app",
            "@",
            "?",
            "#",
          ),
          { maxLength: 12 },
        )
        .map((parts) => `/${parts.join("")}`),
    );

    fc.assert(
      fc.property(adversarial, (raw) => {
        const result = sanitizeRedirectPath(raw);
        expect(result.startsWith("/")).toBe(true);
        expect(result.includes("//")).toBe(false);
        expect(result.startsWith("/@")).toBe(false);
        expect(result.includes("\\")).toBe(false);
        expect(result.toLowerCase()).not.toMatch(/^\/api(?:\/|$)/);
        expect(result.toLowerCase()).not.toMatch(/^\/_next(?:\/|$)/);
        expect(result.toLowerCase()).not.toMatch(/^\/(?:(?:en|th)\/)?auth(?:\/|$)/);
        expect(
          Array.from(result).some((ch) => ch.charCodeAt(0) <= 0x1f || ch.charCodeAt(0) === 0x7f),
        ).toBe(false);
        expect(sanitizeRedirectPath(result)).toBe(result);
      }),
      { numRuns: 250 },
    );
  });
});
