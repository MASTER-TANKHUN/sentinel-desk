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

  it("blocks classic, double/triple-encoded, control-char, and oversized open-redirect bypass vectors", () => {
    const attacks = [
      "",
      "   ",
      `/${"a".repeat(2048)}`, // > 2048 chars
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

  it("PBT: output is always single-slash relative, contains no control chars/backslashes, and is idempotent", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 150 }), (raw) => {
        const result = sanitizeRedirectPath(raw);
        expect(result.startsWith("/")).toBe(true);
        expect(result.startsWith("//")).toBe(false);
        expect(result.startsWith("/@")).toBe(false);
        expect(result.includes("\\")).toBe(false);
        expect(
          Array.from(result).some((ch) => ch.charCodeAt(0) <= 0x1f || ch.charCodeAt(0) === 0x7f),
        ).toBe(false);
        expect(sanitizeRedirectPath(result)).toBe(result);
      }),
      { numRuns: 200 },
    );
  });
});
