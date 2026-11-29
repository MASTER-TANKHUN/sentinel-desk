import { describe, expect, it } from "vitest";
import {
  generateCsrfToken,
  verifyCsrfRequest,
  verifyCsrfTokenFormatAndMac,
} from "@/server/security/csrf";

const CSRF_SECRET = "f0".repeat(32);
const ALT_SECRET = "0f".repeat(32);
const ORIGIN = "http://localhost:3000";

describe("csrf security module (ASVS 5.0 V3.5 / V4.1)", () => {
  it("generates and validates HMAC-signed CSRF tokens and rejects malformed or short-secret inputs", () => {
    const token = generateCsrfToken(CSRF_SECRET);
    expect(token).toMatch(/^[0-9a-f]{64}\.[0-9a-f]{64}$/);
    expect(verifyCsrfTokenFormatAndMac(token, CSRF_SECRET)).toBe(true);
    expect(verifyCsrfTokenFormatAndMac(token, ALT_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(undefined, CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("onlyonepart", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("a.b.c", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("forged.token", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(`${token}0`, CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(`0${token}`, CSRF_SECRET)).toBe(false);
    expect(() => generateCsrfToken("short")).toThrow(/64 hex/i);
  });

  it("allows safe methods (GET/HEAD/OPTIONS, case-insensitive) without CSRF token", () => {
    for (const method of ["GET", "get", "HEAD", "OPTIONS"]) {
      expect(
        verifyCsrfRequest({
          method,
          headers: {},
          cookieToken: undefined,
          allowedOrigin: ORIGIN,
          csrfSecretHex: CSRF_SECRET,
        }),
      ).toEqual({ ok: true });
    }
  });

  it("accepts valid same-origin JSON POST (Headers and plain object, Origin and Referer fallback, optional non-JSON)", () => {
    const token = generateCsrfToken(CSRF_SECRET);

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: new Headers({
          "content-type": "application/json; charset=utf-8",
          origin: ORIGIN,
          "sec-fetch-site": "same-origin",
          "x-csrf-token": token,
        }),
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: true });

    // Plain object headers (mixed case) + Referer fallback when Origin absent
    expect(
      verifyCsrfRequest({
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Referer: `${ORIGIN}/en/app/findings`,
          "X-CSRF-Token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: true });

    // Opt-out of JSON content-type enforcement when explicitly disabled
    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "multipart/form-data",
          origin: ORIGIN,
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        requireJsonContentType: false,
      }),
    ).toEqual({ ok: true });
  });

  it("returns exact failure reasons for every CSRF defense layer", () => {
    const token = generateCsrfToken(CSRF_SECRET);
    const otherToken = generateCsrfToken(CSRF_SECRET);
    const wrongSecretToken = generateCsrfToken(ALT_SECRET);

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: { "content-type": "text/plain", origin: ORIGIN, "x-csrf-token": token },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "INVALID_CONTENT_TYPE" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          "sec-fetch-site": "cross-site",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "CROSS_SITE_FETCH" });

    expect(
      verifyCsrfRequest({
        method: "DELETE",
        headers: {
          "content-type": "application/json",
          origin: "https://evil.example",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "ORIGIN_MISMATCH" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "not-a-url",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "ORIGIN_INVALID" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          referer: "https://evil.example/page",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "REFERER_MISMATCH" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          referer: ":::bad-url",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "REFERER_INVALID" });

    expect(
      verifyCsrfRequest({
        method: "PATCH",
        headers: { "content-type": "application/json", "x-csrf-token": token },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "MISSING_ORIGIN" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_MISSING_OR_MALFORMED" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          "x-csrf-token": wrongSecretToken,
        },
        cookieToken: wrongSecretToken,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_INVALID_SIGNATURE" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          "x-csrf-token": otherToken,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_MISMATCH" });
  });
});
