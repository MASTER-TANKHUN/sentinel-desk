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
  it("generates and validates session-bound HMAC-signed CSRF tokens and rejects odd-length or mismatched bindings (F15a, F22)", () => {
    const anonToken = generateCsrfToken(CSRF_SECRET);
    const sidToken = generateCsrfToken(CSRF_SECRET, "sid-1");

    expect(anonToken).toMatch(/^[0-9a-f]{64}\.[0-9a-f]{64}$/);
    expect(verifyCsrfTokenFormatAndMac(anonToken, CSRF_SECRET)).toBe(true);
    expect(verifyCsrfTokenFormatAndMac(sidToken, CSRF_SECRET, "sid-1")).toBe(true);

    // Session binding isolation (F15a)
    expect(verifyCsrfTokenFormatAndMac(sidToken, CSRF_SECRET, "sid-2")).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(sidToken, CSRF_SECRET, "anon")).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(anonToken, CSRF_SECRET, "sid-1")).toBe(false);

    expect(verifyCsrfTokenFormatAndMac(anonToken, ALT_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(undefined, CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("onlyonepart", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("a.b.c", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac("forged.token", CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(`${anonToken}0`, CSRF_SECRET)).toBe(false);
    expect(verifyCsrfTokenFormatAndMac(`0${anonToken}`, CSRF_SECRET)).toBe(false);
    expect(() => generateCsrfToken("short")).toThrow(/hex/i);
    expect(() => generateCsrfToken(`${CSRF_SECRET}0`)).toThrow(/hex/i);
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

  it("accepts valid same-origin JSON POST with matching sessionBinding (Headers, plain object, Referer fallback, optional non-JSON)", () => {
    const token = generateCsrfToken(CSRF_SECRET, "sid-user-1");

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
        sessionBinding: "sid-user-1",
      }),
    ).toEqual({ ok: true });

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
        sessionBinding: "sid-user-1",
      }),
    ).toEqual({ ok: true });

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
        sessionBinding: "sid-user-1",
        requireJsonContentType: false,
      }),
    ).toEqual({ ok: true });
  });

  it("rejects duplicate Content-Type, userinfo/path Origin, non-HTTP allowedOrigin, cross-session token, and every CSRF failure layer (F15a-c)", () => {
    const token = generateCsrfToken(CSRF_SECRET, "sid-1");
    const otherToken = generateCsrfToken(CSRF_SECRET, "sid-1");
    const wrongSessionToken = generateCsrfToken(CSRF_SECRET, "sid-2");
    const wrongSecretToken = generateCsrfToken(ALT_SECRET, "sid-1");

    // Non-HTTP(S) allowedOrigin must fail closed
    expect(() =>
      verifyCsrfRequest({
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN, "x-csrf-token": token },
        cookieToken: token,
        allowedOrigin: "data:text/html,x",
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toThrow(/allowedOrigin/i);

    // Duplicate Content-Type header (F15c)
    const dupCtHeaders = new Headers({ origin: ORIGIN, "x-csrf-token": token });
    dupCtHeaders.append("content-type", "application/json; charset=utf-8");
    dupCtHeaders.append("content-type", "text/plain");
    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: dupCtHeaders,
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "INVALID_CONTENT_TYPE" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: { "content-type": "text/plain", origin: ORIGIN, "x-csrf-token": token },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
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
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "CROSS_SITE_FETCH" });

    // Origin with userinfo/path or trailing slash rejected strictly (F15b)
    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://user:pass@localhost:3000/path",
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "ORIGIN_MISMATCH" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: `${ORIGIN}/`,
          "x-csrf-token": token,
        },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "ORIGIN_MISMATCH" });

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
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "ORIGIN_MISMATCH" });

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
        sessionBinding: "sid-1",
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
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "REFERER_INVALID" });

    expect(
      verifyCsrfRequest({
        method: "PATCH",
        headers: { "content-type": "application/json", "x-csrf-token": token },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "MISSING_ORIGIN" });

    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN },
        cookieToken: token,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_MISSING_OR_MALFORMED" });

    // Cross-session token rejected (F15a)
    expect(
      verifyCsrfRequest({
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          "x-csrf-token": wrongSessionToken,
        },
        cookieToken: wrongSessionToken,
        allowedOrigin: ORIGIN,
        csrfSecretHex: CSRF_SECRET,
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_INVALID_SIGNATURE" });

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
        sessionBinding: "sid-1",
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
        sessionBinding: "sid-1",
      }),
    ).toEqual({ ok: false, reason: "CSRF_TOKEN_MISMATCH" });
  });
});
