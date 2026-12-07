import "server-only";
import type { NextResponse } from "next/server";
import { hmacHex, timingSafeEqualHex } from "@/server/security/hkdf";
import { ACCESS_TOKEN_TTL_SECONDS, MFA_SETUP_TOKEN_TTL_SECONDS } from "@/server/security/jwt";

export const COOKIE_NAMES = {
  access: "sd_access",
  refresh: "sd_refresh",
  mfaSetup: "sd_mfa_setup",
  csrf: "sd_csrf",
  webauthnChallenge: "sd_webauthn_ch",
} as const;

export const REFRESH_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
export const WEBAUTHN_COOKIE_MAX_AGE_SECONDS = 5 * 60;

const SAFE_CHALLENGE_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;

export function shouldUseSecureCookies(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const isVercel = env.VERCEL === "1" || Boolean(env.VERCEL_ENV);
  const isRealProd = env.NODE_ENV === "production" && env.LOCAL_PENTEST_MODE !== "true";
  if (isVercel || isRealProd) {
    return true;
  }
  return env.ALLOW_INSECURE_LOCAL_COOKIES !== "true";
}

export function signWebAuthnChallengeCookie(challengeId: string, hmacKey: Buffer): string {
  if (!SAFE_CHALLENGE_ID_RE.test(challengeId)) {
    throw new Error("Invalid WebAuthn challengeId format.");
  }
  const sig = hmacHex(hmacKey, `webauthn-ch:v1:${challengeId}`);
  return `${challengeId}.${sig}`;
}

export function verifyWebAuthnChallengeCookie(
  rawCookie: string | undefined,
  hmacKey: Buffer,
): string | null {
  if (!rawCookie) {
    return null;
  }
  const dotIdx = rawCookie.indexOf(".");
  if (dotIdx <= 0 || rawCookie.indexOf(".", dotIdx + 1) !== -1) {
    return null;
  }
  const challengeId = rawCookie.slice(0, dotIdx);
  const providedSig = rawCookie.slice(dotIdx + 1);
  if (!SAFE_CHALLENGE_ID_RE.test(challengeId) || providedSig.length !== 64) {
    return null;
  }
  const expectedSig = hmacHex(hmacKey, `webauthn-ch:v1:${challengeId}`);
  return timingSafeEqualHex(providedSig, expectedSig) ? challengeId : null;
}

export function applySessionCookies(
  response: NextResponse,
  tokens: { accessToken: string; refreshCookieValue: string; csrfToken: string },
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.access, tokens.accessToken, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: ACCESS_TOKEN_TTL_SECONDS,
  });
  response.cookies.set(COOKIE_NAMES.refresh, tokens.refreshCookieValue, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
  });
  response.cookies.set(COOKIE_NAMES.csrf, tokens.csrfToken, {
    httpOnly: false,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
  });
  // Always clear pre-MFA setup cookie once full session is issued
  response.cookies.set(COOKIE_NAMES.mfaSetup, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
}

export function applyMfaSetupCookie(
  response: NextResponse,
  mfaSetupToken: string,
  csrfToken: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  // P2-02: Clear any prior session cookies to eliminate shared-browser cross-account confusion
  response.cookies.set(COOKIE_NAMES.access, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.refresh, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.webauthnChallenge, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.mfaSetup, mfaSetupToken, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: MFA_SETUP_TOKEN_TTL_SECONDS,
  });
  response.cookies.set(COOKIE_NAMES.csrf, csrfToken, {
    httpOnly: false,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
  });
}

export function clearStaleAuthCookiesForMfaVerify(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.access, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.refresh, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.mfaSetup, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.webauthnChallenge, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
}

export function applyCsrfCookie(
  response: NextResponse,
  csrfToken: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.csrf, csrfToken, {
    httpOnly: false,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
  });
}

export function applyWebAuthnChallengeCookie(
  response: NextResponse,
  signedCookieValue: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.webauthnChallenge, signedCookieValue, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: WEBAUTHN_COOKIE_MAX_AGE_SECONDS,
  });
}

export function clearWebAuthnChallengeCookie(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.webauthnChallenge, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
}

export function clearAllAuthCookies(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  response.cookies.set(COOKIE_NAMES.access, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.refresh, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.mfaSetup, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.webauthnChallenge, "", {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/api/auth",
    maxAge: 0,
  });
  response.cookies.set(COOKIE_NAMES.csrf, "", {
    httpOnly: false,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
}
