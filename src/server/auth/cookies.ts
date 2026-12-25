import "server-only";
import crypto from "node:crypto";
import type { NextResponse } from "next/server";
import { isRealProductionRuntime } from "@/env";
import { hmacHex, timingSafeEqualHex } from "@/server/security/hkdf";
import { ACCESS_TOKEN_TTL_SECONDS, MFA_SETUP_TOKEN_TTL_SECONDS } from "@/server/security/jwt";
import { decodeStrictBase64Url } from "@/server/security/kms";
import { DEVICE_COOKIE_MAX_AGE_SECONDS } from "./device";

export const COOKIE_NAMES = {
  access: "sd_access",
  refresh: "sd_refresh",
  mfaSetup: "sd_mfa_setup",
  csrf: "sd_csrf",
  webauthnChallenge: "sd_webauthn_ch",
  device: "sd_device",
} as const;

export const SECURE_COOKIE_NAMES = {
  access: "__Host-sd_access",
  refresh: "__Secure-sd_refresh",
  mfaSetup: "__Host-sd_mfa_setup",
  csrf: "__Host-sd_csrf",
  webauthnChallenge: "__Secure-sd_webauthn_ch",
  device: "__Host-sd_device",
} as const;

export type AuthCookieKey = keyof typeof COOKIE_NAMES;

export function getCookieNames(secure: boolean): Record<AuthCookieKey, string> {
  return secure ? SECURE_COOKIE_NAMES : COOKIE_NAMES;
}

interface CookieReader {
  get(name: string): { value: string } | undefined;
}

export function getAuthCookieValue(
  store: CookieReader,
  key: AuthCookieKey,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | undefined {
  const secure = shouldUseSecureCookies(env);
  const names = getCookieNames(secure);
  return store.get(names[key])?.value;
}

const COOKIE_SPEC: Record<AuthCookieKey, { httpOnly: boolean; path: string }> = {
  access: { httpOnly: true, path: "/" },
  refresh: { httpOnly: true, path: "/api/auth" },
  mfaSetup: { httpOnly: true, path: "/" },
  csrf: { httpOnly: false, path: "/" },
  webauthnChallenge: { httpOnly: true, path: "/api/auth" },
  device: { httpOnly: true, path: "/" },
};

function setAuthCookie(
  response: NextResponse,
  key: AuthCookieKey,
  value: string,
  maxAge: number,
  secure: boolean,
): void {
  const spec = COOKIE_SPEC[key];
  const name = getCookieNames(secure)[key];
  response.cookies.set(name, value, {
    httpOnly: spec.httpOnly,
    secure,
    sameSite: "strict",
    path: spec.path,
    maxAge,
  });
}

export const REFRESH_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
export const WEBAUTHN_COOKIE_MAX_AGE_SECONDS = 5 * 60;

const SAFE_CHALLENGE_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;

export function shouldUseSecureCookies(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (isRealProductionRuntime(env)) {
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

export const WEBAUTHN_SEAL_COOKIE_PREFIX = "seal.";
const SEAL_IV_LEN = 12;
const SEAL_TAG_LEN = 16;
const SEAL_AAD = Buffer.from("sentineldesk:webauthn-seal:v1", "utf8");

export interface SealedWebAuthnAuthChallenge {
  challenge: string;
  uaHash: string;
  expMs: number;
  flow: "authenticate";
}

/**
 * OPUS-08 / M7: Seals a discoverable WebAuthn authentication challenge into an authenticated
 * AES-256-GCM cookie so unauthenticated `/passkeys/login/options` requires zero Firestore writes.
 */
export function sealWebAuthnChallengeCookie(
  payload: SealedWebAuthnAuthChallenge,
  sealKey: Buffer,
): string {
  if (sealKey.length !== 32) {
    throw new Error("WebAuthn seal key must be exactly 32 bytes.");
  }
  const iv = crypto.randomBytes(SEAL_IV_LEN);
  const cipher = crypto.createCipheriv("aes-256-gcm", sealKey, iv);
  cipher.setAAD(SEAL_AAD);
  const plaintext = Buffer.from(
    JSON.stringify({
      c: payload.challenge,
      u: payload.uaHash,
      e: payload.expMs,
      f: payload.flow,
    }),
    "utf8",
  );
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${WEBAUTHN_SEAL_COOKIE_PREFIX}${Buffer.concat([iv, tag, encrypted]).toString("base64url")}`;
}

export function unsealWebAuthnChallengeCookie(
  rawCookie: string | undefined,
  sealKey: Buffer,
  nowMs: number,
): SealedWebAuthnAuthChallenge | null {
  if (!rawCookie?.startsWith(WEBAUTHN_SEAL_COOKIE_PREFIX) || sealKey.length !== 32) {
    return null;
  }
  const encoded = rawCookie.slice(WEBAUTHN_SEAL_COOKIE_PREFIX.length);
  if (encoded.length === 0 || encoded.length > 2048) {
    return null;
  }
  let raw: Buffer;
  try {
    raw = decodeStrictBase64Url(encoded, "sealedWebAuthnChallenge");
  } catch {
    return null;
  }
  if (raw.length <= SEAL_IV_LEN + SEAL_TAG_LEN) {
    return null;
  }
  const iv = raw.subarray(0, SEAL_IV_LEN);
  const tag = raw.subarray(SEAL_IV_LEN, SEAL_IV_LEN + SEAL_TAG_LEN);
  const ciphertext = raw.subarray(SEAL_IV_LEN + SEAL_TAG_LEN);
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", sealKey, iv);
    decipher.setAAD(SEAL_AAD);
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    const parsed = JSON.parse(json) as {
      c?: unknown;
      u?: unknown;
      e?: unknown;
      f?: unknown;
    };
    if (
      typeof parsed.c !== "string" ||
      parsed.c.length < 16 ||
      parsed.c.length > 256 ||
      typeof parsed.u !== "string" ||
      parsed.u.length !== 64 ||
      typeof parsed.e !== "number" ||
      !Number.isFinite(parsed.e) ||
      parsed.e <= nowMs ||
      parsed.f !== "authenticate"
    ) {
      return null;
    }
    return {
      challenge: parsed.c,
      uaHash: parsed.u,
      expMs: parsed.e,
      flow: "authenticate",
    };
  } catch {
    return null;
  }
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
  tokens: {
    accessToken: string;
    refreshCookieValue: string;
    csrfToken: string;
    deviceToken?: string;
  },
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(response, "access", tokens.accessToken, ACCESS_TOKEN_TTL_SECONDS, secure);
  setAuthCookie(
    response,
    "refresh",
    tokens.refreshCookieValue,
    REFRESH_COOKIE_MAX_AGE_SECONDS,
    secure,
  );
  setAuthCookie(response, "csrf", tokens.csrfToken, REFRESH_COOKIE_MAX_AGE_SECONDS, secure);
  // Always clear pre-MFA setup cookie once full session is issued
  setAuthCookie(response, "mfaSetup", "", 0, secure);
  if (tokens.deviceToken) {
    applyDeviceCookie(response, tokens.deviceToken, env);
  }
}

/** Survives logout on purpose: it identifies the browser, not a session. */
export function applyDeviceCookie(
  response: NextResponse,
  deviceToken: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  setAuthCookie(
    response,
    "device",
    deviceToken,
    DEVICE_COOKIE_MAX_AGE_SECONDS,
    shouldUseSecureCookies(env),
  );
}

export function applyMfaSetupCookie(
  response: NextResponse,
  mfaSetupToken: string,
  csrfToken: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  // P2-02: Clear any prior session cookies to eliminate shared-browser cross-account confusion
  setAuthCookie(response, "access", "", 0, secure);
  setAuthCookie(response, "refresh", "", 0, secure);
  setAuthCookie(response, "webauthnChallenge", "", 0, secure);
  setAuthCookie(response, "mfaSetup", mfaSetupToken, MFA_SETUP_TOKEN_TTL_SECONDS, secure);
  setAuthCookie(response, "csrf", csrfToken, REFRESH_COOKIE_MAX_AGE_SECONDS, secure);
}

export function clearStaleAuthCookiesForMfaVerify(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(response, "access", "", 0, secure);
  setAuthCookie(response, "refresh", "", 0, secure);
  setAuthCookie(response, "mfaSetup", "", 0, secure);
  setAuthCookie(response, "webauthnChallenge", "", 0, secure);
}

export function applyCsrfCookie(
  response: NextResponse,
  csrfToken: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(response, "csrf", csrfToken, REFRESH_COOKIE_MAX_AGE_SECONDS, secure);
}

export function applyWebAuthnChallengeCookie(
  response: NextResponse,
  signedCookieValue: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(
    response,
    "webauthnChallenge",
    signedCookieValue,
    WEBAUTHN_COOKIE_MAX_AGE_SECONDS,
    secure,
  );
}

export function clearWebAuthnChallengeCookie(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(response, "webauthnChallenge", "", 0, secure);
}

export function clearAllAuthCookies(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const secure = shouldUseSecureCookies(env);
  setAuthCookie(response, "access", "", 0, secure);
  setAuthCookie(response, "refresh", "", 0, secure);
  setAuthCookie(response, "mfaSetup", "", 0, secure);
  setAuthCookie(response, "webauthnChallenge", "", 0, secure);
  setAuthCookie(response, "csrf", "", 0, secure);
}

/** Used on PDPA account deletion so no browser cookie outlives a deleted account. */
export function clearDeviceCookie(
  response: NextResponse,
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  setAuthCookie(response, "device", "", 0, shouldUseSecureCookies(env));
}
