import "server-only";
import crypto from "node:crypto";
import { jwtVerify, SignJWT } from "jose";
import { isValidHexSecret32B } from "./hkdf";

export const JWT_ISSUER = "sentineldesk" as const;
export const JWT_AUDIENCE = "sentineldesk-web" as const;
export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const MFA_SETUP_TOKEN_TTL_SECONDS = 10 * 60;
export const ACCESS_TOKEN_TYP = "sd+access+jwt" as const;
export const MFA_SETUP_TOKEN_TYP = "sd+mfa-setup+jwt" as const;
export const MAX_JWT_LENGTH = 4096;

export type UserRole = "user" | "admin";

export interface AccessTokenClaims {
  type: "access";
  uid: string;
  sid: string;
  fid: string;
  role: UserRole;
  sessionVersion: number;
  uaHash: string;
}

export interface MfaSetupTokenClaims {
  type: "mfa_setup";
  uid: string;
  sid: string;
  sessionVersion: number;
  uaHash: string;
}

function deriveSigningKey(secretHex: string, domain: "access" | "mfa_setup"): Uint8Array {
  if (!isValidHexSecret32B(secretHex)) {
    throw new Error("JWT secret must be an even-length hex string (>= 64 hex chars).");
  }
  return crypto
    .createHmac("sha256", Buffer.from(secretHex, "hex"))
    .update(`sentineldesk:jwt:${domain}`, "utf8")
    .digest();
}

function assertValidTtl(ttlSeconds: number, maxTtl: number): void {
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > maxTtl) {
    throw new Error(`Invalid JWT ttlSeconds: must be an integer between 1 and ${maxTtl}.`);
  }
}

function assertBoundedTokenLength(token: string): void {
  if (token.length === 0 || token.length > MAX_JWT_LENGTH) {
    throw new Error(`Invalid JWT token length (max ${MAX_JWT_LENGTH}).`);
  }
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= 256;
}

function isValidSessionVersion(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
}

export async function signAccessToken(
  claims: Omit<AccessTokenClaims, "type">,
  secretHex: string,
  ttlSeconds = ACCESS_TOKEN_TTL_SECONDS,
): Promise<string> {
  assertValidTtl(ttlSeconds, ACCESS_TOKEN_TTL_SECONDS);
  const key = deriveSigningKey(secretHex, "access");
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({
    type: "access",
    uid: claims.uid,
    sid: claims.sid,
    fid: claims.fid,
    role: claims.role,
    sessionVersion: claims.sessionVersion,
    uaHash: claims.uaHash,
  })
    .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setSubject(claims.uid)
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + ttlSeconds)
    .sign(key);
}

export async function verifyAccessToken(
  token: string,
  secretHex: string,
): Promise<AccessTokenClaims> {
  assertBoundedTokenLength(token);
  const key = deriveSigningKey(secretHex, "access");
  const { payload } = await jwtVerify(token, key, {
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
    algorithms: ["HS256"],
    typ: ACCESS_TOKEN_TYP,
    requiredClaims: ["exp", "iat", "sub"],
    maxTokenAge: ACCESS_TOKEN_TTL_SECONDS,
    clockTolerance: 2,
  });

  if (payload.type !== "access") {
    throw new Error("Invalid JWT token type; expected access token.");
  }
  if (
    typeof payload.aud !== "string" ||
    payload.aud !== JWT_AUDIENCE ||
    !isNonEmptyString(payload.uid) ||
    payload.sub !== payload.uid ||
    !isNonEmptyString(payload.sid) ||
    !isNonEmptyString(payload.fid) ||
    !isNonEmptyString(payload.uaHash) ||
    !isValidSessionVersion(payload.sessionVersion) ||
    (payload.role !== "user" && payload.role !== "admin")
  ) {
    throw new Error("Malformed access token claims.");
  }

  return {
    type: "access",
    uid: payload.uid,
    sid: payload.sid,
    fid: payload.fid,
    role: payload.role,
    sessionVersion: payload.sessionVersion,
    uaHash: payload.uaHash,
  };
}

export async function signMfaSetupToken(
  claims: Omit<MfaSetupTokenClaims, "type">,
  secretHex: string,
  ttlSeconds = MFA_SETUP_TOKEN_TTL_SECONDS,
): Promise<string> {
  assertValidTtl(ttlSeconds, MFA_SETUP_TOKEN_TTL_SECONDS);
  const key = deriveSigningKey(secretHex, "mfa_setup");
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({
    type: "mfa_setup",
    uid: claims.uid,
    sid: claims.sid,
    sessionVersion: claims.sessionVersion,
    uaHash: claims.uaHash,
  })
    .setProtectedHeader({ alg: "HS256", typ: MFA_SETUP_TOKEN_TYP })
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setSubject(claims.uid)
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + ttlSeconds)
    .sign(key);
}

export async function verifyMfaSetupToken(
  token: string,
  secretHex: string,
): Promise<MfaSetupTokenClaims> {
  assertBoundedTokenLength(token);
  const key = deriveSigningKey(secretHex, "mfa_setup");
  const { payload } = await jwtVerify(token, key, {
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
    algorithms: ["HS256"],
    typ: MFA_SETUP_TOKEN_TYP,
    requiredClaims: ["exp", "iat", "sub"],
    maxTokenAge: MFA_SETUP_TOKEN_TTL_SECONDS,
    clockTolerance: 2,
  });

  if (payload.type !== "mfa_setup") {
    throw new Error("Invalid JWT token type; expected mfa_setup token.");
  }
  if (
    typeof payload.aud !== "string" ||
    payload.aud !== JWT_AUDIENCE ||
    !isNonEmptyString(payload.uid) ||
    payload.sub !== payload.uid ||
    !isNonEmptyString(payload.sid) ||
    !isNonEmptyString(payload.uaHash) ||
    !isValidSessionVersion(payload.sessionVersion)
  ) {
    throw new Error("Malformed mfa_setup token claims.");
  }

  return {
    type: "mfa_setup",
    uid: payload.uid,
    sid: payload.sid,
    sessionVersion: payload.sessionVersion,
    uaHash: payload.uaHash,
  };
}
