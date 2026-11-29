import "server-only";
import { jwtVerify, SignJWT } from "jose";

export const JWT_ISSUER = "sentineldesk" as const;
export const JWT_AUDIENCE = "sentineldesk-web" as const;
export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const MFA_SETUP_TOKEN_TTL_SECONDS = 10 * 60;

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

const HEX_SECRET_RE = /^[0-9a-fA-F]{64,}$/;

function decodeSecretKey(secretHex: string): Uint8Array {
  if (!HEX_SECRET_RE.test(secretHex)) {
    throw new Error("JWT secret must be at least 64 hex characters (32 bytes).");
  }
  return Buffer.from(secretHex, "hex");
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= 256;
}

function isValidSessionVersion(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 1;
}

export async function signAccessToken(
  claims: Omit<AccessTokenClaims, "type">,
  secretHex: string,
  ttlSeconds = ACCESS_TOKEN_TTL_SECONDS,
): Promise<string> {
  const key = decodeSecretKey(secretHex);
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
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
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
  const key = decodeSecretKey(secretHex);
  const { payload } = await jwtVerify(token, key, {
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
    algorithms: ["HS256"],
  });

  if (payload.type !== "access") {
    throw new Error("Invalid JWT token type; expected access token.");
  }
  if (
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
  const key = decodeSecretKey(secretHex);
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({
    type: "mfa_setup",
    uid: claims.uid,
    sid: claims.sid,
    sessionVersion: claims.sessionVersion,
    uaHash: claims.uaHash,
  })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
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
  const key = decodeSecretKey(secretHex);
  const { payload } = await jwtVerify(token, key, {
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
    algorithms: ["HS256"],
  });

  if (payload.type !== "mfa_setup") {
    throw new Error("Invalid JWT token type; expected mfa_setup token.");
  }
  if (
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
