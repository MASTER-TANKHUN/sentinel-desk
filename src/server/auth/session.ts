import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { cookies, headers } from "next/headers";
import { getServerEnv } from "@/env";
import { getAdminDb } from "@/server/firebase/admin";
import { generateCsrfToken } from "@/server/security/csrf";
import type { EnvelopeCiphertext } from "@/server/security/envelope";
import { HKDF_PURPOSES, timingSafeEqualHex } from "@/server/security/hkdf";
import {
  signAccessToken,
  type UserRole,
  verifyAccessToken,
  verifyMfaSetupToken,
} from "@/server/security/jwt";
import { deriveServerPurposeKey } from "@/server/security/runtime";
import { COOKIE_NAMES } from "./cookies";
import {
  computeRefreshTokenMac,
  computeUaHash,
  formatRefreshCookieValue,
  generateOpaqueToken,
  hashTokenSha256,
  parseRefreshCookieValue,
} from "./helpers";

export const USER_REFRESH_TTL_MS = 7 * 24 * 60 * 60_000;
export const ADMIN_IDLE_TIMEOUT_MS = 15 * 60_000;
export const ADMIN_ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60_000;
export const STEP_UP_WINDOW_MS = 5 * 60_000;
export const USER_LAST_SEEN_THROTTLE_MS = 5 * 60_000;
export const ADMIN_LAST_SEEN_THROTTLE_MS = 3 * 60_000;
export const MAX_FIRESTORE_BATCH_WRITES = 400;

export type MfaMethod = "totp" | "passkey" | "backup";
export type UserStatus = "active" | "suspended" | "deleting";

export interface UserDocument {
  uid: string;
  email: string;
  passwordHash: string;
  passwordHistory: string[];
  defaultWorkspaceId: string;
  displayName: string;
  jobTitle?: string;
  bio?: string;
  avatarPreset?: string;
  locale: "en" | "th";
  role: UserRole;
  status: UserStatus;
  sessionVersion: number;
  emailVerified: boolean;
  mfaEnabled: boolean;
  totpSecretEnc?: EnvelopeCiphertext;
  totpLastAcceptedStep?: number;
  totpUsedHashes?: Array<{ hash: string; expiresAtMs: number }>;
  backupCodeHashes?: string[];
  activeResetTokenHash?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SessionFamilyDocument {
  familyId: string;
  uid: string;
  revokedAt: string | null;
  currentSid: string;
  updatedAt: string;
}

export interface SessionDocument {
  sessionId: string;
  uid: string;
  familyId: string;
  sessionVersion: number;
  refreshTokenHash: string;
  refreshTokenMac: string;
  uaHash: string;
  ipHash: string;
  mfaVerified: boolean;
  mfaMethod: MfaMethod;
  stepUpAt: string;
  userAgentSummary: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revokedAt: string | null;
  rotatedAt: string | null;
  replacedBySessionId: string | null;
  graceHitCount: number;
}

export class AuthError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(code: string, status = 401, message?: string) {
    super(message ?? code);
    this.name = "AuthError";
    this.code = code;
    this.status = status;
  }
}

export interface VerifiedSession {
  uid: string;
  sid: string;
  familyId: string;
  role: UserRole;
  email: string;
  displayName: string;
  defaultWorkspaceId: string;
  sessionVersion: number;
  mfaMethod: MfaMethod;
  stepUpAt: string;
  uaHash: string;
}

export interface VerifiedMfaSetupSession {
  uid: string;
  sid: string;
  email: string;
  displayName: string;
  sessionVersion: number;
  uaHash: string;
  mfaEnabled: boolean;
}

export interface CreateSessionInput {
  uid: string;
  role: UserRole;
  sessionVersion: number;
  uaHash: string;
  ipHash: string;
  userAgentSummary: string;
  mfaMethod: MfaMethod;
  familyId?: string;
  stepUpAt?: string;
}

export interface IssuedSessionTokens {
  sid: string;
  familyId: string;
  accessToken: string;
  refreshCookieValue: string;
  csrfToken: string;
}

export async function createSessionRecord(
  input: CreateSessionInput,
  deps: {
    db?: Firestore;
    jwtSecretHex?: string;
    csrfSecretHex?: string;
    refreshMacKey?: Buffer;
    now?: () => number;
  } = {},
): Promise<IssuedSessionTokens> {
  const db = deps.db ?? getAdminDb();
  const env = deps.jwtSecretHex && deps.csrfSecretHex ? null : getServerEnv();
  const jwtSecretHex = deps.jwtSecretHex ?? env?.JWT_ACCESS_SECRET ?? "";
  const csrfSecretHex = deps.csrfSecretHex ?? env?.CSRF_SECRET ?? "";
  const refreshMacKey = deps.refreshMacKey ?? deriveServerPurposeKey(HKDF_PURPOSES.REFRESH_MAC);
  const nowMs = (deps.now ?? (() => Date.now()))();
  const nowIso = new Date(nowMs).toISOString();

  const sid = `sid_${crypto.randomUUID()}`;
  const familyId = input.familyId ?? `fam_${crypto.randomUUID()}`;
  const refreshSecret = generateOpaqueToken(32);
  const refreshTokenHash = hashTokenSha256(refreshSecret);
  const refreshTokenMac = computeRefreshTokenMac(sid, refreshSecret, refreshMacKey);

  const ttlMs = input.role === "admin" ? ADMIN_ABSOLUTE_TIMEOUT_MS : USER_REFRESH_TTL_MS;
  const sessionDoc: SessionDocument = {
    sessionId: sid,
    uid: input.uid,
    familyId,
    sessionVersion: input.sessionVersion,
    refreshTokenHash,
    refreshTokenMac,
    uaHash: input.uaHash,
    ipHash: input.ipHash,
    mfaVerified: true,
    mfaMethod: input.mfaMethod,
    stepUpAt: input.stepUpAt ?? nowIso,
    userAgentSummary: input.userAgentSummary,
    createdAt: nowIso,
    lastSeenAt: nowIso,
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
    revokedAt: null,
    rotatedAt: null,
    replacedBySessionId: null,
    graceHitCount: 0,
  };

  const batch = db.batch();
  batch.set(db.collection("sessions").doc(sid), sessionDoc);
  batch.set(
    db.collection("session_families").doc(familyId),
    {
      familyId,
      uid: input.uid,
      revokedAt: null,
      currentSid: sid,
      updatedAt: nowIso,
    } satisfies SessionFamilyDocument,
    { merge: true },
  );
  await batch.commit();

  const accessToken = await signAccessToken(
    {
      uid: input.uid,
      sid,
      fid: familyId,
      role: input.role,
      sessionVersion: input.sessionVersion,
      uaHash: input.uaHash,
    },
    jwtSecretHex,
  );
  const csrfToken = generateCsrfToken(csrfSecretHex, sid);

  return {
    sid,
    familyId,
    accessToken,
    refreshCookieValue: formatRefreshCookieValue(sid, refreshSecret),
    csrfToken,
  };
}

export async function requireSessionCore(
  input: { accessToken: string | undefined; currentUaHash: string },
  deps: { db?: Firestore; jwtSecretHex?: string; now?: () => number } = {},
): Promise<VerifiedSession> {
  if (!input.accessToken) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const db = deps.db ?? getAdminDb();
  const jwtSecretHex = deps.jwtSecretHex ?? getServerEnv().JWT_ACCESS_SECRET;
  const nowMs = (deps.now ?? (() => Date.now()))();

  let claims: Awaited<ReturnType<typeof verifyAccessToken>>;
  try {
    claims = await verifyAccessToken(input.accessToken, jwtSecretHex);
  } catch {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  if (!timingSafeEqualHex(claims.uaHash, input.currentUaHash)) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const [userSnap, sessionSnap, familySnap] = await Promise.all([
    db.collection("users").doc(claims.uid).get(),
    db.collection("sessions").doc(claims.sid).get(),
    db.collection("session_families").doc(claims.fid).get(),
  ]);

  if (!userSnap.exists || !sessionSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  if (familySnap.exists) {
    const family = familySnap.data() as SessionFamilyDocument;
    if (family.revokedAt !== null) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
  }

  const user = userSnap.data() as UserDocument;
  const session = sessionSnap.data() as SessionDocument;

  if (
    user.status !== "active" ||
    !user.emailVerified ||
    !user.mfaEnabled ||
    user.sessionVersion !== claims.sessionVersion
  ) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  if (
    session.uid !== claims.uid ||
    session.familyId !== claims.fid ||
    session.sessionVersion !== claims.sessionVersion ||
    !session.mfaVerified ||
    session.revokedAt !== null ||
    session.rotatedAt !== null ||
    !timingSafeEqualHex(session.uaHash, input.currentUaHash)
  ) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const expiresMs = Date.parse(session.expiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    throw new AuthError("SESSION_EXPIRED", 401);
  }

  const lastSeenMs = Date.parse(session.lastSeenAt);
  const createdMs = Date.parse(session.createdAt);

  // ASVS 5.0 L3 Admin Session Timeouts: 15m idle / 8h absolute
  if (user.role === "admin") {
    if (
      !Number.isFinite(lastSeenMs) ||
      !Number.isFinite(createdMs) ||
      nowMs - lastSeenMs > ADMIN_IDLE_TIMEOUT_MS ||
      nowMs - createdMs > ADMIN_ABSOLUTE_TIMEOUT_MS
    ) {
      throw new AuthError("SESSION_EXPIRED", 401);
    }
  }

  const throttleMs =
    user.role === "admin" ? ADMIN_LAST_SEEN_THROTTLE_MS : USER_LAST_SEEN_THROTTLE_MS;
  if (!Number.isFinite(lastSeenMs) || nowMs - lastSeenMs >= throttleMs) {
    await db
      .collection("sessions")
      .doc(claims.sid)
      .update({ lastSeenAt: new Date(nowMs).toISOString() });
  }

  return {
    uid: user.uid,
    sid: session.sessionId,
    familyId: session.familyId,
    role: user.role,
    email: user.email,
    displayName: user.displayName,
    defaultWorkspaceId: user.defaultWorkspaceId,
    sessionVersion: user.sessionVersion,
    mfaMethod: session.mfaMethod,
    stepUpAt: session.stepUpAt,
    uaHash: session.uaHash,
  };
}

export async function requireAdminSessionCore(
  input: { accessToken: string | undefined; currentUaHash: string },
  deps: { db?: Firestore; jwtSecretHex?: string; now?: () => number } = {},
): Promise<VerifiedSession> {
  const session = await requireSessionCore(input, deps);
  if (session.role !== "admin") {
    throw new AuthError("FORBIDDEN", 403);
  }
  return session;
}

export function assertStepUpFresh(session: VerifiedSession, nowMs = Date.now()): void {
  const stepUpMs = Date.parse(session.stepUpAt);
  if (!Number.isFinite(stepUpMs) || nowMs - stepUpMs > STEP_UP_WINDOW_MS) {
    throw new AuthError("STEP_UP_REQUIRED", 403);
  }
}

export async function requireMfaSetupSessionCore(
  input: { mfaSetupToken: string | undefined; currentUaHash: string },
  deps: { db?: Firestore; jwtSecretHex?: string } = {},
): Promise<VerifiedMfaSetupSession> {
  if (!input.mfaSetupToken) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const db = deps.db ?? getAdminDb();
  const jwtSecretHex = deps.jwtSecretHex ?? getServerEnv().JWT_ACCESS_SECRET;

  let claims: Awaited<ReturnType<typeof verifyMfaSetupToken>>;
  try {
    claims = await verifyMfaSetupToken(input.mfaSetupToken, jwtSecretHex);
  } catch {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  if (!timingSafeEqualHex(claims.uaHash, input.currentUaHash)) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const userSnap = await db.collection("users").doc(claims.uid).get();
  if (!userSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const user = userSnap.data() as UserDocument;
  if (
    user.status !== "active" ||
    !user.emailVerified ||
    user.mfaEnabled ||
    user.sessionVersion !== claims.sessionVersion
  ) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  return {
    uid: user.uid,
    sid: claims.sid,
    email: user.email,
    displayName: user.displayName,
    sessionVersion: user.sessionVersion,
    uaHash: claims.uaHash,
    mfaEnabled: user.mfaEnabled,
  };
}

export async function revokeSessionById(
  sid: string,
  deps: { db?: Firestore; now?: () => number } = {},
): Promise<void> {
  const db = deps.db ?? getAdminDb();
  const nowIso = new Date((deps.now ?? (() => Date.now()))()).toISOString();
  const ref = db.collection("sessions").doc(sid);
  const snap = await ref.get();
  if (snap.exists) {
    await ref.update({ revokedAt: nowIso });
  }
}

export async function verifyRefreshCookieForSessionBinding(
  input: { rawRefreshCookie: string | undefined; currentUaHash: string },
  deps: { db?: Firestore; refreshMacKey?: Buffer; now?: () => number } = {},
): Promise<{ sid: string; uid: string; familyId: string } | null> {
  const parsed = parseRefreshCookieValue(input.rawRefreshCookie);
  if (!parsed) {
    return null;
  }
  const db = deps.db ?? getAdminDb();
  const refreshMacKey = deps.refreshMacKey ?? deriveServerPurposeKey(HKDF_PURPOSES.REFRESH_MAC);
  const nowMs = (deps.now ?? (() => Date.now()))();

  const sessionSnap = await db.collection("sessions").doc(parsed.sid).get();
  if (!sessionSnap.exists) {
    return null;
  }
  const session = sessionSnap.data() as SessionDocument;
  const providedHash = hashTokenSha256(parsed.secret);
  const providedMac = computeRefreshTokenMac(parsed.sid, parsed.secret, refreshMacKey);
  if (
    !timingSafeEqualHex(session.refreshTokenHash, providedHash) ||
    !timingSafeEqualHex(session.refreshTokenMac, providedMac) ||
    !timingSafeEqualHex(session.uaHash, input.currentUaHash) ||
    session.revokedAt !== null ||
    session.rotatedAt !== null ||
    !session.mfaVerified
  ) {
    return null;
  }

  const expiresMs = Date.parse(session.expiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    return null;
  }

  const [userSnap, familySnap] = await Promise.all([
    db.collection("users").doc(session.uid).get(),
    db.collection("session_families").doc(session.familyId).get(),
  ]);
  if (!userSnap.exists) {
    return null;
  }
  if (familySnap.exists && (familySnap.data() as SessionFamilyDocument).revokedAt !== null) {
    return null;
  }
  const user = userSnap.data() as UserDocument;
  if (
    user.status !== "active" ||
    !user.emailVerified ||
    !user.mfaEnabled ||
    user.sessionVersion !== session.sessionVersion
  ) {
    return null;
  }

  return { sid: session.sessionId, uid: user.uid, familyId: session.familyId };
}

async function commitUpdatesInChunks(
  db: Firestore,
  refs: Array<FirebaseFirestore.DocumentReference>,
  patch: Record<string, unknown>,
): Promise<void> {
  // Stryker disable next-line UpdateOperator,ConditionalExpression: strictly positive chunk stride prevents infinite-loop swap spikes
  for (let i = 0; i < refs.length; i += MAX_FIRESTORE_BATCH_WRITES) {
    const chunk = refs.slice(i, i + MAX_FIRESTORE_BATCH_WRITES);
    const batch = db.batch();
    for (const ref of chunk) {
      batch.update(ref, patch);
    }
    await batch.commit();
  }
}

export async function revokeTokenFamily(
  familyId: string,
  deps: { db?: Firestore; now?: () => number } = {},
): Promise<number> {
  const db = deps.db ?? getAdminDb();
  const nowIso = new Date((deps.now ?? (() => Date.now()))()).toISOString();

  await db.collection("session_families").doc(familyId).set(
    {
      familyId,
      revokedAt: nowIso,
      updatedAt: nowIso,
    },
    { merge: true },
  );

  const snap = await db.collection("sessions").where("familyId", "==", familyId).get();
  if (snap.empty) {
    return 0;
  }

  const toRevoke = snap.docs
    .filter((doc) => !(doc.data() as SessionDocument).revokedAt)
    .map((doc) => doc.ref);
  if (toRevoke.length > 0) {
    await commitUpdatesInChunks(db, toRevoke, { revokedAt: nowIso });
  }
  return toRevoke.length;
}

export async function revokeAllUserSessions(
  uid: string,
  deps: { db?: Firestore; now?: () => number; bumpSessionVersion?: boolean } = {},
): Promise<number> {
  const db = deps.db ?? getAdminDb();
  const nowIso = new Date((deps.now ?? (() => Date.now()))()).toISOString();
  const shouldBump = deps.bumpSessionVersion !== false;

  let nextVersion = 1;
  if (shouldBump) {
    nextVersion = await db.runTransaction(async (tx) => {
      const userRef = db.collection("users").doc(uid);
      const snap = await tx.get(userRef);
      if (!snap.exists) {
        throw new AuthError("NOT_FOUND", 404);
      }
      const user = snap.data() as UserDocument;
      const bumped = (user.sessionVersion ?? 1) + 1;
      tx.update(userRef, { sessionVersion: bumped, updatedAt: nowIso });
      return bumped;
    });
  } else {
    const userSnap = await db.collection("users").doc(uid).get();
    if (userSnap.exists) {
      nextVersion = (userSnap.data() as UserDocument).sessionVersion ?? 1;
    }
  }

  const [sessionsSnap, familiesSnap] = await Promise.all([
    db.collection("sessions").where("uid", "==", uid).get(),
    db.collection("session_families").where("uid", "==", uid).get(),
  ]);

  if (!familiesSnap.empty) {
    const openFamilies = familiesSnap.docs
      .filter((doc) => !(doc.data() as SessionFamilyDocument).revokedAt)
      .map((doc) => doc.ref);
    if (openFamilies.length > 0) {
      await commitUpdatesInChunks(db, openFamilies, { revokedAt: nowIso, updatedAt: nowIso });
    }
  }

  if (!sessionsSnap.empty) {
    const openSessions = sessionsSnap.docs
      .filter((doc) => !(doc.data() as SessionDocument).revokedAt)
      .map((doc) => doc.ref);
    if (openSessions.length > 0) {
      await commitUpdatesInChunks(db, openSessions, { revokedAt: nowIso });
    }
  }

  return nextVersion;
}

export async function requireSession(): Promise<VerifiedSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireSessionCore({
    accessToken: cookieStore.get(COOKIE_NAMES.access)?.value,
    currentUaHash,
  });
}

export async function requireAdminSession(): Promise<VerifiedSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireAdminSessionCore({
    accessToken: cookieStore.get(COOKIE_NAMES.access)?.value,
    currentUaHash,
  });
}

export async function requireMfaSetupSession(): Promise<VerifiedMfaSetupSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireMfaSetupSessionCore({
    mfaSetupToken: cookieStore.get(COOKIE_NAMES.mfaSetup)?.value,
    currentUaHash,
  });
}
