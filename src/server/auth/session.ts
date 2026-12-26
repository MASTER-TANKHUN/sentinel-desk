import "server-only";
import crypto from "node:crypto";
import type { Firestore, Timestamp, Transaction } from "firebase-admin/firestore";
import { cookies, headers } from "next/headers";
import { getServerEnv } from "@/env";
import { getAdminDb, ttlAtFromMs } from "@/server/firebase/admin";
import { generateCsrfToken } from "@/server/security/csrf";
import type { EnvelopeCiphertext } from "@/server/security/envelope";
import { HKDF_PURPOSES, hmacHex, timingSafeEqualHex } from "@/server/security/hkdf";
import {
  signAccessToken,
  type UserRole,
  verifyAccessToken,
  verifyMfaSetupToken,
} from "@/server/security/jwt";
import { getSecurityLogger } from "@/server/security/logger";
import { deriveServerPurposeKey } from "@/server/security/runtime";
import { getAuthCookieValue } from "./cookies";
import { issueDeviceToken } from "./device";
import {
  computeRefreshTokenMac,
  computeUaHash,
  formatRefreshCookieValue,
  generateOpaqueToken,
  hashTokenSha256,
  parseRefreshCookieValue,
} from "./helpers";

export const USER_REFRESH_TTL_MS = 7 * 24 * 60 * 60_000;
export const USER_ABSOLUTE_TIMEOUT_MS = 30 * 24 * 60 * 60_000;
export const ADMIN_IDLE_TIMEOUT_MS = 15 * 60_000;
export const ADMIN_ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60_000;
export const STEP_UP_WINDOW_MS = 5 * 60_000;
export const RECOVERY_ENROLLMENT_PROBATION_MS = 24 * 60 * 60_000;
export const USER_LAST_SEEN_THROTTLE_MS = 5 * 60_000;
export const ADMIN_LAST_SEEN_THROTTLE_MS = 3 * 60_000;
export const MAX_FIRESTORE_BATCH_WRITES = 400;

export type MfaMethod = "totp" | "passkey" | "backup";
export type StepUpScope = "full" | "mfa_enroll";
export type UserStatus = "active" | "suspended" | "deleting";
export type SessionRevokeReason =
  | "logout"
  | "password_reset"
  | "admin"
  | "ua_changed"
  | "replay"
  | "superseded";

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
  mfaFailedCount?: number;
  mfaLockedUntil?: string | null;
  totpSecretEnc?: EnvelopeCiphertext | null;
  totpLastAcceptedStep?: number | null;
  totpUsedHashes?: Array<{ hash: string; expiresAtMs: number }>;
  /** Set when TOTP was enrolled during backup-code recovery ("mfa_enroll"); blocks full step-up elevation for 24h. */
  totpRecoveryRestrictedUntil?: string | null;
  backupCodeHashes?: string[];
  activeResetTokenHash?: string | null;
  activeChangeEmailTokenHash?: string | null;
  activeMfaDisableTokenHash?: string | null;
  /** Blocks chaining a new email change to an unrelated address during an active 72h revert window (SEC-02). */
  emailChangeCooldownUntil?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SessionFamilyDocument {
  familyId: string;
  uid: string;
  revokedAt: string | null;
  revokedReason?: SessionRevokeReason | null;
  currentSid: string;
  updatedAt: string;
  ttlAt?: Timestamp;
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
  /** Backup-code sign-ins start with "mfa_enroll" (new device setup only); real TOTP/passkey step-up upgrades to "full". */
  stepUpScope?: StepUpScope;
  userAgentSummary: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  ttlAt?: Timestamp;
  revokedAt: string | null;
  revokedReason?: SessionRevokeReason | null;
  rotatedAt: string | null;
  /** Immutable timestamp of the first rotation of this session; bounds undelivered re-issue recovery (D10). */
  firstRotatedAt?: string | null;
  /** Count of undelivered rotation re-issues performed from this session (capped at 2 per D10). */
  reissueCount?: number;
  replacedBySessionId: string | null;
  graceHitCount: number;
  /** Set on rotation successors only: null until their first use proves the browser received them. */
  activatedAt?: string | null;
}

export class AuthError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(code: string, status = 401, message?: string, retryAfterSeconds?: number) {
    super(message ?? code);
    this.name = "AuthError";
    this.code = code;
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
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
  stepUpScope?: StepUpScope;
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
  stepUpScope?: StepUpScope;
}

export interface IssuedSessionTokens {
  sid: string;
  familyId: string;
  accessToken: string;
  refreshCookieValue: string;
  csrfToken: string;
  /** Present only when the user just completed a full sign-in. */
  deviceToken?: string;
}

export interface PreparedSessionSecrets {
  sid: string;
  familyId: string;
  refreshSecret: string;
  refreshTokenHash: string;
  refreshTokenMac: string;
}

/**
 * Generates session IDs, refresh secret, and MAC BEFORE a Firestore transaction so
 * retries are idempotent and enrollment/MFA transactions can commit sessions atomically (OPUS-15).
 */
export function prepareSessionSecrets(
  refreshMacKey: Buffer,
  familyId?: string,
): PreparedSessionSecrets {
  const sid = `sid_${crypto.randomUUID()}`;
  const resolvedFamilyId = familyId ?? `fam_${crypto.randomUUID()}`;
  const refreshSecret = generateOpaqueToken(32);
  const refreshTokenHash = hashTokenSha256(refreshSecret);
  const refreshTokenMac = computeRefreshTokenMac(sid, refreshSecret, refreshMacKey);
  return {
    sid,
    familyId: resolvedFamilyId,
    refreshSecret,
    refreshTokenHash,
    refreshTokenMac,
  };
}

export function resolveSessionStepUpScope(session: {
  mfaMethod?: MfaMethod;
  stepUpScope?: StepUpScope;
}): StepUpScope {
  if (session.stepUpScope === "full" || session.stepUpScope === "mfa_enroll") {
    return session.stepUpScope;
  }
  return session.mfaMethod === "backup" ? "mfa_enroll" : "full";
}

export function isRecoveryProbationActive(
  restrictedUntil: string | null | undefined,
  nowMs: number,
): boolean {
  if (typeof restrictedUntil !== "string" || restrictedUntil.length === 0) {
    return false;
  }
  const untilMs = Date.parse(restrictedUntil);
  return Number.isFinite(untilMs) && untilMs > nowMs;
}

export function writeSessionInTx(
  tx: Transaction,
  db: Firestore,
  input: CreateSessionInput,
  secrets: PreparedSessionSecrets,
  nowMs: number,
): void {
  const nowIso = new Date(nowMs).toISOString();
  const ttlMs = input.role === "admin" ? ADMIN_ABSOLUTE_TIMEOUT_MS : USER_REFRESH_TTL_MS;
  const expiresMs = nowMs + ttlMs;
  const ttlAt = ttlAtFromMs(expiresMs);

  const sessionDoc: SessionDocument = {
    sessionId: secrets.sid,
    uid: input.uid,
    familyId: secrets.familyId,
    sessionVersion: input.sessionVersion,
    refreshTokenHash: secrets.refreshTokenHash,
    refreshTokenMac: secrets.refreshTokenMac,
    uaHash: input.uaHash,
    ipHash: input.ipHash,
    mfaVerified: true,
    mfaMethod: input.mfaMethod,
    stepUpAt: input.stepUpAt ?? nowIso,
    stepUpScope: resolveSessionStepUpScope(input),
    userAgentSummary: input.userAgentSummary,
    createdAt: nowIso,
    lastSeenAt: nowIso,
    expiresAt: new Date(expiresMs).toISOString(),
    ttlAt,
    revokedAt: null,
    revokedReason: null,
    rotatedAt: null,
    replacedBySessionId: null,
    graceHitCount: 0,
  };

  tx.create(db.collection("sessions").doc(secrets.sid), sessionDoc);
  tx.set(
    db.collection("session_families").doc(secrets.familyId),
    {
      familyId: secrets.familyId,
      uid: input.uid,
      revokedAt: null,
      revokedReason: null,
      currentSid: secrets.sid,
      updatedAt: nowIso,
      ttlAt,
    } satisfies SessionFamilyDocument,
    { merge: true },
  );
}

export async function signSessionTokens(
  secrets: PreparedSessionSecrets,
  claims: {
    uid: string;
    role: UserRole;
    sessionVersion: number;
    uaHash: string;
  },
  keys: { jwtSecretHex: string; csrfSecretHex: string; deviceKey?: Buffer; nowMs?: number },
): Promise<IssuedSessionTokens> {
  const accessToken = await signAccessToken(
    {
      uid: claims.uid,
      sid: secrets.sid,
      fid: secrets.familyId,
      role: claims.role,
      sessionVersion: claims.sessionVersion,
      uaHash: claims.uaHash,
    },
    keys.jwtSecretHex,
  );
  const csrfToken = generateCsrfToken(keys.csrfSecretHex, secrets.sid);

  return {
    sid: secrets.sid,
    familyId: secrets.familyId,
    accessToken,
    refreshCookieValue: formatRefreshCookieValue(secrets.sid, secrets.refreshSecret),
    csrfToken,
    ...(keys.deviceKey
      ? {
          deviceToken: issueDeviceToken(
            claims.uid,
            keys.deviceKey,
            keys.nowMs ?? Date.now(),
            claims.sessionVersion,
          ),
        }
      : {}),
  };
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

  const secrets = prepareSessionSecrets(refreshMacKey, input.familyId);
  const ttlMs = input.role === "admin" ? ADMIN_ABSOLUTE_TIMEOUT_MS : USER_REFRESH_TTL_MS;
  const expiresMs = nowMs + ttlMs;
  const ttlAt = ttlAtFromMs(expiresMs);

  const sessionDoc: SessionDocument = {
    sessionId: secrets.sid,
    uid: input.uid,
    familyId: secrets.familyId,
    sessionVersion: input.sessionVersion,
    refreshTokenHash: secrets.refreshTokenHash,
    refreshTokenMac: secrets.refreshTokenMac,
    uaHash: input.uaHash,
    ipHash: input.ipHash,
    mfaVerified: true,
    mfaMethod: input.mfaMethod,
    stepUpAt: input.stepUpAt ?? nowIso,
    stepUpScope: resolveSessionStepUpScope(input),
    userAgentSummary: input.userAgentSummary,
    createdAt: nowIso,
    lastSeenAt: nowIso,
    expiresAt: new Date(expiresMs).toISOString(),
    ttlAt,
    revokedAt: null,
    revokedReason: null,
    rotatedAt: null,
    replacedBySessionId: null,
    graceHitCount: 0,
  };

  const batch = db.batch();
  batch.set(db.collection("sessions").doc(secrets.sid), sessionDoc);
  batch.set(
    db.collection("session_families").doc(secrets.familyId),
    {
      familyId: secrets.familyId,
      uid: input.uid,
      revokedAt: null,
      revokedReason: null,
      currentSid: secrets.sid,
      updatedAt: nowIso,
      ttlAt,
    } satisfies SessionFamilyDocument,
    { merge: true },
  );
  await batch.commit();

  return signSessionTokens(
    secrets,
    {
      uid: input.uid,
      role: input.role,
      sessionVersion: input.sessionVersion,
      uaHash: input.uaHash,
    },
    { jwtSecretHex, csrfSecretHex },
  );
}

export async function requireSessionCore(
  input: {
    accessToken: string | undefined;
    currentUaHash: string;
    /** SEC-04: Optional zero-DB hook executed after stateless JWT & UA checks, strictly before any Firestore read. */
    beforeDbRead?: (claims: {
      uid: string;
      sid: string;
      fid: string;
      role: UserRole;
    }) => Promise<void> | void;
  },
  deps: { db?: Firestore; jwtSecretHex?: string; now?: () => number } = {},
): Promise<VerifiedSession> {
  if (!input.accessToken) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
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

  if (input.beforeDbRead) {
    await input.beforeDbRead({
      uid: claims.uid,
      sid: claims.sid,
      fid: claims.fid,
      role: claims.role,
    });
  }

  const db = deps.db ?? getAdminDb();

  const [userSnap, sessionSnap, familySnap] = await Promise.all([
    db.collection("users").doc(claims.uid).get(),
    db.collection("sessions").doc(claims.sid).get(),
    db.collection("session_families").doc(claims.fid).get(),
  ]);

  // EX-B / M8: Fail closed if user, session, OR session_families tombstone doc is missing
  if (!userSnap.exists || !sessionSnap.exists || !familySnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const family = familySnap.data() as SessionFamilyDocument;
  if (family.revokedAt !== null) {
    throw new AuthError("UNAUTHORIZED", 401);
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

  // ASVS 5.0 L3 Admin Session Timeouts: 15m idle / 8h absolute; Non-Admin 30d absolute (OPUS-12 / M8)
  if (user.role === "admin") {
    if (
      !Number.isFinite(lastSeenMs) ||
      !Number.isFinite(createdMs) ||
      nowMs - lastSeenMs > ADMIN_IDLE_TIMEOUT_MS ||
      nowMs - createdMs > ADMIN_ABSOLUTE_TIMEOUT_MS
    ) {
      throw new AuthError("SESSION_EXPIRED", 401);
    }
  } else if (!Number.isFinite(createdMs) || nowMs - createdMs > USER_ABSOLUTE_TIMEOUT_MS) {
    throw new AuthError("SESSION_EXPIRED", 401);
  }

  const throttleMs =
    user.role === "admin" ? ADMIN_LAST_SEEN_THROTTLE_MS : USER_LAST_SEEN_THROTTLE_MS;
  const isFirstUse = session.activatedAt === null;
  if (isFirstUse || !Number.isFinite(lastSeenMs) || nowMs - lastSeenMs >= throttleMs) {
    const seenAt = new Date(nowMs).toISOString();
    try {
      await db
        .collection("sessions")
        .doc(claims.sid)
        .update({ lastSeenAt: seenAt, ...(isFirstUse ? { activatedAt: seenAt } : {}) });
    } catch (err) {
      // EX-H: Admin idle tracking stays strict; non-admin read paths tolerate transient lastSeenAt update errors
      if (user.role === "admin") {
        throw err;
      }
      getSecurityLogger().warn({ err, sid: claims.sid }, "non_admin_last_seen_update_failed");
    }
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
    stepUpScope: resolveSessionStepUpScope(session),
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

export function isStepUpFresh(
  session: Pick<VerifiedSession, "stepUpAt" | "mfaMethod" | "stepUpScope">,
  nowMs = Date.now(),
  requiredScope: StepUpScope = "full",
): boolean {
  const stepUpMs = Date.parse(session.stepUpAt);
  if (!Number.isFinite(stepUpMs) || nowMs - stepUpMs > STEP_UP_WINDOW_MS) {
    return false;
  }
  if (requiredScope === "full" && resolveSessionStepUpScope(session) !== "full") {
    return false;
  }
  return true;
}

export function assertStepUpFresh(
  session: VerifiedSession,
  nowMs = Date.now(),
  requiredScope: StepUpScope = "full",
): void {
  if (!isStepUpFresh(session, nowMs, requiredScope)) {
    throw new AuthError("STEP_UP_REQUIRED", 403);
  }
}

export async function requireMfaSetupSessionCore(
  input: {
    mfaSetupToken: string | undefined;
    currentUaHash: string;
    /** SEC-04: Optional zero-DB hook executed after stateless JWT & UA checks, strictly before any Firestore read. */
    beforeDbRead?: (claims: { uid: string; sid: string }) => Promise<void> | void;
  },
  deps: { db?: Firestore; jwtSecretHex?: string } = {},
): Promise<VerifiedMfaSetupSession> {
  if (!input.mfaSetupToken) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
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

  if (input.beforeDbRead) {
    await input.beforeDbRead({ uid: claims.uid, sid: claims.sid });
  }

  const db = deps.db ?? getAdminDb();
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
  deps: {
    db?: Firestore;
    now?: () => number;
    reason?: SessionRevokeReason;
    expectedUid?: string;
  } = {},
): Promise<boolean> {
  const db = deps.db ?? getAdminDb();
  const nowIso = new Date((deps.now ?? (() => Date.now()))()).toISOString();
  const ref = db.collection("sessions").doc(sid);
  const snap = await ref.get();
  if (!snap.exists) {
    return false;
  }
  const existing = snap.data() as SessionDocument;
  if (deps.expectedUid !== undefined && existing.uid !== deps.expectedUid) {
    return false;
  }
  await ref.update({
    revokedAt: nowIso,
    revokedReason: deps.reason ?? "logout",
  });
  return true;
}

export async function verifyRefreshCookieForSessionBinding(
  input: {
    rawRefreshCookie: string | undefined;
    currentUaHash: string;
    /** SEC-04: Optional zero-DB filter executed after parsing sid, strictly before any Firestore read. */
    beforeDbRead?: (parsed: { sid: string }) => Promise<boolean> | boolean;
  },
  deps: { db?: Firestore; refreshMacKey?: Buffer; now?: () => number } = {},
): Promise<{ sid: string; uid: string; familyId: string } | null> {
  const parsed = parseRefreshCookieValue(input.rawRefreshCookie);
  if (!parsed) {
    return null;
  }
  if (input.beforeDbRead && !(await input.beforeDbRead({ sid: parsed.sid }))) {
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
  // EX-B / M8: Fail closed if user OR session_families tombstone doc is missing
  if (!userSnap.exists || !familySnap.exists) {
    return null;
  }
  if ((familySnap.data() as SessionFamilyDocument).revokedAt !== null) {
    return null;
  }
  const user = userSnap.data() as UserDocument;
  const createdMs = Date.parse(session.createdAt);
  if (
    user.status !== "active" ||
    !user.emailVerified ||
    !user.mfaEnabled ||
    user.sessionVersion !== session.sessionVersion ||
    !Number.isFinite(createdMs) ||
    (user.role !== "admin" && nowMs - createdMs > USER_ABSOLUTE_TIMEOUT_MS)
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
  deps: { db?: Firestore; now?: () => number; reason?: SessionRevokeReason } = {},
): Promise<number> {
  const db = deps.db ?? getAdminDb();
  const nowMs = (deps.now ?? (() => Date.now()))();
  const nowIso = new Date(nowMs).toISOString();
  const reason: SessionRevokeReason = deps.reason ?? "replay";

  const snap = await db.collection("sessions").where("familyId", "==", familyId).get();
  let maxSessionExpMs = nowMs + USER_REFRESH_TTL_MS;
  for (const doc of snap.docs) {
    const s = doc.data() as SessionDocument;
    const expMs = Date.parse(s.expiresAt);
    if (Number.isFinite(expMs) && expMs > maxSessionExpMs) {
      maxSessionExpMs = expMs;
    }
  }

  // M8/M9: Tombstone ttlAt MUST outlive every session in the family
  await db
    .collection("session_families")
    .doc(familyId)
    .set(
      {
        familyId,
        revokedAt: nowIso,
        revokedReason: reason,
        updatedAt: nowIso,
        ttlAt: ttlAtFromMs(maxSessionExpMs),
      },
      { merge: true },
    );

  if (snap.empty) {
    return 0;
  }

  // SD-08: Skip already-rotated historical sessions (session_families tombstone blocks all rotated tokens)
  const toRevoke = snap.docs
    .filter((doc) => {
      const s = doc.data() as SessionDocument;
      return !s.revokedAt && !s.rotatedAt;
    })
    .map((doc) => doc.ref);
  if (toRevoke.length > 0) {
    await commitUpdatesInChunks(db, toRevoke, { revokedAt: nowIso, revokedReason: reason });
  }
  return toRevoke.length;
}

export interface ActiveAuthTokenRead {
  refs: FirebaseFirestore.DocumentReference[];
  snaps: FirebaseFirestore.DocumentSnapshot[];
}

/**
 * RT1-01 / DG4-01: Reads any outstanding active reset/change-email/mfa-disable auth tokens
 * inside a Firestore transaction (strictly before writes).
 */
export async function readActiveAuthTokensInTx(
  tx: Transaction,
  db: Firestore,
  user: Pick<
    UserDocument,
    "activeResetTokenHash" | "activeChangeEmailTokenHash" | "activeMfaDisableTokenHash"
  >,
  excludeTokenHash?: string,
): Promise<ActiveAuthTokenRead> {
  const hashes = Array.from(
    new Set(
      [
        user.activeResetTokenHash,
        user.activeChangeEmailTokenHash,
        user.activeMfaDisableTokenHash,
      ].filter((h): h is string => typeof h === "string" && h.length > 0 && h !== excludeTokenHash),
    ),
  );
  const refs = hashes.map((h) => db.collection("auth_tokens").doc(h));
  const snaps = await Promise.all(refs.map((ref) => tx.get(ref)));
  return { refs, snaps };
}

/**
 * RT1-01 / DG4-01: Atomically marks previously read active auth tokens invalidated inside the same tx.
 */
export function invalidateActiveAuthTokensInTx(
  tx: Transaction,
  loaded: ActiveAuthTokenRead,
  nowIso: string,
): void {
  for (let i = 0; i < loaded.refs.length; i++) {
    const ref = loaded.refs[i];
    const snap = loaded.snaps[i];
    if (!ref || !snap?.exists) continue;
    const d = snap.data() as { usedAt?: string | null; invalidatedAt?: string | null };
    if (d.usedAt === null && d.invalidatedAt === null) {
      tx.update(ref, { invalidatedAt: nowIso });
    }
  }
}

export async function revokeAllUserSessions(
  uid: string,
  deps: {
    db?: Firestore;
    now?: () => number;
    bumpSessionVersion?: boolean;
    reason?: SessionRevokeReason;
    emailHmacSecretHex?: string;
    excludeFamilyId?: string;
  } = {},
): Promise<number> {
  const db = deps.db ?? getAdminDb();
  const nowMs = (deps.now ?? (() => Date.now()))();
  const nowIso = new Date(nowMs).toISOString();
  const shouldBump = deps.bumpSessionVersion !== false;
  const reason: SessionRevokeReason = deps.reason ?? "password_reset";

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

      // DG1-M2: Mirror sessionVersion onto email_index so device cookies are invalidated atomically too
      // RT1-01: Also read & invalidate any outstanding reset/change-email/mfa-disable tokens on global revoke
      let emailIndexRef: FirebaseFirestore.DocumentReference | null = null;
      let shouldMirrorIndex = false;
      const staleTokens = await readActiveAuthTokensInTx(tx, db, user);
      if (deps.emailHmacSecretHex && user.email) {
        const emailHash = hmacHex(
          Buffer.from(deps.emailHmacSecretHex, "hex"),
          `email:v1:${user.email.trim().toLowerCase()}`,
        );
        emailIndexRef = db.collection("email_index").doc(emailHash);
        const idxSnap = await tx.get(emailIndexRef);
        if (idxSnap.exists && (idxSnap.data() as { uid?: string }).uid === uid) {
          shouldMirrorIndex = true;
        }
      }

      invalidateActiveAuthTokensInTx(tx, staleTokens, nowIso);
      tx.update(userRef, {
        sessionVersion: bumped,
        activeResetTokenHash: null,
        activeChangeEmailTokenHash: null,
        activeMfaDisableTokenHash: null,
        updatedAt: nowIso,
      });
      if (emailIndexRef && shouldMirrorIndex) {
        tx.update(emailIndexRef, { sessionVersion: bumped, updatedAt: nowIso });
      }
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

  let maxSessionExpMs = nowMs + USER_REFRESH_TTL_MS;
  for (const doc of sessionsSnap.docs) {
    const expMs = Date.parse((doc.data() as SessionDocument).expiresAt);
    if (Number.isFinite(expMs) && expMs > maxSessionExpMs) {
      maxSessionExpMs = expMs;
    }
  }

  if (!familiesSnap.empty) {
    const openFamilies = familiesSnap.docs
      .filter((doc) => {
        const fam = doc.data() as SessionFamilyDocument;
        if (deps.excludeFamilyId && fam.familyId === deps.excludeFamilyId) {
          return false;
        }
        return !fam.revokedAt;
      })
      .map((doc) => doc.ref);
    if (openFamilies.length > 0) {
      await commitUpdatesInChunks(db, openFamilies, {
        revokedAt: nowIso,
        revokedReason: reason,
        updatedAt: nowIso,
        ttlAt: ttlAtFromMs(maxSessionExpMs),
      });
    }
  }

  if (!sessionsSnap.empty) {
    // SD-08: Only update active non-rotated sessions (sessionVersion bump + family tombstone cover rotated docs)
    const openSessions = sessionsSnap.docs
      .filter((doc) => {
        const s = doc.data() as SessionDocument;
        if (deps.excludeFamilyId && s.familyId === deps.excludeFamilyId) {
          return false;
        }
        return !s.revokedAt && !s.rotatedAt;
      })
      .map((doc) => doc.ref);
    if (openSessions.length > 0) {
      await commitUpdatesInChunks(db, openSessions, { revokedAt: nowIso, revokedReason: reason });
    }
  }

  return nextVersion;
}

export async function requireSession(): Promise<VerifiedSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireSessionCore({
    accessToken: getAuthCookieValue(cookieStore, "access"),
    currentUaHash,
  });
}

export async function requireAdminSession(): Promise<VerifiedSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireAdminSessionCore({
    accessToken: getAuthCookieValue(cookieStore, "access"),
    currentUaHash,
  });
}

export async function requireMfaSetupSession(): Promise<VerifiedMfaSetupSession> {
  const [cookieStore, reqHeaders] = await Promise.all([cookies(), headers()]);
  const uaKey = deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const currentUaHash = computeUaHash(reqHeaders.get("user-agent") ?? "", uaKey);
  return requireMfaSetupSessionCore({
    mfaSetupToken: getAuthCookieValue(cookieStore, "mfaSetup"),
    currentUaHash,
  });
}
