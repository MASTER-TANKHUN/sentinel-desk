import "server-only";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import { enqueuePreparedEmailInTransaction, prepareEncryptedEmail } from "@/server/mail/outbox";
import { generateBackupCodes, verifyAndConsumeBackupCode } from "@/server/security/backup-codes";
import {
  buildTotpAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
} from "@/server/security/envelope";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { generateTotpEnrollment, verifyTotpCode } from "@/server/security/totp";
import { generateOpaqueToken, hashTokenSha256, type RequestMeta } from "./helpers";
import {
  type IssuedSessionTokens,
  isRecoveryProbationActive,
  prepareSessionSecrets,
  RECOVERY_ENROLLMENT_PROBATION_MS,
  signSessionTokens,
  type UserDocument,
  writeSessionInTx,
} from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const TOTP_SETUP_TTL_MS = 10 * 60_000;
const TOTP_SETUP_MAX_ATTEMPTS = 5;
export const MFA_CHALLENGE_MAX_ATTEMPTS = 5;
export const MFA_ACCOUNT_LOCKOUT_THRESHOLD = 10;
const MFA_BASE_LOCKOUT_MS = 15 * 60_000;
const MFA_MAX_LOCKOUT_MS = 60 * 60_000;

interface TotpSetupTokenDoc {
  uid: string;
  purpose: string;
  pendingTotpEnc: EnvelopeCiphertext;
  attempts?: number;
  expiresAt: string;
  usedAt: string | null;
}

interface MfaChallengeDoc {
  challengeHash: string;
  uid: string;
  uaHash: string;
  sessionVersion?: number;
  attempts: number;
  expiresAt: string;
  consumedAt: string | null;
}

export type StartTotpSetupResult =
  | {
      ok: true;
      setupToken: string;
      qrSvg: string;
      secretBase32: string;
      otpauthUri: string;
    }
  | {
      ok: false;
      status: 429;
      code: "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function startTotpSetup(
  user: { uid: string; email: string },
  rawDeps: AuthServiceDeps = {},
): Promise<StartTotpSetupResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "mfaSetupUser",
    user.uid,
    ROUTE_RATE_LIMITS.mfaSetupUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const enrollment = await generateTotpEnrollment(user.email);
  const pendingTotpEnc = await encryptEnvelope(
    enrollment.secretBase32,
    buildTotpAad(user.uid),
    deps.kms,
  );

  const setupToken = generateOpaqueToken(32);
  const tokenHash = hashTokenSha256(setupToken);
  const nowMs = deps.now();
  const setupExpMs = nowMs + TOTP_SETUP_TTL_MS;

  await deps.db
    .collection("auth_tokens")
    .doc(tokenHash)
    .create({
      uid: user.uid,
      purpose: "totp_setup",
      pendingTotpEnc,
      attempts: 0,
      expiresAt: new Date(setupExpMs).toISOString(),
      ttlAt: ttlAtFromMs(setupExpMs),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    });

  return {
    ok: true,
    setupToken,
    qrSvg: enrollment.qrSvg,
    secretBase32: enrollment.secretBase32,
    otpauthUri: enrollment.otpauthUri,
  };
}

export type ConfirmTotpSetupResult =
  | {
      ok: true;
      backupCodes: string[] | null;
      tokens?: IssuedSessionTokens;
      alertOutboxId: string;
    }
  | {
      ok: false;
      status: 400 | 401 | 409 | 429;
      code: "INVALID_SETUP_TOKEN" | "INVALID_TOTP_CODE" | "TOTP_ALREADY_ENABLED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function confirmTotpSetup(
  input: {
    uid: string;
    setupToken: string;
    code: string;
    issueSession: boolean;
    expectedSessionVersion?: number;
    recoveryEnrollment?: boolean;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<ConfirmTotpSetupResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "mfaSetupUser",
    input.uid,
    ROUTE_RATE_LIMITS.mfaSetupUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const trimmedToken = input.setupToken.trim();
  if (trimmedToken.length < 16 || trimmedToken.length > 256) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmedToken);
  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
  const nowMs = deps.now();

  // RT1-02: Atomically reserve an attempt slot BEFORE calling Cloud KMS decryptEnvelope
  const reservedToken = await deps.db.runTransaction(async (tx) => {
    const tokenSnap = await tx.get(tokenRef);
    if (!tokenSnap.exists) {
      return null;
    }
    const tokenDoc = tokenSnap.data() as TotpSetupTokenDoc;
    const expMs = Date.parse(tokenDoc.expiresAt);
    if (
      tokenDoc.purpose !== "totp_setup" ||
      tokenDoc.uid !== input.uid ||
      tokenDoc.usedAt !== null ||
      (tokenDoc.attempts ?? 0) >= TOTP_SETUP_MAX_ATTEMPTS ||
      !Number.isFinite(expMs) ||
      expMs <= nowMs
    ) {
      return null;
    }
    tx.update(tokenRef, { attempts: (tokenDoc.attempts ?? 0) + 1 });
    return tokenDoc;
  });

  if (!reservedToken) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }
  const tokenDoc = reservedToken;

  const secretBase32 = await decryptEnvelope(
    tokenDoc.pendingTotpEnc,
    buildTotpAad(input.uid),
    deps.kms,
  );

  const check = verifyTotpCode({
    secretBase32,
    code: input.code,
    uid: input.uid,
    hmacKey: deps.getTotpReplayKey(),
    usedHashes: [],
    nowMs,
  });

  if (!check.valid || check.matchedStep === undefined) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_TOTP_CODE",
    };
  }

  const userRef = deps.db.collection("users").doc(input.uid);
  const preUserSnap = await userRef.get();
  if (!preUserSnap.exists) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || !preUser.emailVerified) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }
  if (
    input.expectedSessionVersion !== undefined &&
    preUser.sessionVersion !== input.expectedSessionVersion
  ) {
    return { ok: false, status: 401, code: "INVALID_SETUP_TOKEN" };
  }
  if (input.issueSession && preUser.mfaEnabled) {
    return { ok: false, status: 401, code: "INVALID_SETUP_TOKEN" };
  }
  if (!input.issueSession && preUser.totpSecretEnc) {
    return { ok: false, status: 409, code: "TOTP_ALREADY_ENABLED" };
  }

  // OPUS-20 & OPUS-15: Pre-encrypt alert email and prepare session secrets BEFORE opening Firestore tx
  const preparedAlertEmail = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_changed_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });
  const sessionSecrets = input.issueSession ? prepareSessionSecrets(deps.refreshMacKey) : null;
  const nowIso = new Date(nowMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const [freshTokenSnap, userSnap] = await Promise.all([tx.get(tokenRef), tx.get(userRef)]);
    if (!freshTokenSnap.exists || !userSnap.exists) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    const freshToken = freshTokenSnap.data() as TotpSetupTokenDoc;
    if (freshToken.usedAt !== null || (freshToken.attempts ?? 0) > TOTP_SETUP_MAX_ATTEMPTS) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    const user = userSnap.data() as UserDocument;
    if (user.status !== "active" || !user.emailVerified) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    // SD-11 / M10f: Re-check sessionVersion inside tx so concurrent password reset aborts enrollment
    if (
      input.expectedSessionVersion !== undefined &&
      user.sessionVersion !== input.expectedSessionVersion
    ) {
      return { ok: false as const, status: 401 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    // P2-01: Pre-MFA setup flow cannot mint a session or overwrite MFA once mfaEnabled is true
    if (input.issueSession && user.mfaEnabled) {
      return { ok: false as const, status: 401 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    // P2-03: Active-session enrollment must not silently overwrite an existing TOTP secret
    if (!input.issueSession && user.totpSecretEnc) {
      return { ok: false as const, status: 409 as const, code: "TOTP_ALREADY_ENABLED" as const };
    }

    const totpRecoveryRestrictedUntil = input.recoveryEnrollment
      ? new Date(nowMs + RECOVERY_ENROLLMENT_PROBATION_MS).toISOString()
      : null;
    tx.update(tokenRef, { usedAt: nowIso });
    const userPatch: Record<string, unknown> = {
      mfaEnabled: true,
      totpSecretEnc: tokenDoc.pendingTotpEnc,
      totpLastAcceptedStep: check.matchedStep,
      totpUsedHashes: check.nextUsedHashes,
      totpRecoveryRestrictedUntil,
      updatedAt: nowIso,
    };
    // X-01 / M10a: Never overwrite existing backup codes when adding TOTP to an enrolled account
    let backupCodes: string[] | null = null;
    if (!user.backupCodeHashes || user.backupCodeHashes.length === 0) {
      const generated = generateBackupCodes(input.uid, deps.getBackupCodeKey());
      backupCodes = generated.plaintextCodes;
      userPatch.backupCodeHashes = generated.hashedCodes;
    }
    tx.update(userRef, userPatch);

    if (sessionSecrets) {
      writeSessionInTx(
        tx,
        deps.db,
        {
          uid: user.uid,
          role: user.role,
          sessionVersion: user.sessionVersion,
          uaHash: reqMeta.uaHash,
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          mfaMethod: "totp",
        },
        sessionSecrets,
        nowMs,
      );
    }

    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlertEmail, nowMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.totp_enabled",
        actorUid: user.uid,
        targetType: "user",
        targetId: user.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        ...(totpRecoveryRestrictedUntil ? { metadata: { recoveryEnrollment: true } } : {}),
      },
      nowMs,
    );

    return { ok: true as const, user, backupCodes, alertOutboxId, auditOutboxId };
  });

  if (!txOut.ok) {
    return { ok: false, status: txOut.status, code: txOut.code };
  }

  let tokens: IssuedSessionTokens | undefined;
  if (sessionSecrets) {
    tokens = await signSessionTokens(
      sessionSecrets,
      {
        uid: txOut.user.uid,
        role: txOut.user.role,
        sessionVersion: txOut.user.sessionVersion,
        uaHash: reqMeta.uaHash,
      },
      {
        jwtSecretHex: deps.jwtSecretHex,
        csrfSecretHex: deps.csrfSecretHex,
        deviceKey: deps.deviceKey,
        nowMs: deps.now(),
      },
    );
  }

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);

  return {
    ok: true,
    backupCodes: txOut.backupCodes,
    tokens,
    alertOutboxId: txOut.alertOutboxId,
  };
}

export type VerifyMfaChallengeResult =
  | { ok: true; tokens: IssuedSessionTokens }
  | {
      ok: false;
      status: 401 | 429;
      code: "INVALID_CHALLENGE" | "INVALID_MFA_CODE" | "RATE_LIMITED";
      retryAfterSeconds?: number;
      alertOutboxId?: string;
    };

function computeMfaLockoutMs(failedCount: number): number {
  const step = Math.floor((failedCount - MFA_ACCOUNT_LOCKOUT_THRESHOLD) / 5);
  const multiplier = Math.min(4, 1 << Math.min(2, Math.max(0, step)));
  return Math.min(MFA_MAX_LOCKOUT_MS, MFA_BASE_LOCKOUT_MS * multiplier);
}

export async function verifyMfaChallenge(
  input: {
    challengeToken: string;
    method: "totp" | "backup";
    code: string;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<VerifyMfaChallengeResult> {
  const deps = resolveAuthDeps(rawDeps);

  // OPUS-09 / M7: High per-IP ceiling for NATs + per-challenge bucket + per-account MFA lockout (OPUS-06)
  const ipRl = await deps.rateLimiter.consume(
    "mfaVerifyIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.mfaVerifyIp,
  );
  if (!ipRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: ipRl.retryAfterSeconds,
    };
  }

  const trimmed = input.challengeToken.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const challengeHash = hashTokenSha256(trimmed);
  const chRl = await deps.rateLimiter.consume(
    "mfaVerify",
    challengeHash,
    ROUTE_RATE_LIMITS.mfaVerify,
  );
  if (!chRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: chRl.retryAfterSeconds,
    };
  }

  const challengeRef = deps.db.collection("mfa_challenges").doc(challengeHash);
  const challengeSnap = await challengeRef.get();
  if (!challengeSnap.exists) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const challenge = challengeSnap.data() as MfaChallengeDoc;
  const nowMs = deps.now();
  const expMs = Date.parse(challenge.expiresAt);
  if (
    challenge.consumedAt !== null ||
    (challenge.attempts ?? 0) >= MFA_CHALLENGE_MAX_ATTEMPTS ||
    !Number.isFinite(expMs) ||
    expMs <= nowMs ||
    !timingSafeEqualHex(challenge.uaHash, reqMeta.uaHash)
  ) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const userRef = deps.db.collection("users").doc(challenge.uid);
  const userSnap = await userRef.get();
  if (!userSnap.exists) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }
  const preUser = userSnap.data() as UserDocument;
  if (
    preUser.status !== "active" ||
    !preUser.emailVerified ||
    !preUser.mfaEnabled ||
    (challenge.sessionVersion !== undefined && preUser.sessionVersion !== challenge.sessionVersion)
  ) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  // OPUS-06 / M7: Pre-check per-account MFA lockout before invoking KMS decrypt
  if (preUser.mfaLockedUntil) {
    const preLockMs = Date.parse(preUser.mfaLockedUntil);
    if (Number.isFinite(preLockMs) && preLockMs > nowMs) {
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: Math.max(1, Math.ceil((preLockMs - nowMs) / 1000)),
      };
    }
  }

  // Decrypt TOTP outside transaction (KMS call), then verify + consume atomically inside transaction
  let decryptedTotpSecret: string | null = null;
  if (input.method === "totp") {
    if (!preUser.totpSecretEnc) {
      return { ok: false, status: 401, code: "INVALID_MFA_CODE" };
    }
    decryptedTotpSecret = await decryptEnvelope(
      preUser.totpSecretEnc,
      buildTotpAad(preUser.uid),
      deps.kms,
    );
  }

  const sessionSecrets = prepareSessionSecrets(deps.refreshMacKey);
  let preparedLockEmail =
    (preUser.mfaFailedCount ?? 0) >= MFA_ACCOUNT_LOCKOUT_THRESHOLD - 2
      ? await prepareEncryptedEmail(deps.kms, {
          toEmail: preUser.email,
          template: "mfa_locked_alert",
          locale: preUser.locale ?? "en",
          payload: { displayName: preUser.displayName },
        })
      : null;

  const nowIso = new Date(nowMs).toISOString();
  type MfaTxDecision =
    | { ok: true; user: UserDocument; auditOutboxId: string }
    | { ok: false; kind: "invalid_challenge" }
    | { ok: false; kind: "invalid_code"; uid: string; auditOutboxId: string }
    | {
        ok: false;
        kind: "need_lock_email";
        email: string;
        displayName: string;
        locale: "en" | "th";
      }
    | {
        ok: false;
        kind: "locked";
        uid: string;
        retryAfterSeconds: number;
        newlyLocked: boolean;
        alertOutboxId?: string;
        auditOutboxId?: string;
        failedCount?: number;
      };

  const runVerifyTx = () =>
    deps.db.runTransaction(async (tx): Promise<MfaTxDecision> => {
      const [freshChallengeSnap, freshUserSnap] = await Promise.all([
        tx.get(challengeRef),
        tx.get(userRef),
      ]);
      if (!freshChallengeSnap.exists || !freshUserSnap.exists) {
        return { ok: false, kind: "invalid_challenge" };
      }
      const freshChallenge = freshChallengeSnap.data() as MfaChallengeDoc;
      const freshExp = Date.parse(freshChallenge.expiresAt);
      const freshAttempts = freshChallenge.attempts ?? 0;
      if (
        freshChallenge.consumedAt !== null ||
        freshAttempts >= MFA_CHALLENGE_MAX_ATTEMPTS ||
        !Number.isFinite(freshExp) ||
        freshExp <= nowMs
      ) {
        return { ok: false, kind: "invalid_challenge" };
      }

      const user = freshUserSnap.data() as UserDocument;
      if (
        user.status !== "active" ||
        !user.emailVerified ||
        !user.mfaEnabled ||
        (freshChallenge.sessionVersion !== undefined &&
          user.sessionVersion !== freshChallenge.sessionVersion)
      ) {
        return { ok: false, kind: "invalid_challenge" };
      }

      // OPUS-06 / M7: Enforce per-account MFA lockout atomically inside transaction
      if (user.mfaLockedUntil) {
        const lockMs = Date.parse(user.mfaLockedUntil);
        if (Number.isFinite(lockMs) && lockMs > nowMs) {
          return {
            ok: false,
            kind: "locked",
            uid: user.uid,
            retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
            newlyLocked: false,
          };
        }
      }

      const recordMfaFailureInTx = async (): Promise<MfaTxDecision> => {
        const nextFailedCount = (user.mfaFailedCount ?? 0) + 1;
        if (nextFailedCount >= MFA_ACCOUNT_LOCKOUT_THRESHOLD) {
          // DG-M2 / OPUS-20: NEVER call KMS inside runTransaction; abort cleanly, pre-encrypt outside, and re-run once
          if (!preparedLockEmail) {
            return {
              ok: false,
              kind: "need_lock_email",
              email: user.email,
              displayName: user.displayName,
              locale: user.locale ?? "en",
            };
          }
          tx.update(challengeRef, { attempts: freshAttempts + 1 });
          const lockDurationMs = computeMfaLockoutMs(nextFailedCount);
          tx.update(userRef, {
            mfaFailedCount: nextFailedCount,
            mfaLockedUntil: new Date(nowMs + lockDurationMs).toISOString(),
            updatedAt: nowIso,
          });
          const alertOutboxId = enqueuePreparedEmailInTransaction(
            tx,
            deps.db,
            preparedLockEmail,
            nowMs,
          );
          const auditOutboxId = enqueueAuditOutboxInTransaction(
            tx,
            deps.db,
            {
              eventType: "auth.mfa.locked",
              actorUid: user.uid,
              targetType: "user",
              targetId: user.uid,
              outcome: "denied",
              ipHash: reqMeta.ipHash,
              userAgentSummary: reqMeta.userAgentSummary,
              requestId: reqMeta.requestId,
              metadata: { method: input.method, failedCount: nextFailedCount },
            },
            nowMs,
          );
          return {
            ok: false,
            kind: "locked",
            uid: user.uid,
            retryAfterSeconds: Math.max(1, Math.ceil(lockDurationMs / 1000)),
            newlyLocked: true,
            alertOutboxId,
            auditOutboxId,
            failedCount: nextFailedCount,
          };
        }
        tx.update(challengeRef, { attempts: freshAttempts + 1 });
        tx.update(userRef, {
          mfaFailedCount: nextFailedCount,
          updatedAt: nowIso,
        });
        // ADR-03: Unauthenticated MFA failures pass actorUid: null to avoid single-shard contention
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.mfa.verify_failed",
            actorUid: null,
            targetType: "user",
            targetId: user.uid,
            outcome: "failure",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { method: input.method },
          },
          nowMs,
        );
        return { ok: false, kind: "invalid_code", uid: user.uid, auditOutboxId };
      };

      if (input.method === "totp") {
        // EX-G: Ensure TOTP secret was not rotated between pre-tx KMS decrypt and tx commit
        if (
          !user.totpSecretEnc ||
          !preUser.totpSecretEnc ||
          user.totpSecretEnc.ciphertext !== preUser.totpSecretEnc.ciphertext ||
          user.totpSecretEnc.iv !== preUser.totpSecretEnc.iv
        ) {
          return { ok: false, kind: "invalid_challenge" };
        }
        const check = verifyTotpCode({
          secretBase32: decryptedTotpSecret ?? "",
          code: input.code,
          uid: user.uid,
          hmacKey: deps.getTotpReplayKey(),
          usedHashes: user.totpUsedHashes ?? [],
          lastAcceptedStep: user.totpLastAcceptedStep ?? undefined,
          nowMs,
        });

        if (!check.valid || check.matchedStep === undefined) {
          return recordMfaFailureInTx();
        }

        tx.update(challengeRef, { consumedAt: nowIso });
        tx.update(userRef, {
          totpLastAcceptedStep: check.matchedStep,
          totpUsedHashes: check.nextUsedHashes,
          mfaFailedCount: 0,
          mfaLockedUntil: null,
          updatedAt: nowIso,
        });
        const isProbationTotp = isRecoveryProbationActive(user.totpRecoveryRestrictedUntil, nowMs);
        writeSessionInTx(
          tx,
          deps.db,
          {
            uid: user.uid,
            role: user.role,
            sessionVersion: user.sessionVersion,
            uaHash: reqMeta.uaHash,
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            mfaMethod: "totp",
            stepUpScope: isProbationTotp ? "mfa_enroll" : "full",
          },
          sessionSecrets,
          nowMs,
        );
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.mfa.verified",
            actorUid: user.uid,
            targetType: "session",
            targetId: sessionSecrets.sid,
            outcome: "success",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { method: input.method, familyId: sessionSecrets.familyId },
          },
          nowMs,
        );
        return { ok: true, user, auditOutboxId };
      }

      const backupCheck = verifyAndConsumeBackupCode(
        user.uid,
        input.code,
        user.backupCodeHashes ?? [],
        deps.getBackupCodeKey(),
      );
      if (!backupCheck.valid) {
        return recordMfaFailureInTx();
      }

      tx.update(challengeRef, { consumedAt: nowIso });
      tx.update(userRef, {
        backupCodeHashes: backupCheck.remainingHashes,
        mfaFailedCount: 0,
        mfaLockedUntil: null,
        updatedAt: nowIso,
      });
      writeSessionInTx(
        tx,
        deps.db,
        {
          uid: user.uid,
          role: user.role,
          sessionVersion: user.sessionVersion,
          uaHash: reqMeta.uaHash,
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          mfaMethod: "backup",
        },
        sessionSecrets,
        nowMs,
      );
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.mfa.verified",
          actorUid: user.uid,
          targetType: "session",
          targetId: sessionSecrets.sid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { method: input.method, familyId: sessionSecrets.familyId },
        },
        nowMs,
      );
      return { ok: true, user, auditOutboxId };
    });

  let txDecision = await runVerifyTx();
  if (!txDecision.ok && txDecision.kind === "need_lock_email") {
    preparedLockEmail = await prepareEncryptedEmail(deps.kms, {
      toEmail: txDecision.email,
      template: "mfa_locked_alert",
      locale: txDecision.locale,
      payload: { displayName: txDecision.displayName },
    });
    txDecision = await runVerifyTx();
  }

  if (!txDecision.ok) {
    if (txDecision.kind === "locked") {
      await drainOrScheduleAuditOutbox(txDecision.auditOutboxId, deps);
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: txDecision.retryAfterSeconds,
        alertOutboxId: txDecision.alertOutboxId,
      };
    }
    if (txDecision.kind === "invalid_code") {
      await drainOrScheduleAuditOutbox(txDecision.auditOutboxId, deps);
      return { ok: false, status: 401, code: "INVALID_MFA_CODE" };
    }
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const tokens = await signSessionTokens(
    sessionSecrets,
    {
      uid: txDecision.user.uid,
      role: txDecision.user.role,
      sessionVersion: txDecision.user.sessionVersion,
      uaHash: reqMeta.uaHash,
    },
    {
      jwtSecretHex: deps.jwtSecretHex,
      csrfSecretHex: deps.csrfSecretHex,
      deviceKey: deps.deviceKey,
      nowMs: deps.now(),
    },
  );

  await drainOrScheduleAuditOutbox(txDecision.auditOutboxId, deps);

  return { ok: true, tokens };
}
