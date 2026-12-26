import "server-only";
import type { Firestore, Query } from "firebase-admin/firestore";
import { z } from "zod";
import { getServerEnv } from "@/env";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import {
  generateOpaqueToken,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  type RequestMeta,
} from "@/server/auth/helpers";
import type { PasskeyDocument } from "@/server/auth/passkeys";
import {
  ADMIN_IDLE_TIMEOUT_MS,
  AuthError,
  assertStepUpFresh,
  type IssuedSessionTokens,
  invalidateActiveAuthTokensInTx,
  MAX_FIRESTORE_BATCH_WRITES,
  prepareSessionSecrets,
  readActiveAuthTokensInTx,
  resolveSessionStepUpScope,
  revokeAllUserSessions,
  revokeTokenFamily,
  type SessionDocument,
  type SessionFamilyDocument,
  signSessionTokens,
  type UserDocument,
  type VerifiedSession,
  writeSessionInTx,
} from "@/server/auth/session";
import {
  type AuthServiceDeps,
  drainOrScheduleAuditOutbox,
  resolveAuthDeps,
} from "@/server/auth/types";
import { getAdminDb, ttlAtFromMs } from "@/server/firebase/admin";
import { enqueuePreparedEmailInTransaction, prepareEncryptedEmail } from "@/server/mail/outbox";
import { hashPassword, verifyPassword } from "@/server/security/argon2";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { getSecurityLogger } from "@/server/security/logger";
import {
  type PasswordPolicyViolation,
  validatePasswordPolicy,
} from "@/server/security/password-policy";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getKmsProvider } from "@/server/security/runtime";

const PASSWORD_HISTORY_LIMIT = 5;

const MFA_DISABLE_TTL_MS = 30 * 60_000;
const SAFE_DOC_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;

function sanitizeLabel(raw: string, maxLen: number): string {
  return raw
    .replace(/\p{Cc}|\p{Cf}/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1).max(512),
    newPassword: z.string().min(1).max(512),
  })
  .strict();

export type ChangePasswordResult =
  | {
      ok: true;
      tokens: IssuedSessionTokens;
      alertOutboxId: string;
    }
  | {
      ok: false;
      status: 400 | 401 | 403 | 429;
      code:
        | "VALIDATION_ERROR"
        | "INVALID_CREDENTIALS"
        | "WEAK_PASSWORD"
        | "PASSWORD_REUSED"
        | "STEP_UP_REQUIRED"
        | "RATE_LIMITED";
      reasons?: PasswordPolicyViolation[];
      retryAfterSeconds?: number;
    };

/**
 * Module 9: Changes the authenticated user's password with fresh Step-Up (<=5m),
 * 5-password history check, atomic `sessionVersion` bump (killing all PATs per D8 & old device cookies
 * per DG1-M2), seamless rotation of the current browser onto a fresh session family, and revocation of
 * every other device.
 */
export async function changeUserPassword(
  session: VerifiedSession,
  rawInput: unknown,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<ChangePasswordResult> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const parsed = changePasswordSchema.safeParse(rawInput);
  if (!parsed.success) {
    return { ok: false, status: 400, code: "VALIDATION_ERROR" };
  }

  const rl = await deps.rateLimiter.consume(
    "passwordChangeUser",
    session.uid,
    ROUTE_RATE_LIMITS.passwordChangeUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const preSnap = await userRef.get();
  if (!preSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const currentOk = await verifyPassword(preUser.passwordHash, parsed.data.currentPassword);
  if (!currentOk) {
    return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
  }

  const policy = validatePasswordPolicy(parsed.data.newPassword, {
    email: preUser.email,
    displayName: preUser.displayName,
  });
  if (!policy.valid) {
    return { ok: false, status: 400, code: "WEAK_PASSWORD", reasons: policy.reasons };
  }

  // Enforce 5-password history outside transaction (never run Argon2id inside Firestore tx)
  const historyHashes = Array.from(
    new Set([preUser.passwordHash, ...(preUser.passwordHistory ?? [])]),
  ).slice(0, PASSWORD_HISTORY_LIMIT);
  for (const prevHash of historyHashes) {
    if (await verifyPassword(prevHash, parsed.data.newPassword)) {
      return { ok: false, status: 400, code: "PASSWORD_REUSED" };
    }
  }

  const [newPasswordHash, preparedAlert] = await Promise.all([
    hashPassword(parsed.data.newPassword),
    prepareEncryptedEmail(deps.kms, {
      toEmail: preUser.email,
      template: "password_changed_alert",
      locale: preUser.locale ?? "en",
      payload: { displayName: preUser.displayName },
    }),
  ]);

  const emailHash = hmacEmail(normalizeEmail(preUser.email), deps.emailHmacSecretHex);
  const emailIndexRef = deps.db.collection("email_index").doc(emailHash);
  const newSecrets = prepareSessionSecrets(deps.refreshMacKey);
  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const [uSnap, idxSnap] = await Promise.all([tx.get(userRef), tx.get(emailIndexRef)]);
    if (!uSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const freshUser = uSnap.data() as UserDocument;
    if (
      freshUser.status !== "active" ||
      freshUser.sessionVersion !== session.sessionVersion ||
      freshUser.passwordHash !== preUser.passwordHash
    ) {
      throw new AuthError("UNAUTHORIZED", 401);
    }

    // DG4-01 / RT1-01: Read & atomically invalidate any outstanding reset / email-change / MFA-disable tokens
    const staleTokens = await readActiveAuthTokensInTx(tx, deps.db, freshUser);

    const nextSessionVersion = (freshUser.sessionVersion ?? 1) + 1;
    const nextHistory = Array.from(
      new Set([newPasswordHash, freshUser.passwordHash, ...(freshUser.passwordHistory ?? [])]),
    ).slice(0, PASSWORD_HISTORY_LIMIT);

    invalidateActiveAuthTokensInTx(tx, staleTokens, commitIso);

    tx.update(userRef, {
      passwordHash: newPasswordHash,
      passwordHistory: nextHistory,
      sessionVersion: nextSessionVersion,
      activeResetTokenHash: null,
      activeChangeEmailTokenHash: null,
      activeMfaDisableTokenHash: null,
      updatedAt: commitIso,
    });
    if (idxSnap.exists && (idxSnap.data() as { uid?: string }).uid === freshUser.uid) {
      tx.update(emailIndexRef, {
        sessionVersion: nextSessionVersion,
        updatedAt: commitIso,
      });
    }

    // DG4-05: Preserve original session.stepUpAt so password rotation cannot extend the 5m MFA step-up clock
    writeSessionInTx(
      tx,
      deps.db,
      {
        uid: freshUser.uid,
        role: freshUser.role,
        sessionVersion: nextSessionVersion,
        uaHash: reqMeta.uaHash,
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        mfaMethod: session.mfaMethod,
        stepUpAt: session.stepUpAt,
        stepUpScope: resolveSessionStepUpScope(session),
      },
      newSecrets,
      commitMs,
    );

    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, commitMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.password.changed",
        actorUid: freshUser.uid,
        targetType: "user",
        targetId: freshUser.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      commitMs,
    );
    return {
      user: freshUser,
      nextSessionVersion,
      alertOutboxId,
      auditOutboxId,
    };
  });

  // Revoke every other device session & family while preserving the newly issued family
  try {
    await revokeAllUserSessions(txOut.user.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: false,
      reason: "password_reset",
      excludeFamilyId: newSecrets.familyId,
    });
  } catch (err) {
    getSecurityLogger().warn({ err, uid: txOut.user.uid }, "post_pw_change_other_sweep_failed");
  }

  const tokens = await signSessionTokens(
    newSecrets,
    {
      uid: txOut.user.uid,
      role: txOut.user.role,
      sessionVersion: txOut.nextSessionVersion,
      uaHash: reqMeta.uaHash,
    },
    {
      jwtSecretHex: deps.jwtSecretHex,
      csrfSecretHex: deps.csrfSecretHex,
      deviceKey: deps.deviceKey,
      nowMs: commitMs,
    },
  );

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, tokens, alertOutboxId: txOut.alertOutboxId };
}

export interface PublicPasskeyView {
  credentialIdHash: string;
  name: string;
  deviceType: string;
  backedUp: boolean;
  createdAt: string;
  lastUsedAt: string;
}

export async function listUserPasskeys(
  uid: string,
  rawDeps: AuthServiceDeps = {},
): Promise<PublicPasskeyView[]> {
  const deps = resolveAuthDeps(rawDeps);
  const snap = await deps.db
    .collection("passkeys")
    .where("uid", "==", uid)
    .orderBy("createdAt", "desc")
    .limit(20)
    .get();
  return snap.docs.map((d) => {
    const pk = d.data() as PasskeyDocument;
    return {
      credentialIdHash: pk.credentialIdHash,
      name: pk.name,
      deviceType: pk.deviceType,
      backedUp: pk.backedUp,
      createdAt: pk.createdAt,
      lastUsedAt: pk.lastUsedAt,
    };
  });
}

export async function renameUserPasskey(
  session: VerifiedSession,
  credentialIdHash: string,
  rawName: string,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; name: string }> {
  if (!SAFE_DOC_ID_RE.test(credentialIdHash)) {
    throw new AuthError("NOT_FOUND", 404);
  }
  const cleanName = sanitizeLabel(rawName, 64);
  if (cleanName.length === 0) {
    throw new AuthError("VALIDATION_ERROR", 400);
  }
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  const pkRef = deps.db.collection("passkeys").doc(credentialIdHash);

  const auditOutboxId = await deps.db.runTransaction(async (tx) => {
    const snap = await tx.get(pkRef);
    if (!snap.exists) {
      throw new AuthError("NOT_FOUND", 404);
    }
    const pk = snap.data() as PasskeyDocument;
    if (pk.uid !== session.uid) {
      throw new AuthError("NOT_FOUND", 404);
    }
    tx.update(pkRef, { name: cleanName });
    return enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.passkey_renamed",
        actorUid: session.uid,
        targetType: "passkey",
        targetId: credentialIdHash,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
  });

  await drainOrScheduleAuditOutbox(auditOutboxId, deps);
  return { ok: true, name: cleanName };
}

/**
 * Module 9: Deletes a passkey with fresh Step-Up (<=5m) and transactional Last-MFA-Factor Guard.
 */
export async function deleteUserPasskey(
  session: VerifiedSession,
  credentialIdHash: string,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; alertOutboxId: string }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  if (!SAFE_DOC_ID_RE.test(credentialIdHash)) {
    throw new AuthError("NOT_FOUND", 404);
  }

  // DG4-07: Fail-closed MFA mutation limiter + pre-validate passkey ownership BEFORE Cloud KMS call
  const rl = await deps.rateLimiter.consume(
    "mfaMutationUser",
    session.uid,
    ROUTE_RATE_LIMITS.mfaMutationUser,
  );
  if (!rl.allowed) {
    throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const pkRef = deps.db.collection("passkeys").doc(credentialIdHash);
  const [preUserSnap, prePkSnap] = await Promise.all([userRef.get(), pkRef.get()]);
  if (!preUserSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  if (!prePkSnap.exists || (prePkSnap.data() as PasskeyDocument).uid !== session.uid) {
    throw new AuthError("NOT_FOUND", 404);
  }

  const preparedAlert = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_changed_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });

  const allPksQuery = deps.db.collection("passkeys").where("uid", "==", session.uid).limit(15);
  const nowIso = new Date(nowMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const [uSnap, pkSnap, allSnap] = await Promise.all([
      tx.get(userRef),
      tx.get(pkRef),
      tx.get(allPksQuery),
    ]);
    if (!uSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const user = uSnap.data() as UserDocument;
    if (user.status !== "active" || user.sessionVersion !== session.sessionVersion) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    if (!pkSnap.exists || (pkSnap.data() as PasskeyDocument).uid !== session.uid) {
      throw new AuthError("NOT_FOUND", 404);
    }

    const remainingPasskeys = allSnap.docs.filter((d) => d.id !== credentialIdHash).length;
    const hasTotp = Boolean(user.totpSecretEnc);
    if (remainingPasskeys === 0 && !hasTotp) {
      throw new AuthError("CANNOT_REMOVE_LAST_MFA_FACTOR", 409);
    }

    tx.delete(pkRef);
    tx.update(userRef, { updatedAt: nowIso });
    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, nowMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.passkey_deleted",
        actorUid: session.uid,
        targetType: "passkey",
        targetId: credentialIdHash,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
    return { alertOutboxId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, alertOutboxId: txOut.alertOutboxId };
}

interface MfaDisableTokenDoc {
  uid: string;
  purpose: "mfa_disable";
  sessionVersion?: number;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

/**
 * Module 9: Requests email-confirmed TOTP disable (requires fresh Step-Up + >=1 registered passkey).
 */
export async function requestTotpDisable(
  session: VerifiedSession,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; outboxId: string }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const rl = await deps.rateLimiter.consume(
    "mfaMutationUser",
    session.uid,
    ROUTE_RATE_LIMITS.mfaMutationUser,
  );
  if (!rl.allowed) {
    throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const [preUserSnap, pkCountSnap] = await Promise.all([
    userRef.get(),
    deps.db.collection("passkeys").where("uid", "==", session.uid).count().get(),
  ]);
  if (!preUserSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  if (!preUser.totpSecretEnc) {
    throw new AuthError("TOTP_NOT_ENABLED", 400);
  }
  if (pkCountSnap.data().count < 1) {
    throw new AuthError("CANNOT_REMOVE_LAST_MFA_FACTOR", 409);
  }

  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashTokenSha256(rawToken);
  const nowIso = new Date(nowMs).toISOString();
  const expMs = nowMs + MFA_DISABLE_TTL_MS;
  const locale = preUser.locale ?? "en";
  const confirmUrl = `${deps.appBaseUrl}/${locale}/auth/confirm-mfa-disable#token=${encodeURIComponent(rawToken)}`;

  const preparedMail = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_disable_confirm",
    locale,
    payload: { displayName: preUser.displayName, confirmUrl },
  });

  const txOut = await deps.db.runTransaction(async (tx) => {
    const [uSnap, pkSnap] = await Promise.all([
      tx.get(userRef),
      tx.get(deps.db.collection("passkeys").where("uid", "==", session.uid).limit(2)),
    ]);
    if (!uSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const u = uSnap.data() as UserDocument;
    if (u.status !== "active" || u.sessionVersion !== session.sessionVersion) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    if (!u.totpSecretEnc) {
      throw new AuthError("TOTP_NOT_ENABLED", 400);
    }
    if (pkSnap.empty) {
      throw new AuthError("CANNOT_REMOVE_LAST_MFA_FACTOR", 409);
    }

    if (u.activeMfaDisableTokenHash) {
      const prevRef = deps.db.collection("auth_tokens").doc(u.activeMfaDisableTokenHash);
      const prevSnap = await tx.get(prevRef);
      if (prevSnap.exists) {
        const prev = prevSnap.data() as MfaDisableTokenDoc;
        if (prev.usedAt === null && prev.invalidatedAt === null) {
          tx.update(prevRef, { invalidatedAt: nowIso });
        }
      }
    }

    tx.create(deps.db.collection("auth_tokens").doc(tokenHash), {
      uid: u.uid,
      purpose: "mfa_disable",
      sessionVersion: u.sessionVersion,
      expiresAt: new Date(expMs).toISOString(),
      ttlAt: ttlAtFromMs(expMs),
      usedAt: null,
      invalidatedAt: null,
      createdAt: nowIso,
    });
    tx.update(userRef, { activeMfaDisableTokenHash: tokenHash, updatedAt: nowIso });

    const outboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedMail, nowMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.totp_disable_requested",
        actorUid: u.uid,
        targetType: "user",
        targetId: u.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
    return { outboxId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  deps.onTokenIssued?.("mfa_disable", rawToken);
  return { ok: true, outboxId: txOut.outboxId };
}

/**
 * Module 9: Completes email-confirmed TOTP disable; requires BOTH active stepped-up session AND valid
 * single-use email token, plus re-verifies >=1 registered passkey atomically inside the transaction.
 */
export async function confirmTotpDisable(
  session: VerifiedSession,
  rawToken: string,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; alertOutboxId: string }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const trimmed = rawToken.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    throw new AuthError("INVALID_OR_EXPIRED_TOKEN", 400);
  }

  const rl = await deps.rateLimiter.consume(
    "mfaMutationUser",
    session.uid,
    ROUTE_RATE_LIMITS.mfaMutationUser,
  );
  if (!rl.allowed) {
    throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
  }

  const tokenHash = hashTokenSha256(trimmed);
  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
  const userRef = deps.db.collection("users").doc(session.uid);

  // DG4-07: Pre-validate token & user state BEFORE Cloud KMS call so bogus tokens burn zero KMS quota
  const [preUserSnap, preTokenSnap] = await Promise.all([userRef.get(), tokenRef.get()]);
  if (!preUserSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  if (!preTokenSnap.exists) {
    throw new AuthError("INVALID_OR_EXPIRED_TOKEN", 400);
  }
  const preToken = preTokenSnap.data() as MfaDisableTokenDoc;
  const preExpMs = Date.parse(preToken.expiresAt);
  if (
    preToken.purpose !== "mfa_disable" ||
    preToken.uid !== session.uid ||
    preToken.usedAt !== null ||
    preToken.invalidatedAt !== null ||
    !Number.isFinite(preExpMs) ||
    preExpMs <= nowMs ||
    preUser.activeMfaDisableTokenHash !== tokenHash ||
    (preToken.sessionVersion !== undefined && preToken.sessionVersion !== preUser.sessionVersion)
  ) {
    throw new AuthError("INVALID_OR_EXPIRED_TOKEN", 400);
  }

  const preparedAlert = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_changed_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });

  const nowIso = new Date(nowMs).toISOString();
  const txOut = await deps.db.runTransaction(async (tx) => {
    const [tSnap, uSnap, pkSnap] = await Promise.all([
      tx.get(tokenRef),
      tx.get(userRef),
      tx.get(deps.db.collection("passkeys").where("uid", "==", session.uid).limit(2)),
    ]);
    if (!tSnap.exists || !uSnap.exists) {
      throw new AuthError("INVALID_OR_EXPIRED_TOKEN", 400);
    }
    const tokenDoc = tSnap.data() as MfaDisableTokenDoc;
    const user = uSnap.data() as UserDocument;
    const expMs = Date.parse(tokenDoc.expiresAt);
    if (
      tokenDoc.purpose !== "mfa_disable" ||
      tokenDoc.uid !== session.uid ||
      tokenDoc.usedAt !== null ||
      tokenDoc.invalidatedAt !== null ||
      !Number.isFinite(expMs) ||
      expMs <= nowMs ||
      user.status !== "active" ||
      user.sessionVersion !== session.sessionVersion ||
      user.activeMfaDisableTokenHash !== tokenHash ||
      (tokenDoc.sessionVersion !== undefined && tokenDoc.sessionVersion !== user.sessionVersion)
    ) {
      throw new AuthError("INVALID_OR_EXPIRED_TOKEN", 400);
    }
    if (pkSnap.empty) {
      throw new AuthError("CANNOT_REMOVE_LAST_MFA_FACTOR", 409);
    }

    tx.update(tokenRef, { usedAt: nowIso });
    tx.update(userRef, {
      totpSecretEnc: null,
      totpLastAcceptedStep: null,
      totpUsedHashes: [],
      totpRecoveryRestrictedUntil: null,
      activeMfaDisableTokenHash: null,
      updatedAt: nowIso,
    });
    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, nowMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.totp_disabled",
        actorUid: user.uid,
        targetType: "user",
        targetId: user.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
    return { alertOutboxId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, alertOutboxId: txOut.alertOutboxId };
}

export async function regenerateUserBackupCodes(
  session: VerifiedSession,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; backupCodes: string[]; alertOutboxId: string }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const rl = await deps.rateLimiter.consume(
    "mfaMutationUser",
    session.uid,
    ROUTE_RATE_LIMITS.mfaMutationUser,
  );
  if (!rl.allowed) {
    throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const preSnap = await userRef.get();
  if (!preSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const generated = generateBackupCodes(session.uid, deps.getBackupCodeKey());
  const preparedAlert = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_changed_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });
  const nowIso = new Date(nowMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const uSnap = await tx.get(userRef);
    if (!uSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const u = uSnap.data() as UserDocument;
    if (u.status !== "active" || u.sessionVersion !== session.sessionVersion) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    tx.update(userRef, {
      backupCodeHashes: generated.hashedCodes,
      updatedAt: nowIso,
    });
    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, nowMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.mfa.backup_codes_regenerated",
        actorUid: u.uid,
        targetType: "user",
        targetId: u.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
    return { alertOutboxId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, backupCodes: generated.plaintextCodes, alertOutboxId: txOut.alertOutboxId };
}

export interface ActiveSessionView {
  familyId: string;
  currentSid: string;
  isCurrent: boolean;
  userAgentSummary: string;
  mfaMethod: string;
  createdAt: string;
  lastSeenAt: string;
  updatedAt: string;
}

export async function listActiveSessions(
  session: VerifiedSession,
  rawDeps: AuthServiceDeps = {},
): Promise<ActiveSessionView[]> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  // DG4-06: Order by updatedAt DESC so live recent families are never hidden behind stale unrevoked rows
  const famSnap = await deps.db
    .collection("session_families")
    .where("uid", "==", session.uid)
    .where("revokedAt", "==", null)
    .orderBy("updatedAt", "desc")
    .limit(50)
    .get();

  const familyMap = new Map<string, SessionFamilyDocument>();
  for (const d of famSnap.docs) {
    const f = d.data() as SessionFamilyDocument;
    if (f.revokedAt !== null) continue;
    if (f.ttlAt && typeof f.ttlAt.toMillis === "function" && f.ttlAt.toMillis() <= nowMs) {
      continue;
    }
    familyMap.set(f.familyId, f);
  }
  if (!familyMap.has(session.familyId)) {
    const ownFamSnap = await deps.db.collection("session_families").doc(session.familyId).get();
    if (ownFamSnap.exists) {
      const ownFam = ownFamSnap.data() as SessionFamilyDocument;
      if (ownFam.uid === session.uid && ownFam.revokedAt === null) {
        familyMap.set(ownFam.familyId, ownFam);
      }
    }
  }

  const liveFamilies = Array.from(familyMap.values());
  const sessSnaps = await Promise.all(
    liveFamilies.map((f) => deps.db.collection("sessions").doc(f.currentSid).get()),
  );

  const views: ActiveSessionView[] = [];
  for (let i = 0; i < liveFamilies.length; i++) {
    const fam = liveFamilies[i];
    if (!fam) continue;
    const snap = sessSnaps[i];
    // DG4-06: Reject ghost families whose current session doc is missing, rotated, revoked, expired, or stale sv
    if (!snap?.exists) {
      continue;
    }
    const sDoc = snap.data() as SessionDocument;
    const expMs = Date.parse(sDoc.expiresAt ?? "");
    if (
      sDoc.uid !== session.uid ||
      sDoc.revokedAt !== null ||
      sDoc.rotatedAt !== null ||
      sDoc.sessionVersion !== session.sessionVersion ||
      (Number.isFinite(expMs) && expMs <= nowMs)
    ) {
      continue;
    }
    if (session.role === "admin") {
      const lastSeenMs = Date.parse(sDoc.lastSeenAt ?? fam.updatedAt);
      if (Number.isFinite(lastSeenMs) && nowMs - lastSeenMs > ADMIN_IDLE_TIMEOUT_MS) {
        continue;
      }
    }
    views.push({
      familyId: fam.familyId,
      currentSid: fam.currentSid,
      isCurrent: fam.familyId === session.familyId,
      userAgentSummary: sDoc.userAgentSummary || "Unknown device",
      mfaMethod: sDoc.mfaMethod ?? session.mfaMethod,
      createdAt: sDoc.createdAt ?? fam.updatedAt,
      lastSeenAt: sDoc.lastSeenAt ?? fam.updatedAt,
      updatedAt: fam.updatedAt,
    });
  }

  views.sort((a, b) => {
    if (a.isCurrent !== b.isCurrent) return a.isCurrent ? -1 : 1;
    return b.lastSeenAt.localeCompare(a.lastSeenAt);
  });
  return views;
}

export async function revokeUserSessionFamily(
  session: VerifiedSession,
  familyId: string,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; signedOutCurrent: boolean }> {
  if (!SAFE_DOC_ID_RE.test(familyId)) {
    throw new AuthError("NOT_FOUND", 404);
  }
  const deps = resolveAuthDeps(rawDeps);
  const famRef = deps.db.collection("session_families").doc(familyId);
  const famSnap = await famRef.get();
  if (!famSnap.exists || (famSnap.data() as SessionFamilyDocument).uid !== session.uid) {
    throw new AuthError("NOT_FOUND", 404);
  }

  await revokeTokenFamily(familyId, { db: deps.db, now: deps.now, reason: "logout" });

  const nowMs = deps.now();
  const auditOutboxId = await deps.db.runTransaction(async (tx) =>
    enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.session.revoked",
        actorUid: session.uid,
        targetType: "session_family",
        targetId: familyId,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    ),
  );
  await drainOrScheduleAuditOutbox(auditOutboxId, deps);
  return { ok: true, signedOutCurrent: familyId === session.familyId };
}

export async function revokeUserSessionsBatch(
  session: VerifiedSession,
  mode: "others" | "all",
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; signedOutCurrent: boolean }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();

  if (mode === "all") {
    // Revoking all devices bumps sessionVersion, invalidating all PATs (D8) and device cookies (DG1-M2)
    assertStepUpFresh(session, nowMs);
    await revokeAllUserSessions(session.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: true,
      reason: "logout",
      emailHmacSecretHex: deps.emailHmacSecretHex,
    });
  } else {
    await revokeAllUserSessions(session.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: false,
      reason: "logout",
      excludeFamilyId: session.familyId,
    });
  }

  const auditOutboxId = await deps.db.runTransaction(async (tx) =>
    enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: mode === "all" ? "auth.sessions.revoked_all" : "auth.sessions.revoked_others",
        actorUid: session.uid,
        targetType: "user",
        targetId: session.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    ),
  );
  await drainOrScheduleAuditOutbox(auditOutboxId, deps);
  return { ok: true, signedOutCurrent: mode === "all" };
}

export interface PersonalAuditItem {
  id: string;
  eventType: string;
  targetType: string;
  targetId: string;
  outcome: string;
  userAgentSummary: string;
  createdAt: string;
  signed: boolean;
  shard: number;
  seq: number;
}

export async function listPersonalAuditEvents(
  session: VerifiedSession,
  options: { limit?: number; cursorId?: string } = {},
  rawDeps: AuthServiceDeps = {},
): Promise<{ items: PersonalAuditItem[]; nextCursor: string | null }> {
  const deps = resolveAuthDeps(rawDeps);
  const limit = Math.min(50, Math.max(1, Math.trunc(options.limit ?? 25)));
  let query: Query = deps.db
    .collection("audit_logs")
    .where("actorUid", "==", session.uid)
    .orderBy("createdAt", "desc")
    .limit(limit + 1);

  if (options.cursorId && SAFE_DOC_ID_RE.test(options.cursorId)) {
    const cursorSnap = await deps.db.collection("audit_logs").doc(options.cursorId).get();
    if (
      cursorSnap.exists &&
      (cursorSnap.data() as { actorUid?: string }).actorUid === session.uid
    ) {
      query = query.startAfter(cursorSnap);
    }
  }

  const snap = await query.get();
  const hasMore = snap.docs.length > limit;
  const pageDocs = hasMore ? snap.docs.slice(0, limit) : snap.docs;
  const items: PersonalAuditItem[] = pageDocs.map((d) => {
    const data = d.data() as Record<string, unknown>;
    return {
      id: d.id,
      eventType: String(data.eventType ?? ""),
      targetType: String(data.targetType ?? ""),
      targetId: String(data.targetId ?? ""),
      outcome: String(data.outcome ?? ""),
      userAgentSummary: String(data.userAgentSummary ?? ""),
      createdAt: String(data.createdAt ?? ""),
      signed: Boolean(data.signature),
      shard: Number(data.shard ?? 0),
      seq: Number(data.seq ?? 0),
    };
  });
  const nextCursor = hasMore ? (pageDocs[pageDocs.length - 1]?.id ?? null) : null;
  return { items, nextCursor };
}

const deleteAccountSchema = z
  .object({
    currentPassword: z.string().min(1).max(512),
    confirmPhrase: z.literal("DELETE"),
  })
  .strict();

async function deleteQueryInBatches(
  db: Firestore,
  baseQuery: Query,
  deadlineMs?: number,
): Promise<{ totalDeleted: number; exhausted: boolean }> {
  let totalDeleted = 0;
  while (true) {
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      return { totalDeleted, exhausted: false };
    }
    const snap = await baseQuery.limit(MAX_FIRESTORE_BATCH_WRITES).get();
    if (snap.empty) {
      return { totalDeleted, exhausted: true };
    }
    const batch = db.batch();
    for (const doc of snap.docs) {
      batch.delete(doc.ref);
    }
    await batch.commit();
    totalDeleted += snap.docs.length;
    if (snap.docs.length < MAX_FIRESTORE_BATCH_WRITES) {
      return { totalDeleted, exhausted: true };
    }
  }
}

/**
 * Module 9: PDPA Account Deletion (2-Stage Atomic Tombstone -> Idempotent Batch Delete <=400/batch).
 * - Requires fresh Step-Up (<=5m), current password, and literal `"DELETE"` confirmation.
 * - Transactional Last-Admin Guard prevents deleting the final active Super-Admin.
 * - Atomically tombstones `users/{uid}.status = "deleting"`, bumps `sessionVersion`, and locks `email_index`.
 * - Wipes all user & workspace collections while explicitly retaining pseudonymized `audit_logs` (180d TTL).
 */
export async function deleteOwnAccount(
  session: VerifiedSession,
  rawInput: unknown,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<{ ok: true; alertOutboxId: string }> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const parsed = deleteAccountSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new AuthError("VALIDATION_ERROR", 400);
  }

  const rl = await deps.rateLimiter.consume(
    "accountDeleteUser",
    session.uid,
    ROUTE_RATE_LIMITS.accountDeleteUser,
  );
  if (!rl.allowed) {
    throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const preSnap = await userRef.get();
  if (!preSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const pwOk = await verifyPassword(preUser.passwordHash, parsed.data.currentPassword);
  if (!pwOk) {
    throw new AuthError("INVALID_CREDENTIALS", 401);
  }

  const preparedAlert = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "account_deleted_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });

  const emailHash = hmacEmail(normalizeEmail(preUser.email), deps.emailHmacSecretHex);
  const emailIndexRef = deps.db.collection("email_index").doc(emailHash);
  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();

  // Stage 1: Atomic Tombstone + Last-Admin Guard + Instant Session/PAT Wipe
  const stage1 = await deps.db.runTransaction(async (tx) => {
    const [uSnap, idxSnap] = await Promise.all([tx.get(userRef), tx.get(emailIndexRef)]);
    if (!uSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const u = uSnap.data() as UserDocument;
    if (
      u.status !== "active" ||
      u.sessionVersion !== session.sessionVersion ||
      u.passwordHash !== preUser.passwordHash
    ) {
      throw new AuthError("UNAUTHORIZED", 401);
    }

    if (u.role === "admin") {
      const activeAdmins = await tx.get(
        deps.db
          .collection("users")
          .where("role", "==", "admin")
          .where("status", "==", "active")
          .limit(2),
      );
      if (activeAdmins.size <= 1) {
        throw new AuthError("LAST_ADMIN_PROTECTED", 409);
      }
    }

    const nextSv = (u.sessionVersion ?? 1) + 1;
    tx.update(userRef, {
      status: "deleting",
      sessionVersion: nextSv,
      updatedAt: commitIso,
    });
    if (idxSnap.exists && (idxSnap.data() as { uid?: string }).uid === u.uid) {
      tx.update(emailIndexRef, {
        status: "deleting",
        sessionVersion: nextSv,
        updatedAt: commitIso,
      });
    }

    // DG4-03: Enqueue account_deleted_alert ONLY in Stage 2 completion transaction (never prematurely in Stage 1)
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "user.delete.initiated",
        actorUid: u.uid,
        targetType: "user",
        targetId: u.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      commitMs,
    );
    return { workspaceId: u.defaultWorkspaceId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(stage1.auditOutboxId, deps);

  // Stage 2: Idempotent Batch Delete (<=400 writes/batch) — retains pseudonymized audit_logs & audit_outbox
  const stage2 = await completeAccountDeletion(
    {
      uid: session.uid,
      workspaceId: stage1.workspaceId,
      emailHash,
      reqMeta,
      preparedAlert,
    },
    deps,
  );
  return { ok: true, alertOutboxId: stage2.alertOutboxId ?? "" };
}

/**
 * DG4-03: Idempotent Stage 2 account deletion executor shared by `deleteOwnAccount` and the
 * `outbox-sweep` cron reaper so an interrupted deletion never permanently strands PII or bricks `email_index`.
 */
export async function completeAccountDeletion(
  input: {
    uid: string;
    workspaceId: string;
    emailHash: string;
    reqMeta: Pick<RequestMeta, "ipHash" | "userAgentSummary" | "requestId">;
    preparedAlert: Awaited<ReturnType<typeof prepareEncryptedEmail>> | null;
  },
  deps: Pick<
    ReturnType<typeof resolveAuthDeps>,
    "db" | "signingPrivateKeyPem" | "now" | "scheduleAuditDrain"
  > & { deadlineMs?: number },
): Promise<{ alertOutboxId: string | null; incomplete?: boolean }> {
  const { uid, workspaceId: wsId, emailHash, reqMeta, preparedAlert } = input;
  const userRef = deps.db.collection("users").doc(uid);
  const emailIndexRef = deps.db.collection("email_index").doc(emailHash);
  const deadlineMs = deps.deadlineMs;

  const queriesToWipe: Query[] = [];
  if (wsId) {
    queriesToWipe.push(
      deps.db.collection("findings").where("workspaceId", "==", wsId),
      deps.db.collection("remediations").where("workspaceId", "==", wsId),
      deps.db.collection("checklists").where("workspaceId", "==", wsId),
      deps.db.collection("assets").where("workspaceId", "==", wsId),
      deps.db.collection("api_tokens").where("workspaceId", "==", wsId),
    );
  }
  queriesToWipe.push(
    deps.db.collection("passkeys").where("uid", "==", uid),
    deps.db.collection("sessions").where("uid", "==", uid),
    deps.db.collection("session_families").where("uid", "==", uid),
    deps.db.collection("auth_tokens").where("uid", "==", uid),
    deps.db.collection("mfa_challenges").where("uid", "==", uid),
    deps.db.collection("email_index").where("uid", "==", uid),
  );

  for (const query of queriesToWipe) {
    const res = await deleteQueryInBatches(deps.db, query, deadlineMs);
    if (!res.exhausted) {
      // RT3-04: Pause gracefully before serverless timeout; next cron tick resumes idempotently
      return { alertOutboxId: null, incomplete: true };
    }
  }

  // Final point deletes + completion email alert + signed user.delete.completed
  const doneMs = deps.now();
  const txFinal = await deps.db.runTransaction(async (tx) => {
    const idxSnap = await tx.get(emailIndexRef);
    if (wsId) {
      tx.delete(deps.db.collection("workspace_pat_quotas").doc(wsId));
      tx.delete(deps.db.collection("workspaces").doc(wsId));
    }
    if (idxSnap.exists && (idxSnap.data() as { uid?: string }).uid === uid) {
      tx.delete(emailIndexRef);
    }
    tx.delete(userRef);
    const alertOutboxId = preparedAlert
      ? enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, doneMs)
      : null;
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "user.delete.completed",
        actorUid: uid,
        targetType: "user",
        targetId: uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      doneMs,
    );
    return { alertOutboxId, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(
    txFinal.auditOutboxId,
    deps as ReturnType<typeof resolveAuthDeps>,
  );
  return { alertOutboxId: txFinal.alertOutboxId };
}

const STRANDED_DELETION_GRACE_MS = 5 * 60_000;

/**
 * DG4-03: Cron reaper finishing any `users` docs stuck in `status === "deleting"` older than 5m
 * (either from interrupted PDPA Stage 2 or expired unverified signup reclamation).
 */
export async function sweepStrandedAccountDeletions(
  rawDeps: Pick<
    AuthServiceDeps,
    "db" | "kms" | "emailHmacSecretHex" | "signingPrivateKeyPem" | "now"
  > & { deadlineMs?: number } = {},
): Promise<{ reaped: number; failed: number }> {
  const needsEnv = !rawDeps.emailHmacSecretHex || !rawDeps.signingPrivateKeyPem;
  const env = needsEnv ? getServerEnv() : null;
  const db = rawDeps.db ?? getAdminDb();
  const kms = rawDeps.kms ?? getKmsProvider();
  const emailHmacSecretHex = rawDeps.emailHmacSecretHex ?? env?.EMAIL_HMAC_SECRET ?? "";
  const signingPrivateKeyPem =
    rawDeps.signingPrivateKeyPem ?? env?.AUDIT_SIGNING_PRIVATE_KEY_PEM ?? "";
  const now = rawDeps.now ?? (() => Date.now());
  const deadlineMs = rawDeps.deadlineMs;

  const nowMs = now();
  const snap = await db.collection("users").where("status", "==", "deleting").limit(20).get();
  let reaped = 0;
  let failed = 0;

  for (const doc of snap.docs) {
    if (deadlineMs !== undefined && performance.now() >= deadlineMs) {
      break;
    }
    const u = doc.data() as UserDocument;
    const updatedMs = Date.parse(u.updatedAt ?? u.createdAt ?? "");
    if (Number.isFinite(updatedMs) && nowMs - updatedMs < STRANDED_DELETION_GRACE_MS) {
      continue;
    }
    try {
      const emailHash = hmacEmail(normalizeEmail(u.email), emailHmacSecretHex);
      const preparedAlert = u.emailVerified
        ? await prepareEncryptedEmail(kms, {
            toEmail: u.email,
            template: "account_deleted_alert",
            locale: u.locale ?? "en",
            payload: { displayName: u.displayName },
          })
        : null;
      const done = await completeAccountDeletion(
        {
          uid: u.uid,
          workspaceId: u.defaultWorkspaceId,
          emailHash,
          reqMeta: {
            ipHash: "system_cron",
            userAgentSummary: "Cron / Reaper",
            requestId: `reap_${u.uid}_${nowMs}`,
          },
          preparedAlert,
        },
        { db, signingPrivateKeyPem, now, deadlineMs },
      );
      if (done.incomplete) {
        break;
      }
      reaped++;
    } catch (err) {
      failed++;
      getSecurityLogger().error({ err, uid: u.uid }, "stranded_account_deletion_reap_failed");
    }
  }
  return { reaped, failed };
}
