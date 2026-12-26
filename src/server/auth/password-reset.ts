import "server-only";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import {
  enqueuePreparedEmailInTransaction,
  type MailLocale,
  prepareEncryptedEmail,
} from "@/server/mail/outbox";
import { hashPassword, verifyPassword, withConstantTimeFloor } from "@/server/security/argon2";
import { getSecurityLogger } from "@/server/security/logger";
import {
  type PasswordPolicyViolation,
  validatePasswordPolicy,
} from "@/server/security/password-policy";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { verifyTurnstileToken } from "@/server/security/turnstile";
import { issueDeviceToken } from "./device";
import {
  generateOpaqueToken,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  type RequestMeta,
} from "./helpers";
import { computeSourceThrottleKey } from "./login";
import {
  invalidateActiveAuthTokensInTx,
  readActiveAuthTokensInTx,
  revokeAllUserSessions,
  type UserDocument,
} from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const RESET_TOKEN_TTL_MS = 30 * 60_000;
const RESET_TOKEN_MAX_ATTEMPTS = 5;
export const PASSWORD_HISTORY_LIMIT = 5;

interface ResetTokenDoc {
  uid: string;
  purpose: string;
  sessionVersion?: number;
  attempts?: number;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

export interface RequestPasswordResetInput {
  email: string;
  locale: MailLocale;
  turnstileToken?: string;
}

export type RequestPasswordResetResult =
  | {
      ok: true;
      code: "CHECK_YOUR_EMAIL";
      outboxId: string | null;
    }
  | {
      ok: false;
      status: 400 | 429;
      code: "TURNSTILE_FAILED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function requestPasswordReset(
  input: RequestPasswordResetInput,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<RequestPasswordResetResult> {
  const deps = resolveAuthDeps(rawDeps);

  const rl = await deps.rateLimiter.consume(
    "forgotPasswordIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.forgotPasswordIp,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const turnstile = await verifyTurnstileToken({
    token: input.turnstileToken,
    remoteIp: reqMeta.clientIp,
    secretKey: deps.turnstileSecretKey,
    allowBypassInLocalMode: deps.allowLocalTurnstileBypass,
    expectedAction: "forgot_password",
    expectedHostname: new URL(deps.appBaseUrl).hostname,
  });
  if (!turnstile.ok) {
    return { ok: false, status: 400, code: "TURNSTILE_FAILED" };
  }

  return withConstantTimeFloor(async (): Promise<RequestPasswordResetResult> => {
    const email = normalizeEmail(input.email);
    const emailHash = hmacEmail(email, deps.emailHmacSecretHex);

    // P2-06: Per-email rate limit preserves zero enumeration by returning identical CHECK_YOUR_EMAIL
    const emailRl = await deps.rateLimiter.consume(
      "forgotPasswordEmail",
      emailHash,
      ROUTE_RATE_LIMITS.forgotPasswordEmail,
    );
    if (!emailRl.allowed) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    const indexSnap = await deps.db.collection("email_index").doc(emailHash).get();
    if (!indexSnap.exists) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    const indexData = indexSnap.data() as { uid?: string; status?: string };
    if (!indexData.uid || indexData.status === "reserved") {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }
    const { uid } = indexData;
    const userRef = deps.db.collection("users").doc(uid);
    const preUserSnap = await userRef.get();
    if (!preUserSnap.exists) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }
    const preUser = preUserSnap.data() as UserDocument;
    if (preUser.status !== "active") {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    const resetToken = generateOpaqueToken(32);
    const tokenHash = hashTokenSha256(resetToken);
    const nowMs = deps.now();
    const nowIso = new Date(nowMs).toISOString();
    const resetExpiresMs = nowMs + RESET_TOKEN_TTL_MS;
    const resetUrl = `${deps.appBaseUrl}/${input.locale}/auth/reset-password#token=${encodeURIComponent(resetToken)}`;

    // OPUS-20 / B3.6: Pre-encrypt outbox payload BEFORE opening Firestore transaction
    const preparedResetEmail = await prepareEncryptedEmail(deps.kms, {
      toEmail: preUser.email,
      template: "reset_password",
      locale: input.locale,
      payload: { resetUrl, displayName: preUser.displayName },
    });

    // P2-11: Atomic O(1) stale-token invalidation via users.activeResetTokenHash inside runTransaction
    const txOut = await deps.db.runTransaction(async (tx) => {
      const userSnap = await tx.get(userRef);
      if (!userSnap.exists) {
        return null;
      }
      const user = userSnap.data() as UserDocument;
      if (
        user.status !== "active" ||
        user.email !== preUser.email ||
        user.sessionVersion !== preUser.sessionVersion
      ) {
        return null;
      }

      if (user.activeResetTokenHash) {
        const prevRef = deps.db.collection("auth_tokens").doc(user.activeResetTokenHash);
        const prevSnap = await tx.get(prevRef);
        if (prevSnap.exists) {
          const prevData = prevSnap.data() as ResetTokenDoc;
          if (prevData.usedAt === null && prevData.invalidatedAt === null) {
            tx.update(prevRef, { invalidatedAt: nowIso });
          }
        }
      }

      tx.create(deps.db.collection("auth_tokens").doc(tokenHash), {
        uid,
        purpose: "reset_password",
        sessionVersion: user.sessionVersion,
        attempts: 0,
        expiresAt: new Date(resetExpiresMs).toISOString(),
        ttlAt: ttlAtFromMs(resetExpiresMs),
        usedAt: null,
        invalidatedAt: null,
        createdAt: nowIso,
      });

      tx.update(userRef, {
        activeResetTokenHash: tokenHash,
        updatedAt: nowIso,
      });

      const outboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedResetEmail, nowMs);
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.password.reset_requested",
          actorUid: uid,
          targetType: "user",
          targetId: uid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
        },
        nowMs,
      );
      return { outboxId, auditOutboxId };
    });

    if (!txOut) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
    deps.onTokenIssued?.("reset_password", resetToken);

    return {
      ok: true,
      code: "CHECK_YOUR_EMAIL",
      outboxId: txOut.outboxId,
    };
  }, deps.constantTimeFloorMs);
}

export interface ConfirmPasswordResetInput {
  token: string;
  newPassword: string;
}

export type ConfirmPasswordResetResult =
  | { ok: true; uid: string; alertOutboxId: string; deviceToken: string }
  | {
      ok: false;
      status: 400 | 429;
      code: "INVALID_OR_EXPIRED_TOKEN" | "WEAK_PASSWORD" | "PASSWORD_REUSED" | "RATE_LIMITED";
      reasons?: PasswordPolicyViolation[];
      retryAfterSeconds?: number;
    };

export async function confirmPasswordReset(
  input: ConfirmPasswordResetInput,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<ConfirmPasswordResetResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "resetPasswordIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.resetPasswordIp,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const trimmedToken = input.token.trim();
  if (trimmedToken.length < 16 || trimmedToken.length > 256) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmedToken);

  // RT1-02: Per-token rate limit prevents distributed-IP bursts against a single reset token
  const tokenRl = await deps.rateLimiter.consume(
    "resetPasswordToken",
    tokenHash,
    ROUTE_RATE_LIMITS.resetPasswordToken,
  );
  if (!tokenRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: tokenRl.retryAfterSeconds,
    };
  }

  const nowMs = deps.now();
  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);

  // RT1-02: Atomically reserve an attempt slot BEFORE running 5x Argon2id history checks & Cloud KMS wrap
  const reserved = await deps.db.runTransaction(async (tx) => {
    const tokenSnap = await tx.get(tokenRef);
    if (!tokenSnap.exists) {
      return null;
    }
    const tokenData = tokenSnap.data() as ResetTokenDoc;
    const expiresMs = Date.parse(tokenData.expiresAt);
    if (
      tokenData.purpose !== "reset_password" ||
      tokenData.usedAt !== null ||
      tokenData.invalidatedAt !== null ||
      (tokenData.attempts ?? 0) >= RESET_TOKEN_MAX_ATTEMPTS ||
      !Number.isFinite(expiresMs) ||
      expiresMs <= nowMs
    ) {
      return null;
    }

    const userRef = deps.db.collection("users").doc(tokenData.uid);
    const userSnap = await tx.get(userRef);
    if (!userSnap.exists) {
      return null;
    }
    const user = userSnap.data() as UserDocument;
    if (
      user.status !== "active" ||
      user.activeResetTokenHash === null ||
      (user.activeResetTokenHash !== undefined && user.activeResetTokenHash !== tokenHash) ||
      (tokenData.sessionVersion !== undefined && tokenData.sessionVersion !== user.sessionVersion)
    ) {
      return null;
    }

    const nextAttempts = (tokenData.attempts ?? 0) + 1;
    tx.update(tokenRef, { attempts: nextAttempts });
    return { user, userRef, nextAttempts };
  });

  if (!reserved) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }
  const { user, userRef, nextAttempts } = reserved;

  const finalizeExhaustedOnFailure = async (): Promise<void> => {
    if (nextAttempts < RESET_TOKEN_MAX_ATTEMPTS) {
      return;
    }
    await deps.db.runTransaction(async (tx) => {
      const freshSnap = await tx.get(tokenRef);
      if (!freshSnap.exists) return;
      const fresh = freshSnap.data() as ResetTokenDoc;
      if (fresh.usedAt === null && fresh.invalidatedAt === null) {
        tx.update(tokenRef, { invalidatedAt: new Date(deps.now()).toISOString() });
      }
    });
  };

  const pwPolicy = validatePasswordPolicy(input.newPassword, {
    email: user.email,
    displayName: user.displayName,
  });
  if (!pwPolicy.valid) {
    await finalizeExhaustedOnFailure();
    return { ok: false, status: 400, code: "WEAK_PASSWORD", reasons: pwPolicy.reasons };
  }

  // Check 5-Password History (current + up to 4 historical hashes)
  const historyToCheck = Array.from(
    new Set([user.passwordHash, ...(user.passwordHistory ?? [])]),
  ).slice(0, PASSWORD_HISTORY_LIMIT);

  for (const oldHash of historyToCheck) {
    if (await verifyPassword(oldHash, input.newPassword)) {
      await finalizeExhaustedOnFailure();
      return { ok: false, status: 400, code: "PASSWORD_REUSED" };
    }
  }

  const newPasswordHash = await hashPassword(input.newPassword);
  const preparedAlertEmail = await prepareEncryptedEmail(deps.kms, {
    toEmail: user.email,
    template: "password_changed_alert",
    locale: user.locale ?? "en",
    payload: { displayName: user.displayName },
  });
  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();
  const emailHash = hmacEmail(user.email, deps.emailHmacSecretHex);
  const emailIndexRef = deps.db.collection("email_index").doc(emailHash);
  const throttleKeyHash = computeSourceThrottleKey(
    normalizeEmail(user.email),
    reqMeta.ip64,
    deps.ipHmacSecretHex,
  );
  const throttleRef = deps.db.collection("login_throttle").doc(throttleKeyHash);

  const txResult = await deps.db.runTransaction(async (tx) => {
    const [freshTokenSnap, freshUserSnap, emailIndexSnap] = await Promise.all([
      tx.get(tokenRef),
      tx.get(userRef),
      tx.get(emailIndexRef),
    ]);
    if (!freshTokenSnap.exists || !freshUserSnap.exists) {
      return null;
    }
    const freshToken = freshTokenSnap.data() as ResetTokenDoc;
    const freshExp = Date.parse(freshToken.expiresAt);
    if (
      freshToken.purpose !== "reset_password" ||
      freshToken.usedAt !== null ||
      freshToken.invalidatedAt !== null ||
      (freshToken.attempts ?? 0) > RESET_TOKEN_MAX_ATTEMPTS ||
      !Number.isFinite(freshExp) ||
      freshExp <= commitMs
    ) {
      return null;
    }

    const freshUser = freshUserSnap.data() as UserDocument;
    // P2-11 & DG4-01: Re-check status, passwordHash, activeResetTokenHash (null rejects!), and sessionVersion
    if (
      freshUser.status !== "active" ||
      freshUser.passwordHash !== user.passwordHash ||
      freshUser.activeResetTokenHash === null ||
      (freshUser.activeResetTokenHash !== undefined &&
        freshUser.activeResetTokenHash !== tokenHash) ||
      (freshToken.sessionVersion !== undefined &&
        freshToken.sessionVersion !== freshUser.sessionVersion)
    ) {
      return null;
    }

    // RT1-01: Also read & atomically invalidate any pending change_email / mfa_disable tokens
    const staleTokens = await readActiveAuthTokensInTx(tx, deps.db, freshUser, tokenHash);

    const nextHistory = Array.from(
      new Set([newPasswordHash, freshUser.passwordHash, ...(freshUser.passwordHistory ?? [])]),
    ).slice(0, PASSWORD_HISTORY_LIMIT);

    const nextSessionVersion = (freshUser.sessionVersion ?? 1) + 1;
    invalidateActiveAuthTokensInTx(tx, staleTokens, commitIso);
    tx.update(tokenRef, { usedAt: commitIso });
    // X-03 / M10b: Completing password reset proves mailbox control -> mark account emailVerified
    tx.update(userRef, {
      passwordHash: newPasswordHash,
      passwordHistory: nextHistory,
      emailVerified: true,
      sessionVersion: nextSessionVersion,
      activeResetTokenHash: null,
      activeChangeEmailTokenHash: null,
      activeMfaDisableTokenHash: null,
      updatedAt: commitIso,
    });
    if (
      emailIndexSnap.exists &&
      (emailIndexSnap.data() as { uid?: string }).uid === freshUser.uid
    ) {
      tx.update(emailIndexRef, {
        status: "active",
        sessionVersion: nextSessionVersion,
        pendingExpiresAt: null,
        updatedAt: commitIso,
      });
    }
    // EX-N: Clear requester's (email, ip64) login throttle so immediate post-reset login succeeds
    tx.delete(throttleRef);

    const alertOutboxId = enqueuePreparedEmailInTransaction(
      tx,
      deps.db,
      preparedAlertEmail,
      commitMs,
    );
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.password.reset",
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
      uid: freshUser.uid,
      sessionVersion: nextSessionVersion,
      alertOutboxId,
      auditOutboxId,
    };
  });

  if (!txResult) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  // Sweep session & session_family docs across every device (sessionVersion already bumped atomically in tx)
  try {
    await revokeAllUserSessions(txResult.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: false,
    });
  } catch (err) {
    getSecurityLogger().warn(
      { err, uid: txResult.uid },
      "post_reset_session_sweep_failed_session_version_bumped",
    );
  }

  await drainOrScheduleAuditOutbox(txResult.auditOutboxId, deps);

  return {
    ok: true,
    uid: txResult.uid,
    alertOutboxId: txResult.alertOutboxId,
    // The mailbox was just proven, so a locked-out owner on a new device can sign in right away
    deviceToken: issueDeviceToken(
      txResult.uid,
      deps.deviceKey,
      deps.now(),
      txResult.sessionVersion,
    ),
  };
}
