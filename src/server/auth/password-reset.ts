import "server-only";
import { appendAuditLog } from "@/server/audit/log";
import { enqueueEmailInTransaction, type MailLocale } from "@/server/mail/outbox";
import { hashPassword, verifyPassword, withConstantTimeFloor } from "@/server/security/argon2";
import {
  type PasswordPolicyViolation,
  validatePasswordPolicy,
} from "@/server/security/password-policy";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { verifyTurnstileToken } from "@/server/security/turnstile";
import {
  generateOpaqueToken,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  type RequestMeta,
} from "./helpers";
import { revokeAllUserSessions, type UserDocument } from "./session";
import { type AuthServiceDeps, resolveAuthDeps } from "./types";

const RESET_TOKEN_TTL_MS = 30 * 60_000;
const RESET_TOKEN_MAX_ATTEMPTS = 5;
export const PASSWORD_HISTORY_LIMIT = 5;

interface ResetTokenDoc {
  uid: string;
  purpose: string;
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
      /** Internal-only for unit/integration tests; NEVER expose over HTTP */
      resetToken?: string;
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

    const { uid } = indexSnap.data() as { uid: string };
    const userRef = deps.db.collection("users").doc(uid);

    const resetToken = generateOpaqueToken(32);
    const tokenHash = hashTokenSha256(resetToken);
    const nowMs = deps.now();
    const nowIso = new Date(nowMs).toISOString();
    const resetUrl = `${deps.appBaseUrl}/${input.locale}/auth/reset-password?token=${encodeURIComponent(resetToken)}`;

    // P2-11: Atomic O(1) stale-token invalidation via users.activeResetTokenHash inside runTransaction
    const outboxId = await deps.db.runTransaction(async (tx) => {
      const userSnap = await tx.get(userRef);
      if (!userSnap.exists) {
        return null;
      }
      const user = userSnap.data() as UserDocument;
      if (user.status !== "active") {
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
        attempts: 0,
        expiresAt: new Date(nowMs + RESET_TOKEN_TTL_MS).toISOString(),
        usedAt: null,
        invalidatedAt: null,
        createdAt: nowIso,
      });

      tx.update(userRef, {
        activeResetTokenHash: tokenHash,
        updatedAt: nowIso,
      });

      return enqueueEmailInTransaction(tx, deps.db, deps.kms, {
        toEmail: user.email,
        template: "reset_password",
        locale: input.locale,
        payload: { resetUrl, displayName: user.displayName },
      });
    });

    if (!outboxId) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    await appendAuditLog(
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
      {
        db: deps.db,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: () => new Date(deps.now()),
      },
    );

    return {
      ok: true,
      code: "CHECK_YOUR_EMAIL",
      outboxId,
      resetToken,
    };
  }, deps.constantTimeFloorMs);
}

export interface ConfirmPasswordResetInput {
  token: string;
  newPassword: string;
}

export type ConfirmPasswordResetResult =
  | { ok: true; uid: string; alertOutboxId: string }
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
  const nowMs = deps.now();

  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
  const tokenSnap = await tokenRef.get();
  if (!tokenSnap.exists) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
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
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const userRef = deps.db.collection("users").doc(tokenData.uid);
  const userSnap = await userRef.get();
  if (!userSnap.exists) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }
  const user = userSnap.data() as UserDocument;
  if (
    user.status !== "active" ||
    (user.activeResetTokenHash !== undefined &&
      user.activeResetTokenHash !== null &&
      user.activeResetTokenHash !== tokenHash)
  ) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const recordResetAttemptFailure = async (): Promise<boolean> => {
    return deps.db.runTransaction(async (tx) => {
      const freshSnap = await tx.get(tokenRef);
      if (!freshSnap.exists) return true;
      const fresh = freshSnap.data() as ResetTokenDoc;
      if (
        fresh.usedAt !== null ||
        fresh.invalidatedAt !== null ||
        (fresh.attempts ?? 0) >= RESET_TOKEN_MAX_ATTEMPTS
      ) {
        return true;
      }
      const nextAttempts = (fresh.attempts ?? 0) + 1;
      tx.update(tokenRef, {
        attempts: nextAttempts,
        ...(nextAttempts >= RESET_TOKEN_MAX_ATTEMPTS
          ? { invalidatedAt: new Date(deps.now()).toISOString() }
          : {}),
      });
      return false;
    });
  };

  const pwPolicy = validatePasswordPolicy(input.newPassword, {
    email: user.email,
    displayName: user.displayName,
  });
  if (!pwPolicy.valid) {
    const exhausted = await recordResetAttemptFailure();
    return exhausted
      ? { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" }
      : { ok: false, status: 400, code: "WEAK_PASSWORD", reasons: pwPolicy.reasons };
  }

  // Check 5-Password History (current + up to 4 historical hashes)
  const historyToCheck = Array.from(
    new Set([user.passwordHash, ...(user.passwordHistory ?? [])]),
  ).slice(0, PASSWORD_HISTORY_LIMIT);

  for (const oldHash of historyToCheck) {
    if (await verifyPassword(oldHash, input.newPassword)) {
      const exhausted = await recordResetAttemptFailure();
      return exhausted
        ? { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" }
        : { ok: false, status: 400, code: "PASSWORD_REUSED" };
    }
  }

  const newPasswordHash = await hashPassword(input.newPassword);
  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();

  const txResult = await deps.db.runTransaction(async (tx) => {
    const [freshTokenSnap, freshUserSnap] = await Promise.all([tx.get(tokenRef), tx.get(userRef)]);
    if (!freshTokenSnap.exists || !freshUserSnap.exists) {
      return null;
    }
    const freshToken = freshTokenSnap.data() as ResetTokenDoc;
    const freshExp = Date.parse(freshToken.expiresAt);
    if (
      freshToken.purpose !== "reset_password" ||
      freshToken.usedAt !== null ||
      freshToken.invalidatedAt !== null ||
      (freshToken.attempts ?? 0) >= RESET_TOKEN_MAX_ATTEMPTS ||
      !Number.isFinite(freshExp) ||
      freshExp <= commitMs
    ) {
      return null;
    }

    const freshUser = freshUserSnap.data() as UserDocument;
    // P2-11: Re-check status, passwordHash (blocks concurrent history bypass), and active token
    if (
      freshUser.status !== "active" ||
      freshUser.passwordHash !== user.passwordHash ||
      (freshUser.activeResetTokenHash !== undefined &&
        freshUser.activeResetTokenHash !== null &&
        freshUser.activeResetTokenHash !== tokenHash)
    ) {
      return null;
    }

    const nextHistory = Array.from(
      new Set([newPasswordHash, freshUser.passwordHash, ...(freshUser.passwordHistory ?? [])]),
    ).slice(0, PASSWORD_HISTORY_LIMIT);

    tx.update(tokenRef, { usedAt: commitIso });
    tx.update(userRef, {
      passwordHash: newPasswordHash,
      passwordHistory: nextHistory,
      sessionVersion: (freshUser.sessionVersion ?? 1) + 1,
      activeResetTokenHash: null,
      updatedAt: commitIso,
    });

    const alertOutboxId = await enqueueEmailInTransaction(tx, deps.db, deps.kms, {
      toEmail: freshUser.email,
      template: "password_changed_alert",
      locale: freshUser.locale ?? "en",
      payload: { displayName: freshUser.displayName },
    });

    return { uid: freshUser.uid, alertOutboxId };
  });

  if (!txResult) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  // Sweep session & session_family docs across every device (sessionVersion already bumped atomically in tx)
  await revokeAllUserSessions(txResult.uid, {
    db: deps.db,
    now: deps.now,
    bumpSessionVersion: false,
  });

  await appendAuditLog(
    {
      eventType: "auth.password.reset",
      actorUid: txResult.uid,
      targetType: "user",
      targetId: txResult.uid,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return { ok: true, uid: txResult.uid, alertOutboxId: txResult.alertOutboxId };
}
