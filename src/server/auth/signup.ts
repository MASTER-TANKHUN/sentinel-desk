import "server-only";
import crypto from "node:crypto";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import {
  enqueuePreparedEmailInTransaction,
  type MailLocale,
  prepareEncryptedEmail,
} from "@/server/mail/outbox";
import { hashPassword, withConstantTimeFloor } from "@/server/security/argon2";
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
  isFirestoreAlreadyExistsError,
  normalizeEmail,
  type RequestMeta,
} from "./helpers";
import type { UserDocument } from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const VERIFY_EMAIL_TTL_MS = 24 * 60 * 60_000;

export interface SignupInput {
  email: string;
  password: string;
  displayName: string;
  locale: MailLocale;
  turnstileToken?: string;
}

export type SignupResult =
  | {
      ok: true;
      code: "CHECK_YOUR_EMAIL";
      outboxId: string | null;
    }
  | {
      ok: false;
      status: 400 | 429;
      code: "WEAK_PASSWORD" | "TURNSTILE_FAILED" | "RATE_LIMITED";
      reasons?: PasswordPolicyViolation[];
      retryAfterSeconds?: number;
    };

export async function signupUser(
  input: SignupInput,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<SignupResult> {
  const deps = resolveAuthDeps(rawDeps);

  const rl = await deps.rateLimiter.consume("signupIp", reqMeta.ip64, ROUTE_RATE_LIMITS.signupIp);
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
    expectedAction: "signup",
    expectedHostname: new URL(deps.appBaseUrl).hostname,
  });
  if (!turnstile.ok) {
    return { ok: false, status: 400, code: "TURNSTILE_FAILED" };
  }

  const email = normalizeEmail(input.email);
  const displayName = input.displayName.trim().slice(0, 80);

  const pwPolicy = validatePasswordPolicy(input.password, { email, displayName });
  if (!pwPolicy.valid) {
    return {
      ok: false,
      status: 400,
      code: "WEAK_PASSWORD",
      reasons: pwPolicy.reasons,
    };
  }

  return withConstantTimeFloor(async () => {
    const emailHash = hmacEmail(email, deps.emailHmacSecretHex);
    const passwordHash = await hashPassword(input.password);
    const uid = `usr_${crypto.randomUUID()}`;
    const workspaceId = `ws_${crypto.randomUUID()}`;
    const verifyToken = generateOpaqueToken(32);
    const tokenHash = hashTokenSha256(verifyToken);
    const nowMs = deps.now();
    const nowIso = new Date(nowMs).toISOString();
    const verifyUrl = `${deps.appBaseUrl}/${input.locale}/auth/verify-email#token=${encodeURIComponent(verifyToken)}`;

    const emailIndexRef = deps.db.collection("email_index").doc(emailHash);
    const pendingExpiresMs = nowMs + VERIFY_EMAIL_TTL_MS;
    const pendingExpiresAt = new Date(pendingExpiresMs).toISOString();

    // OPUS-20 / B3.6: Pre-encrypt outbox payload BEFORE opening Firestore transaction
    const preparedEmail = await prepareEncryptedEmail(deps.kms, {
      toEmail: email,
      template: "verify_email",
      locale: input.locale,
      payload: { verifyUrl, displayName },
    });

    try {
      const txOutcome = await deps.db.runTransaction(async (tx) => {
        const existingIndexSnap = await tx.get(emailIndexRef);
        if (existingIndexSnap.exists) {
          const existingIdx = existingIndexSnap.data() as {
            uid?: string;
            status?: string;
            pendingExpiresAt?: string;
          };
          const pendingExpMs = existingIdx.pendingExpiresAt
            ? Date.parse(existingIdx.pendingExpiresAt)
            : Number.POSITIVE_INFINITY;
          const canReclaim =
            existingIdx.status === "pending" &&
            Number.isFinite(pendingExpMs) &&
            pendingExpMs <= nowMs;

          if (!canReclaim) {
            return { created: false as const, outboxId: null, auditOutboxId: null };
          }

          if (existingIdx.uid) {
            const oldUserRef = deps.db.collection("users").doc(existingIdx.uid);
            const oldUserSnap = await tx.get(oldUserRef);
            if (oldUserSnap.exists) {
              const oldUser = oldUserSnap.data() as UserDocument;
              if (oldUser.emailVerified) {
                return { created: false as const, outboxId: null, auditOutboxId: null };
              }
              tx.update(oldUserRef, { status: "deleting", updatedAt: nowIso });
            }
          }

          tx.set(emailIndexRef, {
            uid,
            status: "pending",
            pendingExpiresAt,
            updatedAt: nowIso,
          });
        } else {
          // Global Constraint #4: atomic email_index reservation prevents duplicate accounts
          tx.create(emailIndexRef, {
            uid,
            status: "pending",
            pendingExpiresAt,
            updatedAt: nowIso,
          });
        }

        const userDoc: UserDocument = {
          uid,
          email,
          passwordHash,
          passwordHistory: [passwordHash],
          defaultWorkspaceId: workspaceId,
          displayName,
          locale: input.locale,
          role: "user",
          status: "active",
          sessionVersion: 1,
          emailVerified: false,
          mfaEnabled: false,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        tx.create(deps.db.collection("users").doc(uid), userDoc);

        tx.create(deps.db.collection("workspaces").doc(workspaceId), {
          workspaceId,
          ownerId: uid,
          name: `${displayName}'s Workspace`,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        tx.create(deps.db.collection("auth_tokens").doc(tokenHash), {
          uid,
          emailHash,
          purpose: "verify_email",
          expiresAt: pendingExpiresAt,
          ttlAt: ttlAtFromMs(pendingExpiresMs),
          usedAt: null,
          invalidatedAt: null,
          createdAt: nowIso,
        });

        const enqueuedId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedEmail, nowMs);
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.signup.created",
            actorUid: uid,
            targetType: "user",
            targetId: uid,
            outcome: "success",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { locale: input.locale },
          },
          nowMs,
        );
        return { created: true as const, outboxId: enqueuedId, auditOutboxId };
      });

      if (!txOutcome.created) {
        // Zero Enumeration: identical success response for already-registered email
        return {
          ok: true,
          code: "CHECK_YOUR_EMAIL" as const,
          outboxId: null,
        };
      }

      const outboxId = txOutcome.outboxId;
      await drainOrScheduleAuditOutbox(txOutcome.auditOutboxId, deps);
      deps.onTokenIssued?.("verify_email", verifyToken);

      return {
        ok: true,
        code: "CHECK_YOUR_EMAIL" as const,
        outboxId,
      };
    } catch (err) {
      if (isFirestoreAlreadyExistsError(err)) {
        // Zero Enumeration: identical success response for already-registered email
        return {
          ok: true,
          code: "CHECK_YOUR_EMAIL" as const,
          outboxId: null,
        };
      }
      throw err;
    }
  }, deps.constantTimeFloorMs);
}

interface VerifyEmailTokenDoc {
  uid: string;
  emailHash: string;
  purpose: string;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

export type VerifyEmailResult =
  | { ok: true; uid: string }
  | {
      ok: false;
      status: 400 | 429;
      code: "INVALID_OR_EXPIRED_TOKEN" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function verifyEmailToken(
  rawToken: string,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<VerifyEmailResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "verifyEmailIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.verifyEmailIp,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const trimmed = rawToken.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmed);
  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();

  const txVerified = await deps.db.runTransaction(async (tx) => {
    const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
    const tokenSnap = await tx.get(tokenRef);
    if (!tokenSnap.exists) {
      return null;
    }
    const tokenData = tokenSnap.data() as VerifyEmailTokenDoc;
    const expiresMs = Date.parse(tokenData.expiresAt);
    if (
      tokenData.purpose !== "verify_email" ||
      tokenData.usedAt !== null ||
      tokenData.invalidatedAt !== null ||
      !Number.isFinite(expiresMs) ||
      expiresMs <= nowMs
    ) {
      return null;
    }

    const userRef = deps.db.collection("users").doc(tokenData.uid);
    const emailIndexRef = deps.db.collection("email_index").doc(tokenData.emailHash);
    const [userSnap, emailIndexSnap] = await Promise.all([tx.get(userRef), tx.get(emailIndexRef)]);
    if (!userSnap.exists || !emailIndexSnap.exists) {
      return null;
    }
    const user = userSnap.data() as UserDocument;
    const idx = emailIndexSnap.data() as { uid?: string };
    if (user.status !== "active" || idx.uid !== tokenData.uid) {
      return null;
    }

    tx.update(tokenRef, { usedAt: nowIso });
    tx.update(userRef, { emailVerified: true, updatedAt: nowIso });
    tx.update(emailIndexRef, {
      status: "active",
      pendingExpiresAt: null,
      updatedAt: nowIso,
    });
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.email.verified",
        actorUid: tokenData.uid,
        targetType: "user",
        targetId: tokenData.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      nowMs,
    );
    return { uid: tokenData.uid, auditOutboxId };
  });

  if (!txVerified) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  await drainOrScheduleAuditOutbox(txVerified.auditOutboxId, deps);

  return { ok: true, uid: txVerified.uid };
}
