import "server-only";
import crypto from "node:crypto";
import type { Transaction } from "firebase-admin/firestore";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import {
  enqueuePreparedEmailInTransaction,
  type MailLocale,
  prepareEncryptedEmail,
} from "@/server/mail/outbox";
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
  isFirestoreAlreadyExistsError,
  normalizeEmail,
  type RequestMeta,
} from "./helpers";
import type { UserDocument } from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const VERIFY_EMAIL_TTL_MS = 24 * 60 * 60_000;
const VERIFY_EMAIL_MAX_ATTEMPTS = 5;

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
  // Same rule as passkey names (EX-J): control/bidi characters never reach storage or outgoing mail
  const displayName =
    input.displayName
      .replace(/\p{Cc}|\p{Cf}/gu, " ")
      .trim()
      .slice(0, 80) || "Operator";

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
    // Repeating a pending signup re-sends the verification mail, so cap it per mailbox (silent, zero enumeration)
    const emailRl = await deps.rateLimiter.consume(
      "signupEmail",
      emailHash,
      ROUTE_RATE_LIMITS.signupEmail,
    );
    if (!emailRl.allowed) {
      return { ok: true, code: "CHECK_YOUR_EMAIL" as const, outboxId: null };
    }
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
      // No registrant-supplied text: until the mailbox is proven, this mail goes to a stranger
      payload: { verifyUrl },
    });

    const issueVerification = (tx: Transaction, targetUid: string, eventType: string) => {
      tx.create(deps.db.collection("auth_tokens").doc(tokenHash), {
        uid: targetUid,
        emailHash,
        purpose: "verify_email",
        attempts: 0,
        expiresAt: pendingExpiresAt,
        ttlAt: ttlAtFromMs(pendingExpiresMs),
        usedAt: null,
        invalidatedAt: null,
        createdAt: nowIso,
      });
      const outboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedEmail, nowMs);
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType,
          actorUid: targetUid,
          targetType: "user",
          targetId: targetUid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { locale: input.locale },
        },
        nowMs,
      );
      return { created: true as const, outboxId, auditOutboxId };
    };

    try {
      const txOutcome = await deps.db.runTransaction(async (tx) => {
        const existingIndexSnap = await tx.get(emailIndexRef);
        if (existingIndexSnap.exists) {
          const existingIdx = existingIndexSnap.data() as {
            uid?: string;
            status?: string;
            pendingExpiresAt?: string;
            reservedUntil?: string;
          };
          const pendingExpMs = existingIdx.pendingExpiresAt
            ? Date.parse(existingIdx.pendingExpiresAt)
            : Number.POSITIVE_INFINITY;
          const isExpired = Number.isFinite(pendingExpMs) && pendingExpMs <= nowMs;

          if (existingIdx.status === "reserved") {
            const reservedExpMs = existingIdx.reservedUntil
              ? Date.parse(existingIdx.reservedUntil)
              : Number.POSITIVE_INFINITY;
            // Hold the previous owner's email for the full 72h revert window so nobody can register over it
            if (!Number.isFinite(reservedExpMs) || reservedExpMs > nowMs) {
              return { created: false as const, outboxId: null, auditOutboxId: null };
            }
          } else if (existingIdx.status !== "pending") {
            return { created: false as const, outboxId: null, auditOutboxId: null };
          } else if (existingIdx.uid) {
            const oldUserRef = deps.db.collection("users").doc(existingIdx.uid);
            const oldUserSnap = await tx.get(oldUserRef);
            const oldUser = oldUserSnap.exists ? (oldUserSnap.data() as UserDocument) : null;
            if (oldUser?.emailVerified) {
              return { created: false as const, outboxId: null, auditOutboxId: null };
            }
            // M14 #11 + DG1-L1: Never touch or reclaim any non-active (suspended/deleting) pending account
            if (oldUser && oldUser.status !== "active") {
              return { created: false as const, outboxId: null, auditOutboxId: null };
            }
            if (!isExpired && oldUser) {
              // Nobody has proven this mailbox yet: the newest registration replaces the pending one and
              // always gets its own mail. verifyEmailToken() still demands the matching password.
              const nextSessionVersion = oldUser.sessionVersion + 1;
              tx.update(oldUserRef, {
                passwordHash,
                passwordHistory: [passwordHash],
                displayName,
                locale: input.locale,
                sessionVersion: nextSessionVersion,
                updatedAt: nowIso,
              });
              tx.update(emailIndexRef, {
                pendingExpiresAt,
                sessionVersion: nextSessionVersion,
                updatedAt: nowIso,
              });
              return issueVerification(tx, oldUser.uid, "auth.signup.reissued");
            }
            if (oldUser) {
              tx.update(oldUserRef, { status: "deleting", updatedAt: nowIso });
            }
          }

          tx.set(emailIndexRef, {
            uid,
            status: "pending",
            sessionVersion: 1,
            pendingExpiresAt,
            updatedAt: nowIso,
          });
        } else {
          // Global Constraint #4: atomic email_index reservation prevents duplicate accounts
          tx.create(emailIndexRef, {
            uid,
            status: "pending",
            sessionVersion: 1,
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

        return issueVerification(tx, uid, "auth.signup.created");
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
  attempts?: number;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

function isUsableVerifyToken(
  token: VerifyEmailTokenDoc | undefined,
  nowMs: number,
): token is VerifyEmailTokenDoc {
  const expiresMs = Date.parse(token?.expiresAt ?? "");
  return (
    token?.purpose === "verify_email" &&
    token.usedAt === null &&
    token.invalidatedAt === null &&
    (token.attempts ?? 0) < VERIFY_EMAIL_MAX_ATTEMPTS &&
    Number.isFinite(expiresMs) &&
    expiresMs > nowMs
  );
}

export type VerifyEmailResult =
  | { ok: true; uid: string }
  | {
      ok: false;
      status: 400 | 429;
      code: "INVALID_OR_EXPIRED_TOKEN" | "VERIFY_PASSWORD_MISMATCH" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

/**
 * Opening the link proves control of the mailbox. It does not prove who chose the password stored on
 * the pending account, so the password is required too: without it, anyone could pre-register a
 * stranger's address and have the stranger activate it for them.
 */
export async function verifyEmailToken(
  input: { token: string; password: string },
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

  const trimmed = input.token.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmed);
  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();

  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
  // M14 #12 + DG1-M1: Atomically reserve an attempt slot BEFORE Argon2id verifyPassword so concurrent bursts
  // can never bypass the 5-attempt cap or amplify Argon2id CPU/memory.
  const reserved = await deps.db.runTransaction(async (tx) => {
    const tokenSnap = await tx.get(tokenRef);
    const tokenData = tokenSnap.exists ? (tokenSnap.data() as VerifyEmailTokenDoc) : undefined;
    if (!isUsableVerifyToken(tokenData, nowMs)) {
      return null;
    }
    const userRef = deps.db.collection("users").doc(tokenData.uid);
    const emailIndexRef = deps.db.collection("email_index").doc(tokenData.emailHash);
    const [userSnap, indexSnap] = await Promise.all([tx.get(userRef), tx.get(emailIndexRef)]);
    const user = userSnap.exists ? (userSnap.data() as UserDocument) : undefined;
    if (
      user?.status !== "active" ||
      user.emailVerified ||
      (indexSnap.data() as { uid?: string } | undefined)?.uid !== tokenData.uid
    ) {
      return null;
    }
    const nextAttempts = (tokenData.attempts ?? 0) + 1;
    tx.update(tokenRef, { attempts: nextAttempts });
    return {
      passwordHash: user.passwordHash,
      nextAttempts,
    };
  });
  if (!reserved) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  if (!(await verifyPassword(reserved.passwordHash, input.password))) {
    const exhausted = reserved.nextAttempts >= VERIFY_EMAIL_MAX_ATTEMPTS;
    if (exhausted) {
      await deps.db.runTransaction(async (tx) => {
        const snap = await tx.get(tokenRef);
        if (!snap.exists) {
          return;
        }
        const data = snap.data() as VerifyEmailTokenDoc;
        if (data.usedAt === null && data.invalidatedAt === null) {
          tx.update(tokenRef, { invalidatedAt: nowIso });
        }
      });
    }
    return {
      ok: false,
      status: 400,
      code: exhausted ? "INVALID_OR_EXPIRED_TOKEN" : "VERIFY_PASSWORD_MISMATCH",
    };
  }

  const txVerified = await deps.db.runTransaction(async (tx) => {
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
      (tokenData.attempts ?? 0) > VERIFY_EMAIL_MAX_ATTEMPTS ||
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
    if (
      user.status !== "active" ||
      user.emailVerified ||
      idx.uid !== tokenData.uid ||
      user.passwordHash !== reserved.passwordHash
    ) {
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
