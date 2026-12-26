import "server-only";
import { z } from "zod";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import {
  generateOpaqueToken,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  type RequestMeta,
} from "@/server/auth/helpers";
import {
  AuthError,
  assertStepUpFresh,
  invalidateActiveAuthTokensInTx,
  readActiveAuthTokensInTx,
  revokeAllUserSessions,
  type UserDocument,
  type VerifiedSession,
} from "@/server/auth/session";
import {
  type AuthServiceDeps,
  drainOrScheduleAuditOutbox,
  resolveAuthDeps,
} from "@/server/auth/types";
import { ttlAtFromMs } from "@/server/firebase/admin";
import { enqueuePreparedEmailInTransaction, prepareEncryptedEmail } from "@/server/mail/outbox";
import { hashPassword, verifyPassword, withConstantTimeFloor } from "@/server/security/argon2";
import { getSecurityLogger } from "@/server/security/logger";
import {
  type PasswordPolicyViolation,
  validatePasswordPolicy,
} from "@/server/security/password-policy";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";

export const AVATAR_PRESETS = ["slate", "vermilion", "forest", "cobalt", "amber", "plum"] as const;

export type AvatarPreset = (typeof AVATAR_PRESETS)[number];

const CHANGE_EMAIL_TTL_MS = 30 * 60_000;
const CHANGE_EMAIL_MAX_ATTEMPTS = 5;
export const EMAIL_CHANGE_REVERT_TTL_MS = 72 * 60 * 60_000;
const REVERT_EMAIL_MAX_ATTEMPTS = 5;
const PASSWORD_HISTORY_LIMIT = 5;

function stripControlAndBidi(raw: string): string {
  return raw
    .replace(/\p{Cc}|\p{Cf}/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Module 8: Grapheme-safe initials using `Intl.Segmenter` so Thai tone/vowel marks and
 * combined Unicode glyphs are never split into broken code units.
 */
export function extractGraphemeInitials(displayName: string): string {
  const cleaned = stripControlAndBidi(displayName);
  if (!cleaned) {
    return "OP";
  }
  const words = cleaned.split(/\s+/).filter((w) => w.length > 0);
  const segmenter = new Intl.Segmenter("und", { granularity: "grapheme" });
  const firstGrapheme = (word: string): string => {
    for (const seg of segmenter.segment(word)) {
      return seg.segment;
    }
    return "";
  };
  if (words.length >= 2) {
    const a = firstGrapheme(words[0] ?? "");
    const b = firstGrapheme(words[words.length - 1] ?? "");
    return `${a}${b}`.toUpperCase();
  }
  return firstGrapheme(words[0] ?? "").toUpperCase() || "OP";
}

export interface PublicUserProfile {
  uid: string;
  email: string;
  displayName: string;
  jobTitle: string;
  bio: string;
  avatarPreset: AvatarPreset;
  locale: "en" | "th";
  role: "user" | "admin";
  mfaEnabled: boolean;
  hasTotp: boolean;
  passkeyCount: number;
  initials: string;
  createdAt: string;
  updatedAt: string;
}

const updateProfileSchema = z
  .object({
    displayName: z.string().min(1).max(120),
    jobTitle: z.string().max(120).optional().default(""),
    bio: z.string().max(500).optional().default(""),
    locale: z.enum(["en", "th"]),
    avatarPreset: z.enum(AVATAR_PRESETS),
  })
  .strict();

function toPublicProfile(user: UserDocument, passkeyCount: number): PublicUserProfile {
  const preset = AVATAR_PRESETS.includes(user.avatarPreset as AvatarPreset)
    ? (user.avatarPreset as AvatarPreset)
    : "slate";
  return {
    uid: user.uid,
    email: user.email,
    displayName: user.displayName,
    jobTitle: user.jobTitle ?? "",
    bio: user.bio ?? "",
    avatarPreset: preset,
    locale: user.locale ?? "en",
    role: user.role,
    mfaEnabled: user.mfaEnabled,
    hasTotp: Boolean(user.totpSecretEnc),
    passkeyCount,
    initials: extractGraphemeInitials(user.displayName),
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

export async function getUserProfile(
  uid: string,
  rawDeps: AuthServiceDeps = {},
): Promise<PublicUserProfile | null> {
  const deps = resolveAuthDeps(rawDeps);
  const [userSnap, pkCountSnap] = await Promise.all([
    deps.db.collection("users").doc(uid).get(),
    deps.db.collection("passkeys").where("uid", "==", uid).count().get(),
  ]);
  if (!userSnap.exists) {
    return null;
  }
  const user = userSnap.data() as UserDocument;
  return toPublicProfile(user, pkCountSnap.data().count);
}

export async function updateUserProfile(
  session: VerifiedSession,
  rawInput: unknown,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<PublicUserProfile> {
  const parsed = updateProfileSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new AuthError("VALIDATION_ERROR", 400);
  }
  const displayName = stripControlAndBidi(parsed.data.displayName).slice(0, 80);
  if (displayName.length === 0) {
    throw new AuthError("VALIDATION_ERROR", 400);
  }
  const jobTitle = stripControlAndBidi(parsed.data.jobTitle).slice(0, 80);
  const bio = stripControlAndBidi(parsed.data.bio).slice(0, 300);

  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();
  const userRef = deps.db.collection("users").doc(session.uid);

  const txOut = await deps.db.runTransaction(async (tx) => {
    const snap = await tx.get(userRef);
    if (!snap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const existing = snap.data() as UserDocument;
    if (existing.status !== "active" || existing.sessionVersion !== session.sessionVersion) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const updated: UserDocument = {
      ...existing,
      displayName,
      jobTitle,
      bio,
      locale: parsed.data.locale,
      avatarPreset: parsed.data.avatarPreset,
      updatedAt: nowIso,
    };
    tx.update(userRef, {
      displayName,
      jobTitle,
      bio,
      locale: parsed.data.locale,
      avatarPreset: parsed.data.avatarPreset,
      updatedAt: nowIso,
    });
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "user.profile.updated",
        actorUid: session.uid,
        targetType: "user",
        targetId: session.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: { locale: parsed.data.locale, avatarPreset: parsed.data.avatarPreset },
      },
      nowMs,
    );
    return { updated, auditOutboxId };
  });

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  const pkCount = (
    await deps.db.collection("passkeys").where("uid", "==", session.uid).count().get()
  ).data().count;
  return toPublicProfile(txOut.updated, pkCount);
}

const requestEmailChangeSchema = z
  .object({
    newEmail: z.string().email().max(254),
    currentPassword: z.string().min(1).max(512),
  })
  .strict();

interface ChangeEmailTokenDoc {
  uid: string;
  purpose: "change_email";
  sessionVersion?: number;
  oldEmailHash: string;
  newEmail: string;
  newEmailHash: string;
  attempts: number;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

export type RequestEmailChangeResult =
  | { ok: true; code: "CHECK_YOUR_EMAIL"; outboxId: string | null }
  | {
      ok: false;
      status: 400 | 401 | 403 | 429;
      code: "VALIDATION_ERROR" | "INVALID_CREDENTIALS" | "STEP_UP_REQUIRED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

/**
 * Module 8: Initiates an email change with fresh Step-Up (<=5m), current password verification,
 * constant-time Zero Enumeration, and zero user-supplied text in the confirmation email.
 */
export async function requestEmailChange(
  session: VerifiedSession,
  rawInput: unknown,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<RequestEmailChangeResult> {
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(session, nowMs);

  const parsed = requestEmailChangeSchema.safeParse(rawInput);
  if (!parsed.success) {
    return { ok: false, status: 400, code: "VALIDATION_ERROR" };
  }

  const userRl = await deps.rateLimiter.consume(
    "changeEmailUser",
    session.uid,
    ROUTE_RATE_LIMITS.changeEmailUser,
  );
  if (!userRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: userRl.retryAfterSeconds,
    };
  }

  const userRef = deps.db.collection("users").doc(session.uid);
  const preUserSnap = await userRef.get();
  if (!preUserSnap.exists) {
    throw new AuthError("UNAUTHORIZED", 401);
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || preUser.sessionVersion !== session.sessionVersion) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const pwValid = await verifyPassword(preUser.passwordHash, parsed.data.currentPassword);
  if (!pwValid) {
    return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
  }

  return withConstantTimeFloor(async (): Promise<RequestEmailChangeResult> => {
    const newEmail = normalizeEmail(parsed.data.newEmail);
    const oldEmail = normalizeEmail(preUser.email);
    const newEmailHash = hmacEmail(newEmail, deps.emailHmacSecretHex);
    const oldEmailHash = hmacEmail(oldEmail, deps.emailHmacSecretHex);

    let canAttemptIssue = newEmail !== oldEmail;
    if (canAttemptIssue) {
      const targetRl = await deps.rateLimiter.consume(
        "changeEmailTarget",
        newEmailHash,
        ROUTE_RATE_LIMITS.changeEmailTarget,
      );
      if (!targetRl.allowed) {
        // Zero Enumeration: suppress mail silently while keeping identical audit & prior-token behavior
        canAttemptIssue = false;
      }
    }

    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashTokenSha256(rawToken);
    const txNowMs = deps.now();
    const txNowIso = new Date(txNowMs).toISOString();
    const expMs = txNowMs + CHANGE_EMAIL_TTL_MS;
    const locale = preUser.locale ?? "en";
    const confirmUrl = `${deps.appBaseUrl}/${locale}/auth/confirm-email-change#token=${encodeURIComponent(rawToken)}`;

    // Pre-encrypt outside transaction (OPUS-20); ZERO user-supplied displayName in mail to new unverified address!
    const preparedMail = canAttemptIssue
      ? await prepareEncryptedEmail(deps.kms, {
          toEmail: newEmail,
          template: "change_email_confirm",
          locale,
          payload: { confirmUrl },
        })
      : null;

    const newIndexRef = deps.db.collection("email_index").doc(newEmailHash);

    const txOut = await deps.db.runTransaction(async (tx) => {
      const [uSnap, newIdxSnap] = await Promise.all([tx.get(userRef), tx.get(newIndexRef)]);
      if (!uSnap.exists) {
        return { issued: false as const, outboxId: null, auditOutboxId: null };
      }
      const u = uSnap.data() as UserDocument;
      if (u.status !== "active" || u.sessionVersion !== session.sessionVersion) {
        return { issued: false as const, outboxId: null, auditOutboxId: null };
      }

      let targetAvailable = canAttemptIssue && preparedMail !== null;
      if (targetAvailable && newIdxSnap.exists) {
        const idx = newIdxSnap.data() as {
          status?: string;
          pendingExpiresAt?: string;
          reservedUntil?: string;
        };
        const pendingExpMs = idx.pendingExpiresAt
          ? Date.parse(idx.pendingExpiresAt)
          : Number.POSITIVE_INFINITY;
        const reservedExpMs = idx.reservedUntil
          ? Date.parse(idx.reservedUntil)
          : Number.POSITIVE_INFINITY;
        const canIgnorePending =
          idx.status === "pending" && Number.isFinite(pendingExpMs) && pendingExpMs <= txNowMs;
        const canIgnoreExpiredReservation =
          idx.status === "reserved" && Number.isFinite(reservedExpMs) && reservedExpMs <= txNowMs;
        if (!canIgnorePending && !canIgnoreExpiredReservation) {
          targetAvailable = false;
        }
      }

      // DG4-02: Always invalidate any prior pending change_email token AND emit identical audit event
      // regardless of target availability so neither personal audit logs nor prior token state leak enumeration.
      if (u.activeChangeEmailTokenHash) {
        const prevRef = deps.db.collection("auth_tokens").doc(u.activeChangeEmailTokenHash);
        const prevSnap = await tx.get(prevRef);
        if (prevSnap.exists) {
          const prev = prevSnap.data() as ChangeEmailTokenDoc;
          if (prev.usedAt === null && prev.invalidatedAt === null) {
            tx.update(prevRef, { invalidatedAt: txNowIso });
          }
        }
      }

      let outboxId: string | null = null;
      if (targetAvailable && preparedMail) {
        tx.create(deps.db.collection("auth_tokens").doc(tokenHash), {
          uid: u.uid,
          purpose: "change_email",
          sessionVersion: u.sessionVersion,
          oldEmailHash,
          newEmail,
          newEmailHash,
          attempts: 0,
          expiresAt: new Date(expMs).toISOString(),
          ttlAt: ttlAtFromMs(expMs),
          usedAt: null,
          invalidatedAt: null,
          createdAt: txNowIso,
        });
        tx.update(userRef, { activeChangeEmailTokenHash: tokenHash, updatedAt: txNowIso });
        outboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedMail, txNowMs);
      } else {
        tx.update(userRef, { activeChangeEmailTokenHash: null, updatedAt: txNowIso });
      }

      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.email.change_requested",
          actorUid: u.uid,
          targetType: "user",
          targetId: u.uid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
        },
        txNowMs,
      );
      return { issued: targetAvailable, outboxId, auditOutboxId };
    });

    await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
    if (!txOut.issued) {
      return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null };
    }

    deps.onTokenIssued?.("change_email", rawToken);
    return { ok: true, code: "CHECK_YOUR_EMAIL", outboxId: txOut.outboxId };
  }, deps.constantTimeFloorMs);
}

export type ConfirmEmailChangeResult =
  | {
      ok: true;
      uid: string;
      alertOutboxIds: string[];
    }
  | {
      ok: false;
      status: 400 | 429;
      code: "INVALID_OR_EXPIRED_TOKEN" | "VERIFY_PASSWORD_MISMATCH" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

function isUsableChangeEmailToken(
  token: ChangeEmailTokenDoc | undefined,
  nowMs: number,
): token is ChangeEmailTokenDoc {
  const expMs = Date.parse(token?.expiresAt ?? "");
  return (
    token?.purpose === "change_email" &&
    token.usedAt === null &&
    token.invalidatedAt === null &&
    (token.attempts ?? 0) < CHANGE_EMAIL_MAX_ATTEMPTS &&
    Number.isFinite(expMs) &&
    expMs > nowMs
  );
}

/**
 * Module 8: Completes email change atomically:
 * - Atomic pre-Argon2id attempt slot reservation (cap 5 -> burn token)
 * - Verifies account password so a leaked confirmation link alone cannot hijack the swap
 * - Atomically creates `email_index/{new}`, deletes `email_index/{old}`, bumps `sessionVersion`,
 *   enqueues alerts to both addresses, and logs ECDSA-signed `auth.email.changed`.
 */
export async function confirmEmailChange(
  input: { token: string; currentPassword: string },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<ConfirmEmailChangeResult> {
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

  const reserved = await deps.db.runTransaction(async (tx) => {
    const tSnap = await tx.get(tokenRef);
    const tData = tSnap.exists ? (tSnap.data() as ChangeEmailTokenDoc) : undefined;
    if (!isUsableChangeEmailToken(tData, nowMs)) {
      return null;
    }
    const uSnap = await tx.get(deps.db.collection("users").doc(tData.uid));
    const u = uSnap.exists ? (uSnap.data() as UserDocument) : undefined;
    if (
      u?.status !== "active" ||
      u.activeChangeEmailTokenHash !== tokenHash ||
      (tData.sessionVersion !== undefined && tData.sessionVersion !== u.sessionVersion)
    ) {
      return null;
    }
    const nextAttempts = (tData.attempts ?? 0) + 1;
    tx.update(tokenRef, { attempts: nextAttempts });
    return {
      uid: u.uid,
      oldEmail: u.email,
      newEmail: tData.newEmail,
      displayName: u.displayName,
      locale: u.locale ?? ("en" as const),
      passwordHash: u.passwordHash,
      nextAttempts,
    };
  });

  if (!reserved) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  if (!(await verifyPassword(reserved.passwordHash, input.currentPassword))) {
    const exhausted = reserved.nextAttempts >= CHANGE_EMAIL_MAX_ATTEMPTS;
    if (exhausted) {
      await deps.db.runTransaction(async (tx) => {
        const snap = await tx.get(tokenRef);
        if (!snap.exists) return;
        const curr = snap.data() as ChangeEmailTokenDoc;
        if (curr.usedAt === null && curr.invalidatedAt === null) {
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

  const rawRevertToken = generateOpaqueToken(32);
  const revertTokenHash = hashTokenSha256(rawRevertToken);
  const revertUrl = `${deps.appBaseUrl}/${reserved.locale}/auth/revert-email-change#token=${encodeURIComponent(rawRevertToken)}`;

  // Pre-encrypt security alerts outside transaction (OPUS-20); ONLY old mailbox receives the 72h revert link
  const [alertOld, alertNew] = await Promise.all([
    prepareEncryptedEmail(deps.kms, {
      toEmail: reserved.oldEmail,
      template: "email_changed_alert",
      locale: reserved.locale,
      payload: { displayName: reserved.displayName, revertUrl },
    }),
    prepareEncryptedEmail(deps.kms, {
      toEmail: reserved.newEmail,
      template: "email_changed_alert",
      locale: reserved.locale,
      payload: { displayName: reserved.displayName },
    }),
  ]);

  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();
  const revertExpMs = commitMs + EMAIL_CHANGE_REVERT_TTL_MS;
  const revertExpiresAt = new Date(revertExpMs).toISOString();

  const txResult = await deps.db.runTransaction(async (tx) => {
    const tSnap = await tx.get(tokenRef);
    if (!tSnap.exists) return null;
    const tData = tSnap.data() as ChangeEmailTokenDoc;
    const expMs = Date.parse(tData.expiresAt);
    if (
      tData.purpose !== "change_email" ||
      tData.usedAt !== null ||
      tData.invalidatedAt !== null ||
      (tData.attempts ?? 0) > CHANGE_EMAIL_MAX_ATTEMPTS ||
      !Number.isFinite(expMs) ||
      expMs <= commitMs
    ) {
      return null;
    }

    const userRef = deps.db.collection("users").doc(tData.uid);
    const oldIndexRef = deps.db.collection("email_index").doc(tData.oldEmailHash);
    const newIndexRef = deps.db.collection("email_index").doc(tData.newEmailHash);
    const [uSnap, oldIdxSnap, newIdxSnap] = await Promise.all([
      tx.get(userRef),
      tx.get(oldIndexRef),
      tx.get(newIndexRef),
    ]);
    if (!uSnap.exists) return null;
    const user = uSnap.data() as UserDocument;
    if (
      user.status !== "active" ||
      user.activeChangeEmailTokenHash !== tokenHash ||
      user.passwordHash !== reserved.passwordHash ||
      (tData.sessionVersion !== undefined && tData.sessionVersion !== user.sessionVersion)
    ) {
      return null;
    }

    // Re-verify target email_index is still free (or expired non-suspended pending / expired reservation)
    let reclaimOldPendingUserRef: FirebaseFirestore.DocumentReference | null = null;
    if (newIdxSnap.exists) {
      const idx = newIdxSnap.data() as {
        uid?: string;
        status?: string;
        pendingExpiresAt?: string;
        reservedUntil?: string;
      };
      const pendingExpMs = idx.pendingExpiresAt
        ? Date.parse(idx.pendingExpiresAt)
        : Number.POSITIVE_INFINITY;
      const reservedExpMs = idx.reservedUntil
        ? Date.parse(idx.reservedUntil)
        : Number.POSITIVE_INFINITY;
      const isExpiredPending =
        idx.status === "pending" && Number.isFinite(pendingExpMs) && pendingExpMs <= commitMs;
      const isExpiredReservation =
        idx.status === "reserved" && Number.isFinite(reservedExpMs) && reservedExpMs <= commitMs;
      if (!isExpiredPending && !isExpiredReservation) {
        return null;
      }
      if (isExpiredPending && idx.uid) {
        const pendingRef = deps.db.collection("users").doc(idx.uid);
        const pendingSnap = await tx.get(pendingRef);
        if (pendingSnap.exists) {
          const pUser = pendingSnap.data() as UserDocument;
          if (pUser.emailVerified || pUser.status !== "active") {
            return null;
          }
          reclaimOldPendingUserRef = pendingRef;
        }
      }
    }

    // DG4-01: Read any active reset/MFA-disable tokens issued to old mailbox before writing
    const staleResetRef = user.activeResetTokenHash
      ? deps.db.collection("auth_tokens").doc(user.activeResetTokenHash)
      : null;
    const staleMfaDisableRef = user.activeMfaDisableTokenHash
      ? deps.db.collection("auth_tokens").doc(user.activeMfaDisableTokenHash)
      : null;
    const [staleResetSnap, staleMfaSnap] = await Promise.all([
      staleResetRef ? tx.get(staleResetRef) : Promise.resolve(null),
      staleMfaDisableRef ? tx.get(staleMfaDisableRef) : Promise.resolve(null),
    ]);

    const nextSessionVersion = (user.sessionVersion ?? 1) + 1;

    if (staleResetRef && staleResetSnap?.exists) {
      const d = staleResetSnap.data() as { usedAt?: string | null; invalidatedAt?: string | null };
      if (d.usedAt === null && d.invalidatedAt === null) {
        tx.update(staleResetRef, { invalidatedAt: commitIso });
      }
    }
    if (staleMfaDisableRef && staleMfaSnap?.exists) {
      const d = staleMfaSnap.data() as { usedAt?: string | null; invalidatedAt?: string | null };
      if (d.usedAt === null && d.invalidatedAt === null) {
        tx.update(staleMfaDisableRef, { invalidatedAt: commitIso });
      }
    }

    if (reclaimOldPendingUserRef) {
      tx.update(reclaimOldPendingUserRef, { status: "deleting", updatedAt: commitIso });
    }
    tx.set(newIndexRef, {
      uid: user.uid,
      status: "active",
      sessionVersion: nextSessionVersion,
      pendingExpiresAt: null,
      reservedUntil: null,
      revertTokenHash: null,
      updatedAt: commitIso,
    });
    // Reserve the previous owner's email for 72h so nobody can register over it during the revert window
    if (
      oldIdxSnap.exists &&
      (oldIdxSnap.data() as { uid?: string }).uid === user.uid &&
      tData.oldEmailHash !== tData.newEmailHash
    ) {
      tx.set(oldIndexRef, {
        uid: user.uid,
        status: "reserved",
        reservedUntil: revertExpiresAt,
        revertTokenHash,
        sessionVersion: nextSessionVersion,
        pendingExpiresAt: null,
        updatedAt: commitIso,
      });
    }
    tx.create(deps.db.collection("auth_tokens").doc(revertTokenHash), {
      uid: user.uid,
      purpose: "revert_email_change",
      oldEmail: reserved.oldEmail,
      oldEmailHash: tData.oldEmailHash,
      newEmail: tData.newEmail,
      newEmailHash: tData.newEmailHash,
      attempts: 0,
      expiresAt: revertExpiresAt,
      ttlAt: ttlAtFromMs(revertExpMs),
      usedAt: null,
      invalidatedAt: null,
      createdAt: commitIso,
    });
    tx.update(userRef, {
      email: tData.newEmail,
      emailVerified: true,
      sessionVersion: nextSessionVersion,
      activeChangeEmailTokenHash: null,
      activeResetTokenHash: null,
      activeMfaDisableTokenHash: null,
      updatedAt: commitIso,
    });
    tx.update(tokenRef, { usedAt: commitIso });

    const outboxOld = enqueuePreparedEmailInTransaction(tx, deps.db, alertOld, commitMs);
    const outboxNew = enqueuePreparedEmailInTransaction(tx, deps.db, alertNew, commitMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.email.changed",
        actorUid: user.uid,
        targetType: "user",
        targetId: user.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      },
      commitMs,
    );
    return { uid: user.uid, alertOutboxIds: [outboxOld, outboxNew], auditOutboxId };
  });

  if (!txResult) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  try {
    await revokeAllUserSessions(txResult.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: false,
      reason: "password_reset",
    });
  } catch (err) {
    getSecurityLogger().warn({ err, uid: txResult.uid }, "post_email_change_session_sweep_failed");
  }

  deps.onTokenIssued?.("revert_email_change", rawRevertToken);
  await drainOrScheduleAuditOutbox(txResult.auditOutboxId, deps);
  return { ok: true, uid: txResult.uid, alertOutboxIds: txResult.alertOutboxIds };
}

interface RevertEmailChangeTokenDoc {
  uid: string;
  purpose: "revert_email_change";
  oldEmail: string;
  oldEmailHash: string;
  newEmail: string;
  newEmailHash: string;
  attempts: number;
  expiresAt: string;
  usedAt: string | null;
  invalidatedAt: string | null;
}

export type RevertEmailChangeResult =
  | { ok: true; uid: string; alertOutboxId: string }
  | {
      ok: false;
      status: 400 | 429;
      code: "INVALID_OR_EXPIRED_TOKEN" | "WEAK_PASSWORD" | "PASSWORD_REUSED" | "RATE_LIMITED";
      reasons?: PasswordPolicyViolation[];
      retryAfterSeconds?: number;
    };

/**
 * Self-service 72h rollback for an unauthorized email change sent exclusively to the previous mailbox.
 * - Requires a fresh strong password (cannot reuse the compromised current password or last 5 passwords).
 * - Restores `users/{uid}.email` and `email_index/{oldEmailHash}`, unlinks the attacker's email index,
 *   bumps `sessionVersion`, invalidates pending auth tokens, and revokes every session and PAT.
 */
export async function revertEmailChange(
  input: { token: string; newPassword: string },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<RevertEmailChangeResult> {
  const deps = resolveAuthDeps(rawDeps);
  const ipRl = await deps.rateLimiter.consume(
    "resetPasswordIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.resetPasswordIp,
  );
  if (!ipRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: ipRl.retryAfterSeconds,
    };
  }

  const trimmed = input.token.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmed);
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

  const reserved = await deps.db.runTransaction(async (tx) => {
    const tSnap = await tx.get(tokenRef);
    if (!tSnap.exists) return null;
    const tData = tSnap.data() as RevertEmailChangeTokenDoc;
    const expMs = Date.parse(tData.expiresAt);
    if (
      tData.purpose !== "revert_email_change" ||
      tData.usedAt !== null ||
      tData.invalidatedAt !== null ||
      (tData.attempts ?? 0) >= REVERT_EMAIL_MAX_ATTEMPTS ||
      !Number.isFinite(expMs) ||
      expMs <= nowMs
    ) {
      return null;
    }
    const userRef = deps.db.collection("users").doc(tData.uid);
    const uSnap = await tx.get(userRef);
    if (!uSnap.exists) return null;
    const user = uSnap.data() as UserDocument;
    if (user.status !== "active") {
      return null;
    }
    const nextAttempts = (tData.attempts ?? 0) + 1;
    tx.update(tokenRef, { attempts: nextAttempts });
    return { tData, user, userRef, nextAttempts };
  });

  if (!reserved) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }
  const { tData: reservedToken, user: reservedUser, userRef, nextAttempts } = reserved;

  const finalizeExhaustedOnFailure = async (): Promise<void> => {
    if (nextAttempts < REVERT_EMAIL_MAX_ATTEMPTS) return;
    await deps.db.runTransaction(async (tx) => {
      const snap = await tx.get(tokenRef);
      if (!snap.exists) return;
      const curr = snap.data() as RevertEmailChangeTokenDoc;
      if (curr.usedAt === null && curr.invalidatedAt === null) {
        tx.update(tokenRef, { invalidatedAt: new Date(deps.now()).toISOString() });
      }
    });
  };

  const pwPolicy = validatePasswordPolicy(input.newPassword, {
    email: reservedToken.oldEmail,
    displayName: reservedUser.displayName,
  });
  if (!pwPolicy.valid) {
    await finalizeExhaustedOnFailure();
    return { ok: false, status: 400, code: "WEAK_PASSWORD", reasons: pwPolicy.reasons };
  }

  const historyToCheck = Array.from(
    new Set([reservedUser.passwordHash, ...(reservedUser.passwordHistory ?? [])]),
  ).slice(0, PASSWORD_HISTORY_LIMIT);

  for (const prevHash of historyToCheck) {
    if (await verifyPassword(prevHash, input.newPassword)) {
      await finalizeExhaustedOnFailure();
      return { ok: false, status: 400, code: "PASSWORD_REUSED" };
    }
  }

  const newPasswordHash = await hashPassword(input.newPassword);
  const nextPasswordHistory = [newPasswordHash, ...historyToCheck].slice(0, PASSWORD_HISTORY_LIMIT);

  const preparedAlert = await prepareEncryptedEmail(deps.kms, {
    toEmail: reservedToken.oldEmail,
    template: "password_changed_alert",
    locale: reservedUser.locale ?? "en",
    payload: { displayName: reservedUser.displayName },
  });

  const commitMs = deps.now();
  const commitIso = new Date(commitMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const [tSnap, uSnap] = await Promise.all([tx.get(tokenRef), tx.get(userRef)]);
    if (!tSnap.exists || !uSnap.exists) return null;
    const tData = tSnap.data() as RevertEmailChangeTokenDoc;
    const expMs = Date.parse(tData.expiresAt);
    if (
      tData.purpose !== "revert_email_change" ||
      tData.usedAt !== null ||
      tData.invalidatedAt !== null ||
      (tData.attempts ?? 0) > REVERT_EMAIL_MAX_ATTEMPTS ||
      !Number.isFinite(expMs) ||
      expMs <= commitMs
    ) {
      return null;
    }

    const freshUser = uSnap.data() as UserDocument;
    if (freshUser.status !== "active" || freshUser.passwordHash !== reservedUser.passwordHash) {
      return null;
    }

    const currentEmailHash = hmacEmail(normalizeEmail(freshUser.email), deps.emailHmacSecretHex);
    const currentIndexRef = deps.db.collection("email_index").doc(currentEmailHash);
    const oldIndexRef = deps.db.collection("email_index").doc(tData.oldEmailHash);
    const [currentIdxSnap, oldIdxSnap, activePendingTokens] = await Promise.all([
      currentEmailHash === tData.oldEmailHash ? Promise.resolve(null) : tx.get(currentIndexRef),
      tx.get(oldIndexRef),
      readActiveAuthTokensInTx(tx, deps.db, freshUser),
    ]);

    // Old email index must still be reserved for (or owned by) this user — never overwrite another user
    if (oldIdxSnap.exists) {
      const oldIdx = oldIdxSnap.data() as { uid?: string; status?: string };
      if (oldIdx.uid !== freshUser.uid) {
        return null;
      }
    }

    const nextSessionVersion = (freshUser.sessionVersion ?? 1) + 1;
    invalidateActiveAuthTokensInTx(tx, activePendingTokens, commitIso);
    tx.update(tokenRef, { usedAt: commitIso });

    tx.set(oldIndexRef, {
      uid: freshUser.uid,
      status: "active",
      sessionVersion: nextSessionVersion,
      pendingExpiresAt: null,
      reservedUntil: null,
      revertTokenHash: null,
      updatedAt: commitIso,
    });
    if (
      currentIdxSnap?.exists &&
      (currentIdxSnap.data() as { uid?: string }).uid === freshUser.uid &&
      currentEmailHash !== tData.oldEmailHash
    ) {
      tx.delete(currentIndexRef);
    }

    tx.update(userRef, {
      email: tData.oldEmail,
      emailVerified: true,
      passwordHash: newPasswordHash,
      passwordHistory: nextPasswordHistory,
      sessionVersion: nextSessionVersion,
      activeResetTokenHash: null,
      activeChangeEmailTokenHash: null,
      activeMfaDisableTokenHash: null,
      updatedAt: commitIso,
    });

    const alertOutboxId = enqueuePreparedEmailInTransaction(tx, deps.db, preparedAlert, commitMs);
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "auth.email.change_reverted",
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
    return { uid: freshUser.uid, alertOutboxId, auditOutboxId };
  });

  if (!txOut) {
    return { ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" };
  }

  try {
    await revokeAllUserSessions(txOut.uid, {
      db: deps.db,
      now: deps.now,
      bumpSessionVersion: false,
      reason: "password_reset",
    });
  } catch (err) {
    getSecurityLogger().warn({ err, uid: txOut.uid }, "post_email_revert_session_sweep_failed");
  }

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, uid: txOut.uid, alertOutboxId: txOut.alertOutboxId };
}
