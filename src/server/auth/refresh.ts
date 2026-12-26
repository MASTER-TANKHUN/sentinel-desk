import "server-only";
import crypto from "node:crypto";
import type { DocumentReference } from "firebase-admin/firestore";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import { generateCsrfToken } from "@/server/security/csrf";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { signAccessToken } from "@/server/security/jwt";
import { getSecurityLogger } from "@/server/security/logger";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import {
  computeRefreshTokenMac,
  formatRefreshCookieValue,
  generateOpaqueToken,
  hashTokenSha256,
  parseRefreshCookieValue,
  type RequestMeta,
} from "./helpers";
import {
  ADMIN_ABSOLUTE_TIMEOUT_MS,
  ADMIN_IDLE_TIMEOUT_MS,
  type IssuedSessionTokens,
  resolveSessionStepUpScope,
  revokeTokenFamily,
  type SessionDocument,
  type SessionFamilyDocument,
  USER_ABSOLUTE_TIMEOUT_MS,
  USER_REFRESH_TTL_MS,
  type UserDocument,
} from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

export const REFRESH_GRACE_WINDOW_MS = 5_000;
export const REFRESH_CLOCK_SKEW_MS = 2_000;
export const REFRESH_GRACE_MAX_HITS = 2;
/** M14 / D10: Hard upper bound (2m, comfortably above the 60s refresh rate-limit window) for re-issuing an undelivered rotation. */
export const REFRESH_UNDELIVERED_REISSUE_WINDOW_MS = 120_000;
export const REFRESH_MAX_REISSUES = 2;
const REFRESH_NEVER_DELIVERED_GRACE_MAX_HITS = 5;

export type RotateRefreshResult =
  | { ok: true; tokens: IssuedSessionTokens }
  | {
      ok: false;
      status: 401 | 409 | 429;
      code: "UNAUTHORIZED" | "REFRESH_IN_PROGRESS" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

type TxDecision =
  | {
      kind: "rotated";
      uid: string;
      role: "user" | "admin";
      sessionVersion: number;
      sid: string;
      familyId: string;
      refreshSecret: string;
      auditOutboxId: string | null;
    }
  | { kind: "grace_in_progress" }
  | { kind: "ua_changed"; familyId: string; sid: string; uid: string; auditOutboxId: string }
  | {
      kind: "revoke_family";
      familyId: string;
      uid: string;
      reason: string;
      auditOutboxIds: string[];
    }
  | { kind: "unauthorized" };

export async function rotateRefreshToken(
  rawRefreshCookie: string | undefined,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<RotateRefreshResult> {
  const deps = resolveAuthDeps(rawDeps);

  // OPUS-09 / M7: High per-IP ceiling for shared NATs + tight per-sid bucket after parsing
  const ipRl = await deps.rateLimiter.consume(
    "refreshIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.refreshIp,
  );
  if (!ipRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: ipRl.retryAfterSeconds,
    };
  }

  const parsed = parseRefreshCookieValue(rawRefreshCookie);
  if (!parsed) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  const sidRl = await deps.rateLimiter.consume("refresh", parsed.sid, ROUTE_RATE_LIMITS.refresh);
  if (!sidRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: sidRl.retryAfterSeconds,
    };
  }

  const providedHash = hashTokenSha256(parsed.secret);
  const providedMac = computeRefreshTokenMac(parsed.sid, parsed.secret, deps.refreshMacKey);

  const decision = await deps.db.runTransaction(async (tx): Promise<TxDecision> => {
    // F-03 / M8: Sample clock inside tx callback so retries and cross-instance races use fresh time
    const txNowMs = deps.now();
    const txNowIso = new Date(txNowMs).toISOString();

    const sessionRef = deps.db.collection("sessions").doc(parsed.sid);
    const sessionSnap = await tx.get(sessionRef);
    if (!sessionSnap.exists) {
      return { kind: "unauthorized" };
    }

    const session = sessionSnap.data() as SessionDocument;
    if (
      !timingSafeEqualHex(session.refreshTokenHash, providedHash) ||
      !timingSafeEqualHex(session.refreshTokenMac, providedMac)
    ) {
      return { kind: "unauthorized" };
    }

    const familyRef = deps.db.collection("session_families").doc(session.familyId);
    const familySnap = await tx.get(familyRef);
    // EX-B / M8: Fail closed if session_families doc is missing or already revoked
    if (!familySnap.exists || (familySnap.data() as SessionFamilyDocument).revokedAt !== null) {
      return { kind: "unauthorized" };
    }

    const markFamilyRevokedInTx = (reason: string): string[] => {
      const sessionExpMs = Date.parse(session.expiresAt);
      const tombstoneMs = Math.max(
        Number.isFinite(sessionExpMs) ? sessionExpMs : 0,
        txNowMs + USER_REFRESH_TTL_MS,
      );
      tx.set(
        familyRef,
        {
          familyId: session.familyId,
          uid: session.uid,
          revokedAt: txNowIso,
          revokedReason: "replay",
          currentSid: session.sessionId,
          updatedAt: txNowIso,
          ttlAt: ttlAtFromMs(tombstoneMs),
        } satisfies SessionFamilyDocument,
        { merge: true },
      );
      const replayAuditId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.refresh.replay_detected",
          actorUid: session.uid,
          targetType: "session_family",
          targetId: session.familyId,
          outcome: "denied",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { reason },
        },
        txNowMs,
      );
      const revokedAuditId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.token_family.revoked",
          actorUid: session.uid,
          targetType: "session_family",
          targetId: session.familyId,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { reason },
        },
        txNowMs,
      );
      return [replayAuditId, revokedAuditId];
    };

    // X-04 / M8: Explicit logout/reset/admin/ua_changed revocation returns 401 without false replay_detected
    if (session.revokedAt !== null) {
      if (
        session.revokedReason === "logout" ||
        session.revokedReason === "password_reset" ||
        session.revokedReason === "admin" ||
        session.revokedReason === "ua_changed"
      ) {
        return { kind: "unauthorized" };
      }
      const auditOutboxIds = markFamilyRevokedInTx("revoked_token_replayed");
      return {
        kind: "revoke_family",
        familyId: session.familyId,
        uid: session.uid,
        reason: "revoked_token_replayed",
        auditOutboxIds,
      };
    }

    // Successor that no browser ever used: its response was lost on the way
    let undeliveredRef: DocumentReference | null = null;

    // Already-rotated token -> Concurrency Grace Window [-2s..+5s] (same UA, max 2 hits) vs Stolen Replay
    if (session.rotatedAt !== null) {
      const rotatedMs = Date.parse(session.rotatedAt);
      const elapsed = txNowMs - rotatedMs;
      const sameUa = timingSafeEqualHex(session.uaHash, reqMeta.uaHash);
      const hits = session.graceHitCount ?? 0;

      const firstRotatedMs = Date.parse(session.firstRotatedAt ?? session.rotatedAt);
      const elapsedSinceFirst = txNowMs - firstRotatedMs;
      const reissueCount = session.reissueCount ?? 0;

      const successorRef = session.replacedBySessionId
        ? deps.db.collection("sessions").doc(session.replacedBySessionId)
        : null;
      const successor = successorRef
        ? ((await tx.get(successorRef)).data() as SessionDocument | undefined)
        : undefined;
      const neverDelivered =
        sameUa &&
        successor?.activatedAt === null &&
        successor.revokedAt === null &&
        successor.rotatedAt === null;
      const canReissueUndelivered =
        neverDelivered &&
        Number.isFinite(rotatedMs) &&
        Number.isFinite(firstRotatedMs) &&
        elapsed > REFRESH_GRACE_WINDOW_MS &&
        elapsedSinceFirst >= 0 &&
        elapsedSinceFirst <= REFRESH_UNDELIVERED_REISSUE_WINDOW_MS &&
        reissueCount < REFRESH_MAX_REISSUES;

      // An unused successor may still be on its way to a sibling tab, so nothing is re-issued this early;
      // preserve negative clock-skew guard and a bounded grace hit cap even for undelivered successors (D10)
      if (
        sameUa &&
        Number.isFinite(rotatedMs) &&
        elapsed >= -REFRESH_CLOCK_SKEW_MS &&
        elapsed <= REFRESH_GRACE_WINDOW_MS &&
        hits < (neverDelivered ? REFRESH_NEVER_DELIVERED_GRACE_MAX_HITS : REFRESH_GRACE_MAX_HITS)
      ) {
        tx.update(sessionRef, { graceHitCount: hits + 1 });
        return { kind: "grace_in_progress" };
      }

      if (!canReissueUndelivered || !Number.isFinite(rotatedMs)) {
        const reason = sameUa ? "reused_after_grace" : "ua_mismatch_replay";
        const auditOutboxIds = markFamilyRevokedInTx(reason);
        return {
          kind: "revoke_family",
          familyId: session.familyId,
          uid: session.uid,
          reason,
          auditOutboxIds,
        };
      }

      // Rotate again from the token the browser still holds and retire the unused successor. If somebody
      // else does hold that successor, presenting it later is a replay and still kills the family.
      undeliveredRef = successorRef;
    }

    // F-04 / M8 (D1=C): Active-session UA mismatch soft-fails ONLY that sid (no family kill, non-critical audit)
    if (!timingSafeEqualHex(session.uaHash, reqMeta.uaHash)) {
      tx.update(sessionRef, {
        revokedAt: txNowIso,
        revokedReason: "ua_changed",
      });
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.session.ua_changed",
          actorUid: session.uid,
          targetType: "session",
          targetId: session.sessionId,
          outcome: "denied",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { familyId: session.familyId },
        },
        txNowMs,
      );
      return {
        kind: "ua_changed",
        familyId: session.familyId,
        sid: session.sessionId,
        uid: session.uid,
        auditOutboxId,
      };
    }

    const userRef = deps.db.collection("users").doc(session.uid);
    const userSnap = await tx.get(userRef);
    if (!userSnap.exists) {
      return { kind: "unauthorized" };
    }
    const user = userSnap.data() as UserDocument;
    if (
      user.status !== "active" ||
      !user.emailVerified ||
      !user.mfaEnabled ||
      user.sessionVersion !== session.sessionVersion ||
      !session.mfaVerified
    ) {
      return { kind: "unauthorized" };
    }

    const expiresMs = Date.parse(session.expiresAt);
    const lastSeenMs = Date.parse(session.lastSeenAt);
    const createdMs = Date.parse(session.createdAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= txNowMs || !Number.isFinite(createdMs)) {
      return { kind: "unauthorized" };
    }

    if (user.role === "admin") {
      if (
        !Number.isFinite(lastSeenMs) ||
        txNowMs - lastSeenMs > ADMIN_IDLE_TIMEOUT_MS ||
        txNowMs - createdMs > ADMIN_ABSOLUTE_TIMEOUT_MS
      ) {
        return { kind: "unauthorized" };
      }
    } else if (txNowMs - createdMs >= USER_ABSOLUTE_TIMEOUT_MS) {
      // OPUS-12 / M8 (D2=30d): Enforce non-admin absolute session lifetime
      return { kind: "unauthorized" };
    }

    const newSid = `sid_${crypto.randomUUID()}`;
    const newSecret = generateOpaqueToken(32);
    const newHash = hashTokenSha256(newSecret);
    const newMac = computeRefreshTokenMac(newSid, newSecret, deps.refreshMacKey);

    // Preserve original createdAt; clamp both admin (8h) and non-admin (30d) absolute caps
    const newExpiresMs =
      user.role === "admin"
        ? createdMs + ADMIN_ABSOLUTE_TIMEOUT_MS
        : Math.min(txNowMs + USER_REFRESH_TTL_MS, createdMs + USER_ABSOLUTE_TIMEOUT_MS);
    const newExpiresAt = new Date(newExpiresMs).toISOString();
    const newTtlAt = ttlAtFromMs(newExpiresMs);

    const replacement: SessionDocument = {
      sessionId: newSid,
      uid: user.uid,
      familyId: session.familyId,
      sessionVersion: user.sessionVersion,
      refreshTokenHash: newHash,
      refreshTokenMac: newMac,
      uaHash: session.uaHash,
      ipHash: reqMeta.ipHash,
      mfaVerified: true,
      mfaMethod: session.mfaMethod,
      stepUpAt: session.stepUpAt,
      stepUpScope: resolveSessionStepUpScope(session),
      userAgentSummary: reqMeta.userAgentSummary,
      createdAt: session.createdAt,
      lastSeenAt: txNowIso,
      expiresAt: newExpiresAt,
      ttlAt: newTtlAt,
      revokedAt: null,
      revokedReason: null,
      rotatedAt: null,
      replacedBySessionId: null,
      graceHitCount: 0,
      activatedAt: null,
    };

    if (undeliveredRef) {
      tx.update(undeliveredRef, { revokedAt: txNowIso, revokedReason: "superseded" });
    }
    tx.update(sessionRef, {
      rotatedAt: txNowIso,
      firstRotatedAt: session.firstRotatedAt ?? session.rotatedAt ?? txNowIso,
      reissueCount: undeliveredRef ? (session.reissueCount ?? 0) + 1 : (session.reissueCount ?? 0),
      replacedBySessionId: newSid,
      graceHitCount: 0,
    });
    tx.create(deps.db.collection("sessions").doc(newSid), replacement);
    // M8/M9: Extend session_families.ttlAt on EVERY rotation so family outlives active session
    tx.set(
      familyRef,
      {
        familyId: session.familyId,
        uid: user.uid,
        revokedAt: null,
        revokedReason: null,
        currentSid: newSid,
        updatedAt: txNowIso,
        ttlAt: newTtlAt,
      } satisfies SessionFamilyDocument,
      { merge: true },
    );

    return {
      kind: "rotated",
      uid: user.uid,
      role: user.role,
      sessionVersion: user.sessionVersion,
      sid: newSid,
      familyId: session.familyId,
      refreshSecret: newSecret,
      auditOutboxId: undeliveredRef
        ? enqueueAuditOutboxInTransaction(
            tx,
            deps.db,
            {
              eventType: "auth.refresh.reissued",
              actorUid: user.uid,
              targetType: "session_family",
              targetId: session.familyId,
              outcome: "success",
              ipHash: reqMeta.ipHash,
              userAgentSummary: reqMeta.userAgentSummary,
              requestId: reqMeta.requestId,
              metadata: { supersededSid: undeliveredRef.id },
            },
            txNowMs,
          )
        : null,
    };
  });

  if (decision.kind === "grace_in_progress") {
    return { ok: false, status: 409, code: "REFRESH_IN_PROGRESS" };
  }

  if (decision.kind === "ua_changed") {
    await drainOrScheduleAuditOutbox(decision.auditOutboxId, deps);
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  if (decision.kind === "revoke_family") {
    // Family tombstone is already committed atomically in tx; sweep active sessions best-effort
    try {
      await revokeTokenFamily(decision.familyId, {
        db: deps.db,
        now: deps.now,
      });
    } catch (err) {
      getSecurityLogger().warn(
        { err, familyId: decision.familyId },
        "revoke_token_family_sweep_failed",
      );
    }
    await drainOrScheduleAuditOutbox(decision.auditOutboxIds, deps);
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  if (decision.kind === "unauthorized") {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  await drainOrScheduleAuditOutbox(decision.auditOutboxId, deps);

  const accessToken = await signAccessToken(
    {
      uid: decision.uid,
      sid: decision.sid,
      fid: decision.familyId,
      role: decision.role,
      sessionVersion: decision.sessionVersion,
      uaHash: reqMeta.uaHash,
    },
    deps.jwtSecretHex,
  );
  const csrfToken = generateCsrfToken(deps.csrfSecretHex, decision.sid);

  return {
    ok: true,
    tokens: {
      sid: decision.sid,
      familyId: decision.familyId,
      accessToken,
      refreshCookieValue: formatRefreshCookieValue(decision.sid, decision.refreshSecret),
      csrfToken,
    },
  };
}
