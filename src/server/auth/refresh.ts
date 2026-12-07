import "server-only";
import crypto from "node:crypto";
import { appendAuditLog } from "@/server/audit/log";
import { generateCsrfToken } from "@/server/security/csrf";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { signAccessToken } from "@/server/security/jwt";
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
  revokeTokenFamily,
  type SessionDocument,
  type SessionFamilyDocument,
  USER_REFRESH_TTL_MS,
  type UserDocument,
} from "./session";
import { type AuthServiceDeps, resolveAuthDeps } from "./types";

export const REFRESH_GRACE_WINDOW_MS = 5_000;
export const REFRESH_GRACE_MAX_HITS = 2;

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
    }
  | { kind: "grace_in_progress" }
  | { kind: "revoke_family"; familyId: string; uid: string; reason: string }
  | { kind: "unauthorized" };

export async function rotateRefreshToken(
  rawRefreshCookie: string | undefined,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<RotateRefreshResult> {
  const deps = resolveAuthDeps(rawDeps);

  const rl = await deps.rateLimiter.consume("refresh", reqMeta.ip64, ROUTE_RATE_LIMITS.refresh);
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const parsed = parseRefreshCookieValue(rawRefreshCookie);
  if (!parsed) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  const providedHash = hashTokenSha256(parsed.secret);
  const providedMac = computeRefreshTokenMac(parsed.sid, parsed.secret, deps.refreshMacKey);
  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();

  const decision = await deps.db.runTransaction(async (tx): Promise<TxDecision> => {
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
    if (familySnap.exists && (familySnap.data() as SessionFamilyDocument).revokedAt !== null) {
      return { kind: "unauthorized" };
    }

    const markFamilyRevokedInTx = () => {
      tx.set(
        familyRef,
        {
          familyId: session.familyId,
          uid: session.uid,
          revokedAt: nowIso,
          currentSid: session.sessionId,
          updatedAt: nowIso,
        } satisfies SessionFamilyDocument,
        { merge: true },
      );
    };

    // Replaying an explicitly revoked token -> atomic family tombstone + revocation alert
    if (session.revokedAt !== null) {
      markFamilyRevokedInTx();
      return {
        kind: "revoke_family",
        familyId: session.familyId,
        uid: session.uid,
        reason: "revoked_token_replayed",
      };
    }

    // Already-rotated token -> apply Concurrency Grace Window <=5s (same UA, max 2 hits) vs Stolen Replay
    if (session.rotatedAt !== null) {
      const rotatedMs = Date.parse(session.rotatedAt);
      const elapsed = nowMs - rotatedMs;
      const sameUa = timingSafeEqualHex(session.uaHash, reqMeta.uaHash);
      const hits = session.graceHitCount ?? 0;

      if (
        sameUa &&
        Number.isFinite(rotatedMs) &&
        elapsed >= 0 &&
        elapsed <= REFRESH_GRACE_WINDOW_MS &&
        hits < REFRESH_GRACE_MAX_HITS
      ) {
        tx.update(sessionRef, { graceHitCount: hits + 1 });
        return { kind: "grace_in_progress" };
      }

      markFamilyRevokedInTx();
      return {
        kind: "revoke_family",
        familyId: session.familyId,
        uid: session.uid,
        reason: sameUa ? "reused_after_grace" : "ua_mismatch_replay",
      };
    }

    // Active session: verify UA binding, user state, sessionVersion, and timeouts
    if (!timingSafeEqualHex(session.uaHash, reqMeta.uaHash)) {
      markFamilyRevokedInTx();
      return {
        kind: "revoke_family",
        familyId: session.familyId,
        uid: session.uid,
        reason: "active_ua_mismatch",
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
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
      return { kind: "unauthorized" };
    }

    if (user.role === "admin") {
      if (
        !Number.isFinite(lastSeenMs) ||
        !Number.isFinite(createdMs) ||
        nowMs - lastSeenMs > ADMIN_IDLE_TIMEOUT_MS ||
        nowMs - createdMs > ADMIN_ABSOLUTE_TIMEOUT_MS
      ) {
        return { kind: "unauthorized" };
      }
    }

    const newSid = `sid_${crypto.randomUUID()}`;
    const newSecret = generateOpaqueToken(32);
    const newHash = hashTokenSha256(newSecret);
    const newMac = computeRefreshTokenMac(newSid, newSecret, deps.refreshMacKey);

    // Preserve original createdAt for Admin 8h absolute cap; slide normal user TTL
    const newExpiresAt =
      user.role === "admin"
        ? new Date(createdMs + ADMIN_ABSOLUTE_TIMEOUT_MS).toISOString()
        : new Date(nowMs + USER_REFRESH_TTL_MS).toISOString();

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
      userAgentSummary: reqMeta.userAgentSummary,
      createdAt: session.createdAt,
      lastSeenAt: nowIso,
      expiresAt: newExpiresAt,
      revokedAt: null,
      rotatedAt: null,
      replacedBySessionId: null,
      graceHitCount: 0,
    };

    tx.update(sessionRef, {
      rotatedAt: nowIso,
      replacedBySessionId: newSid,
      graceHitCount: 0,
    });
    tx.create(deps.db.collection("sessions").doc(newSid), replacement);
    tx.set(
      familyRef,
      {
        familyId: session.familyId,
        uid: user.uid,
        revokedAt: null,
        currentSid: newSid,
        updatedAt: nowIso,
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
    };
  });

  if (decision.kind === "grace_in_progress") {
    return { ok: false, status: 409, code: "REFRESH_IN_PROGRESS" };
  }

  if (decision.kind === "revoke_family") {
    const revokedCount = await revokeTokenFamily(decision.familyId, {
      db: deps.db,
      now: deps.now,
    });
    await appendAuditLog(
      {
        eventType: "auth.refresh.replay_detected",
        actorUid: decision.uid,
        targetType: "session_family",
        targetId: decision.familyId,
        outcome: "denied",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: { reason: decision.reason, revokedCount },
      },
      {
        db: deps.db,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: () => new Date(deps.now()),
      },
    );
    await appendAuditLog(
      {
        eventType: "auth.token_family.revoked",
        actorUid: decision.uid,
        targetType: "session_family",
        targetId: decision.familyId,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: { reason: decision.reason, revokedCount },
      },
      {
        db: deps.db,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: () => new Date(deps.now()),
      },
    );
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  if (decision.kind === "unauthorized") {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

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
